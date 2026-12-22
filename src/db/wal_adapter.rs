// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use core::ops::Bound;

use std::cell::Cell;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

use garage_wal::{Reservation, Wal, WalDbOp, WalPayload, WalRecord};

use crate::wal_meta;
use crate::{
	Db, DbError, DbResult, IDb, ITx, ITxFn, OnCommit, Tree, TxError, TxFnResult, TxResult,
	TxValueIter, Value, ValueIter,
};

/// A database whose commits are made durable by the write-ahead log.
///
/// A transaction takes its log position while it holds the writer lock of the
/// engine, and stores that position in the database as part of the same commit.
/// The record is queued only once the commit has succeeded, and the wait for
/// its durability happens after all locks are released.
pub struct WalDb {
	inner: Db,
	wal: Arc<Wal>,
	trees: RwLock<Vec<(String, usize)>>,
	/// Tree of `wal_meta`, in the inner database
	meta: usize,
}

impl WalDb {
	#[allow(clippy::new_ret_no_self)]
	pub fn new(inner: Db, wal: Arc<Wal>) -> DbResult<Db> {
		let meta = inner.0.open_tree(wal_meta::TREE)?;
		Ok(Db(Arc::new(Self {
			inner,
			wal,
			trees: RwLock::new(Vec::new()),
			meta,
		})))
	}

	pub fn inner(&self) -> &Db {
		&self.inner
	}

	pub fn wal(&self) -> &Arc<Wal> {
		&self.wal
	}

	fn get_tree(&self, i: usize) -> DbResult<(String, usize)> {
		self.trees
			.read()
			.unwrap()
			.get(i)
			.cloned()
			.ok_or_else(|| DbError("invalid tree id".into()))
	}

	/// Run a single operation as a transaction of its own
	fn single(&self, op: WalDbOp, tree: usize) -> DbResult<()> {
		let single = SingleOp {
			op,
			tree,
			error: Cell::new(None),
		};
		let res = self.transaction(&single);
		if let Some(e) = single.error.into_inner() {
			return Err(e);
		}
		match res {
			Ok(on_commit) => {
				on_commit.into_iter().for_each(|f| f());
				Ok(())
			}
			Err(TxError::Db(e)) => Err(DbError(e.to_string().into())),
			Err(TxError::Abort(())) => Err(DbError("transaction aborted".into())),
		}
	}

	/// Whether the commit which stored `lsn` took place
	fn committed(&self, lsn: u64) -> bool {
		matches!(
			self.inner.0.get(self.meta, wal_meta::KEY_APPLIED),
			Ok(Some(v)) if v == lsn.to_be_bytes()
		)
	}

	/// Replay WAL `DbBatch` records idempotently into `inner` in LSN order.
	pub fn replay_records(inner: &Db, records: &[WalRecord]) -> DbResult<()> {
		let mut replayer = Replayer::new(inner)?;
		for rec in records {
			replayer.apply(rec)?;
		}
		Ok(())
	}
}

/// Applies the log to the database, skipping what it already contains
pub struct Replayer<'a> {
	inner: &'a Db,
	meta: Tree,
	applied: u64,
	trees: HashMap<String, Tree>,
}

impl<'a> Replayer<'a> {
	pub fn new(inner: &'a Db) -> DbResult<Self> {
		let meta = inner.open_tree(wal_meta::TREE)?;
		let applied = match meta.get(wal_meta::KEY_APPLIED)? {
			Some(v) => wal_meta::decode_lsn(&v)?,
			None => 0,
		};
		Ok(Self {
			inner,
			meta,
			applied,
			trees: HashMap::new(),
		})
	}

	fn tree(&mut self, name: &str) -> DbResult<()> {
		if !self.trees.contains_key(name) {
			let tree = self.inner.open_tree(name)?;
			self.trees.insert(name.to_string(), tree);
		}
		Ok(())
	}

	pub fn apply(&mut self, rec: &WalRecord) -> DbResult<()> {
		let ops = match &rec.payload {
			WalPayload::OpenTree { name } => return self.tree(name),
			WalPayload::DbBatch(ops) if rec.lsn > self.applied => ops,
			_ => return Ok(()),
		};

		for op in ops {
			match op {
				WalDbOp::Insert { tree, .. }
				| WalDbOp::Remove { tree, .. }
				| WalDbOp::Clear { tree } => self.tree(tree)?,
			}
		}

		let res: TxResult<(), DbError> = self.inner.transaction(|tx| {
			for op in ops {
				match op {
					WalDbOp::Insert { tree, key, value } => {
						tx.insert(&self.trees[tree], key, value)?;
					}
					WalDbOp::Remove { tree, key } => {
						tx.remove(&self.trees[tree], key)?;
					}
					WalDbOp::Clear { tree } => {
						clear_in_tx(tx.tx, self.trees[tree].1)?;
					}
				}
			}
			tx.insert(&self.meta, wal_meta::KEY_APPLIED, rec.lsn.to_be_bytes())?;
			Ok(())
		});

		match res {
			Ok(()) => {
				self.applied = rec.lsn;
				Ok(())
			}
			Err(TxError::Abort(e)) => Err(e),
			Err(TxError::Db(e)) => Err(DbError(format!("WAL replay error: {}", e).into())),
		}
	}
}

/// Empty a tree within a transaction (not every engine can clear one)
fn clear_in_tx(tx: &mut dyn ITx, tree: usize) -> DbResult<()> {
	let keys = tx
		.iter(tree)?
		.map(|item| item.map(|(k, _)| k))
		.collect::<DbResult<Vec<_>>>()?;
	for key in keys {
		tx.remove(tree, &key)?;
	}
	Ok(())
}

struct SingleOp {
	op: WalDbOp,
	tree: usize,
	error: Cell<Option<DbError>>,
}

impl ITxFn for SingleOp {
	fn try_on(&self, tx: &mut dyn ITx) -> TxFnResult {
		let res = match &self.op {
			WalDbOp::Insert { key, value, .. } => tx.insert(self.tree, key, value),
			WalDbOp::Remove { key, .. } => tx.remove(self.tree, key),
			WalDbOp::Clear { .. } => tx.clear(self.tree),
		};
		match res {
			Ok(()) => TxFnResult::Ok(vec![]),
			Err(e) => {
				self.error.set(Some(e));
				TxFnResult::DbErr
			}
		}
	}
}

impl IDb for WalDb {
	fn engine(&self) -> String {
		format!("WAL({})", self.inner.0.engine())
	}

	fn open_tree(&self, name: &str) -> DbResult<usize> {
		{
			let trees = self.trees.read().unwrap();
			if let Some(pos) = trees.iter().position(|(n, _)| n == name) {
				return Ok(pos);
			}
		}
		let mut trees = self.trees.write().unwrap();
		if let Some(pos) = trees.iter().position(|(n, _)| n == name) {
			return Ok(pos);
		}
		let is_new = !self.inner.0.list_trees()?.iter().any(|t| t == name);
		let inner_id = self.inner.0.open_tree(name)?;
		if is_new {
			self.wal
				.append_sync(WalPayload::OpenTree {
					name: name.to_string(),
				})
				.map_err(|e| DbError(format!("WAL append failed: {}", e).into()))?;
		}
		let idx = trees.len();
		trees.push((name.to_string(), inner_id));
		Ok(idx)
	}

	fn list_trees(&self) -> DbResult<Vec<String>> {
		self.inner.0.list_trees()
	}

	fn snapshot(&self, path: &Path) -> DbResult<()> {
		self.inner.0.snapshot(path)
	}

	fn sync_checkpoint(&self) -> DbResult<()> {
		self.inner.0.sync_checkpoint()
	}

	fn get(&self, tree: usize, key: &[u8]) -> DbResult<Option<Value>> {
		let (_, inner_id) = self.get_tree(tree)?;
		self.inner.0.get(inner_id, key)
	}

	fn approximate_len(&self, tree: usize) -> DbResult<usize> {
		let (_, inner_id) = self.get_tree(tree)?;
		self.inner.0.approximate_len(inner_id)
	}

	fn is_empty(&self, tree: usize) -> DbResult<bool> {
		let (_, inner_id) = self.get_tree(tree)?;
		self.inner.0.is_empty(inner_id)
	}

	fn insert(&self, tree: usize, key: &[u8], value: &[u8]) -> DbResult<()> {
		let (name, _) = self.get_tree(tree)?;
		let op = WalDbOp::Insert {
			tree: name,
			key: key.to_vec(),
			value: value.to_vec(),
		};
		self.single(op, tree)
	}

	fn remove(&self, tree: usize, key: &[u8]) -> DbResult<()> {
		let (name, _) = self.get_tree(tree)?;
		let op = WalDbOp::Remove {
			tree: name,
			key: key.to_vec(),
		};
		self.single(op, tree)
	}

	fn clear(&self, tree: usize) -> DbResult<()> {
		let (name, _) = self.get_tree(tree)?;
		self.single(WalDbOp::Clear { tree: name }, tree)
	}

	fn iter(&self, tree: usize) -> DbResult<ValueIter<'_>> {
		let (_, inner_id) = self.get_tree(tree)?;
		self.inner.0.iter(inner_id)
	}

	fn iter_rev(&self, tree: usize) -> DbResult<ValueIter<'_>> {
		let (_, inner_id) = self.get_tree(tree)?;
		self.inner.0.iter_rev(inner_id)
	}

	fn range<'r>(
		&self,
		tree: usize,
		low: Bound<&'r [u8]>,
		high: Bound<&'r [u8]>,
	) -> DbResult<ValueIter<'_>> {
		let (_, inner_id) = self.get_tree(tree)?;
		self.inner.0.range(inner_id, low, high)
	}

	fn range_rev<'r>(
		&self,
		tree: usize,
		low: Bound<&'r [u8]>,
		high: Bound<&'r [u8]>,
	) -> DbResult<ValueIter<'_>> {
		let (_, inner_id) = self.get_tree(tree)?;
		self.inner.0.range_rev(inner_id, low, high)
	}

	fn transaction(&self, f: &dyn ITxFn) -> TxResult<OnCommit, ()> {
		let trees = self.trees.read().unwrap().clone();
		let wal_tx_fn = WalTxFn {
			inner_fn: f,
			wal: &self.wal,
			trees: &trees,
			meta: self.meta,
			pending: Cell::new(None),
			wal_err: Cell::new(None),
		};
		let res = self.inner.0.transaction(&wal_tx_fn);
		if let Some(err) = wal_tx_fn.wal_err.into_inner() {
			return Err(TxError::Db(err.into()));
		}
		let Some((reservation, ops)) = wal_tx_fn.pending.into_inner() else {
			return res;
		};
		// An engine may report an error after having committed: the log must
		// then contain the transaction like any other
		if res.is_err() && !self.committed(reservation.lsn()) {
			return res;
		}
		let logged = reservation
			.submit(WalPayload::DbBatch(ops))
			.and_then(|ticket| ticket.wait());
		match (res, logged) {
			(res, Ok(_)) => res,
			(Ok(on_commit), Err(e)) => {
				// The transaction is committed: its hooks have to run
				on_commit.into_iter().for_each(|f| f());
				Err(TxError::Db(
					DbError(format!("WAL append failed: {}", e).into()).into(),
				))
			}
			(Err(res), Err(_)) => Err(res),
		}
	}
}

struct WalTxFn<'a> {
	inner_fn: &'a dyn ITxFn,
	wal: &'a Wal,
	trees: &'a [(String, usize)],
	meta: usize,
	pending: Cell<Option<(Reservation<'a>, Vec<WalDbOp>)>>,
	wal_err: Cell<Option<DbError>>,
}

impl<'a> ITxFn for WalTxFn<'a> {
	fn try_on(&self, inner_tx: &mut dyn ITx) -> TxFnResult {
		let mut wal_tx = WalTx {
			inner: inner_tx,
			trees: self.trees,
			ops: Vec::new(),
		};
		let res = self.inner_fn.try_on(&mut wal_tx);
		match res {
			TxFnResult::Ok(on_commit) => {
				if !wal_tx.ops.is_empty() {
					let ops = std::mem::take(&mut wal_tx.ops);
					let reserved = self
						.wal
						.reserve()
						.map_err(|e| DbError(format!("WAL append failed: {}", e).into()))
						.and_then(|r| {
							wal_tx.inner.insert(
								self.meta,
								wal_meta::KEY_APPLIED,
								&r.lsn().to_be_bytes(),
							)?;
							Ok(r)
						});
					match reserved {
						Ok(r) => self.pending.set(Some((r, ops))),
						Err(e) => {
							self.wal_err.set(Some(e));
							return TxFnResult::DbErr;
						}
					}
				}
				TxFnResult::Ok(on_commit)
			}
			other => other,
		}
	}
}

struct WalTx<'a> {
	inner: &'a mut dyn ITx,
	trees: &'a [(String, usize)],
	ops: Vec<WalDbOp>,
}

impl<'a> WalTx<'a> {
	fn get_tree(&self, i: usize) -> DbResult<(&str, usize)> {
		self.trees
			.get(i)
			.map(|(n, id)| (n.as_str(), *id))
			.ok_or_else(|| DbError("invalid tree id".into()))
	}
}

impl<'a> ITx for WalTx<'a> {
	fn get(&self, tree: usize, key: &[u8]) -> DbResult<Option<Value>> {
		let (_, inner_id) = self.get_tree(tree)?;
		self.inner.get(inner_id, key)
	}

	fn len(&self, tree: usize) -> DbResult<usize> {
		let (_, inner_id) = self.get_tree(tree)?;
		self.inner.len(inner_id)
	}

	fn insert(&mut self, tree: usize, key: &[u8], value: &[u8]) -> DbResult<()> {
		let (name, inner_id) = self.get_tree(tree)?;
		let name = name.to_string();
		self.inner.insert(inner_id, key, value)?;
		self.ops.push(WalDbOp::Insert {
			tree: name,
			key: key.to_vec(),
			value: value.to_vec(),
		});
		Ok(())
	}

	fn remove(&mut self, tree: usize, key: &[u8]) -> DbResult<()> {
		let (name, inner_id) = self.get_tree(tree)?;
		let name = name.to_string();
		self.inner.remove(inner_id, key)?;
		self.ops.push(WalDbOp::Remove {
			tree: name,
			key: key.to_vec(),
		});
		Ok(())
	}

	fn clear(&mut self, tree: usize) -> DbResult<()> {
		let (name, inner_id) = self.get_tree(tree)?;
		let name = name.to_string();
		clear_in_tx(self.inner, inner_id)?;
		self.ops.push(WalDbOp::Clear { tree: name });
		Ok(())
	}

	fn iter(&self, tree: usize) -> DbResult<TxValueIter<'_>> {
		let (_, inner_id) = self.get_tree(tree)?;
		self.inner.iter(inner_id)
	}

	fn iter_rev(&self, tree: usize) -> DbResult<TxValueIter<'_>> {
		let (_, inner_id) = self.get_tree(tree)?;
		self.inner.iter_rev(inner_id)
	}

	fn range<'r>(
		&self,
		tree: usize,
		low: Bound<&'r [u8]>,
		high: Bound<&'r [u8]>,
	) -> DbResult<TxValueIter<'_>> {
		let (_, inner_id) = self.get_tree(tree)?;
		self.inner.range(inner_id, low, high)
	}

	fn range_rev<'r>(
		&self,
		tree: usize,
		low: Bound<&'r [u8]>,
		high: Bound<&'r [u8]>,
	) -> DbResult<TxValueIter<'_>> {
		let (_, inner_id) = self.get_tree(tree)?;
		self.inner.range_rev(inner_id, low, high)
	}
}
