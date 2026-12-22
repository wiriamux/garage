// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the database records about the write-ahead log which belongs to it:
//! its identity, where it is, and how far it has been applied.
//!
//! This is compiled without the `acid-wal` feature too, so that a build or a
//! configuration which does not write the log can still refuse to ignore it.

use std::convert::{TryFrom, TryInto};
use std::path::PathBuf;

use crate::{Db, DbError, DbResult, TxError};

/// Name of the tree holding the metadata
pub const TREE: &str = "_wal_meta";

pub(crate) const KEY_ID: &[u8] = b"db_id";
pub(crate) const KEY_APPLIED: &[u8] = b"applied";
const KEY_DIR: &[u8] = b"wal_dir";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalMeta {
	/// Identity of the log which this database belongs to
	pub id: Option<[u8; 16]>,
	/// Every record up to this one is reflected in the database
	pub applied: u64,
	/// Where the log was last kept
	pub wal_dir: Option<PathBuf>,
}

pub(crate) fn decode_lsn(v: &[u8]) -> DbResult<u64> {
	v.try_into()
		.map(u64::from_be_bytes)
		.map_err(|_| DbError("invalid applied position in the database".into()))
}

/// Whether the database holds anything besides this metadata
pub fn has_other_trees(db: &Db) -> DbResult<bool> {
	Ok(db.list_trees()?.iter().any(|t| t != TREE))
}

/// Read the metadata, without creating anything
pub fn read(db: &Db) -> DbResult<Option<WalMeta>> {
	if !db.list_trees()?.iter().any(|t| t == TREE) {
		return Ok(None);
	}
	let tree = db.open_tree(TREE)?;
	let id = tree
		.get(KEY_ID)?
		.map(|v| {
			<[u8; 16]>::try_from(v.as_slice())
				.map_err(|_| DbError("invalid log identity in the database".into()))
		})
		.transpose()?;
	let applied = match tree.get(KEY_APPLIED)? {
		Some(v) => decode_lsn(&v)?,
		None => 0,
	};
	let wal_dir = tree
		.get(KEY_DIR)?
		.map(|v| PathBuf::from(String::from_utf8_lossy(&v).into_owned()));
	if id.is_none() && applied == 0 {
		return Ok(None);
	}
	Ok(Some(WalMeta {
		id,
		applied,
		wal_dir,
	}))
}

/// Attach the database to a log
pub fn attach(db: &Db, id: [u8; 16], wal_dir: &std::path::Path) -> DbResult<()> {
	let tree = db.open_tree(TREE)?;
	let wal_dir = wal_dir
		.to_str()
		.ok_or_else(|| DbError("the WAL directory path is not valid UTF-8".into()))?;
	transaction(db, |tx| {
		tx.insert(&tree, KEY_ID, id)?;
		tx.insert(&tree, KEY_DIR, wal_dir)?;
		Ok(())
	})
}

/// Raise the applied position to at least `lsn`
pub fn set_applied_max(db: &Db, lsn: u64) -> DbResult<()> {
	let tree = db.open_tree(TREE)?;
	transaction(db, |tx| {
		let current = match tx.get(&tree, KEY_APPLIED)? {
			Some(v) => decode_lsn(&v).map_err(TxError::from)?,
			None => 0,
		};
		if lsn > current {
			tx.insert(&tree, KEY_APPLIED, lsn.to_be_bytes())?;
		}
		Ok(())
	})
}

/// Forget the log. Only for an explicit request to abandon it.
pub fn detach(db: &Db) -> DbResult<()> {
	let tree = db.open_tree(TREE)?;
	transaction(db, |tx| {
		tx.remove(&tree, KEY_ID)?;
		tx.remove(&tree, KEY_APPLIED)?;
		tx.remove(&tree, KEY_DIR)?;
		Ok(())
	})
}

fn transaction(
	db: &Db,
	f: impl Fn(&mut crate::Transaction<'_>) -> Result<(), TxError<DbError>>,
) -> DbResult<()> {
	match db.transaction(f) {
		Ok(()) => Ok(()),
		Err(TxError::Abort(e)) => Err(e),
		Err(TxError::Db(e)) => Err(DbError(e.to_string().into())),
	}
}
