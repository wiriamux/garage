use std::borrow::Cow;
use std::convert::TryInto;
use std::num::NonZeroU64;

use arc_swap::ArcSwapOption;

use garage_db as db;

use garage_util::data::*;
use garage_util::error::*;
use garage_util::time::*;

use crate::manager::BLOCK_GC_DELAY;

pub type CalculateRefcount =
	Box<dyn Fn(&db::Transaction, &Hash) -> db::TxResult<usize, Error> + Send + Sync>;

pub struct BlockRc {
	pub(crate) rc_table: db::TypedTree<Hash, RcEntry>,
	pub(crate) recalc_rc: ArcSwapOption<Vec<CalculateRefcount>>,
}

impl BlockRc {
	pub(crate) fn new(rc: db::TypedTree<Hash, RcEntry>) -> Self {
		Self {
			rc_table: rc,
			recalc_rc: ArcSwapOption::new(None),
		}
	}

	/// Increment the reference counter associated to a hash.
	/// Returns true if the RC goes from zero to nonzero.
	pub(crate) fn block_incref(
		&self,
		tx: &mut db::Transaction,
		hash: &Hash,
	) -> db::TxOpResult<bool> {
		let old_rc = RcState(self.rc_table.tx_get(tx, hash)?);
		self.rc_table.tx_insert(tx, hash, &old_rc.increment())?;
		Ok(old_rc.is_zero())
	}

	/// Decrement the reference counter associated to a hash.
	/// Returns true if the RC is now zero.
	pub(crate) fn block_decref(
		&self,
		tx: &mut db::Transaction,
		hash: &Hash,
	) -> db::TxOpResult<bool> {
		let new_rc = RcState(self.rc_table.tx_get(tx, hash)?).decrement();
		match &new_rc.0 {
			None => self.rc_table.tx_remove(tx, hash)?,
			Some(rc) => self.rc_table.tx_insert(tx, hash, rc)?,
		}
		Ok(matches!(new_rc.0, Some(RcEntry::Deletable { .. })))
	}

	/// Read a block's reference counting state
	pub(crate) fn get_block_rc(&self, hash: &Hash) -> Result<RcState, Error> {
		Ok(RcState(self.rc_table.get(hash)?))
	}

	/// Return the first hash stored in the RC table at or after `cursor`
	pub fn get_first_hash_from(&self, cursor: Hash) -> Result<Option<Hash>, Error> {
		Ok(self
			.rc_table
			.range(cursor..)?
			.next()
			.transpose()?
			.map(|(k, _)| k))
	}

	/// Delete an entry in the RC table if it is deletable and the
	/// deletion time has passed
	pub(crate) fn clear_deleted_block_rc(&self, hash: &Hash) -> Result<(), Error> {
		let now = now_msec();
		self.rc_table.db().transaction(|tx| {
			let rcval = self.rc_table.tx_get(tx, hash)?;
			if let Some(RcEntry::Deletable { at_time }) = rcval {
				if now > at_time {
					self.rc_table.tx_remove(tx, hash)?;
				}
			}
			Ok(())
		})?;
		Ok(())
	}

	/// Recalculate the reference counter of a block
	/// to fix potential inconsistencies
	pub fn recalculate_rc(&self, hash: &Hash) -> Result<(usize, bool), Error> {
		if let Some(recalc_fns) = self.recalc_rc.load().as_ref() {
			trace!("Repair block RC for {:?}", hash);
			let res = self
				.rc_table
				.db()
				.transaction(|tx| {
					let mut cnt = 0;
					for f in recalc_fns.iter() {
						cnt += f(tx, hash)?;
					}
					let old_count = RcState(self.rc_table.tx_get(tx, hash)?).as_u64();
					trace!(
						"Block RC for {:?}: stored={}, calculated={}",
						hash,
						old_count,
						cnt
					);
					if cnt as u64 != old_count {
						warn!(
							"Fixing inconsistent block RC for {:?}: was {}, should be {}",
							hash, old_count, cnt
						);
						let new_rc = match NonZeroU64::new(cnt as u64) {
							Some(count) => RcEntry::Present { count },
							None => RcEntry::Deletable {
								at_time: now_msec() + BLOCK_GC_DELAY.as_millis() as u64,
							},
						};
						self.rc_table.tx_insert(tx, hash, &new_rc)?;
						Ok((cnt, true))
					} else {
						Ok((cnt, false))
					}
				})
				.map_err(Error::from);
			if let Err(e) = &res {
				error!("Failed to fix RC for block {:?}: {}", hash, e);
			}
			res
		} else {
			Err(Error::Message(
				"Block RC recalculation is not available at this point".into(),
			))
		}
	}
}

/// Key of the counter of one shard: the block, the scheme it is stored under,
/// and the shard index (`docs/adr/ADR-003-erasure-coding.md`, section 2). Two
/// schemes never share a counter, and neither do two shards of one stripe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ShardKey {
	pub hash: Hash,
	pub scheme_id: u16,
	pub idx: u8,
}

impl ShardKey {
	/// The key which follows this one in the order of the tree, if any
	pub fn successor(&self) -> Option<ShardKey> {
		let mut bytes = db::DbBytes::encode(self).into_owned();
		for b in bytes.iter_mut().rev() {
			let (v, carry) = b.overflowing_add(1);
			*b = v;
			if !carry {
				return db::DbBytes::decode(bytes).ok();
			}
		}
		None
	}
}

impl db::DbBytes for ShardKey {
	fn encode(&self) -> Cow<'_, [u8]> {
		let mut out = Vec::with_capacity(35);
		out.extend_from_slice(self.hash.as_slice());
		out.extend_from_slice(&self.scheme_id.to_be_bytes());
		out.push(self.idx);
		out.into()
	}

	fn decode(bytes: Vec<u8>) -> std::result::Result<Self, db::DecodeError> {
		if bytes.len() != 35 {
			return Err(db::DecodeError(
				format!("invalid shard key: expected 35 bytes, got {}", bytes.len()).into(),
			));
		}
		Ok(Self {
			hash: Hash::try_from(&bytes[0..32]).unwrap(),
			scheme_id: u16::from_be_bytes([bytes[32], bytes[33]]),
			idx: bytes[34],
		})
	}
}

// big endian fields in order: the encoding sorts as the key does
impl db::DbOrdKey for ShardKey {}

/// Reference counters of the shards which this node holds, with the same
/// states and the same deletion delay as [`BlockRc`]
pub struct ShardRc {
	table: db::TypedTree<ShardKey, RcEntry>,
}

impl ShardRc {
	pub fn new(tree: db::Tree) -> Self {
		Self {
			table: db::TypedTree::new(tree),
		}
	}

	/// Returns true if the counter goes from zero to nonzero
	pub fn incref(&self, tx: &mut db::Transaction, key: &ShardKey) -> db::TxOpResult<bool> {
		let old = RcState(self.table.tx_get(tx, key)?);
		self.table.tx_insert(tx, key, &old.increment())?;
		Ok(old.is_zero())
	}

	/// Returns true if the counter is now zero (and deletable after the delay)
	pub fn decref(&self, tx: &mut db::Transaction, key: &ShardKey) -> db::TxOpResult<bool> {
		let new = RcState(self.table.tx_get(tx, key)?).decrement();
		match &new.0 {
			None => self.table.tx_remove(tx, key)?,
			Some(rc) => self.table.tx_insert(tx, key, rc)?,
		}
		Ok(matches!(new.0, Some(RcEntry::Deletable { .. })))
	}

	pub fn get(&self, key: &ShardKey) -> Result<RcState, Error> {
		Ok(RcState(self.table.get(key)?))
	}

	/// The count of the shard, 0 when it is deletable or absent
	pub fn count(&self, key: &ShardKey) -> Result<u64, Error> {
		Ok(self.get(key)?.as_u64())
	}

	/// First key at or after `cursor`, for walking all the shards of the node
	pub fn first_key_from(&self, cursor: ShardKey) -> Result<Option<ShardKey>, Error> {
		Ok(self
			.table
			.range(cursor..)?
			.next()
			.transpose()?
			.map(|(k, _)| k))
	}

	/// Count `count` live references to `key` when this node holds none at
	/// all (no entry, or one which lapsed): for a shard whose slot came back
	/// to this node. A live counter is left as it is. Returns whether one was
	/// set.
	pub fn ensure_count(
		&self,
		tx: &mut db::Transaction,
		key: &ShardKey,
		count: u64,
	) -> db::TxOpResult<bool> {
		match (self.table.tx_get(tx, key)?, NonZeroU64::new(count)) {
			(Some(RcEntry::Present { .. }), _) | (_, None) => Ok(false),
			(_, Some(count)) => {
				self.table.tx_insert(tx, key, &RcEntry::Present { count })?;
				Ok(true)
			}
		}
	}

	/// This node no longer owns the shard (its slot moved to another node)
	/// and the new owner holds it durably: let the counter lapse, so that
	/// the collection deletes the file after the usual delay. Returns whether
	/// the counter was live.
	pub fn release(&self, key: &ShardKey) -> Result<bool, Error> {
		Ok(self
			.table
			.db()
			.transaction(|tx| match self.table.tx_get(tx, key)? {
				Some(RcEntry::Present { .. }) => {
					self.table.tx_insert(
						tx,
						key,
						&RcEntry::Deletable {
							at_time: now_msec() + BLOCK_GC_DELAY.as_millis() as u64,
						},
					)?;
					Ok(true)
				}
				_ => Ok(false),
			})?)
	}

	/// Make the counter of `key` deletable since `at_time`, whatever it was
	#[cfg(test)]
	pub(crate) fn force_deletable_at(&self, key: &ShardKey, at_time: u64) {
		self.table
			.db()
			.transaction(|tx| -> db::TxResult<(), ()> {
				self.table
					.tx_insert(tx, key, &RcEntry::Deletable { at_time })?;
				Ok(())
			})
			.unwrap();
	}

	/// Delete the entry if it is deletable and the delay has passed
	pub fn clear_deleted(&self, key: &ShardKey) -> Result<(), Error> {
		let now = now_msec();
		self.table.db().transaction(|tx| {
			if let Some(RcEntry::Deletable { at_time }) = self.table.tx_get(tx, key)? {
				if now > at_time {
					self.table.tx_remove(tx, key)?;
				}
			}
			Ok(())
		})?;
		Ok(())
	}
}

impl db::DbBytes for RcEntry {
	fn encode(&self) -> Cow<'_, [u8]> {
		match self {
			RcEntry::Present { count } => u64::to_be_bytes(count.get()).to_vec().into(),
			RcEntry::Deletable { at_time } => [u64::to_be_bytes(0), u64::to_be_bytes(*at_time)]
				.concat()
				.into(),
		}
	}

	fn decode(bytes: Vec<u8>) -> std::result::Result<Self, db::DecodeError> {
		if bytes.len() == 8 {
			let count = NonZeroU64::new(u64::from_be_bytes(bytes.try_into().unwrap()))
				.ok_or(db::DecodeError("invalid RC entry: zero count".into()))?;
			Ok(RcEntry::Present { count })
		} else if bytes.len() == 16 {
			Ok(RcEntry::Deletable {
				at_time: u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
			})
		} else {
			Err(db::DecodeError(
				format!(
					"invalid RC entry: expected 8 or 16 bytes, got {}",
					bytes.len()
				)
				.into(),
			))
		}
	}
}

/// A block's entry in the RC table.
///
/// A block with zero references and no pending deletion has no entry
/// in the RC table at all: see [`RcState`].
#[derive(Clone, Copy, Debug)]
pub enum RcEntry {
	/// Present: the block has `count` references.
	///
	/// This is stored as `u64::to_be_bytes(count)`
	Present { count: NonZeroU64 },

	/// Deletable: the block has zero references, and can be deleted
	/// once time (returned by `now_msec`) is larger than `at_time`
	/// (in millis since Unix epoch)
	///
	/// This is stored as [0u8; 8] followed by `u64::to_be_bytes(at_time)`,
	/// (this allows for the data format to be backwards compatible with
	/// previous Garage versions that didn't have this intermediate state)
	Deletable { at_time: u64 },
}

/// Describes the state of the reference counter for a block: the block's
/// entry in the RC table, or `None` if it has none, meaning the block has
/// zero references and can be deleted immediately.
#[derive(Clone, Copy, Debug)]
pub struct RcState(Option<RcEntry>);

impl RcState {
	/// The new RC table entry after a reference is taken on the block
	fn increment(&self) -> RcEntry {
		let count = match self.0 {
			Some(RcEntry::Present { count }) => count.saturating_add(1),
			_ => NonZeroU64::new(1).unwrap(),
		};
		RcEntry::Present { count }
	}

	/// The new state after a reference to the block is dropped
	fn decrement(&self) -> Self {
		RcState(match self.0 {
			Some(RcEntry::Present { count }) => Some(match NonZeroU64::new(count.get() - 1) {
				Some(count) => RcEntry::Present { count },
				None => RcEntry::Deletable {
					at_time: now_msec() + BLOCK_GC_DELAY.as_millis() as u64,
				},
			}),
			unchanged => unchanged,
		})
	}

	/// No entry at all (never counted, or its collected entry was removed)
	pub fn is_absent(&self) -> bool {
		self.0.is_none()
	}

	pub fn is_zero(&self) -> bool {
		matches!(self.0, None | Some(RcEntry::Deletable { .. }))
	}

	pub fn is_nonzero(&self) -> bool {
		!self.is_zero()
	}

	pub fn is_deletable(&self) -> bool {
		match self.0 {
			Some(RcEntry::Present { .. }) => false,
			Some(RcEntry::Deletable { at_time }) => now_msec() > at_time,
			None => true,
		}
	}

	pub fn is_needed(&self) -> bool {
		!self.is_deletable()
	}

	pub fn as_u64(&self) -> u64 {
		match self.0 {
			Some(RcEntry::Present { count }) => count.get(),
			_ => 0,
		}
	}
}

#[cfg(test)]
mod shard_tests {
	use super::*;

	fn open() -> (mktemp::Temp, db::Db, ShardRc) {
		let dir = mktemp::Temp::new_dir().unwrap();
		let db = db::open_db(
			&dir.as_path().join("db.lmdb"),
			db::Engine::Lmdb,
			&db::OpenOpt::default(),
		)
		.unwrap();
		let rc = ShardRc::new(db.open_tree("shard_local_rc").unwrap());
		(dir, db, rc)
	}

	fn inc(db: &db::Db, rc: &ShardRc, k: &ShardKey) -> bool {
		db.transaction(|tx| -> db::TxResult<bool, ()> { Ok(rc.incref(tx, k)?) })
			.unwrap()
	}

	fn dec(db: &db::Db, rc: &ShardRc, k: &ShardKey) -> bool {
		db.transaction(|tx| -> db::TxResult<bool, ()> { Ok(rc.decref(tx, k)?) })
			.unwrap()
	}

	fn key(seed: u8, scheme_id: u16, idx: u8) -> ShardKey {
		ShardKey {
			hash: blake2sum(&[seed]),
			scheme_id,
			idx,
		}
	}

	#[test]
	fn a_counter_is_restored_only_where_there_is_none_alive() {
		let (_d, db, rc) = open();
		let k = key(8, 0x0402, 2);
		let set = |n: u64| {
			db.transaction(|tx| -> db::TxResult<bool, ()> { Ok(rc.ensure_count(tx, &k, n)?) })
				.unwrap()
		};
		assert!(!set(0), "no references: nothing to restore");
		assert!(set(3));
		assert_eq!(rc.count(&k).unwrap(), 3);
		assert!(!set(5), "a live counter is not overwritten");
		assert_eq!(rc.count(&k).unwrap(), 3);
		// a lapsed one is restored
		assert!(rc.release(&k).unwrap());
		assert!(set(2));
		assert_eq!(rc.count(&k).unwrap(), 2);
	}

	#[test]
	fn a_released_counter_lapses_and_only_a_live_one() {
		let (_d, db, rc) = open();
		let k = key(9, 0x0402, 1);
		assert!(!rc.release(&k).unwrap(), "nothing to release");
		inc(&db, &rc, &k);
		assert_eq!(rc.count(&k).unwrap(), 1);
		assert!(rc.release(&k).unwrap());
		assert_eq!(rc.count(&k).unwrap(), 0);
		assert!(!rc.release(&k).unwrap(), "already lapsed");
	}

	#[test]
	fn the_successor_is_the_next_key_in_the_tree() {
		let k = key(1, 0x0402, 254);
		assert_eq!(k.successor(), Some(key(1, 0x0402, 255)));
		// a carry runs into the scheme
		let carry = k.successor().unwrap().successor().unwrap();
		assert_eq!(carry, key(1, 0x0403, 0));
		let last = ShardKey {
			hash: Hash::from([0xFF; 32]),
			scheme_id: 0xFFFF,
			idx: 255,
		};
		assert_eq!(last.successor(), None);
	}

	#[test]
	fn the_key_round_trips_and_sorts_as_its_bytes() {
		use db::DbBytes;
		let mut keys = vec![
			key(1, 0x0402, 0),
			key(1, 0x0402, 5),
			key(1, 0x0603, 0),
			key(2, 0x0402, 0),
		];
		for k in &keys {
			assert_eq!(&ShardKey::decode(k.encode().to_vec()).unwrap(), k);
		}
		keys.sort();
		let mut by_bytes = keys.clone();
		by_bytes.sort_by_key(|k| k.encode().to_vec());
		assert_eq!(keys, by_bytes);
		assert!(ShardKey::decode(vec![0; 34]).is_err());
	}

	#[test]
	fn schemes_and_shards_never_share_a_counter() {
		let (_dir, db, rc) = open();
		let a = key(1, 0x0402, 0);
		let b = key(1, 0x0603, 0); // same block, another scheme
		let c = key(1, 0x0402, 1); // same block and scheme, another shard
		for k in [&a, &a, &b, &c] {
			inc(&db, &rc, k);
		}
		assert_eq!(rc.count(&a).unwrap(), 2);
		assert_eq!(rc.count(&b).unwrap(), 1);
		assert_eq!(rc.count(&c).unwrap(), 1);

		let zero = dec(&db, &rc, &b);
		assert!(zero, "the last reference was dropped");
		assert_eq!(rc.count(&b).unwrap(), 0);
		assert_eq!(rc.count(&a).unwrap(), 2, "another scheme's counter moved");
		assert!(rc.get(&b).unwrap().is_zero());
		assert!(rc.get(&a).unwrap().is_nonzero());
	}

	#[test]
	fn the_first_reference_is_reported_and_deletion_waits() {
		let (_dir, db, rc) = open();
		let k = key(9, 0x0402, 3);
		assert!(inc(&db, &rc, &k));
		assert!(!inc(&db, &rc, &k));
		assert!(!dec(&db, &rc, &k));
		assert!(dec(&db, &rc, &k));
		// zero references but not yet deletable: the delay protects a shard
		// which a late reference may still claim
		assert!(!rc.get(&k).unwrap().is_deletable());
		assert!(rc.get(&k).unwrap().is_needed());
		rc.clear_deleted(&k).unwrap();
		assert!(rc.get(&k).unwrap().is_needed(), "cleared before the delay");
		// a new reference during the delay brings it back
		assert!(inc(&db, &rc, &k));
		assert_eq!(rc.count(&k).unwrap(), 1);
	}

	#[test]
	fn the_shards_of_a_node_can_be_walked_in_order() {
		let (_dir, db, rc) = open();
		let mut keys = vec![key(4, 0x0402, 2), key(4, 0x0402, 0), key(3, 0x0402, 1)];
		for k in &keys {
			inc(&db, &rc, k);
		}
		keys.sort();
		let mut seen = Vec::new();
		let mut cursor = ShardKey {
			hash: Hash::from([0u8; 32]),
			scheme_id: 0,
			idx: 0,
		};
		while let Some(k) = rc.first_key_from(cursor).unwrap() {
			seen.push(k);
			cursor = ShardKey {
				idx: k.idx.checked_add(1).unwrap_or(0),
				..k
			};
			if k.idx == u8::MAX {
				break;
			}
		}
		assert_eq!(seen, keys);
	}
}
