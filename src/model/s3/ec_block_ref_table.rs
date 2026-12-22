//! References to erasure coded blocks (`docs/adr/ADR-003-erasure-coding.md`,
//! section 2). They live in their own table, replicated over the `k + m` slot
//! nodes of the partition instead of the `replication_factor` nodes of
//! `block_ref`, so that the node which holds shard `i` of a block is also the
//! node which counts the references to it. The `block_ref` table and its
//! format are not touched, which is what keeps replicated data exactly as it
//! was.

use std::sync::Arc;

use garage_db as db;

use garage_util::data::*;

use garage_block::manager::*;
use garage_block::{ShardKey, ShardRc};
use garage_rpc::layout::LayoutVersion;
use garage_rpc::system::System;
use garage_table::crdt::Crdt;
use garage_table::data::TreeKey;
use garage_table::replication::TableEcReplication;
use garage_table::*;

mod v1 {
	use garage_util::crdt;
	use garage_util::data::{Hash, Uuid};
	use serde::{Deserialize, Serialize};

	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	pub struct EcBlockRef {
		/// Hash of the whole block, used as partition key
		pub block: Hash,
		/// The version of the object containing this block, used as sorting key
		pub version: Uuid,
		/// The scheme (`Scheme::id`) the block is stored under
		pub scheme_id: u16,
		/// Whether the version which contains this block is deleted
		pub deleted: crdt::Bool,
	}

	impl garage_util::migrate::InitialFormat for EcBlockRef {
		const VERSION_MARKER: &'static [u8] = b"GwF1ecbr";
	}
}

pub use v1::*;

impl Entry<Hash, Uuid> for EcBlockRef {
	fn partition_key(&self) -> &Hash {
		&self.block
	}
	fn sort_key(&self) -> &Uuid {
		&self.version
	}
	fn is_tombstone(&self) -> bool {
		self.deleted.get()
	}
}

impl Crdt for EcBlockRef {
	fn merge(&mut self, other: &Self) {
		// the scheme of a version's block never changes: the version is
		// written once; only the deletion moves
		self.deleted.merge(&other.deleted);
	}
}

pub struct EcBlockRefTable {
	pub block_manager: Arc<BlockManager>,
	pub system: Arc<System>,
}

/// The shard indices which node `me` owns for `hash`, in any layout version
/// which has slots
pub fn shard_indices(versions: &[LayoutVersion], me: &Uuid, hash: &Hash) -> Vec<u8> {
	let mut idx: Vec<u8> = versions
		.iter()
		.filter_map(|v| v.ec_nodes_of(hash))
		.flat_map(|nodes| {
			nodes
				.iter()
				.enumerate()
				.filter(|(_, n)| *n == me)
				.map(|(i, _)| i as u8)
				.collect::<Vec<_>>()
		})
		.collect();
	idx.sort_unstable();
	idx.dedup();
	idx
}

/// What a change of a reference does to the counters of the shards of this
/// node: the first live reference takes one on each, the end of the last
/// drops it
pub fn apply_transition(
	counters: &ShardRc,
	tx: &mut db::Transaction,
	old: Option<&EcBlockRef>,
	new: Option<&EcBlockRef>,
	indices: &[u8],
) -> db::TxOpResult<()> {
	let entry = match old.or(new) {
		Some(e) => e,
		None => return Ok(()),
	};
	let was_before = old.map(|x| !x.deleted.get()).unwrap_or(false);
	let is_after = new.map(|x| !x.deleted.get()).unwrap_or(false);
	if is_after == was_before {
		return Ok(());
	}
	for idx in indices {
		let key = ShardKey {
			hash: entry.block,
			scheme_id: entry.scheme_id,
			idx: *idx,
		};
		if is_after {
			counters.incref(tx, &key)?;
		} else {
			counters.decref(tx, &key)?;
		}
	}
	Ok(())
}

impl TableSchema for EcBlockRefTable {
	const TABLE_NAME: &'static str = "ec_block_ref";

	type P = Hash;
	type S = Uuid;
	type E = EcBlockRef;
	type Filter = DeletedFilter;

	fn updated(
		&self,
		tx: &mut db::Transaction,
		old: Option<&Self::E>,
		new: Option<&Self::E>,
	) -> db::TxOpResult<()> {
		let hash = match old.or(new) {
			Some(e) => e.block,
			None => return Ok(()),
		};
		let indices = {
			let layout = self.system.layout_manager.layout();
			match layout.versions() {
				Ok(v) => shard_indices(v, &self.system.id, &hash),
				Err(_) => vec![],
			}
		};
		apply_transition(&self.block_manager.shards.counters, tx, old, new, &indices)
	}

	fn matches_filter(entry: &Self::E, filter: &Self::Filter) -> bool {
		filter.apply(entry.deleted.get())
	}
}

/// The references of a version to its blocks, split by where they are kept:
/// replicated blocks in `block_ref`, erasure coded ones in `ec_block_ref`.
/// Each block appears once, whatever the number of times the version uses it.
pub fn split_refs<'a>(
	version: Uuid,
	blocks: impl Iterator<Item = &'a super::version_table::VersionBlock>,
	deleted: bool,
) -> (Vec<super::block_ref_table::BlockRef>, Vec<EcBlockRef>) {
	let mut seen = std::collections::HashSet::new();
	let (mut plain, mut coded) = (Vec::new(), Vec::new());
	for b in blocks {
		if !seen.insert((b.hash, b.scheme_id)) {
			continue;
		}
		if b.scheme_id == 0 {
			plain.push(super::block_ref_table::BlockRef {
				block: b.hash,
				version,
				deleted: deleted.into(),
			});
		} else {
			coded.push(EcBlockRef {
				block: b.hash,
				version,
				scheme_id: b.scheme_id,
				deleted: deleted.into(),
			});
		}
	}
	(plain, coded)
}

/// Gives back the counters of shards whose slot returned to this node: when a
/// node leaves a slot, its counters lapse (`ShardRc::release`); when the slot
/// comes back, the references are in the table already and no change arrives
/// to count them again. This walks the references held here and restores the
/// counter of every shard of this node which has none, from the live
/// references to its block.
pub struct EcRecountWorker {
	table: EcBlockRefTableHandle,
	system: Arc<System>,
	block_manager: Arc<BlockManager>,
	pos: TreeKey,
	restored: usize,
	next_pass: Option<tokio::time::Instant>,
}

impl EcRecountWorker {
	pub fn new(
		table: EcBlockRefTableHandle,
		system: Arc<System>,
		block_manager: Arc<BlockManager>,
	) -> Self {
		Self {
			table,
			system,
			block_manager,
			pos: TreeKey::min(),
			restored: 0,
			next_pass: None,
		}
	}

	fn recount(&self, entry: &EcBlockRef) -> Result<usize, garage_util::error::Error> {
		let indices = {
			let layout = self.system.layout_manager.layout();
			match layout.versions() {
				Ok(v) => shard_indices(v, &self.system.id, &entry.block),
				Err(_) => return Ok(0),
			}
		};
		let counters = &self.block_manager.shards.counters;
		let wanted: Vec<ShardKey> = indices
			.into_iter()
			.map(|idx| ShardKey {
				hash: entry.block,
				scheme_id: entry.scheme_id,
				idx,
			})
			.filter(|k| counters.count(k).map(|c| c == 0).unwrap_or(false))
			.collect();
		if wanted.is_empty() {
			return Ok(0);
		}
		let live = self
			.table
			.data
			.read_range(
				&entry.block,
				&None,
				&None,
				10_000,
				EnumerationOrder::Forward,
			)?
			.iter()
			.filter_map(|e| e.decode_entry().ok())
			.filter(|e| !e.deleted.get() && e.scheme_id == entry.scheme_id)
			.count() as u64;
		let restored = self
			.table
			.data
			.store
			.db()
			.transaction(|tx| -> db::TxResult<usize, ()> {
				let mut n = 0;
				for k in &wanted {
					if counters.ensure_count(tx, k, live)? {
						n += 1;
					}
				}
				Ok(n)
			})
			.map_err(|e| garage_util::error::Error::Message(format!("recount: {:?}", e)))?;
		Ok(restored)
	}
}

#[async_trait::async_trait]
impl garage_util::background::Worker for EcRecountWorker {
	fn name(&self) -> String {
		"Erasure coded reference recount".into()
	}

	fn status(&self) -> garage_util::background::WorkerStatus {
		garage_util::background::WorkerStatus {
			freeform: vec![format!("{} shard counters restored", self.restored)],
			..Default::default()
		}
	}

	async fn work(
		&mut self,
		_must_exit: &mut tokio::sync::watch::Receiver<bool>,
	) -> Result<garage_util::background::WorkerState, garage_util::error::Error> {
		use garage_util::background::WorkerState;
		if let Some(at) = self.next_pass {
			if tokio::time::Instant::now() < at {
				return Ok(WorkerState::Idle);
			}
			self.next_pass = None;
		}
		let (next, entry) = match self.table.data.store.get_gt(&self.pos)? {
			Some((k, v)) => (k, v.decode_entry()?),
			None => {
				self.pos = TreeKey::min();
				self.next_pass =
					Some(tokio::time::Instant::now() + garage_block::ec_shards::worker_pause());
				return Ok(WorkerState::Idle);
			}
		};
		if !entry.deleted.get() {
			self.restored += self.recount(&entry)?;
		}
		self.pos = next;
		Ok(WorkerState::Busy)
	}

	async fn wait_for_work(&mut self) -> garage_util::background::WorkerState {
		match self.next_pass {
			Some(at) => tokio::time::sleep_until(at).await,
			None => tokio::time::sleep(std::time::Duration::from_secs(60)).await,
		}
		garage_util::background::WorkerState::Busy
	}
}

/// The type of the table, as `Garage` holds it
pub type EcBlockRefTableHandle = Arc<Table<EcBlockRefTable, TableEcReplication>>;

#[cfg(test)]
mod tests {
	use super::*;
	use garage_util::crdt;

	fn entry(block: Hash, scheme_id: u16, deleted: bool) -> EcBlockRef {
		EcBlockRef {
			block,
			version: Uuid::from([3u8; 32]),
			scheme_id,
			deleted: crdt::Bool::new(deleted),
		}
	}

	fn counters() -> (mktemp::Temp, db::Db, ShardRc) {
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

	fn layout() -> garage_rpc::layout::LayoutHistory {
		use garage_rpc::layout::*;
		use garage_rpc::replication_mode::ReplicationFactor;
		let mut cl = LayoutHistory::new(ReplicationFactor::new(3).unwrap());
		let staging = cl.staging.get_mut();
		for (i, zone) in ["A", "A", "B", "B", "C", "C"].iter().enumerate() {
			let update = staging.roles.update_mutator(
				[i as u8; 32].into(),
				NodeRoleV(Some(NodeRole {
					zone: zone.to_string(),
					capacity: Some(1000),
					tags: vec![],
				})),
			);
			crdt::Crdt::merge(&mut staging.roles, &update);
		}
		let (mut cl, _) = cl.apply_staged_changes(1).unwrap();
		cl.versions.last_mut().unwrap().set_ec(4, 2).unwrap();
		cl
	}

	#[test]
	fn a_node_counts_references_for_exactly_the_shards_it_owns() {
		let cl = layout();
		let hash = Hash::from([8u8; 32]);
		let owners = cl.current().ec_nodes_of(&hash).unwrap();
		let mut total = 0;
		for (slot, node) in owners.iter().enumerate() {
			let mine = shard_indices(&cl.versions, node, &hash);
			assert_eq!(mine, vec![slot as u8], "one slot per node");
			total += mine.len();
		}
		assert_eq!(total, 6, "every shard has exactly one owner");
		// a node which is not in the layout owns nothing
		let stranger: Uuid = [200u8; 32].into();
		assert!(shard_indices(&cl.versions, &stranger, &hash).is_empty());
	}

	#[test]
	fn the_first_reference_takes_a_count_and_the_last_drop_releases_it() {
		let (_d, db, rc) = counters();
		let hash = Hash::from([9u8; 32]);
		let key = |idx| ShardKey {
			hash,
			scheme_id: 0x0402,
			idx,
		};
		let live = entry(hash, 0x0402, false);
		let dead = entry(hash, 0x0402, true);
		let run = |old: Option<&EcBlockRef>, new: Option<&EcBlockRef>| {
			db.transaction(|tx| -> db::TxResult<(), ()> {
				Ok(apply_transition(&rc, tx, old, new, &[2])?)
			})
			.unwrap();
		};
		run(None, Some(&live));
		assert_eq!(rc.count(&key(2)).unwrap(), 1);
		assert_eq!(rc.count(&key(3)).unwrap(), 0, "another shard's counter");
		// the same entry seen again changes nothing
		run(Some(&live), Some(&live));
		assert_eq!(rc.count(&key(2)).unwrap(), 1);
		// a second version of the same block
		let mut other = live.clone();
		other.version = Uuid::from([4u8; 32]);
		run(None, Some(&other));
		assert_eq!(rc.count(&key(2)).unwrap(), 2);
		// deleting one, then the other
		run(Some(&live), Some(&dead));
		assert_eq!(rc.count(&key(2)).unwrap(), 1);
		let mut other_dead = other.clone();
		other_dead.deleted = crdt::Bool::new(true);
		run(Some(&other), Some(&other_dead));
		assert_eq!(rc.count(&key(2)).unwrap(), 0);
		assert!(rc.get(&key(2)).unwrap().is_zero());
		// a deletion seen where the live entry was never seen drops nothing
		run(None, Some(&dead));
		assert_eq!(rc.count(&key(2)).unwrap(), 0);
	}

	#[test]
	fn references_go_to_the_table_which_fits_their_scheme() {
		use super::super::version_table::VersionBlock;
		let vb = |seed: u8, scheme_id: u16| VersionBlock {
			hash: Hash::from([seed; 32]),
			size: 10,
			block_offset: None,
			scheme_id,
		};
		let blocks = [
			vb(1, 0),
			vb(2, 0x0402),
			vb(1, 0),
			vb(3, 0x0402),
			vb(2, 0x0402),
		];
		let version = Uuid::from([5u8; 32]);
		let (plain, coded) = split_refs(version, blocks.iter(), false);
		assert_eq!(plain.len(), 1, "a block used twice is referenced once");
		assert_eq!(plain[0].block, Hash::from([1u8; 32]));
		assert_eq!(coded.len(), 2);
		assert!(coded
			.iter()
			.all(|r| r.scheme_id == 0x0402 && r.version == version));
		assert!(coded.iter().all(|r| !r.deleted.get()));
		let (_, gone) = split_refs(version, blocks.iter(), true);
		assert!(gone.iter().all(|r| r.deleted.get()));
	}

	#[test]
	fn the_scheme_keeps_the_counters_of_two_schemes_apart() {
		let (_d, db, rc) = counters();
		let hash = Hash::from([1u8; 32]);
		for scheme_id in [0x0402u16, 0x0603] {
			let live = entry(hash, scheme_id, false);
			db.transaction(|tx| -> db::TxResult<(), ()> {
				Ok(apply_transition(&rc, tx, None, Some(&live), &[0])?)
			})
			.unwrap();
		}
		let a = ShardKey {
			hash,
			scheme_id: 0x0402,
			idx: 0,
		};
		let b = ShardKey {
			scheme_id: 0x0603,
			..a
		};
		assert_eq!(rc.count(&a).unwrap(), 1);
		assert_eq!(rc.count(&b).unwrap(), 1);
	}
}
