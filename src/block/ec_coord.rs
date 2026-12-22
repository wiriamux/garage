//! The coordinator's side of erasure coding: cut a block into shards and place
//! them on the slot nodes of the layout, and read it back, rebuilding it from
//! whichever shards answer. Rules: `docs/adr/ADR-003-erasure-coding.md`,
//! sections 5 and 6.
//!
//! The network is behind [`ShardTransport`], so that the rules (what an
//! acknowledgement promises, what a read tolerates, what is checked before
//! data is returned) are tested against real shard stores with nodes made to
//! fail, without a cluster. The real transport, on the shard RPCs, comes with
//! the wiring into the block manager.

use std::future::Future;

use bytes::Bytes;
use futures::future::join_all;

use garage_util::data::*;
use garage_util::error::Error;

use crate::ec::{EcError, Scheme};

/// How the coordinator reaches the shard of a node
pub trait ShardTransport: Send + Sync {
	/// Store a shard. `Ok` means the node has it durable.
	fn put_shard(
		&self,
		node: Uuid,
		hash: Hash,
		scheme_id: u16,
		idx: u8,
		original_len: u64,
		payload: Bytes,
	) -> impl Future<Output = Result<(), Error>> + Send;

	/// Fetch a shard: `Ok(None)` if the node does not have a good one,
	/// `Ok(Some((original_len, payload)))` otherwise
	fn get_shard(
		&self,
		node: Uuid,
		hash: Hash,
		scheme_id: u16,
		idx: u8,
	) -> impl Future<Output = Result<Option<(u64, Bytes)>, Error>> + Send;
}

/// What a write achieved
#[derive(Debug, PartialEq, Eq)]
pub struct PutOutcome {
	/// How many shards are durable
	pub durable: usize,
	/// The shards which are not, to be queued for repair
	pub missing: Vec<usize>,
}

/// Write a block as shards, one per node of `nodes` (slot `i` gets shard `i`).
///
/// With `tolerated_missing == 0`, `Ok` means **all** `k + m` shards are durable:
/// nothing is acknowledged below full protection. A positive value accepts
/// that many missing shards (`ec_degraded_ack`), and says which ones.
pub async fn put_block<T: ShardTransport>(
	transport: &T,
	nodes: &[Uuid],
	scheme: Scheme,
	hash: Hash,
	data: &[u8],
	tolerated_missing: usize,
) -> Result<PutOutcome, Error> {
	if nodes.len() != scheme.width() {
		return Err(Error::Message(format!(
			"{} nodes for a stripe of {} shards",
			nodes.len(),
			scheme.width()
		)));
	}
	if tolerated_missing >= scheme.parity_shards() {
		return Err(Error::Message(format!(
			"cannot tolerate {} missing shards of {} parity",
			tolerated_missing,
			scheme.parity_shards()
		)));
	}
	let shards = {
		let owned = data.to_vec();
		tokio::task::spawn_blocking(move || scheme.encode(&owned))
			.await
			.map_err(|e| Error::Message(format!("encoding task: {}", e)))?
			.map_err(|e| Error::Message(e.to_string()))?
	};
	let original_len = data.len() as u64;
	let results = join_all(shards.into_iter().enumerate().map(|(idx, shard)| {
		transport.put_shard(
			nodes[idx],
			hash,
			scheme.id(),
			idx as u8,
			original_len,
			Bytes::from(shard),
		)
	}))
	.await;
	let missing: Vec<usize> = results
		.iter()
		.enumerate()
		.filter(|(_, r)| r.is_err())
		.map(|(i, _)| i)
		.collect();
	if missing.len() > tolerated_missing {
		let first = results.into_iter().find_map(|r| r.err()).unwrap();
		return Err(Error::Message(format!(
			"only {} of {} shards are durable ({} may be missing): {}",
			scheme.width() - missing.len(),
			scheme.width(),
			tolerated_missing,
			first
		)));
	}
	Ok(PutOutcome {
		durable: scheme.width() - missing.len(),
		missing,
	})
}

/// A block read back
#[derive(Debug, PartialEq, Eq)]
pub struct ReadBlock {
	/// The block as it was given to be stored
	pub data: Vec<u8>,
	/// The form in which it is cut into shards (compressed or not): what a
	/// rebuilt shard must be cut from
	pub stored: Vec<u8>,
	/// Whether the data shards alone were not enough
	pub rebuilt: bool,
	/// Shards which answered with something which does not belong to this
	/// block, to be rebuilt by repair
	pub suspect: Vec<usize>,
}

/// Read a block. The result is checked against `hash` as a whole before it is
/// returned: the shards are checked one by one by their holders, but only the
/// assembled block can prove that they belong together.
pub async fn get_block<T: ShardTransport>(
	transport: &T,
	nodes: &[Uuid],
	scheme: Scheme,
	hash: Hash,
) -> Result<ReadBlock, Error> {
	if nodes.len() != scheme.width() {
		return Err(Error::Message(format!(
			"{} nodes for a stripe of {} shards",
			nodes.len(),
			scheme.width()
		)));
	}
	let k = scheme.data_shards();
	let mut answers: Vec<Option<(u64, Bytes)>> = vec![None; scheme.width()];

	let fetch = |range: std::ops::Range<usize>| {
		join_all(range.map(|idx| async move {
			let r = transport
				.get_shard(nodes[idx], hash, scheme.id(), idx as u8)
				.await;
			(idx, r.ok().flatten())
		}))
	};

	// The data shards first: with all of them there is nothing to decode
	for (idx, a) in fetch(0..k).await {
		answers[idx] = a;
	}
	if let Some(block) = try_assemble(scheme, &answers, &hash, false) {
		return Ok(block);
	}
	// Otherwise everything else which can answer
	for (idx, a) in fetch(k..scheme.width()).await {
		answers[idx] = a;
	}
	let rebuilt = true;
	if let Some(block) = try_assemble(scheme, &answers, &hash, rebuilt) {
		return Ok(block);
	}
	// The shards which answered do not make this block, though each looked
	// fine alone: one of them is wrong. Leave each out in turn.
	for suspect in 0..scheme.width() {
		if answers[suspect].is_none() {
			continue;
		}
		let mut without = answers.clone();
		without[suspect] = None;
		if let Some(mut block) = try_assemble(scheme, &without, &hash, rebuilt) {
			block.suspect.push(suspect);
			return Ok(block);
		}
	}
	let have = answers.iter().filter(|a| a.is_some()).count();
	Err(Error::Message(format!(
		"cannot read the block: {} of {} shards answered, {} needed, and they do not make the block",
		have,
		scheme.width(),
		k
	)))
}

/// Try to make the block from the shards in hand. The length which most
/// shards state is taken as the block's.
fn try_assemble(
	scheme: Scheme,
	answers: &[Option<(u64, Bytes)>],
	hash: &Hash,
	rebuilt: bool,
) -> Option<ReadBlock> {
	let mut lengths: Vec<u64> = answers.iter().flatten().map(|(l, _)| *l).collect();
	lengths.sort_unstable();
	let original_len = lengths
		.iter()
		.copied()
		.max_by_key(|l| lengths.iter().filter(|x| *x == l).count())?;
	let present: Vec<(usize, &[u8])> = answers
		.iter()
		.enumerate()
		.filter_map(|(i, a)| match a {
			Some((l, p)) if *l == original_len => Some((i, &p[..])),
			_ => None,
		})
		.collect();
	match scheme.reconstruct(original_len as usize, &present, hash) {
		Ok(stored) => {
			let all_data = (0..scheme.data_shards()).all(|i| present.iter().any(|(j, _)| *j == i));
			let data = crate::ec::open_stored(&stored, hash)?;
			Some(ReadBlock {
				data,
				stored,
				rebuilt: rebuilt && !all_data,
				suspect: vec![],
			})
		}
		Err(EcError::NotEnoughShards { .. }) | Err(EcError::WrongBlock) | Err(_) => None,
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::ec_shards::{ShardRead, ShardStore};
	use crate::rc::ShardRc;
	use garage_db as db;
	use std::collections::HashSet;
	use std::sync::{Arc, Mutex};

	struct Cluster {
		_dir: mktemp::Temp,
		_db: db::Db,
		nodes: Vec<Uuid>,
		stores: Vec<Arc<ShardStore>>,
		down: Mutex<HashSet<Uuid>>,
	}

	impl Cluster {
		fn new(n: usize) -> Self {
			let dir = mktemp::Temp::new_dir().unwrap();
			let db = db::open_db(
				&dir.as_path().join("db.lmdb"),
				db::Engine::Lmdb,
				&db::OpenOpt::default(),
			)
			.unwrap();
			let mut nodes = vec![];
			let mut stores = vec![];
			for i in 0..n {
				let counters = ShardRc::new(db.open_tree(format!("rc{}", i)).unwrap());
				stores.push(Arc::new(ShardStore::new(
					dir.as_path().join(format!("node{}", i)),
					counters,
				)));
				nodes.push(Uuid::from([i as u8 + 1; 32]));
			}
			Cluster {
				_dir: dir,
				_db: db,
				nodes,
				stores,
				down: Mutex::new(HashSet::new()),
			}
		}

		fn index_of(&self, node: Uuid) -> usize {
			self.nodes.iter().position(|n| *n == node).unwrap()
		}

		fn set_down(&self, idx: &[usize]) {
			*self.down.lock().unwrap() = idx.iter().map(|i| self.nodes[*i]).collect();
		}
	}

	impl ShardTransport for Cluster {
		async fn put_shard(
			&self,
			node: Uuid,
			hash: Hash,
			scheme_id: u16,
			idx: u8,
			original_len: u64,
			payload: Bytes,
		) -> Result<(), Error> {
			if self.down.lock().unwrap().contains(&node) {
				return Err(Error::Message("node is down".into()));
			}
			self.stores[self.index_of(node)]
				.put(&hash, scheme_id, idx, original_len, &payload)
				.map_err(|e| Error::Message(e.to_string()))
		}

		async fn get_shard(
			&self,
			node: Uuid,
			hash: Hash,
			scheme_id: u16,
			idx: u8,
		) -> Result<Option<(u64, Bytes)>, Error> {
			if self.down.lock().unwrap().contains(&node) {
				return Err(Error::Message("node is down".into()));
			}
			match self.stores[self.index_of(node)]
				.get(&hash, scheme_id, idx)
				.map_err(|e| Error::Message(e.to_string()))?
			{
				ShardRead::Found { header, payload } => {
					Ok(Some((header.original_len, Bytes::from(payload))))
				}
				ShardRead::Missing => Ok(None),
			}
		}
	}

	fn block(len: usize) -> (Vec<u8>, Hash) {
		let data: Vec<u8> = (0..len).map(|i| (i * 31 + i / 7) as u8).collect();
		let hash = blake2sum(&data);
		(data, hash)
	}

	fn scheme() -> Scheme {
		Scheme::new(4, 2).unwrap()
	}

	#[tokio::test]
	async fn a_block_written_to_all_nodes_reads_back_without_decoding() {
		let c = Cluster::new(6);
		let (data, hash) = block(100_003);
		let out = put_block(&c, &c.nodes, scheme(), hash, &data, 0)
			.await
			.unwrap();
		assert_eq!(
			out,
			PutOutcome {
				durable: 6,
				missing: vec![]
			}
		);
		let read = get_block(&c, &c.nodes, scheme(), hash).await.unwrap();
		assert_eq!(read.data, data);
		assert!(!read.rebuilt, "all data shards were there");
		assert!(read.suspect.is_empty());
	}

	#[tokio::test]
	async fn a_write_is_not_acknowledged_while_a_shard_is_missing() {
		let c = Cluster::new(6);
		let (data, hash) = block(50_000);
		c.set_down(&[3]);
		let err = put_block(&c, &c.nodes, scheme(), hash, &data, 0)
			.await
			.unwrap_err();
		assert!(err.to_string().contains("5 of 6"), "{}", err);
	}

	#[tokio::test]
	async fn the_degraded_acknowledgement_names_what_is_missing() {
		let c = Cluster::new(6);
		let (data, hash) = block(50_000);
		c.set_down(&[3]);
		let out = put_block(&c, &c.nodes, scheme(), hash, &data, 1)
			.await
			.unwrap();
		assert_eq!(
			out,
			PutOutcome {
				durable: 5,
				missing: vec![3]
			}
		);
		// two down is more than was tolerated
		c.set_down(&[3, 4]);
		assert!(put_block(&c, &c.nodes, scheme(), hash, &data, 1)
			.await
			.is_err());
		// a tolerance as large as the parity would promise nothing
		assert!(put_block(&c, &c.nodes, scheme(), hash, &data, 2)
			.await
			.is_err());
	}

	#[tokio::test]
	async fn a_read_survives_the_loss_of_m_nodes_and_not_of_more() {
		let c = Cluster::new(6);
		let (data, hash) = block(77_777);
		put_block(&c, &c.nodes, scheme(), hash, &data, 0)
			.await
			.unwrap();
		for down in [[0usize, 1], [2, 5], [4, 5], [0, 3]] {
			c.set_down(&down);
			let read = get_block(&c, &c.nodes, scheme(), hash).await.unwrap();
			assert_eq!(read.data, data, "nodes {:?} down", down);
		}
		c.set_down(&[0, 1]);
		assert!(
			get_block(&c, &c.nodes, scheme(), hash)
				.await
				.unwrap()
				.rebuilt
		);
		c.set_down(&[0, 1, 2]);
		assert!(get_block(&c, &c.nodes, scheme(), hash).await.is_err());
	}

	#[tokio::test]
	async fn a_bit_flipped_in_a_shard_file_is_not_returned() {
		let c = Cluster::new(6);
		let (data, hash) = block(64_000);
		put_block(&c, &c.nodes, scheme(), hash, &data, 0)
			.await
			.unwrap();
		// flip one bit in a data shard on disk
		let dir = c._dir.as_path().join("node1");
		let file = std::fs::read_dir(&dir)
			.unwrap()
			.map(|e| e.unwrap().path())
			.find(|p| p.to_string_lossy().ends_with(".s01"))
			.unwrap();
		let mut bytes = std::fs::read(&file).unwrap();
		let n = bytes.len();
		bytes[n / 2] ^= 0x10;
		std::fs::write(&file, bytes).unwrap();

		let read = get_block(&c, &c.nodes, scheme(), hash).await.unwrap();
		assert_eq!(read.data, data, "rebuilt from the others");
		assert!(read.rebuilt);
	}

	#[tokio::test]
	async fn a_shard_of_another_block_under_this_name_is_found_and_named() {
		let c = Cluster::new(6);
		let (data, hash) = block(64_000);
		put_block(&c, &c.nodes, scheme(), hash, &data, 0)
			.await
			.unwrap();
		// node 2 returns a well formed shard (right length, right hashes of its
		// own payload) which belongs to different data
		let other: Vec<u8> = (0..63_999usize).map(|i| (i * 17 + 5) as u8).collect();
		let other_shard = scheme().encode(&other).unwrap().remove(2);
		let original_len = data.len() as u64;
		c.stores[2]
			.put(&hash, scheme().id(), 2, original_len, &other_shard)
			.unwrap();

		let read = get_block(&c, &c.nodes, scheme(), hash).await.unwrap();
		assert_eq!(read.data, data, "the hash of the whole block caught it");
		assert_eq!(read.suspect, vec![2]);
	}

	#[tokio::test]
	async fn requests_which_do_not_fit_the_stripe_are_refused() {
		let c = Cluster::new(6);
		let (data, hash) = block(1000);
		assert!(put_block(&c, &c.nodes[..5], scheme(), hash, &data, 0)
			.await
			.is_err());
		assert!(get_block(&c, &c.nodes[..5], scheme(), hash).await.is_err());
		assert!(put_block(&c, &c.nodes, scheme(), hash, &[], 0)
			.await
			.is_err());
	}
}
