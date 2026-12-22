//! The shard RPCs of the block manager: the real [`ShardTransport`], and the
//! operations a coordinator calls to write and read an erasure coded block.
//!
//! Nothing calls these yet from the S3 layer: the bucket policy and the layout
//! shape cannot be set until the admin API has the routes for them.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use garage_net::endpoint::Endpoint;
use garage_net::message::Req;
use garage_net::stream::read_stream_to_end;
use garage_net::NodeID;
use garage_rpc::*;
use garage_util::data::*;
use garage_util::error::*;

use crate::ec::Scheme;
use crate::ec_coord::{self, PutOutcome, ReadBlock, ShardTransport};
use crate::ec_shards::{ShardRpc, ShardServer};
use crate::manager::BlockManager;

/// The shard format this code writes and reads: what every node of the layout
/// must announce (`garage_rpc::system::EC_FORMAT_SUPPORTED`)
pub const EC_FORMAT_NEEDED: u8 = 1;

pub struct RpcShardTransport {
	endpoint: Arc<Endpoint<ShardRpc, ShardServer>>,
	timeout: Duration,
}

impl RpcShardTransport {
	pub fn new(endpoint: Arc<Endpoint<ShardRpc, ShardServer>>, timeout: Duration) -> Self {
		Self { endpoint, timeout }
	}
}

impl ShardTransport for RpcShardTransport {
	async fn put_shard(
		&self,
		node: Uuid,
		hash: Hash,
		scheme_id: u16,
		idx: u8,
		original_len: u64,
		payload: Bytes,
	) -> Result<(), Error> {
		let req = Req::new(ShardRpc::PutShard {
			hash,
			scheme_id,
			idx,
			original_len,
		})?
		.with_stream_from_buffer(payload);
		let target = NodeID::from(node);
		let call = self
			.endpoint
			.call_streaming(&target, req, PRIO_NORMAL | PRIO_SECONDARY);
		let resp = tokio::time::timeout(self.timeout, call)
			.await
			.map_err(|_| {
				Error::Message(format!("timeout storing shard {} on {:?}", idx, node))
			})??;
		match resp.into_msg()? {
			ShardRpc::Ok => Ok(()),
			m => Err(Error::unexpected_rpc_message(m)),
		}
	}

	async fn get_shard(
		&self,
		node: Uuid,
		hash: Hash,
		scheme_id: u16,
		idx: u8,
	) -> Result<Option<(u64, Bytes)>, Error> {
		let target = NodeID::from(node);
		let call = self.endpoint.call_streaming(
			&target,
			ShardRpc::GetShard {
				hash,
				scheme_id,
				idx,
			},
			PRIO_NORMAL,
		);
		let resp = tokio::time::timeout(self.timeout, call)
			.await
			.map_err(|_| {
				Error::Message(format!("timeout reading shard {} on {:?}", idx, node))
			})??;
		match resp.into_parts() {
			(Ok(ShardRpc::ShardData { original_len }), Some(stream)) => {
				let body = read_stream_to_end(stream).await?.into_bytes();
				Ok(Some((original_len, body)))
			}
			// the node answered that it has no good copy
			(Err(_), _) => Ok(None),
			(Ok(m), _) => Err(Error::unexpected_rpc_message(m)),
		}
	}
}

impl BlockManager {
	/// Read a block as a stream, from wherever its scheme keeps it: scheme 0
	/// is replication, as always; any other is an erasure coding scheme
	/// (`Scheme::id`).
	pub async fn rpc_get_block_streaming_scheme(
		&self,
		hash: &Hash,
		scheme_id: u16,
		order_tag: Option<garage_rpc::OrderTag>,
	) -> Result<garage_net::stream::ByteStream, Error> {
		if scheme_id == 0 {
			return self.rpc_get_block_streaming(hash, order_tag).await;
		}
		let scheme = Scheme::from_id(scheme_id)
			.map_err(|e| Error::Message(format!("unknown scheme {:04x}: {}", scheme_id, e)))?;
		let block = self.rpc_get_ec_block(*hash, scheme).await?;
		Ok(Box::pin(futures::stream::once(async move {
			Ok(Bytes::from(block.data))
		})))
	}

	fn shard_transport(&self) -> RpcShardTransport {
		RpcShardTransport::new(
			self.shard_endpoint.clone(),
			self.system.rpc_helper().rpc_timeout(),
		)
	}

	/// Write a block as shards on the slot nodes of its partition. `Ok` means
	/// every shard is durable, except that when the operator has set
	/// `ec_degraded_ack`, one shard fewer than the parity shards may be
	/// missing (the block then still survives the loss of one more node).
	/// A write acknowledged that way is counted in `block.ec_degraded_writes`
	/// and the missing shards are rebuilt by the repair worker.
	///
	/// Refused unless every node of the layout announces erasure coding.
	pub async fn rpc_put_ec_block(
		&self,
		hash: Hash,
		data: &[u8],
		scheme: Scheme,
		prevent_compression: bool,
		compression_override: Option<Option<i32>>,
	) -> Result<PutOutcome, Error> {
		// the shards are cut from the compressed form when that is smaller:
		// the same choice as for a replicated block
		let level = match compression_override {
			Some(lvl) => lvl,
			None => self.compression_level,
		}
		.filter(|_| !prevent_compression);
		let stored = {
			let data = data.to_vec();
			tokio::task::spawn_blocking(move || crate::ec::store_form(&data, level))
				.await
				.map_err(|e| Error::Message(e.to_string()))?
		};
		let data = &stored[..];
		let tolerated_missing = if self.ec_degraded_ack {
			scheme.parity_shards().saturating_sub(1)
		} else {
			0
		};
		if let Err(nodes) = self.system.check_ec_capability(EC_FORMAT_NEEDED) {
			return Err(Error::Message(format!(
				"erasure coding is not available: {} node(s) of the cluster do not announce it",
				nodes.len()
			)));
		}
		let nodes = {
			let layout = self.system.layout_manager.layout();
			let current = layout.current()?;
			match current.ec_nodes_of(&hash) {
				Some(n)
					if current.ec_data_shards as usize == scheme.data_shards()
						&& current.ec_parity_shards as usize == scheme.parity_shards() =>
				{
					n
				}
				_ => {
					return Err(Error::Message(
						"the cluster layout has no shard slots of this shape".into(),
					))
				}
			}
		};
		let outcome = ec_coord::put_block(
			&self.shard_transport(),
			&nodes,
			scheme,
			hash,
			data,
			tolerated_missing,
		)
		.await?;
		if !outcome.missing.is_empty() {
			self.metrics.ec_degraded_writes.add(1, &[]);
			warn!(
				"Block {:?} acknowledged with {} shard(s) missing ({:?}): under-protected until repaired",
				hash,
				outcome.missing.len(),
				outcome.missing
			);
		}
		Ok(outcome)
	}

	/// Read an erasure coded block: from the slot nodes of the newest layout
	/// version which has slots, then of older ones (shards may not have moved
	/// yet after a layout change)
	pub async fn rpc_get_ec_block(&self, hash: Hash, scheme: Scheme) -> Result<ReadBlock, Error> {
		let candidates: Vec<Vec<Uuid>> = {
			let layout = self.system.layout_manager.layout();
			layout
				.versions()?
				.iter()
				.rev()
				.filter_map(|v| v.ec_nodes_of(&hash))
				.collect()
		};
		let mut last_err = Error::Message("the layout has no shard slots".into());
		for nodes in candidates {
			match ec_coord::get_block(&self.shard_transport(), &nodes, scheme, hash).await {
				Ok(block) => return Ok(block),
				Err(e) => last_err = e,
			}
		}
		Err(last_err)
	}
}

/// Rebuilds the shards which this node should hold and does not, from the
/// other shards of their blocks: after a node was away, lost a disk, or had a
/// damaged file set aside. It uses the same read as a client (any `k` shards,
/// whole-block check), re-encodes, and stores the shard it needs.
pub struct ShardRepairWorker {
	manager: Arc<BlockManager>,
	cursor: Option<crate::rc::ShardKey>,
	repaired: usize,
	failed: usize,
	failed_in_pass: u64,
	next_pass: Option<tokio::time::Instant>,
}

const REPAIR_BATCH: usize = 64;

impl ShardRepairWorker {
	pub fn new(manager: Arc<BlockManager>) -> Self {
		Self {
			manager,
			cursor: None,
			repaired: 0,
			failed: 0,
			failed_in_pass: 0,
			next_pass: None,
		}
	}

	async fn rebuild(&self, key: &crate::rc::ShardKey) -> Result<(), Error> {
		let scheme = Scheme::from_id(key.scheme_id).map_err(|e| Error::Message(e.to_string()))?;
		let block = self.manager.rpc_get_ec_block(key.hash, scheme).await?;
		let shards = scheme
			.encode(&block.stored)
			.map_err(|e| Error::Message(e.to_string()))?;
		let payload = shards
			.get(key.idx as usize)
			.ok_or_else(|| Error::Message("shard index out of range".into()))?;
		let store = self.manager.shards.clone();
		let (hash, scheme_id, idx, len) = (key.hash, key.scheme_id, key.idx, block.stored.len());
		let payload = payload.clone();
		tokio::task::spawn_blocking(move || store.put(&hash, scheme_id, idx, len as u64, &payload))
			.await
			.map_err(|e| Error::Message(e.to_string()))?
			.map_err(|e| Error::Message(e.to_string()))
	}
}

#[async_trait::async_trait]
impl garage_util::background::Worker for ShardRepairWorker {
	fn name(&self) -> String {
		"Erasure coded shard repair".into()
	}

	fn status(&self) -> garage_util::background::WorkerStatus {
		garage_util::background::WorkerStatus {
			freeform: vec![format!(
				"{} shards rebuilt, {} could not be",
				self.repaired, self.failed
			)],
			..Default::default()
		}
	}

	async fn work(
		&mut self,
		_must_exit: &mut tokio::sync::watch::Receiver<bool>,
	) -> Result<garage_util::background::WorkerState, Error> {
		use garage_util::background::WorkerState;
		if let Some(at) = self.next_pass {
			if tokio::time::Instant::now() < at {
				return Ok(WorkerState::Idle);
			}
			self.next_pass = None;
		}
		let store = self.manager.shards.clone();
		let cursor = self.cursor;
		let (next, missing) =
			tokio::task::spawn_blocking(move || store.missing_step(cursor, REPAIR_BATCH))
				.await
				.map_err(|e| Error::Message(e.to_string()))?
				.map_err(|e| Error::Message(e.to_string()))?;
		for key in &missing {
			match self.rebuild(key).await {
				Ok(()) => {
					self.repaired += 1;
					self.manager.metrics.ec_shards_rebuilt.add(1, &[]);
				}
				Err(e) => {
					// not enough shards reachable now (a node is still away):
					// the next pass tries again
					self.failed += 1;
					self.failed_in_pass += 1;
					warn!(
						"Could not rebuild shard {} of block {:?}: {}",
						key.idx, key.hash, e
					);
				}
			}
		}
		self.cursor = next;
		if next.is_none() {
			// the gauge: what this pass could not give back
			self.manager
				.ec_shards_missing
				.store(self.failed_in_pass, std::sync::atomic::Ordering::Relaxed);
			self.failed_in_pass = 0;
			self.next_pass = Some(tokio::time::Instant::now() + crate::ec_shards::worker_pause());
			return Ok(WorkerState::Idle);
		}
		Ok(WorkerState::Busy)
	}

	async fn wait_for_work(&mut self) -> garage_util::background::WorkerState {
		match self.next_pass {
			Some(at) => tokio::time::sleep_until(at).await,
			None => {
				tokio::time::sleep(crate::ec_shards::worker_pause().min(Duration::from_secs(60)))
					.await;
			}
		}
		garage_util::background::WorkerState::Busy
	}
}

/// Moves shards to their new owner after a layout change: a node which holds
/// a shard whose slot now belongs to another node sends it there (the reply
/// comes only once it is durable), then lets its own counter lapse, so that
/// the collection deletes the file. A shard is never dropped before its new
/// owner has it.
pub struct ShardHandoffWorker {
	manager: Arc<BlockManager>,
	cursor: Option<crate::rc::ShardKey>,
	moved: usize,
	next_pass: Option<tokio::time::Instant>,
}

impl ShardHandoffWorker {
	pub fn new(manager: Arc<BlockManager>) -> Self {
		Self {
			manager,
			cursor: None,
			moved: 0,
			next_pass: None,
		}
	}

	/// Whether `idx` of `hash` is still this node's in some version of the
	/// layout (while an older version is live, its owner keeps its shard)
	fn still_mine(&self, key: &crate::rc::ShardKey) -> bool {
		let me = self.manager.system.id;
		match self.manager.system.layout_manager.layout().versions() {
			Ok(versions) => versions.iter().any(|v| {
				v.ec_nodes_of(&key.hash)
					.is_some_and(|n| n.get(key.idx as usize) == Some(&me))
			}),
			// no layout to judge by: keep everything
			Err(_) => true,
		}
	}

	async fn hand_over(&self, key: &crate::rc::ShardKey) -> Result<(), Error> {
		let owner = {
			let layout = self.manager.system.layout_manager.layout();
			layout
				.current()?
				.ec_nodes_of(&key.hash)
				.and_then(|n| n.get(key.idx as usize).copied())
				.ok_or_else(|| Error::Message("no owner for this shard".into()))?
		};
		let store = self.manager.shards.clone();
		let (hash, scheme_id, idx) = (key.hash, key.scheme_id, key.idx);
		let read = tokio::task::spawn_blocking(move || store.get(&hash, scheme_id, idx))
			.await
			.map_err(|e| Error::Message(e.to_string()))?
			.map_err(|e| Error::Message(e.to_string()))?;
		let (header, payload) = match read {
			crate::ec_shards::ShardRead::Found { header, payload } => (header, payload),
			// gone or damaged meanwhile: the scrub and repair deal with it
			crate::ec_shards::ShardRead::Missing => return Ok(()),
		};
		self.manager
			.shard_transport()
			.put_shard(
				owner,
				key.hash,
				key.scheme_id,
				key.idx,
				header.original_len,
				Bytes::from(payload),
			)
			.await?;
		// durable at the new owner: only now may this node let go
		let store = self.manager.shards.clone();
		let key = *key;
		tokio::task::spawn_blocking(move || store.counters.release(&key))
			.await
			.map_err(|e| Error::Message(e.to_string()))?
			.map_err(|e| Error::Message(e.to_string()))?;
		Ok(())
	}
}

#[async_trait::async_trait]
impl garage_util::background::Worker for ShardHandoffWorker {
	fn name(&self) -> String {
		"Erasure coded shard handoff".into()
	}

	fn status(&self) -> garage_util::background::WorkerStatus {
		garage_util::background::WorkerStatus {
			freeform: vec![format!("{} shards handed to a new owner", self.moved)],
			..Default::default()
		}
	}

	async fn work(
		&mut self,
		_must_exit: &mut tokio::sync::watch::Receiver<bool>,
	) -> Result<garage_util::background::WorkerState, Error> {
		use garage_util::background::WorkerState;
		if let Some(at) = self.next_pass {
			if tokio::time::Instant::now() < at {
				return Ok(WorkerState::Idle);
			}
			self.next_pass = None;
		}
		let store = self.manager.shards.clone();
		let cursor = self.cursor;
		// the layout cannot be borrowed into the blocking task: ask it first
		let strays = {
			let me = self.manager.system.id;
			let versions: Vec<_> = match self.manager.system.layout_manager.layout().versions() {
				Ok(v) => v.to_vec(),
				Err(_) => return Ok(WorkerState::Idle),
			};
			tokio::task::spawn_blocking(move || {
				store.stray_step(cursor, REPAIR_BATCH, |key| {
					versions.iter().any(|v| {
						v.ec_nodes_of(&key.hash)
							.is_some_and(|n| n.get(key.idx as usize) == Some(&me))
					})
				})
			})
			.await
			.map_err(|e| Error::Message(e.to_string()))?
			.map_err(|e| Error::Message(e.to_string()))?
		};
		let (next, strays) = strays;
		for key in &strays {
			// re-check against the layout as it is now
			if self.still_mine(key) {
				continue;
			}
			match self.hand_over(key).await {
				Ok(()) => self.moved += 1,
				Err(e) => warn!(
					"Could not hand shard {} of block {:?} to its new owner: {}",
					key.idx, key.hash, e
				),
			}
		}
		self.cursor = next;
		if next.is_none() {
			self.next_pass = Some(tokio::time::Instant::now() + crate::ec_shards::worker_pause());
			return Ok(WorkerState::Idle);
		}
		Ok(WorkerState::Busy)
	}

	async fn wait_for_work(&mut self) -> garage_util::background::WorkerState {
		match self.next_pass {
			Some(at) => tokio::time::sleep_until(at).await,
			None => {
				tokio::time::sleep(crate::ec_shards::worker_pause().min(Duration::from_secs(60)))
					.await;
			}
		}
		garage_util::background::WorkerState::Busy
	}
}
