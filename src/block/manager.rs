#[cfg(feature = "acid-wal")]
use std::collections::HashMap;
use std::collections::HashSet;
use std::convert::TryInto;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use bytes::Bytes;
use rand::prelude::*;
use serde::{Deserialize, Serialize};

use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, Mutex, MutexGuard, Semaphore};

use opentelemetry::{
	trace::{FutureExt as OtelFutureExt, TraceContextExt, Tracer},
	Context,
};

use garage_net::stream::{read_stream_to_end, stream_asyncread, ByteStream};

use garage_db as db;

use garage_util::background::{vars, BackgroundRunner};
use garage_util::config::Config;
use garage_util::data::*;
use garage_util::error::*;
use garage_util::metrics::RecordDuration;
use garage_util::persister::{Persister, PersisterShared};
use garage_util::time::msec_to_rfc3339;

use garage_rpc::rpc_helper::OrderTag;
use garage_rpc::system::System;
use garage_rpc::*;

use crate::block::*;
use crate::layout::*;
use crate::metrics::*;
use crate::rc::*;
use crate::repair::*;
use crate::resync::*;

/// Size under which data will be stored inlined in database instead of as files
pub const INLINE_THRESHOLD: usize = 3072;

// The delay between the moment when the reference counter
// drops to zero, and the moment where we allow ourselves
// to delete the block locally.
pub(crate) const BLOCK_GC_DELAY: Duration = Duration::from_secs(600);

const BLOCK_READ_SEMAPHORE_TIMEOUT: Duration = Duration::from_secs(15);

/// RPC messages used to share blocks of data between nodes
#[derive(Debug, Serialize, Deserialize)]
pub enum BlockRpc {
	Ok,
	/// Message to ask for a block of data, by hash
	GetBlock(Hash, Option<OrderTag>),
	/// Message to send a block of data, either because requested, of for first delivery of new
	/// block
	PutBlock {
		hash: Hash,
		header: DataBlockHeader,
	},
	/// Ask other node if they should have this block, but don't actually have it
	NeedBlockQuery(Hash),
	/// Response : whether the node do require that block
	NeedBlockReply(bool),
	/// Ask a node whether it has the data of this block
	HasBlockQuery(Hash),
	/// Response : whether the node has the data of that block
	HasBlockReply(bool),
}

impl Rpc for BlockRpc {
	type Response = Result<BlockRpc, Error>;
}

/// The block manager, handling block exchange between nodes, and block storage on local node
pub struct BlockManager {
	/// Quorum of nodes for write operations
	pub write_quorum: usize,

	/// Data layout
	pub(crate) data_layout: ArcSwap<DataLayout>,
	/// Data layout persister
	pub(crate) data_layout_persister: Persister<DataLayout>,

	data_fsync: bool,
	synced_dirs: std::sync::RwLock<HashSet<PathBuf>>,
	pub(crate) compression_level: Option<i32>,
	disable_scrub: bool,
	/// see `Config::ec_degraded_ack`
	pub(crate) ec_degraded_ack: bool,
	/// `garage repair scrub start|pause|resume|cancel` reach the shard scrub too
	pub shard_scrub: Arc<crate::ec_shards::ShardScrubControl>,
	/// shards still missing after the last repair pass (a gauge)
	pub(crate) ec_shards_missing: Arc<std::sync::atomic::AtomicU64>,

	mutation_lock: Vec<Mutex<BlockManagerLocked>>,
	read_semaphore: Semaphore,

	pub rc: BlockRc,
	pub resync: BlockResyncManager,

	pub(crate) system: Arc<System>,
	pub(crate) endpoint: Arc<Endpoint<BlockRpc, Self>>,
	/// Erasure coding shards held by this node. Served to other nodes, but
	/// nothing writes them until the write path exists (`docs/CODE_INCOMPLETE.md`).
	pub shards: Arc<crate::ec_shards::ShardStore>,
	pub(crate) shard_endpoint:
		Arc<Endpoint<crate::ec_shards::ShardRpc, crate::ec_shards::ShardServer>>,
	buffer_kb_semaphore: Arc<Semaphore>,

	pub(crate) metrics: BlockManagerMetrics,

	pub scrub_persister: PersisterShared<ScrubWorkerPersisted>,
	tx_scrub_command: ArcSwapOption<mpsc::Sender<ScrubWorkerCommand>>,

	#[cfg(feature = "acid-wal")]
	wal_state: Option<Arc<WalBlockState>>,
}

#[cfg(feature = "acid-wal")]
pub struct WalBlockState {
	pub wal: Arc<garage_wal::Wal>,
	pub inline_block_max: usize,
	pub inline_cache: std::sync::RwLock<HashMap<Hash, (u64, DataBlockHeader, Bytes)>>,
}

#[cfg(feature = "acid-wal")]
impl WalBlockState {
	pub fn new(wal: Arc<garage_wal::Wal>, inline_block_max: usize) -> Arc<Self> {
		Arc::new(Self {
			wal,
			inline_block_max,
			inline_cache: std::sync::RwLock::new(HashMap::new()),
		})
	}
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BlockResyncErrorInfo {
	pub hash: Hash,
	pub refcount: u64,
	pub error_count: u64,
	pub last_try: u64,
	pub next_try: u64,
}

// The number of different mutexes used to parallelize write access to data blocks
const MUTEX_COUNT: usize = 256;

// This custom struct contains functions that must only be ran
// when the lock is held. We ensure that it is the case by storing
// it INSIDE a Mutex.
struct BlockManagerLocked();

/// Load or compute the layout, i.e. the assignment of data blocks to the
/// different data directories, and check that these directories are there
pub(crate) fn load_data_layout(
	metadata_dir: &Path,
	config: &Config,
) -> Result<(Persister<DataLayout>, DataLayout), Error> {
	let data_layout_persister: Persister<DataLayout> = Persister::new(metadata_dir, "data_layout");
	let mut data_layout = match data_layout_persister.load() {
		Ok(layout) => layout
			.update(&config.data_dir)
			.ok_or_message("invalid data_dir config")?,
		Err(_) => {
			DataLayout::initialize(&config.data_dir).ok_or_message("invalid data_dir config")?
		}
	};
	data_layout.check_markers()?;
	data_layout_persister
		.save(&data_layout)
		.expect("cannot save data_layout");
	Ok((data_layout_persister, data_layout))
}

impl BlockManager {
	pub fn new(
		db: &db::Db,
		config: &Config,
		write_quorum: usize,
		system: Arc<System>,
	) -> Result<Arc<Self>, Error> {
		Self::new_internal(
			db,
			config,
			write_quorum,
			system,
			#[cfg(feature = "acid-wal")]
			None,
		)
	}

	#[cfg(feature = "acid-wal")]
	pub fn new_with_wal(
		db: &db::Db,
		config: &Config,
		write_quorum: usize,
		system: Arc<System>,
		wal: Option<Arc<garage_wal::Wal>>,
	) -> Result<Arc<Self>, Error> {
		let wal_state = wal.map(|w| WalBlockState::new(w, config.wal.inline_block_max));
		Self::new_internal(db, config, write_quorum, system, wal_state)
	}

	fn new_internal(
		db: &db::Db,
		config: &Config,
		write_quorum: usize,
		system: Arc<System>,
		#[cfg(feature = "acid-wal")] wal_state: Option<Arc<WalBlockState>>,
	) -> Result<Arc<Self>, Error> {
		let (data_layout_persister, data_layout) = load_data_layout(&system.metadata_dir, config)?;

		// Open metadata tables
		let rc = db
			.open_typed_tree("block_local_rc")
			.expect("Unable to open block_local_rc tree");
		let rc = BlockRc::new(rc);

		let resync = BlockResyncManager::new(db, &system)?;

		let endpoint = system
			.netapp
			.endpoint("garage_block/manager.rs/Rpc".to_string());

		let shard_endpoint = system
			.netapp
			.endpoint("garage_block/ec_shards.rs/Rpc".to_string());
		let shard_counters = ShardRc::new(
			db.open_tree("shard_local_rc")
				.expect("Unable to open shard_local_rc tree"),
		);
		let shards = Arc::new(crate::ec_shards::ShardStore::new(
			data_layout.data_dirs[0].path.join("ec-shards"),
			shard_counters,
		));

		let buffer_kb_semaphore = Arc::new(Semaphore::new(config.block_ram_buffer_max / 1024));

		let ec_shards_missing = Arc::new(std::sync::atomic::AtomicU64::new(0));
		let metrics = BlockManagerMetrics::new(
			config.compression_level,
			rc.rc_table.untyped().clone(),
			resync.idxqueue.clone(),
			buffer_kb_semaphore.clone(),
			ec_shards_missing.clone(),
		);

		let scrub_persister = PersisterShared::new(&system.metadata_dir, "scrub_info");

		let block_manager = Arc::new(Self {
			write_quorum,
			data_layout: ArcSwap::new(Arc::new(data_layout)),
			data_layout_persister,
			data_fsync: config.data_fsync,
			synced_dirs: std::sync::RwLock::new(HashSet::new()),
			disable_scrub: config.disable_scrub,
			ec_degraded_ack: config.ec_degraded_ack,
			shard_scrub: Arc::new(crate::ec_shards::ShardScrubControl::default()),
			ec_shards_missing,
			compression_level: config.compression_level,
			mutation_lock: [(); MUTEX_COUNT]
				.iter()
				.map(|_| Mutex::new(BlockManagerLocked()))
				.collect::<Vec<_>>(),

			read_semaphore: Semaphore::new(config.block_max_concurrent_reads),
			rc,
			resync,
			system,
			endpoint,
			shards,
			shard_endpoint,
			buffer_kb_semaphore,
			metrics,
			scrub_persister,
			tx_scrub_command: ArcSwapOption::new(None),
			#[cfg(feature = "acid-wal")]
			wal_state,
		});
		block_manager.endpoint.set_handler(block_manager.clone());
		block_manager
			.shard_endpoint
			.set_handler(crate::ec_shards::ShardServer::new(
				block_manager.shards.clone(),
			));
		block_manager.scrub_persister.set_with(|_| ()).unwrap();

		Ok(block_manager)
	}

	/// Shards this node should hold and could not rebuild at its last repair
	/// pass (see the metric `block.ec_shards_missing`)
	pub fn ec_shards_missing_now(&self) -> u64 {
		self.ec_shards_missing
			.load(std::sync::atomic::Ordering::Relaxed)
	}

	pub fn spawn_workers(self: &Arc<Self>, bg: &BackgroundRunner) {
		// Spawn deferred queue worker
		let (tx_deferred, rx_deferred) = tokio::sync::mpsc::unbounded_channel();
		self.resync.tx_deferred.store(Some(Arc::new(tx_deferred)));
		bg.spawn_worker(DeferredWorker::new(self.clone(), rx_deferred));

		// Spawn a bunch of resync workers
		for index in 0..MAX_RESYNC_WORKERS {
			let worker = ResyncWorker::new(index, self.clone());
			bg.spawn_worker(worker);
		}

		bg.spawn_worker(crate::ec_shards::ShardGcWorker::new(self.shards.clone()));
		bg.spawn_worker(crate::ec_shards::ShardScrubWorker::new(
			self.shards.clone(),
			self.shard_scrub.clone(),
		));
		bg.spawn_worker(crate::ec_rpc::ShardRepairWorker::new(self.clone()));
		bg.spawn_worker(crate::ec_rpc::ShardHandoffWorker::new(self.clone()));

		// Spawn scrub worker
		if !self.disable_scrub {
			let (scrub_tx, scrub_rx) = mpsc::channel(1);
			self.tx_scrub_command.store(Some(Arc::new(scrub_tx)));
			bg.spawn_worker(ScrubWorker::new(
				self.clone(),
				scrub_rx,
				self.scrub_persister.clone(),
			));
		}
	}

	pub fn register_bg_vars(&self, vars: &mut vars::BgVars) {
		self.resync.register_bg_vars(vars);

		if !self.disable_scrub {
			vars.register_rw(
				&self.scrub_persister,
				"scrub-tranquility",
				|p| p.get_with(|x| x.tranquility),
				|p, tranquility| p.set_with(|x| x.tranquility = tranquility),
			);
			vars.register_ro(&self.scrub_persister, "scrub-last-completed", |p| {
				p.get_with(|x| {
					if x.time_last_complete_scrub == 0 {
						"never".to_string()
					} else {
						msec_to_rfc3339(x.time_last_complete_scrub)
					}
				})
			});
			vars.register_ro(&self.scrub_persister, "scrub-next-run", |p| {
				p.get_with(|x| msec_to_rfc3339(x.time_next_run_scrub))
			});
			vars.register_ro(&self.scrub_persister, "scrub-corruptions_detected", |p| {
				p.get_with(|x| x.corruptions_detected)
			});
		}
	}

	/// Initialization: set how block references are recalculated
	/// for repair operations
	pub fn set_recalc_rc(&self, recalc: Vec<CalculateRefcount>) {
		self.rc.recalc_rc.store(Some(Arc::new(recalc)));
	}

	/// Ask nodes that might have a (possibly compressed) block for it
	/// Return it as a stream with a header
	async fn rpc_get_raw_block_streaming(
		&self,
		hash: &Hash,
		priority: RequestPriority,
		order_tag: Option<OrderTag>,
	) -> Result<DataBlockStream, Error> {
		self.rpc_get_raw_block_internal(
			hash,
			priority,
			order_tag,
			|stream| async move { Ok(stream) },
		)
		.await
	}

	/// Ask nodes that might have a (possibly compressed) block for it
	/// Return its entire body
	pub(crate) async fn rpc_get_raw_block(
		&self,
		hash: &Hash,
		priority: RequestPriority,
		order_tag: Option<OrderTag>,
	) -> Result<DataBlock, Error> {
		self.rpc_get_raw_block_internal(hash, priority, order_tag, |block_stream| async move {
			let (header, stream) = block_stream.into_parts();
			read_stream_to_end(stream)
				.await
				.err_context("error in block data stream")
				.map(|data| DataBlock::from_parts(header, data.into_bytes()))
		})
		.await
	}

	async fn rpc_get_raw_block_internal<F, Fut, T>(
		&self,
		hash: &Hash,
		priority: RequestPriority,
		order_tag: Option<OrderTag>,
		f: F,
	) -> Result<T, Error>
	where
		F: Fn(DataBlockStream) -> Fut,
		Fut: futures::Future<Output = Result<T, Error>>,
	{
		let who = self
			.system
			.rpc_helper()
			.block_read_nodes_of(hash, self.system.rpc_helper())?;

		for node in who.iter() {
			let node_id = NodeID::from(*node);
			let rpc = self.endpoint.call_streaming(
				&node_id,
				BlockRpc::GetBlock(*hash, order_tag),
				priority,
			);
			tokio::select! {
				res = rpc => {
					let res = match res {
						Ok(res) => res,
						Err(e) => {
							debug!("Get block {:?}: node {:?} could not be contacted: {}", hash, node, e);
							continue;
						}
					};
					let block_stream = match res.into_parts() {
						(Ok(BlockRpc::PutBlock { hash: _, header }), Some(stream)) => DataBlockStream::from_parts(header, stream),
						(Ok(_), _) => {
							debug!("Get block {:?}: node {:?} returned a malformed response", hash, node);
							continue;
						}
						(Err(e), _) => {
							debug!("Get block {:?}: node {:?} returned error: {}", hash, node, e);
							continue;
						}
					};
					match f(block_stream).await {
						Ok(ret) => return Ok(ret),
						Err(e) => {
							debug!("Get block {:?}: error reading stream from node {:?}: {}", hash, node, e);
						}
					}
				}
				// TODO: sleep less long (fail early), initiate a second request earlier
				// if the first one doesn't succeed rapidly
				// TODO: keep first request running when initiating a new one and take the
				// one that finishes earlier
				_ = tokio::time::sleep(self.system.rpc_helper().rpc_timeout()) => {
					debug!("Get block {:?}: node {:?} didn't return block in time, trying next.", hash, node);
				}
			};
		}

		let err = Error::MissingBlock(*hash);
		debug!("{}", err);
		Err(err)
	}

	/// Returns the set of nodes that should store a copy of a given block.
	/// These are the nodes assigned to the block's hash in the current
	/// layout version only: since blocks are immutable, we don't need to
	/// do complex logic when several layout versions are active at once,
	/// just move them directly to the new nodes.
	pub(crate) fn storage_nodes_of(&self, hash: &Hash) -> Result<Vec<Uuid>, Error> {
		let cluster_layout = self.system.cluster_layout();
		Ok(cluster_layout.current()?.nodes_of(hash).collect())
	}

	// ---- Public interface ----

	/// Whether every node that should store this block confirms that it has it
	pub async fn rpc_all_have_block(&self, hash: Hash) -> Result<bool, Error> {
		let who = self.storage_nodes_of(&hash)?;
		let replies = self
			.system
			.rpc_helper()
			.call_many(
				&self.endpoint,
				&who,
				BlockRpc::HasBlockQuery(hash),
				RequestStrategy::with_priority(PRIO_NORMAL),
			)
			.await?;
		Ok(!who.is_empty()
			&& replies
				.into_iter()
				.all(|(_, reply)| matches!(reply, Ok(BlockRpc::HasBlockReply(true)))))
	}

	/// Ask nodes that might have a block for it, return it as a stream
	pub async fn rpc_get_block_streaming(
		&self,
		hash: &Hash,
		order_tag: Option<OrderTag>,
	) -> Result<ByteStream, Error> {
		let block_stream = self
			.rpc_get_raw_block_streaming(hash, PRIO_NORMAL | PRIO_SECONDARY, order_tag)
			.await?;
		let (header, stream) = block_stream.into_parts();
		match header {
			DataBlockHeader::Plain => Ok(stream),
			DataBlockHeader::Compressed => {
				// Too many things, I hate it.
				let reader = stream_asyncread(stream);
				let reader = BufReader::new(reader);
				let reader = async_compression::tokio::bufread::ZstdDecoder::new(reader);
				Ok(Box::pin(tokio_util::io::ReaderStream::new(reader)))
			}
		}
	}

	/// Send block to nodes that should have it
	pub async fn rpc_put_block(
		&self,
		hash: Hash,
		data: Bytes,
		prevent_compression: bool,
		compression_override: Option<Option<i32>>,
		order_tag: Option<OrderTag>,
	) -> Result<(), Error> {
		let who = self.storage_nodes_of(&hash)?;

		let effective_level = match compression_override {
			Some(lvl) => lvl,
			None => self.compression_level,
		};
		let compression_level = effective_level.filter(|_| !prevent_compression);
		let (header, bytes) = DataBlock::from_buffer(data, compression_level)
			.await
			.into_parts();

		let permit = self
			.buffer_kb_semaphore
			.clone()
			.acquire_many_owned((bytes.len() / 1024).try_into().unwrap())
			.await
			.ok_or_message("could not reserve space for buffer of data to send to remote nodes")?;

		let put_block_rpc =
			Req::new(BlockRpc::PutBlock { hash, header })?.with_stream_from_buffer(bytes);
		let put_block_rpc = if let Some(tag) = order_tag {
			put_block_rpc.with_order_tag(tag)
		} else {
			put_block_rpc
		};

		self.system
			.rpc_helper()
			.try_write_many_sets(
				&self.endpoint,
				&[who],
				put_block_rpc,
				RequestStrategy::with_priority(PRIO_NORMAL | PRIO_SECONDARY)
					.with_drop_on_completion(permit)
					.with_quorum(self.write_quorum),
			)
			.await?;

		Ok(())
	}

	/// Get number of items in the refcount table
	pub fn rc_approximate_len(&self) -> Result<usize, Error> {
		Ok(self.rc.rc_table.approximate_len()?)
	}

	/// Send command to start/stop/manager scrub worker
	pub async fn send_scrub_command(&self, cmd: ScrubWorkerCommand) -> Result<(), Error> {
		let tx = self.tx_scrub_command.load();
		let tx = tx.as_ref().ok_or_message("scrub worker is not running")?;
		tx.send(cmd).await.ok_or_message("send error")?;
		Ok(())
	}

	/// Get the reference count of a block
	pub fn get_block_rc(&self, hash: &Hash) -> Result<u64, Error> {
		Ok(self.rc.get_block_rc(hash)?.as_u64())
	}

	/// List all resync errors
	pub fn list_resync_errors(&self) -> Result<Vec<BlockResyncErrorInfo>, Error> {
		let mut blocks = Vec::with_capacity(self.resync.errored());
		for ent in self.resync.idxqueue.lock().unwrap().iter()? {
			let (hash, ResyncEntry { when, errors }) = ent?;
			if errors == 0 {
				continue;
			}
			blocks.push(BlockResyncErrorInfo {
				hash,
				refcount: 0,
				error_count: errors,
				last_try: when - retry_delay_ms(errors - 1),
				next_try: when,
			});
		}
		for block in blocks.iter_mut() {
			block.refcount = self.get_block_rc(&block.hash)?;
		}
		Ok(blocks)
	}

	//// ----- Managing the reference counter ----

	/// Increment the number of time a block is used, putting it to resynchronization if it is
	/// required, but not known
	pub fn block_incref(
		self: &Arc<Self>,
		tx: &mut db::Transaction,
		hash: Hash,
	) -> db::TxOpResult<()> {
		if self.rc.block_incref(tx, &hash)? {
			// When the reference counter is incremented, there is
			// normally a node that is responsible for sending us the
			// data of the block. However that operation may fail,
			// so in all cases we add the block here to the todo list
			// to check later that it arrived correctly, and if not
			// we will fecth it from someone.
			self.resync.put_to_resync_after_commit(
				tx,
				hash,
				2 * self.system.rpc_helper().rpc_timeout(),
			);
		}
		Ok(())
	}

	/// Decrement the number of time a block is used
	pub fn block_decref(
		self: &Arc<Self>,
		tx: &mut db::Transaction,
		hash: Hash,
	) -> db::TxOpResult<()> {
		if self.rc.block_decref(tx, &hash)? {
			// When the RC is decremented, it might drop to zero,
			// indicating that we don't need the block.
			// There is a delay before we garbage collect it;
			// make sure that it is handled in the resync loop
			// after that delay has passed.
			self.resync.put_to_resync_after_commit(
				tx,
				hash,
				BLOCK_GC_DELAY + Duration::from_secs(10),
			);
		}
		Ok(())
	}

	// ---- Reading and writing blocks locally ----

	async fn handle_put_block(
		&self,
		hash: Hash,
		header: DataBlockHeader,
		stream: Option<ByteStream>,
	) -> Result<(), Error> {
		let stream = stream.ok_or_message("missing stream")?;
		let bytes = read_stream_to_end(stream).await?.into_bytes();
		let data = DataBlock::from_parts(header, bytes);
		self.write_block(&hash, &data).await
	}

	/// Write a block to disk
	pub(crate) async fn write_block(&self, hash: &Hash, data: &DataBlock) -> Result<(), Error> {
		let tracer = opentelemetry::global::tracer("garage");

		self.lock_mutate(hash)
			.await
			.write_block(hash, data, self)
			.record_duration(&self.metrics.block_write_duration, &[])
			.with_context(Context::current_with_span(
				tracer.start("BlockManagerLocked::write_block"),
			))
			.await?;

		Ok(())
	}

	async fn handle_get_block(&self, hash: &Hash, order_tag: Option<OrderTag>) -> Resp<BlockRpc> {
		let block = match self.read_block(hash).await {
			Ok(data) => data,
			Err(e) => return Resp::new(Err(e)),
		};

		let (header, data) = block.into_parts();

		let resp = Resp::new(Ok(BlockRpc::PutBlock {
			hash: *hash,
			header,
		}))
		.with_stream_from_buffer(data);

		if let Some(order_tag) = order_tag {
			resp.with_order_tag(order_tag)
		} else {
			resp
		}
	}

	/// Read block from disk, verifying it's integrity
	pub(crate) async fn read_block(&self, hash: &Hash) -> Result<DataBlock, Error> {
		let tracer = opentelemetry::global::tracer("garage");
		async {
			#[cfg(feature = "acid-wal")]
			if let Some(ws) = &self.wal_state {
				if let Some((_, header, bytes)) = ws.inline_cache.read().unwrap().get(hash).cloned()
				{
					return Ok(DataBlock::from_parts(header, bytes));
				}
			}
			match self.find_block(hash).await {
				Some(p) => self.read_block_from(hash, &p).await,
				None => Err(Error::Message(format!(
					"block {:?} not found on node",
					hash
				))),
			}
		}
		.record_duration(&self.metrics.block_read_duration, &[])
		.with_context(Context::current_with_span(
			tracer.start("BlockManager::read_block"),
		))
		.await
	}

	pub(crate) async fn read_block_from(
		&self,
		hash: &Hash,
		block_path: &DataBlockPath,
	) -> Result<DataBlock, Error> {
		let (header, path) = block_path.as_parts_ref();

		let permit = tokio::select! {
			sem = self.read_semaphore.acquire() => sem.ok_or_message("acquire read semaphore")?,
			_ = tokio::time::sleep(BLOCK_READ_SEMAPHORE_TIMEOUT) => {
				self.metrics.block_read_semaphore_timeouts.add(1, &[]);
				debug!("read block {:?}: read_semaphore acquire timeout", hash);
				return Err(Error::Message("read block: read_semaphore acquire timeout".into()));
			}
		};

		let mut f = fs::File::open(&path).await?;
		let mut data = vec![];
		f.read_to_end(&mut data).await?;
		self.metrics.bytes_read.add(data.len() as u64, &[]);
		drop(f);

		let data = DataBlock::from_parts(header, data.into());

		if data.verify(*hash).is_err() {
			self.metrics.corruption_counter.add(1, &[]);

			warn!(
				"Block {:?} is corrupted. Renaming to .corrupted and resyncing.",
				hash
			);
			self.lock_mutate(hash)
				.await
				.move_block_to_corrupted(block_path)
				.await?;
			self.resync
				.put_to_resync_after(hash, Duration::from_millis(0))?;

			return Err(Error::CorruptData(*hash));
		}

		drop(permit);

		Ok(data)
	}

	/// Whether the block is here, be it on disk or only in the log so far
	pub(crate) async fn has_block(&self, hash: &Hash) -> bool {
		#[cfg(feature = "acid-wal")]
		if let Some(ws) = &self.wal_state {
			if ws.inline_cache.read().unwrap().contains_key(hash) {
				return true;
			}
		}
		self.find_block(hash).await.is_some()
	}

	/// Check if this node should have a block, but don't actually have it
	async fn need_block(&self, hash: &Hash) -> Result<bool, Error> {
		let rc = self.rc.get_block_rc(hash)?;
		let exists = self.has_block(hash).await;
		Ok(rc.is_nonzero() && !exists)
	}

	/// Delete block if it is not needed anymore
	pub(crate) async fn delete_if_unneeded(&self, hash: &Hash) -> Result<(), Error> {
		self.lock_mutate(hash)
			.await
			.delete_if_unneeded(hash, self)
			.await
	}

	/// Restore blocks from WAL records on startup, see [`crate::wal`]
	#[cfg(feature = "acid-wal")]
	pub fn recover_wal_blocks(&self, records: &[garage_wal::WalRecord]) -> Result<(), Error> {
		if self.wal_state.is_none() {
			return Ok(());
		}
		let mut replay = crate::wal::BlockReplay::with_layout(self.data_layout.load_full());
		for rec in records {
			replay.scan(rec);
		}
		for rec in records {
			replay.apply(rec)?;
		}
		replay.finish()
	}

	/// Flush WAL-inlined blocks with `lsn <= up_to_lsn` to disk and evict them from `inline_cache`.
	#[cfg(feature = "acid-wal")]
	pub async fn flush_wal_blocks_up_to(&self, up_to_lsn: u64) -> Result<(), Error> {
		let Some(ws) = &self.wal_state else {
			return Ok(());
		};

		let to_flush: Vec<Hash> = {
			let cache = ws.inline_cache.read().unwrap();
			cache
				.iter()
				.filter(|(_, (lsn, _, _))| *lsn <= up_to_lsn)
				.map(|(h, _)| *h)
				.collect()
		};

		for hash in to_flush {
			// Deletions and rewrites of this block wait until it is on disk
			let _lock = self.lock_mutate(&hash).await;
			let Some((lsn, header, bytes)) = ws.inline_cache.read().unwrap().get(&hash).cloned()
			else {
				continue;
			};
			if lsn > up_to_lsn {
				continue;
			}
			garage_failpoint::hit_async("block.flush.before_write", Some(ws.wal.dir())).await?;
			let directory = self.data_layout.load().primary_block_dir(&hash);
			let mut tgt_path = directory.clone();
			tgt_path.push(hex::encode(hash));
			if header.is_compressed() {
				tgt_path.set_extension("zst");
			}

			BlockManagerLocked::write_file_atomic_async(&directory, &tgt_path, &bytes, true, self)
				.await?;

			ws.inline_cache.write().unwrap().remove(&hash);
		}

		Ok(())
	}

	/// Find the path where a block is currently stored
	pub(crate) async fn find_block(&self, hash: &Hash) -> Option<DataBlockPath> {
		let data_layout = self.data_layout.load_full();
		let dirs = Some(data_layout.primary_block_dir(hash))
			.into_iter()
			.chain(data_layout.secondary_block_dirs(hash));
		let filename = hex::encode(hash.as_ref());

		for dir in dirs {
			let mut path = dir;
			path.push(&filename);

			if self.compression_level.is_none() {
				// If compression is disabled on node - check for the raw block
				// first and then a compressed one (as compression may have been
				// previously enabled).
				if fs::metadata(&path).await.is_ok() {
					return Some(DataBlockPath::plain(path));
				}
				path.set_extension("zst");
				if fs::metadata(&path).await.is_ok() {
					return Some(DataBlockPath::compressed(path));
				}
			} else {
				path.set_extension("zst");
				if fs::metadata(&path).await.is_ok() {
					return Some(DataBlockPath::compressed(path));
				}
				path.set_extension("");
				if fs::metadata(&path).await.is_ok() {
					return Some(DataBlockPath::plain(path));
				}
			}
		}

		None
	}

	/// Rewrite a block at the primary location for its path and delete the old path.
	/// Returns the number of bytes read/written
	pub(crate) async fn fix_block_location(
		&self,
		hash: &Hash,
		wrong_path: DataBlockPath,
	) -> Result<usize, Error> {
		let data = self.read_block_from(hash, &wrong_path).await?;
		self.lock_mutate(hash)
			.await
			.write_block_inner(hash, &data, self, Some(wrong_path))
			.await?;
		Ok(data.as_parts_ref().1.len())
	}

	async fn lock_mutate(&self, hash: &Hash) -> MutexGuard<'_, BlockManagerLocked> {
		let tracer = opentelemetry::global::tracer("garage");
		let ilock = u16::from_be_bytes([hash.as_slice()[0], hash.as_slice()[1]]) as usize
			% self.mutation_lock.len();
		self.mutation_lock[ilock]
			.lock()
			.with_context(Context::current_with_span(
				tracer.start(format!("Acquire mutation_lock #{}", ilock)),
			))
			.await
	}
}

impl StreamingEndpointHandler<BlockRpc> for BlockManager {
	async fn handle(self: &Arc<Self>, mut message: Req<BlockRpc>, _from: NodeID) -> Resp<BlockRpc> {
		match message.msg() {
			BlockRpc::PutBlock { hash, header } => Resp::new(
				self.handle_put_block(*hash, *header, message.take_stream())
					.await
					.map(|()| BlockRpc::Ok),
			),
			BlockRpc::GetBlock(h, order_tag) => self.handle_get_block(h, *order_tag).await,
			BlockRpc::NeedBlockQuery(h) => {
				Resp::new(self.need_block(h).await.map(BlockRpc::NeedBlockReply))
			}
			BlockRpc::HasBlockQuery(h) => Resp::new(Ok(BlockRpc::HasBlockReply(
				self.find_block(h).await.is_some(),
			))),
			m => Resp::new(Err(Error::unexpected_rpc_message(m))),
		}
	}
}

impl BlockManagerLocked {
	async fn write_block(
		&self,
		hash: &Hash,
		data: &DataBlock,
		mgr: &BlockManager,
	) -> Result<(), Error> {
		let existing_path = mgr.find_block(hash).await;
		self.write_block_inner(hash, data, mgr, existing_path).await
	}

	async fn write_block_inner(
		&self,
		hash: &Hash,
		data: &DataBlock,
		mgr: &BlockManager,
		existing_path: Option<DataBlockPath>,
	) -> Result<(), Error> {
		let (header, data) = data.as_parts_ref();
		let compressed = header.is_compressed();

		let directory = mgr.data_layout.load().primary_block_dir(hash);

		let mut tgt_path = directory.clone();
		tgt_path.push(hex::encode(hash));
		if compressed {
			tgt_path.set_extension("zst");
		}

		let existing_info = existing_path.map(|x| x.into_parts());
		let to_delete = match (existing_info, compressed) {
			// If the block is stored in the wrong directory,
			// write it again at the correct path and delete the old path
			(Some((DataBlockHeader::Plain, p)), false) if p != tgt_path => Some(p),
			(Some((DataBlockHeader::Compressed, p)), true) if p != tgt_path => Some(p),

			// If the block is already stored not compressed but we have a compressed
			// copy, write the compressed copy and delete the uncompressed one
			(Some((DataBlockHeader::Plain, plain_path)), true) => Some(plain_path),

			// If the block is already stored compressed,
			// keep the stored copy, we have nothing to do
			(Some((DataBlockHeader::Compressed, _)), _) => return Ok(()),

			// If the block is already stored not compressed,
			// and we don't have a compressed copy either,
			// keep the stored copy, we have nothing to do
			(Some((DataBlockHeader::Plain, _)), false) => return Ok(()),

			// If the block isn't stored already, just store what is given to us
			(None, _) => None,
		};
		assert!(to_delete.as_ref() != Some(&tgt_path));

		#[cfg(feature = "acid-wal")]
		if let Some(ws) = &mgr.wal_state {
			// Already held by the log: keep it, unless we bring the compressed form
			let cached = ws.inline_cache.read().unwrap().get(hash).map(|x| x.1);
			if cached.is_some_and(|c| c.is_compressed() || !compressed) {
				return Ok(());
			}
			let hash_bytes: [u8; 32] = hash.as_ref().try_into().expect("Hash is 32 bytes");
			if data.len() <= ws.inline_block_max {
				let mut payload = Vec::with_capacity(1 + data.len());
				payload.push(if compressed { 1 } else { 0 });
				payload.extend_from_slice(data);
				// The guard keeps checkpoints behind this record until the
				// block is where a checkpoint will look for it
				let (lsn, guard) = ws
					.wal
					.append_tracked(garage_wal::WalPayload::BlockInline {
						hash: hash_bytes,
						data: payload,
					})
					.await
					.map_err(|e| Error::Message(format!("WAL block inline failed: {}", e)))?;
				garage_failpoint::hit_async("block.inline.after_append", None).await?;
				mgr.metrics.bytes_written.add(data.len() as u64, &[]);
				ws.inline_cache
					.write()
					.unwrap()
					.insert(*hash, (lsn, header, data.clone()));
				drop(guard);
				if let Some(to_delete) = to_delete {
					let _ = fs::remove_file(to_delete).await;
				}
				return Ok(());
			} else {
				fs::create_dir_all(&directory).await?;
				Self::ensure_dir_synced(&directory, mgr).await?;

				let mut stage_path = tgt_path.clone();
				let stage_ext = format!("stage.{}", hex::encode(rand::rng().random::<[u8; 4]>()));
				stage_path.set_extension(stage_ext);
				let mut delete_on_drop = DeleteOnDrop(Some(stage_path.clone()));

				let mut f = fs::File::create(&stage_path).await?;
				f.write_all(data).await?;
				f.flush().await?;
				f.sync_all().await?;
				drop(f);

				let (_, _guard) = ws
					.wal
					.append_tracked(garage_wal::WalPayload::BlockStaged {
						hash: hash_bytes,
						stage_path: stage_path.clone(),
						tgt_path: tgt_path.clone(),
					})
					.await
					.map_err(|e| Error::Message(format!("WAL block staged failed: {}", e)))?;
				mgr.metrics.bytes_written.add(data.len() as u64, &[]);

				fs::rename(&stage_path, &tgt_path).await?;
				delete_on_drop.cancel();
				Self::sync_dir_path(&directory).await?;
				ws.inline_cache.write().unwrap().remove(hash);

				if let Some(to_delete) = to_delete {
					fs::remove_file(to_delete).await?;
				}
				return Ok(());
			}
		}

		Self::write_file_atomic_async(&directory, &tgt_path, data, mgr.data_fsync, mgr).await?;
		mgr.metrics.bytes_written.add(data.len() as u64, &[]);

		if let Some(to_delete) = to_delete {
			fs::remove_file(to_delete).await?;
		}

		Ok(())
	}

	/// Make the directory and every level up to its data directory durable
	async fn ensure_dir_synced(directory: &Path, mgr: &BlockManager) -> Result<(), Error> {
		let already_synced = mgr.synced_dirs.read().unwrap().contains(directory);
		if !already_synced {
			let data_layout = mgr.data_layout.load_full();
			let root = data_layout
				.data_dirs
				.iter()
				.map(|d| d.path.as_path())
				.find(|root| directory.starts_with(root));
			for level in directory.ancestors() {
				Self::sync_dir_path(level).await?;
				match root {
					Some(root) if level != root => (),
					// outside of any data directory: the parent only
					None if level == directory => (),
					_ => break,
				}
			}
			mgr.synced_dirs
				.write()
				.unwrap()
				.insert(directory.to_path_buf());
		}
		Ok(())
	}

	async fn write_file_atomic_async(
		directory: &Path,
		tgt_path: &Path,
		data: &[u8],
		fsync: bool,
		mgr: &BlockManager,
	) -> Result<(), Error> {
		let mut path_tmp = tgt_path.to_path_buf();
		let tmp_extension = format!("tmp{}", hex::encode(rand::rng().random::<[u8; 4]>()));
		path_tmp.set_extension(tmp_extension);

		fs::create_dir_all(directory).await?;

		if fsync {
			Self::ensure_dir_synced(directory, mgr).await?;
		}

		let mut delete_on_drop = DeleteOnDrop(Some(path_tmp.clone()));

		let mut f = fs::File::create(&path_tmp).await?;
		f.write_all(data).await?;
		f.flush().await?;

		if fsync {
			f.sync_all().await?;
		}

		drop(f);

		fs::rename(path_tmp, tgt_path).await?;

		delete_on_drop.cancel();

		if fsync {
			// We want to ensure that when this function returns, data is properly persisted
			// to disk. The first step is the sync_all above that does an fsync on the data file.
			// Now, we do an fsync on the containing directory, to ensure that the rename
			// is persisted properly. See:
			// http://thedjbway.b0llix.net/qmail/syncdir.html
			Self::sync_dir_path(directory).await?;
		}

		Ok(())
	}

	async fn sync_dir_path(path: &Path) -> Result<(), Error> {
		let dir = fs::OpenOptions::new().read(true).mode(0).open(path).await?;
		dir.sync_all().await?;
		Ok(())
	}

	async fn move_block_to_corrupted(&self, block_path: &DataBlockPath) -> Result<(), Error> {
		let (header, path) = block_path.as_parts_ref();

		let mut path2 = path.clone();
		if header.is_compressed() {
			path2.set_extension("zst.corrupted");
		} else {
			path2.set_extension("corrupted");
		}

		fs::rename(path, path2).await?;
		Ok(())
	}

	async fn delete_if_unneeded(&self, hash: &Hash, mgr: &BlockManager) -> Result<(), Error> {
		let rc = mgr.rc.get_block_rc(hash)?;
		if rc.is_deletable() {
			#[cfg(feature = "acid-wal")]
			if let Some(ws) = &mgr.wal_state {
				if !mgr.has_block(hash).await {
					return Ok(());
				}
				// Logged first, so that a replay does not bring the block back
				let (_, _guard) = ws
					.wal
					.append_tracked(garage_wal::WalPayload::BlockDelete {
						hash: hash.as_ref().try_into().expect("Hash is 32 bytes"),
					})
					.await
					.map_err(|e| Error::Message(format!("WAL block delete failed: {}", e)))?;
				if ws.inline_cache.write().unwrap().remove(hash).is_some() {
					mgr.metrics.delete_counter.add(1, &[]);
				}
				while let Some(path) = mgr.find_block(hash).await {
					let (_header, path) = path.as_parts_ref();
					fs::remove_file(path).await?;
					mgr.metrics.delete_counter.add(1, &[]);
					if let Some(parent) = path.parent() {
						Self::sync_dir_path(parent).await?;
					}
				}
				return Ok(());
			}
			while let Some(path) = mgr.find_block(hash).await {
				let (_header, path) = path.as_parts_ref();
				fs::remove_file(path).await?;
				mgr.metrics.delete_counter.add(1, &[]);
			}
		}
		Ok(())
	}
}

struct DeleteOnDrop(Option<PathBuf>);

impl DeleteOnDrop {
	fn cancel(&mut self) {
		drop(self.0.take());
	}
}

impl Drop for DeleteOnDrop {
	fn drop(&mut self) {
		if let Some(path) = self.0.take() {
			tokio::spawn(async move {
				if let Err(e) = fs::remove_file(&path).await {
					debug!("DeleteOnDrop failed for {}: {}", path.display(), e);
				}
			});
		}
	}
}

#[cfg(all(test, feature = "acid-wal"))]
#[path = "manager_wal_tests.rs"]
mod wal_tests;
