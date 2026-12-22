//! The shards which one node holds: the files, their reference counters, and
//! the three operations which the shard RPCs ask of a node (store, serve,
//! "do you need this one"), plus the scrub and the deletion of shards which
//! nothing refers to any more. See `docs/adr/ADR-003-erasure-coding.md`.
//!
//! `ShardGcWorker` runs the collection in the background.

use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use garage_net::endpoint::StreamingEndpointHandler;
use garage_net::message::{Req, Resp};
use garage_net::stream::read_stream_to_end;
use garage_net::NodeID;
use garage_rpc::Rpc;
use garage_util::error::{Error, OkOrMessage};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use garage_util::data::Hash;

use crate::ec::{Scheme, ShardHeader};
use crate::ec_store::{self, ShardFileError};
use crate::rc::{ShardKey, ShardRc};

/// Messages between nodes about shards. The block RPC keeps its own messages;
/// these are separate so that a node which does not know them answers with an
/// error and never misreads one as something else.
#[derive(Debug, Serialize, Deserialize)]
pub enum ShardRpc {
	Ok,
	/// Store this shard (the payload follows as the stream)
	PutShard {
		hash: Hash,
		scheme_id: u16,
		idx: u8,
		original_len: u64,
	},
	/// Send this shard
	GetShard {
		hash: Hash,
		scheme_id: u16,
		idx: u8,
	},
	/// Response to `GetShard` (the payload follows as the stream)
	ShardData {
		original_len: u64,
	},
	/// Ask whether the node should hold this shard and does not
	NeedShardQuery {
		hash: Hash,
		scheme_id: u16,
		idx: u8,
	},
	NeedShardReply(bool),
}

impl Rpc for ShardRpc {
	type Response = Result<ShardRpc, Error>;
}

/// Answers the shard RPCs of other nodes from the local [`ShardStore`]
pub struct ShardServer {
	pub store: Arc<ShardStore>,
}

impl ShardServer {
	pub fn new(store: Arc<ShardStore>) -> Arc<Self> {
		Arc::new(Self { store })
	}

	async fn blocking<T: Send + 'static>(
		&self,
		f: impl FnOnce(&ShardStore) -> Result<T, ShardError> + Send + 'static,
	) -> Result<T, Error> {
		let store = self.store.clone();
		tokio::task::spawn_blocking(move || f(&store))
			.await
			.map_err(|e| Error::Message(format!("shard task: {}", e)))?
			.map_err(|e| Error::Message(e.to_string()))
	}
}

impl StreamingEndpointHandler<ShardRpc> for ShardServer {
	async fn handle(self: &Arc<Self>, mut message: Req<ShardRpc>, _from: NodeID) -> Resp<ShardRpc> {
		match message.msg() {
			ShardRpc::PutShard {
				hash,
				scheme_id,
				idx,
				original_len,
			} => {
				let (hash, scheme_id, idx, original_len) = (*hash, *scheme_id, *idx, *original_len);
				let stream = match message.take_stream().ok_or_message("missing stream") {
					Ok(s) => s,
					Err(e) => return Resp::new(Err(e)),
				};
				let payload = match read_stream_to_end(stream).await {
					Ok(b) => b.into_bytes(),
					Err(e) => return Resp::new(Err(e.into())),
				};
				// Ok only once the shard is durable: the sender counts this
				// reply towards the acknowledgement of the write
				Resp::new(
					self.blocking(move |s| s.put(&hash, scheme_id, idx, original_len, &payload))
						.await
						.map(|()| ShardRpc::Ok),
				)
			}
			ShardRpc::GetShard {
				hash,
				scheme_id,
				idx,
			} => {
				let (hash, scheme_id, idx) = (*hash, *scheme_id, *idx);
				match self.blocking(move |s| s.get(&hash, scheme_id, idx)).await {
					Ok(ShardRead::Found { header, payload }) => {
						Resp::new(Ok(ShardRpc::ShardData {
							original_len: header.original_len,
						}))
						.with_stream_from_buffer(Bytes::from(payload))
					}
					Ok(ShardRead::Missing) => Resp::new(Err(Error::Message(format!(
						"no shard {} of this block here",
						idx
					)))),
					Err(e) => Resp::new(Err(e)),
				}
			}
			ShardRpc::NeedShardQuery {
				hash,
				scheme_id,
				idx,
			} => {
				let (hash, scheme_id, idx) = (*hash, *scheme_id, *idx);
				Resp::new(
					self.blocking(move |s| s.needs(&hash, scheme_id, idx))
						.await
						.map(ShardRpc::NeedShardReply),
				)
			}
			m => Resp::new(Err(Error::unexpected_rpc_message(m))),
		}
	}
}

#[derive(Debug)]
pub enum ShardError {
	File(ShardFileError),
	Db(String),
	/// the request names a shard which its scheme does not have
	Invalid(String),
}

impl std::fmt::Display for ShardError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			ShardError::File(e) => write!(f, "shard file: {}", e),
			ShardError::Db(e) => write!(f, "shard counters: {}", e),
			ShardError::Invalid(m) => write!(f, "invalid shard request: {}", m),
		}
	}
}

impl std::error::Error for ShardError {}

impl From<ShardFileError> for ShardError {
	fn from(e: ShardFileError) -> Self {
		ShardError::File(e)
	}
}

impl From<garage_util::error::Error> for ShardError {
	fn from(e: garage_util::error::Error) -> Self {
		ShardError::Db(e.to_string())
	}
}

/// What a read of one shard found
#[derive(Debug)]
pub enum ShardRead {
	Found {
		header: ShardHeader,
		payload: Vec<u8>,
	},
	/// Not here (never written, or set aside by a scrub)
	Missing,
}

/// The shards of one node
pub struct ShardStore {
	dir: PathBuf,
	pub counters: ShardRc,
}

impl ShardStore {
	pub fn new(dir: PathBuf, counters: ShardRc) -> Self {
		Self { dir, counters }
	}

	fn key(hash: &Hash, scheme: Scheme, idx: u8) -> ShardKey {
		ShardKey {
			hash: *hash,
			scheme_id: scheme.id(),
			idx,
		}
	}

	fn check(scheme_id: u16, idx: u8) -> Result<Scheme, ShardError> {
		let scheme = Scheme::from_id(scheme_id).map_err(|e| ShardError::Invalid(e.to_string()))?;
		if idx as usize >= scheme.width() {
			return Err(ShardError::Invalid(format!(
				"shard {} of a scheme of {}",
				idx,
				scheme.width()
			)));
		}
		Ok(scheme)
	}

	/// Store a shard durably. The reply to the sender, and so the
	/// acknowledgement of the write, may only follow this returning `Ok`.
	pub fn put(
		&self,
		hash: &Hash,
		scheme_id: u16,
		idx: u8,
		original_len: u64,
		payload: &[u8],
	) -> Result<(), ShardError> {
		let scheme = Self::check(scheme_id, idx)?;
		ec_store::write_shard(
			&self.dir,
			hash,
			scheme,
			idx as usize,
			original_len as usize,
			payload,
		)?;
		Ok(())
	}

	/// Read a shard, checking it. A damaged file is set aside and reads as
	/// missing, so the caller treats it like any other lost shard.
	pub fn get(&self, hash: &Hash, scheme_id: u16, idx: u8) -> Result<ShardRead, ShardError> {
		let scheme = Self::check(scheme_id, idx)?;
		let path = self.dir.join(ec_store::file_name(hash, scheme, idx));
		match ec_store::read_checked(&path) {
			Ok((header, payload)) => Ok(ShardRead::Found { header, payload }),
			Err(ShardFileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
				Ok(ShardRead::Missing)
			}
			Err(e) if e.is_damage() => {
				ec_store::scrub_file(&path)?;
				Ok(ShardRead::Missing)
			}
			Err(e) => Err(e.into()),
		}
	}

	/// Whether this node is meant to hold the shard (something refers to it)
	/// and does not have a good copy of it
	pub fn needs(&self, hash: &Hash, scheme_id: u16, idx: u8) -> Result<bool, ShardError> {
		let scheme = Self::check(scheme_id, idx)?;
		if !self
			.counters
			.get(&Self::key(hash, scheme, idx))?
			.is_needed()
		{
			return Ok(false);
		}
		Ok(matches!(
			self.get(hash, scheme_id, idx)?,
			ShardRead::Missing
		))
	}

	/// Delete the shard if nothing refers to it any more and the delay has
	/// passed. Returns whether a file was deleted.
	pub fn delete_if_unreferenced(
		&self,
		hash: &Hash,
		scheme_id: u16,
		idx: u8,
	) -> Result<bool, ShardError> {
		let scheme = Self::check(scheme_id, idx)?;
		let key = Self::key(hash, scheme, idx);
		if !self.counters.get(&key)?.is_deletable() {
			return Ok(false);
		}
		let path = self.dir.join(ec_store::file_name(hash, scheme, idx));
		let deleted = match std::fs::remove_file(&path) {
			Ok(()) => true,
			Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
			Err(e) => return Err(ShardError::File(e.into())),
		};
		self.counters.clear_deleted(&key)?;
		Ok(deleted)
	}

	/// One step of the collection of shards nothing refers to: look at up to
	/// `batch` counters from `cursor` on, and delete the shards whose counter
	/// is zero and whose delay has passed. Returns where to go on (`None`:
	/// the end was reached) and how many files were deleted.
	pub fn gc_step(
		&self,
		cursor: Option<ShardKey>,
		batch: usize,
	) -> Result<(Option<ShardKey>, usize), ShardError> {
		let mut at = cursor.unwrap_or(ShardKey {
			hash: Hash::from([0u8; 32]),
			scheme_id: 0,
			idx: 0,
		});
		let mut deleted = 0;
		for _ in 0..batch {
			let key = match self.counters.first_key_from(at)? {
				Some(k) => k,
				None => return Ok((None, deleted)),
			};
			if self.counters.get(&key)?.is_deletable() {
				// also drops the counter entry, whether or not a file was there
				if self.delete_if_unreferenced(&key.hash, key.scheme_id, key.idx)? {
					deleted += 1;
				}
			}
			at = match key.successor() {
				Some(next) => next,
				None => return Ok((None, deleted)),
			};
		}
		Ok((Some(at), deleted))
	}

	/// One step of the search for shards this node should hold and does not:
	/// looks at up to `batch` counters from `cursor` on, and returns where to
	/// go on (`None`: the end) with the keys of the shards which are
	/// referenced but missing or were damaged (a damaged file is set aside by
	/// the read, so it counts as missing).
	pub fn missing_step(
		&self,
		cursor: Option<ShardKey>,
		batch: usize,
	) -> Result<(Option<ShardKey>, Vec<ShardKey>), ShardError> {
		let mut at = cursor.unwrap_or(ShardKey {
			hash: Hash::from([0u8; 32]),
			scheme_id: 0,
			idx: 0,
		});
		let mut missing = vec![];
		for _ in 0..batch {
			let key = match self.counters.first_key_from(at)? {
				Some(k) => k,
				None => return Ok((None, missing)),
			};
			if self.needs(&key.hash, key.scheme_id, key.idx)? {
				missing.push(key);
			}
			at = match key.successor() {
				Some(next) => next,
				None => return Ok((None, missing)),
			};
		}
		Ok((Some(at), missing))
	}

	/// Delete shard files which no counter knows and which are older than
	/// `min_age`: what a write which failed half way left behind. A file
	/// younger than that may be waiting for its reference to reach this node
	/// (the write path and the handoff store the shard first), so it stays.
	/// Returns how many were deleted.
	pub fn orphan_sweep(&self, min_age: std::time::Duration) -> Result<usize, ShardError> {
		let mut deleted = 0;
		for path in self.shard_paths()? {
			let (hash, scheme, idx) = match path
				.file_name()
				.and_then(|n| n.to_str())
				.and_then(ec_store::parse_file_name)
			{
				Some(x) => x,
				None => continue,
			};
			if !self
				.counters
				.get(&Self::key(&hash, scheme, idx))?
				.is_absent()
			{
				continue;
			}
			let age = std::fs::metadata(&path)
				.and_then(|m| m.modified())
				.ok()
				.and_then(|t| t.elapsed().ok());
			if age.is_some_and(|a| a >= min_age) {
				match std::fs::remove_file(&path) {
					Ok(()) => deleted += 1,
					Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
					Err(e) => return Err(ShardError::File(e.into())),
				}
			}
		}
		Ok(deleted)
	}

	/// The paths of the shard files now on disk
	pub fn shard_paths(&self) -> Result<Vec<PathBuf>, ShardError> {
		let entries = match std::fs::read_dir(&self.dir) {
			Ok(e) => e,
			Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
			Err(e) => return Err(ShardError::File(e.into())),
		};
		let mut paths = vec![];
		for entry in entries {
			let entry = entry.map_err(|e| ShardError::File(e.into()))?;
			let name = entry.file_name();
			// not a shard: a temporary or set-aside file
			if name.to_str().and_then(ec_store::parse_file_name).is_some() {
				paths.push(entry.path());
			}
		}
		paths.sort();
		Ok(paths)
	}

	/// Check these shard files; set aside the damaged ones (a file which is
	/// gone meanwhile is skipped). Returns `(good, set_aside)`.
	pub fn scrub_paths(&self, paths: &[PathBuf]) -> Result<(usize, usize), ShardError> {
		let (mut good, mut bad) = (0, 0);
		for path in paths {
			match ec_store::scrub_file(path) {
				Ok(true) => good += 1,
				Ok(false) => bad += 1,
				Err(ShardFileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => (),
				Err(e) => return Err(e.into()),
			}
		}
		Ok((good, bad))
	}

	/// One step of the search for shards this node holds counters for but is
	/// no longer the owner of (`mine` says which are still its own): looks at
	/// up to `batch` counters from `cursor` on, and returns where to go on
	/// with the keys which are live, not mine, and have a good file here.
	pub fn stray_step(
		&self,
		cursor: Option<ShardKey>,
		batch: usize,
		mine: impl Fn(&ShardKey) -> bool,
	) -> Result<(Option<ShardKey>, Vec<ShardKey>), ShardError> {
		let mut at = cursor.unwrap_or(ShardKey {
			hash: Hash::from([0u8; 32]),
			scheme_id: 0,
			idx: 0,
		});
		let mut strays = vec![];
		for _ in 0..batch {
			let key = match self.counters.first_key_from(at)? {
				Some(k) => k,
				None => return Ok((None, strays)),
			};
			// a counter which lapsed (released) is not live: its file is
			// only waiting for the delay
			if self.counters.count(&key)? > 0
				&& !mine(&key)
				&& matches!(
					self.get(&key.hash, key.scheme_id, key.idx)?,
					ShardRead::Found { .. }
				) {
				strays.push(key);
			}
			at = match key.successor() {
				Some(next) => next,
				None => return Ok((None, strays)),
			};
		}
		Ok((Some(at), strays))
	}

	/// Check every shard file; set aside the damaged ones. Returns
	/// `(good, set_aside)`.
	pub fn scrub(&self) -> Result<(usize, usize), ShardError> {
		self.scrub_paths(&self.shard_paths()?)
	}
}

/// Background collection of shards nothing refers to any more: walks the
/// counters, deletes the files whose counter is zero and past its delay, and
/// starts again after a pause.
pub struct ShardGcWorker {
	store: Arc<ShardStore>,
	cursor: Option<ShardKey>,
	deleted_in_pass: usize,
	deleted_total: usize,
	next_pass: Option<tokio::time::Instant>,
}

const GC_BATCH: usize = 256;

/// How old a shard file nobody refers to must be before it is deleted;
/// `GARAGE_EC_ORPHAN_AGE_SECS` changes it (default 7 days)
pub fn orphan_age() -> std::time::Duration {
	std::env::var("GARAGE_EC_ORPHAN_AGE_SECS")
		.ok()
		.and_then(|v| v.parse().ok())
		.map(std::time::Duration::from_secs)
		.unwrap_or(std::time::Duration::from_secs(7 * 24 * 3600))
}

/// How long the background workers of erasure coded shards rest between two
/// passes; `GARAGE_EC_WORKER_PAUSE_SECS` changes it (the tests use a short one)
pub fn worker_pause() -> std::time::Duration {
	std::env::var("GARAGE_EC_WORKER_PAUSE_SECS")
		.ok()
		.and_then(|v| v.parse().ok())
		.map(std::time::Duration::from_secs)
		.unwrap_or(std::time::Duration::from_secs(600))
}

impl ShardGcWorker {
	pub fn new(store: Arc<ShardStore>) -> Self {
		Self {
			store,
			cursor: None,
			deleted_in_pass: 0,
			deleted_total: 0,
			next_pass: None,
		}
	}
}

#[async_trait::async_trait]
impl garage_util::background::Worker for ShardGcWorker {
	fn name(&self) -> String {
		"Erasure coded shard collection".into()
	}

	fn status(&self) -> garage_util::background::WorkerStatus {
		garage_util::background::WorkerStatus {
			freeform: vec![format!("{} shard files deleted", self.deleted_total)],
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
		let store = self.store.clone();
		let cursor = self.cursor;
		let (next, n) = tokio::task::spawn_blocking(move || store.gc_step(cursor, GC_BATCH))
			.await
			.map_err(|e| Error::Message(format!("shard collection: {}", e)))?
			.map_err(|e| Error::Message(format!("shard collection: {}", e)))?;
		self.deleted_in_pass += n;
		self.deleted_total += n;
		self.cursor = next;
		if next.is_none() {
			let store = self.store.clone();
			let orphans = tokio::task::spawn_blocking(move || store.orphan_sweep(orphan_age()))
				.await
				.map_err(|e| Error::Message(format!("shard collection: {}", e)))?
				.map_err(|e| Error::Message(format!("shard collection: {}", e)))?;
			self.deleted_in_pass += orphans;
			self.deleted_total += orphans;
			if self.deleted_in_pass > 0 {
				info!(
					"Erasure coded shard collection: {} files deleted in this pass",
					self.deleted_in_pass
				);
			}
			self.deleted_in_pass = 0;
			self.next_pass = Some(tokio::time::Instant::now() + worker_pause());
			return Ok(WorkerState::Idle);
		}
		Ok(WorkerState::Busy)
	}

	async fn wait_for_work(&mut self) -> garage_util::background::WorkerState {
		match self.next_pass {
			Some(at) => tokio::time::sleep_until(at).await,
			None => {
				tokio::time::sleep(worker_pause().min(std::time::Duration::from_secs(60))).await;
			}
		}
		garage_util::background::WorkerState::Busy
	}
}

/// How long between two full checks of every shard file;
/// `GARAGE_EC_SCRUB_INTERVAL_SECS` changes it (default 25 days, as the scrub
/// of whole blocks)
pub fn scrub_interval() -> std::time::Duration {
	std::env::var("GARAGE_EC_SCRUB_INTERVAL_SECS")
		.ok()
		.and_then(|v| v.parse().ok())
		.map(std::time::Duration::from_secs)
		.unwrap_or(std::time::Duration::from_secs(3600 * 24 * 25))
}

const SCRUB_BATCH: usize = 32;

/// What `garage repair scrub start|pause|resume|cancel` says to the shard
/// scrub, as it says it to the scrub of whole blocks
#[derive(Default)]
pub struct ShardScrubControl {
	start_now: tokio::sync::Notify,
	paused_until: std::sync::Mutex<Option<tokio::time::Instant>>,
	cancel: std::sync::atomic::AtomicBool,
}

impl ShardScrubControl {
	/// Begin a pass now (a paused scrub is resumed)
	pub fn start(&self) {
		*self.paused_until.lock().unwrap() = None;
		self.start_now.notify_one();
	}

	/// Stop reading files until `resume` or until `dur` has passed
	pub fn pause(&self, dur: std::time::Duration) {
		*self.paused_until.lock().unwrap() = Some(tokio::time::Instant::now() + dur);
	}

	pub fn resume(&self) {
		*self.paused_until.lock().unwrap() = None;
		self.start_now.notify_one();
	}

	/// Drop the pass in progress; the next one comes at the interval
	pub fn cancel(&self) {
		self.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
		self.start_now.notify_one();
	}

	fn paused(&self) -> bool {
		let mut p = self.paused_until.lock().unwrap();
		match *p {
			Some(t) if tokio::time::Instant::now() < t => true,
			Some(_) => {
				*p = None;
				false
			}
			None => false,
		}
	}
}

/// Reads every shard file now and then, to find damage nobody has read yet;
/// a damaged file is set aside, and the repair worker rebuilds it.
pub struct ShardScrubWorker {
	store: Arc<ShardStore>,
	queue: Option<std::collections::VecDeque<PathBuf>>,
	total: usize,
	good: usize,
	set_aside: usize,
	next_pass: tokio::time::Instant,
	control: Arc<ShardScrubControl>,
}

impl ShardScrubWorker {
	pub fn new(store: Arc<ShardStore>, control: Arc<ShardScrubControl>) -> Self {
		// the first pass a short while after start, then at the interval
		let first = scrub_interval().min(std::time::Duration::from_secs(60));
		Self {
			store,
			queue: None,
			total: 0,
			good: 0,
			set_aside: 0,
			next_pass: tokio::time::Instant::now() + first,
			control,
		}
	}
}

#[async_trait::async_trait]
impl garage_util::background::Worker for ShardScrubWorker {
	fn name(&self) -> String {
		"Erasure coded shard scrub".into()
	}

	fn status(&self) -> garage_util::background::WorkerStatus {
		let progress = self.queue.as_ref().map(|q| {
			let done = self.total - q.len();
			format!("{:.2}%", 100. * done as f64 / self.total.max(1) as f64)
		});
		garage_util::background::WorkerStatus {
			progress,
			freeform: vec![format!(
				"last pass: {} files good, {} damaged and set aside",
				self.good, self.set_aside
			)],
			..Default::default()
		}
	}

	async fn work(
		&mut self,
		_must_exit: &mut tokio::sync::watch::Receiver<bool>,
	) -> Result<garage_util::background::WorkerState, Error> {
		use garage_util::background::WorkerState;
		if self
			.control
			.cancel
			.swap(false, std::sync::atomic::Ordering::SeqCst)
		{
			self.queue = None;
			self.next_pass = tokio::time::Instant::now() + scrub_interval();
			return Ok(WorkerState::Idle);
		}
		if self.control.paused() {
			return Ok(WorkerState::Idle);
		}
		if self.queue.is_none() {
			if tokio::time::Instant::now() < self.next_pass {
				return Ok(WorkerState::Idle);
			}
			let store = self.store.clone();
			let paths = tokio::task::spawn_blocking(move || store.shard_paths())
				.await
				.map_err(|e| Error::Message(e.to_string()))?
				.map_err(|e| Error::Message(e.to_string()))?;
			self.total = paths.len();
			self.queue = Some(paths.into());
			self.good = 0;
			self.set_aside = 0;
		}
		let q = self.queue.as_mut().unwrap();
		let n = SCRUB_BATCH.min(q.len());
		let batch: Vec<PathBuf> = q.drain(..n).collect();
		let store = self.store.clone();
		let (good, bad) = tokio::task::spawn_blocking(move || store.scrub_paths(&batch))
			.await
			.map_err(|e| Error::Message(e.to_string()))?
			.map_err(|e| Error::Message(e.to_string()))?;
		self.good += good;
		self.set_aside += bad;
		if bad > 0 {
			warn!("Shard scrub: {} damaged shard files set aside", bad);
		}
		if self.queue.as_ref().is_some_and(|q| q.is_empty()) {
			self.queue = None;
			self.next_pass = tokio::time::Instant::now() + scrub_interval();
			return Ok(WorkerState::Idle);
		}
		// let the disk breathe between batches
		Ok(WorkerState::Throttled(0.2))
	}

	async fn wait_for_work(&mut self) -> garage_util::background::WorkerState {
		// a paused scrub looks again in a minute, or when told
		let wake = if self.control.paused() {
			tokio::time::Instant::now() + std::time::Duration::from_secs(60)
		} else {
			self.next_pass
		};
		tokio::select! {
			_ = tokio::time::sleep_until(wake) => (),
			// `garage repair scrub start`, `resume` or `cancel`
			_ = self.control.start_now.notified() => {
				if !self.control.paused() && self.queue.is_none() {
					self.next_pass = tokio::time::Instant::now();
				}
			}
		}
		garage_util::background::WorkerState::Busy
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use garage_db as db;
	use garage_util::data::blake2sum;

	fn store() -> (
		mktemp::Temp,
		db::Db,
		ShardStore,
		Hash,
		Scheme,
		Vec<Vec<u8>>,
		u64,
	) {
		let dir = mktemp::Temp::new_dir().unwrap();
		let db = db::open_db(
			&dir.as_path().join("db.lmdb"),
			db::Engine::Lmdb,
			&db::OpenOpt::default(),
		)
		.unwrap();
		let counters = ShardRc::new(db.open_tree("shard_local_rc").unwrap());
		let shards_dir = dir.as_path().join("shards");
		let scheme = Scheme::new(4, 2).unwrap();
		let data: Vec<u8> = (0..50_000u32).map(|i| (i * 13) as u8).collect();
		let shards = scheme.encode(&data).unwrap();
		(
			dir,
			db,
			ShardStore::new(shards_dir, counters),
			blake2sum(&data),
			scheme,
			shards,
			data.len() as u64,
		)
	}

	fn incref(db: &db::Db, s: &ShardStore, hash: &Hash, scheme: Scheme, idx: u8) {
		let key = ShardStore::key(hash, scheme, idx);
		db.transaction(|tx| -> db::TxResult<bool, ()> { Ok(s.counters.incref(tx, &key)?) })
			.unwrap();
	}

	fn decref(db: &db::Db, s: &ShardStore, hash: &Hash, scheme: Scheme, idx: u8) {
		let key = ShardStore::key(hash, scheme, idx);
		db.transaction(|tx| -> db::TxResult<bool, ()> { Ok(s.counters.decref(tx, &key)?) })
			.unwrap();
	}

	fn server(s: ShardStore) -> Arc<ShardServer> {
		ShardServer::new(Arc::new(s))
	}

	fn peer() -> NodeID {
		NodeID::from_slice(&[7u8; 32]).unwrap()
	}

	#[tokio::test]
	async fn the_server_stores_serves_and_answers_what_is_needed() {
		let (_d, db, s, hash, scheme, shards, len) = store();
		let key = ShardStore::key(&hash, scheme, 4);
		db.transaction(|tx| -> db::TxResult<bool, ()> { Ok(s.counters.incref(tx, &key)?) })
			.unwrap();
		let srv = server(s);

		let ask = |m: ShardRpc| Req::new(m).unwrap();
		let need = |r: Resp<ShardRpc>| match r.into_msg() {
			Ok(ShardRpc::NeedShardReply(b)) => b,
			other => panic!("unexpected {:?}", other),
		};
		let q = || ShardRpc::NeedShardQuery {
			hash,
			scheme_id: scheme.id(),
			idx: 4,
		};
		assert!(need(srv.handle(ask(q()), peer()).await));

		let put = ask(ShardRpc::PutShard {
			hash,
			scheme_id: scheme.id(),
			idx: 4,
			original_len: len,
		})
		.with_stream_from_buffer(Bytes::from(shards[4].clone()));
		assert!(matches!(
			srv.handle(put, peer()).await.into_msg(),
			Ok(ShardRpc::Ok)
		));
		assert!(!need(srv.handle(ask(q()), peer()).await));

		let got = srv
			.handle(
				ask(ShardRpc::GetShard {
					hash,
					scheme_id: scheme.id(),
					idx: 4,
				}),
				peer(),
			)
			.await;
		let (msg, stream) = got.into_parts();
		assert!(matches!(msg, Ok(ShardRpc::ShardData { original_len }) if original_len == len));
		let body = read_stream_to_end(stream.unwrap())
			.await
			.unwrap()
			.into_bytes();
		assert_eq!(&body[..], &shards[4][..]);

		// a shard which is not here is an error, not empty data
		let missing = srv
			.handle(
				ask(ShardRpc::GetShard {
					hash,
					scheme_id: scheme.id(),
					idx: 0,
				}),
				peer(),
			)
			.await;
		assert!(missing.into_msg().is_err());
		// a put without data is refused
		let nodata = srv
			.handle(
				ask(ShardRpc::PutShard {
					hash,
					scheme_id: scheme.id(),
					idx: 1,
					original_len: len,
				}),
				peer(),
			)
			.await;
		assert!(nodata.into_msg().is_err());
		// a message which is not one of these is refused
		assert!(srv
			.handle(ask(ShardRpc::Ok), peer())
			.await
			.into_msg()
			.is_err());
	}

	#[test]
	fn a_stored_shard_is_served_and_a_missing_one_is_reported() {
		let (_d, _db, s, hash, scheme, shards, len) = store();
		assert!(matches!(
			s.get(&hash, scheme.id(), 0).unwrap(),
			ShardRead::Missing
		));
		s.put(&hash, scheme.id(), 2, len, &shards[2]).unwrap();
		match s.get(&hash, scheme.id(), 2).unwrap() {
			ShardRead::Found { header, payload } => {
				assert_eq!(payload, shards[2]);
				assert_eq!(header.shard_idx, 2);
				assert_eq!(header.original_len, len);
			}
			ShardRead::Missing => panic!("the shard was stored"),
		}
		// storing the same shard again is harmless
		s.put(&hash, scheme.id(), 2, len, &shards[2]).unwrap();
	}

	#[test]
	fn requests_naming_a_shard_which_cannot_exist_are_refused() {
		let (_d, _db, s, hash, scheme, shards, len) = store();
		assert!(matches!(
			s.put(&hash, scheme.id(), 6, len, &shards[0]),
			Err(ShardError::Invalid(_))
		));
		assert!(matches!(
			s.get(&hash, 0x0001, 0),
			Err(ShardError::Invalid(_))
		));
		assert!(matches!(
			s.needs(&hash, scheme.id(), 200),
			Err(ShardError::Invalid(_))
		));
	}

	#[test]
	fn a_node_needs_the_shards_it_is_referred_to_and_lacks() {
		let (_d, db, s, hash, scheme, shards, len) = store();
		assert!(
			!s.needs(&hash, scheme.id(), 1).unwrap(),
			"nothing refers to it"
		);
		incref(&db, &s, &hash, scheme, 1);
		assert!(
			s.needs(&hash, scheme.id(), 1).unwrap(),
			"referred to, absent"
		);
		s.put(&hash, scheme.id(), 1, len, &shards[1]).unwrap();
		assert!(!s.needs(&hash, scheme.id(), 1).unwrap(), "now held");
	}

	#[test]
	fn a_damaged_shard_is_set_aside_and_read_as_missing() {
		let (_d, db, s, hash, scheme, shards, len) = store();
		incref(&db, &s, &hash, scheme, 3);
		s.put(&hash, scheme.id(), 3, len, &shards[3]).unwrap();
		let path = s.dir.join(ec_store::file_name(&hash, scheme, 3));
		let mut bytes = std::fs::read(&path).unwrap();
		let last = bytes.len() - 1;
		bytes[last] ^= 0x40; // one flipped bit in the payload
		std::fs::write(&path, bytes).unwrap();

		assert!(matches!(
			s.get(&hash, scheme.id(), 3).unwrap(),
			ShardRead::Missing
		));
		assert!(!path.exists());
		assert!(s
			.dir
			.join(format!(
				"{}.corrupted",
				ec_store::file_name(&hash, scheme, 3)
			))
			.exists());
		// the node knows it has lost one it should hold: resync will rebuild it
		assert!(s.needs(&hash, scheme.id(), 3).unwrap());
	}

	#[test]
	fn the_scrub_finds_a_flipped_bit_in_a_shard_nobody_read() {
		let (_d, _db, s, hash, scheme, shards, len) = store();
		for idx in 0..3u8 {
			s.put(&hash, scheme.id(), idx, len, &shards[idx as usize])
				.unwrap();
		}
		let path = s.dir.join(ec_store::file_name(&hash, scheme, 1));
		let mut bytes = std::fs::read(&path).unwrap();
		bytes[100] ^= 0x01;
		std::fs::write(&path, bytes).unwrap();
		assert_eq!(s.scrub().unwrap(), (2, 1));
		// a second pass finds nothing more: the set-aside file is not a shard
		assert_eq!(s.scrub().unwrap(), (2, 0));
	}

	#[test]
	fn the_collection_deletes_what_nothing_refers_to_and_only_that() {
		let (_d, db, s, hash, scheme, shards, len) = store();
		for idx in 0..4u8 {
			incref(&db, &s, &hash, scheme, idx);
			s.put(&hash, scheme.id(), idx, len, &shards[idx as usize])
				.unwrap();
		}
		// shards 1 and 3 lose their last reference, and their delay is over
		for idx in [1u8, 3] {
			decref(&db, &s, &hash, scheme, idx);
			s.counters
				.force_deletable_at(&ShardStore::key(&hash, scheme, idx), 1);
		}
		// shard 2 lost its reference but the delay has not passed
		decref(&db, &s, &hash, scheme, 2);

		let mut cursor = None;
		let mut total = 0;
		loop {
			let (next, n) = s.gc_step(cursor, 2).unwrap();
			total += n;
			match next {
				Some(c) => cursor = Some(c),
				None => break,
			}
		}
		assert_eq!(total, 2);
		let present = |idx: u8| {
			matches!(
				s.get(&hash, scheme.id(), idx).unwrap(),
				ShardRead::Found { .. }
			)
		};
		assert!(present(0), "still referenced");
		assert!(!present(1), "unreferenced and past its delay");
		assert!(present(2), "unreferenced but within its delay");
		assert!(!present(3));
		// the counters of the deleted shards are gone too
		assert!(!s
			.counters
			.get(&ShardStore::key(&hash, scheme, 1))
			.unwrap()
			.is_needed());
		// a second pass finds nothing
		assert_eq!(s.gc_step(None, 100).unwrap().1, 0);
	}

	fn scrub_worker_with(n: u32) -> (mktemp::Temp, ShardScrubWorker, Arc<ShardScrubControl>) {
		let (d, _db, s, _hash, scheme, shards, len) = store();
		let s = Arc::new(s);
		for i in 0..n {
			let h = blake2sum(&i.to_be_bytes());
			s.put(&h, scheme.id(), 0, len, &shards[0]).unwrap();
		}
		let control = Arc::new(ShardScrubControl::default());
		let mut w = ShardScrubWorker::new(s, control.clone());
		w.next_pass = tokio::time::Instant::now();
		(d, w, control)
	}

	async fn work(w: &mut ShardScrubWorker) -> garage_util::background::WorkerState {
		use garage_util::background::Worker;
		let (_tx, mut rx) = tokio::sync::watch::channel(false);
		w.work(&mut rx).await.unwrap()
	}

	#[tokio::test]
	async fn a_paused_shard_scrub_reads_nothing_until_resumed() {
		let (_d, mut w, control) = scrub_worker_with(3);
		control.pause(std::time::Duration::from_secs(3600));
		assert!(matches!(
			work(&mut w).await,
			garage_util::background::WorkerState::Idle
		));
		assert_eq!(w.good, 0);
		assert!(w.queue.is_none());
		control.resume();
		work(&mut w).await;
		assert_eq!(w.good, 3);
	}

	#[tokio::test]
	async fn a_cancelled_shard_scrub_drops_the_pass_and_waits_for_the_next() {
		let (_d, mut w, control) = scrub_worker_with(40);
		// the first batch reads 32 files and leaves 8
		work(&mut w).await;
		assert_eq!(w.good, 32);
		assert_eq!(w.queue.as_ref().unwrap().len(), 8);
		control.cancel();
		assert!(matches!(
			work(&mut w).await,
			garage_util::background::WorkerState::Idle
		));
		assert!(w.queue.is_none());
		assert_eq!(w.good, 32);
		// not started again before its time
		assert!(w.next_pass > tokio::time::Instant::now());
		work(&mut w).await;
		assert!(w.queue.is_none());
		// `start` brings the next pass
		control.start();
		w.next_pass = tokio::time::Instant::now();
		work(&mut w).await;
		assert_eq!(w.good, 32);
	}

	#[test]
	fn a_file_nobody_refers_to_is_swept_when_old_enough_and_only_then() {
		let (_d, db, s, hash, scheme, shards, len) = store();
		for idx in 0..3u8 {
			s.put(&hash, scheme.id(), idx, len, &shards[idx as usize])
				.unwrap();
		}
		// shard 0 is referenced; 1 and 2 are left over
		incref(&db, &s, &hash, scheme, 0);
		// too young: nothing goes
		assert_eq!(
			s.orphan_sweep(std::time::Duration::from_secs(3600))
				.unwrap(),
			0
		);
		assert_eq!(s.shard_paths().unwrap().len(), 3);
		// old enough: only the unreferenced ones
		assert_eq!(s.orphan_sweep(std::time::Duration::ZERO).unwrap(), 2);
		let left = s.shard_paths().unwrap();
		assert_eq!(left.len(), 1);
		assert!(left[0].to_string_lossy().ends_with(".s00"));
	}

	#[test]
	fn a_shard_which_is_no_longer_mine_is_found_and_released() {
		let (_d, db, s, hash, scheme, shards, len) = store();
		for idx in 0..4u8 {
			incref(&db, &s, &hash, scheme, idx);
			s.put(&hash, scheme.id(), idx, len, &shards[idx as usize])
				.unwrap();
		}
		// the slots of shards 1 and 2 moved elsewhere
		let mine = |k: &ShardKey| k.idx != 1 && k.idx != 2;
		let (_, strays) = s.stray_step(None, 100, mine).unwrap();
		let idxs: Vec<u8> = strays.iter().map(|k| k.idx).collect();
		assert_eq!(idxs, vec![1, 2]);
		for k in &strays {
			assert!(s.counters.release(k).unwrap());
		}
		// released: no longer found, and the file goes after the delay
		assert!(s.stray_step(None, 100, mine).unwrap().1.is_empty());
		for idx in [1u8, 2] {
			s.counters
				.force_deletable_at(&ShardStore::key(&hash, scheme, idx), 1);
		}
		assert_eq!(s.gc_step(None, 100).unwrap().1, 2);
		assert!(matches!(
			s.get(&hash, scheme.id(), 0).unwrap(),
			ShardRead::Found { .. }
		));
		assert!(matches!(
			s.get(&hash, scheme.id(), 1).unwrap(),
			ShardRead::Missing
		));
	}

	#[test]
	fn the_search_finds_referenced_shards_which_are_missing_or_damaged() {
		let (_d, db, s, hash, scheme, shards, len) = store();
		for idx in 0..4u8 {
			incref(&db, &s, &hash, scheme, idx);
		}
		// 0 present, 1 never written, 2 present but damaged, 3 present
		for idx in [0u8, 2, 3] {
			s.put(&hash, scheme.id(), idx, len, &shards[idx as usize])
				.unwrap();
		}
		let path = s.dir.join(ec_store::file_name(&hash, scheme, 2));
		let mut bytes = std::fs::read(&path).unwrap();
		let last = bytes.len() - 1;
		bytes[last] ^= 1;
		std::fs::write(&path, bytes).unwrap();

		let mut cursor = None;
		let mut found = vec![];
		loop {
			let (next, mut m) = s.missing_step(cursor, 2).unwrap();
			found.append(&mut m);
			match next {
				Some(c) => cursor = Some(c),
				None => break,
			}
		}
		let idxs: Vec<u8> = found.iter().map(|k| k.idx).collect();
		assert_eq!(idxs, vec![1, 2]);
		// once rebuilt, nothing is missing
		for idx in [1u8, 2] {
			s.put(&hash, scheme.id(), idx, len, &shards[idx as usize])
				.unwrap();
		}
		assert!(s.missing_step(None, 100).unwrap().1.is_empty());
	}

	#[test]
	fn an_unreferenced_shard_is_deleted_only_after_the_delay() {
		let (_d, db, s, hash, scheme, shards, len) = store();
		incref(&db, &s, &hash, scheme, 0);
		s.put(&hash, scheme.id(), 0, len, &shards[0]).unwrap();
		assert!(!s.delete_if_unreferenced(&hash, scheme.id(), 0).unwrap());
		decref(&db, &s, &hash, scheme, 0);
		// zero references, but the delay has not passed
		assert!(!s.delete_if_unreferenced(&hash, scheme.id(), 0).unwrap());
		assert!(matches!(
			s.get(&hash, scheme.id(), 0).unwrap(),
			ShardRead::Found { .. }
		));
	}
}
