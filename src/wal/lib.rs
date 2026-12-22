// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

pub mod format;
pub mod format1;
pub mod recovery;
pub mod segment;
mod writer;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use thiserror::Error;
use tokio::sync::oneshot;

pub use format::{CheckpointMeta, WalDbOp, WalId, WalPayload, WalRecord};
pub use recovery::{lock_dir, Recovery, WalLock};
pub use segment::create_dir_all_durable;
use segment::{write_file_atomic, ActiveSegment, WAL_ID_FILE};
use writer::{Append, Closed, Shared, WriterMsg, WriterState};

#[derive(Debug, Error)]
pub enum WalError {
	#[error("WAL I/O error: {0}")]
	Io(#[from] std::io::Error),
	#[error("WAL corruption: {0}")]
	Corruption(String),
	#[error("unsupported WAL: {0}")]
	Unsupported(String),
	#[error("WAL lock held: {0}")]
	LockHeld(String),
	#[error("WAL invalid input: {0}")]
	InvalidInput(String),
	#[error("WAL is poisoned after an I/O error, restart Garage: {0}")]
	Poisoned(String),
	#[error("WAL is full ({size} bytes, max_size = {max}): checkpoints are not progressing")]
	Full { size: u64, max: u64 },
	#[error("WAL writer thread stopped")]
	WriterStopped,
}

#[derive(Debug, Clone)]
pub struct WalOptions {
	pub segment_size: usize,
	pub group_commit_max_delay: Duration,
	/// Size at which a group commit batch is written without waiting further
	pub max_batch_bytes: usize,
	/// Total size of the segments beyond which appends are refused
	pub max_size: u64,
}

impl Default for WalOptions {
	fn default() -> Self {
		Self {
			segment_size: 64 * 1024 * 1024,
			group_commit_max_delay: Duration::from_millis(1),
			max_batch_bytes: 4 * 1024 * 1024,
			max_size: 1024 * 1024 * 1024,
		}
	}
}

/// What a log directory holds, without opening it for writing
#[derive(Debug, Clone, Copy)]
pub struct Inspection {
	pub id: WalId,
	pub checkpoint_lsn: u64,
	/// Highest LSN known to the log
	pub max_lsn: u64,
	/// Number of records which a replay would act on
	pub unapplied: usize,
}

impl Inspection {
	/// Whether anything was ever logged here
	pub fn has_history(&self) -> bool {
		self.checkpoint_lsn > 0 || self.max_lsn > 0
	}
}

/// Check a log directory without changing it. `None` if there is no log.
pub fn inspect(dir: impl AsRef<Path>) -> Result<Option<Inspection>, WalError> {
	let dir = dir.as_ref();
	if !dir.is_dir() {
		return Ok(None);
	}
	let _lock = lock_dir(dir)?;
	Ok(recovery::scan(dir)?.map(|s| Inspection {
		id: s.id.expect("a scanned log has an identity"),
		checkpoint_lsn: s.checkpoint.checkpoint_lsn,
		max_lsn: s.max_lsn,
		unapplied: s.unapplied,
	}))
}

pub struct Wal {
	dir: PathBuf,
	id: WalId,
	max_size: u64,
	tx: mpsc::Sender<WriterMsg>,
	/// The next LSN. Held while a record is given its number and queued, so
	/// that the log order is the order of the numbers.
	sequencer: Mutex<u64>,
	/// Records which are logged but not applied yet
	unapplied: Arc<Mutex<BTreeSet<u64>>>,
	/// Last record which changes anything on replay
	last_data_lsn: AtomicU64,
	shared: Arc<Shared>,
	writer: Mutex<Option<JoinHandle<()>>>,
	_lock: WalLock,
}

/// Exclusive right to append the next record
pub struct Reservation<'a> {
	wal: &'a Wal,
	next: MutexGuard<'a, u64>,
}

/// A record which has been queued but may not be durable yet
pub struct Ticket {
	pub lsn: u64,
	rx: oneshot::Receiver<Result<u64, WalError>>,
}

/// Keeps checkpoints behind a record until this is dropped, i.e. until the
/// effect of the record has been applied
pub struct ApplyGuard {
	lsn: u64,
	set: Arc<Mutex<BTreeSet<u64>>>,
}

impl Drop for ApplyGuard {
	fn drop(&mut self) {
		self.set.lock().unwrap().remove(&self.lsn);
	}
}

/// Run a blocking wait without starving the other tasks of a tokio worker
fn blocking<R>(f: impl FnOnce() -> R) -> R {
	use tokio::runtime::{Handle, RuntimeFlavor};
	match Handle::try_current() {
		Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => tokio::task::block_in_place(f),
		_ => f(),
	}
}

impl Ticket {
	/// Wait until the record is durable
	pub fn wait(self) -> Result<u64, WalError> {
		let rx = self.rx;
		blocking(|| futures_lite_block_on(rx)).map_err(|_| WalError::WriterStopped)?
	}

	/// Wait until the record is durable
	pub async fn wait_async(self) -> Result<u64, WalError> {
		self.rx.await.map_err(|_| WalError::WriterStopped)?
	}
}

/// Block the current thread on a oneshot receiver, inside or outside a runtime
/// (`blocking_recv` panics inside a current-thread runtime)
fn futures_lite_block_on<F: std::future::Future>(f: F) -> F::Output {
	use std::task::{Context, Poll, Wake, Waker};

	struct Unpark(std::thread::Thread);
	impl Wake for Unpark {
		fn wake(self: Arc<Self>) {
			self.0.unpark();
		}
	}

	let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
	let mut cx = Context::from_waker(&waker);
	let mut f = std::pin::pin!(f);
	loop {
		if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
			return v;
		}
		std::thread::park();
	}
}

impl Reservation<'_> {
	/// The number which the record will get
	pub fn lsn(&self) -> u64 {
		*self.next
	}

	/// Queue the record. The reservation is released; wait on the ticket for
	/// durability.
	pub fn submit(mut self, payload: WalPayload) -> Result<Ticket, WalError> {
		let mut body = Vec::new();
		payload.encode_body(&mut body)?;
		let kind = payload.kind();
		let lsn = *self.next;
		let (resp, rx) = oneshot::channel();
		self.wal
			.tx
			.send(WriterMsg::Append(Append {
				lsn,
				kind,
				body,
				resp,
			}))
			.map_err(|_| WalError::WriterStopped)?;
		*self.next += 1;
		if format::is_data_kind(kind) {
			self.wal.last_data_lsn.store(lsn, Ordering::Release);
		}
		Ok(Ticket { lsn, rx })
	}

	/// Queue a record whose effect the caller still has to apply
	pub fn submit_tracked(self, payload: WalPayload) -> Result<(Ticket, ApplyGuard), WalError> {
		let guard = ApplyGuard {
			lsn: self.lsn(),
			set: self.wal.unapplied.clone(),
		};
		guard.set.lock().unwrap().insert(guard.lsn);
		let ticket = self.submit(payload)?;
		Ok((ticket, guard))
	}
}

impl Wal {
	/// Open (creating it if needed) and check a log. A torn tail is truncated;
	/// damage to durable records is an error.
	pub fn open(
		dir: impl AsRef<Path>,
		opts: WalOptions,
	) -> Result<(Arc<Self>, Recovery), WalError> {
		let dir = dir.as_ref().to_path_buf();
		create_dir_all_durable(&dir)?;
		let lock = lock_dir(&dir)?;

		// Leftovers of interrupted atomic writes
		for entry in std::fs::read_dir(&dir)?.flatten() {
			let name = entry.file_name();
			let is_ours = name.to_str().is_some_and(|n| {
				n.strip_suffix(".tmp").is_some_and(|base| {
					base == WAL_ID_FILE
						|| base == segment::CHECKPOINT_META_FILE
						|| segment::parse_segment_id(base).is_some()
				})
			});
			if is_ours {
				let _ = std::fs::remove_file(entry.path());
			}
		}

		let mut scan = match recovery::scan(&dir)? {
			Some(scan) => scan,
			None => {
				let id: WalId = rand::random();
				write_file_atomic(&dir, WAL_ID_FILE, &format::encode_id_file(&id))?;
				recovery::scan(&dir)?.expect("the log was just created")
			}
		};
		recovery::repair(&dir, &mut scan)?;

		let id = scan.id.expect("a scanned log has an identity");
		let checkpoint_lsn = scan.checkpoint.checkpoint_lsn;
		let next_lsn = scan.max_lsn.max(checkpoint_lsn) + 1;

		let shared = Arc::new(Shared::default());
		shared.durable_lsn.store(next_lsn - 1, Ordering::Relaxed);
		shared
			.checkpoint_lsn
			.store(checkpoint_lsn, Ordering::Relaxed);
		let total: u64 = scan.segments.iter().map(|s| s.len as u64).sum();
		shared.live_bytes.store(total, Ordering::Relaxed);
		if scan.unapplied > 0 {
			shared
				.bytes_since_checkpoint
				.store(total, Ordering::Relaxed);
		}

		// Keep writing into the last segment, unless numbering has to jump
		let active = match scan.segments.last() {
			Some(s) if s.next_lsn == next_lsn => Some(ActiveSegment::open_existing(
				&dir,
				&s.header,
				s.len,
				next_lsn - 1,
			)?),
			_ => None,
		};
		let closed = scan
			.segments
			.iter()
			.take(scan.segments.len() - usize::from(active.is_some()))
			.map(|s| Closed {
				segment_id: s.header.segment_id,
				max_lsn: s.next_lsn - 1,
				size: s.len as u64,
			})
			.collect();

		let (tx, rx) = mpsc::channel();
		let state = WriterState {
			dir: dir.clone(),
			wal_id: id,
			segment_size: opts.segment_size.max(4096),
			max_batch_bytes: opts.max_batch_bytes,
			group_commit_max_delay: opts.group_commit_max_delay,
			next_lsn,
			next_segment_id: scan.max_segment_id + 1,
			active,
			closed,
			shared: shared.clone(),
		};
		let writer = std::thread::Builder::new()
			.name("garage-wal-writer".into())
			.spawn(move || state.run(rx))?;

		let recovery = Recovery {
			segments: scan.segments,
			checkpoint_lsn,
			max_lsn: scan.max_lsn,
			unapplied: scan.unapplied,
		};
		let wal = Arc::new(Self {
			dir,
			id,
			max_size: opts.max_size,
			tx,
			sequencer: Mutex::new(next_lsn),
			unapplied: Default::default(),
			last_data_lsn: AtomicU64::new(scan.last_data_lsn),
			shared,
			writer: Mutex::new(Some(writer)),
			_lock: lock,
		});
		Ok((wal, recovery))
	}

	/// [`Wal::open`], with all records to replay collected in memory
	pub fn open_and_recover(
		dir: impl AsRef<Path>,
		opts: WalOptions,
	) -> Result<(Arc<Self>, Vec<WalRecord>), WalError> {
		let (wal, recovery) = Self::open(dir, opts)?;
		let mut records = Vec::new();
		recovery.for_each::<WalError>(|r| {
			records.push(r);
			Ok(())
		})?;
		Ok((wal, records))
	}

	pub fn dir(&self) -> &Path {
		&self.dir
	}

	pub fn id(&self) -> WalId {
		self.id
	}

	/// Last durable LSN
	pub fn current_lsn(&self) -> u64 {
		self.shared.durable_lsn.load(Ordering::Acquire)
	}

	pub fn checkpoint_lsn(&self) -> u64 {
		self.shared.checkpoint_lsn.load(Ordering::Acquire)
	}

	pub fn bytes_since_checkpoint(&self) -> u64 {
		self.shared.bytes_since_checkpoint.load(Ordering::Relaxed)
	}

	/// Whether something was logged which no checkpoint covers
	pub fn needs_checkpoint(&self) -> bool {
		self.last_data_lsn.load(Ordering::Acquire) > self.checkpoint_lsn()
	}

	fn lock_sequencer(&self) -> MutexGuard<'_, u64> {
		self.sequencer.lock().unwrap_or_else(|e| e.into_inner())
	}

	/// Take the right to append the next record. Fails if the log is poisoned
	/// or full, before the caller has changed anything.
	pub fn reserve(&self) -> Result<Reservation<'_>, WalError> {
		if let Some(e) = self.shared.poisoned_error() {
			return Err(e);
		}
		let size = self.shared.live_bytes.load(Ordering::Relaxed);
		if size >= self.max_size {
			return Err(WalError::Full {
				size,
				max: self.max_size,
			});
		}
		Ok(Reservation {
			wal: self,
			next: self.lock_sequencer(),
		})
	}

	/// The highest LSN whose effects, and those of all records before it, have
	/// been applied
	pub fn safe_checkpoint_lsn(&self) -> u64 {
		let next = self.lock_sequencer();
		match self.unapplied.lock().unwrap().first() {
			Some(lsn) => lsn - 1,
			None => *next - 1,
		}
	}

	pub fn append_sync(&self, payload: WalPayload) -> Result<u64, WalError> {
		self.reserve()?.submit(payload)?.wait()
	}

	pub async fn append_async(&self, payload: WalPayload) -> Result<u64, WalError> {
		let ticket = self.reserve()?.submit(payload)?;
		ticket.wait_async().await
	}

	/// Make a record durable, and hold checkpoints behind it until the guard is
	/// dropped
	pub async fn append_tracked(&self, payload: WalPayload) -> Result<(u64, ApplyGuard), WalError> {
		let (ticket, guard) = self.reserve()?.submit_tracked(payload)?;
		Ok((ticket.wait_async().await?, guard))
	}

	pub fn append_db_ops(&self, ops: Vec<WalDbOp>) -> Result<u64, WalError> {
		self.append_sync(WalPayload::DbBatch(ops))
	}

	pub async fn append_block_inline(
		&self,
		hash: [u8; 32],
		data: Vec<u8>,
	) -> Result<u64, WalError> {
		self.append_async(WalPayload::BlockInline { hash, data })
			.await
	}

	pub async fn append_block_staged(
		&self,
		hash: [u8; 32],
		stage_path: PathBuf,
		tgt_path: PathBuf,
	) -> Result<u64, WalError> {
		self.append_async(WalPayload::BlockStaged {
			hash,
			stage_path,
			tgt_path,
		})
		.await
	}

	fn send_checkpoint(
		&self,
		target_lsn: u64,
	) -> Result<oneshot::Receiver<Result<(), WalError>>, WalError> {
		let (resp, rx) = oneshot::channel();
		let mut next = self.lock_sequencer();
		self.tx
			.send(WriterMsg::Checkpoint { target_lsn, resp })
			.map_err(|_| WalError::WriterStopped)?;
		*next = (*next).max(target_lsn + 1);
		Ok(rx)
	}

	/// Append the checkpoint record. Not subject to `max_size`: this is what
	/// makes room.
	fn record_checkpoint(&self, target_lsn: u64) -> Result<Ticket, WalError> {
		Reservation {
			wal: self,
			next: self.lock_sequencer(),
		}
		.submit(WalPayload::Checkpoint { lsn: target_lsn })
	}

	/// Declare everything up to `target_lsn` applied and durable elsewhere
	pub fn checkpoint_sync(&self, target_lsn: u64) -> Result<(), WalError> {
		let rx = self.send_checkpoint(target_lsn)?;
		blocking(|| futures_lite_block_on(rx)).map_err(|_| WalError::WriterStopped)??;
		self.record_checkpoint(target_lsn)?.wait()?;
		Ok(())
	}

	/// Declare everything up to `target_lsn` applied and durable elsewhere
	pub async fn checkpoint_async(&self, target_lsn: u64) -> Result<(), WalError> {
		self.send_checkpoint(target_lsn)?
			.await
			.map_err(|_| WalError::WriterStopped)??;
		self.record_checkpoint(target_lsn)?.wait_async().await?;
		Ok(())
	}
}

impl Drop for Wal {
	fn drop(&mut self) {
		let _ = self.tx.send(WriterMsg::Shutdown);
		if let Some(handle) = self.writer.lock().unwrap().take() {
			let _ = handle.join();
		}
	}
}

#[cfg(test)]
mod compat_tests;
#[cfg(test)]
mod fault_tests;
#[cfg(test)]
mod format_tests;

#[cfg(test)]
mod tests {
	use super::*;
	use crate::format::{encode_record_into, SegmentHeader, SEGMENT_HEADER_SIZE};
	use crate::segment::list_segments;
	use std::fs::File;
	use std::io::Write;

	#[test]
	fn test_wal_roundtrip_and_checkpoint() {
		let dir = mktemp::Temp::new_dir().unwrap();
		let opts = WalOptions {
			segment_size: 4096,
			group_commit_max_delay: Duration::from_millis(0),
			..Default::default()
		};

		let (wal, initial) = Wal::open_and_recover(dir.as_path(), opts.clone()).unwrap();
		assert!(initial.is_empty());

		let mut lsns = Vec::new();
		for i in 0..50u32 {
			let lsn = wal
				.append_db_ops(vec![WalDbOp::Insert {
					tree: "t1".into(),
					key: format!("k{:03}", i).into_bytes(),
					value: vec![b'v'; 200],
				}])
				.unwrap();
			lsns.push(lsn);
		}
		assert_eq!(lsns.first(), Some(&1));
		assert_eq!(lsns.last(), Some(&50));
		assert_eq!(wal.current_lsn(), 50);

		drop(wal);

		// Reopen and verify all 50 records recover
		let (wal, recovered) = Wal::open_and_recover(dir.as_path(), opts.clone()).unwrap();
		assert_eq!(recovered.len(), 50);
		assert_eq!(recovered[0].lsn, 1);
		assert_eq!(recovered[49].lsn, 50);

		// Checkpoint at LSN 30
		wal.checkpoint_sync(30).unwrap();
		drop(wal);

		// Reopen and verify only LSN > 30 are returned
		let (_wal, recovered_after_ckpt) = Wal::open_and_recover(dir.as_path(), opts).unwrap();
		let checkpoint = recovered_after_ckpt.last().cloned().unwrap();
		assert_eq!(checkpoint.payload, WalPayload::Checkpoint { lsn: 30 });
		let recovered_after_ckpt = &recovered_after_ckpt[..recovered_after_ckpt.len() - 1];
		assert_eq!(recovered_after_ckpt.len(), 20);
		assert_eq!(recovered_after_ckpt[0].lsn, 31);
		assert_eq!(recovered_after_ckpt[19].lsn, 50);
	}

	#[test]
	fn test_torn_tail_every_byte_offset() {
		let base_dir = mktemp::Temp::new_dir().unwrap();
		let opts = WalOptions {
			segment_size: 64 * 1024,
			group_commit_max_delay: Duration::from_millis(0),
			..Default::default()
		};

		let (wal, _) = Wal::open_and_recover(base_dir.as_path(), opts.clone()).unwrap();
		wal.append_db_ops(vec![WalDbOp::Insert {
			tree: "t".into(),
			key: b"k1".to_vec(),
			value: b"v1".to_vec(),
		}])
		.unwrap();
		drop(wal);

		let segs = list_segments(base_dir.as_path()).unwrap();
		assert_eq!(segs.len(), 1);
		let clean_bytes = std::fs::read(&segs[0].1).unwrap();

		// Encode a second record to append as a torn tail at every byte offset
		let mut second_rec = Vec::new();
		let salt = SegmentHeader::decode(&clean_bytes).unwrap().salt();
		encode_record_into(
			&salt,
			2,
			&WalPayload::BlockInline {
				hash: [0xAB; 32],
				data: vec![0xCD; 64],
			},
			&mut second_rec,
		)
		.unwrap();

		for cut in 1..second_rec.len() {
			let test_dir = mktemp::Temp::new_dir().unwrap();
			let seg_path = test_dir.as_path().join(segs[0].1.file_name().unwrap());
			{
				std::fs::copy(
					base_dir.as_path().join("wal.id"),
					test_dir.as_path().join("wal.id"),
				)
				.unwrap();
				let mut f = File::create(&seg_path).unwrap();
				f.write_all(&clean_bytes).unwrap();
				f.write_all(&second_rec[..cut]).unwrap();
				f.sync_all().unwrap();
			}

			let (_wal, recovered) =
				Wal::open_and_recover(test_dir.as_path(), opts.clone()).unwrap();
			assert_eq!(recovered.len(), 1, "failed at torn cut {}", cut);
			assert_eq!(recovered[0].lsn, 1);

			// File should have been truncated back to clean_bytes.len()
			let after_len = std::fs::metadata(&seg_path).unwrap().len() as usize;
			assert_eq!(after_len, clean_bytes.len(), "not truncated at cut {}", cut);
		}
	}

	#[test]
	fn test_mid_log_bit_flip_fails_closed() {
		let dir = mktemp::Temp::new_dir().unwrap();
		let opts = WalOptions {
			segment_size: 4096,
			group_commit_max_delay: Duration::from_millis(0),
			..Default::default()
		};

		let (wal, _) = Wal::open_and_recover(dir.as_path(), opts.clone()).unwrap();
		// Write enough records to span multiple segments
		for i in 0..30u32 {
			wal.append_db_ops(vec![WalDbOp::Insert {
				tree: "t".into(),
				key: format!("k{}", i).into_bytes(),
				value: vec![0x55; 300],
			}])
			.unwrap();
		}
		drop(wal);

		let segs = list_segments(dir.as_path()).unwrap();
		assert!(
			segs.len() >= 2,
			"expected >= 2 segments, got {}",
			segs.len()
		);

		// Flip a bit in the first (non-last) segment payload
		let mut first_seg = std::fs::read(&segs[0].1).unwrap();
		let flip_idx = SEGMENT_HEADER_SIZE + 25;
		first_seg[flip_idx] ^= 0x01;
		std::fs::write(&segs[0].1, &first_seg).unwrap();

		let res = Wal::open_and_recover(dir.as_path(), opts);
		assert!(
			matches!(res, Err(WalError::Corruption(_))),
			"expected Corruption error on mid-log bit flip"
		);
	}

	#[test]
	fn test_crash_during_recovery_idempotency() {
		let dir = mktemp::Temp::new_dir().unwrap();
		let opts = WalOptions {
			segment_size: 64 * 1024,
			group_commit_max_delay: Duration::from_millis(0),
			..Default::default()
		};

		let (wal, _) = Wal::open_and_recover(dir.as_path(), opts.clone()).unwrap();
		wal.append_db_ops(vec![WalDbOp::Insert {
			tree: "t".into(),
			key: b"k1".to_vec(),
			value: b"v1".to_vec(),
		}])
		.unwrap();
		drop(wal);

		// Append partial garbage to last segment
		let segs = list_segments(dir.as_path()).unwrap();
		let mut f = std::fs::OpenOptions::new()
			.append(true)
			.open(&segs[0].1)
			.unwrap();
		f.write_all(&[0xFF; 13]).unwrap();
		drop(f);

		// First recovery truncates torn tail
		let (wal1, rec1) = Wal::open_and_recover(dir.as_path(), opts.clone()).unwrap();
		assert_eq!(rec1.len(), 1);
		drop(wal1);

		// Second recovery (simulating crash right after first recovery) yields identical state
		let (wal2, rec2) = Wal::open_and_recover(dir.as_path(), opts).unwrap();
		assert_eq!(rec1, rec2);
		drop(wal2);
	}

	#[test]
	fn test_wal_lock_exclusivity() {
		let dir = mktemp::Temp::new_dir().unwrap();
		let opts = WalOptions::default();
		let (_wal1, _) = Wal::open_and_recover(dir.as_path(), opts.clone()).unwrap();
		let res2 = Wal::open_and_recover(dir.as_path(), opts);
		assert!(matches!(res2, Err(WalError::LockHeld(_))));
	}

	#[tokio::test]
	async fn test_group_commit_concurrent_stress() {
		let dir = mktemp::Temp::new_dir().unwrap();
		let opts = WalOptions {
			segment_size: 64 * 1024,
			group_commit_max_delay: Duration::from_millis(2),
			..Default::default()
		};
		let (wal, _) = Wal::open_and_recover(dir.as_path(), opts.clone()).unwrap();

		let mut handles = Vec::new();
		for t in 0..16u8 {
			let wal_c = wal.clone();
			handles.push(tokio::spawn(async move {
				let mut out = Vec::new();
				for j in 0..20u8 {
					let mut hash = [0u8; 32];
					hash[0] = t;
					hash[1] = j;
					let lsn = wal_c
						.append_async(WalPayload::BlockInline {
							hash,
							data: vec![t ^ j; 128],
						})
						.await
						.unwrap();
					out.push(lsn);
				}
				out
			}));
		}

		let mut all_lsns = Vec::new();
		for h in handles {
			all_lsns.extend(h.await.unwrap());
		}
		all_lsns.sort();
		all_lsns.dedup();
		assert_eq!(all_lsns.len(), 320);
		assert_eq!(all_lsns[0], 1);
		assert_eq!(all_lsns[319], 320);

		drop(wal);

		let (_wal2, recovered) = Wal::open_and_recover(dir.as_path(), opts).unwrap();
		assert_eq!(recovered.len(), 320);
	}
}
