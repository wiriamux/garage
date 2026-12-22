// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The single thread which writes the log. After any I/O error it is poisoned:
//! the state of the file is unknown, so nothing is acknowledged anymore.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use crate::format::*;
use crate::segment::*;
use crate::WalError;

const MAX_BATCH_ITEMS: usize = 256;

pub(crate) struct Append {
	pub lsn: u64,
	pub kind: u8,
	pub body: Vec<u8>,
	pub resp: oneshot::Sender<Result<u64, WalError>>,
}

pub(crate) enum WriterMsg {
	Append(Append),
	Checkpoint {
		target_lsn: u64,
		resp: oneshot::Sender<Result<(), WalError>>,
	},
	Shutdown,
}

/// State shared with the callers
#[derive(Default)]
pub(crate) struct Shared {
	/// Last durable LSN
	pub durable_lsn: AtomicU64,
	pub checkpoint_lsn: AtomicU64,
	pub bytes_since_checkpoint: AtomicU64,
	/// Size of all segments
	pub live_bytes: AtomicU64,
	pub poisoned: OnceLock<String>,
}

impl Shared {
	pub fn poisoned_error(&self) -> Option<WalError> {
		self.poisoned.get().map(|m| WalError::Poisoned(m.clone()))
	}

	fn poison(&self, cause: &WalError) -> WalError {
		let message = cause.to_string();
		tracing::error!(
			"The WAL cannot be written anymore, all writes will be refused until restart: {}",
			message
		);
		let _ = self.poisoned.set(message);
		self.poisoned_error().unwrap()
	}
}

/// A segment which is not written anymore
pub(crate) struct Closed {
	pub segment_id: u64,
	pub max_lsn: u64,
	pub size: u64,
}

pub(crate) struct WriterState {
	pub dir: PathBuf,
	pub wal_id: WalId,
	pub segment_size: usize,
	pub max_batch_bytes: usize,
	pub group_commit_max_delay: Duration,
	pub next_lsn: u64,
	pub next_segment_id: u64,
	pub active: Option<ActiveSegment>,
	pub closed: Vec<Closed>,
	pub shared: Arc<Shared>,
}

impl WriterState {
	pub fn run(mut self, rx: mpsc::Receiver<WriterMsg>) {
		let mut carried = None;
		loop {
			let msg = match carried.take() {
				Some(msg) => msg,
				None => match rx.recv() {
					Ok(msg) => msg,
					Err(_) => break,
				},
			};
			match msg {
				WriterMsg::Shutdown => break,
				WriterMsg::Checkpoint { target_lsn, resp } => {
					let _ = resp.send(self.checkpoint(target_lsn));
				}
				WriterMsg::Append(first) => {
					let batch = self.collect(first, &rx, &mut carried);
					self.flush(batch);
				}
			}
		}
	}

	/// Group commit: gather appends for a short while, up to the batch caps.
	/// Anything else which arrives is carried over to the next round.
	fn collect(
		&self,
		first: Append,
		rx: &mpsc::Receiver<WriterMsg>,
		carried: &mut Option<WriterMsg>,
	) -> Vec<Append> {
		let mut bytes = first.body.len() + RECORD_HEADER_SIZE;
		let mut batch = vec![first];
		let deadline = Instant::now() + self.group_commit_max_delay;
		while batch.len() < MAX_BATCH_ITEMS && bytes < self.max_batch_bytes {
			let now = Instant::now();
			let next = if now < deadline {
				rx.recv_timeout(deadline - now).ok()
			} else {
				rx.try_recv().ok()
			};
			match next {
				Some(WriterMsg::Append(a)) => {
					let size = a.body.len() + RECORD_HEADER_SIZE;
					if bytes + size > self.max_batch_bytes {
						*carried = Some(WriterMsg::Append(a));
						break;
					}
					bytes += size;
					batch.push(a);
				}
				Some(other) => {
					*carried = Some(other);
					break;
				}
				None if now >= deadline => break,
				None => (),
			}
		}
		batch
	}

	fn flush(&mut self, batch: Vec<Append>) {
		let result = match self.shared.poisoned_error() {
			Some(e) => Err(e),
			None => self.write(&batch).map_err(|e| self.shared.poison(&e)),
		};
		for append in batch {
			let _ = append.resp.send(match &result {
				Ok(()) => Ok(append.lsn),
				Err(e) => Err(WalError::Poisoned(e.to_string())),
			});
		}
	}

	fn write(&mut self, batch: &[Append]) -> Result<(), WalError> {
		let first_lsn = batch[0].lsn;
		let last_lsn = batch[batch.len() - 1].lsn;
		let bytes: usize = batch
			.iter()
			.map(|a| a.body.len() + RECORD_HEADER_SIZE)
			.sum();

		let rotate = match &self.active {
			None => true,
			Some(s) => s.size > SEGMENT_HEADER_SIZE && s.size + bytes > self.segment_size,
		};
		if rotate {
			self.close_active()?;
			let header = SegmentHeader {
				segment_id: self.next_segment_id,
				first_lsn,
				wal_id: self.wal_id,
			};
			self.active = Some(ActiveSegment::create_new(&self.dir, header)?);
			self.next_segment_id += 1;
			self.shared
				.live_bytes
				.fetch_add(SEGMENT_HEADER_SIZE as u64, Ordering::Relaxed);
		}

		let segment = self.active.as_mut().expect("active segment exists");
		let mut buf = Vec::with_capacity(bytes);
		for (index, append) in batch.iter().enumerate() {
			let flags = if index + 1 == batch.len() {
				FLAG_BATCH_END
			} else {
				0
			};
			encode_frame(
				&segment.salt,
				append.lsn,
				append.kind,
				flags,
				index as u16,
				&append.body,
				&mut buf,
			)?;
		}

		let size_before = segment.size;
		if let Err(e) = segment.append_and_sync(&buf, last_lsn) {
			segment.discard_after(size_before);
			return Err(e);
		}

		let mut marker = Vec::with_capacity(RECORD_HEADER_SIZE);
		encode_frame(&segment.salt, last_lsn, KIND_COMMIT, 0, 0, &[], &mut marker)?;
		segment.append(&marker)?;

		self.next_lsn = last_lsn + 1;
		let written = (buf.len() + marker.len()) as u64;
		self.shared.live_bytes.fetch_add(written, Ordering::Relaxed);
		self.shared
			.bytes_since_checkpoint
			.fetch_add(written, Ordering::Relaxed);
		self.shared.durable_lsn.store(last_lsn, Ordering::Release);
		Ok(())
	}

	fn close_active(&mut self) -> Result<(), WalError> {
		if let Some(previous) = self.active.take() {
			previous.file.sync_all()?;
			self.closed.push(Closed {
				segment_id: previous.segment_id,
				max_lsn: previous.max_lsn,
				size: previous.size as u64,
			});
		}
		Ok(())
	}

	fn checkpoint(&mut self, target_lsn: u64) -> Result<(), WalError> {
		if let Some(e) = self.shared.poisoned_error() {
			return Err(e);
		}
		garage_failpoint::hit_scoped("wal.checkpoint.meta", &self.dir)?;
		let meta = CheckpointMeta {
			checkpoint_lsn: target_lsn.max(self.shared.checkpoint_lsn.load(Ordering::Acquire)),
			checkpoint_segment_id: self.next_segment_id.saturating_sub(1),
			wal_id: self.wal_id,
		};
		write_file_atomic(&self.dir, CHECKPOINT_META_FILE, &meta.encode())?;
		self.shared
			.checkpoint_lsn
			.store(meta.checkpoint_lsn, Ordering::Release);

		// The database may be ahead of the log: never reuse its numbers
		self.next_lsn = self.next_lsn.max(meta.checkpoint_lsn + 1);
		if self
			.active
			.as_ref()
			.is_some_and(|s| s.max_lsn <= meta.checkpoint_lsn)
		{
			self.close_active().map_err(|e| self.shared.poison(&e))?;
		}

		// Remove covered segments, oldest first so that no hole can appear
		while let Some(segment) = self.closed.first() {
			if segment.max_lsn > meta.checkpoint_lsn {
				break;
			}
			let path = segment_path(&self.dir, segment.segment_id);
			if let Err(e) = std::fs::remove_file(&path) {
				if e.kind() != std::io::ErrorKind::NotFound {
					tracing::warn!("Failed to remove WAL segment `{}`: {}", path.display(), e);
					break;
				}
			}
			self.shared
				.live_bytes
				.fetch_sub(segment.size, Ordering::Relaxed);
			self.closed.remove(0);
		}
		sync_dir(&self.dir)?;
		self.shared
			.bytes_since_checkpoint
			.store(0, Ordering::Relaxed);
		Ok(())
	}
}
