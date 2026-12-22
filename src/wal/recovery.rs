// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Reading the log back: continuity checks, and telling apart a write which was
//! interrupted by a crash (truncated) from damage to durable records (refused).

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::format::*;
use crate::segment::*;
use crate::WalError;

#[cfg(unix)]
pub(crate) type DirLock = nix::fcntl::Flock<File>;
#[cfg(not(unix))]
pub(crate) type DirLock = File;

/// Exclusive ownership of a WAL directory
pub struct WalLock(#[allow(dead_code)] pub(crate) DirLock);

pub fn lock_dir(dir: &Path) -> Result<WalLock, WalError> {
	let lock_path = dir.join(WAL_LOCK_FILE);
	let file = OpenOptions::new()
		.create(true)
		.read(true)
		.write(true)
		.truncate(false)
		.open(&lock_path)?;
	#[cfg(unix)]
	{
		use nix::fcntl::{Flock, FlockArg};
		Flock::lock(file, FlockArg::LockExclusiveNonblock)
			.map(WalLock)
			.map_err(|(_, errno)| {
				WalError::LockHeld(format!(
					"WAL lock `{}` is already held by another process ({})",
					lock_path.display(),
					errno
				))
			})
	}
	#[cfg(not(unix))]
	{
		let _ = file;
		Err(WalError::Unsupported(
			"the WAL requires a Unix system".into(),
		))
	}
}

/// A segment which passed all checks
#[derive(Debug, Clone)]
pub(crate) struct SegmentInfo {
	pub header: SegmentHeader,
	pub path: PathBuf,
	/// Length of the valid prefix
	pub len: usize,
	pub file_len: usize,
	/// LSN which the record following this segment would have
	pub next_lsn: u64,
}

/// What a read-only pass over a WAL directory found
pub(crate) struct Scan {
	pub id: Option<WalId>,
	pub checkpoint: CheckpointMeta,
	pub segments: Vec<SegmentInfo>,
	/// Trailing segments whose creation was interrupted
	partial: Vec<PathBuf>,
	/// Highest segment number in use
	pub max_segment_id: u64,
	/// Highest LSN known to the log (0 if none)
	pub max_lsn: u64,
	pub last_data_lsn: u64,
	/// Number of records which a replay would act on
	pub unapplied: usize,
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, WalError> {
	match File::open(path) {
		Ok(mut f) => {
			let mut buf = Vec::new();
			f.read_to_end(&mut buf)?;
			Ok(Some(buf))
		}
		Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
		Err(e) => Err(e.into()),
	}
}

/// One valid frame
struct Frame<'a> {
	header: FrameHeader,
	body: &'a [u8],
}

fn frame_at<'a>(data: &'a [u8], offset: usize, salt: &Salt) -> Option<Frame<'a>> {
	if data.len() - offset < RECORD_HEADER_SIZE {
		return None;
	}
	let header = FrameHeader::parse(&data[offset..]);
	if header.kind < KIND_DB_BATCH
		|| header.kind > KIND_COMMIT
		|| header.flags & !FLAG_BATCH_END != 0
		|| header.len > data.len() - offset - RECORD_HEADER_SIZE
	{
		return None;
	}
	let frame = &data[offset..offset + RECORD_HEADER_SIZE + header.len];
	if frame_crc(salt, frame) != header.crc {
		return None;
	}
	Some(Frame {
		header,
		body: &frame[RECORD_HEADER_SIZE..],
	})
}

/// Whether something after a damaged position shows that what was at that
/// position had been made durable: a commit marker (written after the fsync of
/// its batch), or a record of a later batch.
fn durable_beyond(data: &[u8], from: usize, expected: u64, salt: &Salt) -> bool {
	(from..data.len()).any(|offset| {
		// cheap checks first: most offsets are not the start of a frame
		if data.len() - offset < RECORD_HEADER_SIZE {
			return false;
		}
		let h = FrameHeader::parse(&data[offset..]);
		if h.lsn.wrapping_add(1) < expected || h.lsn.wrapping_sub(expected) > u32::MAX as u64 {
			return false;
		}
		match frame_at(data, offset, salt) {
			Some(f) if f.header.kind == KIND_COMMIT => f.header.lsn >= expected,
			Some(f) => f.header.lsn.saturating_sub(f.header.batch_index as u64) > expected,
			None => false,
		}
	})
}

/// Walk the records of a segment. Returns the length of the valid prefix and
/// the next LSN. Records are passed to `visit` in order.
fn walk(
	path: &Path,
	data: &[u8],
	header: &SegmentHeader,
	is_last: bool,
	mut visit: impl FnMut(&FrameHeader, &[u8]) -> Result<(), WalError>,
) -> Result<(usize, u64), WalError> {
	let salt = header.salt();
	let mut offset = SEGMENT_HEADER_SIZE;
	let mut next = header.first_lsn;
	while offset < data.len() {
		let Some(frame) = frame_at(data, offset, &salt) else {
			if !is_last || durable_beyond(data, offset + 1, next, &salt) {
				return Err(WalError::Corruption(format!(
					"WAL segment `{}` is damaged at offset {} (record {}), in front of records \
					 which were made durable. The file has been left untouched.",
					path.display(),
					offset,
					next
				)));
			}
			break;
		};
		let is_marker = frame.header.kind == KIND_COMMIT;
		let expected = if is_marker {
			next.wrapping_sub(1)
		} else {
			next
		};
		if frame.header.lsn != expected {
			return Err(WalError::Corruption(format!(
				"WAL segment `{}`: record at offset {} has LSN {}, expected {}",
				path.display(),
				offset,
				frame.header.lsn,
				expected
			)));
		}
		if !is_marker {
			visit(&frame.header, frame.body)?;
			next += 1;
		}
		offset += RECORD_HEADER_SIZE + frame.header.len;
	}
	Ok((offset, next))
}

/// Read and check a whole WAL directory without changing it.
/// Returns `None` if the directory holds no log at all.
pub(crate) fn scan(dir: &Path) -> Result<Option<Scan>, WalError> {
	if !dir.is_dir() {
		return Ok(None);
	}
	if crate::format1::is_format1(dir)? {
		return Err(WalError::Unsupported(format!(
			"`{}` holds a log of format 1, written by an early pre-release build. Stop the \
			 server and run `garage wal upgrade` to convert it",
			dir.display()
		)));
	}
	let id = read_optional(&dir.join(WAL_ID_FILE))?
		.map(|b| decode_id_file(&b))
		.transpose()?;
	let meta = read_optional(&dir.join(CHECKPOINT_META_FILE))?
		.map(|b| CheckpointMeta::decode(&b))
		.transpose()?;
	let mut files = list_segments(dir)?;
	if id.is_none() {
		if meta.is_none() && files.is_empty() {
			return Ok(None);
		}
		return Err(WalError::Unsupported(format!(
			"`{}` holds a log without `{}`: the file was lost, or this is not a log of this \
			 build",
			dir.display(),
			WAL_ID_FILE
		)));
	}
	let checkpoint = meta.unwrap_or(CheckpointMeta {
		wal_id: id.unwrap(),
		..Default::default()
	});
	if Some(checkpoint.wal_id) != id {
		return Err(WalError::Corruption(
			"checkpoint.meta belongs to another log".into(),
		));
	}

	let max_segment_id = files
		.last()
		.map(|(n, _)| *n)
		.unwrap_or(0)
		.max(checkpoint.checkpoint_segment_id);

	// A segment whose header never reached the disk can only be the last one,
	// and holds nothing
	let mut partial = Vec::new();
	while let Some((_, path)) = files.last() {
		let data = std::fs::read(path)?;
		let unwritten = data.len() <= SEGMENT_HEADER_SIZE || data.iter().all(|b| *b == 0);
		if unwritten && SegmentHeader::decode(&data).is_err() {
			partial.push(path.clone());
			files.pop();
		} else {
			break;
		}
	}

	let mut scan = Scan {
		id,
		checkpoint,
		segments: Vec::with_capacity(files.len()),
		partial,
		max_segment_id,
		max_lsn: 0,
		last_data_lsn: 0,
		unapplied: 0,
	};

	let count = files.len();
	for (index, (segment_id, path)) in files.into_iter().enumerate() {
		let data = std::fs::read(&path)?;
		let header = SegmentHeader::decode(&data).map_err(|e| match e {
			// a log of another version is not a damaged log
			WalError::Unsupported(e) => {
				WalError::Unsupported(format!("segment `{}`: {}", path.display(), e))
			}
			e => WalError::Corruption(format!("segment `{}`: {}", path.display(), e)),
		})?;
		if header.segment_id != segment_id || Some(header.wal_id) != id {
			return Err(WalError::Corruption(format!(
				"segment `{}` does not belong at this place (wrong number or log identity)",
				path.display()
			)));
		}

		// Nothing may be missing, except what a checkpoint covers
		let previous = scan.segments.last();
		if previous.is_some_and(|p| p.header.segment_id + 1 != segment_id) {
			return Err(WalError::Corruption(format!(
				"WAL segment before `{}` is missing",
				path.display()
			)));
		}
		let expected = previous.map(|p| p.next_lsn).unwrap_or(1);
		let gap_covered =
			header.first_lsn > expected && header.first_lsn - 1 <= checkpoint.checkpoint_lsn;
		if header.first_lsn != expected && !gap_covered {
			return Err(WalError::Corruption(format!(
				"WAL segment `{}` starts at record {}, expected {}",
				path.display(),
				header.first_lsn,
				expected
			)));
		}

		let (mut last_data, mut unapplied) = (scan.last_data_lsn, 0);
		let is_last = index + 1 == count;
		let (len, next_lsn) = walk(&path, &data, &header, is_last, |h, _| {
			if is_data_kind(h.kind) {
				last_data = h.lsn;
				if h.lsn > checkpoint.checkpoint_lsn {
					unapplied += 1;
				}
			}
			Ok(())
		})?;
		scan.last_data_lsn = last_data;
		scan.unapplied += unapplied;
		scan.max_lsn = scan.max_lsn.max(next_lsn - 1);
		scan.segments.push(SegmentInfo {
			header,
			path,
			len,
			file_len: data.len(),
			next_lsn,
		});
	}

	Ok(Some(scan))
}

/// Truncate torn tails and set partially created segments aside. Whatever is
/// cut off is kept next to the log.
pub(crate) fn repair(dir: &Path, scan: &mut Scan) -> Result<(), WalError> {
	for path in scan.partial.drain(..) {
		let mut aside = path.clone().into_os_string();
		aside.push(".partial");
		tracing::warn!("Setting aside unfinished WAL segment `{}`", path.display());
		std::fs::rename(&path, aside)?;
		sync_dir(dir)?;
	}
	for segment in &mut scan.segments {
		if segment.len == segment.file_len {
			continue;
		}
		tracing::warn!(
			"Truncating torn tail of WAL segment `{}` from {} to {} bytes",
			segment.path.display(),
			segment.file_len,
			segment.len
		);
		let data = std::fs::read(&segment.path)?;
		let mut aside = segment.path.clone().into_os_string();
		aside.push(format!(".torn-{}", segment.len));
		let mut copy = File::create(aside)?;
		copy.write_all(&data[segment.len..])?;
		copy.sync_all()?;
		sync_dir(dir)?;
		let file = OpenOptions::new().write(true).open(&segment.path)?;
		file.set_len(segment.len as u64)?;
		file.sync_all()?;
		segment.file_len = segment.len;
	}
	Ok(())
}

/// The records which were not covered by a checkpoint when the log was opened.
/// Read them before the next checkpoint, which may remove their segments.
pub struct Recovery {
	pub(crate) segments: Vec<SegmentInfo>,
	pub checkpoint_lsn: u64,
	/// Highest LSN known to the log (0 if none)
	pub max_lsn: u64,
	/// Number of records which change anything when replayed
	pub unapplied: usize,
}

impl Recovery {
	/// Visit the records in order, holding one segment in memory at a time
	pub fn for_each<E: From<WalError>>(
		&self,
		mut f: impl FnMut(WalRecord) -> Result<(), E>,
	) -> Result<(), E> {
		for segment in &self.segments {
			let data = std::fs::read(&segment.path).map_err(WalError::from)?;
			let len = segment.len.min(data.len());
			let mut failure = None;
			walk(
				&segment.path,
				&data[..len],
				&segment.header,
				false,
				|h, body| {
					if failure.is_none() && h.lsn > self.checkpoint_lsn {
						let payload = WalPayload::decode_body(h.kind, body)?;
						if let Err(e) = f(WalRecord {
							lsn: h.lsn,
							payload,
						}) {
							failure = Some(e);
						}
					}
					Ok(())
				},
			)?;
			if let Some(e) = failure {
				return Err(e);
			}
		}
		Ok(())
	}
}
