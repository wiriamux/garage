// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Reader for logs of format version 1, which `garage wal upgrade` converts.
//!
//! Format 1 was written by the first pre-release builds only. It had no log
//! identity, no commit markers and unsalted checksums:
//!
//! - `wal-<16 hex digits>.log`: 28 byte header
//!   `[GWAL][version u32 = 1][segment id u64][first lsn u64][crc u32]`, then
//!   records `[len u32][crc u32][lsn u64][kind u8][payload]`, where the crc
//!   covers `lsn || kind || payload`.
//! - `checkpoint.meta`: 28 bytes `[GWCK][version u32 = 1][lsn u64][segment u64][crc u32]`.
//!   Everything up to `lsn` is in the database.
//! - the payloads of the three kinds it knew (database batch, inline block,
//!   staged block) are encoded as in format 2.
//!
//! Nothing here writes: the conversion replays what this returns into the
//! database and the data directories, and moves the old log aside.

use std::path::Path;

use crate::format::{
	crc32c, WalPayload, WalRecord, CHECKPOINT_MAGIC, KIND_BLOCK_INLINE, KIND_BLOCK_STAGED,
	KIND_DB_BATCH, SEGMENT_MAGIC,
};
use crate::segment::{list_segments, CHECKPOINT_META_FILE, WAL_ID_FILE};
use crate::WalError;

const VERSION: u32 = 1;
const SEGMENT_HEADER_SIZE: usize = 28;
const CHECKPOINT_META_SIZE: usize = 28;
const RECORD_HEADER_SIZE: usize = 17;

/// What a format 1 log holds
#[derive(Debug)]
pub struct Format1Log {
	/// Everything up to this position is already in the database
	pub checkpoint_lsn: u64,
	/// Records after the checkpoint, in order
	pub records: Vec<WalRecord>,
	/// Bytes at the end of the last segment which were not a whole record: a
	/// write which the crash interrupted, and which was never acknowledged
	pub torn_tail_bytes: usize,
}

fn corrupt<T>(what: String) -> Result<T, WalError> {
	Err(WalError::Corruption(what))
}

/// Whether the directory holds a log of format 1: segments or a checkpoint
/// of that version, and no identity file
pub fn is_format1(dir: &Path) -> Result<bool, WalError> {
	if !dir.is_dir() || dir.join(WAL_ID_FILE).exists() {
		return Ok(false);
	}
	if let Ok(meta) = std::fs::read(dir.join(CHECKPOINT_META_FILE)) {
		return Ok(has_version(&meta, CHECKPOINT_MAGIC));
	}
	for (_, path) in list_segments(dir)? {
		let mut head = [0u8; 8];
		let mut f = std::fs::File::open(&path)?;
		if std::io::Read::read_exact(&mut f, &mut head).is_ok() {
			return Ok(has_version(&head, SEGMENT_MAGIC));
		}
	}
	Ok(false)
}

fn has_version(buf: &[u8], magic: [u8; 4]) -> bool {
	buf.len() >= 8
		&& buf[0..4] == magic
		&& u32::from_le_bytes(buf[4..8].try_into().unwrap()) == VERSION
}

fn check_crc(buf: &[u8], what: &str) -> Result<(), WalError> {
	let body = buf.len() - 4;
	if u32::from_le_bytes(buf[body..].try_into().unwrap()) != crc32c(&buf[..body]) {
		return corrupt(format!("{} CRC mismatch", what));
	}
	Ok(())
}

/// Read a log of format 1. Nothing in the directory changes.
///
/// A torn record at the end of the last segment is dropped, as the server of
/// that version did. Anything else which is wrong refuses the conversion: a
/// partial replay would silently lose acknowledged writes.
pub fn read(dir: &Path) -> Result<Format1Log, WalError> {
	let checkpoint_lsn = match std::fs::read(dir.join(CHECKPOINT_META_FILE)) {
		Ok(buf) => {
			if buf.len() != CHECKPOINT_META_SIZE || !has_version(&buf, CHECKPOINT_MAGIC) {
				return corrupt("checkpoint.meta is not a format 1 file".into());
			}
			check_crc(&buf, "checkpoint.meta")?;
			u64::from_le_bytes(buf[8..16].try_into().unwrap())
		}
		Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
		Err(e) => return Err(e.into()),
	};

	let segments = list_segments(dir)?;
	let mut records = Vec::new();
	let mut torn_tail_bytes = 0;
	let mut last_lsn = checkpoint_lsn;

	for (idx, (id, path)) in segments.iter().enumerate() {
		let is_last = idx + 1 == segments.len();
		let data = std::fs::read(path)?;
		if data.len() < SEGMENT_HEADER_SIZE {
			if is_last {
				torn_tail_bytes += data.len();
				continue;
			}
			return corrupt(format!("segment {} is shorter than its header", id));
		}
		let header = &data[..SEGMENT_HEADER_SIZE];
		if !has_version(header, SEGMENT_MAGIC) {
			return corrupt(format!("segment {} is not a format 1 segment", id));
		}
		check_crc(header, "segment header")?;
		if u64::from_le_bytes(header[8..16].try_into().unwrap()) != *id {
			return corrupt(format!("segment {} carries another segment number", id));
		}

		let mut off = SEGMENT_HEADER_SIZE;
		while off < data.len() {
			let torn = |what: &str| -> Result<usize, WalError> {
				if is_last {
					Ok(data.len() - off)
				} else {
					corrupt(format!("segment {} has {} at offset {}", id, what, off))
				}
			};
			if data.len() - off < RECORD_HEADER_SIZE {
				torn_tail_bytes += torn("a truncated record header")?;
				break;
			}
			let len = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
			let crc = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap());
			let lsn = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap());
			let kind = data[off + 16];
			let end = match off.checked_add(RECORD_HEADER_SIZE + len) {
				Some(end) if end <= data.len() => end,
				_ => {
					torn_tail_bytes += torn("a truncated record")?;
					break;
				}
			};
			if crc32c(&data[off + 8..end]) != crc {
				torn_tail_bytes += torn("a record with a bad checksum")?;
				break;
			}
			if !matches!(kind, KIND_DB_BATCH | KIND_BLOCK_INLINE | KIND_BLOCK_STAGED) {
				return corrupt(format!(
					"segment {} holds a record of kind {}, which format 1 never wrote",
					id, kind
				));
			}
			if lsn <= last_lsn && lsn > checkpoint_lsn {
				return corrupt(format!(
					"segment {} holds position {} after position {}",
					id, lsn, last_lsn
				));
			}
			if lsn > checkpoint_lsn {
				let payload = WalPayload::decode_body(kind, &data[off + RECORD_HEADER_SIZE..end])?;
				records.push(WalRecord { lsn, payload });
				last_lsn = lsn;
			}
			off = end;
		}
	}

	Ok(Format1Log {
		checkpoint_lsn,
		records,
		torn_tail_bytes,
	})
}

/// Writers of format 1, so that tests, here and in the server, can build a log
/// as the first pre-release builds wrote it. Nothing else writes this format.
pub mod fixture {
	use super::*;
	use crate::segment::segment_filename;

	pub fn segment(id: u64, first_lsn: u64, records: &[(u64, WalPayload)]) -> Vec<u8> {
		let mut out = vec![0u8; SEGMENT_HEADER_SIZE];
		out[0..4].copy_from_slice(&SEGMENT_MAGIC);
		out[4..8].copy_from_slice(&VERSION.to_le_bytes());
		out[8..16].copy_from_slice(&id.to_le_bytes());
		out[16..24].copy_from_slice(&first_lsn.to_le_bytes());
		let crc = crc32c(&out[0..24]);
		out[24..28].copy_from_slice(&crc.to_le_bytes());
		for (lsn, payload) in records {
			let start = out.len();
			out.resize(start + RECORD_HEADER_SIZE, 0);
			payload.encode_body(&mut out).unwrap();
			let len = (out.len() - start - RECORD_HEADER_SIZE) as u32;
			out[start..start + 4].copy_from_slice(&len.to_le_bytes());
			out[start + 8..start + 16].copy_from_slice(&lsn.to_le_bytes());
			out[start + 16] = payload.kind();
			let crc = crc32c(&out[start + 8..]);
			out[start + 4..start + 8].copy_from_slice(&crc.to_le_bytes());
		}
		out
	}

	pub fn checkpoint(lsn: u64, segment_id: u64) -> Vec<u8> {
		let mut out = vec![0u8; CHECKPOINT_META_SIZE];
		out[0..4].copy_from_slice(&CHECKPOINT_MAGIC);
		out[4..8].copy_from_slice(&VERSION.to_le_bytes());
		out[8..16].copy_from_slice(&lsn.to_le_bytes());
		out[16..24].copy_from_slice(&segment_id.to_le_bytes());
		let crc = crc32c(&out[0..24]);
		out[24..28].copy_from_slice(&crc.to_le_bytes());
		out
	}

	pub fn write_segment(dir: &Path, id: u64, bytes: &[u8]) {
		std::fs::write(dir.join(segment_filename(id)), bytes).unwrap();
	}
}

#[cfg(test)]
mod tests {
	use super::fixture::*;
	use super::*;
	use crate::format::WalDbOp;

	fn batch(n: u8) -> WalPayload {
		WalPayload::DbBatch(vec![WalDbOp::Insert {
			tree: "t".into(),
			key: vec![n],
			value: vec![n; 3],
		}])
	}

	fn log_dir() -> mktemp::Temp {
		mktemp::Temp::new_dir().unwrap()
	}

	#[test]
	fn reads_records_after_the_checkpoint() {
		let dir = log_dir();
		write_segment(
			dir.as_path(),
			1,
			&segment(1, 1, &[(1, batch(1)), (2, batch(2))]),
		);
		write_segment(dir.as_path(), 2, &segment(2, 3, &[(3, batch(3))]));
		std::fs::write(dir.as_path().join(CHECKPOINT_META_FILE), checkpoint(1, 1)).unwrap();
		assert!(is_format1(dir.as_path()).unwrap());

		let log = read(dir.as_path()).unwrap();
		assert_eq!(log.checkpoint_lsn, 1);
		assert_eq!(log.torn_tail_bytes, 0);
		let lsns: Vec<u64> = log.records.iter().map(|r| r.lsn).collect();
		assert_eq!(lsns, vec![2, 3]);
		assert_eq!(log.records[0].payload, batch(2));
	}

	#[test]
	fn a_torn_last_record_is_dropped_but_not_in_the_middle() {
		let dir = log_dir();
		let mut seg = segment(1, 1, &[(1, batch(1)), (2, batch(2))]);
		seg.truncate(seg.len() - 3);
		write_segment(dir.as_path(), 1, &seg);
		let log = read(dir.as_path()).unwrap();
		assert_eq!(log.records.len(), 1);
		assert!(log.torn_tail_bytes > 0);

		// the same damage followed by another segment is corruption
		write_segment(dir.as_path(), 2, &segment(2, 3, &[(3, batch(3))]));
		assert!(matches!(read(dir.as_path()), Err(WalError::Corruption(_))));
	}

	#[test]
	fn a_flipped_bit_in_the_middle_refuses() {
		let dir = log_dir();
		let mut seg = segment(1, 1, &[(1, batch(1)), (2, batch(2))]);
		seg[SEGMENT_HEADER_SIZE + RECORD_HEADER_SIZE + 2] ^= 1;
		write_segment(dir.as_path(), 1, &seg);
		write_segment(dir.as_path(), 2, &segment(2, 3, &[(3, batch(3))]));
		assert!(matches!(read(dir.as_path()), Err(WalError::Corruption(_))));
	}

	#[test]
	fn a_format_2_log_is_not_format_1() {
		let dir = log_dir();
		std::fs::write(dir.as_path().join(WAL_ID_FILE), [0u8; 28]).unwrap();
		write_segment(dir.as_path(), 1, &segment(1, 1, &[(1, batch(1))]));
		assert!(!is_format1(dir.as_path()).unwrap());
		assert!(!is_format1(&dir.as_path().join("missing")).unwrap());
	}

	#[test]
	fn unknown_kinds_refuse() {
		let dir = log_dir();
		let mut seg = segment(1, 1, &[(1, batch(1))]);
		seg[SEGMENT_HEADER_SIZE + 16] = 9;
		// keep the checksum valid so that only the kind is wrong
		let end = seg.len();
		let crc = crc32c(&seg[SEGMENT_HEADER_SIZE + 8..end]);
		seg[SEGMENT_HEADER_SIZE + 4..SEGMENT_HEADER_SIZE + 8].copy_from_slice(&crc.to_le_bytes());
		write_segment(dir.as_path(), 1, &seg);
		assert!(matches!(read(dir.as_path()), Err(WalError::Corruption(_))));
	}
}
