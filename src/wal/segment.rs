// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::format::{Salt, SegmentHeader, SEGMENT_HEADER_SIZE};
use crate::WalError;

pub const CHECKPOINT_META_FILE: &str = "checkpoint.meta";
pub const WAL_ID_FILE: &str = "wal.id";
pub const WAL_LOCK_FILE: &str = "wal.lock";

pub fn segment_filename(segment_id: u64) -> String {
	format!("wal-{:016x}.log", segment_id)
}

pub fn segment_path(dir: &Path, segment_id: u64) -> PathBuf {
	dir.join(segment_filename(segment_id))
}

pub fn parse_segment_id(file_name: &str) -> Option<u64> {
	let rest = file_name.strip_prefix("wal-")?.strip_suffix(".log")?;
	if rest.len() != 16 {
		return None;
	}
	u64::from_str_radix(rest, 16).ok()
}

pub fn list_segments(dir: &Path) -> Result<Vec<(u64, PathBuf)>, WalError> {
	let mut segments = Vec::new();
	for entry in std::fs::read_dir(dir)? {
		let entry = entry?;
		let path = entry.path();
		if !path.is_file() {
			continue;
		}
		if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
			if let Some(seg_id) = parse_segment_id(name) {
				segments.push((seg_id, path));
			}
		}
	}
	segments.sort_by_key(|(id, _)| *id);
	Ok(segments)
}

pub fn sync_dir(dir: &Path) -> std::io::Result<()> {
	File::open(dir)?.sync_all()
}

/// `create_dir_all`, making every directory entry it creates durable
pub fn create_dir_all_durable(path: &Path) -> std::io::Result<()> {
	let mut missing = Vec::new();
	let mut cur = Some(path);
	while let Some(p) = cur {
		if p.as_os_str().is_empty() || p.exists() {
			break;
		}
		missing.push(p.to_path_buf());
		cur = p.parent();
	}
	std::fs::create_dir_all(path)?;
	for dir in missing.iter().rev() {
		if let Some(parent) = dir.parent() {
			let parent = if parent.as_os_str().is_empty() {
				Path::new(".")
			} else {
				parent
			};
			sync_dir(parent)?;
		}
	}
	Ok(())
}

pub fn write_file_atomic(dir: &Path, filename: &str, data: &[u8]) -> Result<(), WalError> {
	let tgt = dir.join(filename);
	let tmp = dir.join(format!("{}.tmp", filename));
	{
		let mut f = OpenOptions::new()
			.write(true)
			.create(true)
			.truncate(true)
			.open(&tmp)?;
		f.write_all(data)?;
		f.sync_all()?;
	}
	std::fs::rename(&tmp, &tgt)?;
	sync_dir(dir)?;
	Ok(())
}

pub(crate) struct ActiveSegment {
	pub segment_id: u64,
	pub path: PathBuf,
	pub file: File,
	pub salt: Salt,
	pub size: usize,
	/// LSN of the last record, `first_lsn - 1` if there is none
	pub max_lsn: u64,
}

impl ActiveSegment {
	/// The file appears under its name only once its header is durable
	pub fn create_new(dir: &Path, header: SegmentHeader) -> Result<Self, WalError> {
		garage_failpoint::hit_scoped("wal.rotate", dir)?;
		write_file_atomic(dir, &segment_filename(header.segment_id), &header.encode())?;
		let max_lsn = header.first_lsn.saturating_sub(1);
		Self::open_existing(dir, &header, SEGMENT_HEADER_SIZE, max_lsn)
	}

	pub fn open_existing(
		dir: &Path,
		header: &SegmentHeader,
		size: usize,
		max_lsn: u64,
	) -> Result<Self, WalError> {
		let path = segment_path(dir, header.segment_id);
		let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
		file.seek(SeekFrom::Start(size as u64))?;
		Ok(Self {
			segment_id: header.segment_id,
			path,
			file,
			salt: header.salt(),
			size,
			max_lsn,
		})
	}

	/// Append a batch and make it durable
	pub fn append_and_sync(&mut self, buf: &[u8], max_lsn: u64) -> Result<(), WalError> {
		let dir = self.path.parent().unwrap_or(Path::new(""));
		if let Err(e) = garage_failpoint::hit_scoped("wal.write.short", dir) {
			self.file.write_all(&buf[..buf.len() / 2])?;
			return Err(e.into());
		}
		self.file.write_all(buf)?;
		garage_failpoint::hit_scoped("wal.before_sync", dir)?;
		garage_failpoint::hit_scoped("wal.sync", dir)?;
		self.file.sync_data()?;
		self.size += buf.len();
		self.max_lsn = max_lsn;
		Ok(())
	}

	/// Append without syncing (commit markers)
	pub fn append(&mut self, buf: &[u8]) -> Result<(), WalError> {
		self.file.write_all(buf)?;
		self.size += buf.len();
		Ok(())
	}

	/// Best effort removal of a batch which could not be made durable, so that
	/// it does not show up again after a restart
	pub fn discard_after(&mut self, size: usize) {
		if let Err(e) = self
			.file
			.set_len(size as u64)
			.and_then(|_| self.file.sync_data())
		{
			tracing::error!(
				"Cannot truncate `{}` after a failed write: {}",
				self.path.display(),
				e
			);
		}
	}
}
