// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Restoring the data directory from the write-ahead log.
//!
//! Only the last record about a block counts, so the records are read twice:
//! once by [`BlockReplay::scan`], then by [`BlockReplay::apply`]. Everything is
//! written to disk and made durable: nothing is left depending on the log.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use garage_util::config::Config;
use garage_util::data::Hash;
use garage_util::error::*;
use garage_wal::{create_dir_all_durable, WalPayload, WalRecord};

use crate::layout::DataLayout;
use crate::manager::load_data_layout;

pub struct BlockReplay {
	layout: Arc<DataLayout>,
	/// Position of the last record about each block
	last: HashMap<Hash, u64>,
	/// Directories whose entries changed
	touched: HashSet<PathBuf>,
}

fn block_hash(rec: &WalRecord) -> Option<Hash> {
	match &rec.payload {
		WalPayload::BlockInline { hash, .. }
		| WalPayload::BlockStaged { hash, .. }
		| WalPayload::BlockDelete { hash } => Some(Hash::from(*hash)),
		_ => None,
	}
}

/// Whether this is the name of a temporary file of a block write
fn is_block_temporary(name: &str) -> bool {
	let is_hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
	let (Some(hash), Some(rest)) = (name.get(..64), name.get(64..)) else {
		return false;
	};
	let suffix = rest
		.strip_prefix(".stage.")
		.or_else(|| rest.strip_prefix(".tmp"));
	is_hex(hash) && suffix.is_some_and(|s| s.len() == 8 && is_hex(s))
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
	File::open(dir)?.sync_all()
}

fn remove_if_exists(path: &Path) -> std::io::Result<bool> {
	match std::fs::remove_file(path) {
		Ok(()) => Ok(true),
		Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
		Err(e) => Err(e),
	}
}

impl BlockReplay {
	/// Load the layout of the data directories, checking that they are there
	pub fn new(metadata_dir: &Path, config: &Config) -> Result<Self, Error> {
		let (_, layout) = load_data_layout(metadata_dir, config)?;
		Ok(Self::with_layout(Arc::new(layout)))
	}

	pub(crate) fn with_layout(layout: Arc<DataLayout>) -> Self {
		Self {
			layout,
			last: HashMap::new(),
			touched: HashSet::new(),
		}
	}

	/// First pass, over all records
	pub fn scan(&mut self, rec: &WalRecord) {
		if let Some(hash) = block_hash(rec) {
			self.last.insert(hash, rec.lsn);
		}
	}

	/// Second pass, over the same records
	pub fn apply(&mut self, rec: &WalRecord) -> Result<(), Error> {
		let Some(hash) = block_hash(rec) else {
			return Ok(());
		};
		if self.last.get(&hash) != Some(&rec.lsn) {
			return Ok(());
		}
		match &rec.payload {
			WalPayload::BlockInline { data, .. } => {
				let Some((compressed, content)) = data.split_first() else {
					return Ok(());
				};
				let dir = self.layout.primary_block_dir(&hash);
				let mut target = dir.join(hex::encode(hash));
				if *compressed == 1 {
					target.set_extension("zst");
				}
				self.write(&dir, &target, content)?;
			}
			WalPayload::BlockStaged {
				stage_path,
				tgt_path,
				..
			} => {
				let dir = tgt_path
					.parent()
					.ok_or_message("invalid staged block path")?;
				if stage_path.exists() {
					create_dir_all_durable(dir)?;
					std::fs::rename(stage_path, tgt_path)?;
				} else if !tgt_path.exists() {
					warn!("Block {:?} of the WAL is no longer on disk", hash);
				}
				if dir.is_dir() {
					self.touched.insert(dir.to_path_buf());
				}
			}
			WalPayload::BlockDelete { .. } => {
				let dirs = Some(self.layout.primary_block_dir(&hash))
					.into_iter()
					.chain(self.layout.secondary_block_dirs(&hash))
					.collect::<Vec<_>>();
				for dir in dirs {
					let mut path = dir.join(hex::encode(hash));
					let mut removed = remove_if_exists(&path)?;
					path.set_extension("zst");
					removed |= remove_if_exists(&path)?;
					if removed {
						self.touched.insert(dir);
					}
				}
			}
			_ => (),
		}
		Ok(())
	}

	fn write(&mut self, dir: &Path, target: &Path, content: &[u8]) -> Result<(), Error> {
		create_dir_all_durable(dir)?;
		let mut tmp = target.to_path_buf();
		tmp.set_extension(format!("tmp{}", hex::encode(rand::random::<[u8; 4]>())));
		let mut f = File::create(&tmp)?;
		f.write_all(content)?;
		f.sync_all()?;
		std::fs::rename(&tmp, target)?;
		self.touched.insert(dir.to_path_buf());
		Ok(())
	}

	/// Make the changes durable, then remove the temporary files which writes
	/// interrupted before reaching the log have left behind
	pub fn finish(self) -> Result<(), Error> {
		for dir in &self.touched {
			sync_dir(dir)?;
			// the directory itself may have been created just before the crash
			let roots = self.layout.data_dirs.iter().map(|d| d.path.as_path());
			if let Some(root) = roots.into_iter().find(|root| dir.starts_with(root)) {
				for parent in dir.ancestors().skip(1) {
					sync_dir(parent)?;
					if parent == root {
						break;
					}
				}
			}
		}

		for dir in &self.layout.data_dirs {
			let mut stack = vec![dir.path.clone()];
			while let Some(cur) = stack.pop() {
				let Ok(entries) = std::fs::read_dir(&cur) else {
					continue;
				};
				for entry in entries.flatten() {
					// does not follow symbolic links
					let Ok(kind) = entry.file_type() else {
						continue;
					};
					if kind.is_dir() {
						stack.push(entry.path());
					} else if kind.is_file()
						&& entry.file_name().to_str().is_some_and(is_block_temporary)
					{
						let _ = std::fs::remove_file(entry.path());
					}
				}
			}
		}
		Ok(())
	}
}
