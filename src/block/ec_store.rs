// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shard files on disk (`docs/adr/ADR-003-erasure-coding.md`, sections 2 and 3):
//! how they are named, written, read back, checked by a scrub, and set aside
//! when damaged. Nothing calls this yet.
//!
//! A shard file is `<block dir>/<block hash>.<scheme id>.s<index>`, where the
//! block dir is chosen as for any block. The name and the header inside must
//! agree, so a file which was renamed, copied to the wrong place or damaged is
//! found by reading it, without any other metadata.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use garage_util::data::Hash;

use crate::ec::{EcError, Scheme, ShardHeader};

#[derive(Debug)]
pub enum ShardFileError {
	Io(std::io::Error),
	/// The header or the payload is damaged, or of a format not read here
	Ec(EcError),
	/// The file is fine but is not the shard which was asked for
	Mismatch(String),
}

impl std::fmt::Display for ShardFileError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			ShardFileError::Io(e) => write!(f, "shard file I/O error: {}", e),
			ShardFileError::Ec(e) => write!(f, "{}", e),
			ShardFileError::Mismatch(m) => write!(f, "shard file mismatch: {}", m),
		}
	}
}

impl std::error::Error for ShardFileError {}

impl From<std::io::Error> for ShardFileError {
	fn from(e: std::io::Error) -> Self {
		ShardFileError::Io(e)
	}
}

impl From<EcError> for ShardFileError {
	fn from(e: EcError) -> Self {
		ShardFileError::Ec(e)
	}
}

impl ShardFileError {
	/// Whether the file is bad (to be set aside and rebuilt), as opposed to
	/// unreadable for a reason which may pass
	pub fn is_damage(&self) -> bool {
		matches!(
			self,
			ShardFileError::Ec(EcError::Corrupt(_)) | ShardFileError::Mismatch(_)
		)
	}
}

/// File name of shard `idx` of `block_hash` under `scheme`
pub fn file_name(block_hash: &Hash, scheme: Scheme, idx: u8) -> String {
	format!(
		"{}.{:04x}.s{:02}",
		hex::encode(block_hash.as_slice()),
		scheme.id(),
		idx
	)
}

/// The inverse of [`file_name`]; `None` for any other name (a block, a
/// temporary file, a quarantined shard)
pub fn parse_file_name(name: &str) -> Option<(Hash, Scheme, u8)> {
	let mut parts = name.split('.');
	let (hash, scheme, idx) = (parts.next()?, parts.next()?, parts.next()?);
	if parts.next().is_some() || hash.len() != 64 || scheme.len() != 4 {
		return None;
	}
	let hash = Hash::try_from(&hex::decode(hash).ok()?)?;
	let scheme = Scheme::from_id(u16::from_str_radix(scheme, 16).ok()?).ok()?;
	let idx: u8 = idx.strip_prefix('s')?.parse().ok()?;
	if idx as usize >= scheme.width() || name != file_name(&hash, scheme, idx) {
		return None;
	}
	Some((hash, scheme, idx))
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
	File::open(dir)?.sync_all()
}

/// Write a shard: to a temporary file, fsynced, then renamed into place and
/// the directory fsynced, so that a crash leaves the whole shard or none of
/// it. Writing the same shard twice is fine. Returns the path.
pub fn write_shard(
	dir: &Path,
	block_hash: &Hash,
	scheme: Scheme,
	idx: usize,
	original_len: usize,
	payload: &[u8],
) -> Result<PathBuf, ShardFileError> {
	let header = ShardHeader::new(*block_hash, scheme, idx, original_len, payload)?;
	let target = dir.join(file_name(block_hash, scheme, idx as u8));
	fs::create_dir_all(dir)?;
	let mut tmp = target.clone();
	tmp.set_extension(format!("tmp{}", hex::encode(rand::random::<[u8; 4]>())));
	{
		let mut f = File::create(&tmp)?;
		f.write_all(&header.encode())?;
		f.write_all(payload)?;
		f.sync_all()?;
	}
	if let Err(e) = fs::rename(&tmp, &target) {
		let _ = fs::remove_file(&tmp);
		return Err(e.into());
	}
	sync_dir(dir)?;
	Ok(target)
}

/// Read a whole shard file and check everything which can be checked from the
/// file alone: the header, the length, the hash of the payload, and that the
/// header names the shard which the file name says. Returns the header and the
/// payload.
pub fn read_checked(path: &Path) -> Result<(ShardHeader, Vec<u8>), ShardFileError> {
	let bytes = fs::read(path)?;
	let (header, payload) = ShardHeader::open(&bytes)?;
	let name = path
		.file_name()
		.and_then(|n| n.to_str())
		.ok_or_else(|| ShardFileError::Mismatch("the file name is not text".into()))?;
	let (hash, scheme, idx) = parse_file_name(name)
		.ok_or_else(|| ShardFileError::Mismatch(format!("`{}` is not a shard file name", name)))?;
	if header.block_hash != hash || header.scheme != scheme || header.shard_idx != idx {
		return Err(ShardFileError::Mismatch(format!(
			"`{}` holds shard {} of another block or scheme",
			name, header.shard_idx
		)));
	}
	let payload = payload.to_vec();
	Ok((header, payload))
}

/// Read the shard `idx` of `block_hash` under `scheme` from `dir`, and check
/// that it is that shard
pub fn read_shard(
	dir: &Path,
	block_hash: &Hash,
	scheme: Scheme,
	idx: u8,
) -> Result<(ShardHeader, Vec<u8>), ShardFileError> {
	read_checked(&dir.join(file_name(block_hash, scheme, idx)))
}

/// What a scrub does with one file: check it, and set it aside if it is bad.
/// Returns `Ok(true)` for a good shard, `Ok(false)` if the file was damaged and
/// has been renamed to `<name>.corrupted` (so a repair can rebuild it); an
/// error is only for a failure which says nothing about the file.
pub fn scrub_file(path: &Path) -> Result<bool, ShardFileError> {
	match read_checked(path) {
		Ok(_) => Ok(true),
		Err(e) if e.is_damage() => {
			let mut aside = path.as_os_str().to_os_string();
			aside.push(".corrupted");
			fs::rename(path, &aside)?;
			if let Some(dir) = path.parent() {
				sync_dir(dir)?;
			}
			Ok(false)
		}
		Err(e) => Err(e),
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use garage_util::data::blake2sum;

	fn setup() -> (mktemp::Temp, Hash, Scheme, Vec<Vec<u8>>, usize) {
		let dir = mktemp::Temp::new_dir().unwrap();
		let scheme = Scheme::new(4, 2).unwrap();
		let data: Vec<u8> = (0..70_001u32).map(|i| (i * 7) as u8).collect();
		let shards = scheme.encode(&data).unwrap();
		(dir, blake2sum(&data), scheme, shards, data.len())
	}

	#[test]
	fn names_round_trip_and_nothing_else_parses() {
		let (_, hash, scheme, _, _) = setup();
		for idx in 0..scheme.width() as u8 {
			let name = file_name(&hash, scheme, idx);
			assert_eq!(parse_file_name(&name), Some((hash, scheme, idx)));
		}
		let good = file_name(&hash, scheme, 0);
		assert_eq!(parse_file_name(&format!("{}.corrupted", good)), None);
		assert_eq!(parse_file_name(&hex::encode(hash.as_slice())), None);
		assert_eq!(
			parse_file_name(&format!("{}.zst", hex::encode(hash.as_slice()))),
			None
		);
		// an index beyond the scheme, an uppercase hash, a scheme of 0
		assert_eq!(parse_file_name(&good.replace(".s00", ".s09")), None);
		assert_eq!(parse_file_name(&good.to_uppercase()), None);
		assert_eq!(parse_file_name(&good.replace(".0402", ".0000")), None);
	}

	#[test]
	fn a_written_shard_reads_back_and_leaves_nothing_else() {
		let (dir, hash, scheme, shards, len) = setup();
		for (i, shard) in shards.iter().enumerate() {
			write_shard(dir.as_path(), &hash, scheme, i, len, shard).unwrap();
		}
		for (i, shard) in shards.iter().enumerate() {
			let (header, payload) = read_shard(dir.as_path(), &hash, scheme, i as u8).unwrap();
			assert_eq!(&payload, shard);
			assert_eq!(header.original_len as usize, len);
			assert_eq!(header.shard_idx as usize, i);
		}
		let names: Vec<String> = fs::read_dir(dir.as_path())
			.unwrap()
			.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
			.collect();
		assert_eq!(names.len(), shards.len(), "left over: {:?}", names);
		// writing a shard again changes nothing
		write_shard(dir.as_path(), &hash, scheme, 0, len, &shards[0]).unwrap();
		assert!(read_shard(dir.as_path(), &hash, scheme, 0).is_ok());
	}

	#[test]
	fn the_blocks_are_rebuilt_from_what_was_read_back() {
		let (dir, hash, scheme, shards, len) = setup();
		for (i, shard) in shards.iter().enumerate() {
			write_shard(dir.as_path(), &hash, scheme, i, len, shard).unwrap();
		}
		// lose the two files of shards 0 and 5
		fs::remove_file(dir.as_path().join(file_name(&hash, scheme, 0))).unwrap();
		fs::remove_file(dir.as_path().join(file_name(&hash, scheme, 5))).unwrap();
		let mut got = Vec::new();
		for i in 0..scheme.width() as u8 {
			if let Ok((_, payload)) = read_shard(dir.as_path(), &hash, scheme, i) {
				got.push((i as usize, payload));
			}
		}
		let present: Vec<(usize, &[u8])> = got.iter().map(|(i, p)| (*i, p.as_slice())).collect();
		let block = scheme.reconstruct(len, &present, &hash).unwrap();
		assert_eq!(blake2sum(&block), hash);
	}

	#[test]
	fn a_flipped_byte_is_damage_and_the_scrub_sets_the_file_aside() {
		let (dir, hash, scheme, shards, len) = setup();
		let path = write_shard(dir.as_path(), &hash, scheme, 2, len, &shards[2]).unwrap();
		assert!(scrub_file(&path).unwrap());

		let mut bytes = fs::read(&path).unwrap();
		let last = bytes.len() - 5;
		bytes[last] ^= 0x01;
		fs::write(&path, bytes).unwrap();
		let err = read_shard(dir.as_path(), &hash, scheme, 2).unwrap_err();
		assert!(err.is_damage(), "{}", err);

		assert!(!scrub_file(&path).unwrap());
		assert!(!path.exists());
		let aside = PathBuf::from(format!("{}.corrupted", path.display()));
		assert!(aside.exists());
		// and the shard can be written again in its place
		write_shard(dir.as_path(), &hash, scheme, 2, len, &shards[2]).unwrap();
		assert!(scrub_file(&path).unwrap());
	}

	#[test]
	fn a_shard_in_the_wrong_file_is_found_by_its_header() {
		let (dir, hash, scheme, shards, len) = setup();
		let p0 = write_shard(dir.as_path(), &hash, scheme, 0, len, &shards[0]).unwrap();
		// shard 0's bytes under shard 1's name
		let wrong = dir.as_path().join(file_name(&hash, scheme, 1));
		fs::copy(&p0, &wrong).unwrap();
		let err = read_shard(dir.as_path(), &hash, scheme, 1).unwrap_err();
		assert!(matches!(err, ShardFileError::Mismatch(_)), "{}", err);
		assert!(err.is_damage());
		// a shard of another block under this block's name
		let other = blake2sum(b"another block");
		let q = write_shard(dir.as_path(), &other, scheme, 0, len, &shards[0]).unwrap();
		let wrong = dir.as_path().join(file_name(&hash, scheme, 3));
		fs::copy(&q, &wrong).unwrap();
		assert!(matches!(
			read_shard(dir.as_path(), &hash, scheme, 3),
			Err(ShardFileError::Mismatch(_))
		));
	}

	#[test]
	fn a_missing_file_is_not_damage_and_a_newer_format_is_not_either() {
		let (dir, hash, scheme, shards, len) = setup();
		let err = read_shard(dir.as_path(), &hash, scheme, 4).unwrap_err();
		assert!(matches!(err, ShardFileError::Io(_)));
		assert!(!err.is_damage());

		let path = write_shard(dir.as_path(), &hash, scheme, 4, len, &shards[4]).unwrap();
		let mut bytes = fs::read(&path).unwrap();
		bytes[6] = 5; // minor version 5: written by a newer Garage
		fs::write(&path, bytes).unwrap();
		let err = read_shard(dir.as_path(), &hash, scheme, 4).unwrap_err();
		assert!(
			matches!(err, ShardFileError::Ec(EcError::Unsupported(_))),
			"{}",
			err
		);
		assert!(!err.is_damage());
		// the scrub must not move a file which only a newer build can read
		assert!(scrub_file(&path).is_err());
		assert!(path.exists());
	}
}
