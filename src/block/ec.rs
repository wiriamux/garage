// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Reed-Solomon coding of one block, and the file format of one shard.
//!
//! This is the base of `docs/adr/ADR-003-erasure-coding.md`: it knows nothing
//! about nodes, layouts or tables, and nothing calls it yet. A block is cut
//! into `k` data shards, `m` parity shards are computed, and any `k` of the
//! `k + m` give the block back. Every shard file carries a header which names
//! the block, the scheme and the index, so that a shard can be checked and
//! repaired without any other metadata.
//!
//! Shard file: `[header, 92 bytes][payload, shard_len bytes]`. The first 8
//! bytes of the header are the fixed preamble shared with the write-ahead log
//! (`docs/WAL_FORMAT.md`): magic `GSHD`, then major (u16), minor, patch.

use std::convert::{TryFrom, TryInto};
use std::fmt;

use garage_util::data::{blake2sum, Hash};

pub const SHARD_MAGIC: [u8; 4] = *b"GSHD";
pub const SHARD_HEADER_SIZE: usize = 92;
/// The shard format which this build writes and reads
pub const SHARD_VERSION: (u16, u8, u8) = (1, 0, 0);

#[derive(Debug, PartialEq, Eq)]
pub enum EcError {
	/// The scheme or the arguments are not valid
	Invalid(String),
	/// A header or a shard is not what it claims to be
	Corrupt(String),
	/// A shard file of a version which this build does not read
	Unsupported(String),
	/// Fewer than `k` shards were given
	NotEnoughShards { have: usize, need: usize },
	/// The block which the shards decode to is not the one asked for
	WrongBlock,
}

impl fmt::Display for EcError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			EcError::Invalid(m) => write!(f, "invalid erasure coding request: {}", m),
			EcError::Corrupt(m) => write!(f, "corrupt shard: {}", m),
			EcError::Unsupported(m) => write!(f, "unsupported shard: {}", m),
			EcError::NotEnoughShards { have, need } => {
				write!(f, "only {} valid shards, {} are needed", have, need)
			}
			EcError::WrongBlock => write!(f, "the shards do not rebuild the block asked for"),
		}
	}
}

impl std::error::Error for EcError {}

/// `k` data shards and `m` parity shards
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scheme {
	k: u8,
	m: u8,
}

impl Scheme {
	pub fn new(k: u8, m: u8) -> Result<Self, EcError> {
		if k < 2 || m < 1 || m > k || (k as usize + m as usize) > 255 {
			return Err(EcError::Invalid(format!(
				"RS({}, {}) is not allowed: need k >= 2, 1 <= m <= k, k + m <= 255",
				k, m
			)));
		}
		Ok(Self { k, m })
	}

	pub fn data_shards(&self) -> usize {
		self.k as usize
	}

	pub fn parity_shards(&self) -> usize {
		self.m as usize
	}

	pub fn width(&self) -> usize {
		self.k as usize + self.m as usize
	}

	/// Byte code of the scheme, which keys files and counters (never 0:
	/// that is `Replicated`)
	pub fn id(&self) -> u16 {
		((self.k as u16) << 8) | self.m as u16
	}

	pub fn from_id(id: u16) -> Result<Self, EcError> {
		Self::new((id >> 8) as u8, (id & 0xff) as u8)
	}

	/// Length of every shard of a block of `original_len` bytes: even, as the
	/// codec needs, and at least 2
	pub fn shard_len(&self, original_len: usize) -> usize {
		let per_shard = original_len.div_ceil(self.k as usize).max(1);
		per_shard + (per_shard & 1)
	}

	/// Cut a block into `k` data shards and compute the `m` parity shards.
	/// Returns `k + m` shards of equal length; the last data shard is zero
	/// padded.
	pub fn encode(&self, block: &[u8]) -> Result<Vec<Vec<u8>>, EcError> {
		if block.is_empty() {
			return Err(EcError::Invalid("a block is never empty".into()));
		}
		let len = self.shard_len(block.len());
		let mut shards: Vec<Vec<u8>> = Vec::with_capacity(self.width());
		for i in 0..self.data_shards() {
			let start = (i * len).min(block.len());
			let end = ((i + 1) * len).min(block.len());
			let mut shard = block[start..end].to_vec();
			shard.resize(len, 0);
			shards.push(shard);
		}
		let parity = reed_solomon_simd::encode(self.data_shards(), self.parity_shards(), &shards)
			.map_err(|e| EcError::Invalid(e.to_string()))?;
		shards.extend(parity);
		Ok(shards)
	}

	/// Rebuild a block from any `k` or more of its shards, given as
	/// `(index, payload)`, and check it against `block_hash`: the result is the
	/// stored form of the block (see `store_form`), verified. Shards must
	/// already have been checked one by one (`ShardHeader::open`): this checks
	/// the whole, which shard hashes alone cannot.
	pub fn reconstruct(
		&self,
		original_len: usize,
		present: &[(usize, &[u8])],
		block_hash: &Hash,
	) -> Result<Vec<u8>, EcError> {
		if original_len == 0 {
			return Err(EcError::Invalid("a block is never empty".into()));
		}
		let len = self.shard_len(original_len);
		let mut seen = vec![false; self.width()];
		let mut usable = Vec::new();
		for (idx, payload) in present {
			if *idx >= self.width() || payload.len() != len || seen[*idx] {
				continue;
			}
			seen[*idx] = true;
			usable.push((*idx, *payload));
		}
		if usable.len() < self.data_shards() {
			return Err(EcError::NotEnoughShards {
				have: usable.len(),
				need: self.data_shards(),
			});
		}

		let k = self.data_shards();
		let mut data: Vec<Option<Vec<u8>>> = vec![None; k];
		let mut originals = Vec::new();
		let mut recovery = Vec::new();
		for (idx, payload) in &usable {
			if *idx < k {
				data[*idx] = Some(payload.to_vec());
				originals.push((*idx, *payload));
			} else {
				recovery.push((*idx - k, *payload));
			}
		}
		if data.iter().any(Option::is_none) {
			let restored = reed_solomon_simd::decode(
				k,
				self.parity_shards(),
				originals.iter().copied(),
				recovery.iter().copied(),
			)
			.map_err(|e| EcError::Corrupt(e.to_string()))?;
			for (idx, shard) in restored {
				if idx < k {
					data[idx] = Some(shard);
				}
			}
		}

		let mut block = Vec::with_capacity(k * len);
		for shard in data {
			block.extend(shard.ok_or_else(|| EcError::Corrupt("a data shard is missing".into()))?);
		}
		block.truncate(original_len);
		if open_stored(&block, block_hash).is_none() {
			return Err(EcError::WrongBlock);
		}
		Ok(block)
	}
}

/// The first bytes of a block stored in compressed form
const COMPRESSED_MAGIC: [u8; 4] = *b"GZ1\0";

/// The form in which a block is cut into shards: the block itself, or, when
/// `level` is set and it makes the block smaller, a frame of the magic and
/// the zstd stream. The identity of the block, and so its name and the
/// check, stay those of the original bytes (`open_stored`).
pub fn store_form(block: &[u8], level: Option<i32>) -> Vec<u8> {
	if let Some(level) = level {
		if let Ok(z) = crate::block::zstd_encode(block, level) {
			if z.len() + COMPRESSED_MAGIC.len() < block.len() {
				let mut framed = COMPRESSED_MAGIC.to_vec();
				framed.extend(z);
				return framed;
			}
		}
	}
	block.to_vec()
}

/// The original bytes of a block from its stored form, or `None` when the
/// stored form does not belong to `block_hash`. The plain form is tried
/// first, so a block which happens to begin with the magic is still taken
/// for what its hash says it is.
pub fn open_stored(stored: &[u8], block_hash: &Hash) -> Option<Vec<u8>> {
	if blake2sum(stored) == *block_hash {
		return Some(stored.to_vec());
	}
	let body = stored.strip_prefix(&COMPRESSED_MAGIC)?;
	let mut plain = Vec::new();
	zstd::stream::copy_decode(body, &mut plain).ok()?;
	(blake2sum(&plain) == *block_hash).then_some(plain)
}

/// What the first bytes of every shard file say
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardHeader {
	pub block_hash: Hash,
	pub scheme: Scheme,
	pub shard_idx: u8,
	pub original_len: u64,
	pub shard_len: u32,
	/// `blake2sum` of the payload
	pub shard_hash: Hash,
}

fn crc32c(data: &[u8]) -> u32 {
	crc_fast::checksum(crc_fast::CrcAlgorithm::Crc32Iscsi, data) as u32
}

impl ShardHeader {
	/// Build the header of shard `shard_idx` of `block_hash`, from its payload
	pub fn new(
		block_hash: Hash,
		scheme: Scheme,
		shard_idx: usize,
		original_len: usize,
		payload: &[u8],
	) -> Result<Self, EcError> {
		if shard_idx >= scheme.width() {
			return Err(EcError::Invalid(format!(
				"shard {} of a scheme of {}",
				shard_idx,
				scheme.width()
			)));
		}
		let shard_len = u32::try_from(payload.len())
			.map_err(|_| EcError::Invalid("a shard cannot exceed 4 GiB".into()))?;
		Ok(Self {
			block_hash,
			scheme,
			shard_idx: shard_idx as u8,
			original_len: original_len as u64,
			shard_len,
			shard_hash: blake2sum(payload),
		})
	}

	pub fn encode(&self) -> [u8; SHARD_HEADER_SIZE] {
		let mut b = [0u8; SHARD_HEADER_SIZE];
		b[0..4].copy_from_slice(&SHARD_MAGIC);
		b[4..6].copy_from_slice(&SHARD_VERSION.0.to_le_bytes());
		b[6] = SHARD_VERSION.1;
		b[7] = SHARD_VERSION.2;
		b[8..40].copy_from_slice(self.block_hash.as_slice());
		b[40] = self.scheme.k;
		b[41] = self.scheme.m;
		b[42] = self.shard_idx;
		// 43: reserved, zero
		b[44..52].copy_from_slice(&self.original_len.to_le_bytes());
		b[52..56].copy_from_slice(&self.shard_len.to_le_bytes());
		b[56..88].copy_from_slice(self.shard_hash.as_slice());
		let crc = crc32c(&b[0..88]);
		b[88..92].copy_from_slice(&crc.to_le_bytes());
		b
	}

	/// Read a header. The preamble (the first 8 bytes) is read before anything
	/// else, so that a shard of a newer format is refused by name, not taken
	/// for damage.
	pub fn decode(buf: &[u8]) -> Result<Self, EcError> {
		if buf.len() < 8 || buf[0..4] != SHARD_MAGIC {
			return Err(EcError::Corrupt("not a shard file".into()));
		}
		let major = u16::from_le_bytes([buf[4], buf[5]]);
		let (minor, patch) = (buf[6], buf[7]);
		if major != SHARD_VERSION.0 || minor > SHARD_VERSION.1 {
			let advice = if (major, minor) > (SHARD_VERSION.0, SHARD_VERSION.1) {
				"it was written by a newer Garage: upgrade this one before starting it on this data"
			} else {
				"no build reads that old a format"
			};
			return Err(EcError::Unsupported(format!(
				"shard file uses format version {}.{}.{}, this build reads {}.{}.{}: {}",
				major, minor, patch, SHARD_VERSION.0, SHARD_VERSION.1, SHARD_VERSION.2, advice
			)));
		}
		if buf.len() < SHARD_HEADER_SIZE {
			return Err(EcError::Corrupt("shard header is truncated".into()));
		}
		let b = &buf[..SHARD_HEADER_SIZE];
		if u32::from_le_bytes(b[88..92].try_into().unwrap()) != crc32c(&b[0..88]) {
			return Err(EcError::Corrupt("shard header checksum mismatch".into()));
		}
		let scheme = Scheme::new(b[40], b[41]).map_err(|e| EcError::Corrupt(e.to_string()))?;
		if b[42] as usize >= scheme.width() {
			return Err(EcError::Corrupt("shard index beyond the scheme".into()));
		}
		Ok(Self {
			block_hash: Hash::try_from(&b[8..40]).unwrap(),
			scheme,
			shard_idx: b[42],
			original_len: u64::from_le_bytes(b[44..52].try_into().unwrap()),
			shard_len: u32::from_le_bytes(b[52..56].try_into().unwrap()),
			shard_hash: Hash::try_from(&b[56..88]).unwrap(),
		})
	}

	/// The bytes of a shard file
	pub fn file_bytes(&self, payload: &[u8]) -> Vec<u8> {
		let mut out = Vec::with_capacity(SHARD_HEADER_SIZE + payload.len());
		out.extend_from_slice(&self.encode());
		out.extend_from_slice(payload);
		out
	}

	/// Check a whole shard file: the header, the length, and the payload against
	/// the hash in the header. Returns the header and the payload.
	pub fn open(file: &[u8]) -> Result<(Self, &[u8]), EcError> {
		let header = Self::decode(file)?;
		let payload = &file[SHARD_HEADER_SIZE..];
		if payload.len() != header.shard_len as usize {
			return Err(EcError::Corrupt(format!(
				"payload is {} bytes, the header says {}",
				payload.len(),
				header.shard_len
			)));
		}
		if blake2sum(payload) != header.shard_hash {
			return Err(EcError::Corrupt("payload does not match its hash".into()));
		}
		Ok((header, payload))
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_compressed_block_is_stored_framed_and_still_checked_against_its_own_hash() {
		let block: Vec<u8> = (0..200_000u32).map(|i| (i / 500) as u8).collect();
		let hash = blake2sum(&block);
		let framed = store_form(&block, Some(1));
		assert!(framed.len() < block.len() / 4, "compressible data shrinks");
		assert_eq!(open_stored(&framed, &hash).unwrap(), block);
		// through the shards
		let scheme = Scheme::new(4, 2).unwrap();
		let shards = scheme.encode(&framed).unwrap();
		let present: Vec<(usize, &[u8])> = (1..6).map(|i| (i, &shards[i][..])).collect();
		let stored = scheme.reconstruct(framed.len(), &present, &hash).unwrap();
		assert_eq!(open_stored(&stored, &hash).unwrap(), block);
		// a frame of other data is refused
		let other = store_form(&vec![7u8; 100_000], Some(1));
		assert!(open_stored(&other, &hash).is_none());
		// incompressible data, or no level: stored as it is
		let mut x = 0x9E37_79B9_7F4A_7C15u64;
		let noise: Vec<u8> = (0..5000)
			.map(|_| {
				x ^= x << 13;
				x ^= x >> 7;
				x ^= x << 17;
				(x >> 24) as u8
			})
			.collect();
		assert_eq!(store_form(&noise, Some(1)), noise);
		assert_eq!(store_form(&block, None), block);
		// a block which begins with the magic is still itself
		let mut tricky = COMPRESSED_MAGIC.to_vec();
		tricky.extend_from_slice(&noise);
		assert_eq!(store_form(&tricky, Some(1)), tricky);
		assert_eq!(open_stored(&tricky, &blake2sum(&tricky)).unwrap(), tricky);
	}

	fn block(len: usize, seed: u8) -> Vec<u8> {
		(0..len)
			.map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
			.collect()
	}

	/// Every way of losing `m` shards: rebuild the block exactly
	fn every_loss_of_m(k: u8, m: u8, len: usize) {
		let scheme = Scheme::new(k, m).unwrap();
		let data = block(len, k ^ m);
		let hash = blake2sum(&data);
		let shards = scheme.encode(&data).unwrap();
		assert_eq!(shards.len(), scheme.width());
		let width = scheme.width();
		// all subsets of size `m` to drop
		let mut drop = vec![0usize; m as usize];
		fn next(drop: &mut [usize], width: usize) -> bool {
			let m = drop.len();
			for i in (0..m).rev() {
				if drop[i] < width - (m - i) {
					drop[i] += 1;
					for j in i + 1..m {
						drop[j] = drop[j - 1] + 1;
					}
					return true;
				}
			}
			false
		}
		for (i, d) in drop.iter_mut().enumerate() {
			*d = i;
		}
		loop {
			let present: Vec<(usize, &[u8])> = shards
				.iter()
				.enumerate()
				.filter(|(i, _)| !drop.contains(i))
				.map(|(i, s)| (i, s.as_slice()))
				.collect();
			let got = scheme.reconstruct(len, &present, &hash).unwrap();
			assert_eq!(got, data, "RS({},{}) len {} lost {:?}", k, m, len, drop);
			if !next(&mut drop, width) {
				break;
			}
		}
	}

	#[test]
	fn any_m_shards_may_be_lost() {
		for (k, m) in [(2, 1), (3, 2), (4, 2), (6, 2)] {
			// odd, tiny, aligned and unaligned lengths
			for len in [1, 2, 3, 5, 63, 64, 65, 1000, 4097, 65_537] {
				every_loss_of_m(k, m, len);
			}
		}
	}

	#[test]
	fn a_larger_block_with_a_wide_scheme() {
		every_loss_of_m(8, 3, 1_000_003);
	}

	#[test]
	fn fewer_than_k_shards_is_refused() {
		let scheme = Scheme::new(4, 2).unwrap();
		let data = block(10_000, 1);
		let shards = scheme.encode(&data).unwrap();
		let present: Vec<(usize, &[u8])> = (0..3).map(|i| (i, shards[i].as_slice())).collect();
		assert!(matches!(
			scheme.reconstruct(data.len(), &present, &blake2sum(&data)),
			Err(EcError::NotEnoughShards { have: 3, need: 4 })
		));
	}

	#[test]
	fn a_consistently_altered_shard_is_caught_by_the_block_hash() {
		// the shard and its hash agree with each other, so the shard checks pass;
		// only the hash of the whole block can tell
		let scheme = Scheme::new(4, 2).unwrap();
		let data = block(10_000, 2);
		let hash = blake2sum(&data);
		let mut shards = scheme.encode(&data).unwrap();
		shards[1][7] ^= 0x40;
		let header = ShardHeader::new(hash, scheme, 1, data.len(), &shards[1]).unwrap();
		let file = header.file_bytes(&shards[1]);
		assert!(ShardHeader::open(&file).is_ok());
		let present: Vec<(usize, &[u8])> = shards
			.iter()
			.enumerate()
			.filter(|(i, _)| *i != 0)
			.map(|(i, s)| (i, s.as_slice()))
			.collect();
		assert_eq!(
			scheme.reconstruct(data.len(), &present, &hash),
			Err(EcError::WrongBlock)
		);
	}

	#[test]
	fn the_scheme_is_validated() {
		assert!(Scheme::new(1, 1).is_err());
		assert!(Scheme::new(4, 0).is_err());
		assert!(Scheme::new(2, 3).is_err());
		assert!(Scheme::new(200, 100).is_err());
		let scheme = Scheme::new(4, 2).unwrap();
		assert_eq!(Scheme::from_id(scheme.id()).unwrap(), scheme);
		assert_ne!(scheme.id(), 0);
		assert!(scheme.encode(&[]).is_err());
	}

	#[test]
	fn the_header_round_trips_and_checks_the_payload() {
		let scheme = Scheme::new(6, 2).unwrap();
		let data = block(50_000, 3);
		let hash = blake2sum(&data);
		let shards = scheme.encode(&data).unwrap();
		let header = ShardHeader::new(hash, scheme, 7, data.len(), &shards[7]).unwrap();
		let file = header.file_bytes(&shards[7]);
		let (read, payload) = ShardHeader::open(&file).unwrap();
		assert_eq!(read, header);
		assert_eq!(payload, shards[7].as_slice());

		let mut bad = file.clone();
		*bad.last_mut().unwrap() ^= 1;
		assert!(matches!(ShardHeader::open(&bad), Err(EcError::Corrupt(_))));
		let mut bad = file.clone();
		bad[41] ^= 1;
		assert!(matches!(ShardHeader::open(&bad), Err(EcError::Corrupt(_))));
		assert!(matches!(
			ShardHeader::open(&file[..file.len() - 1]),
			Err(EcError::Corrupt(_))
		));
		assert!(matches!(
			ShardHeader::open(&file[..40]),
			Err(EcError::Corrupt(_))
		));
	}

	#[test]
	fn the_preamble_is_fixed_and_a_newer_format_is_refused_by_name() {
		let scheme = Scheme::new(4, 2).unwrap();
		let data = block(1000, 4);
		let shards = scheme.encode(&data).unwrap();
		let header = ShardHeader::new(blake2sum(&data), scheme, 0, 1000, &shards[0]).unwrap();
		let file = header.file_bytes(&shards[0]);
		// contract with every later build: see docs/WAL_FORMAT.md
		assert_eq!(&file[0..8], b"GSHD\x01\x00\x00\x00");

		// a future layout: other sizes and an unknown tail, behind a higher version
		let mut future = b"GSHD".to_vec();
		future.extend_from_slice(&[1, 0, 3, 5]);
		future.extend_from_slice(&[0xee; 500]);
		match ShardHeader::decode(&future) {
			Err(EcError::Unsupported(msg)) => {
				assert!(msg.contains("1.3.5"), "{}", msg);
				assert!(msg.contains("this build reads 1.0.0"), "{}", msg);
				assert!(msg.contains("upgrade"), "{}", msg);
			}
			other => panic!("unexpected: {:?}", other),
		}
		let mut other_major = b"GSHD".to_vec();
		other_major.extend_from_slice(&[2, 0, 0, 0]);
		assert!(matches!(
			ShardHeader::decode(&other_major),
			Err(EcError::Unsupported(_))
		));
		// a higher patch is read
		let mut patched = file.clone();
		patched[7] = 9;
		let crc = crc32c(&patched[0..88]);
		patched[88..92].copy_from_slice(&crc.to_le_bytes());
		assert!(ShardHeader::open(&patched).is_ok());
	}
}
