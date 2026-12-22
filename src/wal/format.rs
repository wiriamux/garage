// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! On-disk format, version 2.
//!
//! - `wal.id`: identity of the log, also stored in the metadata database.
//! - segment: 48 byte header, then frames
//!   `[len u32][crc u32][lsn u64][kind u8][flags u8][batch_index u16][payload]`.
//! - a commit marker frame follows every batch once that batch has been
//!   fsync'd: whatever precedes a marker is known to have been durable.
//! - `checkpoint.meta`: everything up to `checkpoint_lsn` is applied.
//!
//! Frame checksums are salted with the log identity and segment number, so that
//! bytes found inside a payload (client data) can never pass for a frame.

use std::path::PathBuf;

use crate::WalError;

pub const SEGMENT_MAGIC: [u8; 4] = *b"GWAL";
pub const SEGMENT_VERSION: FormatVersion = FormatVersion::new(2, 0, 0);
pub const SEGMENT_HEADER_SIZE: usize = 48;

pub const CHECKPOINT_MAGIC: [u8; 4] = *b"GWCK";
pub const CHECKPOINT_VERSION: FormatVersion = FormatVersion::new(2, 0, 0);
pub const CHECKPOINT_META_SIZE: usize = 44;

pub const ID_MAGIC: [u8; 4] = *b"GWID";
pub const ID_VERSION: FormatVersion = FormatVersion::new(1, 0, 0);
pub const ID_FILE_SIZE: usize = 28;

pub const RECORD_HEADER_SIZE: usize = 20;

pub const KIND_DB_BATCH: u8 = 1;
pub const KIND_BLOCK_INLINE: u8 = 2;
pub const KIND_BLOCK_STAGED: u8 = 3;
pub const KIND_OPEN_TREE: u8 = 4;
pub const KIND_CHECKPOINT: u8 = 5;
pub const KIND_BLOCK_DELETE: u8 = 6;
pub const KIND_COMMIT: u8 = 7;

/// Header flag: last record of a group commit batch
pub const FLAG_BATCH_END: u8 = 0x01;

const OP_INSERT: u8 = 1;
const OP_REMOVE: u8 = 2;
const OP_CLEAR: u8 = 3;

/// Identity of a log, shared with the metadata database which it belongs to
pub type WalId = [u8; 16];

#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
	crc_fast::checksum(crc_fast::CrcAlgorithm::Crc32Iscsi, data) as u32
}

fn check_crc(buf: &[u8], what: &str) -> Result<(), WalError> {
	let body = buf.len() - 4;
	if u32::from_le_bytes(buf[body..].try_into().unwrap()) != crc32c(&buf[..body]) {
		return Err(WalError::Corruption(format!("{} CRC mismatch", what)));
	}
	Ok(())
}

/// Version of the format of one kind of file.
///
/// **The preamble of every file of the log is fixed forever:** bytes 0 to 3 are
/// the magic number of the kind of file, bytes 4 to 7 the version, as
/// `major` (u16, little endian), `minor` (u8) and `patch` (u8). Nothing else
/// in the file is promised to later builds, so that any build can tell what
/// it is looking at, and what to do about it, whatever the rest looks like.
///
/// - `major`: a change which older readers cannot read.
/// - `minor`: an addition which older readers cannot ignore safely either, so
///   a build refuses a log with a higher minor than its own. It is never
///   taken for damage.
/// - `patch`: no change of the format; every build of that major and minor
///   reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FormatVersion {
	pub major: u16,
	pub minor: u8,
	pub patch: u8,
}

impl FormatVersion {
	pub const fn new(major: u16, minor: u8, patch: u8) -> Self {
		Self {
			major,
			minor,
			patch,
		}
	}

	pub fn to_bytes(self) -> [u8; 4] {
		let major = self.major.to_le_bytes();
		[major[0], major[1], self.minor, self.patch]
	}

	pub fn from_bytes(b: [u8; 4]) -> Self {
		Self::new(u16::from_le_bytes([b[0], b[1]]), b[2], b[3])
	}

	/// Whether a build whose format is `self` reads a file of version `found`
	pub fn reads(self, found: FormatVersion) -> bool {
		found.major == self.major && found.minor <= self.minor
	}
}

impl std::fmt::Display for FormatVersion {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
	}
}

/// Read the preamble, which is all that a build of any version can rely on.
/// Nothing but the first 8 bytes is looked at.
fn check_magic(
	buf: &[u8],
	magic: [u8; 4],
	ours: FormatVersion,
	what: &str,
) -> Result<(), WalError> {
	if buf.len() < 8 || buf[0..4] != magic {
		return Err(WalError::Corruption(format!("invalid {} magic", what)));
	}
	let found = FormatVersion::from_bytes(buf[4..8].try_into().unwrap());
	if !ours.reads(found) {
		let advice = if (found.major, found.minor) > (ours.major, ours.minor) {
			"it was written by a newer Garage: upgrade this one before starting it on this data"
		} else {
			"no build reads that old a format (see docs/WAL_FORMAT.md)"
		};
		return Err(WalError::Unsupported(format!(
			"{} uses format version {}, this build reads {}: {}",
			what, found, ours, advice
		)));
	}
	Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentHeader {
	pub segment_id: u64,
	pub first_lsn: u64,
	pub wal_id: WalId,
}

impl SegmentHeader {
	pub fn encode(&self) -> [u8; SEGMENT_HEADER_SIZE] {
		let mut buf = [0u8; SEGMENT_HEADER_SIZE];
		buf[0..4].copy_from_slice(&SEGMENT_MAGIC);
		buf[4..8].copy_from_slice(&SEGMENT_VERSION.to_bytes());
		buf[8..16].copy_from_slice(&self.segment_id.to_le_bytes());
		buf[16..24].copy_from_slice(&self.first_lsn.to_le_bytes());
		buf[24..40].copy_from_slice(&self.wal_id);
		// 40..44: header flags, none defined
		let crc = crc32c(&buf[0..44]);
		buf[44..48].copy_from_slice(&crc.to_le_bytes());
		buf
	}

	pub fn decode(buf: &[u8]) -> Result<Self, WalError> {
		check_magic(buf, SEGMENT_MAGIC, SEGMENT_VERSION, "WAL segment header")?;
		if buf.len() < SEGMENT_HEADER_SIZE {
			return Err(WalError::Corruption("truncated WAL segment header".into()));
		}
		let buf = &buf[..SEGMENT_HEADER_SIZE];
		check_crc(buf, "WAL segment header")?;
		if buf[40..44] != [0; 4] {
			return Err(WalError::Unsupported("unknown segment header flags".into()));
		}
		Ok(Self {
			segment_id: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
			first_lsn: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
			wal_id: buf[24..40].try_into().unwrap(),
		})
	}

	pub fn salt(&self) -> Salt {
		let mut salt = [0u8; 24];
		salt[..16].copy_from_slice(&self.wal_id);
		salt[16..].copy_from_slice(&self.segment_id.to_le_bytes());
		salt
	}
}

/// Mixed into every frame checksum of a segment
pub type Salt = [u8; 24];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CheckpointMeta {
	pub checkpoint_lsn: u64,
	/// Highest segment number ever used
	pub checkpoint_segment_id: u64,
	pub wal_id: WalId,
}

impl CheckpointMeta {
	pub fn encode(&self) -> [u8; CHECKPOINT_META_SIZE] {
		let mut buf = [0u8; CHECKPOINT_META_SIZE];
		buf[0..4].copy_from_slice(&CHECKPOINT_MAGIC);
		buf[4..8].copy_from_slice(&CHECKPOINT_VERSION.to_bytes());
		buf[8..16].copy_from_slice(&self.checkpoint_lsn.to_le_bytes());
		buf[16..24].copy_from_slice(&self.checkpoint_segment_id.to_le_bytes());
		buf[24..40].copy_from_slice(&self.wal_id);
		let crc = crc32c(&buf[0..40]);
		buf[40..44].copy_from_slice(&crc.to_le_bytes());
		buf
	}

	pub fn decode(buf: &[u8]) -> Result<Self, WalError> {
		check_magic(buf, CHECKPOINT_MAGIC, CHECKPOINT_VERSION, "checkpoint.meta")?;
		if buf.len() != CHECKPOINT_META_SIZE {
			return Err(WalError::Corruption("invalid checkpoint.meta size".into()));
		}
		check_crc(buf, "checkpoint.meta")?;
		Ok(Self {
			checkpoint_lsn: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
			checkpoint_segment_id: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
			wal_id: buf[24..40].try_into().unwrap(),
		})
	}
}

pub fn encode_id_file(id: &WalId) -> [u8; ID_FILE_SIZE] {
	let mut buf = [0u8; ID_FILE_SIZE];
	buf[0..4].copy_from_slice(&ID_MAGIC);
	buf[4..8].copy_from_slice(&ID_VERSION.to_bytes());
	buf[8..24].copy_from_slice(id);
	let crc = crc32c(&buf[0..24]);
	buf[24..28].copy_from_slice(&crc.to_le_bytes());
	buf
}

pub fn decode_id_file(buf: &[u8]) -> Result<WalId, WalError> {
	check_magic(buf, ID_MAGIC, ID_VERSION, "wal.id")?;
	if buf.len() != ID_FILE_SIZE {
		return Err(WalError::Corruption("invalid wal.id size".into()));
	}
	check_crc(buf, "wal.id")?;
	Ok(buf[8..24].try_into().unwrap())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalDbOp {
	Insert {
		tree: String,
		key: Vec<u8>,
		value: Vec<u8>,
	},
	Remove {
		tree: String,
		key: Vec<u8>,
	},
	Clear {
		tree: String,
	},
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalPayload {
	DbBatch(Vec<WalDbOp>),
	BlockInline {
		hash: [u8; 32],
		data: Vec<u8>,
	},
	BlockStaged {
		hash: [u8; 32],
		stage_path: PathBuf,
		tgt_path: PathBuf,
	},
	OpenTree {
		name: String,
	},
	Checkpoint {
		lsn: u64,
	},
	BlockDelete {
		hash: [u8; 32],
	},
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecord {
	pub lsn: u64,
	pub payload: WalPayload,
}

/// Whether replaying a record of this kind changes anything
pub fn is_data_kind(kind: u8) -> bool {
	matches!(
		kind,
		KIND_DB_BATCH | KIND_BLOCK_INLINE | KIND_BLOCK_STAGED | KIND_BLOCK_DELETE
	)
}

impl WalPayload {
	pub fn kind(&self) -> u8 {
		match self {
			WalPayload::DbBatch(_) => KIND_DB_BATCH,
			WalPayload::BlockInline { .. } => KIND_BLOCK_INLINE,
			WalPayload::BlockStaged { .. } => KIND_BLOCK_STAGED,
			WalPayload::OpenTree { .. } => KIND_OPEN_TREE,
			WalPayload::Checkpoint { .. } => KIND_CHECKPOINT,
			WalPayload::BlockDelete { .. } => KIND_BLOCK_DELETE,
		}
	}

	pub fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), WalError> {
		match self {
			WalPayload::DbBatch(ops) => {
				let count = u32::try_from(ops.len())
					.map_err(|_| WalError::InvalidInput("too many ops in batch".into()))?;
				out.extend_from_slice(&count.to_le_bytes());
				for op in ops {
					match op {
						WalDbOp::Insert { tree, key, value } => {
							out.push(OP_INSERT);
							write_bytes(out, tree.as_bytes())?;
							write_bytes(out, key)?;
							write_bytes(out, value)?;
						}
						WalDbOp::Remove { tree, key } => {
							out.push(OP_REMOVE);
							write_bytes(out, tree.as_bytes())?;
							write_bytes(out, key)?;
						}
						WalDbOp::Clear { tree } => {
							out.push(OP_CLEAR);
							write_bytes(out, tree.as_bytes())?;
						}
					}
				}
			}
			WalPayload::BlockInline { hash, data } => {
				out.extend_from_slice(hash);
				out.extend_from_slice(data);
			}
			WalPayload::BlockStaged {
				hash,
				stage_path,
				tgt_path,
			} => {
				out.extend_from_slice(hash);
				let stage_str = stage_path
					.to_str()
					.ok_or_else(|| WalError::InvalidInput("non-UTF8 stage_path in WAL".into()))?;
				let tgt_str = tgt_path
					.to_str()
					.ok_or_else(|| WalError::InvalidInput("non-UTF8 tgt_path in WAL".into()))?;
				write_bytes(out, stage_str.as_bytes())?;
				write_bytes(out, tgt_str.as_bytes())?;
			}
			WalPayload::OpenTree { name } => write_bytes(out, name.as_bytes())?,
			WalPayload::Checkpoint { lsn } => out.extend_from_slice(&lsn.to_le_bytes()),
			WalPayload::BlockDelete { hash } => out.extend_from_slice(hash),
		}
		Ok(())
	}

	pub fn decode_body(kind: u8, mut body: &[u8]) -> Result<Self, WalError> {
		let payload = match kind {
			KIND_DB_BATCH => {
				let count = read_u32(&mut body)? as usize;
				let mut ops = Vec::with_capacity(count.min(4096));
				for _ in 0..count {
					let op_tag = read_u8(&mut body)?;
					let tree = read_string(&mut body)?;
					ops.push(match op_tag {
						OP_INSERT => {
							let key = read_bytes(&mut body)?.to_vec();
							let value = read_bytes(&mut body)?.to_vec();
							WalDbOp::Insert { tree, key, value }
						}
						OP_REMOVE => {
							let key = read_bytes(&mut body)?.to_vec();
							WalDbOp::Remove { tree, key }
						}
						OP_CLEAR => WalDbOp::Clear { tree },
						_ => {
							return Err(WalError::Corruption(format!(
								"unknown WAL DB op tag: {}",
								op_tag
							)))
						}
					});
				}
				WalPayload::DbBatch(ops)
			}
			KIND_BLOCK_INLINE => {
				let hash = read_hash(&mut body)?;
				let data = std::mem::take(&mut body).to_vec();
				WalPayload::BlockInline { hash, data }
			}
			KIND_BLOCK_STAGED => {
				let hash = read_hash(&mut body)?;
				let stage_path = PathBuf::from(read_string(&mut body)?);
				let tgt_path = PathBuf::from(read_string(&mut body)?);
				WalPayload::BlockStaged {
					hash,
					stage_path,
					tgt_path,
				}
			}
			KIND_OPEN_TREE => WalPayload::OpenTree {
				name: read_string(&mut body)?,
			},
			KIND_CHECKPOINT => {
				if body.len() < 8 {
					return Err(WalError::Corruption("truncated checkpoint record".into()));
				}
				let lsn = u64::from_le_bytes(body[..8].try_into().unwrap());
				body = &body[8..];
				WalPayload::Checkpoint { lsn }
			}
			KIND_BLOCK_DELETE => WalPayload::BlockDelete {
				hash: read_hash(&mut body)?,
			},
			_ => {
				return Err(WalError::Corruption(format!(
					"unknown WAL record kind: {}",
					kind
				)))
			}
		};
		if !body.is_empty() {
			return Err(WalError::Corruption("trailing bytes in WAL record".into()));
		}
		Ok(payload)
	}
}

/// Decoded frame header
#[derive(Debug, Clone, Copy)]
pub(crate) struct FrameHeader {
	pub len: usize,
	pub crc: u32,
	pub lsn: u64,
	pub kind: u8,
	pub flags: u8,
	pub batch_index: u16,
}

impl FrameHeader {
	pub(crate) fn parse(buf: &[u8]) -> Self {
		Self {
			len: u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize,
			crc: u32::from_le_bytes(buf[4..8].try_into().unwrap()),
			lsn: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
			kind: buf[16],
			flags: buf[17],
			batch_index: u16::from_le_bytes(buf[18..20].try_into().unwrap()),
		}
	}
}

/// Checksum of a frame: salt, length, then everything after the checksum field
pub(crate) fn frame_crc(salt: &Salt, frame: &[u8]) -> u32 {
	let mut digest = crc_fast::Digest::new(crc_fast::CrcAlgorithm::Crc32Iscsi);
	digest.update(salt);
	digest.update(&frame[0..4]);
	digest.update(&frame[8..]);
	digest.finalize() as u32
}

pub(crate) fn encode_frame(
	salt: &Salt,
	lsn: u64,
	kind: u8,
	flags: u8,
	batch_index: u16,
	body: &[u8],
	out: &mut Vec<u8>,
) -> Result<(), WalError> {
	let len = u32::try_from(body.len())
		.map_err(|_| WalError::InvalidInput("WAL record exceeds u32 length".into()))?;
	let start = out.len();
	out.extend_from_slice(&len.to_le_bytes());
	out.extend_from_slice(&[0; 4]);
	out.extend_from_slice(&lsn.to_le_bytes());
	out.push(kind);
	out.push(flags);
	out.extend_from_slice(&batch_index.to_le_bytes());
	out.extend_from_slice(body);
	let crc = frame_crc(salt, &out[start..]);
	out[start + 4..start + 8].copy_from_slice(&crc.to_le_bytes());
	Ok(())
}

/// Encode a single record as a batch of its own (tools and tests)
pub fn encode_record_into(
	salt: &Salt,
	lsn: u64,
	payload: &WalPayload,
	out: &mut Vec<u8>,
) -> Result<(), WalError> {
	let mut body = Vec::new();
	payload.encode_body(&mut body)?;
	encode_frame(salt, lsn, payload.kind(), FLAG_BATCH_END, 0, &body, out)
}

fn write_bytes(out: &mut Vec<u8>, data: &[u8]) -> Result<(), WalError> {
	let len = u32::try_from(data.len())
		.map_err(|_| WalError::InvalidInput("field exceeds u32 length".into()))?;
	out.extend_from_slice(&len.to_le_bytes());
	out.extend_from_slice(data);
	Ok(())
}

fn read_u8(buf: &mut &[u8]) -> Result<u8, WalError> {
	if buf.is_empty() {
		return Err(WalError::Corruption("unexpected EOF reading u8".into()));
	}
	let v = buf[0];
	*buf = &buf[1..];
	Ok(v)
}

fn read_u32(buf: &mut &[u8]) -> Result<u32, WalError> {
	if buf.len() < 4 {
		return Err(WalError::Corruption("unexpected EOF reading u32".into()));
	}
	let v = u32::from_le_bytes(buf[0..4].try_into().unwrap());
	*buf = &buf[4..];
	Ok(v)
}

fn read_bytes<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], WalError> {
	let len = read_u32(buf)? as usize;
	if buf.len() < len {
		return Err(WalError::Corruption("unexpected EOF reading bytes".into()));
	}
	let slice = &buf[..len];
	*buf = &buf[len..];
	Ok(slice)
}

fn read_string(buf: &mut &[u8]) -> Result<String, WalError> {
	String::from_utf8(read_bytes(buf)?.to_vec())
		.map_err(|_| WalError::Corruption("invalid UTF-8 in WAL record".into()))
}

fn read_hash(buf: &mut &[u8]) -> Result<[u8; 32], WalError> {
	if buf.len() < 32 {
		return Err(WalError::Corruption("truncated block hash".into()));
	}
	let hash = buf[..32].try_into().unwrap();
	*buf = &buf[32..];
	Ok(hash)
}
