// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Every released log format must stay readable. `testdata/format<N>` holds a
//! log of that format, written once by the build which introduced it and never
//! regenerated afterwards: if a change to the code makes one of these tests
//! fail, the change broke the reading of logs which exist in the field.
//!
//! To add a format: bump the version, keep a reader for the old one, and add a
//! `write_format<N>_fixture` test and a `reads_the_frozen_format<N>_log` test
//! here. See `docs/WAL_FORMAT.md`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::segment::list_segments;
use crate::{Wal, WalDbOp, WalError, WalOptions, WalPayload};

fn testdata(name: &str) -> PathBuf {
	Path::new(env!("CARGO_MANIFEST_DIR"))
		.join("testdata")
		.join(name)
}

fn opts() -> WalOptions {
	WalOptions {
		group_commit_max_delay: Duration::ZERO,
		..Default::default()
	}
}

/// What the frozen format 2 log holds, in order
fn format2_payloads() -> Vec<WalPayload> {
	vec![
		WalPayload::DbBatch(vec![
			WalDbOp::Insert {
				tree: "object".into(),
				key: b"bucket/key-1".to_vec(),
				value: vec![1, 2, 3, 4],
			},
			WalDbOp::Insert {
				tree: "version".into(),
				key: b"v1".to_vec(),
				value: vec![9; 40],
			},
		]),
		WalPayload::BlockInline {
			hash: [7u8; 32],
			data: [&[0u8][..], b"inline block content"].concat(),
		},
		WalPayload::BlockStaged {
			hash: [8u8; 32],
			stage_path: "/data/ab/cd/.stage.tmp1".into(),
			tgt_path: "/data/ab/cd/abcd".into(),
		},
		WalPayload::DbBatch(vec![
			WalDbOp::Remove {
				tree: "object".into(),
				key: b"bucket/key-1".to_vec(),
			},
			WalDbOp::Clear {
				tree: "scratch".into(),
			},
		]),
	]
}

fn copy_dir(from: &Path, to: &Path) {
	std::fs::create_dir_all(to).unwrap();
	for entry in std::fs::read_dir(from).unwrap().flatten() {
		if entry.path().is_file() {
			std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
		}
	}
}

/// Run by hand once, when format 2 was introduced:
/// `cargo test -p garage_wal -- --ignored write_format2_fixture`
#[test]
#[ignore]
fn write_format2_fixture() {
	let dir = testdata("format2");
	assert!(
		!dir.exists(),
		"{} exists: a frozen fixture is never rewritten",
		dir.display()
	);
	let scratch = mktemp::Temp::new_dir().unwrap();
	{
		let (wal, _) = Wal::open_and_recover(scratch.as_path(), opts()).unwrap();
		for payload in format2_payloads() {
			wal.append_sync(payload).unwrap();
		}
	}
	copy_dir(scratch.as_path(), &dir);
	// the lock file is created by whoever opens the log
	let _ = std::fs::remove_file(dir.join("wal.lock"));
}

#[test]
fn reads_the_frozen_format2_log() {
	let dir = mktemp::Temp::new_dir().unwrap();
	copy_dir(&testdata("format2"), dir.as_path());
	let (wal, records) = Wal::open_and_recover(dir.as_path(), opts()).unwrap();
	let found: Vec<WalPayload> = records.into_iter().map(|r| r.payload).collect();
	assert_eq!(found, format2_payloads());

	// and it can be appended to, and read again, in the same format
	wal.append_sync(WalPayload::DbBatch(vec![WalDbOp::Clear {
		tree: "x".into(),
	}]))
	.unwrap();
	drop(wal);
	let (_, records) = Wal::open_and_recover(dir.as_path(), opts()).unwrap();
	assert_eq!(records.len(), format2_payloads().len() + 1);
}

/// Set the version in the preamble of a file, and make its checksum valid again
fn stamp(file: &Path, version: crate::format::FormatVersion) {
	let mut bytes = std::fs::read(file).unwrap();
	bytes[4..8].copy_from_slice(&version.to_bytes());
	let header = match bytes[0..4] {
		[b'G', b'W', b'A', b'L'] => crate::format::SEGMENT_HEADER_SIZE,
		_ => bytes.len(),
	};
	let crc = crate::format::crc32c(&bytes[..header - 4]);
	bytes[header - 4..header].copy_from_slice(&crc.to_le_bytes());
	std::fs::write(file, bytes).unwrap();
}

fn open_with_segment_version(version: crate::format::FormatVersion) -> Result<(), WalError> {
	let dir = mktemp::Temp::new_dir().unwrap();
	copy_dir(&testdata("format2"), dir.as_path());
	let (_, segment) = list_segments(dir.as_path()).unwrap().remove(0);
	stamp(&segment, version);
	Wal::open_and_recover(dir.as_path(), opts()).map(|_| ())
}

#[test]
fn the_preamble_is_fixed() {
	use crate::format::*;
	// bytes 0..4: magic; bytes 4..8: major (u16 LE), minor, patch. This is a
	// contract with every build there will ever be: see docs/WAL_FORMAT.md
	let segment = SegmentHeader {
		segment_id: 1,
		first_lsn: 1,
		wal_id: [0; 16],
	}
	.encode();
	assert_eq!(&segment[0..8], b"GWAL\x02\x00\x00\x00");
	let checkpoint = CheckpointMeta::default().encode();
	assert_eq!(&checkpoint[0..8], b"GWCK\x02\x00\x00\x00");
	assert_eq!(&encode_id_file(&[0; 16])[0..8], b"GWID\x01\x00\x00\x00");
	assert_eq!(FormatVersion::new(0x0102, 3, 4).to_bytes(), [2, 1, 3, 4]);
	assert_eq!(
		FormatVersion::from_bytes([2, 1, 3, 4]).to_string(),
		"258.3.4"
	);
}

#[test]
fn a_newer_format_is_refused_by_name_and_says_what_to_do() {
	use crate::format::{FormatVersion, SEGMENT_VERSION};
	assert_eq!(SEGMENT_VERSION.to_string(), "2.0.0");
	for newer in [
		FormatVersion::new(3, 0, 0),
		FormatVersion::new(2, 3, 5),
		FormatVersion::new(2, 1, 0),
	] {
		match open_with_segment_version(newer) {
			Err(WalError::Unsupported(msg)) => {
				assert!(msg.contains(&newer.to_string()), "{}", msg);
				assert!(msg.contains("this build reads 2.0.0"), "{}", msg);
				assert!(msg.contains("upgrade"), "{}", msg);
			}
			Err(e) => panic!("{}: must be refused as unsupported, got {}", newer, e),
			Ok(()) => panic!("{} was opened", newer),
		}
	}
}

#[test]
fn an_older_format_nobody_reads_is_refused_without_calling_it_damage() {
	use crate::format::FormatVersion;
	match open_with_segment_version(FormatVersion::new(0, 9, 0)) {
		Err(WalError::Unsupported(msg)) => assert!(msg.contains("no build reads"), "{}", msg),
		other => panic!("unexpected: {:?}", other.map(|_| ())),
	}
}

#[test]
fn a_higher_patch_is_read() {
	use crate::format::FormatVersion;
	open_with_segment_version(FormatVersion::new(2, 0, 9)).unwrap();
}

#[test]
fn the_version_is_read_before_anything_else_in_the_file() {
	use crate::format::{CheckpointMeta, FormatVersion};
	// a file of a future layout: a different size and an unknown tail
	let mut future = b"GWCK".to_vec();
	future.extend_from_slice(&FormatVersion::new(2, 7, 1).to_bytes());
	future.extend_from_slice(&[0xee; 300]);
	match CheckpointMeta::decode(&future) {
		Err(WalError::Unsupported(msg)) => assert!(msg.contains("2.7.1"), "{}", msg),
		other => panic!("unexpected: {:?}", other.map(|_| ())),
	}
	let mut id = b"GWID".to_vec();
	id.extend_from_slice(&FormatVersion::new(1, 2, 0).to_bytes());
	id.extend_from_slice(&[0; 3]);
	assert!(matches!(
		crate::format::decode_id_file(&id),
		Err(WalError::Unsupported(_))
	));
}
