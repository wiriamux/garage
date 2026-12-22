// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Injected I/O faults and on-disk damage.

use std::time::Duration;

use crate::segment::list_segments;
use crate::{Wal, WalDbOp, WalOptions, WalPayload, WalRecord};

fn opts(segment_size: usize) -> WalOptions {
	WalOptions {
		segment_size,
		group_commit_max_delay: Duration::ZERO,
		..Default::default()
	}
}

fn put(wal: &Wal, key: &str, len: usize) -> Result<u64, crate::WalError> {
	wal.append_db_ops(vec![WalDbOp::Insert {
		tree: "t".into(),
		key: key.as_bytes().to_vec(),
		value: vec![0x5a; len],
	}])
}

/// Keys of the data records, in log order
fn keys(records: &[WalRecord]) -> Vec<String> {
	records
		.iter()
		.filter_map(|r| match &r.payload {
			WalPayload::DbBatch(ops) => match &ops[0] {
				WalDbOp::Insert { key, .. } => Some(String::from_utf8_lossy(key).into_owned()),
				_ => None,
			},
			_ => None,
		})
		.collect()
}

fn poisoned_after(failpoint: &str) {
	let dir = mktemp::Temp::new_dir().unwrap();
	let scoped = format!("{}|{}", failpoint, dir.as_path().display());
	let (wal, _) = Wal::open_and_recover(dir.as_path(), opts(1 << 20)).unwrap();
	put(&wal, "a", 100).unwrap();

	garage_failpoint::set(&scoped, "error@1");
	assert!(put(&wal, "b", 100).is_err(), "injected fault not reported");
	// The fault is transient, yet the writer must never acknowledge again
	assert!(
		put(&wal, "c", 100).is_err(),
		"{}: acknowledged after an I/O error",
		failpoint
	);
	assert!(put(&wal, "d", 100).is_err());
	garage_failpoint::clear(&scoped);
	drop(wal);

	let (_wal, records) = Wal::open_and_recover(dir.as_path(), opts(1 << 20)).unwrap();
	assert_eq!(
		keys(&records),
		["a"],
		"reopen must equal the acknowledged set"
	);
}

#[test]
fn d4_fsync_error_poisons_writer() {
	poisoned_after("wal.sync");
}

#[test]
fn d4_short_write_poisons_writer() {
	poisoned_after("wal.write.short");
}

/// H8: damage in front of later acknowledged records is not a torn tail
#[test]
fn h8_bit_flip_in_last_segment_fails_closed() {
	for which in 0..3 {
		let dir = mktemp::Temp::new_dir().unwrap();
		let (wal, _) = Wal::open_and_recover(dir.as_path(), opts(1 << 20)).unwrap();
		let segment = || list_segments(dir.as_path()).unwrap().pop().unwrap().1;
		let mut ends = Vec::new();
		for key in ["a", "b", "c"] {
			put(&wal, key, 500).unwrap();
			ends.push(std::fs::metadata(segment()).unwrap().len() as usize);
		}
		drop(wal);

		let path = segment();
		let mut bytes = std::fs::read(&path).unwrap();
		// Inside the value of the record which ends near `ends[which]`
		bytes[ends[which] - 200] ^= 0x01;
		std::fs::write(&path, &bytes).unwrap();

		let res = Wal::open_and_recover(dir.as_path(), opts(1 << 20));
		assert!(
			res.is_err(),
			"record {}: damaged log opened, {:?} survive",
			which,
			res.map(|(_, r)| keys(&r))
		);
		assert_eq!(std::fs::read(&path).unwrap(), bytes, "damaged file changed");
	}
}

/// M-D8: a missing segment must not be silently skipped
#[test]
fn md8_missing_segment_fails_closed() {
	let dir = mktemp::Temp::new_dir().unwrap();
	let (wal, _) = Wal::open_and_recover(dir.as_path(), opts(4096)).unwrap();
	for i in 0..30 {
		put(&wal, &format!("k{}", i), 1000).unwrap();
	}
	drop(wal);
	let segments = list_segments(dir.as_path()).unwrap();
	assert!(segments.len() >= 4);
	std::fs::remove_file(&segments[1].1).unwrap();
	assert!(
		Wal::open_and_recover(dir.as_path(), opts(4096)).is_err(),
		"log with a hole was accepted"
	);
}

/// M-D8: a crash while creating a segment must not block startup
#[test]
fn md8_partial_segment_header_does_not_block_startup() {
	for len in [0usize, 7, 28, 48, 4096] {
		let dir = mktemp::Temp::new_dir().unwrap();
		let (wal, _) = Wal::open_and_recover(dir.as_path(), opts(1 << 20)).unwrap();
		put(&wal, "a", 100).unwrap();
		drop(wal);
		let last = list_segments(dir.as_path()).unwrap().pop().unwrap();
		let next = crate::segment::segment_path(dir.as_path(), last.0 + 1);
		// Size allocated, content never written
		std::fs::write(&next, vec![0u8; len]).unwrap();

		let (wal, records) = Wal::open_and_recover(dir.as_path(), opts(1 << 20))
			.unwrap_or_else(|e| panic!("{} zero bytes block startup: {}", len, e));
		assert_eq!(keys(&records), ["a"]);
		put(&wal, "b", 100).unwrap();
		drop(wal);
		let (_wal, records) = Wal::open_and_recover(dir.as_path(), opts(1 << 20)).unwrap();
		assert_eq!(keys(&records), ["a", "b"]);
	}
}
