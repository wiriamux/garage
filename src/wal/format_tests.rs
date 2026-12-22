// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Format coverage, batching, size limits and checkpoint bookkeeping.

use std::path::PathBuf;
use std::time::Duration;

use super::*;
use crate::format::{FrameHeader, KIND_COMMIT, RECORD_HEADER_SIZE, SEGMENT_HEADER_SIZE};
use crate::segment::{list_segments, segment_path};

fn opts() -> WalOptions {
	WalOptions {
		group_commit_max_delay: Duration::from_millis(0),
		..Default::default()
	}
}

fn every_payload() -> Vec<WalPayload> {
	vec![
		WalPayload::DbBatch(vec![
			WalDbOp::Insert {
				tree: "a".into(),
				key: vec![1, 0, 2],
				value: vec![3; 70_000],
			},
			WalDbOp::Remove {
				tree: "é".into(),
				key: vec![],
			},
			WalDbOp::Clear { tree: "c".into() },
		]),
		WalPayload::DbBatch(vec![]),
		WalPayload::BlockInline {
			hash: [7; 32],
			data: vec![],
		},
		WalPayload::BlockStaged {
			hash: [8; 32],
			stage_path: PathBuf::from("/a/b.stage"),
			tgt_path: PathBuf::from("/a/b"),
		},
		WalPayload::OpenTree { name: "t".into() },
		WalPayload::Checkpoint { lsn: 0 },
		WalPayload::BlockDelete { hash: [9; 32] },
	]
}

/// WAL-U4: every record type comes back as it was written
#[test]
fn u4_every_record_type_roundtrips() {
	let dir = mktemp::Temp::new_dir().unwrap();
	let id = {
		let (wal, _) = Wal::open_and_recover(dir.as_path(), opts()).unwrap();
		for p in every_payload() {
			wal.append_sync(p).unwrap();
		}
		wal.id()
	};
	let (wal, records) = Wal::open_and_recover(dir.as_path(), opts()).unwrap();
	assert_eq!(wal.id(), id);
	let lsns = records.iter().map(|r| r.lsn).collect::<Vec<_>>();
	assert_eq!(lsns, (1..=every_payload().len() as u64).collect::<Vec<_>>());
	let payloads = records.into_iter().map(|r| r.payload).collect::<Vec<_>>();
	assert_eq!(payloads, every_payload());
}

/// WAL-U7: concurrent appends with segment rotation and pruning lose nothing
/// which no checkpoint covers
#[test]
fn u7_stress_with_rotation_and_pruning() {
	let dir = mktemp::Temp::new_dir().unwrap();
	let opts = WalOptions {
		segment_size: 4096,
		max_batch_bytes: 2048,
		group_commit_max_delay: Duration::from_millis(1),
		..Default::default()
	};
	let (wal, _) = Wal::open_and_recover(dir.as_path(), opts.clone()).unwrap();
	let writers = (0..8u8)
		.map(|t| {
			let wal = wal.clone();
			std::thread::spawn(move || {
				(0..150u8)
					.map(|i| {
						let data = vec![t ^ i; 100 + i as usize];
						let lsn = wal
							.append_sync(WalPayload::BlockInline {
								hash: [t; 32],
								data: data.clone(),
							})
							.unwrap();
						(lsn, t, data)
					})
					.collect::<Vec<_>>()
			})
		})
		.collect::<Vec<_>>();
	let mut target = 0;
	while writers.iter().any(|w| !w.is_finished()) {
		target = wal.safe_checkpoint_lsn();
		wal.checkpoint_sync(target).unwrap();
		std::thread::yield_now();
	}
	let mut written = writers
		.into_iter()
		.flat_map(|w| w.join().unwrap())
		.collect::<Vec<_>>();
	written.sort();
	assert!(
		list_segments(dir.as_path()).unwrap()[0].0 > 1,
		"nothing was pruned"
	);
	drop(wal);

	let (_wal, records) = Wal::open_and_recover(dir.as_path(), opts).unwrap();
	let got = records
		.into_iter()
		.filter_map(|r| match r.payload {
			WalPayload::BlockInline { hash, data } => Some((r.lsn, hash[0], data)),
			_ => None,
		})
		.collect::<Vec<_>>();
	written.retain(|(lsn, ..)| *lsn > target);
	assert_eq!(got, written);
}

/// Frames of a segment: (offset, header)
fn frames(data: &[u8]) -> Vec<(usize, FrameHeader)> {
	let mut offset = SEGMENT_HEADER_SIZE;
	let mut out = Vec::new();
	while offset + RECORD_HEADER_SIZE <= data.len() {
		let h = FrameHeader::parse(&data[offset..]);
		out.push((offset, h));
		offset += RECORD_HEADER_SIZE + h.len;
	}
	out
}

fn submit_together(wal: &Wal, n: usize, len: usize) {
	let tickets = (0..n)
		.map(|_| {
			wal.reserve()
				.unwrap()
				.submit(WalPayload::BlockInline {
					hash: [1; 32],
					data: vec![0; len],
				})
				.unwrap()
		})
		.collect::<Vec<_>>();
	for t in tickets {
		t.wait().unwrap();
	}
}

#[test]
fn batches_respect_the_byte_cap() {
	let dir = mktemp::Temp::new_dir().unwrap();
	let opts = WalOptions {
		group_commit_max_delay: Duration::from_millis(200),
		max_batch_bytes: 1000,
		..Default::default()
	};
	let (wal, _) = Wal::open_and_recover(dir.as_path(), opts).unwrap();
	submit_together(&wal, 12, 200);
	let data = std::fs::read(segment_path(dir.as_path(), 1)).unwrap();
	let mut batch = 0;
	let mut markers = 0;
	for (_, h) in frames(&data) {
		if h.kind == KIND_COMMIT {
			assert!(batch > 0 && batch <= 1000, "batch of {} bytes", batch);
			batch = 0;
			markers += 1;
		} else {
			batch += RECORD_HEADER_SIZE + h.len;
		}
	}
	assert!((3..12).contains(&markers), "{} batches", markers);
}

/// A batch of several records torn by a crash, its later records intact, is
/// discarded as a whole tail: it was never acknowledged
#[test]
fn torn_batch_with_intact_later_record_is_truncated() {
	let dir = mktemp::Temp::new_dir().unwrap();
	let opts = WalOptions {
		group_commit_max_delay: Duration::from_millis(200),
		..Default::default()
	};
	{
		let (wal, _) = Wal::open_and_recover(dir.as_path(), opts.clone()).unwrap();
		submit_together(&wal, 1, 100);
		submit_together(&wal, 3, 100);
	}
	let path = segment_path(dir.as_path(), 1);
	let mut data = std::fs::read(&path).unwrap();
	let all = frames(&data);
	// record, marker, record, record, record, marker
	assert_eq!(all.len(), 6);
	data.truncate(all[5].0);
	data[all[2].0 + RECORD_HEADER_SIZE + 50] ^= 1;
	std::fs::write(&path, &data).unwrap();
	let (_wal, records) = Wal::open_and_recover(dir.as_path(), opts).unwrap();
	assert_eq!(records.len(), 1);
}

#[test]
fn appends_are_refused_when_full_until_a_checkpoint() {
	let dir = mktemp::Temp::new_dir().unwrap();
	let opts = WalOptions {
		segment_size: 4096,
		max_size: 16 * 1024,
		group_commit_max_delay: Duration::from_millis(0),
		..Default::default()
	};
	let (wal, _) = Wal::open_and_recover(dir.as_path(), opts).unwrap();
	let payload = || WalPayload::BlockInline {
		hash: [1; 32],
		data: vec![0; 1000],
	};
	let error = loop {
		if let Err(e) = wal.append_sync(payload()) {
			break e;
		}
		assert!(wal.current_lsn() < 100, "the log grew without limit");
	};
	assert!(matches!(error, WalError::Full { .. }), "{}", error);
	wal.checkpoint_sync(wal.safe_checkpoint_lsn()).unwrap();
	wal.append_sync(payload()).unwrap();
}

#[test]
fn checkpoint_waits_for_records_not_applied_yet() {
	let dir = mktemp::Temp::new_dir().unwrap();
	let (wal, _) = Wal::open_and_recover(dir.as_path(), opts()).unwrap();
	let record = || WalPayload::BlockDelete { hash: [1; 32] };
	wal.append_sync(record()).unwrap();
	let (ticket, guard) = wal.reserve().unwrap().submit_tracked(record()).unwrap();
	ticket.wait().unwrap();
	wal.append_sync(record()).unwrap();
	assert_eq!(wal.safe_checkpoint_lsn(), 1);
	drop(guard);
	assert_eq!(wal.safe_checkpoint_lsn(), 3);
	assert!(wal.needs_checkpoint());
	wal.checkpoint_sync(3).unwrap();
	assert!(
		!wal.needs_checkpoint(),
		"a checkpoint record needs no checkpoint"
	);
}

/// The database may be ahead of the log: numbers are never reused
#[test]
fn checkpoint_beyond_the_log_moves_numbering_forward() {
	let dir = mktemp::Temp::new_dir().unwrap();
	{
		let (wal, _) = Wal::open_and_recover(dir.as_path(), opts()).unwrap();
		wal.append_db_ops(vec![]).unwrap();
		wal.checkpoint_sync(100).unwrap();
		assert!(wal.append_db_ops(vec![]).unwrap() > 100);
	}
	let (_wal, records) = Wal::open_and_recover(dir.as_path(), opts()).unwrap();
	assert!(records.iter().all(|r| r.lsn > 100));
	assert!(!records.is_empty());
}

#[test]
fn inspect_reports_unapplied_records_without_changing_the_log() {
	let dir = mktemp::Temp::new_dir().unwrap();
	assert!(inspect(dir.as_path()).unwrap().is_none());
	{
		let (wal, _) = Wal::open_and_recover(dir.as_path(), opts()).unwrap();
		wal.append_db_ops(vec![]).unwrap();
		wal.append_db_ops(vec![]).unwrap();
		assert!(matches!(inspect(dir.as_path()), Err(WalError::LockHeld(_))));
	}
	let path = segment_path(dir.as_path(), 1);
	let mut data = std::fs::read(&path).unwrap();
	data.extend_from_slice(b"torn");
	std::fs::write(&path, &data).unwrap();
	let info = inspect(dir.as_path()).unwrap().unwrap();
	assert_eq!((info.max_lsn, info.unapplied), (2, 2));
	assert_eq!(std::fs::read(&path).unwrap(), data);
}

#[test]
fn an_older_format_is_refused_and_left_alone() {
	let dir = mktemp::Temp::new_dir().unwrap();
	let mut old = b"GWAL".to_vec();
	old.extend_from_slice(&1u32.to_le_bytes());
	old.resize(64, 0);
	let path = segment_path(dir.as_path(), 1);
	std::fs::write(&path, &old).unwrap();
	let error = Wal::open_and_recover(dir.as_path(), opts()).err().unwrap();
	assert!(matches!(error, WalError::Unsupported(_)), "{}", error);
	assert_eq!(std::fs::read(&path).unwrap(), old);
}
