// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! One test per audited single-node durability failure.

#![cfg_attr(not(feature = "acid-wal"), allow(unused_imports, dead_code))]

use super::wal_common::*;

fn wal_config(extra: &str) -> String {
	format!(
		"metadata_fsync = true\ndata_fsync = true\n\n[wal]\nenabled = true\ncheckpoint_interval_secs = 3600\n{}",
		extra
	)
}

const WAL_OFF: &str = "metadata_fsync = true\ndata_fsync = true\n";

fn remove_db(node: &Node) {
	for entry in std::fs::read_dir(&node.meta).unwrap().flatten() {
		if entry.file_name().to_string_lossy().starts_with("db.sqlite") {
			std::fs::remove_file(entry.path()).unwrap();
		}
	}
}

fn copy_db(from: &std::path::Path, to: &std::path::Path) {
	std::fs::create_dir_all(to).unwrap();
	for entry in std::fs::read_dir(from).unwrap().flatten() {
		if entry.file_name().to_string_lossy().starts_with("db.sqlite") {
			std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
		}
	}
}

/// D1: metadata deleted, `wal/` kept: startup must refuse and touch no block
#[cfg(feature = "acid-wal")]
#[tokio::test]
async fn d1_wiped_metadata_with_wal_refuses() {
	let mut node = Node::new(&wal_config("checkpoint_size = 1\n"));
	let checkpoints = node.path("checkpoints");
	let fp = format!("wal.checkpoint.done=notify:{}", checkpoints.display());
	let mut server = node.start_with(&fp).await;
	node.setup();
	node.put("old", &gen_payload(1, 2_000_000)).await;
	let seen = std::fs::metadata(&checkpoints)
		.map(|m| m.len())
		.unwrap_or(0);
	wait_until("a checkpoint", || {
		std::fs::metadata(&checkpoints)
			.map(|m| m.len())
			.unwrap_or(0)
			> seen
	})
	.await;
	node.put("new", &gen_payload(2, 100)).await;
	server.kill();

	remove_db(&node);
	let blocks = files_under(&node.data);
	let stderr = node.expect_refusal();
	assert!(stderr.contains("Refusing"), "unexpected error: {}", stderr);
	assert_eq!(files_under(&node.data), blocks, "block files changed");
}

/// D1: an older database snapshot restored next to a newer WAL must be refused
#[cfg(feature = "acid-wal")]
#[tokio::test]
async fn d1_older_metadata_snapshot_refuses() {
	let mut node = Node::new(&wal_config(""));
	let mut server = node.start().await;
	node.setup();
	node.put("first", &gen_payload(1, 200_000)).await;
	server.terminate().await;
	let snapshot = node.path("snapshot");
	copy_db(&node.meta, &snapshot);

	let mut server = node.start().await;
	node.put("second", &gen_payload(2, 200_000)).await;
	server.terminate().await;

	remove_db(&node);
	copy_db(&snapshot, &node.meta);
	let blocks = files_under(&node.data);
	let stderr = node.expect_refusal();
	assert!(stderr.contains("Refusing"), "unexpected error: {}", stderr);
	assert_eq!(files_under(&node.data), blocks, "block files changed");
}

/// D2: clean shutdown then WAL disabled: every acknowledged object stays
#[cfg(feature = "acid-wal")]
#[tokio::test]
async fn d2_clean_shutdown_then_wal_disabled_keeps_data() {
	let mut node = Node::new(&wal_config(""));
	let mut server = node.start().await;
	node.setup();
	let small = gen_payload(1, 20_000);
	node.put("o", &small).await;
	server.terminate().await;

	node.write_config(WAL_OFF);
	let mut server = node.start().await;
	node.assert_object("o", &small).await;
	node.put("while-off", &gen_payload(2, 20_000)).await;
	server.terminate().await;

	node.write_config(&wal_config(""));
	let mut server = node.start().await;
	node.assert_object("o", &small).await;
	node.assert_object("while-off", &gen_payload(2, 20_000))
		.await;
	server.terminate().await;
}

/// D2: unclean shutdown then WAL disabled: unapplied records must block startup,
/// including for a binary built without `acid-wal`
#[cfg(feature = "acid-wal")]
#[tokio::test]
async fn d2_unapplied_records_with_wal_disabled_refuses() {
	let mut node = Node::new(&wal_config(""));
	let mut server = node.start().await;
	node.setup();
	let small = gen_payload(1, 20_000);
	node.put("o", &small).await;
	server.kill();

	node.write_config(WAL_OFF);
	let stderr = node.expect_refusal();
	assert!(stderr.contains("Refusing"), "unexpected error: {}", stderr);

	// The drain command applies the log, after which the WAL may be disabled
	node.cli(&["wal", "drain"]);
	let mut server = node.start().await;
	node.assert_object("o", &small).await;
	server.terminate().await;
}

/// D2: convert-db must not leave acknowledged writes behind in the WAL
#[cfg(all(feature = "acid-wal", feature = "lmdb"))]
#[tokio::test]
async fn d2_convert_db_applies_wal_first() {
	let mut node = Node::new(&wal_config(""));
	let mut server = node.start().await;
	node.setup();
	let small = gen_payload(1, 20_000);
	node.put("o", &small).await;
	server.kill();

	let input = node.meta.join("db.sqlite");
	let output = node.meta.join("db.lmdb");
	node.cli(&[
		"convert-db",
		"-i",
		input.to_str().unwrap(),
		"-a",
		"sqlite",
		"-o",
		output.to_str().unwrap(),
		"-b",
		"lmdb",
	]);
	node.engine = "lmdb";
	node.write_config(WAL_OFF);
	let mut server = node.start().await;
	node.assert_object("o", &small).await;
	server.terminate().await;
}

/// D5: a checkpoint taken between the WAL append of a block and its apply must
/// not cover that record
#[cfg(feature = "acid-wal")]
async fn d5_checkpoint_between_append_and_apply(engine: &'static str) {
	let mut node = Node::with_engine(engine, &wal_config("checkpoint_size = 1\n"));
	let apply_gate = node.path("gate-apply");
	let ckpt_gate = node.path("gate-checkpoint");
	let checkpoints = node.path("checkpoints");
	let fp = format!(
		"block.inline.after_append=pause_if:{};wal.checkpoint.begin=pause_if:{};wal.checkpoint.done=notify:{}",
		apply_gate.display(),
		ckpt_gate.display(),
		checkpoints.display()
	);
	let mut server = node.start_with(&fp).await;
	node.setup();
	let count = || {
		std::fs::metadata(&checkpoints)
			.map(|m| m.len())
			.unwrap_or(0)
	};

	std::fs::write(&apply_gate, b"").unwrap();
	let data = gen_payload(7, 20_000);
	let put = node.client();
	let body = data.clone();
	let put = tokio::spawn(async move {
		put.put_object()
			.bucket(BUCKET)
			.key("o")
			.body(body.into())
			.send()
			.await
	});
	let reached = node.path("gate-apply.reached");
	wait_until("the block append", || reached.exists()).await;

	// Let at least one whole checkpoint run while the record is not applied
	let before = count();
	// (small objects live in the database only: they keep the log moving
	// without going through the paused block path)
	for i in 0..1000 {
		if count() >= before + 4 {
			break;
		}
		node.put(&format!("tick{}", i), b"tick").await;
		tokio::time::sleep(std::time::Duration::from_millis(50)).await;
	}
	assert!(count() >= before + 4, "no checkpoint ran");
	// Then hold further checkpoints, let the PUT finish and crash
	std::fs::write(&ckpt_gate, b"").unwrap();
	let ckpt_reached = node.path("gate-checkpoint.reached");
	for i in 0..1000 {
		if ckpt_reached.exists() {
			break;
		}
		node.put(&format!("tock{}", i), b"tock").await;
		tokio::time::sleep(std::time::Duration::from_millis(50)).await;
	}
	assert!(ckpt_reached.exists(), "checkpoint worker did not stop");
	std::fs::remove_file(&apply_gate).unwrap();
	put.await.unwrap().expect("PUT must be acknowledged");
	server.kill();
	std::fs::remove_file(&ckpt_gate).unwrap();

	let mut server = node.start().await;
	node.assert_object("o", &data).await;
	server.terminate().await;
}

#[cfg(feature = "acid-wal")]
#[tokio::test]
async fn d5_checkpoint_between_append_and_apply_sqlite() {
	d5_checkpoint_between_append_and_apply("sqlite").await;
}

#[cfg(all(feature = "acid-wal", feature = "lmdb"))]
#[tokio::test]
async fn d5_checkpoint_between_append_and_apply_lmdb() {
	d5_checkpoint_between_append_and_apply("lmdb").await;
}

#[cfg(all(feature = "acid-wal", feature = "fjall"))]
#[tokio::test]
async fn d5_checkpoint_between_append_and_apply_fjall() {
	d5_checkpoint_between_append_and_apply("fjall").await;
}

/// D6: an underlying database that never syncs cannot back a checkpoint
#[cfg(feature = "acid-wal")]
#[test]
fn d6_underlying_db_sync_off_is_refused() {
	let node = Node::new(&wal_config("underlying_db_sync = \"off\"\n"));
	let stderr = node.expect_refusal();
	assert!(
		stderr.contains("underlying_db_sync"),
		"unexpected error: {}",
		stderr
	);
}

/// Low: nonsensical WAL sizes are rejected at startup
#[cfg(feature = "acid-wal")]
#[test]
fn wal_size_settings_are_validated() {
	for bad in [
		"checkpoint_size = 0\n",
		"inline_block_max = \"1 GiB\"\n",
		"segment_size = 16\n",
		"checkpoint_interval_secs = 0\n",
		"max_size = \"1 MiB\"\n",
	] {
		let node = Node::new(&format!("[wal]\nenabled = true\n{}", bad));
		let stderr = node.expect_refusal();
		let name = bad.split(' ').next().unwrap();
		assert!(
			stderr.contains(name),
			"{}: unexpected error: {}",
			bad,
			stderr
		);
	}
}

/// M-D7: when checkpoints keep failing the log stops growing and writes are
/// refused; nothing already acknowledged is lost
#[cfg(feature = "acid-wal")]
#[tokio::test]
async fn md7_wal_growth_is_bounded_when_checkpoints_fail() {
	let mut node = Node::new(&wal_config(
		"segment_size = \"256 KiB\"\ncheckpoint_size = \"256 KiB\"\nmax_size = \"1 MiB\"\n",
	));
	let mut server = node.start_with("wal.checkpoint.begin=error").await;
	node.setup();
	let mut acked = 0u64;
	let mut refused = false;
	for i in 0..80 {
		match node
			.try_put(&format!("o{}", i), &gen_payload(i, 60_000))
			.await
		{
			Ok(()) => acked = i + 1,
			Err(_) => {
				refused = true;
				break;
			}
		}
	}
	assert!(refused, "WAL grew past max_size with failing checkpoints");
	let wal_bytes: u64 = files_under(&node.meta.join("wal"))
		.iter()
		.map(|f| f.1)
		.sum();
	assert!(wal_bytes < 2 * 1024 * 1024, "WAL holds {} bytes", wal_bytes);
	server.kill();

	let mut server = node.start().await;
	for i in 0..acked {
		node.assert_object(&format!("o{}", i), &gen_payload(i, 60_000))
			.await;
	}
	server.terminate().await;
}

/// WAL-I1: recovery itself is interrupted, repeatedly, at different points
#[cfg(feature = "acid-wal")]
#[tokio::test]
async fn wal_i1_interrupted_recovery_converges() {
	let mut node = Node::new(&wal_config(""));
	let mut server = node.start().await;
	node.setup();
	let objects: Vec<(String, Vec<u8>)> = (0..6u64)
		.map(|i| {
			let len = if i % 2 == 0 { 20_000 } else { 200_000 };
			(format!("o{}", i), gen_payload(i, len))
		})
		.collect();
	for (k, v) in &objects {
		node.put(k, v).await;
	}
	server.kill();

	for point in [
		"recovery.db_record=abort@1",
		"recovery.db_record=abort@7",
		"recovery.block=abort@1",
		"recovery.block=abort@4",
		"recovery.before_checkpoint=abort",
		"recovery.after_db_sync=abort",
	] {
		let mut server = node.start_raw(point);
		let status = server.wait_exit().await;
		assert!(!status.success(), "{}: failpoint never hit", point);
	}

	let mut server = node.start().await;
	for (k, v) in &objects {
		node.assert_object(k, v).await;
	}
	server.terminate().await;
}

/// D2: a build without `acid-wal` must also refuse to ignore unapplied records
#[tokio::test]
async fn d2_unapplied_records_block_startup_without_wal() {
	let node = Node::new(WAL_OFF);
	let (wal, _) =
		garage_wal::Wal::open_and_recover(node.meta.join("wal"), Default::default()).unwrap();
	wal.append_db_ops(vec![garage_wal::WalDbOp::Insert {
		tree: "object:table".into(),
		key: b"k".to_vec(),
		value: b"v".to_vec(),
	}])
	.unwrap();
	drop(wal);

	let mut server = node.start_raw("");
	let status = tokio::time::timeout(std::time::Duration::from_secs(10), server.wait_exit()).await;
	assert!(
		status.map(|s| !s.success()).unwrap_or(false),
		"server started over unapplied WAL records"
	);
	assert!(node.log().contains("Refusing"), "{}", node.log());
}

/// WAL-U8 (#1638), not gated on any feature: empty metadata next to existing
/// blocks must refuse, and leave the blocks alone
#[tokio::test]
async fn u8_empty_metadata_with_blocks_refuses() {
	let mut node = Node::new(WAL_OFF);
	let mut server = node.start().await;
	node.setup();
	node.put("o", &gen_payload(1, 200_000)).await;
	server.terminate().await;

	remove_db(&node);
	let blocks = files_under(&node.data);
	let stderr = node.expect_refusal();
	assert!(
		stderr.contains("Refusing single-node startup"),
		"unexpected error: {}",
		stderr
	);
	assert_eq!(files_under(&node.data), blocks, "block files changed");
}

/// `wal.dir` puts the log elsewhere; a database attached to it does not start
/// with another one; `wal detach` gives it up explicitly and keeps the files
#[cfg(feature = "acid-wal")]
#[tokio::test]
async fn wal_dir_is_honoured_and_detach_is_explicit() {
	let mut node = Node::new("");
	let elsewhere = node.path("log-disk").join("wal");
	let with_dir = wal_config(&format!("dir = \"{}\"\n", elsewhere.display()));
	node.write_config(&with_dir);
	let mut server = node.start().await;
	node.setup();
	let small = gen_payload(1, 20_000);
	node.put("o", &small).await;
	assert!(elsewhere.join("wal.id").is_file());
	assert!(!node.meta.join("wal").exists());
	server.kill();

	// Without `dir`, the log which the database belongs to is not there
	node.write_config(&wal_config(""));
	let stderr = node.expect_refusal();
	assert!(stderr.contains("Refusing"), "unexpected error: {}", stderr);

	// The unapplied records are found where the database says they are
	node.write_config(WAL_OFF);
	let stderr = node.expect_refusal();
	assert!(stderr.contains("Refusing"), "unexpected error: {}", stderr);

	node.write_config(&with_dir);
	let mut server = node.start().await;
	node.assert_object("o", &small).await;
	server.terminate().await;

	let refused = node.cli_output(&["wal", "detach"]);
	assert!(!refused.status.success());
	assert!(elsewhere.is_dir());
	node.cli(&["wal", "detach", "--accept-data-loss"]);
	assert!(!elsewhere.exists());
	let kept = std::fs::read_dir(node.path("log-disk"))
		.unwrap()
		.flatten()
		.any(|e| e.file_name().to_string_lossy().starts_with("wal.detached-"));
	assert!(kept, "the detached log was not kept");

	node.write_config(WAL_OFF);
	let mut server = node.start().await;
	node.assert_object("o", &small).await;
	server.terminate().await;
}

/// `offline-repair` writes through the log and must checkpoint it before exiting
#[cfg(feature = "acid-wal")]
#[tokio::test]
async fn offline_repair_checkpoints_the_log() {
	let mut node = Node::new(&wal_config(""));
	let mut server = node.start().await;
	node.setup();
	let small = gen_payload(1, 20_000);
	node.put("o", &small).await;
	server.kill();

	let checkpoints = node.path("checkpoints");
	let mut repair = node.command(&["offline-repair", "--yes", "object_counters"]);
	repair.env(
		"GARAGE_FAILPOINTS",
		format!("wal.checkpoint.done=notify:{}", checkpoints.display()),
	);
	let out = run_timeout(repair, CLI_TIMEOUT);
	assert!(
		out.status.success(),
		"offline-repair failed: {}",
		String::from_utf8_lossy(&out.stderr)
	);
	assert!(
		std::fs::metadata(&checkpoints).is_ok_and(|m| m.len() > 0),
		"offline-repair exited without a checkpoint"
	);

	let mut server = node.start().await;
	node.assert_object("o", &small).await;
	server.terminate().await;
}

/// A log of format 1, from an early pre-release build, holds acknowledged
/// writes which the database does not: the server refuses it and says what to
/// do, `wal upgrade` applies it, keeps the old files, and nothing is lost
#[cfg(feature = "acid-wal")]
#[tokio::test]
async fn a_log_of_format_1_is_upgraded() {
	use garage_wal::format1::fixture;
	use garage_wal::{Wal, WalOptions, WalPayload};

	let mut node = Node::new(&wal_config(""));
	let mut server = node.start().await;
	node.setup();
	server.terminate().await;
	// a clean stop holds nothing back, so nothing is lost
	node.cli(&["wal", "detach", "--accept-data-loss"]);

	// Writes which only the log holds: killed before any checkpoint
	let mut server = node.start().await;
	let small = gen_payload(1, 20_000);
	let large = gen_payload(2, 300_000);
	node.put("small", &small).await;
	node.put("large", &large).await;
	server.kill();

	// Read what the log holds from a copy, then give the log up
	let wal_dir = node.meta.join("wal");
	let copy = node.path("copy");
	std::fs::create_dir_all(&copy).unwrap();
	for entry in std::fs::read_dir(&wal_dir).unwrap().flatten() {
		if entry.path().is_file() {
			std::fs::copy(entry.path(), copy.join(entry.file_name())).unwrap();
		}
	}
	let (log, recovery) = Wal::open(&copy, WalOptions::default()).unwrap();
	let mut records = Vec::new();
	recovery
		.for_each::<garage_wal::WalError>(|rec| {
			if matches!(
				rec.payload,
				WalPayload::DbBatch(_)
					| WalPayload::BlockInline { .. }
					| WalPayload::BlockStaged { .. }
			) {
				records.push((rec.lsn, rec.payload));
			}
			Ok(())
		})
		.unwrap();
	drop(log);
	assert!(
		records.len() >= 4,
		"expected the metadata and blocks of two objects, found {}",
		records.len()
	);
	node.cli(&["wal", "detach", "--accept-data-loss"]);

	// Put it back the way the early build wrote it
	std::fs::create_dir_all(&wal_dir).unwrap();
	let first = records[0].0;
	std::fs::write(
		wal_dir.join(garage_wal::segment::segment_filename(1)),
		fixture::segment(1, first, &records),
	)
	.unwrap();
	std::fs::write(
		wal_dir.join("checkpoint.meta"),
		fixture::checkpoint(first - 1, 1),
	)
	.unwrap();
	let before = std::fs::read(wal_dir.join(garage_wal::segment::segment_filename(1))).unwrap();

	// The server does not start on it, and says what to do
	let stderr = node.expect_refusal();
	assert!(
		stderr.contains("garage wal upgrade"),
		"unexpected error: {}",
		stderr
	);

	let out = node.cli(&["wal", "upgrade"]);
	assert!(out.contains("Applied"), "unexpected output: {}", out);
	assert!(!wal_dir.exists(), "the old log is still in place");
	let moved: Vec<_> = std::fs::read_dir(&node.meta)
		.unwrap()
		.flatten()
		.filter(|e| e.file_name().to_string_lossy().starts_with("wal.format1-"))
		.collect();
	assert_eq!(moved.len(), 1, "the old log was not kept");
	assert_eq!(
		std::fs::read(
			moved[0]
				.path()
				.join(garage_wal::segment::segment_filename(1))
		)
		.unwrap(),
		before,
		"the old log was changed"
	);

	// Nothing acknowledged is lost, and the log is of the current format now
	let mut server = node.start().await;
	node.assert_object("small", &small).await;
	node.assert_object("large", &large).await;
	assert!(wal_dir.join("wal.id").is_file());

	// The new log counts from the start again: what it holds after a crash is
	// replayed, not mistaken for the old log's records
	let after = gen_payload(3, 20_000);
	node.put("after", &after).await;
	server.kill();
	let mut server = node.start().await;
	node.assert_object("after", &after).await;
	node.assert_object("small", &small).await;
	node.assert_object("large", &large).await;
	server.terminate().await;
}

/// A log of format 1 which is damaged in the middle changes nothing
#[cfg(feature = "acid-wal")]
#[tokio::test]
async fn a_damaged_log_of_format_1_is_not_upgraded() {
	use garage_wal::format1::fixture;
	use garage_wal::{WalDbOp, WalPayload};

	let mut node = Node::new(&wal_config(""));
	let mut server = node.start().await;
	node.setup();
	server.terminate().await;
	node.cli(&["wal", "detach", "--accept-data-loss"]);

	let batch = |n: u8| {
		WalPayload::DbBatch(vec![WalDbOp::Insert {
			tree: "t".into(),
			key: vec![n],
			value: vec![n],
		}])
	};
	let wal_dir = node.meta.join("wal");
	std::fs::create_dir_all(&wal_dir).unwrap();
	let mut first = fixture::segment(1, 1, &[(1, batch(1)), (2, batch(2))]);
	let flip = first.len() - 2;
	first[flip] ^= 1;
	std::fs::write(
		wal_dir.join(garage_wal::segment::segment_filename(1)),
		first,
	)
	.unwrap();
	std::fs::write(
		wal_dir.join(garage_wal::segment::segment_filename(2)),
		fixture::segment(2, 3, &[(3, batch(3))]),
	)
	.unwrap();

	let out = node.cli_output(&["wal", "upgrade"]);
	assert!(!out.status.success());
	assert!(
		String::from_utf8_lossy(&out.stderr).contains("corruption"),
		"unexpected error: {}",
		String::from_utf8_lossy(&out.stderr)
	);
	assert!(wal_dir.is_dir(), "the log was moved although it is damaged");
}
