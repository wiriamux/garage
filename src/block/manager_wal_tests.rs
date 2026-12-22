// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! H9: a block held only by the WAL behaves like a block on disk.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use garage_net::NetworkKey;
use garage_rpc::replication_mode::{ConsistencyMode, ReplicationFactor};
use garage_util::config::read_config;
use garage_util::data::blake2sum;

use super::*;

struct Fixture {
	dir: mktemp::Temp,
	db: db::Db,
	manager: Arc<BlockManager>,
	records: Vec<garage_wal::WalRecord>,
}

fn open(dir: mktemp::Temp) -> Fixture {
	let root = dir.as_path().to_path_buf();
	let meta = root.join("meta");
	let data = root.join("data");
	std::fs::create_dir_all(&meta).unwrap();
	std::fs::create_dir_all(&data).unwrap();
	let config = root.join("config.toml");
	std::fs::write(
		&config,
		format!(
			"metadata_dir = {:?}\ndata_dir = {:?}\nreplication_factor = 1\nrpc_bind_addr = \"127.0.0.1:0\"\n[s3_api]\ns3_region = \"garage\"\n",
			meta, data
		),
	)
	.unwrap();
	let config = read_config(config).unwrap();

	garage_util::version::init_version("test");
	let system = System::new(
		NetworkKey::from_slice(&[1u8; 32]).unwrap(),
		ReplicationFactor::new(1).unwrap(),
		ConsistencyMode::Consistent,
		&config,
	)
	.unwrap();
	let db = db::open_db(
		&meta.join("db.lmdb"),
		db::Engine::Lmdb,
		&db::OpenOpt::default(),
	)
	.unwrap();
	let (wal, records) =
		garage_wal::Wal::open_and_recover(meta.join("wal"), Default::default()).unwrap();
	let manager = BlockManager::new_with_wal(&db, &config, 1, system, Some(wal)).unwrap();
	manager.recover_wal_blocks(&records).unwrap();
	Fixture {
		dir,
		db,
		manager,
		records,
	}
}

fn block(seed: u8) -> (Hash, DataBlock) {
	let bytes: Bytes = vec![seed; 4096].into();
	(
		blake2sum(&bytes),
		DataBlock::from_parts(DataBlockHeader::Plain, bytes),
	)
}

fn files(dir: &Path) -> usize {
	let mut n = 0;
	for entry in std::fs::read_dir(dir).unwrap().flatten() {
		if entry.path().is_dir() {
			n += files(&entry.path());
		} else if entry.file_name() != "garage-marker" {
			n += 1;
		}
	}
	n
}

/// Resync must see a cached block as present
#[tokio::test(flavor = "multi_thread")]
async fn h9_resync_sees_cached_block() {
	let f = open(mktemp::Temp::new_dir().unwrap());
	let (hash, data) = block(1);
	f.manager.write_block(&hash, &data).await.unwrap();
	let m = f.manager.clone();
	f.db.transaction::<_, (), _>(|tx| Ok(m.block_incref(tx, hash)?))
		.unwrap();
	assert_eq!(files(&f.dir.as_path().join("data")), 0, "not inlined");

	let res = f.manager.resync.resync_block(&f.manager, &hash).await;
	assert!(
		res.is_ok(),
		"resync treats the cached block as missing: {:?}",
		res
	);
}

/// A delete which runs during a flush must not be undone by it
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h9_flush_does_not_resurrect_deleted_block() {
	let f = open(mktemp::Temp::new_dir().unwrap());
	let (hash, data) = block(2);
	f.manager.write_block(&hash, &data).await.unwrap();

	let wal_dir = f.dir.as_path().join("meta").join("wal");
	let gate = f.dir.as_path().join("gate");
	std::fs::write(&gate, b"").unwrap();
	let point = format!("block.flush.before_write|{}", wal_dir.display());
	garage_failpoint::set(&point, &format!("pause_if:{}", gate.display()));

	let m = f.manager.clone();
	let flush = tokio::spawn(async move { m.flush_wal_blocks_up_to(u64::MAX).await });
	let reached = f.dir.as_path().join("gate.reached");
	tokio::time::timeout(Duration::from_secs(20), async {
		while !reached.exists() {
			tokio::task::yield_now().await;
		}
	})
	.await
	.unwrap();

	let m = f.manager.clone();
	let delete = tokio::spawn(async move { m.delete_if_unneeded(&hash).await });
	// A correct delete waits for the flush; an incorrect one returns at once
	let mut delete = delete;
	let early = tokio::time::timeout(Duration::from_millis(300), &mut delete).await;
	std::fs::remove_file(&gate).unwrap();
	flush.await.unwrap().unwrap();
	match early {
		Ok(r) => r.unwrap().unwrap(),
		Err(_) => delete.await.unwrap().unwrap(),
	}
	garage_failpoint::clear(&point);

	assert!(f.manager.read_block(&hash).await.is_err());
	assert_eq!(
		files(&f.dir.as_path().join("data")),
		0,
		"deleted block is back on disk"
	);
}

/// Replaying the log must not bring back a deleted block
#[tokio::test(flavor = "multi_thread")]
async fn h9_replay_does_not_resurrect_deleted_block() {
	let f = open(mktemp::Temp::new_dir().unwrap());
	let (hash, data) = block(3);
	f.manager.write_block(&hash, &data).await.unwrap();
	f.manager.delete_if_unneeded(&hash).await.unwrap();
	assert!(f.manager.read_block(&hash).await.is_err());

	let Fixture {
		dir, db, manager, ..
	} = f;
	manager.system.netapp.drop_all_handlers();
	drop((db, manager));
	let f = open(dir);
	assert!(!f.records.is_empty());
	assert!(
		f.manager.read_block(&hash).await.is_err(),
		"deleted block resurrected by replay"
	);
}

/// The startup sweep removes block temporaries only, and never follows links
#[tokio::test(flavor = "multi_thread")]
async fn startup_sweep_is_confined_to_block_temporaries() {
	let dir = mktemp::Temp::new_dir().unwrap();
	let data = dir.as_path().join("data");
	let outside = dir.as_path().join("outside");
	std::fs::create_dir_all(data.join("aa/bb")).unwrap();
	std::fs::create_dir_all(&outside).unwrap();
	let hex = "ab".repeat(32);
	let orphan = data.join("aa/bb").join(format!("{}.stage.00112233", hex));
	let foreign = data.join("aa/bb/notes.tmp");
	let beyond_link = outside.join(format!("{}.tmp00112233", hex));
	for f in [&orphan, &foreign, &beyond_link] {
		std::fs::write(f, b"x").unwrap();
	}
	std::os::unix::fs::symlink(&outside, data.join("link")).unwrap();

	let _f = open(dir);
	assert!(!orphan.exists(), "orphaned stage file left behind");
	assert!(
		foreign.exists(),
		"removed a file which is not a block temporary"
	);
	assert!(
		beyond_link.exists(),
		"followed a symlink out of the data dir"
	);
}
