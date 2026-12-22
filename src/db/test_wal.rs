// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Transaction / durability interactions of the engine adapters.

#[cfg(all(feature = "acid-wal", feature = "sqlite"))]
use std::sync::mpsc;
use std::time::Duration;

use crate::*;

const LIMIT: Duration = Duration::from_secs(20);

#[cfg(feature = "sqlite")]
fn sqlite(dir: &std::path::Path) -> (Db, std::path::PathBuf) {
	let path = Engine::Sqlite.db_path(dir);
	let opt = OpenOpt {
		fsync: FsyncMode::Normal,
		..Default::default()
	};
	(open_db(&path, Engine::Sqlite, &opt).unwrap(), path)
}

#[cfg(all(feature = "acid-wal", feature = "sqlite"))]
mod wal {
	use super::*;
	use crate::wal_adapter::WalDb;
	use garage_wal::{Wal, WalDbOp, WalPayload};

	fn open(wal_dir: &std::path::Path, inner: Db) -> (Db, std::sync::Arc<Wal>) {
		let (wal, _) = Wal::open_and_recover(wal_dir, Default::default()).unwrap();
		(WalDb::new(inner, wal.clone()).unwrap(), wal)
	}

	fn logged_keys(wal_dir: &std::path::Path) -> Vec<Vec<u8>> {
		let (_, records) = Wal::open_and_recover(wal_dir, Default::default()).unwrap();
		records
			.iter()
			.flat_map(|r| match &r.payload {
				WalPayload::DbBatch(ops) => ops.clone(),
				_ => vec![],
			})
			.filter_map(|op| match op {
				WalDbOp::Insert { key, .. } => Some(key),
				_ => None,
			})
			.collect()
	}

	/// Every engine: what the log replays is what the database held, including
	/// clearing a tree, and replaying twice changes nothing
	#[test]
	fn replay_reproduces_the_database_on_every_engine() {
		let engines = [
			Engine::Sqlite,
			#[cfg(feature = "lmdb")]
			Engine::Lmdb,
			#[cfg(feature = "fjall")]
			Engine::Fjall,
		];
		for engine in engines {
			let dir = mktemp::Temp::new_dir().unwrap();
			let wal_dir = dir.as_path().join("wal");
			let open_engine = |name: &str| {
				let base = dir.as_path().join(name);
				std::fs::create_dir_all(&base).unwrap();
				open_db(&engine.db_path(&base), engine, &OpenOpt::default()).unwrap()
			};
			{
				let (db, _wal) = open(&wal_dir, open_engine("original"));
				let a = db.open_tree("a").unwrap();
				let b = db.open_tree("b").unwrap();
				db.open_tree("empty").unwrap();
				a.insert(b"1", b"one").unwrap();
				a.insert(b"2", b"two").unwrap();
				b.insert(b"3", b"three").unwrap();
				a.remove(b"1").unwrap();
				b.clear().unwrap();
				db.transaction::<_, (), _>(|tx| {
					tx.insert(&b, b"4", b"four")?;
					tx.clear(&a)?;
					tx.insert(&a, b"5", b"five")?;
					Ok(())
				})
				.unwrap();
			}
			let (_, records) = Wal::open_and_recover(&wal_dir, Default::default()).unwrap();
			let db = open_engine("replayed");
			WalDb::replay_records(&db, &records).unwrap();
			WalDb::replay_records(&db, &records).unwrap();
			let dump = |name: &str| {
				db.open_tree(name)
					.unwrap()
					.iter()
					.unwrap()
					.map(|item| item.unwrap())
					.collect::<Vec<_>>()
			};
			assert_eq!(
				dump("a"),
				[(b"5".to_vec(), b"five".to_vec())],
				"{:?}",
				engine
			);
			assert_eq!(
				dump("b"),
				[(b"4".to_vec(), b"four".to_vec())],
				"{:?}",
				engine
			);
			assert!(db.list_trees().unwrap().contains(&"empty".to_string()));
			assert_eq!(
				crate::wal_meta::read(&db).unwrap().unwrap().applied,
				records
					.iter()
					.filter(|r| matches!(r.payload, WalPayload::DbBatch(_)))
					.map(|r| r.lsn)
					.max()
					.unwrap()
			);
		}
	}

	/// H11: waiting for durability must not hold the database writer lock
	#[test]
	fn h11_durability_wait_releases_writer_lock() {
		let dir = mktemp::Temp::new_dir().unwrap();
		let wal_dir = dir.as_path().join("wal");
		let (inner, _) = sqlite(dir.as_path());
		let (db, _wal) = open(&wal_dir, inner);
		let tree = db.open_tree("t").unwrap();

		let gate = dir.as_path().join("gate");
		std::fs::write(&gate, b"").unwrap();
		let point = format!("wal.before_sync|{}", wal_dir.display());
		garage_failpoint::set(&point, &format!("pause_if:{}", gate.display()));

		let (entered_tx, entered_rx) = mpsc::channel();
		std::thread::scope(|s| {
			let (db1, t1) = (db.clone(), tree.clone());
			s.spawn(move || db1.transaction::<_, (), _>(|tx| Ok(tx.insert(&t1, b"a", b"1")?)));
			let reached = dir.as_path().join("gate.reached");
			let start = std::time::Instant::now();
			while !reached.exists() {
				assert!(start.elapsed() < LIMIT);
				std::thread::yield_now();
			}

			let (db2, t2) = (db.clone(), tree.clone());
			s.spawn(move || {
				db2.transaction::<_, (), _>(|tx| {
					tx.insert(&t2, b"b", b"2")?;
					let _ = entered_tx.send(());
					Ok(())
				})
			});
			let second = entered_rx.recv_timeout(Duration::from_secs(5));
			std::fs::remove_file(&gate).unwrap();
			assert!(
				second.is_ok(),
				"second transaction blocked behind the first one's fsync"
			);
		});
		garage_failpoint::clear(&point);
	}

	/// M-D6: a commit that failed must not come back at the next startup
	#[test]
	fn md6_failed_commit_is_not_logged() {
		let dir = mktemp::Temp::new_dir().unwrap();
		let wal_dir = dir.as_path().join("wal");
		let (inner, path) = sqlite(dir.as_path());
		let (db, wal) = open(&wal_dir, inner);
		let tree = db.open_tree("t").unwrap();
		tree.insert(b"good", b"1").unwrap();

		let point = format!("sqlite.commit|{}", path.display());
		garage_failpoint::set(&point, "error@1");
		let res = db.transaction::<_, (), _>(|tx| Ok(tx.insert(&tree, b"failed", b"2")?));
		assert!(res.is_err());
		garage_failpoint::clear(&point);
		tree.insert(b"after", b"3").unwrap();
		assert_eq!(tree.get(b"failed").unwrap(), None);
		drop((tree, db, wal));

		assert_eq!(logged_keys(&wal_dir), [b"good".to_vec(), b"after".to_vec()]);
	}
}

/// D6: a checkpoint blocked by a reader is a failure, not a warning
#[cfg(feature = "sqlite")]
#[test]
fn d6_busy_checkpoint_is_an_error() {
	let dir = mktemp::Temp::new_dir().unwrap();
	let (db, _) = sqlite(dir.as_path());
	let tree = db.open_tree("t").unwrap();
	for i in 0..100u32 {
		tree.insert(i.to_be_bytes(), [1u8; 100]).unwrap();
	}
	let mut reader = tree.iter().unwrap();
	reader.next().unwrap().unwrap();
	tree.insert(b"newer", b"x").unwrap();

	assert!(
		db.sync_checkpoint().is_err(),
		"checkpoint reported success while the database is not durable"
	);
	drop(reader);
	db.sync_checkpoint().unwrap();
}

/// M-D5: checkpoint and transactions acquire connection and writer lock in the
/// same order
#[cfg(feature = "sqlite")]
#[test]
fn md5_checkpoint_does_not_invert_lock_order() {
	let dir = mktemp::Temp::new_dir().unwrap();
	let path = Engine::Sqlite.db_path(dir.as_path());
	let db = crate::sqlite_adapter::open_db_with_pool_size(&path, 1).unwrap();
	let tree = db.open_tree("t").unwrap();

	let gate = dir.as_path().join("gate");
	std::fs::write(&gate, b"").unwrap();
	let point = format!("sqlite.tx.before_write_lock|{}", path.display());
	garage_failpoint::set(&point, &format!("pause_if:{}", gate.display()));

	std::thread::scope(|s| {
		let (db1, t1) = (db.clone(), tree.clone());
		let tx = s.spawn(move || {
			db1.transaction::<_, (), _>(|tx| Ok(tx.insert(&t1, b"a", b"1")?))
				.map_err(|_| ())
		});
		let reached = dir.as_path().join("gate.reached");
		let start = std::time::Instant::now();
		while !reached.exists() {
			assert!(start.elapsed() < LIMIT);
			std::thread::yield_now();
		}
		// The transaction holds the only connection
		let db2 = db.clone();
		let ckpt = s.spawn(move || db2.sync_checkpoint());
		// Give the checkpoint the time to take whatever it takes first. A
		// correct implementation passes whatever the scheduling.
		std::thread::sleep(Duration::from_millis(300));
		std::fs::remove_file(&gate).unwrap();
		let tx = tx.join().unwrap();
		let ckpt = ckpt.join().unwrap();
		assert!(ckpt.is_ok(), "checkpoint deadlocked: {:?}", ckpt);
		assert!(tx.is_ok());
	});
	garage_failpoint::clear(&point);
}

/// M-D9: once committed, the on-commit hooks run even if persisting fails
#[cfg(feature = "fjall")]
#[test]
fn md9_fjall_persist_error_still_runs_on_commit() {
	let dir = mktemp::Temp::new_dir().unwrap();
	let opt = OpenOpt {
		fsync: FsyncMode::Full,
		..Default::default()
	};
	let path = Engine::Fjall.db_path(dir.as_path());
	let db = open_db(&path, Engine::Fjall, &opt).unwrap();
	let tree = db.open_tree("t").unwrap();

	let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
	garage_failpoint::set("fjall.persist", "error");
	let res = db.transaction::<_, (), _>(|tx| {
		tx.insert(&tree, b"k", b"v")?;
		let ran = ran.clone();
		tx.on_commit(move || ran.store(true, std::sync::atomic::Ordering::SeqCst));
		Ok(())
	});
	garage_failpoint::clear("fjall.persist");

	assert!(res.is_err(), "persist error not reported");
	assert_eq!(tree.get(b"k").unwrap().as_deref(), Some(&b"v"[..]));
	assert!(
		ran.load(std::sync::atomic::Ordering::SeqCst),
		"committed transaction lost its on-commit hooks"
	);
}

/// WAL-U3: with every engine and sync mode, what `sync_checkpoint` covered is
/// there after reopening
#[test]
fn u3_sync_checkpoint_in_every_mode() {
	let engines = [
		#[cfg(feature = "sqlite")]
		Engine::Sqlite,
		#[cfg(feature = "lmdb")]
		Engine::Lmdb,
		#[cfg(feature = "fjall")]
		Engine::Fjall,
	];
	for engine in engines {
		for fsync in [FsyncMode::Off, FsyncMode::Normal, FsyncMode::Full] {
			let dir = mktemp::Temp::new_dir().unwrap();
			let path = engine.db_path(dir.as_path());
			let opt = OpenOpt {
				fsync,
				..Default::default()
			};
			{
				let db = open_db(&path, engine, &opt).unwrap();
				db.open_tree("t").unwrap().insert(b"k", b"v").unwrap();
				db.sync_checkpoint().unwrap();
			}
			let db = open_db(&path, engine, &opt).unwrap();
			let value = db.open_tree("t").unwrap().get(b"k").unwrap();
			assert_eq!(value.as_deref(), Some(&b"v"[..]), "{:?}", engine);
		}
	}
}
