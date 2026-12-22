use crate::*;

fn test_suite(db: Db) {
	let tree = db.open_tree("tree:this_is_a_tree").unwrap();

	let ka: &[u8] = &b"test"[..];
	let kb: &[u8] = &b"zwello"[..];
	let kint: &[u8] = &b"tz"[..];
	let va: &[u8] = &b"plop"[..];
	let vb: &[u8] = &b"plip"[..];
	let vc: &[u8] = &b"plup"[..];

	// ---- test simple insert/delete ----

	assert!(tree.insert(ka, va).is_ok());
	assert_eq!(tree.get(ka).unwrap().unwrap(), va);
	assert_eq!(tree.iter().unwrap().count(), 1);

	// ---- test transaction logic ----

	let res = db.transaction::<_, (), _>(|tx| {
		assert_eq!(tx.get(&tree, ka).unwrap().unwrap(), va);

		let _: () = tx.insert(&tree, ka, vb).unwrap();

		assert_eq!(tx.get(&tree, ka).unwrap().unwrap(), vb);

		Ok(12)
	});
	assert!(matches!(res, Ok(12)));
	assert_eq!(tree.get(ka).unwrap().unwrap(), vb);

	let res = db.transaction::<(), _, _>(|tx| {
		assert_eq!(tx.get(&tree, ka).unwrap().unwrap(), vb);

		let _: () = tx.insert(&tree, ka, vc).unwrap();

		assert_eq!(tx.get(&tree, ka).unwrap().unwrap(), vc);

		Err(TxError::Abort(42))
	});
	assert!(matches!(res, Err(TxError::Abort(42))));
	assert_eq!(tree.get(ka).unwrap().unwrap(), vb);

	// ---- test iteration outside of transactions ----

	let mut iter = tree.iter().unwrap();
	let next = iter.next().unwrap().unwrap();
	assert_eq!((next.0.as_ref(), next.1.as_ref()), (ka, vb));
	assert!(iter.next().is_none());
	drop(iter);

	assert!(tree.insert(kb, vc).is_ok());
	assert_eq!(tree.get(kb).unwrap().unwrap(), vc);

	let mut iter = tree.iter().unwrap();
	let next = iter.next().unwrap().unwrap();
	assert_eq!((next.0.as_ref(), next.1.as_ref()), (ka, vb));
	let next = iter.next().unwrap().unwrap();
	assert_eq!((next.0.as_ref(), next.1.as_ref()), (kb, vc));
	assert!(iter.next().is_none());
	drop(iter);

	let mut iter = tree.range(kint..).unwrap();
	let next = iter.next().unwrap().unwrap();
	assert_eq!((next.0.as_ref(), next.1.as_ref()), (kb, vc));
	assert!(iter.next().is_none());
	drop(iter);

	let mut iter = tree.range_rev(..kint).unwrap();
	let next = iter.next().unwrap().unwrap();
	assert_eq!((next.0.as_ref(), next.1.as_ref()), (ka, vb));
	assert!(iter.next().is_none());
	drop(iter);

	let mut iter = tree.iter_rev().unwrap();
	let next = iter.next().unwrap().unwrap();
	assert_eq!((next.0.as_ref(), next.1.as_ref()), (kb, vc));
	let next = iter.next().unwrap().unwrap();
	assert_eq!((next.0.as_ref(), next.1.as_ref()), (ka, vb));
	assert!(iter.next().is_none());
	drop(iter);

	// ---- test iteration within transactions ----

	db.transaction::<_, (), _>(|tx| {
		let mut iter = tx.iter(&tree).unwrap();
		let next = iter.next().unwrap().unwrap();
		assert_eq!((next.0.as_ref(), next.1.as_ref()), (ka, vb));
		let next = iter.next().unwrap().unwrap();
		assert_eq!((next.0.as_ref(), next.1.as_ref()), (kb, vc));
		assert!(iter.next().is_none());
		Ok(())
	})
	.unwrap();

	db.transaction::<_, (), _>(|tx| {
		let mut iter = tx.range(&tree, kint..).unwrap();
		let next = iter.next().unwrap().unwrap();
		assert_eq!((next.0.as_ref(), next.1.as_ref()), (kb, vc));
		assert!(iter.next().is_none());
		Ok(())
	})
	.unwrap();

	db.transaction::<_, (), _>(|tx| {
		let mut iter = tx.range_rev(&tree, ..kint).unwrap();
		let next = iter.next().unwrap().unwrap();
		assert_eq!((next.0.as_ref(), next.1.as_ref()), (ka, vb));
		assert!(iter.next().is_none());
		Ok(())
	})
	.unwrap();

	db.transaction::<_, (), _>(|tx| {
		let mut iter = tx.iter_rev(&tree).unwrap();
		let next = iter.next().unwrap().unwrap();
		assert_eq!((next.0.as_ref(), next.1.as_ref()), (kb, vc));
		let next = iter.next().unwrap().unwrap();
		assert_eq!((next.0.as_ref(), next.1.as_ref()), (ka, vb));
		assert!(iter.next().is_none());
		Ok(())
	})
	.unwrap();

	db.sync_checkpoint().unwrap();
}

#[test]
#[cfg(feature = "lmdb")]
fn test_lmdb_db() {
	use crate::lmdb_adapter::LmdbDb;

	let path = mktemp::Temp::new_dir().unwrap();
	let db = unsafe {
		heed::EnvOpenOptions::new()
			.max_dbs(100)
			.open(&path)
			.unwrap()
	};
	let db = LmdbDb::init(db);
	test_suite(db);
	drop(path);
}

#[test]
#[cfg(feature = "sqlite")]
fn test_sqlite_db() {
	use crate::sqlite_adapter::SqliteDb;

	let manager = r2d2_sqlite::SqliteConnectionManager::memory();
	let db = SqliteDb::open(manager, crate::open::FsyncMode::Off).unwrap();
	test_suite(db);
}

#[test]
#[cfg(feature = "fjall")]
fn test_fjall_db() {
	use crate::fjall_adapter::{fjall, FjallDb};

	let path = mktemp::Temp::new_dir().unwrap();
	let config = fjall::Config::new(path).temporary(true);
	let keyspace = config.open_transactional().unwrap();
	let db = FjallDb::init(keyspace, crate::open::FsyncMode::Off);
	test_suite(db);
}

#[test]
#[cfg(all(feature = "acid-wal", feature = "sqlite"))]
fn test_wal_db_sqlite() {
	use crate::sqlite_adapter::SqliteDb;
	use crate::wal_adapter::WalDb;
	use garage_wal::{Wal, WalOptions};

	let wal_dir = mktemp::Temp::new_dir().unwrap();
	let db_dir = mktemp::Temp::new_dir().unwrap();
	let db_path = db_dir.as_path().join("db.sqlite");

	let (wal, _) = Wal::open_and_recover(wal_dir.as_path(), WalOptions::default()).unwrap();
	let manager = r2d2_sqlite::SqliteConnectionManager::file(&db_path);
	let inner = SqliteDb::open(manager, crate::open::FsyncMode::Off).unwrap();
	let wal_db = WalDb::new(inner, wal).unwrap();
	test_suite(wal_db);
}

#[test]
#[cfg(all(feature = "acid-wal", feature = "sqlite"))]
fn test_wal_db_snapshot_consistency() {
	use crate::sqlite_adapter::SqliteDb;
	use crate::wal_adapter::WalDb;
	use garage_wal::{Wal, WalOptions};

	let wal_dir = mktemp::Temp::new_dir().unwrap();
	let db_dir = mktemp::Temp::new_dir().unwrap();
	let snap_dir = mktemp::Temp::new_dir().unwrap();
	let db_path = db_dir.as_path().join("db.sqlite");

	let (wal, _) = Wal::open_and_recover(wal_dir.as_path(), WalOptions::default()).unwrap();
	let manager = r2d2_sqlite::SqliteConnectionManager::file(&db_path);
	let inner = SqliteDb::open(manager, crate::open::FsyncMode::Off).unwrap();
	let wal_db = WalDb::new(inner, wal).unwrap();

	let tree = wal_db.open_tree("snap_tree").unwrap();
	wal_db
		.transaction::<_, (), _>(|tx| {
			tx.insert(&tree, b"k1", b"v1")?;
			tx.insert(&tree, b"k2", b"v2")?;
			Ok(())
		})
		.unwrap();

	wal_db.snapshot(snap_dir.as_path()).unwrap();

	let snap_sqlite = crate::open::Engine::Sqlite.db_path(snap_dir.as_path());
	let snap_mgr = r2d2_sqlite::SqliteConnectionManager::file(&snap_sqlite);
	let snap_db = SqliteDb::open(snap_mgr, crate::open::FsyncMode::Off).unwrap();
	let snap_tree = snap_db.open_tree("snap_tree").unwrap();
	assert_eq!(snap_tree.get(b"k1").unwrap().unwrap(), b"v1");
	assert_eq!(snap_tree.get(b"k2").unwrap().unwrap(), b"v2");
}
