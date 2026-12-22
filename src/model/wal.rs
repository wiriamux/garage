// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The write-ahead log and the metadata database as a whole: which log belongs
//! to which database, replay, checkpoints.
//!
//! The refusals are compiled without the `acid-wal` feature too: turning the
//! log off must never silently drop what only the log holds.

use std::path::{Path, PathBuf};
use std::str::FromStr;

use garage_db as db;
use garage_db::wal_meta::{self, WalMeta};

use garage_util::config::*;
use garage_util::error::*;

use garage_wal::Inspection;

fn refuse<T>(reason: String) -> Result<T, Error> {
	Err(Error::Message(format!("Refusing to start: {}", reason)))
}

fn wal_error(e: garage_wal::WalError) -> Error {
	Error::Message(format!("Unable to open WAL: {}", e))
}

/// Path of the metadata database of this configuration
pub fn db_path(config: &Config) -> Result<(db::Engine, PathBuf), Error> {
	let engine = db::Engine::from_str(&config.db_engine)
		.ok_or_message("Invalid `db_engine` value in configuration file")?;
	Ok((engine, engine.db_path(&config.metadata_dir)))
}

/// Open the metadata database, without any log on top of it
pub fn open_inner_db(config: &Config) -> Result<db::Db, Error> {
	info!("Opening database...");
	let (engine, path) = db_path(config)?;
	let fsync = if config.wal.enabled {
		config.wal.underlying_db_sync
	} else {
		config.metadata_fsync
	};
	let db_opt = db::OpenOpt {
		fsync: match fsync {
			MetadataFsync::Off => db::FsyncMode::Off,
			MetadataFsync::Normal => db::FsyncMode::Normal,
			MetadataFsync::Full => db::FsyncMode::Full,
		},
		lmdb_map_size: match config.lmdb_map_size {
			v if v == usize::default() => None,
			v => Some(v),
		},
		fjall_block_cache_size: match config.fjall_block_cache_size {
			v if v == usize::default() => None,
			v => Some(v),
		},
	};
	db::open_db(&path, engine, &db_opt).ok_or_message("Unable to open metadata db")
}

fn read_meta(db: &db::Db) -> Result<Option<WalMeta>, Error> {
	wal_meta::read(db).ok_or_message("Unable to read the WAL metadata of the database")
}

/// Every place where a log of this database may be
fn known_dirs(config: &Config, meta: Option<&WalMeta>) -> Vec<PathBuf> {
	let mut dirs = vec![config.wal.dir(&config.metadata_dir)];
	if let Some(dir) = meta.and_then(|m| m.wal_dir.clone()) {
		if !dirs.contains(&dir) {
			dirs.push(dir);
		}
	}
	dirs
}

/// Refuse to run without the log if it may hold something which the database
/// does not
pub fn check_can_run_without_wal(config: &Config, db: &db::Db) -> Result<(), Error> {
	let meta = read_meta(db)?;
	let mut matching = None;
	for dir in known_dirs(config, meta.as_ref()) {
		let Some(log) = garage_wal::inspect(&dir).map_err(wal_error)? else {
			continue;
		};
		if log.unapplied > 0 {
			return refuse(format!(
				"the WAL in `{}` holds {} records which are not in the database yet. Start with \
				 `[wal] enabled = true`, or run `garage wal drain` first.",
				dir.display(),
				log.unapplied
			));
		}
		if meta.as_ref().is_some_and(|m| m.id == Some(log.id)) {
			matching = Some(log);
		}
	}
	let Some((meta, id)) = meta.as_ref().and_then(|m| m.id.map(|id| (m, id))) else {
		return Ok(());
	};
	match matching {
		None => refuse(format!(
			"the database is attached to a WAL ({}) which cannot be found. It may hold acknowledged \
			 writes. Restore it, or run `garage wal detach --accept-data-loss` to give them up.",
			hex::encode(id)
		)),
		Some(log) => check_not_older(meta, &log),
	}
}

fn check_not_older(meta: &WalMeta, log: &Inspection) -> Result<(), Error> {
	if meta.applied < log.checkpoint_lsn {
		return refuse(format!(
			"the database is older than the last checkpoint of its WAL (it has applied record {}, \
			 the checkpoint covers {}): it looks like an old snapshot. Restore the current \
			 database, or run `garage wal detach --accept-data-loss` to use this one as it is.",
			meta.applied, log.checkpoint_lsn
		));
	}
	Ok(())
}

/// Refuse a database and a log which do not belong together. Changes nothing.
pub fn check_wal_matches(config: &Config, db: &db::Db) -> Result<(), Error> {
	let dir = config.wal.dir(&config.metadata_dir);
	let meta = read_meta(db)?;
	let log = garage_wal::inspect(&dir).map_err(wal_error)?;
	match meta.as_ref().and_then(|m| m.id.map(|id| (m, id))) {
		Some((meta, id)) => match log {
			None => refuse(format!(
				"the database is attached to a WAL ({}) which is not in `{}`",
				hex::encode(id),
				dir.display()
			)),
			Some(log) if log.id != id => refuse(format!(
				"the WAL in `{}` belongs to another database (WAL {}, database {})",
				dir.display(),
				hex::encode(log.id),
				hex::encode(id)
			)),
			Some(log) => check_not_older(meta, &log),
		},
		None => match log {
			Some(log) if log.has_history() => refuse(format!(
				"the database is not the one which the WAL in `{}` belongs to (it is new, or it was \
				 replaced). Restore the metadata database, or move the WAL directory away to give \
				 up what it holds.",
				dir.display()
			)),
			_ => Ok(()),
		},
	}
}

#[cfg(feature = "acid-wal")]
pub use enabled::*;

#[cfg(feature = "acid-wal")]
mod enabled {
	use std::sync::Arc;
	use std::time::Duration;

	use garage_block::manager::BlockManager;
	use garage_block::wal::BlockReplay;
	use garage_db::wal_adapter::{Replayer, WalDb};
	use garage_wal::{Recovery, Wal, WalError, WalOptions, WalPayload};

	use super::*;

	/// The metadata database with its log, brought up to date
	pub struct WalMetadata {
		/// What the rest of Garage writes to
		pub db: db::Db,
		/// The database underneath, which nothing but checkpoints writes to
		pub inner: db::Db,
		pub wal: Arc<Wal>,
	}

	/// Attach the database to its log, replay, and checkpoint.
	///
	/// [`check_wal_matches`] must have passed.
	pub fn recover(config: &Config, inner: db::Db) -> Result<WalMetadata, Error> {
		let dir = config.wal.dir(&config.metadata_dir);
		let options = WalOptions {
			segment_size: config.wal.segment_size,
			group_commit_max_delay: Duration::from_millis(config.wal.group_commit_max_delay_ms),
			max_size: config.wal.max_size as u64,
			..Default::default()
		};
		let (wal, recovery) = Wal::open(&dir, options).map_err(wal_error)?;

		// The identity must be durable before anything relies on it
		wal_meta::attach(&inner, wal.id(), &std::fs::canonicalize(&dir)?)
			.ok_or_message("Unable to attach the database to the WAL")?;
		inner
			.sync_checkpoint()
			.ok_or_message("Unable to sync the metadata database")?;
		// Engines do not all make the entries of their own directory durable
		let (_, db_path) = db_path(config)?;
		if db_path.is_dir() {
			std::fs::File::open(&db_path)?.sync_all()?;
		}
		std::fs::File::open(&config.metadata_dir)?.sync_all()?;

		let target = replay(config, &inner, &recovery)?;

		garage_failpoint::hit("recovery.before_checkpoint")?;
		wal_meta::set_applied_max(&inner, target)
			.ok_or_message("Unable to record the replayed position")?;
		inner
			.sync_checkpoint()
			.ok_or_message("Unable to sync the replayed database")?;
		garage_failpoint::hit("recovery.after_db_sync")?;
		if recovery.unapplied > 0 || target > recovery.checkpoint_lsn {
			wal.checkpoint_sync(target)
				.map_err(|e| Error::Message(format!("WAL checkpoint failed: {}", e)))?;
		}

		let db = WalDb::new(inner.clone(), wal.clone())
			.ok_or_message("Unable to set up the database on top of the WAL")?;
		Ok(WalMetadata { db, inner, wal })
	}

	/// Returns the position up to which everything is now applied
	fn replay(config: &Config, inner: &db::Db, recovery: &Recovery) -> Result<u64, Error> {
		let applied = read_meta(inner)?.map(|m| m.applied).unwrap_or(0);
		if recovery.unapplied > 0 {
			info!("Replaying {} WAL records", recovery.unapplied);
		}

		let mut blocks = BlockReplay::new(&config.metadata_dir, config)?;
		recovery.for_each::<Failed>(|rec| {
			blocks.scan(&rec);
			Ok(())
		})?;

		let mut database = Replayer::new(inner).ok_or_message("Unable to replay the WAL")?;
		recovery.for_each::<Failed>(|rec| {
			match rec.payload {
				WalPayload::DbBatch(_) | WalPayload::OpenTree { .. } => {
					garage_failpoint::hit("recovery.db_record")?;
					database
						.apply(&rec)
						.ok_or_message("Unable to replay WAL metadata records")?;
				}
				WalPayload::BlockInline { .. }
				| WalPayload::BlockStaged { .. }
				| WalPayload::BlockDelete { .. } => {
					garage_failpoint::hit("recovery.block")?;
					blocks.apply(&rec)?;
				}
				WalPayload::Checkpoint { .. } => (),
			}
			Ok(())
		})?;
		blocks.finish()?;

		Ok(recovery.max_lsn.max(recovery.checkpoint_lsn).max(applied))
	}

	struct Failed(Error);

	impl From<WalError> for Failed {
		fn from(e: WalError) -> Self {
			Failed(wal_error(e))
		}
	}

	impl From<Error> for Failed {
		fn from(e: Error) -> Self {
			Failed(e)
		}
	}

	impl From<std::io::Error> for Failed {
		fn from(e: std::io::Error) -> Self {
			Failed(e.into())
		}
	}

	impl From<Failed> for Error {
		fn from(e: Failed) -> Self {
			e.0
		}
	}

	/// Writes to the data directory and the database what only the log holds,
	/// then lets the log forget it
	#[derive(Clone)]
	pub struct Checkpointer {
		pub(crate) inner: db::Db,
		pub(crate) wal: Arc<Wal>,
		pub(crate) block_manager: Arc<BlockManager>,
	}

	impl Checkpointer {
		pub async fn checkpoint(&self) -> Result<(), Error> {
			if !self.wal.needs_checkpoint() {
				return Ok(());
			}
			garage_failpoint::hit_async("wal.checkpoint.begin", None).await?;

			// Everything up to here has been applied; blocks which are only in
			// memory are written out below
			let target = self.wal.safe_checkpoint_lsn();
			self.block_manager.flush_wal_blocks_up_to(target).await?;

			let inner = self.inner.clone();
			tokio::task::spawn_blocking(move || {
				wal_meta::set_applied_max(&inner, target)?;
				inner.sync_checkpoint()
			})
			.await
			.ok_or_message("checkpoint task failed")?
			.ok_or_message("WAL underlying DB sync_checkpoint failed")?;

			self.wal
				.checkpoint_async(target)
				.await
				.map_err(|e| Error::Message(format!("WAL checkpoint failed: {}", e)))?;
			garage_failpoint::hit("wal.checkpoint.done")?;
			Ok(())
		}
	}

	/// What `garage wal upgrade` did
	pub struct Upgraded {
		/// Records which were applied to the database and the data directories
		pub applied: usize,
		/// Bytes of an unfinished write at the end of the log, which was never
		/// acknowledged
		pub torn_tail_bytes: usize,
		/// Where the old log now is
		pub moved_to: PathBuf,
	}

	/// Convert a log of format 1, from an early pre-release build, offline: apply
	/// everything it holds to the database and the data directories, then move
	/// it aside. The server creates a log of the current format when it next
	/// starts. Nothing is deleted; if anything about the old log is damaged,
	/// nothing is changed.
	pub fn upgrade(config: &Config) -> Result<Upgraded, Error> {
		let dir = config.wal.dir(&config.metadata_dir);
		if !garage_wal::format1::is_format1(&dir).map_err(wal_error)? {
			return Err(Error::Message(format!(
				"`{}` holds no log of format 1: there is nothing to upgrade",
				dir.display()
			)));
		}
		// Fails early if a server runs on this database
		let inner = open_inner_db(config)?;
		if read_meta(&inner)?.and_then(|m| m.id).is_some() {
			return Err(Error::Message(
				"The database is already attached to a log of the current format; the log of format 1 \
				 in the directory is not its own"
					.into(),
			));
		}
		let _lock = garage_wal::lock_dir(&dir).map_err(wal_error)?;
		let log = garage_wal::format1::read(&dir).map_err(wal_error)?;

		let mut blocks = BlockReplay::new(&config.metadata_dir, config)?;
		for rec in &log.records {
			blocks.scan(rec);
		}
		let mut database = Replayer::new(&inner).ok_or_message("Unable to replay the log")?;
		for rec in &log.records {
			match rec.payload {
				WalPayload::DbBatch(_) => database
					.apply(rec)
					.ok_or_message("Unable to replay the metadata records of the log")?,
				_ => blocks.apply(rec)?,
			}
		}
		blocks.finish()?;
		// Replaying records the position of the old log in the database. The
		// next log starts counting again, so the database must not remember it.
		wal_meta::detach(&inner).ok_or_message("Unable to reset the position of the database")?;
		inner
			.sync_checkpoint()
			.ok_or_message("Unable to sync the metadata database")?;

		let moved_to = format1_name(&dir);
		std::fs::rename(&dir, &moved_to)?;
		if let Some(parent) = dir.parent() {
			std::fs::File::open(parent)?.sync_all()?;
		}
		Ok(Upgraded {
			applied: log.records.len(),
			torn_tail_bytes: log.torn_tail_bytes,
			moved_to,
		})
	}

	/// Apply the whole log to the database and the data directory, offline.
	/// Returns the number of records which had to be applied.
	pub fn drain(config: &Config) -> Result<usize, Error> {
		let mut config = config.clone();
		let inner = {
			// Fails early if a server holds the log
			let meta_only = open_inner_db(&config)?;
			let meta = read_meta(&meta_only)?;
			drop(meta_only);
			if let Some(dir) = meta.as_ref().and_then(|m| m.wal_dir.clone()) {
				if config.wal.dir.is_none() && dir.is_dir() {
					config.wal.dir = Some(dir);
				}
			}
			config.wal.enabled = true;
			if config.wal.underlying_db_sync == MetadataFsync::Off {
				config.wal.underlying_db_sync = MetadataFsync::Normal;
			}
			open_inner_db(&config)?
		};
		let dir = config.wal.dir(&config.metadata_dir);
		let Some(log) = garage_wal::inspect(&dir).map_err(wal_error)? else {
			check_can_run_without_wal(&config, &inner)?;
			return Ok(0);
		};
		check_wal_matches(&config, &inner)?;
		recover(&config, inner)?;
		Ok(log.unapplied)
	}
}

/// Abandon the log of a database: what only the log holds is lost. The log
/// directory is renamed, not deleted. Returns its new name.
pub fn detach(config: &Config) -> Result<Vec<PathBuf>, Error> {
	let inner = open_inner_db(config)?;
	let meta = read_meta(&inner)?;
	let mut moved = Vec::new();
	for dir in known_dirs(config, meta.as_ref()) {
		if !dir.is_dir() {
			continue;
		}
		let _lock = garage_wal::lock_dir(&dir).map_err(wal_error)?;
		let target = detached_name(&dir);
		std::fs::rename(&dir, &target)?;
		if let Some(parent) = dir.parent() {
			std::fs::File::open(parent)?.sync_all()?;
		}
		moved.push(target);
	}
	if meta.is_some() {
		wal_meta::detach(&inner).ok_or_message("Unable to detach the database")?;
		inner
			.sync_checkpoint()
			.ok_or_message("Unable to sync the metadata database")?;
	}
	Ok(moved)
}

#[cfg(feature = "acid-wal")]
fn format1_name(dir: &Path) -> PathBuf {
	let mut name = dir.as_os_str().to_os_string();
	name.push(format!(".format1-{}", garage_util::time::now_msec()));
	PathBuf::from(name)
}

fn detached_name(dir: &Path) -> PathBuf {
	let mut name = dir.as_os_str().to_os_string();
	name.push(format!(".detached-{}", garage_util::time::now_msec()));
	PathBuf::from(name)
}
