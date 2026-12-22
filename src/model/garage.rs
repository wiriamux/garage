use std::sync::Arc;

use garage_net::NetworkKey;

use garage_db as db;

use garage_util::background::*;
use garage_util::config::*;
use garage_util::error::*;
use garage_util::persister::PersisterShared;

use garage_rpc::replication_mode::*;
use garage_rpc::system::System;

use garage_block::manager::*;
use garage_table::replication::TableEcReplication;
use garage_table::replication::TableFullReplication;
use garage_table::replication::TableShardedReplication;
use garage_table::*;

use crate::s3::block_ref_table::*;
use crate::s3::ec_block_ref_table::*;
use crate::s3::hash_index_table::*;
use crate::s3::lifecycle_worker;
use crate::s3::mpu_table::*;
use crate::s3::object_table::*;
use crate::s3::version_table::*;

use crate::admin_token_table::*;
use crate::bucket_alias_table::*;
use crate::bucket_table::*;
use crate::helper;
use crate::index_counter::*;
use crate::key_table::*;
use crate::wal;

#[cfg(feature = "k2v")]
use crate::k2v::{item_table::*, rpc::*, sub::*};

/// An entire Garage full of data
pub struct Garage {
	/// The parsed configuration Garage is running
	pub config: Config,
	/// The set of background variables that can be viewed/modified at runtime
	pub bg_vars: vars::BgVars,

	/// The replication factor of this cluster
	pub replication_factor: ReplicationFactor,

	/// The local database
	pub db: db::Db,
	/// The membership manager
	pub system: Arc<System>,
	/// The block manager
	pub block_manager: Arc<BlockManager>,

	/// Table containing admin API keys
	pub admin_token_table: Arc<Table<AdminApiTokenTable, TableFullReplication>>,
	/// Table containing buckets
	pub bucket_table: Arc<Table<BucketTable, TableFullReplication>>,
	/// Table containing bucket aliases
	pub bucket_alias_table: Arc<Table<BucketAliasTable, TableFullReplication>>,
	/// Table containing api keys
	pub key_table: Arc<Table<KeyTable, TableFullReplication>>,

	/// Lock to prevent concurrent modification of buckets and access keys
	bucket_lock: tokio::sync::Mutex<()>,

	/// Table containing S3 objects
	pub object_table: Arc<Table<ObjectTable, TableShardedReplication>>,
	/// Counting table containing object counters
	pub object_counter_table: Arc<IndexCounter<Object>>,
	/// Table containing S3 multipart uploads
	pub mpu_table: Arc<Table<MultipartUploadTable, TableShardedReplication>>,
	/// Counting table containing multipart object counters
	pub mpu_counter_table: Arc<IndexCounter<MultipartUpload>>,
	/// Table containing S3 object versions
	pub version_table: Arc<Table<VersionTable, TableShardedReplication>>,
	/// Table containing S3 block references (not blocks themselves)
	pub block_ref_table: Arc<Table<BlockRefTable, TableShardedReplication>>,
	/// Table containing the references to erasure coded blocks, replicated
	/// over the shard slot nodes. Empty until erasure coding is used.
	pub ec_block_ref_table: Arc<Table<EcBlockRefTable, TableEcReplication>>,
	/// Unmaterialized secondary hash index table (digest -> object versions)
	pub hash_index_table: Arc<Table<HashIndexTable, TableShardedReplication>>,

	/// Persister for lifecycle worker info
	pub lifecycle_persister: PersisterShared<lifecycle_worker::LifecycleWorkerPersisted>,

	#[cfg(feature = "k2v")]
	pub k2v: GarageK2V,

	#[cfg(feature = "acid-wal")]
	wal: Option<Arc<garage_wal::Wal>>,
	/// The database under the WAL, if there is one
	#[cfg(feature = "acid-wal")]
	wal_inner_db: Option<db::Db>,
}

#[cfg(feature = "k2v")]
pub struct GarageK2V {
	/// Table containing K2V items
	pub item_table: Arc<Table<K2VItemTable, TableShardedReplication>>,
	/// Indexing table containing K2V item counters
	pub counter_table: Arc<IndexCounter<K2VItem>>,
	/// K2V RPC handler
	pub rpc: Arc<K2VRpcHandler>,
}

impl Garage {
	/// Create and run garage
	pub fn new(config: Config) -> Result<Arc<Self>, Error> {
		// Create meta dir and data dir if they don't exist already
		garage_wal::create_dir_all_durable(&config.metadata_dir)
			.ok_or_message("Unable to create Garage metadata directory")?;
		match &config.data_dir {
			DataDirEnum::Single(data_dir) => {
				garage_wal::create_dir_all_durable(data_dir).ok_or_message(format!(
					"Unable to create Garage data directory: {}",
					data_dir.to_string_lossy()
				))?;
			}
			DataDirEnum::Multiple(data_dirs) => {
				for dir in data_dirs {
					garage_wal::create_dir_all_durable(&dir.path).ok_or_message(format!(
						"Unable to create Garage data directory: {}",
						dir.path.to_string_lossy()
					))?;
				}
			}
		}

		let (replication_factor, consistency_mode) = parse_replication_mode(&config)?;

		if config.wal.enabled && usize::from(replication_factor) != 1 {
			return Err(Error::Message(
				"WAL (`[wal] enabled = true`) is only supported for single-node (`replication_factor = 1`) deployments.".into(),
			));
		}

		#[cfg(not(feature = "acid-wal"))]
		if config.wal.enabled {
			return Err(Error::Message(
				"WAL (`[wal] enabled = true`) requires the `acid-wal` compile-time feature.".into(),
			));
		}

		let inner_db = wal::open_inner_db(&config)?;

		// Everything which may refuse to start comes before the first change

		// #1638 guard: refuse single-node startup if metadata DB is empty while any data_dir
		// already has a garage-marker and existing block files. A database attached to a
		// WAL is exempt: its tables may only be in the log so far, and its identity is
		// checked below.
		let attached = db::wal_meta::read(&inner_db)
			.ok_or_message("Unable to read the WAL metadata of the database")?
			.is_some_and(|m| m.id.is_some());
		if usize::from(replication_factor) == 1
			&& !attached
			&& !db::wal_meta::has_other_trees(&inner_db)
				.ok_or_message("Unable to list metadata trees")?
		{
			check_empty_meta_with_existing_blocks(&config.data_dir)?;
		}

		if config.wal.enabled {
			wal::check_wal_matches(&config, &inner_db)?;
		} else {
			wal::check_can_run_without_wal(&config, &inner_db)?;
		}

		#[cfg(feature = "acid-wal")]
		let (db, wal, wal_inner_db) = if config.wal.enabled {
			let meta = wal::recover(&config, inner_db)?;
			(meta.db, Some(meta.wal), Some(meta.inner))
		} else {
			(inner_db, None, None)
		};
		#[cfg(not(feature = "acid-wal"))]
		let db = inner_db;

		info!("Initializing RPC...");
		let network_key = hex::decode(config.rpc_secret.as_ref().ok_or_message(
			"rpc_secret value is missing, not present in config file or in environment",
		)?.extract_secret())
		.ok()
		.and_then(|x| NetworkKey::from_slice(&x))
		.ok_or_message("Invalid RPC secret key: expected 32 bytes of random hex, please check the documentation for requirements")?;

		info!("Initialize background variable system...");
		let mut bg_vars = vars::BgVars::new();

		info!("Initialize membership management system...");
		let system = System::new(network_key, replication_factor, consistency_mode, &config)?;

		let meta_rep_param = TableShardedReplication {
			layout_manager: system.layout_manager.clone(),
			consistency_mode,
		};

		let control_rep_param = TableFullReplication {
			system: system.clone(),
			consistency_mode,
		};

		info!("Initialize block manager...");
		let block_write_quorum = replication_factor.write_quorum(consistency_mode);
		#[cfg(feature = "acid-wal")]
		let block_manager = BlockManager::new_with_wal(
			&db,
			&config,
			block_write_quorum,
			system.clone(),
			wal.clone(),
		)?;
		#[cfg(not(feature = "acid-wal"))]
		let block_manager = BlockManager::new(&db, &config, block_write_quorum, system.clone())?;
		block_manager.register_bg_vars(&mut bg_vars);

		system.set_resync_queue_len_getter({
			let bm = block_manager.clone();
			Box::new(move || Some(bm.resync.queue_len() as u64))
		});

		system.set_ec_shards_missing_getter({
			let bm = block_manager.clone();
			Box::new(move || Some(bm.ec_shards_missing_now()))
		});

		// ---- admin tables ----
		info!("Initialize admin_token_table...");
		let admin_token_table = Table::new(
			AdminApiTokenTable,
			control_rep_param.clone(),
			system.clone(),
			&db,
		);

		info!("Initialize bucket_table...");
		let bucket_table = Table::new(BucketTable, control_rep_param.clone(), system.clone(), &db);

		info!("Initialize bucket_alias_table...");
		let bucket_alias_table = Table::new(
			BucketAliasTable,
			control_rep_param.clone(),
			system.clone(),
			&db,
		);
		info!("Initialize key_table_table...");
		let key_table = Table::new(KeyTable, control_rep_param, system.clone(), &db);

		// ---- S3 tables ----
		info!("Initialize block_ref_table...");
		let block_ref_table = Table::new(
			BlockRefTable {
				block_manager: block_manager.clone(),
			},
			meta_rep_param.clone(),
			system.clone(),
			&db,
		);

		info!("Initialize ec_block_ref_table...");
		let ec_block_ref_table = Table::new(
			EcBlockRefTable {
				block_manager: block_manager.clone(),
				system: system.clone(),
			},
			TableEcReplication {
				layout_manager: system.layout_manager.clone(),
				consistency_mode,
			},
			system.clone(),
			&db,
		);

		info!("Initialize version_table...");
		let version_table = Table::new(
			VersionTable {
				block_ref_table: block_ref_table.clone(),
				ec_block_ref_table: ec_block_ref_table.clone(),
			},
			meta_rep_param.clone(),
			system.clone(),
			&db,
		);

		info!("Initialize multipart upload counter table...");
		let mpu_counter_table = IndexCounter::new(system.clone(), meta_rep_param.clone(), &db);

		info!("Initialize multipart upload table...");
		let mpu_table = Table::new(
			MultipartUploadTable {
				version_table: version_table.clone(),
				mpu_counter_table: mpu_counter_table.clone(),
			},
			meta_rep_param.clone(),
			system.clone(),
			&db,
		);

		info!("Initialize object counter table...");
		let object_counter_table = IndexCounter::new(system.clone(), meta_rep_param.clone(), &db);

		info!("Initialize object_table...");
		#[allow(clippy::redundant_clone)]
		let object_table = Table::new(
			ObjectTable {
				version_table: version_table.clone(),
				mpu_table: mpu_table.clone(),
				object_counter_table: object_counter_table.clone(),
			},
			meta_rep_param.clone(),
			system.clone(),
			&db,
		);

		info!("Initialize hash_index_table...");
		let hash_index_table =
			Table::new(HashIndexTable, meta_rep_param.clone(), system.clone(), &db);

		info!("Load lifecycle worker state...");
		let lifecycle_persister =
			PersisterShared::new(&system.metadata_dir, "lifecycle_worker_state");
		lifecycle_worker::register_bg_vars(&lifecycle_persister, &mut bg_vars);

		// ---- K2V ----
		#[cfg(feature = "k2v")]
		let k2v = GarageK2V::new(system.clone(), &db, meta_rep_param);

		// ---- setup block refcount recalculation ----
		// this function can be used to fix inconsistencies in the RC table
		block_manager.set_recalc_rc(vec![
			block_ref_recount_fn(&block_ref_table),
			// other functions could be added here if we had other tables
			// that hold references to data blocks
		]);

		// -- done --
		Ok(Arc::new(Self {
			config,
			bg_vars,
			replication_factor,
			db,
			system,
			block_manager,
			admin_token_table,
			bucket_table,
			bucket_alias_table,
			key_table,
			bucket_lock: tokio::sync::Mutex::new(()),
			object_table,
			object_counter_table,
			mpu_table,
			mpu_counter_table,
			version_table,
			block_ref_table,
			ec_block_ref_table,
			hash_index_table,
			lifecycle_persister,
			#[cfg(feature = "k2v")]
			k2v,
			#[cfg(feature = "acid-wal")]
			wal,
			#[cfg(feature = "acid-wal")]
			wal_inner_db,
		}))
	}

	pub fn spawn_workers(self: &Arc<Self>, bg: &BackgroundRunner) -> Result<(), Error> {
		self.block_manager.spawn_workers(bg);

		self.admin_token_table.spawn_workers(bg);
		self.bucket_table.spawn_workers(bg);
		self.bucket_alias_table.spawn_workers(bg);
		self.key_table.spawn_workers(bg);

		self.object_table.spawn_workers(bg);
		self.object_counter_table.spawn_workers(bg);
		self.mpu_table.spawn_workers(bg);
		self.mpu_counter_table.spawn_workers(bg);
		self.version_table.spawn_workers(bg);
		self.block_ref_table.spawn_workers(bg);
		self.ec_block_ref_table.spawn_workers(bg);
		bg.spawn_worker(crate::s3::ec_block_ref_table::EcRecountWorker::new(
			self.ec_block_ref_table.clone(),
			self.system.clone(),
			self.block_manager.clone(),
		));
		self.hash_index_table.spawn_workers(bg);

		bg.spawn_worker(lifecycle_worker::LifecycleWorker::new(
			self.clone(),
			self.lifecycle_persister.clone(),
		));

		#[cfg(feature = "k2v")]
		self.k2v.spawn_workers(bg);

		#[cfg(feature = "acid-wal")]
		if let Some(checkpointer) = self.wal_checkpointer() {
			bg.spawn_worker(WalCheckpointWorker::new(
				checkpointer,
				self.config.wal.checkpoint_size as u64,
				std::time::Duration::from_secs(self.config.wal.checkpoint_interval_secs.max(1)),
			));
		}

		if let Some(itv) = self.config.metadata_auto_snapshot_interval.as_deref() {
			let interval = garage_util::time::parse_duration(itv)
				.ok_or_message("Invalid `metadata_auto_snapshot_interval`")?;
			if interval < std::time::Duration::from_secs(600) {
				return Err(Error::Message(
					"metadata_auto_snapshot_interval too small or negative".into(),
				));
			}

			bg.spawn_worker(crate::snapshot::AutoSnapshotWorker::new(
				self.clone(),
				interval,
			));
		}

		Ok(())
	}

	/// The means to checkpoint the WAL, if there is one. It keeps what it needs
	/// alive, so that a last checkpoint can follow the shutdown of everything.
	#[cfg(feature = "acid-wal")]
	pub fn wal_checkpointer(&self) -> Option<wal::Checkpointer> {
		Some(wal::Checkpointer {
			inner: self.wal_inner_db.clone()?,
			wal: self.wal.clone()?,
			block_manager: self.block_manager.clone(),
		})
	}

	pub fn bucket_helper(&self) -> helper::bucket::BucketHelper<'_> {
		helper::bucket::BucketHelper(self)
	}

	pub fn key_helper(&self) -> helper::key::KeyHelper<'_> {
		helper::key::KeyHelper(self)
	}

	pub async fn locked_helper(&self) -> helper::locked::LockedHelper<'_> {
		let lock = self.bucket_lock.lock().await;
		helper::locked::LockedHelper(self, Some(lock))
	}
}

#[cfg(feature = "k2v")]
impl GarageK2V {
	fn new(system: Arc<System>, db: &db::Db, meta_rep_param: TableShardedReplication) -> Self {
		info!("Initialize K2V counter table...");
		let counter_table = IndexCounter::new(system.clone(), meta_rep_param.clone(), db);

		info!("Initialize K2V subscription manager...");
		let subscriptions = Arc::new(SubscriptionManager::new());

		info!("Initialize K2V item table...");
		let item_table = Table::new(
			K2VItemTable {
				counter_table: counter_table.clone(),
				subscriptions: subscriptions.clone(),
			},
			meta_rep_param,
			system.clone(),
			db,
		);

		info!("Initialize K2V RPC handler...");
		let rpc = K2VRpcHandler::new(system, db, item_table.clone(), subscriptions);

		Self {
			item_table,
			counter_table,
			rpc,
		}
	}

	pub fn spawn_workers(&self, bg: &BackgroundRunner) {
		self.item_table.spawn_workers(bg);
		self.counter_table.spawn_workers(bg);
	}
}

fn dir_has_any_file(dir: &std::path::Path) -> bool {
	let mut stack = vec![dir.to_path_buf()];
	while let Some(cur) = stack.pop() {
		if let Ok(entries) = std::fs::read_dir(&cur) {
			for entry in entries.flatten() {
				let path = entry.path();
				if path.is_dir() {
					stack.push(path);
				} else if path.is_file() {
					return true;
				}
			}
		}
	}
	false
}

fn check_empty_meta_with_existing_blocks(data_dir: &DataDirEnum) -> Result<(), Error> {
	let dirs: Vec<&std::path::Path> = match data_dir {
		DataDirEnum::Single(p) => vec![p.as_path()],
		DataDirEnum::Multiple(v) => v.iter().map(|d| d.path.as_path()).collect(),
	};

	for dir in dirs {
		if !dir.join("garage-marker").exists() {
			continue;
		}
		if let Ok(entries) = std::fs::read_dir(dir) {
			for entry in entries.flatten() {
				let path = entry.path();
				if path.is_dir() && dir_has_any_file(&path) {
					return Err(Error::Message(format!(
						"Refusing single-node startup: metadata database is empty while data directory `{}` already contains `garage-marker` and block files. Restore metadata or clear the data directory before starting.",
						dir.display()
					)));
				}
			}
		}
	}

	Ok(())
}

#[cfg(feature = "acid-wal")]
pub struct WalCheckpointWorker {
	checkpointer: wal::Checkpointer,
	checkpoint_size: u64,
	interval: std::time::Duration,
	next_checkpoint: std::time::Instant,
}

#[cfg(feature = "acid-wal")]
impl WalCheckpointWorker {
	pub(crate) fn new(
		checkpointer: wal::Checkpointer,
		checkpoint_size: u64,
		interval: std::time::Duration,
	) -> Self {
		Self {
			checkpointer,
			checkpoint_size,
			interval,
			next_checkpoint: std::time::Instant::now() + interval,
		}
	}
}

#[cfg(feature = "acid-wal")]
#[async_trait::async_trait]
impl Worker for WalCheckpointWorker {
	fn name(&self) -> String {
		"WAL checkpoint worker".into()
	}

	fn status(&self) -> WorkerStatus {
		WorkerStatus {
			freeform: vec![format!(
				"WAL LSN: {}, bytes since checkpoint: {}",
				self.checkpointer.wal.current_lsn(),
				self.checkpointer.wal.bytes_since_checkpoint()
			)],
			..Default::default()
		}
	}

	async fn work(
		&mut self,
		_must_exit: &mut tokio::sync::watch::Receiver<bool>,
	) -> Result<WorkerState, Error> {
		let size_due = self.checkpointer.wal.bytes_since_checkpoint() >= self.checkpoint_size;
		let time_due = std::time::Instant::now() >= self.next_checkpoint;
		if !size_due && !time_due {
			return Ok(WorkerState::Idle);
		}

		self.checkpointer.checkpoint().await?;

		self.next_checkpoint = std::time::Instant::now() + self.interval;
		Ok(WorkerState::Idle)
	}

	async fn wait_for_work(&mut self) -> WorkerState {
		let poll = std::time::Duration::from_secs(1).min(self.interval);
		tokio::time::sleep(poll).await;
		WorkerState::Busy
	}
}
