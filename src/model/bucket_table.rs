use garage_table::crdt::*;
use garage_table::*;
use garage_util::data::*;
use garage_util::time::*;

use crate::permission::BucketKeyPerm;
use crate::s3::object_table::ChecksumAlgorithm;

mod v08 {
	use crate::permission::BucketKeyPerm;
	use garage_util::crdt;
	use garage_util::data::Uuid;
	use serde::{Deserialize, Serialize};

	/// A bucket is a collection of objects
	///
	/// Its parameters are not directly accessible as:
	///  - It must be possible to merge parameters, hence the use of a LWW CRDT.
	///  - A bucket has 2 states, Present or Deleted and parameters make sense only if present.
	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	pub struct Bucket {
		/// ID of the bucket
		pub id: Uuid,
		/// State, and configuration if not deleted, of the bucket
		pub state: crdt::Deletable<BucketParams>,
	}

	/// Configuration for a bucket
	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	pub struct BucketParams {
		/// Bucket's creation date
		pub creation_date: u64,
		/// Map of key with access to the bucket, and what kind of access they give
		pub authorized_keys: crdt::Map<String, BucketKeyPerm>,

		/// Map of aliases that are or have been given to this bucket
		/// in the global namespace
		/// (not authoritative: this is just used as an indication to
		/// map back to aliases when doing `ListBuckets`)
		pub aliases: crdt::LwwMap<String, bool>,
		/// Map of aliases that are or have been given to this bucket
		/// in namespaces local to keys
		/// key = (access key id, alias name)
		pub local_aliases: crdt::LwwMap<(String, String), bool>,

		/// Whether this bucket is allowed for website access
		/// (under all of its global alias names),
		/// and if so, the website configuration XML document
		pub website_config: crdt::Lww<crdt::CancelingOption<WebsiteConfig>>,
		/// CORS rules
		pub cors_config: crdt::Lww<crdt::CancelingOption<Vec<CorsRule>>>,
		/// Lifecycle configuration
		#[serde(default)]
		pub lifecycle_config: crdt::Lww<crdt::CancelingOption<Vec<LifecycleRule>>>,
		/// Bucket quotas
		#[serde(default)]
		pub quotas: crdt::Lww<BucketQuotas>,
	}

	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	pub struct WebsiteConfig {
		pub index_document: String,
		pub error_document: Option<String>,
	}

	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub struct CorsRule {
		pub id: Option<String>,
		pub max_age_seconds: Option<u64>,
		pub allow_origins: Vec<String>,
		pub allow_methods: Vec<String>,
		pub allow_headers: Vec<String>,
		pub expose_headers: Vec<String>,
	}

	/// Lifecycle configuration rule
	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub struct LifecycleRule {
		/// The ID of the rule
		pub id: Option<String>,
		/// Whether the rule is active
		pub enabled: bool,
		/// The filter to check whether rule applies to a given object
		pub filter: LifecycleFilter,
		/// Number of days after which incomplete multipart uploads are aborted
		pub abort_incomplete_mpu_days: Option<usize>,
		/// Expiration policy for stored objects
		pub expiration: Option<LifecycleExpiration>,
	}

	/// A lifecycle filter is a set of conditions that must all be true.
	/// For each condition, if it is None, it is not verified (always true),
	/// and if it is Some(x), then it is verified for value x
	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize, Default)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub struct LifecycleFilter {
		/// If Some(x), object key has to start with prefix x
		pub prefix: Option<String>,
		/// If Some(x), object size has to be more than x
		pub size_gt: Option<u64>,
		/// If Some(x), object size has to be less than x
		pub size_lt: Option<u64>,
	}

	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub enum LifecycleExpiration {
		/// Objects expire x days after they were created
		AfterDays(usize),
		/// Objects expire at date x (must be in yyyy-mm-dd format)
		AtDate(String),
	}

	#[derive(Default, PartialEq, Eq, PartialOrd, Ord, Clone, Debug, Serialize, Deserialize)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub struct BucketQuotas {
		/// Maximum size in bytes (bucket size = sum of sizes of objects in the bucket)
		pub max_size: Option<u64>,
		/// Maximum number of non-deleted objects in the bucket
		pub max_objects: Option<u64>,
	}

	impl garage_util::migrate::InitialFormat for Bucket {}
}

mod v2 {
	use crate::permission::BucketKeyPerm;
	use crate::s3::object_table::ChecksumAlgorithm;
	use garage_util::crdt;
	use garage_util::data::Uuid;
	use serde::{Deserialize, Serialize};

	use super::v08;

	pub use v08::{BucketQuotas, CorsRule, LifecycleExpiration, LifecycleFilter, LifecycleRule};

	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	pub struct Bucket {
		/// ID of the bucket
		pub id: Uuid,
		/// State, and configuration if not deleted, of the bucket
		pub state: crdt::Deletable<BucketParams>,
	}

	/// Configuration for a bucket
	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub struct BucketParams {
		/// Bucket's creation date
		pub creation_date: u64,
		/// Map of key with access to the bucket, and what kind of access they give
		pub authorized_keys: crdt::Map<String, BucketKeyPerm>,

		/// Map of aliases that are or have been given to this bucket
		/// in the global namespace
		/// (not authoritative: this is just used as an indication to
		/// map back to aliases when doing `ListBuckets`)
		pub aliases: crdt::LwwMap<String, bool>,
		/// Map of aliases that are or have been given to this bucket
		/// in namespaces local to keys
		/// key = (access key id, alias name)
		pub local_aliases: crdt::LwwMap<(String, String), bool>,

		/// Whether this bucket is allowed for website access
		/// (under all of its global alias names),
		/// and if so, the website configuration XML document
		pub website_config: crdt::Lww<crdt::CancelingOption<WebsiteConfig>>,
		/// CORS rules
		pub cors_config: crdt::Lww<crdt::CancelingOption<Vec<CorsRule>>>,
		/// Lifecycle configuration
		pub lifecycle_config: crdt::Lww<crdt::CancelingOption<Vec<LifecycleRule>>>,
		/// Bucket quotas
		pub quotas: crdt::Lww<BucketQuotas>,
		/// Default checksum algorithms computed on ingest for objects in this bucket
		#[serde(default, skip_serializing_if = "Vec::is_empty")]
		pub default_checksum_algos: Vec<ChecksumAlgorithm>,
		/// Checksum algorithms for which an unmaterialized secondary hash index is maintained
		#[serde(default, skip_serializing_if = "Vec::is_empty")]
		pub hash_index_algos: Vec<ChecksumAlgorithm>,
		/// Per-bucket Zstd compression level override:
		/// - `None`: use global config
		/// - `Some(None)`: force uncompressed block storage
		/// - `Some(Some(level))`: override compression level
		#[serde(
			default,
			skip_serializing_if = "Option::is_none",
			with = "compression_level_serde"
		)]
		pub compression_level: Option<Option<i32>>,
		/// Per-bucket chunking mode (Fixed vs `FastCDC`)
		#[serde(default, skip_serializing_if = "ChunkingMode::is_fixed")]
		pub chunking_mode: ChunkingMode,
	}

	/// Chunking strategy for objects uploaded to a bucket
	#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Debug, Default, Serialize, Deserialize)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub enum ChunkingMode {
		#[default]
		Fixed,
		FastCdc {
			min_size: usize,
			avg_size: usize,
			max_size: usize,
		},
	}

	impl ChunkingMode {
		pub const DEFAULT_FASTCDC_MIN_SIZE: usize = 16_384;
		pub const DEFAULT_FASTCDC_AVG_SIZE: usize = 65_536;
		pub const DEFAULT_FASTCDC_MAX_SIZE: usize = 262_144;

		pub fn fast_cdc_default() -> Self {
			Self::FastCdc {
				min_size: Self::DEFAULT_FASTCDC_MIN_SIZE,
				avg_size: Self::DEFAULT_FASTCDC_AVG_SIZE,
				max_size: Self::DEFAULT_FASTCDC_MAX_SIZE,
			}
		}

		pub fn is_fixed(&self) -> bool {
			matches!(self, Self::Fixed)
		}
	}

	mod compression_level_serde {
		use std::convert::TryFrom;

		use serde::{de, Deserializer, Serializer};

		pub fn serialize<S>(val: &Option<Option<i32>>, serializer: S) -> Result<S::Ok, S::Error>
		where
			S: Serializer,
		{
			match val {
				None => serializer.serialize_none(),
				Some(None) => serializer.serialize_str("none"),
				Some(Some(lvl)) => serializer.serialize_i32(*lvl),
			}
		}

		pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Option<i32>>, D::Error>
		where
			D: Deserializer<'de>,
		{
			struct Visitor;

			impl<'de> de::Visitor<'de> for Visitor {
				type Value = Option<Option<i32>>;

				fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
					f.write_str("null, \"none\", or an integer compression level")
				}

				fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
					Ok(None)
				}

				fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
					Ok(None)
				}

				fn visit_some<D2: Deserializer<'de>>(
					self,
					deserializer: D2,
				) -> Result<Self::Value, D2::Error> {
					deserializer.deserialize_any(self)
				}

				fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
					if v.eq_ignore_ascii_case("none") {
						Ok(Some(None))
					} else {
						Err(E::custom(format!("invalid compression_level string: {v}")))
					}
				}

				fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
					i32::try_from(v)
						.map(|lvl| Some(Some(lvl)))
						.map_err(|_| E::custom("compression_level out of i32 range"))
				}

				fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
					i32::try_from(v)
						.map(|lvl| Some(Some(lvl)))
						.map_err(|_| E::custom("compression_level out of i32 range"))
				}
			}

			deserializer.deserialize_any(Visitor)
		}
	}

	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub struct WebsiteConfig {
		pub index_document: String,
		pub error_document: Option<String>,
		// this field is currently unused, but present so adding it in the future doesn't
		// need a new migration
		pub redirect_all: Option<RedirectAll>,
		pub routing_rules: Vec<RoutingRule>,
	}

	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub struct RedirectAll {
		pub hostname: String,
		pub protocol: String,
	}

	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub struct RoutingRule {
		pub condition: Option<RedirectCondition>,
		pub redirect: Redirect,
	}

	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub struct RedirectCondition {
		pub http_error_code: Option<u16>,
		pub prefix: Option<String>,
	}

	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub struct Redirect {
		pub hostname: Option<String>,
		pub http_redirect_code: u16,
		pub protocol: Option<String>,
		pub replace_key_prefix: Option<String>,
		pub replace_key: Option<String>,
	}

	impl garage_util::migrate::Migrate for Bucket {
		const VERSION_MARKER: &'static [u8] = b"G2bkt";

		type Previous = v08::Bucket;

		fn migrate(old: v08::Bucket) -> Bucket {
			Bucket {
				id: old.id,
				state: old.state.map(|x| BucketParams {
					creation_date: x.creation_date,
					authorized_keys: x.authorized_keys,
					aliases: x.aliases,
					local_aliases: x.local_aliases,
					website_config: x.website_config.map(|wc_opt| {
						wc_opt.map(|wc| WebsiteConfig {
							index_document: wc.index_document,
							error_document: wc.error_document,
							redirect_all: None,
							routing_rules: vec![],
						})
					}),
					cors_config: x.cors_config,
					lifecycle_config: x.lifecycle_config,
					quotas: x.quotas,
					default_checksum_algos: vec![],
					hash_index_algos: vec![],
					compression_level: None,
					chunking_mode: ChunkingMode::Fixed,
				}),
			}
		}
	}
}

/// Fork format. Settings that must be possible to lower or disable are
/// last-writer-wins registers. The distinct version marker also makes binaries
/// that predate this format refuse the record instead of dropping settings.
mod v3 {
	use crate::permission::BucketKeyPerm;
	use crate::s3::object_table::ChecksumAlgorithm;
	use garage_util::crdt;
	use garage_util::data::Uuid;
	use serde::{Deserialize, Serialize};

	use super::v2;

	pub use v2::{
		BucketQuotas, ChunkingMode, CorsRule, LifecycleExpiration, LifecycleFilter, LifecycleRule,
		Redirect, RedirectAll, RedirectCondition, RoutingRule, WebsiteConfig,
	};

	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	pub struct Bucket {
		/// ID of the bucket
		pub id: Uuid,
		/// State, and configuration if not deleted, of the bucket
		pub state: crdt::Deletable<BucketParams>,
	}

	/// An ordered, duplicate-free list of algorithms
	#[derive(Default, PartialEq, Eq, PartialOrd, Ord, Clone, Debug, Serialize, Deserialize)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub struct AlgoList(pub Vec<ChecksumAlgorithm>);

	/// Zstd compression of the blocks of a bucket
	#[derive(
		Default, PartialEq, Eq, PartialOrd, Ord, Clone, Copy, Debug, Serialize, Deserialize,
	)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub enum CompressionSetting {
		/// Use the node's `compression_level`
		#[default]
		Global,
		/// Store blocks uncompressed
		Disabled,
		Level(i32),
	}

	/// Configuration for a bucket
	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub struct BucketParams {
		/// Bucket's creation date
		pub creation_date: u64,
		/// Map of key with access to the bucket, and what kind of access they give
		pub authorized_keys: crdt::Map<String, BucketKeyPerm>,

		/// Map of aliases that are or have been given to this bucket
		/// in the global namespace
		/// (not authoritative: this is just used as an indication to
		/// map back to aliases when doing `ListBuckets`)
		pub aliases: crdt::LwwMap<String, bool>,
		/// Map of aliases that are or have been given to this bucket
		/// in namespaces local to keys
		/// key = (access key id, alias name)
		pub local_aliases: crdt::LwwMap<(String, String), bool>,

		/// Whether this bucket is allowed for website access
		/// (under all of its global alias names),
		/// and if so, the website configuration XML document
		pub website_config: crdt::Lww<crdt::CancelingOption<WebsiteConfig>>,
		/// CORS rules
		pub cors_config: crdt::Lww<crdt::CancelingOption<Vec<CorsRule>>>,
		/// Lifecycle configuration
		pub lifecycle_config: crdt::Lww<crdt::CancelingOption<Vec<LifecycleRule>>>,
		/// Bucket quotas
		pub quotas: crdt::Lww<BucketQuotas>,
		/// Default checksum algorithms computed on ingest for objects in this bucket
		#[serde(default)]
		pub default_checksum_algos: crdt::Lww<AlgoList>,
		/// Checksum algorithms for which an unmaterialized secondary hash index is maintained
		#[serde(default)]
		pub hash_index_algos: crdt::Lww<AlgoList>,
		/// Overwriting an object with identical content does not send its
		/// blocks to the storage nodes again
		#[serde(default)]
		pub cas_dedup_overwrite: crdt::Lww<bool>,
		/// Per-bucket Zstd compression override
		#[serde(default)]
		pub compression: crdt::Lww<CompressionSetting>,
		/// Per-bucket chunking mode (Fixed vs `FastCDC`)
		#[serde(default)]
		pub chunking_mode: crdt::Lww<ChunkingMode>,
		/// How the blocks of new objects are stored. Existing versions keep
		/// the scheme they were written with (`docs/adr/ADR-003-erasure-coding.md`).
		#[serde(default)]
		pub storage_policy: crdt::Lww<StoragePolicy>,
	}

	/// How the blocks of a bucket are stored on the cluster
	#[derive(
		Default, PartialEq, Eq, PartialOrd, Ord, Clone, Copy, Debug, Serialize, Deserialize,
	)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub enum StoragePolicy {
		/// Every block in full on each replica, as always
		#[default]
		Replicated,
		/// Reed-Solomon: `data_shards + parity_shards` shards on distinct
		/// nodes; blocks under `min_block_size` stay replicated
		ErasureCoded {
			data_shards: u8,
			parity_shards: u8,
			min_block_size: u32,
		},
	}

	impl garage_util::migrate::Migrate for Bucket {
		const VERSION_MARKER: &'static [u8] = b"GwF1bkt";

		type Previous = v2::Bucket;

		fn migrate(old: v2::Bucket) -> Bucket {
			Bucket {
				id: old.id,
				state: old.state.map(|x| BucketParams {
					creation_date: x.creation_date,
					authorized_keys: x.authorized_keys,
					aliases: x.aliases,
					local_aliases: x.local_aliases,
					website_config: x.website_config,
					cors_config: x.cors_config,
					lifecycle_config: x.lifecycle_config,
					quotas: x.quotas,
					default_checksum_algos: crdt::Lww::raw(0, AlgoList(x.default_checksum_algos)),
					hash_index_algos: crdt::Lww::raw(0, AlgoList(x.hash_index_algos)),
					cas_dedup_overwrite: crdt::Lww::default(),
					// Timestamp 0: any later explicit change wins
					compression: crdt::Lww::raw(
						0,
						match x.compression_level {
							None => CompressionSetting::Global,
							Some(None) => CompressionSetting::Disabled,
							Some(Some(level)) => CompressionSetting::Level(level),
						},
					),
					chunking_mode: crdt::Lww::raw(0, x.chunking_mode),
					storage_policy: crdt::Lww::default(),
				}),
			}
		}
	}
}

pub use v3::*;

impl AutoCrdt for AlgoList {
	const WARN_IF_DIFFERENT: bool = true;
}

impl AlgoList {
	/// Deduplicate, preserving order
	pub fn new(algos: Vec<ChecksumAlgorithm>) -> Self {
		let mut list = Vec::new();
		for algo in algos {
			if !list.contains(&algo) {
				list.push(algo);
			}
		}
		Self(list)
	}
}

impl AutoCrdt for CompressionSetting {
	const WARN_IF_DIFFERENT: bool = true;
}

impl AutoCrdt for ChunkingMode {
	const WARN_IF_DIFFERENT: bool = true;
}

// Only ever merged inside `Lww`: the later setting wins, and the value order
// decides just between two settings made at the same millisecond
impl AutoCrdt for StoragePolicy {
	const WARN_IF_DIFFERENT: bool = true;
}

/// Bounds of the zstd compression levels accepted for a bucket
pub const MIN_COMPRESSION_LEVEL: i32 = -99;
pub const MAX_COMPRESSION_LEVEL: i32 = 22;

impl ChunkingMode {
	/// Bounds of the `FastCDC` chunk sizes
	pub const MIN_CHUNK_SIZE: usize = 1024;
	pub const MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024;

	/// Are the sizes usable? Every upload allocates `max_size` bytes
	pub fn is_valid(&self) -> bool {
		match self {
			Self::Fixed => true,
			Self::FastCdc {
				min_size,
				avg_size,
				max_size,
			} => {
				Self::MIN_CHUNK_SIZE <= *min_size
					&& min_size <= avg_size
					&& avg_size <= max_size
					&& *max_size <= Self::MAX_CHUNK_SIZE
			}
		}
	}

	/// The nearest usable sizes, for settings stored before they were validated
	pub fn clamped(&self) -> Self {
		match self {
			Self::Fixed => Self::Fixed,
			Self::FastCdc {
				min_size,
				avg_size,
				max_size,
			} => {
				let min_size = (*min_size).clamp(Self::MIN_CHUNK_SIZE, Self::MAX_CHUNK_SIZE);
				let avg_size = (*avg_size).clamp(min_size, Self::MAX_CHUNK_SIZE);
				let max_size = (*max_size).clamp(avg_size, Self::MAX_CHUNK_SIZE);
				Self::FastCdc {
					min_size,
					avg_size,
					max_size,
				}
			}
		}
	}
}

impl AutoCrdt for BucketQuotas {
	const WARN_IF_DIFFERENT: bool = true;
}

impl BucketParams {
	/// Create an empty `BucketParams` with no authorized keys and no website access
	fn new() -> Self {
		BucketParams {
			creation_date: now_msec(),
			authorized_keys: crdt::Map::new(),
			aliases: crdt::LwwMap::new(),
			local_aliases: crdt::LwwMap::new(),
			website_config: crdt::Lww::new(None.into()),
			cors_config: crdt::Lww::new(None.into()),
			lifecycle_config: crdt::Lww::new(None.into()),
			quotas: crdt::Lww::new(BucketQuotas::default()),
			default_checksum_algos: crdt::Lww::default(),
			hash_index_algos: crdt::Lww::default(),
			cas_dedup_overwrite: crdt::Lww::default(),
			compression: crdt::Lww::default(),
			chunking_mode: crdt::Lww::default(),
			storage_policy: crdt::Lww::default(),
		}
	}

	/// Default checksum algorithms of this bucket
	pub fn default_checksum_algos(&self) -> &[ChecksumAlgorithm] {
		&self.default_checksum_algos.get().0
	}

	/// Set default checksum algorithms (deduplicated, preserving order)
	pub fn set_default_checksum_algos(&mut self, algos: Vec<ChecksumAlgorithm>) {
		self.default_checksum_algos.update(AlgoList::new(algos));
	}

	/// Builder-style helper to set default checksum algorithms
	pub fn with_default_checksum_algos(mut self, algos: Vec<ChecksumAlgorithm>) -> Self {
		self.set_default_checksum_algos(algos);
		self
	}

	/// Algorithms for which this bucket keeps a hash index
	pub fn hash_index_algos(&self) -> &[ChecksumAlgorithm] {
		&self.hash_index_algos.get().0
	}

	/// Set hash index algorithms (deduplicated, preserving order)
	pub fn set_hash_index_algos(&mut self, algos: Vec<ChecksumAlgorithm>) {
		self.hash_index_algos.update(AlgoList::new(algos));
	}

	/// Builder-style helper to set hash index algorithms
	pub fn with_hash_index_algos(mut self, algos: Vec<ChecksumAlgorithm>) -> Self {
		self.set_hash_index_algos(algos);
		self
	}

	/// Compression override for the blocks written to this bucket: `None` for
	/// the node's setting, `Some(None)` for no compression
	pub fn compression_level(&self) -> Option<Option<i32>> {
		match self.compression.get() {
			CompressionSetting::Global => None,
			CompressionSetting::Disabled => Some(None),
			CompressionSetting::Level(level) => Some(Some(
				(*level).clamp(MIN_COMPRESSION_LEVEL, MAX_COMPRESSION_LEVEL),
			)),
		}
	}

	/// How objects written to this bucket are cut into blocks
	pub fn chunking_mode(&self) -> ChunkingMode {
		self.chunking_mode.get().clamped()
	}

	/// How the blocks of objects written to this bucket are stored
	pub fn storage_policy(&self) -> StoragePolicy {
		*self.storage_policy.get()
	}
}

impl Crdt for BucketParams {
	fn merge(&mut self, o: &Self) {
		self.creation_date = std::cmp::min(self.creation_date, o.creation_date);
		self.authorized_keys.merge(&o.authorized_keys);

		self.aliases.merge(&o.aliases);
		self.local_aliases.merge(&o.local_aliases);

		self.website_config.merge(&o.website_config);
		self.cors_config.merge(&o.cors_config);
		self.lifecycle_config.merge(&o.lifecycle_config);
		self.quotas.merge(&o.quotas);
		self.default_checksum_algos.merge(&o.default_checksum_algos);
		self.hash_index_algos.merge(&o.hash_index_algos);
		self.cas_dedup_overwrite.merge(&o.cas_dedup_overwrite);
		self.compression.merge(&o.compression);
		self.chunking_mode.merge(&o.chunking_mode);
		self.storage_policy.merge(&o.storage_policy);
	}
}

pub fn parse_lifecycle_date(date: &str) -> Result<chrono::NaiveDate, &'static str> {
	use chrono::prelude::*;

	if let Ok(datetime) = NaiveDateTime::parse_from_str(date, "%Y-%m-%dT%H:%M:%SZ") {
		if datetime.time() == NaiveTime::MIN {
			Ok(datetime.date())
		} else {
			Err("date must be at midnight")
		}
	} else {
		NaiveDate::parse_from_str(date, "%Y-%m-%d").map_err(|_| "date has invalid format")
	}
}

impl Default for Bucket {
	fn default() -> Self {
		Self::new()
	}
}

impl Default for BucketParams {
	fn default() -> Self {
		Self::new()
	}
}

impl Bucket {
	/// Initializes a new instance of the Bucket struct
	pub fn new() -> Self {
		Bucket {
			id: gen_uuid(),
			state: crdt::Deletable::present(BucketParams::new()),
		}
	}

	pub fn present(id: Uuid, params: BucketParams) -> Self {
		Bucket {
			id,
			state: crdt::Deletable::present(params),
		}
	}

	/// Returns true if this represents a deleted bucket
	pub fn is_deleted(&self) -> bool {
		self.state.is_deleted()
	}

	/// Returns an option representing the parameters (None if in deleted state)
	pub fn params(&self) -> Option<&BucketParams> {
		self.state.as_option()
	}

	/// Mutable version of `.params()`
	pub fn params_mut(&mut self) -> Option<&mut BucketParams> {
		self.state.as_option_mut()
	}

	/// Return the list of authorized keys, when each was updated, and the permission associated to
	/// the key
	pub fn authorized_keys(&self) -> &[(String, BucketKeyPerm)] {
		self.params()
			.map(|s| s.authorized_keys.items())
			.unwrap_or(&[])
	}

	pub fn aliases(&self) -> &[(String, u64, bool)] {
		self.params().map(|s| s.aliases.items()).unwrap_or(&[])
	}

	pub fn local_aliases(&self) -> &[((String, String), u64, bool)] {
		self.params()
			.map(|s| s.local_aliases.items())
			.unwrap_or(&[])
	}
}

impl Entry<EmptyKey, Uuid> for Bucket {
	fn partition_key(&self) -> &EmptyKey {
		&EmptyKey
	}
	fn sort_key(&self) -> &Uuid {
		&self.id
	}
}

impl Crdt for Bucket {
	fn merge(&mut self, other: &Self) {
		self.state.merge(&other.state);
	}
}

pub struct BucketTable;

impl TableSchema for BucketTable {
	const TABLE_NAME: &'static str = "bucket_v2";

	type P = EmptyKey;
	type S = Uuid;
	type E = Bucket;
	type Filter = DeletedFilter;

	fn matches_filter(entry: &Self::E, filter: &Self::Filter) -> bool {
		filter.apply(entry.is_deleted())
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use garage_util::encode::{nonversioned_decode, nonversioned_encode};
	use garage_util::migrate::Migrate;

	fn old_bucket(
		compression_level: Option<Option<i32>>,
		chunking_mode: ChunkingMode,
	) -> v2::Bucket {
		let params = BucketParams::default();
		v2::Bucket {
			id: gen_uuid(),
			state: crdt::Deletable::Present(v2::BucketParams {
				creation_date: params.creation_date,
				authorized_keys: params.authorized_keys,
				aliases: params.aliases,
				local_aliases: params.local_aliases,
				website_config: params.website_config,
				cors_config: params.cors_config,
				lifecycle_config: params.lifecycle_config,
				quotas: params.quotas,
				default_checksum_algos: vec![ChecksumAlgorithm::Sha256],
				hash_index_algos: vec![ChecksumAlgorithm::Blake3],
				compression_level,
				chunking_mode,
			}),
		}
	}

	#[test]
	fn bucket_default_checksum_algos_roundtrip_and_crdt_merge() {
		let mut b1 = Bucket::new();
		b1.params_mut()
			.unwrap()
			.set_default_checksum_algos(vec![ChecksumAlgorithm::Blake3]);
		b1.params_mut()
			.unwrap()
			.set_hash_index_algos(vec![ChecksumAlgorithm::Blake3]);

		let mut b2 = b1.clone();
		b2.params_mut()
			.unwrap()
			.set_default_checksum_algos(vec![ChecksumAlgorithm::Sha256, ChecksumAlgorithm::Blake3]);
		b2.params_mut()
			.unwrap()
			.set_hash_index_algos(vec![ChecksumAlgorithm::Sha256, ChecksumAlgorithm::Blake3]);

		b1.merge(&b2);
		assert_eq!(
			b1.params().unwrap().default_checksum_algos(),
			[ChecksumAlgorithm::Sha256, ChecksumAlgorithm::Blake3]
		);
		assert_eq!(
			b1.params().unwrap().hash_index_algos(),
			[ChecksumAlgorithm::Sha256, ChecksumAlgorithm::Blake3]
		);

		// Disabling wins over older replicas, in either merge order
		let mut b3 = b1.clone();
		b3.params_mut().unwrap().set_default_checksum_algos(vec![]);
		let mut ab = b1.clone();
		ab.merge(&b3);
		let mut ba = b3.clone();
		ba.merge(&b1);
		assert_eq!(ab, ba);
		assert!(ab.params().unwrap().default_checksum_algos().is_empty());

		let encoded = b1.encode().unwrap();
		let decoded = Bucket::decode(&encoded).unwrap();
		assert_eq!(decoded, b1);

		// Empty default_checksum_algos / hash_index_algos is skipped in serialization and defaults to empty on decode
		let b_empty = Bucket::new();
		let encoded_empty = b_empty.encode().unwrap();
		let decoded_empty = Bucket::decode(&encoded_empty).unwrap();
		assert!(decoded_empty
			.params()
			.unwrap()
			.default_checksum_algos()
			.is_empty());
		assert!(decoded_empty
			.params()
			.unwrap()
			.hash_index_algos()
			.is_empty());
	}

	#[test]
	fn test_bucket_params_msgpack_compat() {
		let custom = ChunkingMode::FastCdc {
			min_size: 8192,
			avg_size: 32768,
			max_size: 131072,
		};
		for (cl, cm) in [
			(None, ChunkingMode::Fixed),
			(Some(None), ChunkingMode::fast_cdc_default()),
			(Some(Some(3)), custom),
		] {
			// Persisted settings survive the migration
			let old = old_bucket(cl, cm.clone());
			let new = Bucket::decode(&old.encode().unwrap()).unwrap();
			let params = new.params().unwrap();
			assert_eq!(params.compression_level(), cl);
			assert_eq!(params.chunking_mode(), cm);
			assert_eq!(params.default_checksum_algos(), [ChecksumAlgorithm::Sha256]);
			assert_eq!(params.hash_index_algos(), [ChecksumAlgorithm::Blake3]);
			assert!(!*params.cas_dedup_overwrite.get());

			// ... and round-trip; older readers refuse the new format
			let bytes = new.encode().unwrap();
			assert_eq!(Bucket::decode(&bytes).unwrap(), new);
			assert!(v2::Bucket::decode(&bytes).is_none());
		}

		// Parameters without the new fields decode with defaults
		let legacy = BucketParams::default();
		let decoded: BucketParams =
			nonversioned_decode(&nonversioned_encode(&legacy).unwrap()).unwrap();
		assert_eq!(decoded.compression_level(), None);
		assert_eq!(decoded.chunking_mode(), ChunkingMode::Fixed);
	}

	#[test]
	fn a_later_setting_replaces_an_earlier_one_in_any_merge_order() {
		let mut high = Bucket::new();
		high.params_mut()
			.unwrap()
			.compression
			.update(CompressionSetting::Level(9));
		let mut low = high.clone();
		low.params_mut()
			.unwrap()
			.compression
			.update(CompressionSetting::Global);

		let mut ab = high.clone();
		ab.merge(&low);
		let mut ba = low.clone();
		ba.merge(&high);
		assert_eq!(ab, ba);
		assert_eq!(ab.params().unwrap().compression_level(), None);
	}

	#[test]
	fn the_storage_policy_is_replicated_by_default_and_merges_by_time() {
		// buckets which predate the field, and new ones, are replicated
		let legacy =
			Bucket::decode(&old_bucket(None, ChunkingMode::Fixed).encode().unwrap()).unwrap();
		assert_eq!(
			legacy.params().unwrap().storage_policy(),
			StoragePolicy::Replicated
		);
		assert_eq!(
			Bucket::new().params().unwrap().storage_policy(),
			StoragePolicy::Replicated
		);

		let rs = StoragePolicy::ErasureCoded {
			data_shards: 4,
			parity_shards: 2,
			min_block_size: 65_536,
		};
		let mut a = Bucket::new();
		a.params_mut().unwrap().storage_policy.update(rs);
		// a later update on another node, which one node never saw
		let mut b = a.clone();
		std::thread::sleep(std::time::Duration::from_millis(2));
		b.params_mut()
			.unwrap()
			.storage_policy
			.update(StoragePolicy::Replicated);

		let mut ab = a.clone();
		ab.merge(&b);
		let mut ba = b.clone();
		ba.merge(&a);
		assert_eq!(ab, ba);
		// the later setting wins, whatever the value order says
		assert_eq!(
			ab.params().unwrap().storage_policy(),
			StoragePolicy::Replicated
		);

		// and the policy survives storage
		let bytes = a.encode().unwrap();
		assert_eq!(Bucket::decode(&bytes).unwrap(), a);
		assert_eq!(a.params().unwrap().storage_policy(), rs);
	}

	#[test]
	fn stored_out_of_range_settings_are_clamped_at_use() {
		let new = Bucket::decode(
			&old_bucket(
				Some(Some(1000)),
				ChunkingMode::FastCdc {
					min_size: 0,
					avg_size: 1,
					max_size: usize::MAX,
				},
			)
			.encode()
			.unwrap(),
		)
		.unwrap();
		let params = new.params().unwrap();
		assert_eq!(
			params.compression_level(),
			Some(Some(MAX_COMPRESSION_LEVEL))
		);
		assert!(params.chunking_mode().is_valid());
	}
}
