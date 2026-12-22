//! Contains type and functions related to Garage configuration file
use std::convert::TryFrom;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{de, Deserialize};

use crate::error::Error;
use crate::socket_address::UnixOrTCPSocketAddress;

/// Metadata fsync durability level
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MetadataFsync {
	#[default]
	Off,
	Normal,
	Full,
}

impl<'de> Deserialize<'de> for MetadataFsync {
	fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
	where
		D: de::Deserializer<'de>,
	{
		struct MetadataFsyncVisitor;

		impl<'de> de::Visitor<'de> for MetadataFsyncVisitor {
			type Value = MetadataFsync;

			fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
				formatter.write_str("a boolean or one of \"off\", \"normal\", \"full\"")
			}

			fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
			where
				E: de::Error,
			{
				if v {
					Ok(MetadataFsync::Full)
				} else {
					Ok(MetadataFsync::Off)
				}
			}

			fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
			where
				E: de::Error,
			{
				match v {
					"off" => Ok(MetadataFsync::Off),
					"normal" => Ok(MetadataFsync::Normal),
					"full" => Ok(MetadataFsync::Full),
					other => Err(E::invalid_value(
						de::Unexpected::Str(other),
						&"one of \"off\", \"normal\", \"full\"",
					)),
				}
			}
		}

		deserializer.deserialize_any(MetadataFsyncVisitor)
	}
}

/// Represent the whole configuration
#[derive(Deserialize, Debug, Clone)]
pub struct Config {
	/// Path where to store metadata. Should be fast, but low volume
	pub metadata_dir: PathBuf,
	/// Path where to store data. Can be slower, but need higher volume
	pub data_dir: DataDirEnum,

	/// Metadata fsync mode (off by default; accepts bool or "off"/"normal"/"full")
	#[serde(default)]
	pub metadata_fsync: MetadataFsync,
	/// Whether to fsync after all data block writes (disabled by default)
	#[serde(default)]
	pub data_fsync: bool,

	/// Disable automatic scrubbing of the data directory
	#[serde(default)]
	pub disable_scrub: bool,

	/// Acknowledge a write to an erasure coded bucket when all but one of the
	/// parity shards are durable (a node is away), instead of refusing it
	/// (`docs/adr/ADR-003-erasure-coding.md`, section 5). The missing shards
	/// are rebuilt when the node returns. Off by default.
	#[serde(default)]
	pub ec_degraded_ack: bool,

	/// Use local timezone
	#[serde(default)]
	pub use_local_tz: bool,

	/// Optional directory where metadata snapshots will be store
	pub metadata_snapshots_dir: Option<PathBuf>,

	/// Automatic snapshot interval for metadata
	#[serde(default)]
	pub metadata_auto_snapshot_interval: Option<String>,

	/// Size of data blocks to save to disk
	#[serde(
		deserialize_with = "deserialize_capacity",
		default = "default_block_size"
	)]
	pub block_size: usize,

	/// Maximum number of parallel block writes per PUT request
	/// Higher values improve throughput but increase memory usage
	/// Default: 3, Recommended: 10-30 for `NVMe`, 3-10 for HDD
	#[serde(default = "default_block_max_concurrent_writes_per_request")]
	pub block_max_concurrent_writes_per_request: usize,
	/// Number of replicas. Can be any positive integer, but uneven numbers are more favorable.
	/// - 1 for single-node clusters, or to disable replication
	/// - 3 is the recommended and supported setting.
	#[serde(default)]
	pub replication_factor: Option<usize>,

	/// Consistency mode for all for requests through this node
	/// - Degraded -> Disable read quorum
	/// - Dangerous -> Disable read and write quorum
	#[serde(default = "default_consistency_mode")]
	pub consistency_mode: String,

	/// Legacy option
	pub replication_mode: Option<String>,

	/// Zstd compression level used on data blocks
	#[serde(
		deserialize_with = "deserialize_compression",
		default = "default_compression"
	)]
	pub compression_level: Option<i32>,

	/// Maximum amount of block data to buffer in RAM for sending to
	/// remote nodes when these nodes are on slower links
	#[serde(
		deserialize_with = "deserialize_capacity",
		default = "default_block_ram_buffer_max"
	)]
	pub block_ram_buffer_max: usize,

	/// Maximum number of concurrent reads of block files on disk
	#[serde(default = "default_block_max_concurrent_reads")]
	pub block_max_concurrent_reads: usize,

	/// Skip the permission check of secret files. Useful when
	/// POSIX ACLs (or more complex chmods) are used.
	#[serde(default)]
	pub allow_world_readable_secrets: bool,

	/// RPC secret key: 32 bytes hex encoded
	pub rpc_secret: Option<Secret<String>>,
	/// Optional file where RPC secret key is read from
	pub rpc_secret_file: Option<PathBuf>,
	/// Address to bind for RPC
	pub rpc_bind_addr: SocketAddr,
	/// Bind outgoing sockets to `rpc_bind_addr`'s IP address as well
	#[serde(default)]
	pub rpc_bind_outgoing: bool,
	/// Public IP address of this node
	pub rpc_public_addr: Option<String>,

	/// In case `rpc_public_addr` was not set, this can filter
	/// the addresses announced to other peers to a specific subnet.
	pub rpc_public_addr_subnet: Option<String>,

	/// Timeout for Netapp's ping messages
	pub rpc_ping_timeout_msec: Option<u64>,
	/// Timeout for Netapp RPC calls
	pub rpc_timeout_msec: Option<u64>,

	// -- Bootstrapping and discovery
	/// Bootstrap peers RPC address
	#[serde(default)]
	pub bootstrap_peers: Vec<String>,

	/// Configuration for automatic node discovery through Consul
	#[serde(default)]
	pub consul_discovery: Option<ConsulDiscoveryConfig>,
	/// Configuration for automatic node discovery through Kubernetes
	#[serde(default)]
	pub kubernetes_discovery: Option<KubernetesDiscoveryConfig>,

	// -- DB
	/// Database engine to use for metadata (options: sqlite, lmdb)
	#[serde(default = "default_db_engine")]
	pub db_engine: String,

	/// LMDB map size
	#[serde(deserialize_with = "deserialize_capacity", default)]
	pub lmdb_map_size: usize,

	/// Fjall block cache size
	#[serde(deserialize_with = "deserialize_capacity", default)]
	pub fjall_block_cache_size: usize,

	// -- APIs
	/// Configuration for S3 api
	pub s3_api: S3ApiConfig,

	/// Configuration for K2V api
	pub k2v_api: Option<K2VApiConfig>,

	/// Configuration for serving files as normal web server
	pub s3_web: Option<WebConfig>,

	/// Configuration for the admin API endpoint
	#[serde(default = "Default::default")]
	pub admin: AdminConfig,

	/// Configuration for single-node Write-Ahead Log (ACID WAL)
	#[serde(default)]
	pub wal: WalConfig,

	/// Allow punycode in bucket names
	#[serde(default)]
	pub allow_punycode: bool,
}

/// Configuration for the single-node Write-Ahead Log (`[wal]`)
#[derive(Deserialize, Debug, Clone)]
pub struct WalConfig {
	/// Enable single-node WAL durability extension (default: false)
	#[serde(default)]
	pub enabled: bool,
	/// Directory of the log (default: `wal` in the metadata directory)
	#[serde(default)]
	pub dir: Option<PathBuf>,
	/// Total size of the log beyond which writes are refused, which only happens
	/// if checkpoints stop progressing (default: 1 GiB)
	#[serde(
		deserialize_with = "deserialize_capacity",
		default = "default_wal_max_size"
	)]
	pub max_size: usize,
	/// Maximum block size (in bytes) stored inline in the WAL (default: 65536)
	#[serde(
		deserialize_with = "deserialize_capacity",
		default = "default_wal_inline_block_max"
	)]
	pub inline_block_max: usize,
	/// Target size of each WAL segment file before rotation (default: 64 MiB)
	#[serde(
		deserialize_with = "deserialize_capacity",
		default = "default_wal_segment_size"
	)]
	pub segment_size: usize,
	/// WAL bytes written since last checkpoint before triggering a checkpoint (default: 128 MiB)
	#[serde(
		deserialize_with = "deserialize_capacity",
		default = "default_wal_checkpoint_size"
	)]
	pub checkpoint_size: usize,
	/// Maximum interval in seconds between automatic WAL checkpoints (default: 60)
	#[serde(default = "default_wal_checkpoint_interval_secs")]
	pub checkpoint_interval_secs: u64,
	/// Maximum group-commit batching delay in milliseconds (default: 1)
	#[serde(default = "default_wal_group_commit_max_delay_ms")]
	pub group_commit_max_delay_ms: u64,
	/// Fsync mode used for the underlying metadata DB when WAL is enabled (default: normal)
	#[serde(default = "default_wal_underlying_db_sync")]
	pub underlying_db_sync: MetadataFsync,
}

impl Default for WalConfig {
	fn default() -> Self {
		Self {
			enabled: false,
			dir: None,
			max_size: default_wal_max_size(),
			inline_block_max: default_wal_inline_block_max(),
			segment_size: default_wal_segment_size(),
			checkpoint_size: default_wal_checkpoint_size(),
			checkpoint_interval_secs: default_wal_checkpoint_interval_secs(),
			group_commit_max_delay_ms: default_wal_group_commit_max_delay_ms(),
			underlying_db_sync: default_wal_underlying_db_sync(),
		}
	}
}

impl WalConfig {
	/// Where the log is kept
	pub fn dir(&self, metadata_dir: &std::path::Path) -> PathBuf {
		self.dir.clone().unwrap_or_else(|| metadata_dir.join("wal"))
	}

	/// Refuse settings under which the log cannot do its job
	pub fn validate(&self) -> Result<(), Error> {
		const KIB: usize = 1024;
		const MIB: usize = 1024 * KIB;
		if !self.enabled {
			return Ok(());
		}
		let check = |ok: bool, message: &str| {
			if ok {
				Ok(())
			} else {
				Err(Error::Message(format!(
					"Invalid configuration: {}",
					message
				)))
			}
		};
		check(
			self.inline_block_max <= 16 * MIB,
			"wal.inline_block_max must be at most 16 MiB",
		)?;
		check(
			(4 * KIB..=1024 * MIB).contains(&self.segment_size),
			"wal.segment_size must be between 4 KiB and 1 GiB",
		)?;
		check(
			self.checkpoint_size >= 1,
			"wal.checkpoint_size must not be zero",
		)?;
		check(
			self.checkpoint_interval_secs >= 1,
			"wal.checkpoint_interval_secs must not be zero",
		)?;
		check(
			self.group_commit_max_delay_ms <= 1000,
			"wal.group_commit_max_delay_ms must be at most 1000",
		)?;
		check(
			self.max_size / 2 >= self.segment_size && self.max_size >= self.checkpoint_size,
			"wal.max_size must be at least twice wal.segment_size and at least wal.checkpoint_size",
		)?;
		check(
			self.underlying_db_sync != MetadataFsync::Off,
			"wal.underlying_db_sync = \"off\" loses checkpointed data on power loss: \
			 use \"normal\" or \"full\"",
		)
	}
}

fn default_wal_max_size() -> usize {
	1024 * 1024 * 1024
}

fn default_wal_inline_block_max() -> usize {
	65536
}

fn default_wal_segment_size() -> usize {
	64 * 1024 * 1024
}

fn default_wal_checkpoint_size() -> usize {
	128 * 1024 * 1024
}

fn default_wal_checkpoint_interval_secs() -> u64 {
	60
}

fn default_wal_group_commit_max_delay_ms() -> u64 {
	1
}

fn default_wal_underlying_db_sync() -> MetadataFsync {
	MetadataFsync::Normal
}

/// Value for `data_dir`: either a single directory or a list of dirs with attributes
#[derive(Deserialize, Debug, Clone)]
#[serde(untagged)]
pub enum DataDirEnum {
	Single(PathBuf),
	Multiple(Vec<DataDir>),
}

#[derive(Deserialize, Debug, Clone)]
pub struct DataDir {
	/// Path to the data directory
	pub path: PathBuf,
	/// Capacity of the drive (required if `read_only` is false)
	#[serde(default)]
	pub capacity: Option<String>,
	/// Whether this is a legacy read-only path (capacity should be None)
	#[serde(default)]
	pub read_only: bool,
}

/// Configuration for S3 api
#[derive(Deserialize, Debug, Clone)]
pub struct S3ApiConfig {
	/// Address and port to bind for api serving
	pub api_bind_addr: Option<UnixOrTCPSocketAddress>,
	/// S3 region to use
	pub s3_region: String,
	/// Suffix to remove from domain name to find bucket. If None,
	/// vhost-style S3 request are disabled
	#[serde(default)]
	pub root_domain: Option<String>,

	/// Public endpoint to use in auto-generated client configurations
	#[serde(deserialize_with = "deserialize_public_endpoint", default)]
	pub public_endpoint: Option<http::Uri>,
	/// Whether the client configurations should use path-style instead of dns-style
	#[serde(default)]
	pub public_endpoint_path_style: Option<bool>,
	/// Accept `If-Match` / `If-None-Match` on writes although the cluster
	/// cannot make them atomic (replication factor above 1, or several nodes)
	#[serde(default)]
	pub allow_non_atomic_conditional_writes: bool,
}

/// Configuration for K2V api
#[derive(Deserialize, Debug, Clone)]
pub struct K2VApiConfig {
	/// Address and port to bind for api serving
	pub api_bind_addr: UnixOrTCPSocketAddress,

	/// Public endpoint to use in auto-generated client configurations
	#[serde(deserialize_with = "deserialize_public_endpoint", default)]
	pub public_endpoint: Option<http::Uri>,
}

/// Configuration for serving files as normal web server
#[derive(Deserialize, Debug, Clone)]
pub struct WebConfig {
	/// Address and port to bind for web serving
	pub bind_addr: UnixOrTCPSocketAddress,
	/// Suffix to remove from domain name to find bucket
	#[serde(default)]
	pub root_domain: Option<String>,
	/// Whether to add the requested domain to exported Prometheus metrics
	#[serde(default)]
	pub add_host_to_metrics: bool,
}

#[derive(Deserialize, Clone)]
#[serde(transparent)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
	pub fn new(secret: T) -> Self {
		Secret(secret)
	}

	pub fn extract_secret(&self) -> &T {
		&self.0
	}
}

impl<T: std::ops::Deref<Target = str>> Secret<T> {
	pub fn eq_ct(&self, other: &T) -> bool {
		use subtle::ConstantTimeEq;
		self.0
			.deref()
			.as_bytes()
			.ct_eq(other.deref().as_bytes())
			.into()
	}
}

impl<T> std::fmt::Debug for Secret<T> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("Secret").finish_non_exhaustive()
	}
}

/// Configuration for the admin and monitoring HTTP API
#[derive(Deserialize, Debug, Clone, Default)]
pub struct AdminConfig {
	/// Address and port to bind for admin API serving
	pub api_bind_addr: Option<UnixOrTCPSocketAddress>,

	/// Bearer token to use to scrape metrics
	pub metrics_token: Option<Secret<String>>,
	/// File to read metrics token from
	pub metrics_token_file: Option<PathBuf>,
	/// Whether to require an access token for accessing the metrics endpoint
	#[serde(default)]
	pub metrics_require_token: bool,

	/// Bearer token to use to access Admin API endpoints
	pub admin_token: Option<Secret<String>>,
	/// File to read admin token from
	pub admin_token_file: Option<PathBuf>,

	/// OTLP server to where to export traces
	pub trace_sink: Option<String>,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(rename_all = "lowercase")]
pub enum ConsulDiscoveryAPI {
	#[default]
	Catalog,
	Agent,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ConsulDiscoveryConfig {
	/// The consul api to use when registering: either `catalog` (the default) or `agent`
	#[serde(default)]
	pub api: ConsulDiscoveryAPI,
	/// Consul http or https address to connect to to discover more peers
	pub consul_http_addr: String,
	/// Consul service name to use
	pub service_name: String,
	/// CA TLS certificate to use when connecting to Consul
	pub ca_cert: Option<String>,
	/// Client TLS certificate to use when connecting to Consul
	pub client_cert: Option<String>,
	/// Client TLS key to use when connecting to Consul
	pub client_key: Option<String>,
	/// /// Token to use for connecting to consul
	pub token: Option<Secret<String>>,
	/// Skip TLS hostname verification
	#[serde(default)]
	pub tls_skip_verify: bool,
	/// Additional tags to add to the service
	#[serde(default)]
	pub tags: Vec<String>,
	/// Additional service metadata to add
	#[serde(default)]
	pub meta: Option<std::collections::HashMap<String, String>>,
	#[serde(default)]
	pub datacenters: Vec<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct KubernetesDiscoveryConfig {
	/// Kubernetes namespace the service discovery resources are be created in
	pub namespace: String,
	/// Service name to filter for in k8s custom resources
	pub service_name: String,
	/// Skip creation of the garagenodes CRD
	#[serde(default)]
	pub skip_crd: bool,
}

pub fn default_block_max_concurrent_writes_per_request() -> usize {
	3
}
/// Read and parse configuration
pub fn read_config(config_file: PathBuf) -> Result<Config, Error> {
	let config = std::fs::read_to_string(&config_file).map_err(|e| {
		format!(
			"Failed to read config file {}: {}",
			config_file.display(),
			e
		)
	})?;

	let mut config: Config = toml::from_str(&config)?;
	config.wal.validate()?;

	// when no root domain is configured, force path style
	if config.s3_api.root_domain.is_none() {
		if config.s3_api.public_endpoint_path_style == Some(false) {
			return Err(Error::Message(
				"`public_endpoint_path_style` is `false` but `root_domain` is not configured"
					.to_string(),
			));
		}

		config.s3_api.public_endpoint_path_style = Some(true);
	}

	// when using vhost-style, check that root_domain and public endpoint match
	if config.s3_api.public_endpoint_path_style == Some(false) {
		if let (Some(rd), Some(ep)) = (&config.s3_api.root_domain, &config.s3_api.public_endpoint) {
			if rd.trim_start_matches('.') != ep.authority().unwrap().host() {
				warn!("Values of `root_domain` and `public_endpoint` do not match in configuration file");
			}
		}
	}

	Ok(config)
}

fn default_db_engine() -> String {
	"lmdb".into()
}

fn default_block_size() -> usize {
	1048576
}
fn default_block_ram_buffer_max() -> usize {
	256 * 1024 * 1024
}
fn default_block_max_concurrent_reads() -> usize {
	16
}

fn default_consistency_mode() -> String {
	"consistent".into()
}

#[expect(clippy::unnecessary_wraps)]
fn default_compression() -> Option<i32> {
	Some(1)
}

fn deserialize_compression<'de, D>(deserializer: D) -> Result<Option<i32>, D::Error>
where
	D: de::Deserializer<'de>,
{
	struct OptionVisitor;

	impl<'de> serde::de::Visitor<'de> for OptionVisitor {
		type Value = Option<i32>;
		fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
			formatter.write_str("int or 'none'")
		}

		fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
		where
			E: de::Error,
		{
			if value.eq_ignore_ascii_case("none") {
				Ok(None)
			} else {
				Err(E::custom(format!(
					"Invalid compression level: '{}', should be a number, or 'none'",
					value
				)))
			}
		}

		fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
		where
			E: de::Error,
		{
			i32::try_from(v)
				.map(Some)
				.map_err(|_| E::custom("Compression level out of bound".to_owned()))
		}

		fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
		where
			E: de::Error,
		{
			i32::try_from(v)
				.map(Some)
				.map_err(|_| E::custom("Compression level out of bound".to_owned()))
		}
	}

	deserializer.deserialize_any(OptionVisitor)
}

fn deserialize_capacity<'de, D>(deserializer: D) -> Result<usize, D::Error>
where
	D: de::Deserializer<'de>,
{
	struct CapacityVisitor;

	impl<'de> serde::de::Visitor<'de> for CapacityVisitor {
		type Value = usize;
		fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
			formatter.write_str("int or '<capacity>'")
		}

		fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
		where
			E: de::Error,
		{
			value
				.parse::<bytesize::ByteSize>()
				.map(|x| x.as_u64())
				.map_err(|e| E::custom(format!("invalid capacity value: {}", e)))
				.and_then(|v| {
					usize::try_from(v)
						.map_err(|_| E::custom("capacity value out of bound".to_owned()))
				})
		}

		fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
		where
			E: de::Error,
		{
			usize::try_from(v).map_err(|_| E::custom("capacity value out of bound".to_owned()))
		}

		fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
		where
			E: de::Error,
		{
			usize::try_from(v).map_err(|_| E::custom("capacity value out of bound".to_owned()))
		}
	}

	deserializer.deserialize_any(CapacityVisitor)
}

fn deserialize_public_endpoint<'de, D>(deserializer: D) -> Result<Option<http::Uri>, D::Error>
where
	D: de::Deserializer<'de>,
{
	struct EndpointVisitor;

	impl<'de> serde::de::Visitor<'de> for EndpointVisitor {
		type Value = Option<http::Uri>;
		fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
			formatter.write_str("string or null")
		}

		fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
		where
			E: de::Error,
		{
			let uri = value
				.parse::<http::uri::Uri>()
				.map_err(|e| E::custom(format!("invalid url: {}", e)))?;
			if uri.authority().is_none() {
				return Err(E::custom(format!("endpoint url {} is incomplete", uri)));
			}
			Ok(Some(uri))
		}
	}

	deserializer.deserialize_any(EndpointVisitor)
}

#[cfg(test)]
mod tests {
	use crate::error::Error;
	use std::fs::File;
	use std::io::Write;

	#[test]
	fn test_rpc_secret() -> Result<(), Error> {
		let path2 = mktemp::Temp::new_file()?;
		let mut file2 = File::create(path2.as_path())?;
		writeln!(
			file2,
			r#"
			metadata_dir = "/tmp/garage/meta"
			data_dir = "/tmp/garage/data"
			replication_factor = 3
			rpc_bind_addr = "[::]:3901"
			rpc_secret = "foo"

			[s3_api]
			s3_region = "garage"
			api_bind_addr = "[::]:3900"
			"#
		)?;

		let config = super::read_config(path2.to_path_buf())?;
		assert_eq!("foo", config.rpc_secret.as_ref().unwrap().extract_secret());
		assert_eq!(config.metadata_fsync, super::MetadataFsync::Off);
		drop(path2);
		drop(file2);

		Ok(())
	}

	#[test]
	fn test_metadata_fsync_deserialize() -> Result<(), Error> {
		use super::MetadataFsync;

		let parse = |line: &str| -> Result<MetadataFsync, toml::de::Error> {
			#[derive(serde::Deserialize)]
			struct Wrap {
				#[serde(default)]
				metadata_fsync: MetadataFsync,
			}
			toml::from_str::<Wrap>(line).map(|w| w.metadata_fsync)
		};

		assert_eq!(parse("")?, MetadataFsync::Off);
		assert_eq!(parse("metadata_fsync = false")?, MetadataFsync::Off);
		assert_eq!(parse("metadata_fsync = true")?, MetadataFsync::Full);
		assert_eq!(parse("metadata_fsync = \"off\"")?, MetadataFsync::Off);
		assert_eq!(parse("metadata_fsync = \"normal\"")?, MetadataFsync::Normal);
		assert_eq!(parse("metadata_fsync = \"full\"")?, MetadataFsync::Full);
		assert!(parse("metadata_fsync = \"invalid\"").is_err());

		Ok(())
	}

	#[test]
	fn test_wal_config_defaults() {
		let cfg = super::WalConfig::default();
		assert!(!cfg.enabled);
		assert_eq!(cfg.inline_block_max, 65536);
		assert_eq!(cfg.segment_size, 64 * 1024 * 1024);
		assert_eq!(cfg.checkpoint_size, 128 * 1024 * 1024);
		assert_eq!(cfg.checkpoint_interval_secs, 60);
		assert_eq!(cfg.group_commit_max_delay_ms, 1);
		assert_eq!(cfg.underlying_db_sync, super::MetadataFsync::Normal);
		assert_eq!(cfg.max_size, 1024 * 1024 * 1024);
		assert_eq!(cfg.dir, None);
	}
}
