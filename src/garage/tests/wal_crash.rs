// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_sdk_s3::config::timeout::TimeoutConfig;
use aws_sdk_s3::config::{Credentials, Region};
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{CompletedMultipartUpload, CompletedPart};
use aws_sdk_s3::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::wal_common::{self, Node};

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
	fn drop(&mut self) {
		if let Some(mut c) = self.0.take() {
			let _ = c.kill();
			let _ = c.wait();
		}
	}
}

use super::wal_common::free_port;

fn garage_bin() -> &'static str {
	env!("CARGO_BIN_EXE_garage")
}

fn run_cli(config_path: &Path, args: &[&str]) -> String {
	let mut cmd = Command::new(garage_bin());
	cmd.arg("-c").arg(config_path).args(args);
	let out = wal_common::run_timeout(cmd, wal_common::CLI_TIMEOUT);
	assert!(
		out.status.success(),
		"garage CLI {:?} failed (status {:?}):\nstdout: {}\nstderr: {}",
		args,
		out.status,
		String::from_utf8_lossy(&out.stdout),
		String::from_utf8_lossy(&out.stderr)
	);
	String::from_utf8_lossy(&out.stdout).into_owned()
}

async fn wait_for_server(admin_port: u16, child: &mut Child) {
	let client = reqwest::Client::builder()
		.timeout(Duration::from_secs(2))
		.build()
		.unwrap();
	let url = format!("http://127.0.0.1:{}/health", admin_port);
	for _ in 0..150 {
		if let Some(status) = child.try_wait().unwrap() {
			panic!("garage server exited prematurely with status {:?}", status);
		}
		if let Ok(resp) = client.get(&url).send().await {
			let code = resp.status().as_u16();
			if code == 200 || code == 503 {
				return;
			}
		}
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
	panic!(
		"garage server did not become reachable on port {}",
		admin_port
	);
}

fn build_s3_client(s3_port: u16, key_id: &str, secret_key: &str) -> Client {
	let creds = Credentials::new(key_id, secret_key, None, None, "wal-crash-test");
	let cfg = aws_sdk_s3::Config::builder()
		.behavior_version_latest()
		.credentials_provider(creds)
		.region(Region::new("garage-wal-test"))
		.endpoint_url(format!("http://127.0.0.1:{}", s3_port))
		.timeout_config(
			TimeoutConfig::builder()
				.operation_timeout(Duration::from_secs(60))
				.build(),
		)
		.force_path_style(true)
		.build();
	Client::from_conf(cfg)
}

async fn collect_body(body: ByteStream) -> bytes::Bytes {
	tokio::time::timeout(Duration::from_secs(60), body.collect())
		.await
		.expect("timed out reading a response body")
		.expect("read response body")
		.into_bytes()
}

fn gen_payload(seed: u64, len: usize) -> Vec<u8> {
	let mut hasher = blake3::Hasher::new();
	hasher.update(&seed.to_le_bytes());
	hasher.update(&(len as u64).to_le_bytes());
	let mut reader = hasher.finalize_xof();
	let mut out = vec![0u8; len];
	reader.fill(&mut out);
	out
}

fn digest_pair(data: &[u8]) -> (String, String) {
	let sha = hex::encode(Sha256::digest(data));
	let b3 = hex::encode(blake3::hash(data).as_bytes());
	(sha, b3)
}

fn init_crypto() {
	if rustls::crypto::CryptoProvider::get_default().is_none() {
		let _ = rustls::crypto::ring::default_provider().install_default();
	}
}

fn setup_single_node_cluster(config_path: &Path, bucket_name: &str) -> (String, String) {
	let node_id_out = run_cli(config_path, &["node", "id", "-q"]);
	let node_id = node_id_out
		.trim()
		.split('@')
		.next()
		.expect("node id before @");
	run_cli(
		config_path,
		&["layout", "assign", "-z", "dc1", "-c", "1G", node_id],
	);
	run_cli(config_path, &["layout", "apply", "--version", "1"]);

	run_cli(config_path, &["bucket", "create", bucket_name]);
	let key_out = run_cli(config_path, &["key", "create", "wal-crash-key"]);
	let key_id = key_out
		.lines()
		.find_map(|l| l.strip_prefix("Key ID:").map(|s| s.trim().to_string()))
		.expect("Key ID in output");
	let secret_key = key_out
		.lines()
		.find_map(|l| l.strip_prefix("Secret key:").map(|s| s.trim().to_string()))
		.expect("Secret key in output");

	run_cli(
		config_path,
		&[
			"bucket",
			"allow",
			"--read",
			"--write",
			"--owner",
			bucket_name,
			"--key",
			&key_id,
		],
	);
	(key_id, secret_key)
}

fn write_config(
	config_path: &Path,
	meta_dir: &Path,
	data_dir: &Path,
	rpc_port: u16,
	s3_port: u16,
	admin_port: u16,
	extra: &str,
) {
	let rpc_secret = hex::encode([0x42u8; 32]);
	let config_toml = format!(
		r#"
metadata_dir = "{meta}"
data_dir = "{data}"
db_engine = "sqlite"
consistency_mode = "consistent"

rpc_bind_addr = "127.0.0.1:{rpc_port}"
rpc_public_addr = "127.0.0.1:{rpc_port}"
rpc_secret = "{rpc_secret}"
allow_world_readable_secrets = true

{extra}

[s3_api]
s3_region = "garage-wal-test"
api_bind_addr = "127.0.0.1:{s3_port}"

[admin]
api_bind_addr = "127.0.0.1:{admin_port}"
"#,
		meta = meta_dir.display(),
		data = data_dir.display(),
	);
	std::fs::write(config_path, config_toml).unwrap();
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op")]
enum LedgerEntry {
	PutStart {
		key: String,
		seed: u64,
		len: usize,
		sha256: String,
		blake3: String,
	},
	PutAck {
		key: String,
		seed: u64,
		len: usize,
		sha256: String,
		blake3: String,
	},
	DelStart {
		key: String,
	},
	DelAck {
		key: String,
	},
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExpectedVal {
	Absent,
	Present {
		seed: u64,
		len: usize,
		sha256: String,
		blake3: String,
	},
}

struct Ledger {
	file: Mutex<std::fs::File>,
	path: PathBuf,
}

impl Ledger {
	fn create(path: PathBuf) -> Self {
		let file = std::fs::OpenOptions::new()
			.create(true)
			.write(true)
			.truncate(true)
			.open(&path)
			.unwrap();
		Self {
			file: Mutex::new(file),
			path,
		}
	}

	fn append(&self, entry: &LedgerEntry) {
		let line = serde_json::to_string(entry).unwrap();
		let mut f = self.file.lock().unwrap();
		writeln!(f, "{}", line).unwrap();
		f.flush().unwrap();
	}

	fn replay(
		&self,
	) -> (
		BTreeMap<String, ExpectedVal>,
		HashMap<String, Vec<ExpectedVal>>,
	) {
		let f = std::fs::File::open(&self.path).unwrap();
		let reader = BufReader::new(f);
		let mut acked: BTreeMap<String, ExpectedVal> = BTreeMap::new();
		let mut inflight: HashMap<String, Vec<ExpectedVal>> = HashMap::new();

		for line in reader.lines() {
			let line = line.unwrap();
			if line.trim().is_empty() {
				continue;
			}
			let entry: LedgerEntry = serde_json::from_str(&line).unwrap();
			match entry {
				LedgerEntry::PutStart {
					key,
					seed,
					len,
					sha256,
					blake3,
				} => {
					inflight.entry(key).or_default().push(ExpectedVal::Present {
						seed,
						len,
						sha256,
						blake3,
					});
				}
				LedgerEntry::PutAck {
					key,
					seed,
					len,
					sha256,
					blake3,
				} => {
					let val = ExpectedVal::Present {
						seed,
						len,
						sha256,
						blake3,
					};
					acked.insert(key.clone(), val.clone());
					if let Some(list) = inflight.get_mut(&key) {
						if let Some(pos) = list.iter().position(|x| x == &val) {
							list.remove(pos);
						}
						if list.is_empty() {
							inflight.remove(&key);
						}
					}
				}
				LedgerEntry::DelStart { key } => {
					inflight.entry(key).or_default().push(ExpectedVal::Absent);
				}
				LedgerEntry::DelAck { key } => {
					acked.insert(key.clone(), ExpectedVal::Absent);
					if let Some(list) = inflight.get_mut(&key) {
						if let Some(pos) = list.iter().position(|x| x == &ExpectedVal::Absent) {
							list.remove(pos);
						}
						if list.is_empty() {
							inflight.remove(&key);
						}
					}
				}
			}
		}

		(acked, inflight)
	}
}

fn find_leaked_temp_files(root: &Path) -> Vec<PathBuf> {
	let mut leaked = Vec::new();
	if !root.exists() {
		return leaked;
	}
	let mut stack = vec![root.to_path_buf()];
	while let Some(dir) = stack.pop() {
		if let Ok(entries) = std::fs::read_dir(&dir) {
			for entry in entries.flatten() {
				let path = entry.path();
				if path.is_dir() {
					stack.push(path);
				} else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
					if name.contains(".stage.") || name.contains(".tmp") {
						leaked.push(path);
					}
				}
			}
		}
	}
	leaked
}

async fn put_multipart_object(client: &Client, bucket: &str, key: &str, data: &[u8]) {
	let create = client
		.create_multipart_upload()
		.bucket(bucket)
		.key(key)
		.send()
		.await
		.expect("create_multipart_upload");
	let upload_id = create.upload_id().expect("upload_id");

	let part_size = 5 * 1024 * 1024;
	let mut completed_parts = Vec::new();
	for (part_num, chunk) in (1..).zip(data.chunks(part_size)) {
		let resp = client
			.upload_part()
			.bucket(bucket)
			.key(key)
			.upload_id(upload_id)
			.part_number(part_num)
			.body(ByteStream::from(chunk.to_vec()))
			.send()
			.await
			.expect("upload_part");
		completed_parts.push(
			CompletedPart::builder()
				.part_number(part_num)
				.e_tag(resp.e_tag().unwrap_or_default())
				.build(),
		);
	}

	client
		.complete_multipart_upload()
		.bucket(bucket)
		.key(key)
		.upload_id(upload_id)
		.multipart_upload(
			CompletedMultipartUpload::builder()
				.set_parts(Some(completed_parts))
				.build(),
		)
		.send()
		.await
		.expect("complete_multipart_upload");
}

#[tokio::test]
async fn test_single_node_wal_sigkill_crash_recovery() {
	init_crypto();

	let tmp = mktemp::Temp::new_dir().unwrap();
	let meta_dir = tmp.as_path().join("meta");
	let data_dir = tmp.as_path().join("data");
	let config_path = tmp.as_path().join("garage.toml");

	let rpc_port = free_port();
	let s3_port = free_port();
	let admin_port = free_port();

	write_config(
		&config_path,
		&meta_dir,
		&data_dir,
		rpc_port,
		s3_port,
		admin_port,
		r#"
replication_factor = 1

[wal]
enabled = true
inline_block_max = 65536
segment_size = "16 MiB"
checkpoint_size = "128 MiB"
checkpoint_interval_secs = 3600
group_commit_max_delay_ms = 1
underlying_db_sync = "normal"
"#,
	);

	let child1 = Command::new(garage_bin())
		.arg("-c")
		.arg(&config_path)
		.arg("server")
		.stdout(Stdio::null())
		.stderr(Stdio::inherit())
		.spawn()
		.expect("failed to spawn garage server #1");
	let mut guard1 = ChildGuard(Some(child1));

	wait_for_server(admin_port, guard1.0.as_mut().unwrap()).await;

	let bucket_name = "wal-crash-bucket";
	let (key_id, secret_key) = setup_single_node_cluster(&config_path, bucket_name);

	let client1 = build_s3_client(s3_port, &key_id, &secret_key);
	let inline_data = gen_payload(1, 4096);
	let large_data = gen_payload(2, 128 * 1024);

	client1
		.put_object()
		.bucket(bucket_name)
		.key("inline.bin")
		.body(ByteStream::from(inline_data.clone()))
		.send()
		.await
		.expect("put inline.bin");

	client1
		.put_object()
		.bucket(bucket_name)
		.key("large.bin")
		.body(ByteStream::from(large_data.clone()))
		.send()
		.await
		.expect("put large.bin");

	if let Some(mut c) = guard1.0.take() {
		c.kill().expect("SIGKILL garage server #1");
		c.wait().expect("wait after SIGKILL");
	}

	let child2 = Command::new(garage_bin())
		.arg("-c")
		.arg(&config_path)
		.arg("server")
		.stdout(Stdio::null())
		.stderr(Stdio::inherit())
		.spawn()
		.expect("failed to spawn garage server #2");
	let mut guard2 = ChildGuard(Some(child2));

	wait_for_server(admin_port, guard2.0.as_mut().unwrap()).await;

	let client2 = build_s3_client(s3_port, &key_id, &secret_key);

	let got_inline = client2
		.get_object()
		.bucket(bucket_name)
		.key("inline.bin")
		.send()
		.await
		.expect("get inline.bin after crash")
		.body;
	let got_inline = collect_body(got_inline).await;
	assert_eq!(got_inline.as_ref(), inline_data.as_slice());

	let got_large = client2
		.get_object()
		.bucket(bucket_name)
		.key("large.bin")
		.send()
		.await
		.expect("get large.bin after crash")
		.body;
	let got_large = collect_body(got_large).await;
	assert_eq!(got_large.as_ref(), large_data.as_slice());

	drop(guard2);
}

#[tokio::test]
async fn test_wal_10_cycle_sigkill_storm_with_corpus_and_ledger() {
	init_crypto();

	let tmp = mktemp::Temp::new_dir().unwrap();
	let meta_dir = tmp.as_path().join("meta");
	let data_dir = tmp.as_path().join("data");
	let config_path = tmp.as_path().join("garage.toml");
	let ledger_path = tmp.as_path().join("ledger.jsonl");

	let rpc_port = free_port();
	let s3_port = free_port();
	let admin_port = free_port();

	write_config(
		&config_path,
		&meta_dir,
		&data_dir,
		rpc_port,
		s3_port,
		admin_port,
		r#"
replication_factor = 1

[wal]
enabled = true
inline_block_max = 65536
segment_size = "1 MiB"
checkpoint_size = "2 MiB"
checkpoint_interval_secs = 2
group_commit_max_delay_ms = 1
underlying_db_sync = "normal"
"#,
	);

	let ledger = Arc::new(Ledger::create(ledger_path));
	let bucket_name = "wal-storm-bucket";

	// Boot initial server, configure layout/bucket/key, and upload deterministic corpus
	let child0 = Command::new(garage_bin())
		.arg("-c")
		.arg(&config_path)
		.arg("server")
		.stdout(Stdio::null())
		.stderr(Stdio::inherit())
		.spawn()
		.expect("spawn initial server");
	let mut guard = ChildGuard(Some(child0));
	wait_for_server(admin_port, guard.0.as_mut().unwrap()).await;

	let (key_id, secret_key) = setup_single_node_cluster(&config_path, bucket_name);
	let client = build_s3_client(s3_port, &key_id, &secret_key);

	let corpus_sizes: &[usize] = &[
		0,
		512,
		3071,
		3072,
		16 * 1024,
		64 * 1024,
		256 * 1024,
		2 * 1024 * 1024,
	];
	let seed_counter = Arc::new(AtomicU64::new(100));

	for &sz in corpus_sizes {
		let seed = seed_counter.fetch_add(1, Ordering::Relaxed);
		let payload = gen_payload(seed, sz);
		let (sha256, blake3) = digest_pair(&payload);
		let key = format!("corpus-{}", sz);
		ledger.append(&LedgerEntry::PutStart {
			key: key.clone(),
			seed,
			len: sz,
			sha256: sha256.clone(),
			blake3: blake3.clone(),
		});
		client
			.put_object()
			.bucket(bucket_name)
			.key(&key)
			.body(ByteStream::from(payload))
			.send()
			.await
			.expect("corpus put");
		ledger.append(&LedgerEntry::PutAck {
			key,
			seed,
			len: sz,
			sha256,
			blake3,
		});
	}

	// Multipart 6 MiB object
	{
		let seed = seed_counter.fetch_add(1, Ordering::Relaxed);
		let sz = 6 * 1024 * 1024;
		let payload = gen_payload(seed, sz);
		let (sha256, blake3) = digest_pair(&payload);
		let key = "corpus-mpu-6m".to_string();
		ledger.append(&LedgerEntry::PutStart {
			key: key.clone(),
			seed,
			len: sz,
			sha256: sha256.clone(),
			blake3: blake3.clone(),
		});
		put_multipart_object(&client, bucket_name, &key, &payload).await;
		ledger.append(&LedgerEntry::PutAck {
			key,
			seed,
			len: sz,
			sha256,
			blake3,
		});
	}

	let worker_sizes: &[usize] = &[0, 512, 3071, 3072, 16 * 1024, 64 * 1024, 192 * 1024];

	for cycle in 0..10u64 {
		let stop_flag = Arc::new(AtomicBool::new(false));
		let mut handles = Vec::new();
		let client_arc = Arc::new(build_s3_client(s3_port, &key_id, &secret_key));
		let acks = Arc::new(AtomicU64::new(0));

		for w in 0..8u64 {
			let c = client_arc.clone();
			let l = ledger.clone();
			let sc = seed_counter.clone();
			let stop = stop_flag.clone();
			let acks = acks.clone();
			handles.push(tokio::spawn(async move {
				let mut iter = 0u64;
				while !stop.load(Ordering::Relaxed) {
					// Each worker has its own keys: the outcome of a key is
					// then determined by the order of its requests
					let key = format!("storm-w{}-k{}", w, iter % 5);
					if iter % 7 == 6 {
						l.append(&LedgerEntry::DelStart { key: key.clone() });
						let res = c.delete_object().bucket(bucket_name).key(&key).send().await;
						if res.is_ok() {
							l.append(&LedgerEntry::DelAck { key });
							acks.fetch_add(1, Ordering::SeqCst);
						} else {
							break;
						}
					} else {
						let sz = worker_sizes[((cycle + w + iter) as usize) % worker_sizes.len()];
						let seed = sc.fetch_add(1, Ordering::Relaxed);
						let payload = gen_payload(seed, sz);
						let (sha256, blake3) = digest_pair(&payload);
						l.append(&LedgerEntry::PutStart {
							key: key.clone(),
							seed,
							len: sz,
							sha256: sha256.clone(),
							blake3: blake3.clone(),
						});
						let res = c
							.put_object()
							.bucket(bucket_name)
							.key(&key)
							.body(ByteStream::from(payload))
							.send()
							.await;
						if res.is_ok() {
							l.append(&LedgerEntry::PutAck {
								key,
								seed,
								len: sz,
								sha256,
								blake3,
							});
							acks.fetch_add(1, Ordering::SeqCst);
						} else {
							break;
						}
					}
					iter += 1;
				}
			}));
		}

		// Let 8 concurrent workers hammer the server, then SIGKILL mid-flight,
		// at a different number of acknowledged requests in each cycle
		let target = 8 + cycle * 3;
		wal_common::wait_until("acknowledged requests", || {
			acks.load(Ordering::SeqCst) >= target
		})
		.await;
		stop_flag.store(true, Ordering::Relaxed);
		if let Some(mut c) = guard.0.take() {
			c.kill().expect("SIGKILL during storm");
			c.wait().expect("wait after SIGKILL");
		}
		for h in handles {
			let _ = h.await;
		}

		// Restart server (triggers WAL recovery)
		let child_next = Command::new(garage_bin())
			.arg("-c")
			.arg(&config_path)
			.arg("server")
			.stdout(Stdio::null())
			.stderr(Stdio::inherit())
			.spawn()
			.expect("restart garage server after SIGKILL");
		guard = ChildGuard(Some(child_next));
		wait_for_server(admin_port, guard.0.as_mut().unwrap()).await;

		// Verify 0 leaked .stage.* or .tmp* files
		let leaked_data = find_leaked_temp_files(&data_dir);
		assert!(
			leaked_data.is_empty(),
			"cycle {}: leaked temp/stage files in data_dir: {:?}",
			cycle,
			leaked_data
		);
		let leaked_wal = find_leaked_temp_files(&meta_dir.join("wal"));
		assert!(
			leaked_wal.is_empty(),
			"cycle {}: leaked temp/stage files in meta/wal: {:?}",
			cycle,
			leaked_wal
		);

		// Verify all ledger expectations against recovered S3 state
		let verify_client = build_s3_client(s3_port, &key_id, &secret_key);
		let (acked, inflight) = ledger.replay();

		let mut keys_to_check: BTreeMap<String, (ExpectedVal, Vec<ExpectedVal>)> = BTreeMap::new();
		for (k, v) in acked {
			keys_to_check.insert(k, (v, Vec::new()));
		}
		for (k, cand) in inflight {
			keys_to_check
				.entry(k)
				.or_insert((ExpectedVal::Absent, Vec::new()))
				.1 = cand;
		}

		for (key, (prev_acked, candidates)) in keys_to_check {
			let resp = verify_client
				.get_object()
				.bucket(bucket_name)
				.key(&key)
				.send()
				.await;

			let actual = match resp {
				Ok(out) => {
					let bytes = collect_body(out.body).await;
					let (sha, b3) = digest_pair(&bytes);
					Some((bytes, sha, b3))
				}
				Err(_) => None,
			};

			if candidates.is_empty() {
				match prev_acked {
					ExpectedVal::Absent => {
						assert!(
							actual.is_none(),
							"cycle {}: acked-deleted key `{}` unexpectedly present",
							cycle,
							key
						);
					}
					ExpectedVal::Present {
						seed,
						len,
						sha256,
						blake3,
					} => {
						let (bytes, actual_sha, actual_b3) = actual.unwrap_or_else(|| {
							panic!("cycle {}: acked key `{}` LOST after SIGKILL!", cycle, key)
						});
						assert_eq!(
							bytes.len(),
							len,
							"cycle {}: key `{}` length mismatch",
							cycle,
							key
						);
						assert_eq!(
							actual_sha, sha256,
							"cycle {}: key `{}` sha256 mismatch",
							cycle, key
						);
						assert_eq!(
							actual_b3, blake3,
							"cycle {}: key `{}` blake3 mismatch",
							cycle, key
						);
						assert_eq!(
							bytes.as_ref(),
							gen_payload(seed, len).as_slice(),
							"cycle {}: key `{}` byte-for-byte mismatch",
							cycle,
							key
						);
					}
				}
			} else {
				// Atomic in-flight: must match either prev_acked OR one of the in-flight candidates
				let mut all_valid = vec![prev_acked];
				all_valid.extend(candidates);

				let matched = all_valid.iter().find(|cand| match (cand, &actual) {
					(ExpectedVal::Absent, None) => true,
					(
						ExpectedVal::Present {
							seed,
							len,
							sha256,
							blake3,
						},
						Some((bytes, a_sha, a_b3)),
					) => {
						bytes.len() == *len
							&& a_sha == sha256
							&& a_b3 == blake3
							&& bytes.as_ref() == gen_payload(*seed, *len).as_slice()
					}
					_ => false,
				});

				let chosen = matched.unwrap_or_else(|| {
					panic!(
						"cycle {}: in-flight key `{}` is CORRUPT or torn! actual={:?}, valid={:?}",
						cycle,
						key,
						actual.as_ref().map(|(b, s, b3)| (b.len(), s, b3)),
						all_valid
					)
				});

				// Record resolved outcome in ledger so next cycle has exact ground truth
				match chosen {
					ExpectedVal::Absent => ledger.append(&LedgerEntry::DelAck { key }),
					ExpectedVal::Present {
						seed,
						len,
						sha256,
						blake3,
					} => ledger.append(&LedgerEntry::PutAck {
						key,
						seed: *seed,
						len: *len,
						sha256: sha256.clone(),
						blake3: blake3.clone(),
					}),
				}
			}
		}
	}

	// Wait for periodic checkpoint (checkpoint_interval_secs = 2) and verify bounded WAL segments
	let wal_dir = meta_dir.join("wal");
	let seg_count = || {
		std::fs::read_dir(&wal_dir)
			.unwrap()
			.filter_map(|e| e.ok())
			.filter(|e| {
				e.file_name()
					.to_str()
					.map(|s| s.starts_with("wal-") && s.ends_with(".log"))
					.unwrap_or(false)
			})
			.count()
	};
	wal_common::wait_until("at most 2 WAL segments after a checkpoint", || {
		seg_count() <= 2
	})
	.await;
}

#[tokio::test]
async fn test_1638_empty_meta_refusal() {
	init_crypto();

	let tmp = mktemp::Temp::new_dir().unwrap();
	let meta_dir = tmp.as_path().join("meta");
	let data_dir = tmp.as_path().join("data");
	let config_path = tmp.as_path().join("garage.toml");

	let rpc_port = free_port();
	let s3_port = free_port();
	let admin_port = free_port();

	write_config(
		&config_path,
		&meta_dir,
		&data_dir,
		rpc_port,
		s3_port,
		admin_port,
		r#"
replication_factor = 1
metadata_fsync = "full"
data_fsync = true
"#,
	);

	let child = Command::new(garage_bin())
		.arg("-c")
		.arg(&config_path)
		.arg("server")
		.stdout(Stdio::null())
		.stderr(Stdio::null())
		.spawn()
		.expect("spawn server");
	let mut guard = ChildGuard(Some(child));
	wait_for_server(admin_port, guard.0.as_mut().unwrap()).await;

	let bucket_name = "guard-1638-bucket";
	let (key_id, secret_key) = setup_single_node_cluster(&config_path, bucket_name);
	let client = build_s3_client(s3_port, &key_id, &secret_key);
	client
		.put_object()
		.bucket(bucket_name)
		.key("obj")
		.body(ByteStream::from(vec![0x11u8; 4096]))
		.send()
		.await
		.expect("put obj");

	// Stop server and wipe metadata DB while keeping data_dir (garage-marker + block files)
	if let Some(mut c) = guard.0.take() {
		let _ = c.kill();
		let _ = c.wait();
	}
	for entry in std::fs::read_dir(&meta_dir).unwrap().flatten() {
		let name = entry.file_name().to_string_lossy().into_owned();
		if name.starts_with("db.sqlite") {
			std::fs::remove_file(entry.path()).unwrap();
		}
	}

	let mut cmd = Command::new(garage_bin());
	cmd.arg("-c").arg(&config_path).arg("server");
	let out = wal_common::run_timeout(cmd, Duration::from_secs(20));
	assert!(
		!out.status.success(),
		"expected #1638 guard to refuse startup with empty metadata and existing blocks"
	);
	let stderr = String::from_utf8_lossy(&out.stderr);
	assert!(
		stderr.contains("Refusing single-node startup"),
		"unexpected stderr for #1638 guard: {}",
		stderr
	);
}

#[test]
fn test_rf3_wal_enabled_fail_closed() {
	let tmp = mktemp::Temp::new_dir().unwrap();
	let meta_dir = tmp.as_path().join("meta");
	let data_dir = tmp.as_path().join("data");
	let config_path = tmp.as_path().join("garage.toml");

	write_config(
		&config_path,
		&meta_dir,
		&data_dir,
		free_port(),
		free_port(),
		free_port(),
		r#"
replication_factor = 3

[wal]
enabled = true
"#,
	);

	let mut cmd = Command::new(garage_bin());
	cmd.arg("-c").arg(&config_path).arg("server");
	let out = wal_common::run_timeout(cmd, Duration::from_secs(20));
	assert!(
		!out.status.success(),
		"expected RF=3 + WAL enabled to fail closed"
	);
	let stderr = String::from_utf8_lossy(&out.stderr);
	assert!(
		stderr.contains("replication_factor = 1"),
		"expected clear replication_factor = 1 error, got: {}",
		stderr
	);
}

#[tokio::test]
async fn test_phase1_strict_durability_sigkill() {
	init_crypto();

	let tmp = mktemp::Temp::new_dir().unwrap();
	let meta_dir = tmp.as_path().join("meta");
	let data_dir = tmp.as_path().join("data");
	let config_path = tmp.as_path().join("garage.toml");

	let rpc_port = free_port();
	let s3_port = free_port();
	let admin_port = free_port();

	write_config(
		&config_path,
		&meta_dir,
		&data_dir,
		rpc_port,
		s3_port,
		admin_port,
		r#"
replication_factor = 1
metadata_fsync = "full"
data_fsync = true

[wal]
enabled = false
"#,
	);

	let child1 = Command::new(garage_bin())
		.arg("-c")
		.arg(&config_path)
		.arg("server")
		.stdout(Stdio::null())
		.stderr(Stdio::inherit())
		.spawn()
		.expect("spawn phase1 server #1");
	let mut guard1 = ChildGuard(Some(child1));
	wait_for_server(admin_port, guard1.0.as_mut().unwrap()).await;

	let bucket_name = "phase1-strict-bucket";
	let (key_id, secret_key) = setup_single_node_cluster(&config_path, bucket_name);
	let client1 = build_s3_client(s3_port, &key_id, &secret_key);

	let small = gen_payload(501, 4096);
	let large = gen_payload(502, 128 * 1024);
	let (small_sha, small_b3) = digest_pair(&small);
	let (large_sha, large_b3) = digest_pair(&large);

	client1
		.put_object()
		.bucket(bucket_name)
		.key("small.bin")
		.body(ByteStream::from(small.clone()))
		.send()
		.await
		.expect("put small.bin");
	client1
		.put_object()
		.bucket(bucket_name)
		.key("large.bin")
		.body(ByteStream::from(large.clone()))
		.send()
		.await
		.expect("put large.bin");

	if let Some(mut c) = guard1.0.take() {
		c.kill().expect("SIGKILL phase1 server");
		c.wait().expect("wait after SIGKILL");
	}

	let child2 = Command::new(garage_bin())
		.arg("-c")
		.arg(&config_path)
		.arg("server")
		.stdout(Stdio::null())
		.stderr(Stdio::inherit())
		.spawn()
		.expect("spawn phase1 server #2");
	let mut guard2 = ChildGuard(Some(child2));
	wait_for_server(admin_port, guard2.0.as_mut().unwrap()).await;

	let client2 = build_s3_client(s3_port, &key_id, &secret_key);
	let got_small = client2
		.get_object()
		.bucket(bucket_name)
		.key("small.bin")
		.send()
		.await
		.expect("get small.bin")
		.body;
	let got_small = collect_body(got_small).await;
	assert_eq!(digest_pair(&got_small), (small_sha, small_b3));

	let got_large = client2
		.get_object()
		.bucket(bucket_name)
		.key("large.bin")
		.send()
		.await
		.expect("get large.bin")
		.body;
	let got_large = collect_body(got_large).await;
	assert_eq!(digest_pair(&got_large), (large_sha, large_b3));

	drop(guard2);
}

/// Completed system calls of an strace `-f` log, in completion order (writes to
/// sockets: in submission order)
fn strace_calls(log: &str) -> Vec<String> {
	let mut pending: HashMap<&str, String> = HashMap::new();
	let mut out = Vec::new();
	for line in log.lines() {
		let Some((pid, rest)) = line.split_once(char::is_whitespace) else {
			continue;
		};
		let rest = rest.trim_start();
		if let Some(head) = rest.strip_suffix("<unfinished ...>") {
			if head.contains("<TCP:") {
				out.push(head.to_string());
			} else {
				pending.insert(pid, head.to_string());
			}
		} else if rest.starts_with("<... ") {
			if let Some(head) = pending.remove(pid) {
				let tail = rest.split_once("resumed>").map(|x| x.1).unwrap_or("");
				out.push(format!("{}{}", head.trim_end(), tail));
			}
		} else {
			out.push(rest.to_string());
		}
	}
	out
}

/// H10 and commit ordering: what must be on disk before a PUT is acknowledged.
///
/// Requires `strace`. The only way to skip it is to say so explicitly with
/// `GARAGE_SKIP_STRACE_TEST=1`.
#[tokio::test]
async fn test_strace_fsync_ordering() {
	if std::env::var_os("GARAGE_SKIP_STRACE_TEST").is_some() {
		eprintln!("test_strace_fsync_ordering SKIPPED by GARAGE_SKIP_STRACE_TEST");
		return;
	}
	let mut probe = Command::new("strace");
	probe.arg("-V");
	assert!(
		Command::new("strace").arg("-V").output().is_ok(),
		"strace is required for this test"
	);
	drop(probe);

	let mut node = Node::new(
		"metadata_fsync = true\ndata_fsync = true\n\n[wal]\nenabled = true\ncheckpoint_interval_secs = 3600\n",
	);
	let trace_path = node.path("strace.log");
	let server_cmd = node.command(&["server"]);
	let mut strace = Command::new("strace");
	strace
		.args(["-f", "-yy", "-s", "32", "-e"])
		.arg("trace=fsync,fdatasync,rename,renameat,renameat2,write,writev,sendto,sendmsg")
		.arg("-o")
		.arg(&trace_path)
		.arg(server_cmd.get_program())
		.args(server_cmd.get_args());
	let mut server = node.start_command(strace).await;
	node.setup();

	node.put("staged", &gen_payload(702, 128 * 1024)).await;
	let inline = gen_payload(701, 8192);
	node.put("inline", &inline).await;

	// strace forwards the signal to the server and exits once it has finished
	// its trace
	server.kill_tracee().await;

	let calls = strace_calls(&std::fs::read_to_string(&trace_path).unwrap());
	let acks: Vec<usize> = calls
		.iter()
		.enumerate()
		.filter(|(_, c)| c.contains("<TCP:") && c.contains("\"HTTP/1.1 200"))
		.filter(|(_, c)| c.contains(&format!(":{}->", node.s3_port())))
		.map(|(i, _)| i)
		.collect();
	assert_eq!(acks.len(), 2, "expected the two PUT responses");

	let find = |from: usize, to: usize, what: &str, pred: &dyn Fn(&str) -> bool| -> usize {
		(from..to)
			.find(|&i| pred(&calls[i]))
			.unwrap_or_else(|| panic!("no {} between calls {} and {}", what, from, to))
	};
	let is_sync = |c: &str, suffix: &str| {
		(c.starts_with("fsync(") || c.starts_with("fdatasync("))
			&& c.contains(&format!("{}>)", suffix))
	};
	let wal_sync = |c: &str| c.starts_with("fdatasync(") && c.contains("/wal/wal-");

	// ---- staged block ----
	let ack = acks[0];
	let rename = find(0, ack, "rename of the staged block", &|c| {
		c.starts_with("rename") && c.contains(".stage.")
	});
	let stage = calls[rename].split('"').nth(1).unwrap().to_string();
	let target = PathBuf::from(calls[rename].split('"').nth(3).unwrap());
	let file_sync = find(0, rename, "fsync of the staged file", &|c| {
		is_sync(c, &stage)
	});
	let logged = find(file_sync, rename, "WAL fdatasync before the rename", &|c| {
		wal_sync(c)
	});
	assert!(logged < rename);
	let leaf = target.parent().unwrap();
	let prefix = leaf.parent().unwrap();
	find(rename, ack, "fsync of the block directory", &|c| {
		is_sync(c, leaf.to_str().unwrap())
	});
	// every level which the PUT created must be durable before the reply
	for dir in [prefix, node.data.as_path()] {
		find(0, ack, &format!("fsync of {}", dir.display()), &|c| {
			is_sync(c, dir.to_str().unwrap())
		});
	}
	// the metadata transaction is logged after the block and before the reply
	find(rename, ack, "WAL fdatasync of the metadata", &|c| {
		wal_sync(c)
	});

	// the log directory itself is durable
	find(0, ack, "fsync of the metadata directory", &|c| {
		is_sync(c, node.meta.to_str().unwrap())
	});

	// ---- inline block ----
	find(
		ack,
		acks[1],
		"WAL fdatasync before the inline reply",
		&|c| wal_sync(c),
	);
}
