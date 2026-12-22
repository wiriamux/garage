// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::HashMap;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use http::{Method, StatusCode};
use http_body_util::BodyExt;
use serde_json::json;
use tokio::sync::Mutex;

use crate::common::cluster::TestCluster;
use crate::common::custom_requester::CustomRequester;
use crate::common::garage::Key;
use crate::common::verifiable_load::{
	compute_ground_truth, generate_payload, GroundTruthDigest, LedgerWriter, PayloadPattern,
};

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

/// Where the server's stderr goes, so that a failure can be explained
fn server_log(config_path: &Path) -> Stdio {
	std::fs::OpenOptions::new()
		.create(true)
		.append(true)
		.open(config_path.with_extension("stderr.log"))
		.unwrap()
		.into()
}

fn log_tail(config_path: &Path) -> String {
	let log = std::fs::read_to_string(config_path.with_extension("stderr.log")).unwrap_or_default();
	let lines: Vec<&str> = log.lines().collect();
	format!(
		"\n--- server stderr ---\n{}",
		lines[lines.len().saturating_sub(20)..].join("\n")
	)
}

fn garage_bin() -> &'static str {
	env!("CARGO_BIN_EXE_garage")
}

fn run_cli(config_path: &Path, args: &[&str]) -> String {
	let out = Command::new(garage_bin())
		.arg("-c")
		.arg(config_path)
		.args(args)
		.output()
		.expect("failed to run garage CLI");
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

async fn wait_for_server(admin_port: u16, child: &mut Child, config_path: &Path) {
	let client = reqwest::Client::new();
	let url = format!("http://127.0.0.1:{}/health", admin_port);
	// A restart replays the log, which takes a while on a loaded machine
	for _ in 0..600 {
		if let Some(status) = child.try_wait().unwrap() {
			panic!(
				"garage server exited prematurely with status {:?}{}",
				status,
				log_tail(config_path)
			);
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
		"garage server did not become reachable on port {}{}",
		admin_port,
		log_tail(config_path)
	);
}

async fn send_req(
	r: &CustomRequester,
	method: Method,
	bucket: &str,
	key_path: &str,
	query: Vec<(&str, String)>,
	headers: Vec<(&str, String)>,
	body: Vec<u8>,
) -> Result<(StatusCode, Vec<u8>), String> {
	let mut b = r.builder(bucket.to_string());
	b.method(method);
	b.path(key_path.to_string());
	for (k, v) in query {
		b.query_param(k.to_string(), if v.is_empty() { None } else { Some(v) });
	}
	for (k, v) in headers {
		b.signed_header(k.to_string(), v);
	}
	b.body(body);
	let resp = b.send().await?;
	let status = resp.status();
	let bytes = resp
		.into_body()
		.collect()
		.await
		.map_err(|e| e.to_string())?
		.to_bytes()
		.to_vec();
	Ok((status, bytes))
}

async fn configure_cas_bucket(admin_url: &str, admin_token: &str, bucket_id: &str) {
	let client = reqwest::Client::new();
	let resp = client
		.post(format!("{}/v2/UpdateBucket?id={}", admin_url, bucket_id))
		.bearer_auth(admin_token)
		.json(&json!({
			"defaultChecksumAlgos": ["BLAKE3", "SHA256"],
			"hashIndexAlgos": ["SHA1", "SHA256", "BLAKE3"],
			"compressionLevel": "none",
			"chunkingMode": {
				"mode": "fastCdc",
				"minSize": 16384,
				"avgSize": 65536,
				"maxSize": 262144
			}
		}))
		.send()
		.await
		.expect("UpdateBucket request");
	assert_eq!(
		resp.status(),
		reqwest::StatusCode::OK,
		"UpdateBucket failed: {}",
		resp.text().await.unwrap_or_default()
	);
}

async fn get_bucket_id(admin_url: &str, admin_token: &str, alias: &str) -> String {
	let client = reqwest::Client::new();
	let resp = client
		.get(format!(
			"{}/v2/GetBucketInfo?globalAlias={}",
			admin_url, alias
		))
		.bearer_auth(admin_token)
		.send()
		.await
		.expect("GetBucketInfo");
	assert_eq!(resp.status(), reqwest::StatusCode::OK);
	let body: serde_json::Value = resp.json().await.unwrap();
	body["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn test_single_node_wal_plus_all_cas_features_sigkill_soak() {
	if rustls::crypto::CryptoProvider::get_default().is_none() {
		let _ = rustls::crypto::ring::default_provider().install_default();
	}

	let tmp = mktemp::Temp::new_dir().unwrap();
	let meta_dir = tmp.as_path().join("meta");
	let data_dir = tmp.as_path().join("data");
	let config_path = tmp.as_path().join("garage.toml");
	let ledger_path = tmp.as_path().join("combined_ledger.jsonl");

	let rpc_port = free_port();
	let s3_port = free_port();
	let admin_port = free_port();
	let admin_token = "combined-soak-admin-token";
	let rpc_secret = hex::encode([0x55u8; 32]);

	let config_toml = format!(
		r#"
metadata_dir = "{meta}"
data_dir = "{data}"
db_engine = "sqlite"
replication_factor = 1
consistency_mode = "consistent"

rpc_bind_addr = "127.0.0.1:{rpc_port}"
rpc_public_addr = "127.0.0.1:{rpc_port}"
rpc_secret = "{rpc_secret}"
allow_world_readable_secrets = true

[s3_api]
s3_region = "garage-integ-test"
api_bind_addr = "127.0.0.1:{s3_port}"

[admin]
api_bind_addr = "127.0.0.1:{admin_port}"
admin_token = "{admin_token}"

[wal]
enabled = true
inline_block_max = 65536
segment_size = "1 MiB"
checkpoint_size = "2 MiB"
checkpoint_interval_secs = 2
group_commit_max_delay_ms = 1
underlying_db_sync = "normal"
"#,
		meta = meta_dir.display(),
		data = data_dir.display(),
	);
	std::fs::write(&config_path, config_toml).unwrap();

	let child = Command::new(garage_bin())
		.arg("-c")
		.arg(&config_path)
		.arg("server")
		.stdout(Stdio::null())
		.stderr(server_log(&config_path))
		.spawn()
		.unwrap();
	let mut guard = ChildGuard(Some(child));
	wait_for_server(admin_port, guard.0.as_mut().unwrap(), &config_path).await;

	let node_id_out = run_cli(&config_path, &["node", "id", "-q"]);
	let node_id = node_id_out.trim().split('@').next().unwrap();
	run_cli(
		&config_path,
		&["layout", "assign", "-z", "dc1", "-c", "1G", node_id],
	);
	run_cli(&config_path, &["layout", "apply", "--version", "1"]);

	let bucket = "combined-cas-wal";
	run_cli(&config_path, &["bucket", "create", bucket]);
	let key_out = run_cli(&config_path, &["key", "create", "combined-key"]);
	let key_id = key_out
		.lines()
		.find_map(|l| l.strip_prefix("Key ID:").map(|s| s.trim().to_string()))
		.unwrap();
	let secret_key = key_out
		.lines()
		.find_map(|l| l.strip_prefix("Secret key:").map(|s| s.trim().to_string()))
		.unwrap();
	run_cli(
		&config_path,
		&[
			"bucket", "allow", "--read", "--write", "--owner", bucket, "--key", &key_id,
		],
	);

	let admin_url = format!("http://127.0.0.1:{}", admin_port);
	let bucket_id = get_bucket_id(&admin_url, admin_token, bucket).await;
	configure_cas_bucket(&admin_url, admin_token, &bucket_id).await;

	let s3_uri: http::Uri = format!("http://127.0.0.1:{}", s3_port).parse().unwrap();
	let req = CustomRequester::new_s3_at(
		s3_uri,
		Key {
			id: key_id,
			secret: secret_key,
		},
	);

	let expected: Arc<Mutex<HashMap<String, GroundTruthDigest>>> =
		Arc::new(Mutex::new(HashMap::new()));
	let ledger = Arc::new(Mutex::new(LedgerWriter::create(&ledger_path).unwrap()));

	let unexpected = Arc::new(Mutex::new(Vec::<String>::new()));

	// 5 SIGKILL cycles exercising ALL 7 CAS features + WAL concurrently
	for cycle in 0..5usize {
		let mut handles = Vec::new();
		let acked = Arc::new(AtomicUsize::new(0));
		for w in 0..4usize {
			let ack = acked.clone();
			let unexp = unexpected.clone();
			let r = req.clone();
			let exp = expected.clone();
			let led = ledger.clone();
			let bkt = bucket.to_string();
			handles.push(tokio::spawn(async move {
				let seed = (cycle * 100 + w) as u64;
				let size = if w % 2 == 0 { 24 * 1024 } else { 192 * 1024 };
				let key = format!("c{}-w{}.bin", cycle, w);
				let sample = generate_payload(&key, size, seed, PayloadPattern::Incompressible);

				// PR 1 + PR 6 + PR 7: FastCDC + multi-hash + If-None-Match: *
				match send_req(
					&r,
					Method::PUT,
					&bkt,
					&key,
					vec![],
					vec![
						("if-none-match", "*".into()),
						("x-amz-checksum-blake3", sample.truth.blake3_b64.clone()),
						("x-amz-checksum-sha256", sample.truth.sha256_b64.clone()),
					],
					sample.bytes.clone(),
				)
				.await
				{
					Ok((StatusCode::OK, _)) => {
						exp.lock().await.insert(key.clone(), sample.truth.clone());
						led.lock().await.append(&sample.truth).unwrap();
						ack.fetch_add(1, Ordering::SeqCst);
					}
					Ok((st, body)) => {
						unexp.lock().await.push(format!(
							"PUT {}: {} {}",
							key,
							st,
							String::from_utf8_lossy(&body)
						));
					}
					Err(_) => {}
				}

				// PR 3: Link-by-hash to a sibling key
				let link_key = format!("c{}-w{}-link.bin", cycle, w);
				let linked = send_req(
					&r,
					Method::PUT,
					&bkt,
					&link_key,
					vec![],
					vec![
						(
							"x-amz-link-checksum-blake3",
							sample.truth.blake3_b64.clone(),
						),
						("x-amz-link-size", sample.truth.size.to_string()),
					],
					vec![],
				)
				.await;
				match linked {
					Ok((StatusCode::OK, _)) => {
						let mut lt = sample.truth.clone();
						lt.key = link_key.clone();
						exp.lock().await.insert(link_key, lt.clone());
						led.lock().await.append(&lt).unwrap();
						ack.fetch_add(1, Ordering::SeqCst);
					}
					// The primary PUT may have been cut off by the kill
					Ok((StatusCode::NOT_FOUND, _)) => {}
					Ok((st, body)) => unexp.lock().await.push(format!(
						"link {}: {} {}",
						link_key,
						st,
						String::from_utf8_lossy(&body)
					)),
					Err(_) => {}
				}
			}));
		}

		// Let some ops finish and hit mid-flight on others, then SIGKILL
		let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
		while acked.load(Ordering::SeqCst) < 3 && tokio::time::Instant::now() < deadline {
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
		if let Some(mut c) = guard.0.take() {
			let _ = c.kill();
			let _ = c.wait();
		}
		for h in handles {
			h.await.expect("writer task");
		}
		let errors = unexpected.lock().await.clone();
		assert!(errors.is_empty(), "unexpected responses: {:?}", errors);
		assert!(
			acked.load(Ordering::SeqCst) >= 3,
			"cycle {}: fewer than 3 writes acknowledged",
			cycle
		);

		// Restart and verify all acknowledged keys survived
		let child = Command::new(garage_bin())
			.arg("-c")
			.arg(&config_path)
			.arg("server")
			.stdout(Stdio::null())
			.stderr(server_log(&config_path))
			.spawn()
			.unwrap();
		guard.0 = Some(child);
		wait_for_server(admin_port, guard.0.as_mut().unwrap(), &config_path).await;

		let snapshot = expected.lock().await.clone();
		for (k, truth) in &snapshot {
			let (status, body) = send_req(
				&req,
				Method::GET,
				bucket,
				k,
				vec![],
				vec![("x-amz-checksum-mode", "ENABLED".into())],
				vec![],
			)
			.await
			.expect("GET after WAL recovery");
			assert_eq!(status, StatusCode::OK, "key {} missing after recovery", k);
			let got = compute_ground_truth(k, &body);
			assert_eq!(got.blake3_b64, truth.blake3_b64, "BLAKE3 mismatch on {}", k);
			assert_eq!(got.sha256_b64, truth.sha256_b64, "SHA256 mismatch on {}", k);
		}
	}

	// Verify PR 2, PR 4, PR 5 on recovered instance
	let snapshot = expected.lock().await.clone();
	assert!(
		!snapshot.is_empty(),
		"expected >= 1 committed key across storm"
	);
	let (first_key, first_truth) = snapshot.iter().next().unwrap();

	let blake3_hex = hex::encode(
		base64::Engine::decode(&base64::prelude::BASE64_STANDARD, &first_truth.blake3_b64).unwrap(),
	);
	let (probe_status, _) = send_req(
		&req,
		Method::HEAD,
		bucket,
		"",
		vec![
			("checksum-algo", "blake3".into()),
			("checksum", blake3_hex),
			("size", first_truth.size.to_string()),
		],
		vec![],
		vec![],
	)
	.await
	.unwrap();
	assert_eq!(probe_status, StatusCode::OK);

	let batch_body = serde_json::to_vec(&json!({
		"items": [{
			"target_key": "batch-linked-recovered.bin",
			"algo": "blake3",
			"digest": first_truth.blake3_b64,
			"size": first_truth.size
		}]
	}))
	.unwrap();
	let (batch_status, _) = send_req(
		&req,
		Method::POST,
		bucket,
		"",
		vec![("hash-link", String::new())],
		vec![],
		batch_body,
	)
	.await
	.unwrap();
	assert_eq!(batch_status, StatusCode::OK);

	let (_, first_bytes) = send_req(&req, Method::GET, bucket, first_key, vec![], vec![], vec![])
		.await
		.unwrap();
	let slice_len = (first_bytes.len() / 2) as u64;
	let ext_manifest = serde_json::to_vec(&json!([
		{ "source_key": first_key, "offset": 0, "length": slice_len },
		{ "source_key": "batch-linked-recovered.bin", "offset": slice_len, "length": first_bytes.len() as u64 - slice_len }
	]))
	.unwrap();
	let (ext_status, _) = send_req(
		&req,
		Method::PUT,
		bucket,
		"extent-recovered.bin",
		vec![],
		vec![
			("x-amz-extent-manifest", "true".into()),
			("x-amz-checksum-blake3", first_truth.blake3_b64.clone()),
		],
		ext_manifest,
	)
	.await
	.unwrap();
	assert_eq!(ext_status, StatusCode::OK);
}

#[tokio::test]
async fn test_3node_rf3_sqlite_all_cas_features_failover() {
	if rustls::crypto::CryptoProvider::get_default().is_none() {
		let _ = rustls::crypto::ring::default_provider().install_default();
	}

	// Conditional writes are refused on a replicated cluster unless opted in
	let cluster =
		TestCluster::start_with(3, "sqlite", "allow_non_atomic_conditional_writes = true").await;
	let bucket = cluster.create_bucket("combined-rf3");
	let bucket_id = get_bucket_id(
		&cluster.nodes[0].admin_uri(),
		&cluster.nodes[0].admin_token,
		&bucket,
	)
	.await;
	configure_cas_bucket(
		&cluster.nodes[0].admin_uri(),
		&cluster.nodes[0].admin_token,
		&bucket_id,
	)
	.await;
	tokio::time::sleep(Duration::from_millis(400)).await;

	let r0 = cluster.requester(0);
	let r1 = cluster.requester(1);
	let r2 = cluster.requester(2);

	let s1 = generate_payload("src1.bin", 160 * 1024, 101, PayloadPattern::Incompressible);
	let s2 = generate_payload("src2.bin", 160 * 1024, 202, PayloadPattern::Compressible);

	// PR 1 + PR 6 + PR 7 on Node 0
	for s in [&s1, &s2] {
		let (st, _) = send_req(
			&r0,
			Method::PUT,
			&bucket,
			&s.truth.key,
			vec![],
			vec![
				("if-none-match", "*".into()),
				("x-amz-checksum-blake3", s.truth.blake3_b64.clone()),
				("x-amz-checksum-sha256", s.truth.sha256_b64.clone()),
				("x-amz-checksum-sha1", s.truth.sha1_b64.clone()),
			],
			s.bytes.clone(),
		)
		.await
		.unwrap();
		assert_eq!(st, StatusCode::OK);
	}

	// PR 3 Link-by-hash on Node 1
	let (st, _) = send_req(
		&r1,
		Method::PUT,
		&bucket,
		"linked-s1.bin",
		vec![],
		vec![
			("x-amz-link-checksum-blake3", s1.truth.blake3_b64.clone()),
			("x-amz-link-size", s1.truth.size.to_string()),
		],
		vec![],
	)
	.await
	.unwrap();
	assert_eq!(st, StatusCode::OK);

	// PR 5 Extent manifest on Node 2 combining s1 + s2
	let mut expected_extent = Vec::new();
	expected_extent.extend_from_slice(&s1.bytes[1000..65000]);
	expected_extent.extend_from_slice(&s2.bytes[2000..66000]);
	let ext_truth = compute_ground_truth("extent.bin", &expected_extent);
	let ext_body = serde_json::to_vec(&json!([
		{ "source_key": "src1.bin", "offset": 1000, "length": 64000 },
		{ "source_key": "src2.bin", "offset": 2000, "length": 64000 }
	]))
	.unwrap();
	let (st, _) = send_req(
		&r2,
		Method::PUT,
		&bucket,
		"extent.bin",
		vec![],
		vec![
			("x-amz-extent-manifest", "true".into()),
			("x-amz-checksum-blake3", ext_truth.blake3_b64.clone()),
		],
		ext_body,
	)
	.await
	.unwrap();
	assert_eq!(st, StatusCode::OK);

	// Delete src1.bin & src2.bin on Node 0; kill Node 2; verify extent on Node 1
	for k in ["src1.bin", "src2.bin"] {
		let (st, _) = send_req(&r0, Method::DELETE, &bucket, k, vec![], vec![], vec![])
			.await
			.unwrap();
		assert_eq!(st, StatusCode::NO_CONTENT);
	}
	cluster.kill_node(2);

	let (st, body) = send_req(
		&r1,
		Method::GET,
		&bucket,
		"extent.bin",
		vec![],
		vec![],
		vec![],
	)
	.await
	.unwrap();
	assert_eq!(st, StatusCode::OK);
	assert_eq!(body, expected_extent);

	// Restart Node 2, wait until Node 2 itself sees full 3-node mesh health, then kill Node 0
	cluster.restart_node(2);
	cluster.wait_healthy().await;
	let admin_client = reqwest::Client::new();
	let node2_health_url = format!("{}/v2/GetClusterHealth", cluster.nodes[2].admin_uri());
	for _ in 0..80 {
		if let Ok(resp) = admin_client
			.get(&node2_health_url)
			.bearer_auth(&cluster.nodes[2].admin_token)
			.send()
			.await
		{
			if let Ok(body) = resp.json::<serde_json::Value>().await {
				if body["status"].as_str() == Some("healthy")
					&& body["connectedNodes"].as_u64() == Some(3)
				{
					break;
				}
			}
		}
		tokio::time::sleep(Duration::from_millis(250)).await;
	}
	cluster.kill_node(0);

	for (k, expected_bytes) in [
		("linked-s1.bin", &s1.bytes),
		("extent.bin", &expected_extent),
	] {
		let (st, body) = send_req(&r2, Method::GET, &bucket, k, vec![], vec![], vec![])
			.await
			.unwrap();
		assert_eq!(st, StatusCode::OK);
		assert_eq!(&body, expected_bytes);
	}
}
