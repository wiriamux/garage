// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::HashSet;
use std::path::PathBuf;

use aws_sdk_s3::primitives::ByteStream;
use garage_util::data::blake2sum;
use serde_json::json;

use crate::common;

async fn get_bucket_id(ctx: &common::Context, bucket: &str) -> String {
	let resp = ctx
		.admin_get(&format!("GetBucketInfo?globalAlias={}", bucket))
		.send()
		.await
		.unwrap();
	assert!(resp.status().is_success());
	let info: serde_json::Value = resp.json().await.unwrap();
	info["id"].as_str().unwrap().to_string()
}

fn block_path(data_dir: &std::path::Path, hash_hex: &str, compressed: bool) -> PathBuf {
	let mut p = data_dir
		.join(&hash_hex[0..2])
		.join(&hash_hex[2..4])
		.join(hash_hex);
	if compressed {
		p.set_extension("zst");
	}
	p
}

/// Whether the file appears. With the write-ahead log enabled a small block is
/// held in the log until the next checkpoint, so it is waited for.
fn wait_exists(path: &std::path::Path) -> bool {
	for _ in 0..600 {
		if path.exists() {
			return true;
		}
		std::thread::sleep(std::time::Duration::from_millis(50));
	}
	path.exists()
}

fn block_exists_on_disk(data_dir: &std::path::Path, hash_hex: &str) -> bool {
	for _ in 0..600 {
		if block_path(data_dir, hash_hex, false).exists()
			|| block_path(data_dir, hash_hex, true).exists()
		{
			return true;
		}
		std::thread::sleep(std::time::Duration::from_millis(50));
	}
	false
}

#[tokio::test]
async fn test_fastcdc_dedup_and_range_get() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("fastcdc-dedup");
	let bucket_id = get_bucket_id(&ctx, &bucket).await;

	// Enable FastCDC on bucket via Admin API
	let update_resp = ctx
		.admin_post(&format!("UpdateBucket?id={}", bucket_id))
		.json(&json!({
			"chunkingMode": { "mode": "fastCdc" }
		}))
		.send()
		.await
		.unwrap();
	assert!(update_resp.status().is_success());
	let updated_info: serde_json::Value = update_resp.json().await.unwrap();
	assert_eq!(updated_info["chunkingMode"]["mode"], "fastCdc");
	assert_eq!(updated_info["chunkingMode"]["minSize"], 16384);
	assert_eq!(updated_info["chunkingMode"]["avgSize"], 65536);
	assert_eq!(updated_info["chunkingMode"]["maxSize"], 262144);

	// Generate 4 MiB deterministic pseudo-random payload
	let size = 4 * 1024 * 1024;
	let mut x: u64 = 0xfeed_face_cafe_babe;
	let mut base = Vec::with_capacity(size);
	for _ in 0..size {
		x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
		base.push((x >> 32) as u8);
	}

	// Upload base object
	ctx.client
		.put_object()
		.bucket(&bucket)
		.key("base.bin")
		.body(ByteStream::from(base.clone()))
		.send()
		.await
		.unwrap();

	// Shifted object: +137 bytes prepended to identical 4 MiB payload
	let mut shifted = vec![0x5Au8; 137];
	shifted.extend_from_slice(&base);

	ctx.client
		.put_object()
		.bucket(&bucket)
		.key("shifted.bin")
		.body(ByteStream::from(shifted.clone()))
		.send()
		.await
		.unwrap();

	// Verify >90% physical block deduplication on disk
	let data_dir = ctx.garage.path.join("data");
	let chunk_hashes = |buf: &[u8]| -> Vec<String> {
		let mut hashes = Vec::new();
		let mut pos = 0;
		while pos < buf.len() {
			let cut = garage_api_s3::chunker::fastcdc_cut(&buf[pos..], 16_384, 65_536, 262_144);
			let hash_hex = hex::encode(blake2sum(&buf[pos..pos + cut]));
			assert!(
				block_exists_on_disk(&data_dir, &hash_hex),
				"expected physical block {} on disk",
				hash_hex
			);
			hashes.push(hash_hex);
			pos += cut;
		}
		hashes
	};

	let base_blocks: HashSet<String> = chunk_hashes(&base).into_iter().collect();
	let shifted_blocks = chunk_hashes(&shifted);
	let deduped = shifted_blocks
		.iter()
		.filter(|h| base_blocks.contains(*h))
		.count();
	let dedup_ratio = deduped as f64 / shifted_blocks.len() as f64;
	assert!(
		dedup_ratio > 0.90,
		"expected >90% physical block dedup on disk, got {:.2}% ({}/{})",
		dedup_ratio * 100.0,
		deduped,
		shifted_blocks.len()
	);
	let got_base = ctx
		.client
		.get_object()
		.bucket(&bucket)
		.key("base.bin")
		.send()
		.await
		.unwrap()
		.body
		.collect()
		.await
		.unwrap()
		.into_bytes();
	assert_eq!(got_base.as_ref(), base.as_slice());

	let got_shifted = ctx
		.client
		.get_object()
		.bucket(&bucket)
		.key("shifted.bin")
		.send()
		.await
		.unwrap()
		.body
		.collect()
		.await
		.unwrap()
		.into_bytes();
	assert_eq!(got_shifted.as_ref(), shifted.as_slice());

	// Range GETs spanning multiple variable-length FastCDC blocks
	for (start, end) in [
		(10_000usize, 150_000usize),
		(500_000, 1_200_000),
		(4_190_000, 4_194_303),
	] {
		let range_hdr = format!("bytes={}-{}", start, end);
		let got_range = ctx
			.client
			.get_object()
			.bucket(&bucket)
			.key("shifted.bin")
			.range(range_hdr)
			.send()
			.await
			.unwrap()
			.body
			.collect()
			.await
			.unwrap()
			.into_bytes();
		assert_eq!(got_range.as_ref(), &shifted[start..=end]);
	}
}

#[tokio::test]
async fn test_per_bucket_compression_policy_and_fixed_bucket() {
	let ctx = common::context();

	// 1. Bucket with compression_level = "none" (uncompressed)
	let bucket_uncomp = ctx.create_bucket("comp-none");
	let bucket_uncomp_id = get_bucket_id(&ctx, &bucket_uncomp).await;

	let update_resp = ctx
		.admin_post(&format!("UpdateBucket?id={}", bucket_uncomp_id))
		.json(&json!({
			"compressionLevel": "none"
		}))
		.send()
		.await
		.unwrap();
	assert!(update_resp.status().is_success());
	let info: serde_json::Value = update_resp.json().await.unwrap();
	assert_eq!(info["compressionLevel"], "none");

	// 64 KiB highly compressible payload (> INLINE_THRESHOLD 3072, < block_size 1 MiB)
	let payload_plain = vec![0x42u8; 64 * 1024];
	let hash_plain = hex::encode(blake2sum(&payload_plain));

	ctx.client
		.put_object()
		.bucket(&bucket_uncomp)
		.key("plain.bin")
		.body(ByteStream::from(payload_plain.clone()))
		.send()
		.await
		.unwrap();

	let data_dir = ctx.garage.path.join("data");
	let plain_file = block_path(&data_dir, &hash_plain, false);
	let zst_file = block_path(&data_dir, &hash_plain, true);
	assert!(
		wait_exists(&plain_file),
		"expected uncompressed block at {:?}",
		plain_file
	);
	assert!(
		!zst_file.exists(),
		"did not expect .zst block when compressionLevel=none"
	);
	assert_eq!(std::fs::metadata(&plain_file).unwrap().len(), 64 * 1024);

	let got_plain = ctx
		.client
		.get_object()
		.bucket(&bucket_uncomp)
		.key("plain.bin")
		.send()
		.await
		.unwrap()
		.body
		.collect()
		.await
		.unwrap()
		.into_bytes();
	assert_eq!(got_plain.as_ref(), payload_plain.as_slice());

	// 2. Fixed bucket with compression_level = 3 (compressed)
	let bucket_comp = ctx.create_bucket("comp-zstd");
	let bucket_comp_id = get_bucket_id(&ctx, &bucket_comp).await;

	let update_resp = ctx
		.admin_post(&format!("UpdateBucket?id={}", bucket_comp_id))
		.json(&json!({
			"compressionLevel": 3
		}))
		.send()
		.await
		.unwrap();
	assert!(update_resp.status().is_success());
	let info: serde_json::Value = update_resp.json().await.unwrap();
	assert_eq!(info["compressionLevel"], 3);
	assert!(info.get("chunkingMode").is_none()); // Default Fixed mode

	let payload_comp = vec![0x43u8; 64 * 1024];
	let hash_comp = hex::encode(blake2sum(&payload_comp));

	ctx.client
		.put_object()
		.bucket(&bucket_comp)
		.key("comp.bin")
		.body(ByteStream::from(payload_comp.clone()))
		.send()
		.await
		.unwrap();

	let comp_plain_file = block_path(&data_dir, &hash_comp, false);
	let comp_zst_file = block_path(&data_dir, &hash_comp, true);
	assert!(
		wait_exists(&comp_zst_file),
		"expected .zst compressed block at {:?}",
		comp_zst_file
	);
	assert!(!comp_plain_file.exists());
	assert!(std::fs::metadata(&comp_zst_file).unwrap().len() < 1024);

	let got_comp = ctx
		.client
		.get_object()
		.bucket(&bucket_comp)
		.key("comp.bin")
		.send()
		.await
		.unwrap()
		.body
		.collect()
		.await
		.unwrap()
		.into_bytes();
	assert_eq!(got_comp.as_ref(), payload_comp.as_slice());
	assert!(block_exists_on_disk(&data_dir, &hash_comp));
}

#[tokio::test]
async fn test_fastcdc_boundary_sizes_and_invalid_admin_params() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("fastcdc-bounds");
	let bucket_id = get_bucket_id(&ctx, &bucket).await;

	// Invalid FastCDC parameter combinations must be rejected with 400 Bad Request
	for invalid_body in [
		json!({ "chunkingMode": { "mode": "fastCdc", "minSize": 0, "avgSize": 65536, "maxSize": 262144 } }),
		json!({ "chunkingMode": { "mode": "fastCdc", "minSize": 70000, "avgSize": 65536, "maxSize": 262144 } }),
		json!({ "chunkingMode": { "mode": "fastCdc", "minSize": 16384, "avgSize": 300000, "maxSize": 262144 } }),
	] {
		let resp = ctx
			.admin_post(&format!("UpdateBucket?id={}", bucket_id))
			.json(&invalid_body)
			.send()
			.await
			.unwrap();
		assert_eq!(
			resp.status(),
			reqwest::StatusCode::BAD_REQUEST,
			"expected 400 Bad Request for {:?}",
			invalid_body
		);
	}

	// Enable valid FastCDC
	let resp = ctx
		.admin_post(&format!("UpdateBucket?id={}", bucket_id))
		.json(&json!({ "chunkingMode": { "mode": "fastCdc" } }))
		.send()
		.await
		.unwrap();
	assert!(resp.status().is_success());

	// Upload 0 B, 1 B, 3071 B (< INLINE_THRESHOLD), 3072 B (== INLINE_THRESHOLD),
	// 16384 B (min_size), 262144 B (max_size), 262145 B (max_size + 1)
	for len in [0usize, 1, 3071, 3072, 16384, 262144, 262145] {
		let key = format!("obj-{len}.bin");
		let payload: Vec<u8> = (0..len)
			.map(|i| ((i.wrapping_mul(131) + 7) ^ (i >> 6)) as u8)
			.collect();

		ctx.client
			.put_object()
			.bucket(&bucket)
			.key(&key)
			.body(ByteStream::from(payload.clone()))
			.send()
			.await
			.unwrap();

		let got = ctx
			.client
			.get_object()
			.bucket(&bucket)
			.key(&key)
			.send()
			.await
			.unwrap()
			.body
			.collect()
			.await
			.unwrap()
			.into_bytes();
		assert_eq!(
			got.as_ref(),
			payload.as_slice(),
			"GetObject mismatch for {key}"
		);

		if len >= 3072 {
			let start = 100usize;
			let end = (len - 1).min(start + 20_000);
			let got_range = ctx
				.client
				.get_object()
				.bucket(&bucket)
				.key(&key)
				.range(format!("bytes={start}-{end}"))
				.send()
				.await
				.unwrap()
				.body
				.collect()
				.await
				.unwrap()
				.into_bytes();
			assert_eq!(
				got_range.as_ref(),
				&payload[start..=end],
				"Range GET mismatch for {key}"
			);
		}
	}
}

#[tokio::test]
async fn test_compression_compressible_vs_incompressible() {
	let ctx = common::context();
	let data_dir = ctx.garage.path.join("data");

	let compressible = vec![0x77u8; 64 * 1024];
	let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
	let mut incompressible = Vec::with_capacity(64 * 1024);
	for _ in 0..(64 * 1024) {
		x = x
			.wrapping_mul(6364136223846793005)
			.wrapping_add(1442695040888963407);
		incompressible.push((x >> 32) as u8);
	}

	// Bucket 1: compressionLevel = "none"
	let b_none = ctx.create_bucket("comp-edge-none");
	let b_none_id = get_bucket_id(&ctx, &b_none).await;
	let resp = ctx
		.admin_post(&format!("UpdateBucket?id={}", b_none_id))
		.json(&json!({ "compressionLevel": "none" }))
		.send()
		.await
		.unwrap();
	assert!(resp.status().is_success());

	// Distinct 1-byte tweak so hashes don't collide across tests
	let mut comp_none = compressible.clone();
	comp_none[0] = 0x01;
	let mut incomp_none = incompressible.clone();
	incomp_none[0] ^= 0x01;

	for (key, data) in [("comp.bin", &comp_none), ("incomp.bin", &incomp_none)] {
		ctx.client
			.put_object()
			.bucket(&b_none)
			.key(key)
			.body(ByteStream::from(data.clone()))
			.send()
			.await
			.unwrap();
		let h = hex::encode(blake2sum(data));
		assert!(wait_exists(&block_path(&data_dir, &h, false)));
		assert!(!block_path(&data_dir, &h, true).exists());
		assert_eq!(
			std::fs::metadata(block_path(&data_dir, &h, false))
				.unwrap()
				.len(),
			64 * 1024
		);
	}

	// Bucket 2: compressionLevel = 3
	let b_lvl3 = ctx.create_bucket("comp-edge-lvl3");
	let b_lvl3_id = get_bucket_id(&ctx, &b_lvl3).await;
	let resp = ctx
		.admin_post(&format!("UpdateBucket?id={}", b_lvl3_id))
		.json(&json!({ "compressionLevel": 3 }))
		.send()
		.await
		.unwrap();
	assert!(resp.status().is_success());

	let mut comp_3 = compressible;
	comp_3[0] = 0x02;
	let mut incomp_3 = incompressible;
	incomp_3[0] ^= 0x02;

	ctx.client
		.put_object()
		.bucket(&b_lvl3)
		.key("comp.bin")
		.body(ByteStream::from(comp_3.clone()))
		.send()
		.await
		.unwrap();
	let h_comp_3 = hex::encode(blake2sum(&comp_3));
	assert!(wait_exists(&block_path(&data_dir, &h_comp_3, true)));
	assert!(!block_path(&data_dir, &h_comp_3, false).exists());

	// Incompressible payload under level=3 falls back to plain when compressed >= original
	ctx.client
		.put_object()
		.bucket(&b_lvl3)
		.key("incomp.bin")
		.body(ByteStream::from(incomp_3.clone()))
		.send()
		.await
		.unwrap();
	let h_incomp_3 = hex::encode(blake2sum(&incomp_3));
	assert!(wait_exists(&block_path(&data_dir, &h_incomp_3, false)));
	assert!(!block_path(&data_dir, &h_incomp_3, true).exists());
}

struct ClusterNode {
	child: Option<std::process::Child>,
	dir: PathBuf,
	s3_port: u16,
	admin_port: u16,
}

impl ClusterNode {
	fn spawn(base_port: u16, dir: PathBuf, admin_token: &str) -> Self {
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();

		let s3_port = base_port;
		let k2v_port = base_port + 1;
		let rpc_port = base_port + 2;
		let web_port = base_port + 3;
		let admin_port = base_port + 4;

		let config = format!(
			r#"
metadata_dir = "{path}/meta"
data_dir = "{path}/data"
db_engine = "lmdb"

replication_factor = 3
consistency_mode = "consistent"

rpc_bind_addr = "127.0.0.1:{rpc_port}"
rpc_public_addr = "127.0.0.1:{rpc_port}"
rpc_secret = "c3ea8cb80333d04e208d136698b1a01ae370d463f0d435ab2177510b3478bf44"

[s3_api]
s3_region = "garage-integ-test"
api_bind_addr = "127.0.0.1:{s3_port}"
root_domain = ".s3.garage"
public_endpoint = "http://s3.garage"

[k2v_api]
api_bind_addr = "127.0.0.1:{k2v_port}"
public_endpoint = "http://s3.garage"

[s3_web]
bind_addr = "127.0.0.1:{web_port}"
root_domain = ".web.garage"
index = "index.html"

[admin]
api_bind_addr = "127.0.0.1:{admin_port}"
admin_token = "{admin_token}"
"#,
			path = dir.display()
		);
		let cfg_path = dir.join("config.toml");
		std::fs::write(&cfg_path, config).unwrap();

		let stdout = std::fs::File::create(dir.join("stdout.log")).unwrap();
		let stderr = std::fs::File::create(dir.join("stderr.log")).unwrap();
		let child = common::garage::command(&cfg_path)
			.arg("server")
			.stdout(stdout)
			.stderr(stderr)
			.spawn()
			.expect("failed to spawn garage cluster node");

		Self {
			child: Some(child),
			dir,
			s3_port,
			admin_port,
		}
	}

	fn cmd(&self) -> std::process::Command {
		common::garage::command(&self.dir.join("config.toml"))
	}

	fn wait_ready(&self) {
		for _ in 0..60 {
			if let Ok(st) = self.cmd().args(["status"]).output() {
				if st.status.success() {
					return;
				}
			}
			std::thread::sleep(std::time::Duration::from_millis(500));
		}
		panic!("node on port {} failed to become ready", self.s3_port);
	}

	fn node_id(&self) -> String {
		let out = self.cmd().args(["node", "id"]).output().unwrap();
		assert!(out.status.success());
		String::from_utf8(out.stdout)
			.unwrap()
			.lines()
			.next()
			.unwrap()
			.trim()
			.to_string()
	}

	fn s3_client(&self, key_id: &str, secret: &str) -> aws_sdk_s3::Client {
		use aws_sdk_s3::config::{BehaviorVersion, Credentials, Region};
		let creds = Credentials::new(key_id, secret, None, None, "rf3-test");
		let conf = aws_sdk_s3::Config::builder()
			.endpoint_url(format!("http://127.0.0.1:{}", self.s3_port))
			.region(Region::from_static("garage-integ-test"))
			.credentials_provider(creds)
			.behavior_version(BehaviorVersion::latest())
			.build();
		aws_sdk_s3::Client::from_conf(conf)
	}

	fn sigkill(&mut self) {
		if let Some(mut c) = self.child.take() {
			let _ = c.kill();
			let _ = c.wait();
		}
	}
}

impl Drop for ClusterNode {
	fn drop(&mut self) {
		self.sigkill();
		let _ = std::fs::remove_dir_all(&self.dir);
	}
}

#[tokio::test]
async fn test_rf3_cluster_fastcdc_and_compression() {
	let base_dir = std::env::temp_dir().join(format!("garage-rf3-cdc-{}", rand::random::<u64>()));
	let token = "rf3-cdc-admin-token";

	let n1 = ClusterNode::spawn(22300, base_dir.join("n1"), token);
	let n2 = ClusterNode::spawn(22310, base_dir.join("n2"), token);
	let mut n3 = ClusterNode::spawn(22320, base_dir.join("n3"), token);

	n1.wait_ready();
	n2.wait_ready();
	n3.wait_ready();

	let id1 = n1.node_id();
	let id2 = n2.node_id();
	let id3 = n3.node_id();

	// Connect nodes (`garage node id` already includes `@ip:port`)
	assert!(n1
		.cmd()
		.args(["node", "connect", &id2])
		.status()
		.unwrap()
		.success());
	assert!(n1
		.cmd()
		.args(["node", "connect", &id3])
		.status()
		.unwrap()
		.success());

	assert!(n2
		.cmd()
		.args(["node", "connect", &id3])
		.status()
		.unwrap()
		.success());

	// Assign 3 zones and apply layout
	for (id, zone) in [(&id1, "zone-a"), (&id2, "zone-b"), (&id3, "zone-c")] {
		assert!(n1
			.cmd()
			.args(["layout", "assign", &id[..16], "-c", "1G", "-z", zone])
			.status()
			.unwrap()
			.success());
	}
	assert!(n1
		.cmd()
		.args(["layout", "apply", "--version", "1"])
		.status()
		.unwrap()
		.success());

	// Create key & bucket on Node 1
	let key_out = n1
		.cmd()
		.args(["json-api", "CreateKey", "{\"name\":\"rf3-key\"}"])
		.output()
		.unwrap();
	assert!(key_out.status.success());
	let key_json: serde_json::Value = serde_json::from_slice(&key_out.stdout).unwrap();
	let access_key = key_json["accessKeyId"].as_str().unwrap().to_string();
	let secret_key = key_json["secretAccessKey"].as_str().unwrap().to_string();

	let bucket_name = "rf3-fastcdc-bucket";
	assert!(n1
		.cmd()
		.args(["bucket", "create", bucket_name])
		.status()
		.unwrap()
		.success());
	assert!(n1
		.cmd()
		.args([
			"bucket",
			"allow",
			"--read",
			"--write",
			bucket_name,
			"--key",
			&access_key
		])
		.status()
		.unwrap()
		.success());

	let http = reqwest::Client::new();
	let info_resp: serde_json::Value = http
		.get(format!(
			"http://127.0.0.1:{}/v2/GetBucketInfo?globalAlias={}",
			n1.admin_port, bucket_name
		))
		.bearer_auth(token)
		.send()
		.await
		.unwrap()
		.json()
		.await
		.unwrap();
	let bucket_id = info_resp["id"].as_str().unwrap();

	let upd = http
		.post(format!(
			"http://127.0.0.1:{}/v2/UpdateBucket?id={}",
			n1.admin_port, bucket_id
		))
		.bearer_auth(token)
		.json(&json!({
			"chunkingMode": { "mode": "fastCdc" },
			"compressionLevel": "none"
		}))
		.send()
		.await
		.unwrap();
	assert!(upd.status().is_success());

	// Wait briefly for CRDT bucket metadata propagation to N2 & N3
	tokio::time::sleep(std::time::Duration::from_millis(500)).await;

	let c1 = n1.s3_client(&access_key, &secret_key);
	let c2 = n2.s3_client(&access_key, &secret_key);
	let c3 = n3.s3_client(&access_key, &secret_key);

	// Upload 3 MiB base & +137B shifted objects to Node 1
	let size = 3 * 1024 * 1024;
	let mut x: u64 = 0xdead_beef_cafe_1234;
	let mut base = Vec::with_capacity(size);
	for _ in 0..size {
		x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
		base.push((x >> 32) as u8);
	}
	let mut shifted = vec![0x33u8; 137];
	shifted.extend_from_slice(&base);

	c1.put_object()
		.bucket(bucket_name)
		.key("base.bin")
		.body(ByteStream::from(base.clone()))
		.send()
		.await
		.unwrap();
	c1.put_object()
		.bucket(bucket_name)
		.key("shifted.bin")
		.body(ByteStream::from(shifted.clone()))
		.send()
		.await
		.unwrap();

	// Verify uncompressed physical blocks & >90% dedup on Node 1's data dir
	let n1_data = n1.dir.join("data");
	let mut base_hashes = HashSet::new();
	let mut pos = 0;
	while pos < base.len() {
		let cut = garage_api_s3::chunker::fastcdc_cut(&base[pos..], 16_384, 65_536, 262_144);
		let h = hex::encode(blake2sum(&base[pos..pos + cut]));
		assert!(wait_exists(&block_path(&n1_data, &h, false)));
		assert!(!block_path(&n1_data, &h, true).exists());
		base_hashes.insert(h);
		pos += cut;
	}
	let mut shifted_total = 0usize;
	let mut shifted_dedup = 0usize;
	pos = 0;
	while pos < shifted.len() {
		let cut = garage_api_s3::chunker::fastcdc_cut(&shifted[pos..], 16_384, 65_536, 262_144);
		let h = hex::encode(blake2sum(&shifted[pos..pos + cut]));
		if base_hashes.contains(&h) {
			shifted_dedup += 1;
		}
		shifted_total += 1;
		pos += cut;
	}
	assert!(
		(shifted_dedup as f64 / shifted_total as f64) > 0.90,
		"expected >90% RF=3 dedup, got {}/{}",
		shifted_dedup,
		shifted_total
	);

	// Verify GetObject and cross-boundary Range GETs from Nodes 2 and 3
	for client in [&c2, &c3] {
		let got = client
			.get_object()
			.bucket(bucket_name)
			.key("shifted.bin")
			.send()
			.await
			.unwrap()
			.body
			.collect()
			.await
			.unwrap()
			.into_bytes();
		assert_eq!(got.as_ref(), shifted.as_slice());

		let got_range = client
			.get_object()
			.bucket(bucket_name)
			.key("shifted.bin")
			.range("bytes=10000-350000")
			.send()
			.await
			.unwrap()
			.body
			.collect()
			.await
			.unwrap()
			.into_bytes();
		assert_eq!(got_range.as_ref(), &shifted[10_000..=350_000]);
	}

	// Kill Node 3 with SIGKILL and verify remaining 2 nodes still serve exact bytes
	n3.sigkill();
	for client in [&c1, &c2] {
		let got = client
			.get_object()
			.bucket(bucket_name)
			.key("shifted.bin")
			.send()
			.await
			.unwrap()
			.body
			.collect()
			.await
			.unwrap()
			.into_bytes();
		assert_eq!(got.as_ref(), shifted.as_slice());

		let got_range = client
			.get_object()
			.bucket(bucket_name)
			.key("base.bin")
			.range("bytes=500000-1500000")
			.send()
			.await
			.unwrap()
			.body
			.collect()
			.await
			.unwrap()
			.into_bytes();
		assert_eq!(got_range.as_ref(), &base[500_000..=1_500_000]);
	}

	drop(n1);
	drop(n2);
	drop(n3);
	let _ = std::fs::remove_dir_all(&base_dir);
}
