// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::common;
use crate::common::cluster::TestCluster;
use crate::common::custom_requester::CustomRequester;
use crate::common::ext::CommandExt;
use crate::common::verifiable_load::{generate_payload, PayloadPattern};
use base64::prelude::*;
use hyper::{Method, StatusCode};
use sha1::Sha1;
use sha2::{Digest, Sha256};

fn compute_hex_and_b64(data: &[u8]) -> (String, String, String, String, String, String) {
	let sha1_raw = Sha1::digest(data);
	let sha256_raw = Sha256::digest(data);
	let blake3_hash = blake3::hash(data);
	let blake3_raw = blake3_hash.as_bytes();
	(
		hex::encode(sha1_raw),
		hex::encode(sha256_raw),
		hex::encode(blake3_raw),
		BASE64_STANDARD.encode(sha1_raw),
		BASE64_STANDARD.encode(sha256_raw),
		BASE64_STANDARD.encode(blake3_raw),
	)
}

async fn enable_hash_index(ctx: &common::Context, bucket: &str, algos: &[&str]) {
	let info: serde_json::Value = ctx
		.admin_get(&format!("GetBucketInfo?globalAlias={}", bucket))
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	let bucket_id = info["id"].as_str().unwrap();

	let updated: serde_json::Value = ctx
		.admin_post(&format!("UpdateBucket?id={}", bucket_id))
		.json(&serde_json::json!({
			"hashIndexAlgos": algos
		}))
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	assert_eq!(updated["hashIndexAlgos"], serde_json::json!(algos));
}

async fn probe_digest(
	ctx: &common::Context,
	bucket: &str,
	algo: &str,
	hex_digest: &str,
	size: usize,
) -> hyper::Response<http_body_util::Full<bytes::Bytes>> {
	ctx.custom_request
		.builder(bucket.to_string())
		.method(Method::HEAD)
		.path("")
		.query_param("checksum-algo", Some(algo))
		.query_param("checksum", Some(hex_digest))
		.query_param("size", Some(size.to_string()))
		.send()
		.await
		.unwrap()
}

#[tokio::test]
async fn test_hash_index_probe_lifecycle() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("hash-index-lifecycle");
	enable_hash_index(&ctx, &bucket, &["SHA1", "SHA256", "BLAKE3"]).await;

	let payload = b"unmaterialized multi-hash secondary index payload".to_vec();
	let (sha1_hex, sha256_hex, blake3_hex, sha1_b64, sha256_b64, blake3_b64) =
		compute_hex_and_b64(&payload);

	// Upload once
	ctx.client
		.put_object()
		.bucket(&bucket)
		.key("obj-a")
		.body(payload.clone().into())
		.send()
		.await
		.unwrap();

	// ListObjectsV2 has 1 entry
	let listed = ctx
		.client
		.list_objects_v2()
		.bucket(&bucket)
		.send()
		.await
		.unwrap();
	assert_eq!(listed.contents().len(), 1);
	assert_eq!(listed.contents()[0].key(), Some("obj-a"));

	// Discoverable by all enabled hash_index_algos
	for (algo, hex_digest) in [
		("sha1", &sha1_hex),
		("sha256", &sha256_hex),
		("blake3", &blake3_hex),
	] {
		let resp = probe_digest(&ctx, &bucket, algo, hex_digest, payload.len()).await;
		assert_eq!(resp.status(), StatusCode::OK, "probe failed for {}", algo);
		assert_eq!(
			resp.headers()[hyper::header::CONTENT_LENGTH],
			payload.len().to_string().as_str()
		);
		assert_eq!(resp.headers()["x-amz-checksum-sha1"], sha1_b64.as_str());
		assert_eq!(resp.headers()["x-amz-checksum-sha256"], sha256_b64.as_str());
		assert_eq!(resp.headers()["x-amz-checksum-blake3"], blake3_b64.as_str());
	}

	// Wrong size must miss (collision safety)
	let wrong_size = probe_digest(&ctx, &bucket, "sha1", &sha1_hex, payload.len() + 1).await;
	assert_eq!(wrong_size.status(), StatusCode::NOT_FOUND);

	// Delete sole referencing object -> probe returns 404
	ctx.client
		.delete_object()
		.bucket(&bucket)
		.key("obj-a")
		.send()
		.await
		.unwrap();

	for (algo, hex_digest) in [
		("sha1", &sha1_hex),
		("sha256", &sha256_hex),
		("blake3", &blake3_hex),
	] {
		let resp = probe_digest(&ctx, &bucket, algo, hex_digest, payload.len()).await;
		assert_eq!(
			resp.status(),
			StatusCode::NOT_FOUND,
			"probe should 404 after delete for {}",
			algo
		);
	}
}

#[tokio::test]
async fn test_hash_index_multiple_objects_same_digest() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("hash-index-multi-ref");
	enable_hash_index(&ctx, &bucket, &["BLAKE3", "SHA256"]).await;

	let payload = b"shared content across two keys".to_vec();
	let (_, sha256_hex, blake3_hex, _, _, _) = compute_hex_and_b64(&payload);

	for key in ["key-1", "key-2"] {
		ctx.client
			.put_object()
			.bucket(&bucket)
			.key(key)
			.body(payload.clone().into())
			.send()
			.await
			.unwrap();
	}

	// Delete 1 of 2 referencing objects -> probe still returns 200
	ctx.client
		.delete_object()
		.bucket(&bucket)
		.key("key-1")
		.send()
		.await
		.unwrap();

	let resp = probe_digest(&ctx, &bucket, "blake3", &blake3_hex, payload.len()).await;
	assert_eq!(resp.status(), StatusCode::OK);
	let resp = probe_digest(&ctx, &bucket, "sha256", &sha256_hex, payload.len()).await;
	assert_eq!(resp.status(), StatusCode::OK);

	// Delete 2nd referencing object -> probe returns 404
	ctx.client
		.delete_object()
		.bucket(&bucket)
		.key("key-2")
		.send()
		.await
		.unwrap();

	let resp = probe_digest(&ctx, &bucket, "blake3", &blake3_hex, payload.len()).await;
	assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_non_cas_bucket_zero_hash_index_writes() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("non-cas-bucket");

	let payload = b"non-cas object with explicit sha256".to_vec();
	let (_, sha256_hex, _, _, sha256_b64, _) = compute_hex_and_b64(&payload);

	let put_resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("plain.bin")
		.signed_header("x-amz-checksum-sha256", &sha256_b64)
		.body(payload.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(put_resp.status(), StatusCode::OK);
	assert_eq!(
		put_resp.headers()["x-amz-checksum-sha256"],
		sha256_b64.as_str()
	);

	// Non-CAS bucket has no hashIndexAlgos: probe returns 404 even though SHA256 was stored
	let resp = probe_digest(&ctx, &bucket, "sha256", &sha256_hex, payload.len()).await;
	assert_eq!(resp.status(), StatusCode::NOT_FOUND);

	// Delete also incurs zero hash_index writes
	ctx.client
		.delete_object()
		.bucket(&bucket)
		.key("plain.bin")
		.send()
		.await
		.unwrap();
}

#[tokio::test]
async fn test_hash_index_malformed_probe_queries() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("hash-index-malformed");

	// 1. Unsupported checksum-algo
	let resp = probe_digest(&ctx, &bucket, "crc32", "00000000", 10).await;
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	let resp = probe_digest(&ctx, &bucket, "md5", &"aa".repeat(16), 10).await;
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	// 2. Invalid hex
	let resp = probe_digest(&ctx, &bucket, "sha256", "not-valid-hex!", 10).await;
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	// 3. Wrong digest length for algorithm
	let resp = probe_digest(&ctx, &bucket, "sha256", &"aa".repeat(20), 10).await;
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	let resp = probe_digest(&ctx, &bucket, "sha1", &"aa".repeat(32), 10).await;
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	let resp = probe_digest(&ctx, &bucket, "blake3", &"aa".repeat(16), 10).await;
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	// 4. Missing size parameter
	let resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::HEAD)
		.path("")
		.query_param("checksum-algo", Some("sha256"))
		.query_param("checksum", Some(&"aa".repeat(32)))
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	// 5. Non-numeric size parameter
	let resp = ctx
		.custom_request
		.builder(bucket)
		.method(Method::HEAD)
		.path("")
		.query_param("checksum-algo", Some("sha256"))
		.query_param("checksum", Some(&"aa".repeat(32)))
		.query_param("size", Some("not-a-number"))
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_hash_index_ssec_not_indexed() {
	const SSEC_KEY: &str = "u8zCfnEyt5Imo/krN+sxA1DQXxLWtPJavU6T6gOVj1Y=";
	const SSEC_KEY_MD5: &str = "jMGbs3GyZkYjJUP6q5jA7g==";

	let ctx = common::context();
	let bucket = ctx.create_bucket("hash-index-ssec");
	enable_hash_index(&ctx, &bucket, &["SHA1", "SHA256", "BLAKE3"]).await;

	let payload = b"sse-c encrypted object must never be indexed in hash_index".to_vec();
	let (sha1_hex, sha256_hex, blake3_hex, _, _, _) = compute_hex_and_b64(&payload);

	ctx.client
		.put_object()
		.bucket(&bucket)
		.key("secret.bin")
		.sse_customer_algorithm("AES256")
		.sse_customer_key(SSEC_KEY)
		.sse_customer_key_md5(SSEC_KEY_MD5)
		.body(payload.clone().into())
		.send()
		.await
		.unwrap();

	for (algo, hex_digest) in [
		("sha1", &sha1_hex),
		("sha256", &sha256_hex),
		("blake3", &blake3_hex),
	] {
		let resp = probe_digest(&ctx, &bucket, algo, hex_digest, payload.len()).await;
		assert_eq!(
			resp.status(),
			StatusCode::NOT_FOUND,
			"SSE-C object should not be indexed for {}",
			algo
		);
	}
}

fn b64_to_hex(b64: &str) -> String {
	hex::encode(BASE64_STANDARD.decode(b64).expect("valid base64"))
}

async fn probe_on_requester(
	req: &CustomRequester,
	bucket: &str,
	algo: &str,
	hex_digest: &str,
	size: usize,
) -> hyper::Response<http_body_util::Full<bytes::Bytes>> {
	req.builder(bucket.to_string())
		.method(Method::HEAD)
		.path("")
		.query_param("checksum-algo", Some(algo))
		.query_param("checksum", Some(hex_digest))
		.query_param("size", Some(size.to_string()))
		.send()
		.await
		.unwrap()
}

async fn assert_probe_hit(
	req: &CustomRequester,
	bucket: &str,
	truth: &crate::common::verifiable_load::GroundTruthDigest,
) {
	let algos = [
		("sha1", b64_to_hex(&truth.sha1_b64)),
		("sha256", b64_to_hex(&truth.sha256_b64)),
		("blake3", b64_to_hex(&truth.blake3_b64)),
	];
	for (algo, hex_digest) in &algos {
		let resp = probe_on_requester(req, bucket, algo, hex_digest, truth.size).await;
		assert_eq!(
			resp.status(),
			StatusCode::OK,
			"expected 200 OK for {} ({})",
			truth.key,
			algo
		);
		assert_eq!(
			resp.headers()[hyper::header::CONTENT_LENGTH],
			truth.size.to_string().as_str()
		);
		assert_eq!(
			resp.headers()["x-amz-checksum-sha1"],
			truth.sha1_b64.as_str()
		);
		assert_eq!(
			resp.headers()["x-amz-checksum-sha256"],
			truth.sha256_b64.as_str()
		);
		assert_eq!(
			resp.headers()["x-amz-checksum-blake3"],
			truth.blake3_b64.as_str()
		);
	}
}

#[tokio::test]
async fn test_hash_index_3node_rf3_crdt_convergence_and_failover() {
	let cluster = TestCluster::start(3, "lmdb").await;
	let bucket = cluster.create_bucket("hash-index-cluster");

	// Enable hashIndexAlgos via Admin API on Node 0
	let node0 = &cluster.nodes[0];
	let info: serde_json::Value = cluster
		.admin_client
		.get(format!(
			"{}/v2/GetBucketInfo?globalAlias={}",
			node0.admin_uri(),
			bucket
		))
		.bearer_auth(&node0.admin_token)
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	let bucket_id = info["id"].as_str().unwrap();

	let updated: serde_json::Value = cluster
		.admin_client
		.post(format!(
			"{}/v2/UpdateBucket?id={}",
			node0.admin_uri(),
			bucket_id
		))
		.bearer_auth(&node0.admin_token)
		.json(&serde_json::json!({
			"hashIndexAlgos": ["SHA1", "SHA256", "BLAKE3"]
		}))
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	assert_eq!(
		updated["hashIndexAlgos"],
		serde_json::json!(["SHA1", "SHA256", "BLAKE3"])
	);

	// Allow full-replication bucket_table update to settle across all 3 nodes
	tokio::time::sleep(std::time::Duration::from_millis(300)).await;

	let req0 = cluster.requester(0);
	let req1 = cluster.requester(1);
	let req2 = cluster.requester(2);

	// Upload verifiable corpus payloads (inline + multi-block) on Node 0
	let p_inline = generate_payload("inline-512", 512, 101, PayloadPattern::Incompressible);
	let p_comp = generate_payload("comp-3072", 3072, 102, PayloadPattern::Compressible);
	let p_block = generate_payload(
		"block-256k",
		256 * 1024,
		103,
		PayloadPattern::Incompressible,
	);

	for p in [&p_inline, &p_comp, &p_block] {
		let put = req0
			.builder(bucket.clone())
			.method(Method::PUT)
			.path(&p.truth.key)
			.body(p.bytes.clone())
			.send()
			.await
			.unwrap();
		assert_eq!(put.status(), StatusCode::OK);
	}

	// Probe on Nodes 1 and 2 -> 200 OK + all stored x-amz-checksum-* headers
	for req in [&req1, &req2] {
		for p in [&p_inline, &p_comp, &p_block] {
			assert_probe_hit(req, &bucket, &p.truth).await;
		}
	}

	// Kill Node 2 with SIGKILL
	cluster.kill_node(2);

	// Upload a new payload on Node 0 and delete comp-3072 on Node 1 during outage
	let p_outage = generate_payload(
		"during-outage.bin",
		64 * 1024,
		104,
		PayloadPattern::Compressible,
	);
	let put_outage = req0
		.builder(bucket.clone())
		.method(Method::PUT)
		.path(&p_outage.truth.key)
		.body(p_outage.bytes.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(put_outage.status(), StatusCode::OK);

	let del_comp = req1
		.builder(bucket.clone())
		.method(Method::DELETE)
		.path(&p_comp.truth.key)
		.send()
		.await
		.unwrap();
	assert_eq!(del_comp.status(), StatusCode::NO_CONTENT);

	// Restart Node 2 and wait for cluster health + CRDT anti-entropy convergence
	cluster.restart_node(2);
	cluster.wait_healthy().await;

	// Kill Node 0 with SIGKILL; Nodes 1 and 2 must have converged
	cluster.kill_node(0);

	// Poll briefly for anti-entropy sync on Node 2 before asserting convergence
	let req2_after = cluster.requester(2);
	let outage_b3_hex = b64_to_hex(&p_outage.truth.blake3_b64);
	let comp_b3_hex = b64_to_hex(&p_comp.truth.blake3_b64);
	let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
	loop {
		let r_hit = probe_on_requester(
			&req2_after,
			&bucket,
			"blake3",
			&outage_b3_hex,
			p_outage.truth.size,
		)
		.await;
		let r_miss = probe_on_requester(
			&req2_after,
			&bucket,
			"blake3",
			&comp_b3_hex,
			p_comp.truth.size,
		)
		.await;
		if r_hit.status() == StatusCode::OK && r_miss.status() == StatusCode::NOT_FOUND {
			break;
		}
		assert!(
			std::time::Instant::now() < deadline,
			"Node 2 did not converge within 15s (outage={}, comp={})",
			r_hit.status(),
			r_miss.status()
		);
		tokio::time::sleep(std::time::Duration::from_millis(200)).await;
	}

	for req in [&req1, &req2_after] {
		assert_probe_hit(req, &bucket, &p_inline.truth).await;
		assert_probe_hit(req, &bucket, &p_block.truth).await;
		assert_probe_hit(req, &bucket, &p_outage.truth).await;
		for (algo, hex_digest) in [
			("sha1", b64_to_hex(&p_comp.truth.sha1_b64)),
			("sha256", b64_to_hex(&p_comp.truth.sha256_b64)),
			("blake3", b64_to_hex(&p_comp.truth.blake3_b64)),
		] {
			let resp = probe_on_requester(req, &bucket, algo, &hex_digest, p_comp.truth.size).await;
			assert_eq!(
				resp.status(),
				StatusCode::NOT_FOUND,
				"deleted comp-3072 should 404 for {}",
				algo
			);
		}
	}
}

#[tokio::test]
async fn test_repair_adds_older_objects_to_the_hash_index() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("hash-index-backfill");

	let payload = b"written before the hash index was enabled".to_vec();
	let (_, sha256_hex, blake3_hex, _, _, blake3_b64) = compute_hex_and_b64(&payload);
	let put = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("older")
		.signed_header("x-amz-checksum-blake3", &blake3_b64)
		.body(payload.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(put.status(), StatusCode::OK);

	enable_hash_index(&ctx, &bucket, &["BLAKE3", "SHA256"]).await;
	let resp = probe_digest(&ctx, &bucket, "blake3", &blake3_hex, payload.len()).await;
	assert_eq!(resp.status(), StatusCode::NOT_FOUND);

	ctx.garage
		.command()
		.args(["repair", "--yes", "hash-index"])
		.quiet()
		.expect_success_status("repair hash-index");

	// The repair runs in the background
	let mut status = StatusCode::NOT_FOUND;
	for _ in 0..100 {
		status = probe_digest(&ctx, &bucket, "blake3", &blake3_hex, payload.len())
			.await
			.status();
		if status == StatusCode::OK {
			break;
		}
		tokio::time::sleep(std::time::Duration::from_millis(100)).await;
	}
	assert_eq!(status, StatusCode::OK);

	// No SHA-256 was stored with the object, so it cannot be found by it
	let resp = probe_digest(&ctx, &bucket, "sha256", &sha256_hex, payload.len()).await;
	assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}
