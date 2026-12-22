// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::common;
use crate::common::cluster::TestCluster;
use crate::common::custom_requester::CustomRequester;
use crate::common::verifiable_load::{generate_payload, PayloadPattern};
use base64::prelude::*;
use garage_block::manager::INLINE_THRESHOLD;
use http_body_util::BodyExt;
use hyper::{Method, StatusCode};
use sha1::Sha1;
use sha2::{Digest, Sha256};

fn compute_digests(data: &[u8]) -> (String, String, String, String, String, String) {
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

async fn get_bucket_id(ctx: &common::Context, bucket: &str) -> String {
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
	info["id"].as_str().unwrap().to_string()
}

async fn enable_hash_index(ctx: &common::Context, bucket_id: &str, algos: &[&str]) {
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

async fn inspect_object_blocks(ctx: &common::Context, bucket_id: &str, key: &str) -> Vec<String> {
	let info: serde_json::Value = ctx
		.admin_get(&format!("InspectObject?bucketId={}&key={}", bucket_id, key))
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	let versions = info["versions"].as_array().unwrap();
	let latest = versions.last().unwrap();
	latest["blocks"]
		.as_array()
		.unwrap()
		.iter()
		.map(|b| b["hash"].as_str().unwrap().to_string())
		.collect()
}

async fn get_block_refcount(ctx: &common::Context, block_hash: &str) -> u64 {
	let resp: serde_json::Value = ctx
		.admin_post("GetBlockInfo?node=*")
		.json(&serde_json::json!({ "blockHash": block_hash }))
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	let success = resp["success"].as_object().unwrap();
	let (_node_id, info) = success.iter().next().unwrap();
	info["refcount"].as_u64().unwrap()
}

#[tokio::test]
async fn test_link_by_hash_block_backed_lifecycle_and_refcounts() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("link-by-hash-blocks");
	let bucket_id = get_bucket_id(&ctx, &bucket).await;
	enable_hash_index(&ctx, &bucket_id, &["SHA1", "SHA256", "BLAKE3"]).await;

	// Create a payload larger than INLINE_THRESHOLD so it is block-backed.
	let size = INLINE_THRESHOLD + 64 * 1024;
	let payload: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) % 251) as u8).collect();
	let (sha1_hex, _sha256_hex, blake3_hex, _sha1_b64, sha256_b64, blake3_b64) =
		compute_digests(&payload);

	// 1. Upload nsA/obj_2
	let put_resp = ctx
		.client
		.put_object()
		.bucket(&bucket)
		.key("nsA/obj_2")
		.body(payload.clone().into())
		.send()
		.await
		.unwrap();
	let expected_etag = put_resp.e_tag().unwrap().to_string();

	let block_hashes = inspect_object_blocks(&ctx, &bucket_id, "nsA/obj_2").await;
	assert!(!block_hashes.is_empty());
	for h in &block_hashes {
		assert_eq!(get_block_refcount(&ctx, h).await, 1);
	}

	// 2. Link nsB/obj_5 by SHA1 + exact size + secondary BLAKE3 verification (0 payload bytes)
	let link_resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("nsB/obj_5")
		.signed_header("x-amz-link-checksum-sha1", &sha1_hex)
		.signed_header("x-amz-link-size", payload.len().to_string())
		.signed_header("x-amz-link-verify-blake3", &blake3_hex)
		.signed_header("content-length", "0")
		.send()
		.await
		.unwrap();

	assert_eq!(link_resp.status(), StatusCode::OK);
	assert_eq!(link_resp.headers()["etag"], expected_etag.as_str());
	assert!(link_resp.headers().contains_key("x-amz-version-id"));
	assert_eq!(
		link_resp.headers()["x-amz-checksum-blake3"],
		blake3_b64.as_str()
	);
	assert_eq!(
		link_resp.headers()["x-amz-checksum-sha256"],
		sha256_b64.as_str()
	);

	// Verify nsB/obj_5 shares the exact same physical blocks (0 new blocks, refcount = 2)
	let block_hashes_b = inspect_object_blocks(&ctx, &bucket_id, "nsB/obj_5").await;
	assert_eq!(block_hashes_b, block_hashes);
	for h in &block_hashes {
		assert_eq!(get_block_refcount(&ctx, h).await, 2);
	}

	// Verify GET nsB/obj_5 serves identical bytes
	let get_b = ctx
		.client
		.get_object()
		.bucket(&bucket)
		.key("nsB/obj_5")
		.send()
		.await
		.unwrap();
	let bytes_b = get_b.body.collect().await.unwrap().into_bytes();
	assert_eq!(bytes_b.as_ref(), payload.as_slice());

	// 3. Delete nsA/obj_2 -> nsB/obj_5 remains readable, block refcount drops to 1
	ctx.client
		.delete_object()
		.bucket(&bucket)
		.key("nsA/obj_2")
		.send()
		.await
		.unwrap();

	// the references of the deleted version are dropped by the table's
	// propagation, a moment after the delete returns: wait for it
	for h in &block_hashes {
		for _ in 0..100 {
			if get_block_refcount(&ctx, h).await == 1 {
				break;
			}
			tokio::time::sleep(std::time::Duration::from_millis(100)).await;
		}
		assert_eq!(get_block_refcount(&ctx, h).await, 1);
	}

	let get_b_after_del = ctx
		.client
		.get_object()
		.bucket(&bucket)
		.key("nsB/obj_5")
		.send()
		.await
		.unwrap();
	let bytes_b_after_del = get_b_after_del.body.collect().await.unwrap().into_bytes();
	assert_eq!(bytes_b_after_del.as_ref(), payload.as_slice());

	// 4. Delete nsB/obj_5 -> block refcount drops to 0 (Deletable)
	ctx.client
		.delete_object()
		.bucket(&bucket)
		.key("nsB/obj_5")
		.send()
		.await
		.unwrap();

	for h in &block_hashes {
		assert_eq!(get_block_refcount(&ctx, h).await, 0);
	}

	// 5. Linking to a deleted object fails closed with 412 Precondition Failed
	let deleted_link = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("nsC/obj_6")
		.signed_header("x-amz-link-checksum-blake3", &blake3_b64)
		.signed_header("x-amz-link-size", payload.len().to_string())
		.signed_header("content-length", "0")
		.send()
		.await
		.unwrap();
	assert_eq!(deleted_link.status(), StatusCode::PRECONDITION_FAILED);
	assert!(ctx
		.client
		.head_object()
		.bucket(&bucket)
		.key("nsC/obj_6")
		.send()
		.await
		.is_err());
}

#[tokio::test]
async fn test_link_by_hash_inline_errors_and_validation() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("link-by-hash-inline");
	let bucket_id = get_bucket_id(&ctx, &bucket).await;
	enable_hash_index(&ctx, &bucket_id, &["SHA1", "SHA256", "BLAKE3"]).await;

	let payload = b"small inline payload for link-by-hash tests".to_vec();
	let (sha1_hex, sha256_hex, blake3_hex, _sha1_b64, sha256_b64, blake3_b64) =
		compute_digests(&payload);

	ctx.client
		.put_object()
		.bucket(&bucket)
		.key("src/inline.txt")
		.body(payload.clone().into())
		.send()
		.await
		.unwrap();

	// 1. Miss returns 412 Precondition Failed without creating target object
	let miss_resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("dst/miss.txt")
		.signed_header("x-amz-link-checksum-blake3", hex::encode([0xabu8; 32]))
		.signed_header("x-amz-link-size", payload.len().to_string())
		.signed_header("content-length", "0")
		.send()
		.await
		.unwrap();
	assert_eq!(miss_resp.status(), StatusCode::PRECONDITION_FAILED);
	assert!(ctx
		.client
		.head_object()
		.bucket(&bucket)
		.key("dst/miss.txt")
		.send()
		.await
		.is_err());

	// 2. Wrong x-amz-link-size with matching SHA1 misses with 412 Precondition Failed
	let wrong_size = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("dst/wrong-size.txt")
		.signed_header("x-amz-link-checksum-sha1", &sha1_hex)
		.signed_header("x-amz-link-verify-sha256", &sha256_hex)
		.signed_header("x-amz-link-size", (payload.len() + 1).to_string())
		.signed_header("content-length", "0")
		.send()
		.await
		.unwrap();
	assert_eq!(wrong_size.status(), StatusCode::PRECONDITION_FAILED);

	// 3. SHA1 link with wrong secondary x-amz-link-verify-blake3 returns 400 BadDigest
	let bad_verify = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("dst/bad-verify.txt")
		.signed_header("x-amz-link-checksum-sha1", &sha1_hex)
		.signed_header("x-amz-link-size", payload.len().to_string())
		.signed_header("x-amz-link-verify-blake3", hex::encode([0xcdu8; 32]))
		.signed_header("content-length", "0")
		.send()
		.await
		.unwrap();
	assert_eq!(bad_verify.status(), StatusCode::BAD_REQUEST);
	let body_bytes = bad_verify.into_body().collect().await.unwrap().to_bytes();
	let body_str = std::str::from_utf8(&body_bytes).unwrap();
	assert!(
		body_str.contains("BadDigest"),
		"unexpected body: {}",
		body_str
	);
	assert!(ctx
		.client
		.head_object()
		.bucket(&bucket)
		.key("dst/bad-verify.txt")
		.send()
		.await
		.is_err());

	// 4. Non-zero body rejected with 400 BadRequest
	let non_zero_body = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("dst/non-zero.txt")
		.signed_header("x-amz-link-checksum-blake3", &blake3_hex)
		.signed_header("x-amz-link-size", payload.len().to_string())
		.body(b"unexpected body".to_vec())
		.send()
		.await
		.unwrap();
	assert_eq!(non_zero_body.status(), StatusCode::BAD_REQUEST);

	// 5. Missing x-amz-link-size rejected with 400 BadRequest
	let missing_size = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("dst/missing-size.txt")
		.signed_header("x-amz-link-checksum-sha256", &sha256_hex)
		.signed_header("content-length", "0")
		.send()
		.await
		.unwrap();
	assert_eq!(missing_size.status(), StatusCode::BAD_REQUEST);

	// 6. Successful inline link via base64 SHA256
	let ok_resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("dst/inline.txt")
		.signed_header("x-amz-link-checksum-sha256", &sha256_b64)
		.signed_header("x-amz-link-size", payload.len().to_string())
		.signed_header("content-length", "0")
		.send()
		.await
		.unwrap();
	assert_eq!(ok_resp.status(), StatusCode::OK);
	assert_eq!(
		ok_resp.headers()["x-amz-checksum-blake3"],
		blake3_b64.as_str()
	);
	assert_eq!(
		ok_resp.headers()["x-amz-checksum-sha256"],
		sha256_b64.as_str()
	);

	let get_inline = ctx
		.client
		.get_object()
		.bucket(&bucket)
		.key("dst/inline.txt")
		.send()
		.await
		.unwrap();
	let got_bytes = get_inline.body.collect().await.unwrap().into_bytes();
	assert_eq!(got_bytes.as_ref(), payload.as_slice());

	// 7. Multiple x-amz-link-checksum-* headers rejected with 400 BadRequest
	let multi_algo = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("dst/multi-algo.txt")
		.signed_header("x-amz-link-checksum-blake3", &blake3_b64)
		.signed_header("x-amz-link-checksum-sha256", &sha256_b64)
		.signed_header("x-amz-link-size", payload.len().to_string())
		.signed_header("content-length", "0")
		.send()
		.await
		.unwrap();
	assert_eq!(multi_algo.status(), StatusCode::BAD_REQUEST);

	// 8. x-amz-link-size without x-amz-link-checksum-* rejected with 400 BadRequest
	let size_only = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("dst/size-only.txt")
		.signed_header("x-amz-link-size", payload.len().to_string())
		.signed_header("content-length", "0")
		.send()
		.await
		.unwrap();
	assert_eq!(size_only.status(), StatusCode::BAD_REQUEST);

	// 9. Self-link / overwrite of existing key succeeds and preserves readability
	let self_link = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("dst/inline.txt")
		.signed_header("x-amz-link-checksum-blake3", &blake3_b64)
		.signed_header("x-amz-link-size", payload.len().to_string())
		.signed_header("content-length", "0")
		.send()
		.await
		.unwrap();
	assert_eq!(self_link.status(), StatusCode::OK);
	let get_self = ctx
		.client
		.get_object()
		.bucket(&bucket)
		.key("dst/inline.txt")
		.send()
		.await
		.unwrap();
	assert_eq!(
		get_self.body.collect().await.unwrap().into_bytes().as_ref(),
		payload.as_slice()
	);
}

#[tokio::test]
async fn test_link_by_hash_concurrent_delete_race() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("link-by-hash-race");
	let bucket_id = get_bucket_id(&ctx, &bucket).await;
	enable_hash_index(&ctx, &bucket_id, &["BLAKE3", "SHA256"]).await;

	let block_size = INLINE_THRESHOLD + 32 * 1024;

	for i in 0..12u64 {
		let p = generate_payload(
			format!("race-src-{}", i),
			block_size,
			500 + i,
			PayloadPattern::Incompressible,
		);
		let dst_key = format!("race-dst-{}", i);

		ctx.client
			.put_object()
			.bucket(&bucket)
			.key(&p.truth.key)
			.body(p.bytes.clone().into())
			.send()
			.await
			.unwrap();

		let del_fut = ctx
			.client
			.delete_object()
			.bucket(&bucket)
			.key(&p.truth.key)
			.send();
		let mut link_builder = ctx.custom_request.builder(bucket.clone());
		let link_fut = link_builder
			.method(Method::PUT)
			.path(&dst_key)
			.signed_header("x-amz-link-checksum-blake3", &p.truth.blake3_b64)
			.signed_header("x-amz-link-size", p.truth.size.to_string())
			.signed_header("content-length", "0")
			.send();

		let (del_res, link_res) = tokio::join!(del_fut, link_fut);
		del_res.unwrap();
		let link_resp = link_res.unwrap();

		if link_resp.status() == StatusCode::OK {
			// If LinkByHash succeeded, GetObject MUST return exact bytes.
			let got = ctx
				.client
				.get_object()
				.bucket(&bucket)
				.key(&dst_key)
				.send()
				.await
				.unwrap_or_else(|e| {
					panic!(
						"iter {}: LinkByHash returned 200 OK but GetObject failed: {:?}",
						i, e
					)
				});
			let got_bytes = got.body.collect().await.unwrap().into_bytes();
			assert_eq!(got_bytes.as_ref(), p.bytes.as_slice());
		} else {
			// Otherwise LinkByHash MUST fail closed with 412 and leave no dangling object.
			assert_eq!(
				link_resp.status(),
				StatusCode::PRECONDITION_FAILED,
				"iter {}: unexpected status {}",
				i,
				link_resp.status()
			);
			assert!(
				ctx.client
					.head_object()
					.bucket(&bucket)
					.key(&dst_key)
					.send()
					.await
					.is_err(),
				"iter {}: dangling object created after 412",
				i
			);
		}
	}
}

async fn assert_cluster_get_matches(
	req: &CustomRequester,
	bucket: &str,
	key: &str,
	expected_bytes: &[u8],
	expected_blake3_b64: &str,
	expected_sha256_b64: &str,
) {
	let resp = req
		.builder(bucket.to_string())
		.method(Method::GET)
		.path(key)
		.signed_header("x-amz-checksum-mode", "ENABLED")
		.send()
		.await
		.unwrap();
	if resp.status() != StatusCode::OK {
		let status = resp.status();
		let body = resp.into_body().collect().await.unwrap().to_bytes();
		panic!(
			"GET {} failed with {}: {}",
			key,
			status,
			String::from_utf8_lossy(&body)
		);
	}
	assert_eq!(resp.headers()["x-amz-checksum-blake3"], expected_blake3_b64);
	assert_eq!(resp.headers()["x-amz-checksum-sha256"], expected_sha256_b64);
	let body = resp.into_body().collect().await.unwrap().to_bytes();
	assert_eq!(body.as_ref(), expected_bytes);
}

#[tokio::test]
async fn test_link_by_hash_3node_rf3_cluster_and_failover() {
	let cluster = TestCluster::start(3, "lmdb").await;
	let bucket = cluster.create_bucket("link-by-hash-cluster");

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
	tokio::time::sleep(std::time::Duration::from_millis(300)).await;

	let req0 = cluster.requester(0);
	let req1 = cluster.requester(1);
	let req2 = cluster.requester(2);

	let p_inline = generate_payload("src/inline.bin", 512, 701, PayloadPattern::Incompressible);
	let p_block = generate_payload(
		"src/block.bin",
		INLINE_THRESHOLD + 64 * 1024,
		702,
		PayloadPattern::Compressible,
	);

	// 1. Upload verifiable payloads on Node 0
	for p in [&p_inline, &p_block] {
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

	// 2. LinkByHash (BLAKE3 and SHA1 + x-amz-link-verify-blake3) on Node 1
	let link_inline = req1
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("linked/inline-b3")
		.signed_header("x-amz-link-checksum-blake3", &p_inline.truth.blake3_b64)
		.signed_header("x-amz-link-size", p_inline.truth.size.to_string())
		.signed_header("content-length", "0")
		.send()
		.await
		.unwrap();
	assert_eq!(link_inline.status(), StatusCode::OK);
	assert_eq!(
		link_inline.headers()["x-amz-checksum-blake3"],
		p_inline.truth.blake3_b64.as_str()
	);
	assert_eq!(
		link_inline.headers()["x-amz-checksum-sha256"],
		p_inline.truth.sha256_b64.as_str()
	);

	let link_block_b3 = req1
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("linked/block-b3")
		.signed_header("x-amz-link-checksum-blake3", &p_block.truth.blake3_b64)
		.signed_header("x-amz-link-size", p_block.truth.size.to_string())
		.signed_header("content-length", "0")
		.send()
		.await
		.unwrap();
	assert_eq!(link_block_b3.status(), StatusCode::OK);

	let link_block_sha1 = req1
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("linked/block-sha1")
		.signed_header("x-amz-link-checksum-sha1", &p_block.truth.sha1_b64)
		.signed_header("x-amz-link-verify-sha256", &p_block.truth.sha256_b64)
		.signed_header("x-amz-link-size", p_block.truth.size.to_string())
		.signed_header("x-amz-link-verify-blake3", &p_block.truth.blake3_b64)
		.signed_header("content-length", "0")
		.send()
		.await
		.unwrap();
	assert_eq!(link_block_sha1.status(), StatusCode::OK);
	assert_eq!(
		link_block_sha1.headers()["x-amz-checksum-blake3"],
		p_block.truth.blake3_b64.as_str()
	);
	assert_eq!(
		link_block_sha1.headers()["x-amz-checksum-sha256"],
		p_block.truth.sha256_b64.as_str()
	);

	// 3. Delete source objects on Node 2
	for p in [&p_inline, &p_block] {
		let del = req2
			.builder(bucket.clone())
			.method(Method::DELETE)
			.path(&p.truth.key)
			.send()
			.await
			.unwrap();
		assert_eq!(del.status(), StatusCode::NO_CONTENT);
	}

	// 4. Verify linked objects on Nodes 0 and 1
	for req in [&req0, &req1] {
		assert_cluster_get_matches(
			req,
			&bucket,
			"linked/inline-b3",
			&p_inline.bytes,
			&p_inline.truth.blake3_b64,
			&p_inline.truth.sha256_b64,
		)
		.await;
		assert_cluster_get_matches(
			req,
			&bucket,
			"linked/block-b3",
			&p_block.bytes,
			&p_block.truth.blake3_b64,
			&p_block.truth.sha256_b64,
		)
		.await;
		assert_cluster_get_matches(
			req,
			&bucket,
			"linked/block-sha1",
			&p_block.bytes,
			&p_block.truth.blake3_b64,
			&p_block.truth.sha256_b64,
		)
		.await;
	}

	// 5. SIGKILL Node 2 and verify Nodes 0 and 1 still serve linked objects
	cluster.kill_node(2);
	for req in [&req0, &req1] {
		assert_cluster_get_matches(
			req,
			&bucket,
			"linked/block-sha1",
			&p_block.bytes,
			&p_block.truth.blake3_b64,
			&p_block.truth.sha256_b64,
		)
		.await;
	}

	// 6. Restart Node 2 + wait_healthy, then SIGKILL Node 0 and verify Nodes 1 and 2
	cluster.restart_node(2);
	cluster.wait_healthy().await;
	cluster.kill_node(0);

	let req2_after = cluster.requester(2);
	for req in [&req1, &req2_after] {
		assert_cluster_get_matches(
			req,
			&bucket,
			"linked/inline-b3",
			&p_inline.bytes,
			&p_inline.truth.blake3_b64,
			&p_inline.truth.sha256_b64,
		)
		.await;
		assert_cluster_get_matches(
			req,
			&bucket,
			"linked/block-b3",
			&p_block.bytes,
			&p_block.truth.blake3_b64,
			&p_block.truth.sha256_b64,
		)
		.await;
		assert_cluster_get_matches(
			req,
			&bucket,
			"linked/block-sha1",
			&p_block.bytes,
			&p_block.truth.blake3_b64,
			&p_block.truth.sha256_b64,
		)
		.await;
	}
}
