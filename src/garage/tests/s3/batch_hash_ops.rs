// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

// Indices are reported in assertion messages
#![allow(clippy::needless_range_loop)]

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

async fn post_batch_json_with_requester(
	requester: &CustomRequester,
	bucket: &str,
	query_flag: &str,
	body_bytes: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
	let mut last_err = None;
	for _ in 0..3 {
		match requester
			.builder(bucket.to_string())
			.method(Method::POST)
			.query_param(query_flag, None::<&str>)
			.signed_header("content-type", "application/json")
			.body(body_bytes.clone())
			.send()
			.await
		{
			Ok(resp) => {
				let status = resp.status();
				let bytes = resp
					.into_body()
					.collect()
					.await
					.unwrap()
					.to_bytes()
					.to_vec();
				return (status, bytes);
			}
			Err(e) => {
				last_err = Some(e);
				tokio::time::sleep(std::time::Duration::from_millis(50)).await;
			}
		}
	}
	panic!("post_batch_json failed after retries: {:?}", last_err);
}

async fn post_batch_json(
	ctx: &common::Context,
	bucket: &str,
	query_flag: &str,
	body_bytes: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
	post_batch_json_with_requester(&ctx.custom_request, bucket, query_flag, body_bytes).await
}

#[tokio::test]
async fn test_batch_hash_probe_and_link_1000_items() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("batch-hash-ops-1k");
	let bucket_id = get_bucket_id(&ctx, &bucket).await;
	enable_hash_index(&ctx, &bucket_id, &["SHA1", "SHA256", "BLAKE3"]).await;

	// Upload one inline source object and one block-backed source object.
	let inline_payload = b"batch-hash-ops inline source payload".to_vec();
	let (in_sha1_hex, in_sha256_hex, in_blake3_hex, in_sha1_b64, _in_sha256_b64, in_blake3_b64) =
		compute_digests(&inline_payload);
	ctx.client
		.put_object()
		.bucket(&bucket)
		.key("src/inline")
		.body(inline_payload.clone().into())
		.send()
		.await
		.unwrap();

	let block_size = INLINE_THRESHOLD + 8192;
	let block_payload: Vec<u8> = (0..block_size)
		.map(|i| ((i * 17 + 3) % 251) as u8)
		.collect();
	let (
		_blk_sha1_hex,
		blk_sha256_hex,
		blk_blake3_hex,
		_blk_sha1_b64,
		blk_sha256_b64,
		blk_blake3_b64,
	) = compute_digests(&block_payload);
	ctx.client
		.put_object()
		.bucket(&bucket)
		.key("src/block")
		.body(block_payload.clone().into())
		.send()
		.await
		.unwrap();

	// 1. Batch probe 1,000 items (500 present alternating inline/block & hex/base64, 500 missing).
	let mut probe_items = Vec::with_capacity(1000);
	for i in 0..1000 {
		if i % 2 == 0 {
			if (i / 2) % 2 == 0 {
				probe_items.push(serde_json::json!({
					"algo": "blake3",
					"digest": if i % 4 == 0 { &in_blake3_hex } else { &in_blake3_b64 },
					"size": inline_payload.len(),
				}));
			} else {
				probe_items.push(serde_json::json!({
					"algo": "sha256",
					"digest": if i % 4 == 2 { &blk_sha256_hex } else { &blk_sha256_b64 },
					"size": block_payload.len(),
				}));
			}
		} else {
			let missing_digest = format!("{:064x}", i + 1);
			probe_items.push(serde_json::json!({
				"algo": "blake3",
				"digest": missing_digest,
				"size": 1234,
			}));
		}
	}
	let probe_body = serde_json::to_vec(&serde_json::json!({ "items": probe_items })).unwrap();
	let (probe_status, probe_resp_bytes) =
		post_batch_json(&ctx, &bucket, "hash-probe", probe_body).await;
	assert_eq!(probe_status, StatusCode::OK);
	let probe_json: serde_json::Value = serde_json::from_slice(&probe_resp_bytes).unwrap();
	let probe_results = probe_json["results"].as_array().unwrap();
	assert_eq!(probe_results.len(), 1000);

	for (i, res) in probe_results.iter().enumerate() {
		if i % 2 == 0 {
			assert_eq!(res["present"], true, "item {} should be present", i);
			if (i / 2) % 2 == 0 {
				assert_eq!(res["checksums"]["blake3"], in_blake3_hex);
				assert_eq!(res["checksums"]["sha256"], in_sha256_hex);
				assert_eq!(res["checksums"]["sha1"], in_sha1_hex);
			} else {
				assert_eq!(res["checksums"]["blake3"], blk_blake3_hex);
				assert_eq!(res["checksums"]["sha256"], blk_sha256_hex);
			}
		} else {
			assert_eq!(res["present"], false, "item {} should be missing", i);
			assert_eq!(res["checksums"], serde_json::json!({}));
		}
	}

	// 2. Batch link 1,000 items with deterministic mix of linked, missing, and error.
	//    - i % 4 == 0: valid inline link (using sha1 + verify_blake3) -> "linked"
	//    - i % 4 == 1: valid block link (using blake3 + verify_sha256) -> "linked"
	//    - i % 4 == 2: missing digest -> "missing"
	//    - i % 4 == 3:
	//        - if i % 8 == 3: bad secondary digest -> "error"
	//        - if i % 8 == 7: empty target_key -> "error"
	let bad_blake3_hex = "ff".repeat(32);
	let mut link_items = Vec::with_capacity(1000);
	for i in 0..1000 {
		match i % 4 {
			0 => link_items.push(serde_json::json!({
				"target_key": format!("linked/inline/{}", i),
				"algo": "sha1",
				"digest": &in_sha1_b64,
				"size": inline_payload.len(),
				"verify_blake3": &in_blake3_b64,
			})),
			1 => link_items.push(serde_json::json!({
				"target_key": format!("linked/block/{}", i),
				"algo": "blake3",
				"digest": &blk_blake3_b64,
				"size": block_payload.len(),
				"verify_sha256": &blk_sha256_b64,
			})),
			2 => link_items.push(serde_json::json!({
				"target_key": format!("linked/missing/{}", i),
				"algo": "blake3",
				"digest": format!("{:064x}", i + 10000),
				"size": 42,
			})),
			_ => {
				if i % 8 == 3 {
					link_items.push(serde_json::json!({
						"target_key": format!("linked/bad-verify/{}", i),
						"algo": "sha1",
						"digest": &in_sha1_hex,
						"size": inline_payload.len(),
						"verify_blake3": &bad_blake3_hex,
					}));
				} else {
					link_items.push(serde_json::json!({
						"target_key": "",
						"algo": "blake3",
						"digest": &in_blake3_hex,
						"size": inline_payload.len(),
					}));
				}
			}
		}
	}

	let link_body = serde_json::to_vec(&serde_json::json!({ "items": link_items })).unwrap();
	let (link_status, link_resp_bytes) =
		post_batch_json(&ctx, &bucket, "hash-link", link_body).await;
	assert_eq!(link_status, StatusCode::OK);
	let link_json: serde_json::Value = serde_json::from_slice(&link_resp_bytes).unwrap();
	let link_results = link_json["results"].as_array().unwrap();
	assert_eq!(link_results.len(), 1000);

	for (i, res) in link_results.iter().enumerate() {
		match i % 4 {
			0 => {
				assert_eq!(res["status"], "linked", "item {} should be linked", i);
				assert_eq!(res["target_key"], format!("linked/inline/{}", i));
				assert!(res["etag"].as_str().is_some());
				assert!(res["version_id"].as_str().is_some());
				assert_eq!(res["checksums"]["blake3"], in_blake3_hex);
			}
			1 => {
				assert_eq!(res["status"], "linked", "item {} should be linked", i);
				assert_eq!(res["target_key"], format!("linked/block/{}", i));
				assert!(res["etag"].as_str().is_some());
				assert!(res["version_id"].as_str().is_some());
				assert_eq!(res["checksums"]["sha256"], blk_sha256_hex);
			}
			2 => {
				assert_eq!(res["status"], "missing", "item {} should be missing", i);
				assert_eq!(res["target_key"], format!("linked/missing/{}", i));
			}
			_ => {
				assert_eq!(res["status"], "error", "item {} should be error", i);
				assert!(res["error"].as_str().is_some());
			}
		}
	}

	// Spot-check GET on linked inline and block-backed objects.
	let got_inline = ctx
		.client
		.get_object()
		.bucket(&bucket)
		.key("linked/inline/0")
		.send()
		.await
		.unwrap();
	assert_eq!(
		got_inline
			.body
			.collect()
			.await
			.unwrap()
			.into_bytes()
			.as_ref(),
		inline_payload.as_slice()
	);

	let got_block = ctx
		.client
		.get_object()
		.bucket(&bucket)
		.key("linked/block/1")
		.send()
		.await
		.unwrap();
	assert_eq!(
		got_block
			.body
			.collect()
			.await
			.unwrap()
			.into_bytes()
			.as_ref(),
		block_payload.as_slice()
	);

	// Verify failed items were never created.
	assert!(ctx
		.client
		.head_object()
		.bucket(&bucket)
		.key("linked/bad-verify/3")
		.send()
		.await
		.is_err());
	assert!(ctx
		.client
		.head_object()
		.bucket(&bucket)
		.key("linked/missing/2")
		.send()
		.await
		.is_err());
}

#[tokio::test]
async fn test_batch_hash_ops_limits_and_auth() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("batch-hash-ops-limits");
	let bucket_id = get_bucket_id(&ctx, &bucket).await;
	enable_hash_index(&ctx, &bucket_id, &["BLAKE3"]).await;

	// 1. > 2048 items -> 400 Bad Request (both hash-probe and hash-link).
	let dummy_digest = "00".repeat(32);
	let too_many_probe: Vec<_> = (0..2049)
		.map(|_| serde_json::json!({ "algo": "blake3", "digest": &dummy_digest, "size": 1 }))
		.collect();
	let (st, _) = post_batch_json(
		&ctx,
		&bucket,
		"hash-probe",
		serde_json::to_vec(&serde_json::json!({ "items": too_many_probe })).unwrap(),
	)
	.await;
	assert_eq!(st, StatusCode::BAD_REQUEST);

	let too_many_link: Vec<_> = (0..2049)
		.map(|i| {
			serde_json::json!({
				"target_key": format!("k{}", i),
				"algo": "blake3",
				"digest": &dummy_digest,
				"size": 1
			})
		})
		.collect();
	let (st, _) = post_batch_json(
		&ctx,
		&bucket,
		"hash-link",
		serde_json::to_vec(&serde_json::json!({ "items": too_many_link })).unwrap(),
	)
	.await;
	assert_eq!(st, StatusCode::BAD_REQUEST);

	// 2. > 1 MiB body -> 413 Payload Too Large.
	let oversized = vec![b' '; 1_048_577];
	let (st, _) = post_batch_json(&ctx, &bucket, "hash-probe", oversized.clone()).await;
	assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

	let (st, _) = post_batch_json(&ctx, &bucket, "hash-link", oversized).await;
	assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

	// 3. Malformed JSON -> 400 Bad Request.
	let (st, _) = post_batch_json(&ctx, &bucket, "hash-probe", b"{not-json".to_vec()).await;
	assert_eq!(st, StatusCode::BAD_REQUEST);

	// 4. Missing bucket -> 404 Not Found.
	let (st, _) = post_batch_json(
		&ctx,
		"nonexistent-batch-bucket-12345",
		"hash-probe",
		b"{\"items\":[]}".to_vec(),
	)
	.await;
	assert_eq!(st, StatusCode::NOT_FOUND);

	// 5. Read-only bucket permission: ?hash-probe succeeds (200), ?hash-link fails (403).
	let ro_bucket = ctx.create_bucket_with_permissions(
		"batch-hash-ops-ro",
		common::BucketKeyPerm {
			read: true,
			write: false,
			owner: false,
		},
	);
	let (st, _) = post_batch_json(&ctx, &ro_bucket, "hash-probe", b"{\"items\":[]}".to_vec()).await;
	assert_eq!(st, StatusCode::OK);

	let (st, _) = post_batch_json(&ctx, &ro_bucket, "hash-link", b"{\"items\":[]}".to_vec()).await;
	assert_eq!(st, StatusCode::FORBIDDEN);

	// 6. No permissions on bucket: both ?hash-probe and ?hash-link fail (403).
	let no_perm_bucket = ctx.create_bucket_with_permissions(
		"batch-hash-ops-noperm",
		common::BucketKeyPerm {
			read: false,
			write: false,
			owner: false,
		},
	);
	let (st, _) = post_batch_json(
		&ctx,
		&no_perm_bucket,
		"hash-probe",
		b"{\"items\":[]}".to_vec(),
	)
	.await;
	assert_eq!(st, StatusCode::FORBIDDEN);

	let (st, _) = post_batch_json(
		&ctx,
		&no_perm_bucket,
		"hash-link",
		b"{\"items\":[]}".to_vec(),
	)
	.await;
	assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_batch_hash_ops_concurrent_load() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("batch-hash-ops-concurrent");
	let bucket_id = get_bucket_id(&ctx, &bucket).await;
	enable_hash_index(&ctx, &bucket_id, &["SHA1", "SHA256", "BLAKE3"]).await;

	let mut sources = Vec::new();
	for i in 0..20 {
		let size = if i % 3 == 0 {
			INLINE_THRESHOLD + 16 * 1024 + i * 128
		} else {
			512 + i * 64
		};
		let pattern = if i % 2 == 0 {
			PayloadPattern::Incompressible
		} else {
			PayloadPattern::Compressible
		};
		let sample = generate_payload(format!("src/{}", i), size, 1000 + i as u64, pattern);
		ctx.client
			.put_object()
			.bucket(&bucket)
			.key(&sample.truth.key)
			.body(sample.bytes.clone().into())
			.send()
			.await
			.unwrap();
		sources.push(sample);
	}

	let sources = std::sync::Arc::new(sources);
	let mut handles = Vec::new();
	for task_id in 0..8usize {
		let ctx = ctx.clone();
		let bucket = bucket.clone();
		let sources = sources.clone();
		handles.push(tokio::spawn(async move {
			// Concurrent batch probe
			let mut probe_items = Vec::new();
			for (i, s) in sources.iter().enumerate() {
				probe_items.push(serde_json::json!({
					"algo": if (i + task_id) % 2 == 0 { "blake3" } else { "sha256" },
					"digest": if (i + task_id) % 2 == 0 { &s.truth.blake3_b64 } else { &s.truth.sha256_b64 },
					"size": s.truth.size,
				}));
			}
			probe_items.push(serde_json::json!({
				"algo": "blake3",
				"digest": format!("{:064x}", 9000 + task_id),
				"size": 77,
			}));
			let (st, bytes) = post_batch_json(
				&ctx,
				&bucket,
				"hash-probe",
				serde_json::to_vec(&serde_json::json!({ "items": probe_items })).unwrap(),
			)
			.await;
			assert_eq!(st, StatusCode::OK);
			let pj: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
			let pr = pj["results"].as_array().unwrap();
			assert_eq!(pr.len(), sources.len() + 1);
			for i in 0..sources.len() {
				assert_eq!(pr[i]["present"], true);
			}
			assert_eq!(pr[sources.len()]["present"], false);

			// Concurrent batch link to task-distinct target keys
			let mut link_items = Vec::new();
			for (i, s) in sources.iter().enumerate() {
				link_items.push(serde_json::json!({
					"target_key": format!("t{}/linked/{}", task_id, i),
					"algo": "sha1",
					"digest": &s.truth.sha1_b64,
					"size": s.truth.size,
					"verify_blake3": &s.truth.blake3_b64,
				}));
			}
			link_items.push(serde_json::json!({
				"target_key": format!("t{}/missing", task_id),
				"algo": "blake3",
				"digest": format!("{:064x}", 9100 + task_id),
				"size": 123,
			}));
			link_items.push(serde_json::json!({
				"target_key": format!("t{}/bad-verify", task_id),
				"algo": "sha1",
				"digest": &sources[0].truth.sha1_b64,
				"size": sources[0].truth.size,
				"verify_blake3": "ee".repeat(32),
			}));

			let (st, bytes) = post_batch_json(
				&ctx,
				&bucket,
				"hash-link",
				serde_json::to_vec(&serde_json::json!({ "items": link_items })).unwrap(),
			)
			.await;
			assert_eq!(st, StatusCode::OK);
			let lj: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
			let lr = lj["results"].as_array().unwrap();
			assert_eq!(lr.len(), sources.len() + 2);
			for i in 0..sources.len() {
				assert_eq!(lr[i]["status"], "linked");
			}
			assert_eq!(lr[sources.len()]["status"], "missing");
			assert_eq!(lr[sources.len() + 1]["status"], "error");

			// Verify exact GetObject bytes for a sample of linked keys from this task
			for i in [0, 3, 12, 19] {
				let got = ctx
					.client
					.get_object()
					.bucket(&bucket)
					.key(format!("t{}/linked/{}", task_id, i))
					.send()
					.await
					.unwrap();
				let got_bytes = got.body.collect().await.unwrap().into_bytes();
				assert_eq!(got_bytes.as_ref(), sources[i].bytes.as_slice());
			}
		}));
	}

	for h in handles {
		h.await.unwrap();
	}
}

async fn get_and_verify_object(
	requester: &CustomRequester,
	bucket: &str,
	key: &str,
	expected_bytes: &[u8],
) {
	for attempt in 0..40 {
		let resp = requester
			.builder(bucket.to_string())
			.method(Method::GET)
			.path(key)
			.send()
			.await
			.unwrap();
		let status = resp.status();
		let body = resp.into_body().collect().await.unwrap().to_bytes();
		if status == StatusCode::SERVICE_UNAVAILABLE && attempt < 39 {
			tokio::time::sleep(std::time::Duration::from_millis(250)).await;
			continue;
		}
		assert_eq!(
			status,
			StatusCode::OK,
			"GET {} failed: {}",
			key,
			String::from_utf8_lossy(&body)
		);
		assert_eq!(
			body.as_ref(),
			expected_bytes,
			"payload mismatch for {}",
			key
		);
		return;
	}
}

#[tokio::test]
async fn test_batch_hash_ops_3node_rf3_cluster_and_failover() {
	let cluster = TestCluster::start(3, "lmdb").await;
	let bucket = cluster.create_bucket("batch-hash-ops-cluster");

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

	// 1. Upload 50 verifiable objects on Node 0 (mix of inline and block-backed).
	let mut payloads = Vec::with_capacity(50);
	for i in 0..50 {
		let size = if i % 5 == 0 {
			INLINE_THRESHOLD + 4096 + i * 256
		} else {
			256 + i * 32
		};
		let pattern = if i % 2 == 0 {
			PayloadPattern::Incompressible
		} else {
			PayloadPattern::Compressible
		};
		let p = generate_payload(format!("src/{}", i), size, 2000 + i as u64, pattern);
		let put = req0
			.builder(bucket.clone())
			.method(Method::PUT)
			.path(&p.truth.key)
			.body(p.bytes.clone())
			.send()
			.await
			.unwrap();
		assert_eq!(put.status(), StatusCode::OK);
		payloads.push(p);
	}

	// 2. Batch hash-probe & hash-link on Node 1.
	let mut probe_items: Vec<_> = payloads
		.iter()
		.map(|p| {
			serde_json::json!({
				"algo": "blake3",
				"digest": &p.truth.blake3_b64,
				"size": p.truth.size,
			})
		})
		.collect();
	for i in 0..10 {
		probe_items.push(serde_json::json!({
			"algo": "blake3",
			"digest": format!("{:064x}", 5000 + i),
			"size": 99,
		}));
	}
	let probe_body = serde_json::to_vec(&serde_json::json!({ "items": probe_items })).unwrap();
	let (st, bytes) =
		post_batch_json_with_requester(&req1, &bucket, "hash-probe", probe_body.clone()).await;
	assert_eq!(st, StatusCode::OK);
	let pj: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
	let pr = pj["results"].as_array().unwrap();
	assert_eq!(pr.len(), 60);
	for i in 0..50 {
		assert_eq!(pr[i]["present"], true);
	}
	for i in 50..60 {
		assert_eq!(pr[i]["present"], false);
	}

	let link_items: Vec<_> = payloads
		.iter()
		.enumerate()
		.map(|(i, p)| {
			serde_json::json!({
				"target_key": format!("linked/{}", i),
				"algo": "sha1",
				"digest": &p.truth.sha1_b64,
				"size": p.truth.size,
				"verify_blake3": &p.truth.blake3_b64,
			})
		})
		.collect();
	let (st, bytes) = post_batch_json_with_requester(
		&req1,
		&bucket,
		"hash-link",
		serde_json::to_vec(&serde_json::json!({ "items": link_items })).unwrap(),
	)
	.await;
	assert_eq!(st, StatusCode::OK);
	let lj: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
	let lr = lj["results"].as_array().unwrap();
	assert_eq!(lr.len(), 50);
	for res in lr {
		assert_eq!(res["status"], "linked");
	}

	// 3. Delete all 50 source objects on Node 2.
	for p in &payloads {
		let del = req2
			.builder(bucket.clone())
			.method(Method::DELETE)
			.path(&p.truth.key)
			.send()
			.await
			.unwrap();
		assert_eq!(del.status(), StatusCode::NO_CONTENT);
	}

	// 4. SIGKILL Node 2 and verify linked objects + hash-probe on Nodes 0 and 1.
	tokio::time::sleep(std::time::Duration::from_millis(500)).await;
	cluster.kill_node(2);

	for (i, p) in payloads.iter().enumerate() {
		let key = format!("linked/{}", i);
		get_and_verify_object(&req0, &bucket, &key, &p.bytes).await;
		get_and_verify_object(&req1, &bucket, &key, &p.bytes).await;
	}
	for req in [&req0, &req1] {
		let (st, bytes) =
			post_batch_json_with_requester(req, &bucket, "hash-probe", probe_body.clone()).await;
		assert_eq!(st, StatusCode::OK);
		let pj: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
		let pr = pj["results"].as_array().unwrap();
		for i in 0..50 {
			assert_eq!(pr[i]["present"], true);
		}
	}

	// 5. Restart Node 2 + wait_healthy, ensure Node 1 also sees all 3 nodes connected,
	//    then SIGKILL Node 0 and verify Nodes 1 and 2.
	cluster.restart_node(2);
	cluster.wait_healthy().await;
	let node1 = &cluster.nodes[1];
	for _ in 0..40 {
		if let Ok(resp) = cluster
			.admin_client
			.get(format!("{}/v2/GetClusterHealth", node1.admin_uri()))
			.bearer_auth(&node1.admin_token)
			.send()
			.await
		{
			if let Ok(body) = resp.json::<serde_json::Value>().await {
				if body["connectedNodes"].as_u64() == Some(3) {
					break;
				}
			}
		}
		tokio::time::sleep(std::time::Duration::from_millis(250)).await;
	}
	cluster.kill_node(0);

	for (i, p) in payloads.iter().enumerate() {
		let key = format!("linked/{}", i);
		get_and_verify_object(&req1, &bucket, &key, &p.bytes).await;
		get_and_verify_object(&req2, &bucket, &key, &p.bytes).await;
	}
	for req in [&req1, &req2] {
		let (st, bytes) =
			post_batch_json_with_requester(req, &bucket, "hash-probe", probe_body.clone()).await;
		assert_eq!(st, StatusCode::OK);
		let pj: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
		let pr = pj["results"].as_array().unwrap();
		for i in 0..50 {
			assert_eq!(pr[i]["present"], true);
		}
	}
}
