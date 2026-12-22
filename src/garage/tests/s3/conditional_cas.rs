// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use crate::common;
use crate::common::cluster::TestCluster;
use crate::common::verifiable_load::{generate_payload, PayloadPattern};
use base64::prelude::*;
use http_body_util::BodyExt;
use hyper::{Method, StatusCode};
use sha1::Sha1;
use sha2::{Digest, Sha256};

fn compute_digests(data: &[u8]) -> (String, String, String) {
	let sha1 = BASE64_STANDARD.encode(Sha1::digest(data));
	let sha256 = BASE64_STANDARD.encode(Sha256::digest(data));
	let blake3 = BASE64_STANDARD.encode(blake3::hash(data).as_bytes());
	(sha1, sha256, blake3)
}

#[tokio::test]
async fn test_put_if_none_match_and_if_match() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("cond-put");

	let payload1 = b"conditional put payload v1".to_vec();
	let payload2 = b"conditional put payload v2".to_vec();

	// 1. PUT with If-None-Match: * succeeds on a new key
	let resp1 = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("cond.bin")
		.signed_header("if-none-match", "*")
		.body(payload1.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(resp1.status(), StatusCode::OK);
	let etag1 = resp1.headers()["etag"].to_str().unwrap().to_string();

	// 2. PUT with If-None-Match: * fails with 412 Precondition Failed on existing key
	let resp_conflict = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("cond.bin")
		.signed_header("if-none-match", "*")
		.body(payload2.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(resp_conflict.status(), StatusCode::PRECONDITION_FAILED);

	// 3. PUT with If-Match: <wrong-etag> fails with 412 Precondition Failed
	let resp_bad_if_match = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("cond.bin")
		.signed_header("if-match", "\"00000000000000000000000000000000\"")
		.body(payload2.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(resp_bad_if_match.status(), StatusCode::PRECONDITION_FAILED);

	// 4. PUT with If-Match: <etag1> succeeds
	let resp_good_if_match = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("cond.bin")
		.signed_header("if-match", &etag1)
		.body(payload2.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(resp_good_if_match.status(), StatusCode::OK);

	// 5. DeleteObject creates a tombstone; afterwards If-Match: * fails with 412,
	// and If-None-Match: * succeeds again!
	let del_resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::DELETE)
		.path("cond.bin")
		.send()
		.await
		.unwrap();
	assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

	let resp_if_match_deleted = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("cond.bin")
		.signed_header("if-match", "*")
		.body(payload1.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(
		resp_if_match_deleted.status(),
		StatusCode::PRECONDITION_FAILED
	);

	let resp_after_delete = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("cond.bin")
		.signed_header("if-none-match", "*")
		.body(payload1.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(resp_after_delete.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_cas_idempotent_overwrite_short_circuit_and_bad_digest() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("cas-short-circuit");

	// Use a multi-block payload (> 1 MiB) so we exercise the block-writing path too
	let payload: Vec<u8> = (0..(1500 * 1024)).map(|i| (i % 251) as u8).collect();
	let (sha1_b64, sha256_b64, blake3_b64) = compute_digests(&payload);

	// 1. Initial PUT with BLAKE3 + SHA256
	let put1 = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("large.bin")
		.signed_header("x-amz-checksum-blake3", &blake3_b64)
		.signed_header("x-amz-checksum-sha256", &sha256_b64)
		.body(payload.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(put1.status(), StatusCode::OK);
	let version_id_1 = put1.headers()["x-amz-version-id"]
		.to_str()
		.unwrap()
		.to_string();
	let etag_1 = put1.headers()["etag"].to_str().unwrap().to_string();

	// 2. Idempotent overwrite with matching BLAKE3 & size short-circuits
	//    (returns a new x-amz-version-id, the same ETag and stored checksums)
	let put2 = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("large.bin")
		.signed_header("x-amz-checksum-blake3", &blake3_b64)
		.body(payload.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(put2.status(), StatusCode::OK);
	// A new version each time, with the same content
	assert_ne!(
		put2.headers()["x-amz-version-id"].to_str().unwrap(),
		version_id_1
	);
	assert_eq!(put2.headers()["etag"].to_str().unwrap(), etag_1);
	assert_eq!(
		put2.headers()["x-amz-checksum-blake3"].to_str().unwrap(),
		blake3_b64
	);
	// The new version records what this request provided, not what the
	// previous one did
	assert!(!put2.headers().contains_key("x-amz-checksum-sha256"));

	// 3. Idempotent overwrite with matching SHA256 & size also short-circuits
	let put3 = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("large.bin")
		.signed_header("x-amz-checksum-sha256", &sha256_b64)
		.body(payload.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(put3.status(), StatusCode::OK);
	// A new version each time, with the same content
	assert_ne!(
		put3.headers()["x-amz-version-id"].to_str().unwrap(),
		version_id_1
	);

	// 4. Mismatching payload with matching header digest MUST fail closed with 400 BadDigest
	let mut corrupted = payload.clone();
	corrupted[0] ^= 0xff;
	let put_corrupted = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("large.bin")
		.signed_header("x-amz-checksum-blake3", &blake3_b64)
		.body(corrupted)
		.send()
		.await
		.unwrap();
	assert_eq!(put_corrupted.status(), StatusCode::BAD_REQUEST);
	let err_body = put_corrupted
		.into_body()
		.collect()
		.await
		.unwrap()
		.to_bytes();
	let err_text = String::from_utf8_lossy(&err_body);
	assert!(
		err_text.contains("BadDigest"),
		"Expected BadDigest error, got: {}",
		err_text
	);

	// 5. Verify SHA-1 alone NEVER short-circuits (even if stored)
	let inline_payload = b"small inline object for sha1 check".to_vec();
	let (inline_sha1, _, _) = compute_digests(&inline_payload);
	let sha1_put1 = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("sha1-only.bin")
		.signed_header("x-amz-checksum-sha1", &inline_sha1)
		.body(inline_payload.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(sha1_put1.status(), StatusCode::OK);
	let sha1_vid_1 = sha1_put1.headers()["x-amz-version-id"]
		.to_str()
		.unwrap()
		.to_string();

	let sha1_put2 = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("sha1-only.bin")
		.signed_header("x-amz-checksum-sha1", &inline_sha1)
		.body(inline_payload)
		.send()
		.await
		.unwrap();
	assert_eq!(sha1_put2.status(), StatusCode::OK);
	assert_ne!(
		sha1_put2.headers()["x-amz-version-id"].to_str().unwrap(),
		sha1_vid_1,
		"SHA-1 alone must never short-circuit CAS overwrite"
	);
	let _ = sha1_b64;
}

#[tokio::test]
async fn test_concurrent_identical_cas_puts_no_metadata_corruption() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("cas-concurrent");

	let payload = b"concurrent identical cas payload across writers".repeat(128);
	let (_, sha256_b64, blake3_b64) = compute_digests(&payload);

	// Seed initial object
	let seed = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("concurrent.bin")
		.signed_header("x-amz-checksum-blake3", &blake3_b64)
		.signed_header("x-amz-checksum-sha256", &sha256_b64)
		.body(payload.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(seed.status(), StatusCode::OK);
	let seed_etag = seed.headers()["etag"].to_str().unwrap().to_string();

	// Spawn 8 concurrent writers uploading identical content
	let mut handles = Vec::new();
	for _ in 0..8 {
		let req_builder = ctx.custom_request.clone();
		let b = bucket.clone();
		let p = payload.clone();
		let b3 = blake3_b64.clone();
		handles.push(tokio::spawn(async move {
			req_builder
				.builder(b)
				.method(Method::PUT)
				.path("concurrent.bin")
				.signed_header("x-amz-checksum-blake3", &b3)
				.body(p)
				.send()
				.await
				.unwrap()
		}));
	}

	for h in handles {
		let resp = h.await.unwrap();
		assert_eq!(resp.status(), StatusCode::OK);
		assert_eq!(resp.headers()["etag"].to_str().unwrap(), seed_etag);
	}

	// Verify object integrity via GET
	let get_resp = ctx
		.custom_request
		.builder(bucket)
		.method(Method::GET)
		.path("concurrent.bin")
		.signed_header("x-amz-checksum-mode", "ENABLED")
		.send()
		.await
		.unwrap();
	assert_eq!(get_resp.status(), StatusCode::OK);
	assert_eq!(
		get_resp.headers()["x-amz-checksum-blake3"]
			.to_str()
			.unwrap(),
		blake3_b64
	);
	let body = get_resp.into_body().collect().await.unwrap().to_bytes();
	assert_eq!(body.as_ref(), payload.as_slice());
}

#[tokio::test]
async fn test_put_if_none_match_specific_etag_edge_cases() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("cond-etag-edge");

	let payload1 = b"etag edge v1".to_vec();
	let payload2 = b"etag edge v2".to_vec();

	let put1 = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("etag.bin")
		.body(payload1)
		.send()
		.await
		.unwrap();
	assert_eq!(put1.status(), StatusCode::OK);
	let etag1 = put1.headers()["etag"].to_str().unwrap().to_string();

	// If-None-Match with specific matching ETag -> 412 Precondition Failed
	let conflict = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("etag.bin")
		.signed_header("if-none-match", &etag1)
		.body(payload2.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(conflict.status(), StatusCode::PRECONDITION_FAILED);

	// If-None-Match with non-matching ETag -> 200 OK
	let ok_resp = ctx
		.custom_request
		.builder(bucket)
		.method(Method::PUT)
		.path("etag.bin")
		.signed_header("if-none-match", "\"11111111111111111111111111111111\"")
		.body(payload2)
		.send()
		.await
		.unwrap();
	assert_eq!(ok_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_cluster_rf3_conditional_put_cas_and_failover() {
	if rustls::crypto::CryptoProvider::get_default().is_none() {
		let _ = rustls::crypto::ring::default_provider().install_default();
	}
	// A replicated cluster only accepts conditional writes when told to
	let cluster =
		TestCluster::start_with(3, "lmdb", "allow_non_atomic_conditional_writes = true").await;
	let bucket = cluster.create_bucket("rf3-cas");
	let sample = generate_payload("rf3.bin", 256 * 1024, 42, PayloadPattern::Incompressible);

	// 1. PutObject with If-None-Match: * on Node 0 -> 200 OK
	let put0 = cluster
		.requester(0)
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("rf3.bin")
		.signed_header("if-none-match", "*")
		.signed_header("x-amz-checksum-blake3", &sample.truth.blake3_b64)
		.signed_header("x-amz-checksum-sha256", &sample.truth.sha256_b64)
		.body(sample.bytes.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(put0.status(), StatusCode::OK);
	let version_id = put0.headers()["x-amz-version-id"]
		.to_str()
		.unwrap()
		.to_string();
	let etag = put0.headers()["etag"].to_str().unwrap().to_string();

	// 2. PutObject with If-None-Match: * on Node 1 -> 412 Precondition Failed
	let put1_conflict = cluster
		.requester(1)
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("rf3.bin")
		.signed_header("if-none-match", "*")
		.body(sample.bytes.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(put1_conflict.status(), StatusCode::PRECONDITION_FAILED);

	// 3. Concurrent identical-content writers with BLAKE3 across Nodes 0, 1, 2
	let mut handles = Vec::new();
	for node_idx in 0..3 {
		let req = cluster.requester(node_idx);
		let b = bucket.clone();
		let bytes = sample.bytes.clone();
		let b3 = sample.truth.blake3_b64.clone();
		let s256 = sample.truth.sha256_b64.clone();
		handles.push(tokio::spawn(async move {
			req.builder(b)
				.method(Method::PUT)
				.path("rf3.bin")
				.signed_header("x-amz-checksum-blake3", &b3)
				// Each write records the checksums it was given
				.signed_header("x-amz-checksum-sha256", &s256)
				.body(bytes)
				.send()
				.await
				.unwrap()
		}));
	}
	for h in handles {
		let resp = h.await.unwrap();
		assert_eq!(resp.status(), StatusCode::OK);
		assert_ne!(
			resp.headers()["x-amz-version-id"].to_str().unwrap(),
			version_id
		);
		assert_eq!(resp.headers()["etag"].to_str().unwrap(), etag);
	}

	async fn assert_get_ok(
		cluster: &TestCluster,
		node_idx: usize,
		bucket: &str,
		sample: &crate::common::verifiable_load::SamplePayload,
	) {
		let mut last_status = StatusCode::INTERNAL_SERVER_ERROR;
		let mut last_body = String::new();
		for _ in 0..40 {
			let resp = cluster
				.requester(node_idx)
				.builder(bucket.to_string())
				.method(Method::GET)
				.path("rf3.bin")
				.signed_header("x-amz-checksum-mode", "ENABLED")
				.send()
				.await
				.unwrap();
			last_status = resp.status();
			if last_status == StatusCode::SERVICE_UNAVAILABLE {
				let b = resp.into_body().collect().await.unwrap().to_bytes();
				last_body = String::from_utf8_lossy(&b).to_string();
				tokio::time::sleep(std::time::Duration::from_millis(500)).await;
				continue;
			}
			assert_eq!(last_status, StatusCode::OK);
			assert_eq!(
				resp.headers()["x-amz-checksum-blake3"].to_str().unwrap(),
				sample.truth.blake3_b64
			);
			assert_eq!(
				resp.headers()["x-amz-checksum-sha256"].to_str().unwrap(),
				sample.truth.sha256_b64
			);
			let body = resp.into_body().collect().await.unwrap().to_bytes();
			assert_eq!(body.as_ref(), sample.bytes.as_slice());
			return;
		}
		panic!(
			"GET on node {} stayed at {}: {}",
			node_idx, last_status, last_body
		);
	}

	// 4. Kill Node 2 (SIGKILL), verify Nodes 0 & 1 serve exact payload and digests
	cluster.kill_node(2);
	assert_get_ok(&cluster, 0, &bucket, &sample).await;
	assert_get_ok(&cluster, 1, &bucket, &sample).await;

	// 5. Restart Node 2 & wait_healthy, then kill Node 0, verify Nodes 1 & 2
	cluster.restart_node(2);
	cluster.wait_healthy().await;
	cluster.kill_node(0);
	assert_get_ok(&cluster, 1, &bucket, &sample).await;
	assert_get_ok(&cluster, 2, &bucket, &sample).await;
}
