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
use crate::common::verifiable_load::{
	generate_payload, read_ledger, run_concurrent_load, write_ledger, PayloadPattern,
};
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
async fn test_multi_hash_put_head_get_and_copy() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("multi-checksums");

	let payload = b"hello native multi-algorithm checksums in garage!".to_vec();
	let (sha1_b64, sha256_b64, blake3_b64) = compute_digests(&payload);

	// 1. Simultaneous multi-hash PUT (SHA-1 + SHA-256 + BLAKE3)
	let put_resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("multi.bin")
		.signed_header("x-amz-checksum-sha1", &sha1_b64)
		.signed_header("x-amz-checksum-sha256", &sha256_b64)
		.signed_header("x-amz-checksum-blake3", &blake3_b64)
		.body(payload.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(put_resp.status(), StatusCode::OK);
	assert_eq!(put_resp.headers()["x-amz-checksum-sha1"], sha1_b64.as_str());
	assert_eq!(
		put_resp.headers()["x-amz-checksum-sha256"],
		sha256_b64.as_str()
	);
	assert_eq!(
		put_resp.headers()["x-amz-checksum-blake3"],
		blake3_b64.as_str()
	);

	// 2. HeadObject with x-amz-checksum-mode: ENABLED returns all 3 digests
	let head_resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::HEAD)
		.path("multi.bin")
		.signed_header("x-amz-checksum-mode", "ENABLED")
		.send()
		.await
		.unwrap();
	assert_eq!(head_resp.status(), StatusCode::OK);
	assert_eq!(
		head_resp.headers()["x-amz-checksum-sha1"],
		sha1_b64.as_str()
	);
	assert_eq!(
		head_resp.headers()["x-amz-checksum-sha256"],
		sha256_b64.as_str()
	);
	assert_eq!(
		head_resp.headers()["x-amz-checksum-blake3"],
		blake3_b64.as_str()
	);

	// 3. GetObject with x-amz-checksum-mode: ENABLED returns all 3 digests
	let get_resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::GET)
		.path("multi.bin")
		.signed_header("x-amz-checksum-mode", "ENABLED")
		.send()
		.await
		.unwrap();
	assert_eq!(get_resp.status(), StatusCode::OK);
	assert_eq!(get_resp.headers()["x-amz-checksum-sha1"], sha1_b64.as_str());
	assert_eq!(
		get_resp.headers()["x-amz-checksum-sha256"],
		sha256_b64.as_str()
	);
	assert_eq!(
		get_resp.headers()["x-amz-checksum-blake3"],
		blake3_b64.as_str()
	);
	let body_bytes = get_resp.into_body().collect().await.unwrap().to_bytes();
	assert_eq!(body_bytes.as_ref(), payload.as_slice());

	// 4. GetObject WITHOUT x-amz-checksum-mode: ENABLED omits x-amz-checksum-* headers
	let plain_get = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::GET)
		.path("multi.bin")
		.send()
		.await
		.unwrap();
	assert_eq!(plain_get.status(), StatusCode::OK);
	assert!(!plain_get.headers().contains_key("x-amz-checksum-sha1"));
	assert!(!plain_get.headers().contains_key("x-amz-checksum-sha256"));
	assert!(!plain_get.headers().contains_key("x-amz-checksum-blake3"));

	// 5. CopyObject preserves all verified digests without re-hashing
	let copy_resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("multi-copy.bin")
		.signed_header("x-amz-copy-source", format!("{}/multi.bin", bucket))
		.send()
		.await
		.unwrap();
	assert_eq!(copy_resp.status(), StatusCode::OK);
	let copy_xml = String::from_utf8(
		copy_resp
			.into_body()
			.collect()
			.await
			.unwrap()
			.to_bytes()
			.to_vec(),
	)
	.unwrap();
	assert!(copy_xml.contains(&format!("<ChecksumSHA1>{}</ChecksumSHA1>", sha1_b64)));
	assert!(copy_xml.contains(&format!("<ChecksumSHA256>{}</ChecksumSHA256>", sha256_b64)));
	assert!(copy_xml.contains(&format!("<ChecksumBLAKE3>{}</ChecksumBLAKE3>", blake3_b64)));

	let copied_head = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::HEAD)
		.path("multi-copy.bin")
		.signed_header("x-amz-checksum-mode", "ENABLED")
		.send()
		.await
		.unwrap();
	assert_eq!(copied_head.status(), StatusCode::OK);
	assert_eq!(
		copied_head.headers()["x-amz-checksum-sha1"],
		sha1_b64.as_str()
	);
	assert_eq!(
		copied_head.headers()["x-amz-checksum-sha256"],
		sha256_b64.as_str()
	);
	assert_eq!(
		copied_head.headers()["x-amz-checksum-blake3"],
		blake3_b64.as_str()
	);
}

#[tokio::test]
async fn test_checksum_mismatch_returns_400_bad_digest_and_aborts() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("checksum-bad-digest");

	let payload = b"integrity check payload".to_vec();
	let (sha1_b64, sha256_b64, _) = compute_digests(&payload);
	let bad_blake3 = BASE64_STANDARD.encode([0xde; 32]);

	// Valid sha1 + sha256, invalid blake3 -> must fail closed with 400 BadDigest
	let put_resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("should-not-exist.bin")
		.signed_header("x-amz-checksum-sha1", &sha1_b64)
		.signed_header("x-amz-checksum-sha256", &sha256_b64)
		.signed_header("x-amz-checksum-blake3", &bad_blake3)
		.body(payload)
		.send()
		.await
		.unwrap();
	assert_eq!(put_resp.status(), StatusCode::BAD_REQUEST);
	let err_xml = String::from_utf8(
		put_resp
			.into_body()
			.collect()
			.await
			.unwrap()
			.to_bytes()
			.to_vec(),
	)
	.unwrap();
	assert!(
		err_xml.contains("<Code>BadDigest</Code>"),
		"got: {}",
		err_xml
	);

	// Object metadata must NOT have been committed
	let head_resp = ctx
		.custom_request
		.builder(bucket)
		.method(Method::HEAD)
		.path("should-not-exist.bin")
		.send()
		.await
		.unwrap();
	assert_eq!(head_resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_bucket_default_checksum_algos() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("cas-default-algos");

	// Look up bucket ID via Admin API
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

	// Configure defaultChecksumAlgos = ["BLAKE3", "SHA256"]
	let updated: serde_json::Value = ctx
		.admin_post(&format!("UpdateBucket?id={}", bucket_id))
		.json(&serde_json::json!({
			"defaultChecksumAlgos": ["BLAKE3", "SHA256"]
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
		updated["defaultChecksumAlgos"],
		serde_json::json!(["BLAKE3", "SHA256"])
	);

	// Client sends ONLY x-amz-checksum-sha1
	let payload = b"cas object ingested with only sha1 header".to_vec();
	let (sha1_b64, sha256_b64, blake3_b64) = compute_digests(&payload);

	let put_resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("cas-obj.bin")
		.signed_header("x-amz-checksum-sha1", &sha1_b64)
		.body(payload)
		.send()
		.await
		.unwrap();
	assert_eq!(put_resp.status(), StatusCode::OK);
	assert_eq!(put_resp.headers()["x-amz-checksum-sha1"], sha1_b64.as_str());
	assert_eq!(
		put_resp.headers()["x-amz-checksum-blake3"],
		blake3_b64.as_str()
	);
	assert_eq!(
		put_resp.headers()["x-amz-checksum-sha256"],
		sha256_b64.as_str()
	);

	// HeadObject with x-amz-checksum-mode: ENABLED returns SHA1, BLAKE3, and SHA256
	let head_resp = ctx
		.custom_request
		.builder(bucket)
		.method(Method::HEAD)
		.path("cas-obj.bin")
		.signed_header("x-amz-checksum-mode", "ENABLED")
		.send()
		.await
		.unwrap();
	assert_eq!(head_resp.status(), StatusCode::OK);
	assert_eq!(
		head_resp.headers()["x-amz-checksum-sha1"],
		sha1_b64.as_str()
	);
	assert_eq!(
		head_resp.headers()["x-amz-checksum-blake3"],
		blake3_b64.as_str()
	);
	assert_eq!(
		head_resp.headers()["x-amz-checksum-sha256"],
		sha256_b64.as_str()
	);
}

#[tokio::test]
async fn test_checksum_header_edge_cases() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("checksum-edge-cases");

	// 1. Invalid base64 in x-amz-checksum-blake3 -> 400
	let resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("bad-b64.bin")
		.signed_header("x-amz-checksum-blake3", "not-valid-base64!!!")
		.body(b"abc".to_vec())
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	// 2. Wrong decoded length (16 bytes instead of 32 bytes for BLAKE3) -> 400
	let short_b64 = BASE64_STANDARD.encode([0x11u8; 16]);
	let resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("wrong-len.bin")
		.signed_header("x-amz-checksum-blake3", &short_b64)
		.body(b"abc".to_vec())
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	// 3. Wrong decoded length (10 bytes instead of 20 bytes for SHA-1) -> 400
	let short_sha1 = BASE64_STANDARD.encode([0x22u8; 10]);
	let resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("wrong-len-sha1.bin")
		.signed_header("x-amz-checksum-sha1", &short_sha1)
		.body(b"abc".to_vec())
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	// 4. 0-byte multi-hash PUT (SHA1 + SHA256 + BLAKE3)
	let (sha1_empty, sha256_empty, blake3_empty) = compute_digests(b"");
	let put_empty = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("empty-multi.bin")
		.signed_header("x-amz-checksum-sha1", &sha1_empty)
		.signed_header("x-amz-checksum-sha256", &sha256_empty)
		.signed_header("x-amz-checksum-blake3", &blake3_empty)
		.body(Vec::new())
		.send()
		.await
		.unwrap();
	assert_eq!(put_empty.status(), StatusCode::OK);

	let head_empty = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::HEAD)
		.path("empty-multi.bin")
		.signed_header("x-amz-checksum-mode", "ENABLED")
		.send()
		.await
		.unwrap();
	assert_eq!(head_empty.status(), StatusCode::OK);
	assert_eq!(head_empty.headers()["content-length"], "0");
	assert_eq!(
		head_empty.headers()["x-amz-checksum-sha1"],
		sha1_empty.as_str()
	);
	assert_eq!(
		head_empty.headers()["x-amz-checksum-sha256"],
		sha256_empty.as_str()
	);
	assert_eq!(
		head_empty.headers()["x-amz-checksum-blake3"],
		blake3_empty.as_str()
	);

	// 5. Multipart UploadPart multi-hash mismatch -> 400 BadDigest
	let init_resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::POST)
		.path("mpu-mismatch.bin")
		.query_param("uploads", None::<String>)
		.signed_header("x-amz-checksum-algorithm", "BLAKE3")
		.send()
		.await
		.unwrap();
	assert_eq!(init_resp.status(), StatusCode::OK);
	let init_xml = String::from_utf8(
		init_resp
			.into_body()
			.collect()
			.await
			.unwrap()
			.to_bytes()
			.to_vec(),
	)
	.unwrap();
	let upload_id = init_xml
		.split("<UploadId>")
		.nth(1)
		.unwrap()
		.split("</UploadId>")
		.next()
		.unwrap()
		.to_string();

	let part_data = b"multipart part payload for checksum mismatch test".to_vec();
	let (part_sha1, _, part_blake3) = compute_digests(&part_data);
	let bad_sha256 = BASE64_STANDARD.encode([0xaa; 32]);

	let bad_part = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("mpu-mismatch.bin")
		.query_param("partNumber", Some("1"))
		.query_param("uploadId", Some(&upload_id))
		.signed_header("x-amz-checksum-sha1", &part_sha1)
		.signed_header("x-amz-checksum-sha256", &bad_sha256)
		.signed_header("x-amz-checksum-blake3", &part_blake3)
		.body(part_data.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(bad_part.status(), StatusCode::BAD_REQUEST);
	let bad_part_xml = String::from_utf8(
		bad_part
			.into_body()
			.collect()
			.await
			.unwrap()
			.to_bytes()
			.to_vec(),
	)
	.unwrap();
	assert!(
		bad_part_xml.contains("<Code>BadDigest</Code>"),
		"got: {}",
		bad_part_xml
	);

	// Valid UploadPart with multi-hash succeeds
	let (_, part_sha256, _) = compute_digests(&part_data);
	let good_part = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("mpu-mismatch.bin")
		.query_param("partNumber", Some("1"))
		.query_param("uploadId", Some(&upload_id))
		.signed_header("x-amz-checksum-sha1", &part_sha1)
		.signed_header("x-amz-checksum-sha256", &part_sha256)
		.signed_header("x-amz-checksum-blake3", &part_blake3)
		.body(part_data)
		.send()
		.await
		.unwrap();
	assert_eq!(good_part.status(), StatusCode::OK);
	let part_etag = good_part.headers()["etag"].to_str().unwrap().to_string();

	// Conflicting checksum headers on CompleteMultipartUpload -> 400
	let complete_xml = format!(
		"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{}</ETag><ChecksumBLAKE3>{}</ChecksumBLAKE3></Part></CompleteMultipartUpload>",
		part_etag, part_blake3
	);
	let conflict_complete = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::POST)
		.path("mpu-mismatch.bin")
		.query_param("uploadId", Some(&upload_id))
		.signed_header("x-amz-checksum-blake3", &part_blake3)
		.signed_header("x-amz-checksum-sha1", &part_sha1)
		.body(complete_xml.into_bytes())
		.send()
		.await
		.unwrap();
	assert_eq!(conflict_complete.status(), StatusCode::BAD_REQUEST);
}

#[allow(clippy::too_many_arguments)]
async fn assert_node_serves_object_and_digests(
	cluster: &TestCluster,
	node_idx: usize,
	bucket: &str,
	key: &str,
	expected_bytes: &[u8],
	sha1_b64: &str,
	sha256_b64: &str,
	blake3_b64: &str,
) {
	let head = cluster
		.requester(node_idx)
		.builder(bucket.to_string())
		.method(Method::HEAD)
		.path(key)
		.signed_header("x-amz-checksum-mode", "ENABLED")
		.send()
		.await
		.unwrap();
	assert_eq!(head.status(), StatusCode::OK, "HEAD on node {}", node_idx);
	assert_eq!(head.headers()["x-amz-checksum-sha1"], sha1_b64);
	assert_eq!(head.headers()["x-amz-checksum-sha256"], sha256_b64);
	assert_eq!(head.headers()["x-amz-checksum-blake3"], blake3_b64);

	let get = cluster
		.requester(node_idx)
		.builder(bucket.to_string())
		.method(Method::GET)
		.path(key)
		.signed_header("x-amz-checksum-mode", "ENABLED")
		.send()
		.await
		.unwrap();
	assert_eq!(get.status(), StatusCode::OK, "GET on node {}", node_idx);
	assert_eq!(get.headers()["x-amz-checksum-sha1"], sha1_b64);
	assert_eq!(get.headers()["x-amz-checksum-sha256"], sha256_b64);
	assert_eq!(get.headers()["x-amz-checksum-blake3"], blake3_b64);
	let body = get.into_body().collect().await.unwrap().to_bytes();
	assert_eq!(body.as_ref(), expected_bytes);
}

#[tokio::test]
async fn test_3node_cluster_multi_hash_replication_and_failover() {
	let cluster = TestCluster::start(3, "lmdb").await;
	let bucket = cluster.create_bucket("cluster-checksums");

	// Generate deterministic payloads across inline boundary + larger sizes & write JSONL ledger
	let samples = vec![
		generate_payload("edge-3071.bin", 3071, 42, PayloadPattern::Incompressible),
		generate_payload("edge-3072.bin", 3072, 43, PayloadPattern::Compressible),
		generate_payload(
			"block-64k.bin",
			64 * 1024,
			44,
			PayloadPattern::Incompressible,
		),
	];
	let ledger_path = cluster.root_dir.join("ledger.jsonl");
	let truths: Vec<_> = samples.iter().map(|s| s.truth.clone()).collect();
	write_ledger(&ledger_path, &truths).unwrap();
	let loaded_truths = read_ledger(&ledger_path).unwrap();
	assert_eq!(loaded_truths, truths);

	// Concurrent multi-hash PUTs onto Node 0
	let put_results = run_concurrent_load(3, samples.clone(), |sample| {
		let req = cluster.requester(0);
		let bucket = bucket.clone();
		async move {
			let resp = req
				.builder(bucket)
				.method(Method::PUT)
				.path(&sample.truth.key)
				.signed_header("x-amz-checksum-sha1", &sample.truth.sha1_b64)
				.signed_header("x-amz-checksum-sha256", &sample.truth.sha256_b64)
				.signed_header("x-amz-checksum-blake3", &sample.truth.blake3_b64)
				.body(sample.bytes)
				.send()
				.await
				.unwrap();
			assert_eq!(resp.status(), StatusCode::OK);
			sample.truth.key
		}
	})
	.await;
	assert_eq!(put_results.len(), 3);

	let primary = &samples[2];
	// HeadObject & GetObject on Node 1
	assert_node_serves_object_and_digests(
		&cluster,
		1,
		&bucket,
		&primary.truth.key,
		&primary.bytes,
		&primary.truth.sha1_b64,
		&primary.truth.sha256_b64,
		&primary.truth.blake3_b64,
	)
	.await;

	// CopyObject on Node 2
	let copy_resp = cluster
		.requester(2)
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("copied-64k.bin")
		.signed_header(
			"x-amz-copy-source",
			format!("{}/{}", bucket, primary.truth.key),
		)
		.send()
		.await
		.unwrap();
	assert_eq!(copy_resp.status(), StatusCode::OK);

	// Kill Node 2 (SIGKILL), verify Nodes 0 & 1 serve exact payload & all digests
	cluster.kill_node(2);
	for node_idx in [0, 1] {
		for s in &samples {
			assert_node_serves_object_and_digests(
				&cluster,
				node_idx,
				&bucket,
				&s.truth.key,
				&s.bytes,
				&s.truth.sha1_b64,
				&s.truth.sha256_b64,
				&s.truth.blake3_b64,
			)
			.await;
		}
		assert_node_serves_object_and_digests(
			&cluster,
			node_idx,
			&bucket,
			"copied-64k.bin",
			&primary.bytes,
			&primary.truth.sha1_b64,
			&primary.truth.sha256_b64,
			&primary.truth.blake3_b64,
		)
		.await;
	}

	// Restart Node 2, wait healthy, then kill Node 0 (SIGKILL) and verify Nodes 1 & 2
	cluster.restart_node(2);
	cluster.wait_healthy().await;

	cluster.kill_node(0);
	for node_idx in [1, 2] {
		assert_node_serves_object_and_digests(
			&cluster,
			node_idx,
			&bucket,
			&primary.truth.key,
			&primary.bytes,
			&primary.truth.sha1_b64,
			&primary.truth.sha256_b64,
			&primary.truth.blake3_b64,
		)
		.await;
		assert_node_serves_object_and_digests(
			&cluster,
			node_idx,
			&bucket,
			"copied-64k.bin",
			&primary.bytes,
			&primary.truth.sha1_b64,
			&primary.truth.sha256_b64,
			&primary.truth.blake3_b64,
		)
		.await;
	}
}
