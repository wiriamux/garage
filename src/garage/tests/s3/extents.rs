// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use crate::common;
use crate::common::cluster::TestCluster;
use crate::common::verifiable_load::{compute_ground_truth, generate_payload, PayloadPattern};
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{CompletedMultipartUpload, CompletedPart};
use base64::prelude::*;
use http_body_util::BodyExt;
use hyper::{Method, StatusCode};
use sha2::{Digest, Sha256};

fn deterministic_bytes(seed: u8, len: usize) -> Vec<u8> {
	(0..len)
		.map(|i| {
			seed.wrapping_add((i as u8).wrapping_mul(31))
				.wrapping_add((i >> 8) as u8)
		})
		.collect()
}

#[tokio::test]
async fn test_extent_manifest_compose_range_checksum_and_source_delete() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("virtual-extents");

	// 2.5 MiB each -> spans 3 physical blocks (default block_size = 1 MiB)
	let src_a = deterministic_bytes(0x11, 2_500_000);
	let src_b = deterministic_bytes(0x77, 2_500_000);

	ctx.client
		.put_object()
		.bucket(&bucket)
		.key("src-a.bin")
		.body(ByteStream::from(src_a.clone()))
		.send()
		.await
		.unwrap();
	ctx.client
		.put_object()
		.bucket(&bucket)
		.key("src-b.bin")
		.body(ByteStream::from(src_b.clone()))
		.send()
		.await
		.unwrap();

	// Compose from non-zero offsets & cross-block boundaries across 2 source objects
	let manifest = serde_json::json!([
		{ "source_key": "src-a.bin", "offset": 500_000, "length": 1_200_000 },
		{ "source_key": "src-b.bin", "offset": 1_048_000, "length": 600_000 },
		{ "source_key": "src-a.bin", "offset": 2_100_000, "length": 100_000 },
	]);
	let manifest_bytes = serde_json::to_vec(&manifest).unwrap();

	let mut expected_bytes = Vec::with_capacity(1_900_000);
	expected_bytes.extend_from_slice(&src_a[500_000..1_700_000]);
	expected_bytes.extend_from_slice(&src_b[1_048_000..1_648_000]);
	expected_bytes.extend_from_slice(&src_a[2_100_000..2_200_000]);

	let expected_blake3 = BASE64_STANDARD.encode(blake3::hash(&expected_bytes).as_bytes());
	let expected_sha256 = BASE64_STANDARD.encode(Sha256::digest(&expected_bytes));
	let wrong_blake3 = BASE64_STANDARD.encode([0u8; 32]);

	// 1. Mismatched checksum must fail closed with 400 BadDigest before committing
	let bad_put = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("virtual-bad.bin")
		.signed_header("x-amz-extent-manifest", "true")
		.signed_header("x-amz-checksum-blake3", &wrong_blake3)
		.body(manifest_bytes.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(bad_put.status(), StatusCode::BAD_REQUEST);

	let get_bad = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::GET)
		.path("virtual-bad.bin")
		.send()
		.await
		.unwrap();
	assert_eq!(get_bad.status(), StatusCode::NOT_FOUND);

	// 2. Valid checksums succeed and persist checksums
	let put_resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("virtual.bin")
		.signed_header("x-amz-extent-manifest", "true")
		.signed_header("x-amz-checksum-blake3", &expected_blake3)
		.signed_header("x-amz-checksum-sha256", &expected_sha256)
		.body(manifest_bytes)
		.send()
		.await
		.unwrap();
	assert_eq!(put_resp.status(), StatusCode::OK);
	assert_eq!(
		put_resp.headers()["x-amz-checksum-blake3"],
		expected_blake3.as_str()
	);
	assert_eq!(
		put_resp.headers()["x-amz-checksum-sha256"],
		expected_sha256.as_str()
	);

	// 3. Full GetObject returns exact expected bytes
	let full_get = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::GET)
		.path("virtual.bin")
		.send()
		.await
		.unwrap();
	assert_eq!(full_get.status(), StatusCode::OK);
	let full_body = full_get.into_body().collect().await.unwrap().to_bytes();
	assert_eq!(full_body.as_ref(), expected_bytes.as_slice());

	// 4. Range: GET across extent boundary (1_199_000..=1_201_999)
	let range_get = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::GET)
		.path("virtual.bin")
		.signed_header("Range", "bytes=1199000-1201999")
		.send()
		.await
		.unwrap();
	assert_eq!(range_get.status(), StatusCode::PARTIAL_CONTENT);
	let range_body = range_get.into_body().collect().await.unwrap().to_bytes();
	assert_eq!(range_body.as_ref(), &expected_bytes[1_199_000..1_202_000]);

	// 5. Delete original source objects and verify virtual object still serves exact bytes
	ctx.client
		.delete_object()
		.bucket(&bucket)
		.key("src-a.bin")
		.send()
		.await
		.unwrap();
	ctx.client
		.delete_object()
		.bucket(&bucket)
		.key("src-b.bin")
		.send()
		.await
		.unwrap();

	let after_del_get = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::GET)
		.path("virtual.bin")
		.send()
		.await
		.unwrap();
	assert_eq!(after_del_get.status(), StatusCode::OK);
	let after_del_body = after_del_get
		.into_body()
		.collect()
		.await
		.unwrap()
		.to_bytes();
	assert_eq!(after_del_body.as_ref(), expected_bytes.as_slice());

	let after_del_range = ctx
		.custom_request
		.builder(bucket)
		.method(Method::GET)
		.path("virtual.bin")
		.signed_header("Range", "bytes=1799500-1899999")
		.send()
		.await
		.unwrap();
	assert_eq!(after_del_range.status(), StatusCode::PARTIAL_CONTENT);
	let after_del_range_body = after_del_range
		.into_body()
		.collect()
		.await
		.unwrap()
		.to_bytes();
	assert_eq!(after_del_range_body.as_ref(), &expected_bytes[1_799_500..]);
}

#[tokio::test]
async fn test_upload_part_copy_range_zero_copy() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("mpu-copy-range-zerocopy");

	let src_data = deterministic_bytes(0x33, 2_200_000);
	ctx.client
		.put_object()
		.bucket(&bucket)
		.key("source.bin")
		.body(ByteStream::from(src_data.clone()))
		.send()
		.await
		.unwrap();

	let mpu = ctx
		.client
		.create_multipart_upload()
		.bucket(&bucket)
		.key("dest.bin")
		.send()
		.await
		.unwrap();
	let upload_id = mpu.upload_id().unwrap();

	let copy_resp = ctx
		.client
		.upload_part_copy()
		.bucket(&bucket)
		.key("dest.bin")
		.upload_id(upload_id)
		.part_number(1)
		.copy_source(format!("{bucket}/source.bin"))
		.copy_source_range("bytes=500000-1499999")
		.send()
		.await
		.unwrap();
	let part_etag = copy_resp
		.copy_part_result()
		.unwrap()
		.e_tag()
		.unwrap()
		.to_string();

	let cmp = CompletedMultipartUpload::builder()
		.parts(
			CompletedPart::builder()
				.part_number(1)
				.e_tag(part_etag)
				.build(),
		)
		.build();
	ctx.client
		.complete_multipart_upload()
		.bucket(&bucket)
		.key("dest.bin")
		.upload_id(upload_id)
		.multipart_upload(cmp)
		.send()
		.await
		.unwrap();

	// Delete source and verify copied range still reads cleanly
	ctx.client
		.delete_object()
		.bucket(&bucket)
		.key("source.bin")
		.send()
		.await
		.unwrap();

	let get_resp = ctx
		.custom_request
		.builder(bucket)
		.method(Method::GET)
		.path("dest.bin")
		.send()
		.await
		.unwrap();
	assert_eq!(get_resp.status(), StatusCode::OK);
	let body = get_resp.into_body().collect().await.unwrap().to_bytes();
	assert_eq!(body.as_ref(), &src_data[500_000..1_500_000]);
}

#[tokio::test]
async fn test_extent_manifest_edge_cases() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("extent-edge-cases");

	let src_plain = deterministic_bytes(0x55, 8192);
	ctx.client
		.put_object()
		.bucket(&bucket)
		.key("plain.bin")
		.body(ByteStream::from(src_plain.clone()))
		.send()
		.await
		.unwrap();

	let ssec_key = BASE64_STANDARD.encode([0xABu8; 32]);
	let ssec_md5 = BASE64_STANDARD.encode(md5::Md5::digest([0xABu8; 32]));
	let put_ssec = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("ssec.bin")
		.signed_header("x-amz-server-side-encryption-customer-algorithm", "AES256")
		.signed_header("x-amz-server-side-encryption-customer-key", &ssec_key)
		.signed_header("x-amz-server-side-encryption-customer-key-md5", &ssec_md5)
		.body(src_plain.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(put_ssec.status(), StatusCode::OK);

	// 1. Out-of-bounds (offset + length > source size)
	let oob_manifest = serde_json::to_vec(&serde_json::json!([
		{ "source_key": "plain.bin", "offset": 4096, "length": 5000 }
	]))
	.unwrap();
	let resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("oob.bin")
		.signed_header("x-amz-extent-manifest", "true")
		.body(oob_manifest)
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	// 2. Zero-length extent
	let zero_manifest = serde_json::to_vec(&serde_json::json!([
		{ "source_key": "plain.bin", "offset": 0, "length": 0 }
	]))
	.unwrap();
	let resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("zero.bin")
		.signed_header("x-amz-extent-manifest", "true")
		.body(zero_manifest)
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	// 3. > 1 MiB manifest rejected
	let oversized = vec![b' '; 1024 * 1024 + 16];
	let resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("oversized.bin")
		.signed_header("x-amz-extent-manifest", "true")
		.body(oversized)
		.send()
		.await
		.unwrap();
	assert!(
		resp.status() == StatusCode::BAD_REQUEST || resp.status() == StatusCode::PAYLOAD_TOO_LARGE
	);

	// 4. SSE-C destination rejected on extent manifest
	let valid_manifest = serde_json::to_vec(&serde_json::json!([
		{ "source_key": "plain.bin", "offset": 0, "length": 1024 }
	]))
	.unwrap();
	let resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("dest-ssec.bin")
		.signed_header("x-amz-extent-manifest", "true")
		.signed_header("x-amz-server-side-encryption-customer-algorithm", "AES256")
		.signed_header("x-amz-server-side-encryption-customer-key", &ssec_key)
		.signed_header("x-amz-server-side-encryption-customer-key-md5", &ssec_md5)
		.body(valid_manifest)
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	// 5. SSE-C source rejected on extent manifest
	let ssec_src_manifest = serde_json::to_vec(&serde_json::json!([
		{ "source_key": "ssec.bin", "offset": 0, "length": 1024 }
	]))
	.unwrap();
	let resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("from-ssec.bin")
		.signed_header("x-amz-extent-manifest", "true")
		.body(ssec_src_manifest)
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	// 6. Wrong expected x-amz-checksum-blake3 fails closed with 400 BadDigest without committing
	let bad_manifest = serde_json::to_vec(&serde_json::json!([
		{ "source_key": "plain.bin", "offset": 100, "length": 4096 }
	]))
	.unwrap();
	let wrong_b3 = BASE64_STANDARD.encode([0xFFu8; 32]);
	let resp = ctx
		.custom_request
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("bad-digest.bin")
		.signed_header("x-amz-extent-manifest", "true")
		.signed_header("x-amz-checksum-blake3", &wrong_b3)
		.body(bad_manifest)
		.send()
		.await
		.unwrap();
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
	let err_body = String::from_utf8(
		resp.into_body()
			.collect()
			.await
			.unwrap()
			.to_bytes()
			.to_vec(),
	)
	.unwrap();
	assert!(err_body.contains("BadDigest"), "got body: {}", err_body);

	let get_bad = ctx
		.custom_request
		.builder(bucket)
		.method(Method::GET)
		.path("bad-digest.bin")
		.send()
		.await
		.unwrap();
	assert_eq!(get_bad.status(), StatusCode::NOT_FOUND);
}

fn extract_xml_tag(xml: &str, tag: &str) -> String {
	let open = format!("<{tag}>");
	let close = format!("</{tag}>");
	let start = xml.find(&open).unwrap() + open.len();
	let end = xml[start..].find(&close).unwrap() + start;
	xml[start..end].to_string()
}

#[tokio::test]
async fn test_3node_cluster_virtual_extent_and_zerocopy_failover() {
	let cluster = TestCluster::start(3, "lmdb").await;
	let bucket = cluster.create_bucket("cluster-extents");

	let src_a = generate_payload("src-0.bin", 2_500_000, 101, PayloadPattern::Incompressible);
	let src_b = generate_payload("src-1.bin", 2_500_000, 202, PayloadPattern::Incompressible);

	// Upload src-0.bin on Node 0 and src-1.bin on Node 1
	let put_a = cluster
		.requester(0)
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("src-0.bin")
		.body(src_a.bytes.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(put_a.status(), StatusCode::OK);

	let put_b = cluster
		.requester(1)
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("src-1.bin")
		.body(src_b.bytes.clone())
		.send()
		.await
		.unwrap();
	assert_eq!(put_b.status(), StatusCode::OK);

	// Compose extent-manifest virtual object on Node 2
	let manifest = serde_json::to_vec(&serde_json::json!([
		{ "source_key": "src-0.bin", "offset": 500_000, "length": 1_200_000 },
		{ "source_key": "src-1.bin", "offset": 1_048_000, "length": 600_000 },
		{ "source_key": "src-0.bin", "offset": 2_100_000, "length": 100_000 },
	]))
	.unwrap();

	let mut expected_virtual = Vec::with_capacity(1_900_000);
	expected_virtual.extend_from_slice(&src_a.bytes[500_000..1_700_000]);
	expected_virtual.extend_from_slice(&src_b.bytes[1_048_000..1_648_000]);
	expected_virtual.extend_from_slice(&src_a.bytes[2_100_000..2_200_000]);
	let truth = compute_ground_truth("virtual.bin", &expected_virtual);

	let put_virtual = cluster
		.requester(2)
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("virtual.bin")
		.signed_header("x-amz-extent-manifest", "true")
		.signed_header("x-amz-checksum-blake3", &truth.blake3_b64)
		.signed_header("x-amz-checksum-sha256", &truth.sha256_b64)
		.body(manifest)
		.send()
		.await
		.unwrap();
	assert_eq!(put_virtual.status(), StatusCode::OK);

	// Zero-copy UploadPartCopy with x-amz-copy-source-range on Node 2
	let init_mpu = cluster
		.requester(2)
		.builder(bucket.clone())
		.method(Method::POST)
		.path("copied-range.bin")
		.query_param("uploads", None::<&str>)
		.send()
		.await
		.unwrap();
	assert_eq!(init_mpu.status(), StatusCode::OK);
	let init_xml = String::from_utf8(
		init_mpu
			.into_body()
			.collect()
			.await
			.unwrap()
			.to_bytes()
			.to_vec(),
	)
	.unwrap();
	let upload_id = extract_xml_tag(&init_xml, "UploadId");

	let copy_part = cluster
		.requester(2)
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("copied-range.bin")
		.query_param("partNumber", Some("1"))
		.query_param("uploadId", Some(&upload_id))
		.signed_header("x-amz-copy-source", format!("/{}/src-0.bin", bucket))
		.signed_header("x-amz-copy-source-range", "bytes=500000-1499999")
		.send()
		.await
		.unwrap();
	assert_eq!(copy_part.status(), StatusCode::OK);
	let copy_xml = String::from_utf8(
		copy_part
			.into_body()
			.collect()
			.await
			.unwrap()
			.to_bytes()
			.to_vec(),
	)
	.unwrap();
	let part_etag = extract_xml_tag(&copy_xml, "ETag");

	let complete_xml = format!(
		"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part></CompleteMultipartUpload>",
		part_etag
	);
	let complete_mpu = cluster
		.requester(2)
		.builder(bucket.clone())
		.method(Method::POST)
		.path("copied-range.bin")
		.query_param("uploadId", Some(&upload_id))
		.body(complete_xml.into_bytes())
		.send()
		.await
		.unwrap();
	assert_eq!(complete_mpu.status(), StatusCode::OK);

	// Delete source objects on Node 0
	for key in ["src-0.bin", "src-1.bin"] {
		let del = cluster
			.requester(0)
			.builder(bucket.clone())
			.method(Method::DELETE)
			.path(key)
			.send()
			.await
			.unwrap();
		assert!(del.status() == StatusCode::NO_CONTENT || del.status() == StatusCode::OK);
	}

	// Kill Node 2 (SIGKILL) and verify Nodes 0 and 1 serve exact bytes + cross-extent Range
	cluster.kill_node(2);
	for node_idx in [0, 1] {
		let full = cluster
			.requester(node_idx)
			.builder(bucket.clone())
			.method(Method::GET)
			.path("virtual.bin")
			.send()
			.await
			.unwrap();
		assert_eq!(full.status(), StatusCode::OK);
		let full_bytes = full.into_body().collect().await.unwrap().to_bytes();
		assert_eq!(full_bytes.as_ref(), expected_virtual.as_slice());

		let range = cluster
			.requester(node_idx)
			.builder(bucket.clone())
			.method(Method::GET)
			.path("virtual.bin")
			.signed_header("Range", "bytes=1199000-1201999")
			.send()
			.await
			.unwrap();
		assert_eq!(range.status(), StatusCode::PARTIAL_CONTENT);
		let range_bytes = range.into_body().collect().await.unwrap().to_bytes();
		assert_eq!(
			range_bytes.as_ref(),
			&expected_virtual[1_199_000..1_202_000]
		);

		let copied = cluster
			.requester(node_idx)
			.builder(bucket.clone())
			.method(Method::GET)
			.path("copied-range.bin")
			.send()
			.await
			.unwrap();
		assert_eq!(copied.status(), StatusCode::OK);
		let copied_bytes = copied.into_body().collect().await.unwrap().to_bytes();
		assert_eq!(copied_bytes.as_ref(), &src_a.bytes[500_000..1_500_000]);
	}

	// Restart Node 2, wait until all nodes see all 3 peers connected, then kill Node 0
	cluster.restart_node(2);
	cluster.wait_healthy().await;
	let mesh_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
	for node in &cluster.nodes {
		let url = format!("{}/v2/GetClusterHealth", node.admin_uri());
		loop {
			if let Ok(resp) = cluster
				.admin_client
				.get(&url)
				.bearer_auth(&node.admin_token)
				.send()
				.await
			{
				if let Ok(body) = resp.json::<serde_json::Value>().await {
					if body["connectedNodes"].as_u64() == Some(3)
						&& body["partitionsAllOk"].as_u64() == body["partitions"].as_u64()
					{
						break;
					}
				}
			}
			assert!(
				std::time::Instant::now() < mesh_deadline,
				"node did not reconnect full 3-node mesh in time"
			);
			tokio::time::sleep(std::time::Duration::from_millis(200)).await;
		}
	}
	cluster.kill_node(0);

	for node_idx in [1, 2] {
		let full = cluster
			.requester(node_idx)
			.builder(bucket.clone())
			.method(Method::GET)
			.path("virtual.bin")
			.send()
			.await
			.unwrap();
		assert_eq!(full.status(), StatusCode::OK);
		let full_bytes = full.into_body().collect().await.unwrap().to_bytes();
		assert_eq!(full_bytes.as_ref(), expected_virtual.as_slice());

		let range = cluster
			.requester(node_idx)
			.builder(bucket.clone())
			.method(Method::GET)
			.path("virtual.bin")
			.signed_header("Range", "bytes=1799500-1899999")
			.send()
			.await
			.unwrap();
		assert_eq!(range.status(), StatusCode::PARTIAL_CONTENT);
		let range_bytes = range.into_body().collect().await.unwrap().to_bytes();
		assert_eq!(range_bytes.as_ref(), &expected_virtual[1_799_500..]);

		let copied = cluster
			.requester(node_idx)
			.builder(bucket.clone())
			.method(Method::GET)
			.path("copied-range.bin")
			.send()
			.await
			.unwrap();
		assert_eq!(copied.status(), StatusCode::OK);
		let copied_bytes = copied.into_body().collect().await.unwrap().to_bytes();
		assert_eq!(copied_bytes.as_ref(), &src_a.bytes[500_000..1_500_000]);
	}
}
