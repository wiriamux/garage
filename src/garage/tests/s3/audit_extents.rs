//! Regression tests for audit findings on extent manifests and ranged
//! `UploadPartCopy`: S1, H5, H6, H7 and M-D3.

use base64::prelude::*;
use hyper::{Method, StatusCode};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::common;
use crate::common::audit::*;
use crate::common::custom_requester::CustomRequester;

fn manifest_body(extents: &[(&str, u64, u64)]) -> Vec<u8> {
	serde_json::to_vec(
		&extents
			.iter()
			.map(|(k, o, l)| json!({ "source_key": k, "offset": o, "length": l }))
			.collect::<Vec<_>>(),
	)
	.unwrap()
}

async fn manifest(
	requester: &CustomRequester,
	bucket: &str,
	key: &str,
	extents: &[(&str, u64, u64)],
	headers: &[(&str, &str)],
) -> Reply {
	let mut all = vec![("x-amz-extent-manifest", "true")];
	all.extend_from_slice(headers);
	send(
		requester,
		Method::PUT,
		bucket,
		key,
		&[],
		&all,
		&manifest_body(extents),
	)
	.await
}

#[tokio::test]
async fn s1_write_only_key_cannot_read_through_a_manifest() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("s1-manifest");
	let secret = b"TOP-SECRET-PAYROLL:0123456789abcdef";
	assert_eq!(put(&ctx, &bucket, "secret", &[], secret).await.status, 200);
	let wo = requester_with(&ctx, &bucket, &["--write"]);

	let right = BASE64_STANDARD.encode(Sha256::digest(&secret[..1]));
	let wrong = BASE64_STANDARD.encode(Sha256::digest(b"wrong"));
	for sum in [&right, &wrong] {
		let r = manifest(
			&wo,
			&bucket,
			"probe",
			&[("secret", 0, 1)],
			&[("x-amz-checksum-sha256", sum)],
		)
		.await;
		assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
	}
	// Existence of a source must not be observable either
	let r = manifest(&wo, &bucket, "probe", &[("nothing", 0, 1)], &[]).await;
	assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
}

// ---- H5 ----

#[cfg(feature = "failpoints")]
#[tokio::test]
async fn h5_failed_manifest_put_releases_its_block_references() {
	use crate::common::failpoint::Failpoint;

	let ctx = common::context();
	let bucket = ctx.create_bucket("h5-cleanup");
	let id = bucket_id(&ctx, &bucket).await;
	let data = pattern(20, 2_000_000);
	assert_eq!(put(&ctx, &bucket, "src", &[], &data).await.status, 200);
	let block = blocks(&ctx, &id, "src").await[0].clone();
	assert_eq!(refcount(&ctx, &block).await, 1);

	let _fp = Failpoint::fail("extent_before_commit", &bucket, "dst");
	let r = manifest(
		&ctx.custom_request,
		&bucket,
		"dst",
		&[("src", 0, 2_000_000)],
		&[],
	)
	.await;
	assert!(r.status.is_server_error(), "{}", r.text());

	let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
	while refcount(&ctx, &block).await != 1 {
		assert!(
			std::time::Instant::now() < deadline,
			"block reference leaked: refcount {}",
			refcount(&ctx, &block).await
		);
		tokio::time::sleep(std::time::Duration::from_millis(100)).await;
	}
	assert_eq!(get(&ctx, &bucket, "dst").await.status, 404);
}

#[cfg(feature = "failpoints")]
#[tokio::test]
async fn h5_source_deleted_during_manifest_put_fails_closed() {
	use crate::common::failpoint::Failpoint;

	let ctx = common::context();
	let bucket = ctx.create_bucket("h5-recheck");
	let data = pattern(21, 2_000_000);
	assert_eq!(put(&ctx, &bucket, "src", &[], &data).await.status, 200);
	assert_eq!(put(&ctx, &bucket, "dst", &[], b"keep me").await.status, 200);

	let fp = Failpoint::pause("extent_after_resolve", &bucket, "dst");
	let task = {
		let (ctx, bucket) = (ctx.clone(), bucket.clone());
		tokio::spawn(async move {
			manifest(
				&ctx.custom_request,
				&bucket,
				"dst",
				&[("src", 0, 2_000_000)],
				&[],
			)
			.await
		})
	};
	fp.wait_hits(1).await;
	ctx.client
		.delete_object()
		.bucket(&bucket)
		.key("src")
		.send()
		.await
		.unwrap();
	fp.release();

	let r = task.await.unwrap();
	assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text());
	assert_eq!(get(&ctx, &bucket, "dst").await.body, b"keep me");
}

// ---- H6 ----

#[tokio::test]
async fn h6_manifest_expansion_is_capped() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("h6-blocks");
	let len = 11 * 1024 * 1024;
	assert_eq!(
		put(&ctx, &bucket, "src", &[], &pattern(22, len))
			.await
			.status,
		200
	);
	// 11 blocks, 10_000 times
	let extents = vec![("src", 0, len as u64); 10_000];
	let r = manifest(&ctx.custom_request, &bucket, "huge", &extents, &[]).await;
	assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
	assert_eq!(get(&ctx, &bucket, "huge").await.status, 404);
}

// ---- H7 ----

#[tokio::test]
async fn h7_upload_part_copy_of_a_prefix_extent_into_sse_c() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("h7-ssec");
	let data = pattern(23, 3 * 1024 * 1024);
	assert_eq!(put(&ctx, &bucket, "src", &[], &data).await.status, 200);
	// A virtual object made of prefixes of the first block
	let prefix = 500_000u64;
	let extents = vec![("src", 0, prefix); 4];
	let r = manifest(&ctx.custom_request, &bucket, "virt", &extents, &[]).await;
	assert_eq!(r.status, 200, "{}", r.text());

	let key = BASE64_STANDARD.encode([7u8; 32]);
	let key_md5 = BASE64_STANDARD.encode(<md5::Md5 as md5::Digest>::digest([7u8; 32]));
	let up = ctx
		.client
		.create_multipart_upload()
		.bucket(&bucket)
		.key("enc")
		.sse_customer_algorithm("AES256")
		.sse_customer_key(&key)
		.sse_customer_key_md5(&key_md5)
		.send()
		.await
		.unwrap();
	let upload_id = up.upload_id().unwrap();
	let part = ctx
		.client
		.upload_part_copy()
		.bucket(&bucket)
		.key("enc")
		.upload_id(upload_id)
		.part_number(1)
		.copy_source(format!("{}/virt", bucket))
		.sse_customer_algorithm("AES256")
		.sse_customer_key(&key)
		.sse_customer_key_md5(&key_md5)
		.send()
		.await
		.expect("UploadPartCopy of a prefix extent into SSE-C");
	ctx.client
		.complete_multipart_upload()
		.bucket(&bucket)
		.key("enc")
		.upload_id(upload_id)
		.multipart_upload(
			aws_sdk_s3::types::CompletedMultipartUpload::builder()
				.parts(
					aws_sdk_s3::types::CompletedPart::builder()
						.part_number(1)
						.e_tag(part.copy_part_result().unwrap().e_tag().unwrap())
						.build(),
				)
				.build(),
		)
		.send()
		.await
		.unwrap();
	let got = ctx
		.client
		.get_object()
		.bucket(&bucket)
		.key("enc")
		.sse_customer_algorithm("AES256")
		.sse_customer_key(&key)
		.sse_customer_key_md5(&key_md5)
		.send()
		.await
		.unwrap()
		.body
		.collect()
		.await
		.unwrap()
		.into_bytes();
	assert_eq!(got.as_ref(), data[..prefix as usize].repeat(4).as_slice());
}

// ---- M-D3 ----

#[cfg(feature = "failpoints")]
#[tokio::test]
async fn md3_upload_part_copy_holds_block_references_while_streaming() {
	use crate::common::failpoint::Failpoint;

	let ctx = common::context();
	let bucket = ctx.create_bucket("md3-refs");
	let id = bucket_id(&ctx, &bucket).await;
	let data = pattern(24, 6 * 1024 * 1024);
	assert_eq!(put(&ctx, &bucket, "src", &[], &data).await.status, 200);
	let block = blocks(&ctx, &id, "src").await[0].clone();
	let upload_id = ctx
		.client
		.create_multipart_upload()
		.bucket(&bucket)
		.key("dst")
		.send()
		.await
		.unwrap()
		.upload_id()
		.unwrap()
		.to_string();

	let fp = Failpoint::pause("copy_part_after_block", &bucket, "dst");
	let task = {
		let (ctx, bucket, upload_id) = (ctx.clone(), bucket.clone(), upload_id.clone());
		tokio::spawn(async move {
			ctx.client
				.upload_part_copy()
				.bucket(&bucket)
				.key("dst")
				.upload_id(upload_id)
				.part_number(1)
				.copy_source(format!("{}/src", bucket))
				.send()
				.await
		})
	};
	fp.wait_hits(1).await;
	assert_eq!(
		refcount(&ctx, &block).await,
		2,
		"the destination must reference source blocks before reading them"
	);
	fp.release();
	task.await.unwrap().unwrap();
}

/// The delete is acknowledged, but has not reached the version table yet
#[cfg(feature = "failpoints")]
#[tokio::test]
async fn h5_recheck_sees_a_delete_before_the_version_table_does() {
	use crate::common::failpoint::Failpoint;

	let ctx = common::context();
	let bucket = ctx.create_bucket("h5-delayed");
	let id = bucket_id(&ctx, &bucket).await;
	let data = pattern(29, 2_000_000);
	assert_eq!(put(&ctx, &bucket, "src", &[], &data).await.status, 200);

	let _delayed = Failpoint::fail("version_cleanup", &id, "src");
	let fp = Failpoint::pause("extent_after_resolve", &bucket, "dst");
	let task = {
		let (ctx, bucket) = (ctx.clone(), bucket.clone());
		tokio::spawn(async move {
			manifest(
				&ctx.custom_request,
				&bucket,
				"dst",
				&[("src", 0, 2_000_000)],
				&[],
			)
			.await
		})
	};
	fp.wait_hits(1).await;
	ctx.client
		.delete_object()
		.bucket(&bucket)
		.key("src")
		.send()
		.await
		.unwrap();
	fp.release();

	let r = task.await.unwrap();
	assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text());
	assert_eq!(get(&ctx, &bucket, "dst").await.status, 404);
}
