//! Regression tests for audit findings on the hash index: H3, M-D1, M-D2,
//! M-D4 and the related Low items.

use hyper::{Method, StatusCode};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::common;
use crate::common::audit::*;

async fn indexed_bucket(ctx: &common::Context, name: &str) -> (String, String) {
	let bucket = ctx.create_bucket(name);
	let id = bucket_id(ctx, &bucket).await;
	set_bucket(ctx, &id, json!({ "hashIndexAlgos": ["sha256"] })).await;
	(bucket, id)
}

async fn probe(ctx: &common::Context, bucket: &str, data: &[u8]) -> Reply {
	let digest = hex::encode(Sha256::digest(data));
	let size = data.len().to_string();
	send(
		&ctx.custom_request,
		Method::HEAD,
		bucket,
		"",
		&[
			("checksum-algo", "sha256"),
			("checksum", &digest),
			("size", &size),
		],
		&[],
		&[],
	)
	.await
}

#[tokio::test]
async fn h3_hash_index_algos_can_be_disabled_and_lowered() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("h3-index");
	let id = bucket_id(&ctx, &bucket).await;
	set_bucket(&ctx, &id, json!({ "hashIndexAlgos": ["sha256", "blake3"] })).await;
	set_bucket(&ctx, &id, json!({ "hashIndexAlgos": ["blake3"] })).await;
	assert_eq!(
		bucket_info(&ctx, &id).await["hashIndexAlgos"],
		json!(["BLAKE3"])
	);
	set_bucket(&ctx, &id, json!({ "hashIndexAlgos": [] })).await;
	assert!(bucket_info(&ctx, &id).await["hashIndexAlgos"]
		.as_array()
		.is_none_or(|a| a.is_empty()));
}

#[tokio::test]
async fn low_crc_algorithms_are_refused_for_the_hash_index() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("low-crc");
	let id = bucket_id(&ctx, &bucket).await;
	let (status, info) = update_bucket(&ctx, &id, json!({ "hashIndexAlgos": ["crc32"] })).await;
	assert_eq!(status, 400, "a CRC index cannot be probed: {}", info);
}

/// Stale entries (their tombstone was never written) must not hide a live one
/// that sorts after the first page.
#[cfg(feature = "failpoints")]
#[tokio::test]
async fn md1_stale_entries_do_not_hide_a_live_one() {
	use crate::common::failpoint::Failpoint;

	let ctx = common::context();
	let (bucket, _id) = indexed_bucket(&ctx, "md1").await;
	let data = b"same content in every object";

	// Each of these keys leaves one entry behind for a version that is gone
	let mut stale = vec![];
	for i in 0..150 {
		let key = format!("stale{}", i);
		let r = put(&ctx, &bucket, &key, &[], data).await;
		assert_eq!(r.status, 200, "{}", r.text());
		stale.push(r.header("x-amz-version-id").to_string());
		let _fp = Failpoint::fail("index_tombstone", &bucket, &key);
		// The delete itself is committed whether or not the request reports it
		send(
			&ctx.custom_request,
			Method::DELETE,
			&bucket,
			&key,
			&[],
			&[],
			&[],
		)
		.await;
		assert_eq!(get(&ctx, &bucket, &key).await.status, 404);
	}

	// Entries are paged in version id order: keep writing until the live one
	// sorts after the first page.
	stale.sort();
	let mut live = String::new();
	for _ in 0..200 {
		live = put(&ctx, &bucket, "live", &[], data)
			.await
			.header("x-amz-version-id")
			.to_string();
		if live > stale[100] {
			break;
		}
	}
	assert!(live > stale[100], "could not build the scenario");

	assert_eq!(probe(&ctx, &bucket, data).await.status, StatusCode::OK);
}

#[tokio::test]
async fn md2_multipart_and_post_objects_are_indexed_under_content_digests() {
	let ctx = common::context();
	let (bucket, _) = indexed_bucket(&ctx, "md2").await;

	// Multipart
	let parts = [pattern(30, 6 * 1024 * 1024), pattern(31, 1024 * 1024)];
	let up = ctx
		.client
		.create_multipart_upload()
		.bucket(&bucket)
		.key("mpu")
		.send()
		.await
		.unwrap();
	let upload_id = up.upload_id().unwrap();
	let mut done = aws_sdk_s3::types::CompletedMultipartUpload::builder();
	for (i, part) in parts.iter().enumerate() {
		let r = ctx
			.client
			.upload_part()
			.bucket(&bucket)
			.key("mpu")
			.upload_id(upload_id)
			.part_number(i as i32 + 1)
			.body(part.clone().into())
			.send()
			.await
			.unwrap();
		done = done.parts(
			aws_sdk_s3::types::CompletedPart::builder()
				.part_number(i as i32 + 1)
				.e_tag(r.e_tag().unwrap())
				.build(),
		);
	}
	ctx.client
		.complete_multipart_upload()
		.bucket(&bucket)
		.key("mpu")
		.upload_id(upload_id)
		.multipart_upload(done.build())
		.send()
		.await
		.unwrap();
	let whole = parts.concat();
	assert_eq!(
		probe(&ctx, &bucket, &whole).await.status,
		StatusCode::OK,
		"multipart object"
	);

	// POST object
	let body = "content uploaded by an HTML form";
	let res = super::postobject::send_post_object(&ctx, &bucket, "form", "f.txt", &[], body).await;
	assert!(res.status().is_success(), "{}", res.status());
	assert_eq!(
		probe(&ctx, &bucket, body.as_bytes()).await.status,
		StatusCode::OK,
		"POST object"
	);

	// Deleting both removes them from the index
	for key in ["mpu", "form"] {
		ctx.client
			.delete_object()
			.bucket(&bucket)
			.key(key)
			.send()
			.await
			.unwrap();
	}
	assert_eq!(
		probe(&ctx, &bucket, &whole).await.status,
		StatusCode::NOT_FOUND
	);
	assert_eq!(
		probe(&ctx, &bucket, body.as_bytes()).await.status,
		StatusCode::NOT_FOUND
	);
}

#[cfg(feature = "failpoints")]
#[tokio::test]
async fn md4_index_write_errors_do_not_fail_committed_requests() {
	use crate::common::failpoint::Failpoint;

	let ctx = common::context();
	let (bucket, _) = indexed_bucket(&ctx, "md4").await;
	let _fp = Failpoint::fail("index_write", &bucket, "k");
	let r = put(&ctx, &bucket, "k", &[], b"committed").await;
	assert_eq!(r.status, 200, "{}", r.text());
	assert_eq!(get(&ctx, &bucket, "k").await.body, b"committed");
}
