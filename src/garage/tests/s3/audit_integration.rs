//! Audit findings that only exist once several features are combined:
//! H1 on link/manifest/hash-link writes, M-D2 on virtual extent objects.

use hyper::{Method, StatusCode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::common;
use crate::common::audit::*;

async fn indexed_bucket(ctx: &common::Context, name: &str) -> String {
	let bucket = ctx.create_bucket(name);
	let id = bucket_id(ctx, &bucket).await;
	set_bucket(ctx, &id, json!({ "hashIndexAlgos": ["sha256"] })).await;
	bucket
}

fn sha256(data: &[u8]) -> String {
	hex::encode(Sha256::digest(data))
}

async fn hash_link(ctx: &common::Context, bucket: &str, item: Value) -> Value {
	let body = serde_json::to_vec(&json!({ "items": [item] })).unwrap();
	send(
		&ctx.custom_request,
		Method::POST,
		bucket,
		"",
		&[("hash-link", "")],
		&[],
		&body,
	)
	.await
	.json()["results"][0]
		.clone()
}

#[tokio::test]
async fn h1_link_manifest_and_hash_link_check_preconditions() {
	let ctx = common::context();
	let bucket = indexed_bucket(&ctx, "h1-int").await;
	let data = pattern(50, 2_000_000);
	assert_eq!(put(&ctx, &bucket, "src", &[], &data).await.status, 200);
	let digest = sha256(&data);
	let size = data.len().to_string();
	let manifest = serde_json::to_vec(&json!([
		{ "source_key": "src", "offset": 0, "length": data.len() }
	]))
	.unwrap();

	for cond in [("if-none-match", "*"), ("if-match", "\"nope\"")] {
		assert_eq!(put(&ctx, &bucket, "dst", &[], b"keep me").await.status, 200);
		let r = put(
			&ctx,
			&bucket,
			"dst",
			&[
				("x-amz-link-checksum-sha256", &digest),
				("x-amz-link-size", &size),
				cond,
			],
			b"",
		)
		.await;
		assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "link {:?}", cond);
		assert_eq!(get(&ctx, &bucket, "dst").await.body, b"keep me");

		let r = put(
			&ctx,
			&bucket,
			"dst",
			&[("x-amz-extent-manifest", "true"), cond],
			&manifest,
		)
		.await;
		assert_eq!(
			r.status,
			StatusCode::PRECONDITION_FAILED,
			"manifest {:?}",
			cond
		);
		assert_eq!(get(&ctx, &bucket, "dst").await.body, b"keep me");
	}

	let mut item = json!({
		"target_key": "dst", "algo": "sha256", "digest": digest, "size": data.len(),
		"if_none_match": "*",
	});
	let result = hash_link(&ctx, &bucket, item.clone()).await;
	assert_eq!(result["status"], "precondition_failed", "{}", result);
	assert_eq!(get(&ctx, &bucket, "dst").await.body, b"keep me");
	item["target_key"] = json!("fresh");
	let result = hash_link(&ctx, &bucket, item).await;
	assert_eq!(result["status"], "linked", "{}", result);
}

#[tokio::test]
async fn md2_extent_objects_are_indexed_under_content_digests() {
	let ctx = common::context();
	let bucket = indexed_bucket(&ctx, "md2-ext").await;
	let data = pattern(51, 2_000_000);
	assert_eq!(put(&ctx, &bucket, "src", &[], &data).await.status, 200);
	let manifest = serde_json::to_vec(&json!([
		{ "source_key": "src", "offset": 100, "length": 1_500_000 }
	]))
	.unwrap();
	let r = put(
		&ctx,
		&bucket,
		"virt",
		&[("x-amz-extent-manifest", "true")],
		&manifest,
	)
	.await;
	assert_eq!(r.status, 200, "{}", r.text());

	let content = &data[100..1_500_100];
	let result = hash_link(
		&ctx,
		&bucket,
		json!({
			"target_key": "copy", "algo": "sha256",
			"digest": sha256(content), "size": content.len(),
		}),
	)
	.await;
	assert_eq!(result["status"], "linked", "{}", result);
	assert_eq!(get(&ctx, &bucket, "copy").await.body, content);
}

#[tokio::test]
async fn md2_multipart_from_ranged_copies_is_indexed_under_its_content() {
	let ctx = common::context();
	let bucket = indexed_bucket(&ctx, "md2-mpu").await;
	let data = pattern(52, 2_500_000);
	assert_eq!(put(&ctx, &bucket, "src", &[], &data).await.status, 200);

	let mpu = ctx
		.client
		.create_multipart_upload()
		.bucket(&bucket)
		.key("dst")
		.send()
		.await
		.unwrap();
	let upload_id = mpu.upload_id().unwrap();
	// Starts in the middle of the first block of the source
	let part = ctx
		.client
		.upload_part_copy()
		.bucket(&bucket)
		.key("dst")
		.upload_id(upload_id)
		.part_number(1)
		.copy_source(format!("{}/src", bucket))
		.copy_source_range("bytes=100-1500099")
		.send()
		.await
		.unwrap();
	ctx.client
		.complete_multipart_upload()
		.bucket(&bucket)
		.key("dst")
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

	let content = &data[100..1_500_100];
	assert_eq!(get(&ctx, &bucket, "dst").await.body, content);
	let result = hash_link(
		&ctx,
		&bucket,
		json!({
			"target_key": "copy", "algo": "sha256",
			"digest": sha256(content), "size": content.len(),
		}),
	)
	.await;
	assert_eq!(result["status"], "linked", "{}", result);
}
