//! Regression tests for audit findings H1, H2 and H4 (conditional writes).

use hyper::{Method, StatusCode};
use serde_json::json;

use crate::common;
use crate::common::audit::*;
use crate::common::cluster::TestCluster;

const BLOCKS_LEN: usize = 2_500_000;

fn b3(data: &[u8]) -> String {
	use base64::prelude::*;
	BASE64_STANDARD.encode(blake3::hash(data).as_bytes())
}

#[tokio::test]
async fn h1_copy_object_checks_destination_preconditions() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("h1-copy");
	assert_eq!(put(&ctx, &bucket, "src", &[], b"source").await.status, 200);
	assert_eq!(put(&ctx, &bucket, "dst", &[], b"keep me").await.status, 200);

	let source = format!("{}/src", bucket);
	for cond in [("if-none-match", "*"), ("if-match", "\"nope\"")] {
		let r = put(
			&ctx,
			&bucket,
			"dst",
			&[("x-amz-copy-source", &source), cond],
			b"",
		)
		.await;
		assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{}", r.text());
		assert_eq!(get(&ctx, &bucket, "dst").await.body, b"keep me");
	}
	let r = put(
		&ctx,
		&bucket,
		"new",
		&[("x-amz-copy-source", &source), ("if-none-match", "*")],
		b"",
	)
	.await;
	assert_eq!(r.status, 200, "{}", r.text());
}

#[tokio::test]
async fn h1_complete_multipart_checks_preconditions_and_keeps_the_upload() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("h1-mpu");
	assert_eq!(put(&ctx, &bucket, "dst", &[], b"keep me").await.status, 200);
	let up = ctx
		.client
		.create_multipart_upload()
		.bucket(&bucket)
		.key("dst")
		.send()
		.await
		.unwrap();
	let upload_id = up.upload_id().unwrap();
	let part = ctx
		.client
		.upload_part()
		.bucket(&bucket)
		.key("dst")
		.upload_id(upload_id)
		.part_number(1)
		.body(pattern(1, 6 * 1024 * 1024).into())
		.send()
		.await
		.unwrap();
	let xml = format!(
		"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part></CompleteMultipartUpload>",
		part.e_tag().unwrap()
	);
	let r = send(
		&ctx.custom_request,
		Method::POST,
		&bucket,
		"dst",
		&[("uploadId", upload_id)],
		&[("if-none-match", "*")],
		xml.as_bytes(),
	)
	.await;
	assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{}", r.text());
	assert_eq!(get(&ctx, &bucket, "dst").await.body, b"keep me");
	let uploads = ctx
		.client
		.list_multipart_uploads()
		.bucket(&bucket)
		.send()
		.await
		.unwrap();
	assert_eq!(
		uploads.uploads().len(),
		1,
		"a 412 must not abort the upload"
	);
}

#[tokio::test]
async fn h4_etag_conditions_need_read_permission() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("h4-perm");
	assert_eq!(put(&ctx, &bucket, "k", &[], b"v1").await.status, 200);
	let wo = requester_with(&ctx, &bucket, &["--write"]);
	for cond in [("if-match", "\"nope\""), ("if-none-match", "\"nope\"")] {
		let r = send(&wo, Method::PUT, &bucket, "k", &[], &[cond], b"v2").await;
		assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
	}
}

// ---- H2: overwrite with identical content ----

async fn opt_in(ctx: &common::Context, bucket: &str) {
	let id = bucket_id(ctx, bucket).await;
	set_bucket(ctx, &id, json!({ "casDedupOverwrite": true })).await;
}

#[tokio::test]
async fn h2_dedup_is_opt_in_per_bucket_and_reversible() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("h2-optin");
	let id = bucket_id(&ctx, &bucket).await;
	for wanted in [false, true, false] {
		set_bucket(&ctx, &id, json!({ "casDedupOverwrite": wanted })).await;
		assert_eq!(
			bucket_info(&ctx, &id).await["casDedupOverwrite"],
			json!(wanted)
		);
	}
}

#[tokio::test]
async fn h2_identical_content_with_new_metadata_is_stored() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("h2-meta");
	let data = pattern(2, BLOCKS_LEN);
	let sum = b3(&data);
	let ck = ("x-amz-checksum-blake3", sum.as_str());
	let r1 = put(&ctx, &bucket, "k", &[ck, ("x-amz-meta-v", "1")], &data).await;
	let r2 = put(&ctx, &bucket, "k", &[ck, ("x-amz-meta-v", "2")], &data).await;
	assert_eq!((r1.status, r2.status), (StatusCode::OK, StatusCode::OK));
	assert_eq!(get(&ctx, &bucket, "k").await.header("x-amz-meta-v"), "2");
}

#[tokio::test]
async fn h2_identical_overwrite_creates_a_new_version() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("h2-mtime");
	let data = pattern(3, BLOCKS_LEN);
	let sum = b3(&data);
	let ck = [("x-amz-checksum-blake3", sum.as_str())];
	for opted_in in [false, true] {
		if opted_in {
			opt_in(&ctx, &bucket).await;
		}
		let r1 = put(&ctx, &bucket, "k", &ck, &data).await;
		let r2 = put(&ctx, &bucket, "k", &ck, &data).await;
		assert_eq!(r2.status, 200, "{}", r2.text());
		assert_ne!(
			r1.header("x-amz-version-id"),
			r2.header("x-amz-version-id"),
			"Last-Modified would be stale (opted in: {})",
			opted_in
		);
		assert_eq!(get(&ctx, &bucket, "k").await.body, data);
	}
}

#[cfg(feature = "failpoints")]
#[tokio::test]
async fn h2_delete_during_identical_overwrite_does_not_lose_the_object() {
	use crate::common::failpoint::Failpoint;

	let ctx = common::context();
	let bucket = ctx.create_bucket("h2-stale");
	opt_in(&ctx, &bucket).await;
	let data = pattern(4, BLOCKS_LEN);
	let sum = b3(&data);
	let ck = [("x-amz-checksum-blake3", sum.as_str())];
	assert_eq!(put(&ctx, &bucket, "k", &ck, &data).await.status, 200);

	let fp = Failpoint::pause("cas_after_source_read", &bucket, "k");
	let task = {
		let (ctx, bucket, data, sum) = (ctx.clone(), bucket.clone(), data.clone(), sum.clone());
		tokio::spawn(async move {
			put(
				&ctx,
				&bucket,
				"k",
				&[("x-amz-checksum-blake3", &sum)],
				&data,
			)
			.await
		})
	};
	fp.wait_hits(1).await;
	ctx.client
		.delete_object()
		.bucket(&bucket)
		.key("k")
		.send()
		.await
		.unwrap();
	fp.release();
	assert_eq!(task.await.unwrap().status, 200);

	// The PUT was acknowledged after the DELETE began: its content must be there
	let r = get(&ctx, &bucket, "k").await;
	assert_eq!(r.status, 200, "{}", r.text());
	assert_eq!(r.body, data);
}

#[tokio::test]
async fn h2_identical_overwrite_restores_a_missing_block() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("h2-missing");
	opt_in(&ctx, &bucket).await;
	let id = bucket_id(&ctx, &bucket).await;
	let data = pattern(5, BLOCKS_LEN);
	let sum = b3(&data);
	let ck = [("x-amz-checksum-blake3", sum.as_str())];
	assert_eq!(put(&ctx, &bucket, "k", &ck, &data).await.status, 200);

	let lost = blocks(&ctx, &id, "k").await[0].clone();
	assert_eq!(remove_block_file(&ctx.garage.path.join("data"), &lost), 1);

	assert_eq!(put(&ctx, &bucket, "k", &ck, &data).await.status, 200);
	assert_eq!(get(&ctx, &bucket, "k").await.body, data);
}

fn remove_block_file(dir: &std::path::Path, hash: &str) -> usize {
	let mut removed = 0;
	for entry in std::fs::read_dir(dir).unwrap() {
		let path = entry.unwrap().path();
		if path.is_dir() {
			removed += remove_block_file(&path, hash);
		} else if path
			.file_name()
			.unwrap()
			.to_string_lossy()
			.starts_with(hash)
		{
			std::fs::remove_file(path).unwrap();
			removed += 1;
		}
	}
	removed
}

// ---- H4: atomicity ----

/// Two concurrent `If-None-Match: *` writers: the first is held between its
/// last precondition check and its commit while the second runs.
#[cfg(feature = "failpoints")]
async fn concurrent_create(name: &str, len: usize) {
	use crate::common::failpoint::Failpoint;

	let ctx = common::context();
	let bucket = ctx.create_bucket(name);
	let commit = Failpoint::pause("cond_before_commit", &bucket, "k");
	let lock = Failpoint::watch("cond_before_lock", &bucket, "k");

	let writer = |seed: u64| {
		let (ctx, bucket) = (ctx.clone(), bucket.clone());
		tokio::spawn(async move {
			put(
				&ctx,
				&bucket,
				"k",
				&[("if-none-match", "*")],
				&pattern(seed, len),
			)
			.await
		})
	};
	let a = writer(10);
	commit.wait_hits(1).await;
	let b = writer(11);
	// Either B reaches the lock, or (not atomic) it gets through to the commit
	let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
	while !b.is_finished() && lock.hits() < 2 && commit.hits() < 2 {
		assert!(std::time::Instant::now() < deadline, "second writer stuck");
		tokio::time::sleep(std::time::Duration::from_millis(5)).await;
	}
	commit.release();

	let (a, b) = (a.await.unwrap(), b.await.unwrap());
	let mut statuses = [a.status.as_u16(), b.status.as_u16()];
	statuses.sort_unstable();
	assert_eq!(
		statuses,
		[200, 412],
		"exactly one writer may create the key"
	);
	let winner = if a.status == 200 { 10 } else { 11 };
	assert_eq!(get(&ctx, &bucket, "k").await.body, pattern(winner, len));
}

#[cfg(feature = "failpoints")]
#[tokio::test]
async fn h4_concurrent_create_inline_has_one_winner() {
	concurrent_create("h4-inline", 100).await;
}

#[cfg(feature = "failpoints")]
#[tokio::test]
async fn h4_concurrent_create_blocks_has_one_winner() {
	concurrent_create("h4-blocks", BLOCKS_LEN).await;
}

#[tokio::test]
async fn h4_replicated_cluster_refuses_conditional_writes_unless_opted_in() {
	for opted_in in [false, true] {
		let extra = if opted_in {
			"allow_non_atomic_conditional_writes = true"
		} else {
			""
		};
		let cluster = TestCluster::start_with(3, "lmdb", extra).await;
		let bucket = cluster.create_bucket("h4-rf3");
		let requester = cluster.requester(0);
		let cond = [("if-none-match", "*")];
		let r = send(&requester, Method::PUT, &bucket, "k", &[], &cond, b"v1").await;
		if opted_in {
			assert_eq!(r.status, 200, "{}", r.text());
			let r = send(&requester, Method::PUT, &bucket, "k", &[], &cond, b"v2").await;
			assert_eq!(r.status, 412, "{}", r.text());
		} else {
			assert_eq!(r.status, StatusCode::NOT_IMPLEMENTED, "{}", r.text());
			let r = send(&requester, Method::PUT, &bucket, "k", &[], &[], b"v1").await;
			assert_eq!(r.status, 200, "unconditional writes still work");
		}
	}
}
