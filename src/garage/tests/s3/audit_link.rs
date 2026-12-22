//! Regression tests for audit findings on link-by-hash: S1/M-S4, D3, M-S1,
//! M-S3 and the related Low items.

use base64::prelude::*;
use hyper::{Method, StatusCode};
use serde_json::json;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::common;
use crate::common::audit::*;

async fn indexed_bucket(ctx: &common::Context, name: &str) -> (String, String) {
	let bucket = ctx.create_bucket(name);
	let id = bucket_id(ctx, &bucket).await;
	set_bucket(ctx, &id, json!({ "hashIndexAlgos": ["sha1", "sha256"] })).await;
	(bucket, id)
}

fn sha256(data: &[u8]) -> String {
	hex::encode(Sha256::digest(data))
}

async fn link(
	ctx: &common::Context,
	bucket: &str,
	key: &str,
	data: &[u8],
	headers: &[(&str, &str)],
) -> Reply {
	let digest = sha256(data);
	let size = data.len().to_string();
	let mut all = vec![
		("x-amz-link-checksum-sha256", digest.as_str()),
		("x-amz-link-size", size.as_str()),
	];
	all.extend_from_slice(headers);
	put(ctx, bucket, key, &all, b"").await
}

#[tokio::test]
async fn s1_link_by_hash_needs_read_permission() {
	let ctx = common::context();
	let (bucket, _) = indexed_bucket(&ctx, "s1-link").await;
	let data = b"a secret whose digest the attacker guesses";
	assert_eq!(put(&ctx, &bucket, "secret", &[], data).await.status, 200);
	let wo = requester_with(&ctx, &bucket, &["--write"]);
	for content in [data.as_slice(), b"a wrong guess"] {
		let digest = sha256(content);
		let size = content.len().to_string();
		let r = send(
			&wo,
			Method::PUT,
			&bucket,
			"stolen",
			&[],
			&[
				("x-amz-link-checksum-sha256", &digest),
				("x-amz-link-size", &size),
			],
			&[],
		)
		.await;
		assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
	}
}

#[cfg(feature = "failpoints")]
#[tokio::test]
async fn d3_source_deleted_during_link_keeps_the_destination() {
	use crate::common::failpoint::Failpoint;

	let ctx = common::context();
	let (bucket, id) = indexed_bucket(&ctx, "d3").await;
	let source = pattern(40, 2_000_000);
	let target = pattern(41, 1_500_000);
	assert_eq!(put(&ctx, &bucket, "src", &[], &source).await.status, 200);
	assert_eq!(put(&ctx, &bucket, "dst", &[], &target).await.status, 200);
	let source_block = blocks(&ctx, &id, "src").await[0].clone();
	let target_block = blocks(&ctx, &id, "dst").await[0].clone();

	let fp = Failpoint::pause("link_before_recheck", &bucket, "dst");
	let task = {
		let (ctx, bucket, source) = (ctx.clone(), bucket.clone(), source.clone());
		tokio::spawn(async move { link(&ctx, &bucket, "dst", &source, &[]).await })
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
	assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{}", r.text());
	let got = get(&ctx, &bucket, "dst").await;
	assert_eq!(got.status, 200, "the destination object was deleted");
	assert!(got.body == target, "the destination object changed");

	let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
	loop {
		let counts = (
			refcount(&ctx, &source_block).await,
			refcount(&ctx, &target_block).await,
		);
		if counts == (0, 1) {
			break;
		}
		assert!(
			std::time::Instant::now() < deadline,
			"refcounts did not return to baseline: {:?}",
			counts
		);
		tokio::time::sleep(std::time::Duration::from_millis(100)).await;
	}
}

/// The body never ends: the refusal must not wait for it.
#[tokio::test]
async fn ms1_link_put_rejects_a_body_without_buffering_it() {
	use tokio::io::{AsyncReadExt, AsyncWriteExt};

	let ctx = common::context();
	let (bucket, _) = indexed_bucket(&ctx, "ms1").await;
	let sig = ctx.custom_request.sigv4();
	let digest = sha256(b"x");
	let (path, host, date) = (format!("/{}/k", bucket), "s3.garage", sig.date());
	let canonical = format!(
		"PUT\n{path}\n\nhost:{host}\nx-amz-content-sha256:UNSIGNED-PAYLOAD\nx-amz-date:{date}\nx-amz-link-checksum-sha256:{digest}\nx-amz-link-size:1\n\nhost;x-amz-content-sha256;x-amz-date;x-amz-link-checksum-sha256;x-amz-link-size\nUNSIGNED-PAYLOAD"
	);
	let request = format!(
		"PUT {path} HTTP/1.1\r\nhost: {host}\r\nx-amz-content-sha256: UNSIGNED-PAYLOAD\r\nx-amz-date: {date}\r\nx-amz-link-checksum-sha256: {digest}\r\nx-amz-link-size: 1\r\nauthorization: AWS4-HMAC-SHA256 Credential={},SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-link-checksum-sha256;x-amz-link-size,Signature={}\r\ntransfer-encoding: chunked\r\n\r\n4\r\nbody\r\n",
		sig.credential(),
		sig.sign_request(&canonical)
	);
	let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", ctx.garage.s3_port))
		.await
		.unwrap();
	stream.write_all(request.as_bytes()).await.unwrap();

	let mut buf = [0u8; 1024];
	let n = tokio::time::timeout(std::time::Duration::from_secs(15), stream.read(&mut buf))
		.await
		.expect("server waits for the whole body before refusing it")
		.unwrap();
	let reply = String::from_utf8_lossy(&buf[..n]);
	assert!(reply.starts_with("HTTP/1.1 400"), "{}", reply);
}

#[tokio::test]
async fn ms3_sha1_cannot_select_a_source_by_itself() {
	let ctx = common::context();
	let (bucket, _) = indexed_bucket(&ctx, "ms3").await;
	let data = b"collision-prone digest";
	assert_eq!(put(&ctx, &bucket, "src", &[], data).await.status, 200);
	let sha1 = hex::encode(Sha1::digest(data));
	let size = data.len().to_string();
	let base = [
		("x-amz-link-checksum-sha1", sha1.as_str()),
		("x-amz-link-size", size.as_str()),
	];
	let r = put(&ctx, &bucket, "dst", &base, b"").await;
	assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());

	let verify = sha256(data);
	let mut with_verify = base.to_vec();
	with_verify.push(("x-amz-link-verify-sha256", &verify));
	let r = put(&ctx, &bucket, "dst", &with_verify, b"").await;
	assert_eq!(r.status, 200, "{}", r.text());
}

#[tokio::test]
async fn low_link_checks_the_request_checksum() {
	let ctx = common::context();
	let (bucket, _) = indexed_bucket(&ctx, "low-ck").await;
	let data = b"linked content";
	assert_eq!(put(&ctx, &bucket, "src", &[], data).await.status, 200);
	let wrong = BASE64_STANDARD.encode(Sha256::digest(b"not the empty body"));
	let r = link(
		&ctx,
		&bucket,
		"dst",
		data,
		&[("x-amz-checksum-sha256", &wrong)],
	)
	.await;
	assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
	assert_eq!(get(&ctx, &bucket, "dst").await.status, 404);
}

/// The delete is acknowledged, but has not reached the version table yet
#[cfg(feature = "failpoints")]
#[tokio::test]
async fn d3_recheck_sees_a_delete_before_the_version_table_does() {
	use crate::common::failpoint::Failpoint;

	let ctx = common::context();
	let (bucket, id) = indexed_bucket(&ctx, "d3-delayed").await;
	let source = pattern(42, 2_000_000);
	assert_eq!(put(&ctx, &bucket, "src", &[], &source).await.status, 200);

	let _delayed = Failpoint::fail("version_cleanup", &id, "src");
	let fp = Failpoint::pause("link_before_recheck", &bucket, "dst");
	let task = {
		let (ctx, bucket, source) = (ctx.clone(), bucket.clone(), source.clone());
		tokio::spawn(async move { link(&ctx, &bucket, "dst", &source, &[]).await })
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
	assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{}", r.text());
	assert_eq!(get(&ctx, &bucket, "dst").await.status, 404);
}
