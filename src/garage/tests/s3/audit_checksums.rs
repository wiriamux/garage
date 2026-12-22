//! Regression tests for audit findings S1 (digest disclosure) and H3 (default
//! checksum algorithms cannot be disabled).

use base64::prelude::*;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::common;
use crate::common::audit::*;

#[tokio::test]
async fn s1_bad_digest_does_not_disclose_the_computed_digest() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("s1-digest");
	let wrong = BASE64_STANDARD.encode(Sha256::digest(b"wrong"));
	let r = put(
		&ctx,
		&bucket,
		"k",
		&[("x-amz-checksum-sha256", &wrong)],
		b"content",
	)
	.await;
	assert_eq!(r.status, 400);
	let text = r.text();
	assert!(text.contains("BadDigest"), "{}", text);
	assert!(
		!text.contains("calculated") && !text.contains("Sha256(["),
		"{}",
		text
	);
}

#[tokio::test]
async fn h3_default_checksum_algos_can_be_disabled() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("h3-default");
	let id = bucket_id(&ctx, &bucket).await;
	set_bucket(&ctx, &id, json!({ "defaultChecksumAlgos": ["sha256"] })).await;
	set_bucket(&ctx, &id, json!({ "defaultChecksumAlgos": [] })).await;
	assert!(bucket_info(&ctx, &id).await["defaultChecksumAlgos"]
		.as_array()
		.is_none_or(|a| a.is_empty()));
}
