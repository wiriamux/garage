//! Regression tests for audit findings on batch hash-link: S1, M-S3, M-D10
//! and the empty-headers Low item.

use hyper::{Method, StatusCode};
use serde_json::{json, Value};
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

fn item(target: &str, data: &[u8]) -> Value {
	json!({
		"target_key": target,
		"algo": "sha256",
		"digest": hex::encode(Sha256::digest(data)),
		"size": data.len(),
	})
}

async fn hash_link(
	requester: &crate::common::custom_requester::CustomRequester,
	bucket: &str,
	items: Vec<Value>,
) -> Reply {
	let body = serde_json::to_vec(&json!({ "items": items })).unwrap();
	send(
		requester,
		Method::POST,
		bucket,
		"",
		&[("hash-link", "")],
		&[],
		&body,
	)
	.await
}

#[tokio::test]
async fn s1_batch_link_needs_read_permission() {
	let ctx = common::context();
	let (bucket, _) = indexed_bucket(&ctx, "s1-batch").await;
	let data = b"batch secret";
	assert_eq!(put(&ctx, &bucket, "secret", &[], data).await.status, 200);
	let wo = requester_with(&ctx, &bucket, &["--write"]);
	let r = hash_link(&wo, &bucket, vec![item("stolen", data)]).await;
	assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
}

#[tokio::test]
async fn ms3_batch_link_by_sha1_needs_a_strong_verify_digest() {
	let ctx = common::context();
	let (bucket, _) = indexed_bucket(&ctx, "ms3-batch").await;
	let data = b"collision-prone digest";
	assert_eq!(put(&ctx, &bucket, "src", &[], data).await.status, 200);
	let mut weak = item("weak", data);
	weak["algo"] = json!("sha1");
	weak["digest"] = json!(hex::encode(Sha1::digest(data)));
	let mut strong = weak.clone();
	strong["target_key"] = json!("strong");
	strong["verify_sha256"] = json!(hex::encode(Sha256::digest(data)));

	let r = hash_link(&ctx.custom_request, &bucket, vec![weak, strong]).await;
	let results = r.json()["results"].clone();
	assert_eq!(results[0]["status"], "error", "{}", r.text());
	assert_eq!(results[1]["status"], "linked", "{}", r.text());
}

#[tokio::test]
async fn md10_one_batch_cannot_overshoot_the_object_quota() {
	let ctx = common::context();
	let (bucket, id) = indexed_bucket(&ctx, "md10").await;
	let data = b"quota content";
	assert_eq!(put(&ctx, &bucket, "src", &[], data).await.status, 200);
	set_bucket(&ctx, &id, json!({ "quotas": { "maxObjects": 5 } })).await;
	// Counters are updated asynchronously
	let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
	while bucket_info(&ctx, &id).await["objects"] != 1 {
		assert!(std::time::Instant::now() < deadline);
		tokio::time::sleep(std::time::Duration::from_millis(100)).await;
	}

	let items = (0..20).map(|i| item(&format!("t{}", i), data)).collect();
	let r = hash_link(&ctx.custom_request, &bucket, items).await;
	assert_eq!(r.status, 200, "{}", r.text());
	let linked = r.json()["results"]
		.as_array()
		.unwrap()
		.iter()
		.filter(|x| x["status"] == "linked")
		.count();
	assert_eq!(linked, 4, "1 existing object + 4 links = quota of 5");
}

#[tokio::test]
async fn low_batch_link_keeps_the_source_headers() {
	let ctx = common::context();
	let (bucket, _) = indexed_bucket(&ctx, "low-headers").await;
	let data = b"typed content";
	let headers = [("content-type", "text/x-audit"), ("x-amz-meta-v", "1")];
	assert_eq!(put(&ctx, &bucket, "src", &headers, data).await.status, 200);
	let r = hash_link(&ctx.custom_request, &bucket, vec![item("dst", data)]).await;
	assert_eq!(r.json()["results"][0]["status"], "linked", "{}", r.text());
	let got = get(&ctx, &bucket, "dst").await;
	assert_eq!(got.header("content-type"), "text/x-audit");
	assert_eq!(got.header("x-amz-meta-v"), "1");
}
