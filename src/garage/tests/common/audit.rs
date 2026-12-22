//! Helpers for the regression tests of the audit findings.

#![allow(dead_code)]

use http_body_util::BodyExt;
use hyper::{HeaderMap, Method, StatusCode};
use serde_json::{json, Value};

use super::custom_requester::CustomRequester;
use super::Context;

pub struct Reply {
	pub status: StatusCode,
	pub headers: HeaderMap,
	pub body: Vec<u8>,
}

impl Reply {
	pub fn text(&self) -> String {
		String::from_utf8_lossy(&self.body).into_owned()
	}

	pub fn json(&self) -> Value {
		serde_json::from_slice(&self.body)
			.unwrap_or_else(|e| panic!("not JSON ({}): {}", e, self.text()))
	}

	pub fn header(&self, name: &str) -> &str {
		self.headers
			.get(name)
			.and_then(|v| v.to_str().ok())
			.unwrap_or_default()
	}
}

/// Signed S3 request. `path` may carry no query string: use `query`.
pub async fn send(
	requester: &CustomRequester,
	method: Method,
	bucket: &str,
	path: &str,
	query: &[(&str, &str)],
	headers: &[(&str, &str)],
	body: &[u8],
) -> Reply {
	let mut b = requester.builder(bucket.to_string());
	b.method(method).path(path).body(body.to_vec());
	for (k, v) in query {
		b.query_param(k, (!v.is_empty()).then_some(*v));
	}
	for (k, v) in headers {
		b.signed_header(k, v);
	}
	let res = b.send().await.unwrap();
	let (head, body) = res.into_parts();
	Reply {
		status: head.status,
		headers: head.headers,
		body: body.collect().await.unwrap().to_bytes().to_vec(),
	}
}

pub async fn put(
	ctx: &Context,
	bucket: &str,
	key: &str,
	headers: &[(&str, &str)],
	body: &[u8],
) -> Reply {
	send(
		&ctx.custom_request,
		Method::PUT,
		bucket,
		key,
		&[],
		headers,
		body,
	)
	.await
}

pub async fn get(ctx: &Context, bucket: &str, key: &str) -> Reply {
	send(&ctx.custom_request, Method::GET, bucket, key, &[], &[], &[]).await
}

/// A requester using a new key holding only `perms` (`--read`, `--write`) on `bucket`
pub fn requester_with(ctx: &Context, bucket: &str, perms: &[&str]) -> CustomRequester {
	use super::ext::CommandExt;
	let key = ctx.garage.key(None);
	ctx.garage
		.command()
		.args(["bucket", "allow"])
		.args(perms)
		.arg(bucket)
		.args(["--key", &key.id])
		.quiet()
		.expect_success_status("Could not allow key for bucket");
	CustomRequester::new_s3_at(ctx.garage.s3_uri(), key)
}

pub async fn bucket_id(ctx: &Context, bucket: &str) -> String {
	let info: Value = ctx
		.admin_get(&format!("GetBucketInfo?globalAlias={}", bucket))
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	info["id"].as_str().unwrap().to_string()
}

/// `UpdateBucket`, returning the status and the body of the answer
pub async fn update_bucket(ctx: &Context, bucket_id: &str, body: Value) -> (u16, Value) {
	let res = ctx
		.admin_post(&format!("UpdateBucket?id={}", bucket_id))
		.json(&body)
		.send()
		.await
		.unwrap();
	let status = res.status().as_u16();
	(status, res.json().await.unwrap_or(Value::Null))
}

pub async fn set_bucket(ctx: &Context, bucket_id: &str, body: Value) {
	let (status, info) = update_bucket(ctx, bucket_id, body).await;
	assert_eq!(status, 200, "UpdateBucket failed: {}", info);
}

pub async fn bucket_info(ctx: &Context, bucket_id: &str) -> Value {
	ctx.admin_get(&format!("GetBucketInfo?id={}", bucket_id))
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap()
}

/// All versions of an object, as reported by `InspectObject`
pub async fn versions(ctx: &Context, bucket_id: &str, key: &str) -> Vec<Value> {
	let info: Value = ctx
		.admin_get(&format!("InspectObject?bucketId={}&key={}", bucket_id, key))
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	info["versions"].as_array().unwrap().clone()
}

/// Block hashes of the latest version of an object
pub async fn blocks(ctx: &Context, bucket_id: &str, key: &str) -> Vec<String> {
	versions(ctx, bucket_id, key).await.last().unwrap()["blocks"]
		.as_array()
		.unwrap()
		.iter()
		.map(|b| b["hash"].as_str().unwrap().to_string())
		.collect()
}

pub async fn refcount(ctx: &Context, block_hash: &str) -> u64 {
	let resp: Value = ctx
		.admin_post("GetBlockInfo?node=*")
		.json(&json!({ "blockHash": block_hash }))
		.send()
		.await
		.unwrap()
		.error_for_status()
		.unwrap()
		.json()
		.await
		.unwrap();
	let success = resp["success"].as_object().unwrap();
	let (_, info) = success.iter().next().unwrap();
	info["refcount"].as_u64().unwrap()
}

/// Non-repeating bytes, so that every block is distinct
pub fn pattern(seed: u64, len: usize) -> Vec<u8> {
	let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
	(0..len)
		.map(|_| {
			state ^= state << 13;
			state ^= state >> 7;
			state ^= state << 17;
			(state >> 32) as u8
		})
		.collect()
}
