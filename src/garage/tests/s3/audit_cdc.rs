//! Regression tests for audit findings H3 (compression and chunking settings
//! cannot be disabled) and M-S2 (unbounded settings).

use serde_json::{json, Value};

use crate::common;

const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

async fn bucket_id(ctx: &common::Context, name: &str) -> String {
	let info: Value = ctx
		.admin_get(&format!("GetBucketInfo?globalAlias={}", name))
		.timeout(TIMEOUT)
		.send()
		.await
		.unwrap()
		.json()
		.await
		.unwrap();
	info["id"].as_str().unwrap().to_string()
}

async fn update(ctx: &common::Context, id: &str, body: Value) -> (u16, Value) {
	let res = ctx
		.admin_post(&format!("UpdateBucket?id={}", id))
		.timeout(TIMEOUT)
		.json(&body)
		.send()
		.await
		.unwrap();
	let status = res.status().as_u16();
	(status, res.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn h3_chunking_and_compression_settings_can_be_reverted() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("h3-cdc");
	let id = bucket_id(&ctx, &bucket).await;

	let (status, fresh) = update(&ctx, &id, json!({})).await;
	assert_eq!(status, 200);
	for (set, lower) in [
		(json!(9), json!(1)),
		(json!("none"), json!("global")),
		(json!(5), json!("global")),
	] {
		update(&ctx, &id, json!({ "compressionLevel": set })).await;
		let (_, info) = update(&ctx, &id, json!({ "compressionLevel": lower })).await;
		let expected = if lower == "global" {
			fresh["compressionLevel"].clone()
		} else {
			lower.clone()
		};
		assert_eq!(
			info["compressionLevel"], expected,
			"after {} -> {}",
			set, lower
		);
	}

	let big = json!({ "mode": "fastCdc", "minSize": 65536, "avgSize": 262144, "maxSize": 1048576 });
	let small = json!({ "mode": "fastCdc", "minSize": 4096, "avgSize": 16384, "maxSize": 65536 });
	let (status, info) = update(&ctx, &id, json!({ "chunkingMode": big })).await;
	assert_eq!(status, 200, "{}", info);
	let (_, info) = update(&ctx, &id, json!({ "chunkingMode": small })).await;
	assert_eq!(info["chunkingMode"]["maxSize"], 65536, "{}", info);
	let (_, info) = update(&ctx, &id, json!({ "chunkingMode": { "mode": "fixed" } })).await;
	assert_eq!(info["chunkingMode"], fresh["chunkingMode"], "{}", info);
}

#[tokio::test]
async fn ms2_chunk_sizes_and_compression_level_are_bounded() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("ms2");
	let id = bucket_id(&ctx, &bucket).await;
	for (min, avg, max) in [
		(16384u64, 65536u64, 1u64 << 40),
		(16384, 65536, 1 << 30),
		(1, 2, 4),
	] {
		let mode = json!({ "mode": "fastCdc", "minSize": min, "avgSize": avg, "maxSize": max });
		let (status, info) = update(&ctx, &id, json!({ "chunkingMode": mode })).await;
		assert_eq!(status, 400, "{}/{}/{}: {}", min, avg, max, info);
	}
	for level in [23, 1000, -1000] {
		let (status, info) = update(&ctx, &id, json!({ "compressionLevel": level })).await;
		assert_eq!(status, 400, "level {}: {}", level, info);
	}
}
