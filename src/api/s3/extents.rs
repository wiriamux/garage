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

use std::collections::{HashMap, HashSet};

use futures::prelude::*;
use hyper::{Request, Response};
use serde::Deserialize;

use garage_rpc::rpc_helper::OrderTag;
use garage_table::*;
use garage_util::data::*;

use garage_model::s3::block_ref_table::*;
use garage_model::s3::object_table::*;
use garage_model::s3::version_table::*;

use garage_api_common::helpers::*;
use garage_api_common::signature::checksum::*;

use crate::api_server::{ReqBody, ResBody};
use crate::encryption::{EncryptionParams, OekDerivationInfo};
use crate::error::*;
use crate::get::slice_block_stream;
use crate::put::{
	check_put_preconditions, check_quotas, extract_metadata_headers, next_timestamp,
	persist_verified_checksums, InterruptedCleanup, PutOptions,
};

const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_EXTENTS: usize = 10_000;
/// Blocks of the resulting object, after expansion of the extents
const MAX_VERSION_BLOCKS: usize = 100_000;
/// Same as the largest object S3 accepts
const MAX_OBJECT_SIZE: u64 = 5 << 40;

#[derive(Debug, Deserialize)]
struct ExtentSpec {
	source_key: String,
	offset: u64,
	length: u64,
}

enum SourceBacking {
	/// The source version, and its blocks with their offset in the object
	Blocks(Uuid, Vec<(u64, VersionBlock)>),
	Inline(Vec<u8>),
}

struct ResolvedSource {
	size: u64,
	backing: SourceBacking,
}

enum ResolvedExtent {
	ExistingBlock(VersionBlock),
	InlineSlice(Vec<u8>),
}

pub(crate) async fn handle_put_extent_manifest(
	ctx: ReqCtx,
	req: Request<ReqBody>,
	key: &String,
) -> Result<Response<ResBody>, Error> {
	// The manifest gives access to the content of other objects, and its
	// checksum errors reveal properties of that content
	if !ctx.api_key.allow_read(&ctx.bucket_id) {
		return Err(Error::forbidden(
			"Extent manifests give access to existing content and require read permission on the bucket",
		));
	}

	let conditions = PutOptions::parse(req.headers())?;
	crate::conditional::authorize(&ctx, &conditions)?;

	let version_uuid = gen_uuid();
	let headers = extract_metadata_headers(req.headers())?;
	let provided_checksums = request_checksum_values(req.headers())?;

	let encryption = EncryptionParams::new_from_headers(
		&ctx.garage,
		req.headers(),
		OekDerivationInfo {
			bucket_id: ctx.bucket_id,
			version_id: version_uuid,
			object_key: key,
		},
	)?;
	if encryption.is_encrypted() {
		return Err(Error::bad_request(
			"SSE-C is not supported with x-amz-extent-manifest",
		));
	}

	let manifest_bytes = read_manifest_body(req.into_body()).await?;
	let extents: Vec<ExtentSpec> = serde_json::from_slice(&manifest_bytes)
		.map_err(|e| Error::bad_request(format!("Invalid extent manifest JSON: {}", e)))?;

	if extents.is_empty() {
		return Err(Error::bad_request("Extent manifest must not be empty"));
	}
	if extents.len() > MAX_EXTENTS {
		return Err(Error::bad_request(format!(
			"Extent manifest exceeds maximum of {} extents",
			MAX_EXTENTS
		)));
	}

	let mut total_size: u64 = 0;
	for ext in &extents {
		if ext.length == 0 {
			return Err(Error::bad_request("Extent length must be non-zero"));
		}
		ext.offset
			.checked_add(ext.length)
			.ok_or_else(|| Error::bad_request("Extent offset + length overflow"))?;
		total_size = total_size
			.checked_add(ext.length)
			.ok_or_else(|| Error::bad_request("Total virtual object size overflow"))?;
	}
	if total_size > MAX_OBJECT_SIZE {
		return Err(Error::bad_request(format!(
			"Virtual object exceeds the maximum size of {} bytes",
			MAX_OBJECT_SIZE
		)));
	}

	let (resolved_extents, source_versions) = resolve_extents(&ctx, &extents).await?;
	let failpoint_scope = format!("{}/{}", ctx.bucket_name, key);
	garage_util::failpoint::hit("extent_after_resolve", &failpoint_scope).await?;

	let existing_object = ctx.garage.object_table.get(&ctx.bucket_id, key).await?;
	check_put_preconditions(&conditions, existing_object.as_ref())?;
	check_quotas(&ctx, total_size, existing_object.as_ref()).await?;
	let version_timestamp = next_timestamp(existing_object.as_ref());

	let mut meta = ObjectVersionMetaInner {
		headers,
		checksum: provided_checksums.first().copied(),
		checksum_type: provided_checksums.first().map(|_| ChecksumType::FullObject),
		extra_checksums: vec![],
		content_digests: vec![],
	};
	meta.merge_checksums(provided_checksums.clone());

	// As for PutObject: leave a trace of the version being written, and abort
	// it, releasing its block references, if we don't get to the end
	let mut cleanup = InterruptedCleanup::new(
		&ctx.garage,
		ctx.bucket_id,
		key,
		version_uuid,
		version_timestamp,
	);
	let uploading = ObjectVersion {
		uuid: version_uuid,
		timestamp: version_timestamp,
		state: ObjectVersionState::Uploading {
			encryption: encryption.encrypt_meta(meta.clone())?,
			checksum_algorithm: None,
			multipart: false,
		},
	};
	let object = Object::new(ctx.bucket_id, key.into(), vec![uploading]);
	ctx.garage.object_table.insert(&object).await?;

	let mut version = Version::new(
		version_uuid,
		VersionBacklink::Object {
			bucket_id: ctx.bucket_id,
			key: key.into(),
		},
		false,
	);
	ctx.garage.version_table.insert(&version).await?;

	let version_blocks = materialize_version_blocks(&ctx, &resolved_extents).await?;
	let first_block_hash = version_blocks
		.first()
		.ok_or_internal_error("extent manifest produced no blocks")?
		.1
		.hash;
	for (bk, bv) in &version_blocks {
		version.blocks.put(*bk, *bv);
	}

	let mut seen_hashes = HashSet::new();
	let block_refs: Vec<BlockRef> = version_blocks
		.iter()
		.filter_map(|(_, vb)| {
			if seen_hashes.insert(vb.hash) {
				Some(BlockRef {
					block: vb.hash,
					version: version_uuid,
					deleted: false.into(),
				})
			} else {
				None
			}
		})
		.collect();

	// Insert Version before BlockRefs so BlockRefs never reference a missing Version.
	ctx.garage.version_table.insert(&version).await?;
	ctx.garage.block_ref_table.insert_many(&block_refs).await?;

	// Now that we hold our own references: a source that is still there has
	// kept its blocks alive until now, one that is gone may have lost them
	for (source_key, source_version) in source_versions {
		// The object table knows of a delete as soon as it is acknowledged,
		// the version table only once it has propagated
		let current = ctx
			.garage
			.object_table
			.get(&ctx.bucket_id, &source_key)
			.await?
			.is_some_and(|o| {
				o.versions()
					.iter()
					.any(|v| v.uuid == source_version && v.is_data())
			});
		let live = current
			&& ctx
				.garage
				.version_table
				.get(&source_version, &EmptyKey)
				.await?
				.is_some_and(|v| !v.deleted.get());
		if !live {
			return Err(Error::NoSuchKey);
		}
	}

	// What the bucket wants computed or indexed applies to virtual objects too
	let mut bucket_algos = ctx.bucket_params.default_checksum_algos().to_vec();
	crate::hash_index::merge_hash_index_algos(
		&mut bucket_algos,
		ctx.bucket_params.hash_index_algos(),
	);
	// The ETag is the MD5 of the content only when the client gave a checksum
	let mut etag = hex::encode(version_uuid);
	if !provided_checksums.is_empty() || !bucket_algos.is_empty() {
		let etag_from_content = !provided_checksums.is_empty();
		let mut compute_algos = bucket_algos.clone();
		for c in &provided_checksums {
			if !compute_algos.contains(&c.algorithm()) {
				compute_algos.push(c.algorithm());
			}
		}
		let expected_checksums = ExpectedChecksums {
			md5: None,
			sha256: None,
			extra: provided_checksums.first().copied(),
			extras: provided_checksums,
			compute_algos,
		};
		let checksums = stream_verify_extents(&ctx, &resolved_extents, &expected_checksums).await?;
		persist_verified_checksums(&mut meta, &checksums, None, &bucket_algos)?;
		if etag_from_content {
			etag = encryption.etag_from_md5(&checksums.md5);
		}
	}

	let persisted_checksums = meta.all_checksums();
	let content_digests = ObjectVersionMeta {
		encryption: ObjectVersionEncryption::Plaintext {
			inner: meta.clone(),
		},
		size: total_size,
		etag: etag.clone(),
	}
	.content_digests();
	garage_util::failpoint::hit("extent_before_commit", &failpoint_scope).await?;

	let object_version = ObjectVersion {
		uuid: version_uuid,
		timestamp: version_timestamp,
		state: ObjectVersionState::Complete(ObjectVersionData::FirstBlock(
			ObjectVersionMeta {
				encryption: encryption.encrypt_meta(meta)?,
				size: total_size,
				etag: etag.clone(),
			},
			first_block_hash,
		)),
	};
	let object = Object::new(ctx.bucket_id, key.into(), vec![object_version]);
	let guard =
		crate::conditional::lock_and_check(&ctx, key, &conditions, version_timestamp).await?;
	// Saved even if the insert below is canceled
	ctx.garage
		.db
		.transaction(|tx| ctx.garage.object_table.queue_insert(tx, &object))
		.map_err(garage_util::error::Error::from)?;
	cleanup.cancel();
	crate::conditional::insert_committed(&ctx.garage, object, guard).await?;

	if let Some(existing) = existing_object.as_ref() {
		crate::hash_index::tombstone_object_versions(&ctx, existing).await;
	}
	crate::hash_index::index_version(&ctx, key, version_uuid, total_size, true, &content_digests)
		.await;

	let mut resp = Response::builder()
		.header("x-amz-version-id", hex::encode(version_uuid))
		.header("ETag", format!("\"{}\"", etag));
	encryption.add_response_headers(&mut resp);
	let resp = add_multi_checksum_response_headers(
		&persisted_checksums,
		Some(ChecksumType::FullObject),
		None,
		resp,
	)?;
	Ok(resp.body(empty_body())?)
}

async fn read_manifest_body(req_body: ReqBody) -> Result<Vec<u8>, Error> {
	let (mut stream, checksummer) = req_body.streaming_with_checksums();
	let mut buf = Vec::new();
	while let Some(chunk) = stream.next().await {
		let chunk = chunk?;
		if buf.len() + chunk.len() > MAX_MANIFEST_BYTES {
			return Err(Error::bad_request(format!(
				"Extent manifest exceeds maximum size of {} bytes",
				MAX_MANIFEST_BYTES
			)));
		}
		buf.extend_from_slice(&chunk);
	}
	drop(stream);
	checksummer
		.await
		.ok_or_internal_error("manifest checksum verification")??;
	Ok(buf)
}

/// Map the extents onto physical blocks. Also returns the versions whose blocks
/// are referenced.
async fn resolve_extents(
	ctx: &ReqCtx,
	extents: &[ExtentSpec],
) -> Result<(Vec<ResolvedExtent>, Vec<(String, Uuid)>), Error> {
	let mut cache: HashMap<String, ResolvedSource> = HashMap::new();
	let mut out = Vec::with_capacity(extents.len());

	for ext in extents {
		if !cache.contains_key(&ext.source_key) {
			let resolved = load_source_object(ctx, &ext.source_key).await?;
			cache.insert(ext.source_key.clone(), resolved);
		}
		let source = &cache[&ext.source_key];
		let ext_end = ext.offset + ext.length;
		if ext_end > source.size {
			return Err(Error::bad_request(format!(
				"Extent [{}, {}) exceeds source object '{}' size {}",
				ext.offset, ext_end, ext.source_key, source.size
			)));
		}

		match &source.backing {
			SourceBacking::Inline(bytes) => {
				out.push(ResolvedExtent::InlineSlice(
					bytes[ext.offset as usize..ext_end as usize].to_vec(),
				));
			}
			SourceBacking::Blocks(_, blocks) => {
				let first = blocks.partition_point(|(begin, vb)| begin + vb.size <= ext.offset);
				for (block_begin, src_vb) in &blocks[first..] {
					let block_begin = *block_begin;
					if block_begin >= ext_end {
						break;
					}
					let block_end = block_begin + src_vb.size;
					let slice_start = ext.offset.saturating_sub(block_begin);
					let slice_end = std::cmp::min(ext_end, block_end) - block_begin;
					let slice_len = slice_end - slice_start;
					let phys_offset = src_vb.block_offset.unwrap_or(0) + slice_start;
					out.push(ResolvedExtent::ExistingBlock(VersionBlock {
						hash: src_vb.hash,
						size: slice_len,
						block_offset: if phys_offset == 0 {
							None
						} else {
							Some(phys_offset)
						},
						scheme_id: src_vb.scheme_id,
					}));
					if out.len() > MAX_VERSION_BLOCKS {
						break;
					}
				}
			}
		}
		if out.len() > MAX_VERSION_BLOCKS {
			return Err(Error::bad_request(format!(
				"Extent manifest expands to more than {} blocks",
				MAX_VERSION_BLOCKS
			)));
		}
	}

	let source_versions = cache
		.iter()
		.filter_map(|(key, source)| match &source.backing {
			SourceBacking::Blocks(uuid, _) => Some((key.clone(), *uuid)),
			SourceBacking::Inline(_) => None,
		})
		.collect();
	Ok((out, source_versions))
}

async fn load_source_object(ctx: &ReqCtx, source_key: &str) -> Result<ResolvedSource, Error> {
	let source_object = ctx
		.garage
		.object_table
		.get(&ctx.bucket_id, &source_key.to_string())
		.await?
		.ok_or(Error::NoSuchKey)?;

	let source_ov = source_object
		.versions()
		.iter()
		.rev()
		.find(|v| v.is_complete())
		.ok_or(Error::NoSuchKey)?;

	let source_data = match &source_ov.state {
		ObjectVersionState::Complete(data) => data,
		_ => unreachable!(),
	};

	match source_data {
		ObjectVersionData::DeleteMarker => Err(Error::NoSuchKey),
		ObjectVersionData::Inline(meta, bytes) => {
			if matches!(meta.encryption, ObjectVersionEncryption::SseC { .. }) {
				return Err(Error::bad_request(
					"SSE-C encrypted source objects are not supported with x-amz-extent-manifest",
				));
			}
			Ok(ResolvedSource {
				size: meta.size,
				backing: SourceBacking::Inline(bytes.clone()),
			})
		}
		ObjectVersionData::FirstBlock(meta, _) => {
			if matches!(meta.encryption, ObjectVersionEncryption::SseC { .. }) {
				return Err(Error::bad_request(
					"SSE-C encrypted source objects are not supported with x-amz-extent-manifest",
				));
			}
			let version = ctx
				.garage
				.version_table
				.get(&source_ov.uuid, &EmptyKey)
				.await?
				.ok_or(Error::NoSuchKey)?;
			if version.deleted.get() {
				return Err(Error::NoSuchKey);
			}
			Ok(ResolvedSource {
				size: meta.size,
				backing: {
					let mut offset = 0;
					let blocks = version
						.blocks
						.items()
						.iter()
						.map(|(_, vb)| {
							let begin = offset;
							offset += vb.size;
							(begin, *vb)
						})
						.collect();
					SourceBacking::Blocks(source_ov.uuid, blocks)
				},
			})
		}
	}
}

async fn stream_verify_extents(
	ctx: &ReqCtx,
	extents: &[ResolvedExtent],
	expected: &ExpectedChecksums,
) -> Result<Checksums, Error> {
	let mut checksummer = Checksummer::init(expected, true);
	let order_stream = OrderTag::stream();

	for (i, ext) in extents.iter().enumerate() {
		match ext {
			ResolvedExtent::InlineSlice(bytes) => {
				checksummer.update(bytes);
			}
			ResolvedExtent::ExistingBlock(vb) => {
				let block_stream = EncryptionParams::Plaintext
					.get_block(
						&ctx.garage,
						&vb.hash,
						vb.scheme_id,
						Some(order_stream.order(i as u64)),
					)
					.await?;
				let mut sliced =
					slice_block_stream(block_stream, vb.block_offset.unwrap_or(0), vb.size);
				while let Some(chunk) = sliced.next().await {
					let chunk = chunk.map_err(garage_util::error::Error::from)?;
					checksummer.update(&chunk);
				}
			}
		}
	}

	let checksums = checksummer.finalize();
	checksums.verify(expected)?;
	Ok(checksums)
}

async fn materialize_version_blocks(
	ctx: &ReqCtx,
	extents: &[ResolvedExtent],
) -> Result<Vec<(VersionBlockKey, VersionBlock)>, Error> {
	let mut out = Vec::with_capacity(extents.len());
	let mut logical_offset: u64 = 0;

	for ext in extents {
		let vb = match ext {
			ResolvedExtent::ExistingBlock(vb) => *vb,
			ResolvedExtent::InlineSlice(bytes) => {
				let size = bytes.len() as u64;
				let hash = blake2sum(bytes);
				ctx.garage
					.block_manager
					.rpc_put_block(
						hash,
						bytes.clone().into(),
						false,
						ctx.bucket_params.compression_level(),
						None,
					)
					.await?;
				VersionBlock {
					hash,
					size,
					block_offset: None,
					scheme_id: 0,
				}
			}
		};
		out.push((
			VersionBlockKey {
				part_number: 1,
				offset: logical_offset,
			},
			vb,
		));
		logical_offset += vb.size;
	}

	Ok(out)
}
