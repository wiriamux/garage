// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::{BTreeMap, VecDeque};
use std::convert::TryInto;

use base64::prelude::{Engine as _, BASE64_STANDARD};
use futures::prelude::*;
use futures::stream;

use http::header::{HeaderMap, HeaderValue, IF_MATCH, IF_NONE_MATCH};
use hyper::{Request, Response, StatusCode};
use serde::{Deserialize, Serialize};

use garage_api_common::common_error::{CommonErrorDerivative, OkOrBadRequest, OkOrInternalError};
use garage_api_common::helpers::*;
use garage_api_common::signature::checksum::{
	add_multi_checksum_response_headers, request_checksum_values,
	request_trailer_checksum_algorithm, ExpectedChecksums,
};
use garage_model::s3::block_ref_table::BlockRef;
use garage_model::s3::hash_index_table::{HashIndexEntry, HashIndexKey};
use garage_model::s3::object_table::{
	ChecksumAlgorithm, ChecksumType, ChecksumValue, HeaderList, Object, ObjectVersion,
	ObjectVersionData, ObjectVersionEncryption, ObjectVersionMeta, ObjectVersionMetaInner,
	ObjectVersionState,
};
use garage_model::s3::version_table::{Version, VersionBacklink};
use garage_table::{DeletedFilter, EmptyKey};
use garage_util::data::{gen_uuid, Uuid};
use garage_util::error::Error as GarageError;

use crate::api_server::{ReqBody, ResBody};
use crate::conditional::{authorize, insert_committed, lock_and_check};
use crate::encryption::{EncryptionParams, OekDerivationInfo};
use crate::error::Error;
use crate::put::{
	check_put_preconditions, extract_metadata_headers, next_timestamp, InterruptedCleanup,
	PutOptions, QuotaBudget,
};

/// Append `hash_index_algos` to `algos` without duplicates.
pub(crate) fn merge_hash_index_algos(
	algos: &mut Vec<ChecksumAlgorithm>,
	hash_index_algos: &[ChecksumAlgorithm],
) {
	for algo in hash_index_algos {
		if !algos.contains(algo) {
			algos.push(*algo);
		}
	}
}

/// Insert `HashIndexEntry` records for a newly committed plaintext object version.
/// Non-CAS buckets (`hash_index_algos.is_empty()`) and encrypted objects incur zero DB writes.
///
/// The object is already committed at this point, so a failure is only logged:
/// the version is then missing from the index.
pub(crate) async fn index_version(
	ctx: &ReqCtx,
	key: &str,
	version_uuid: Uuid,
	size: u64,
	is_plaintext: bool,
	checksums: &[ChecksumValue],
) {
	if ctx.bucket_params.hash_index_algos().is_empty() || !is_plaintext {
		return;
	}
	let entries = HashIndexEntry::build_for_version(
		ctx.bucket_id,
		ctx.bucket_params.hash_index_algos(),
		version_uuid,
		key,
		size,
		checksums,
		false,
	);
	if entries.is_empty() {
		return;
	}
	let res: Result<(), Error> = async {
		garage_util::failpoint::hit("index_write", &format!("{}/{}", ctx.bucket_name, key)).await?;
		ctx.garage.hash_index_table.insert_many(entries).await?;
		Ok(())
	}
	.await;
	if let Err(e) = res {
		warn!(
			"Object {:?} was committed but could not be added to the hash index: {}",
			key, e
		);
	}
}

/// Tombstone `HashIndexEntry` records for any live plaintext versions in `object`
/// that are being deleted or overwritten.
/// Non-CAS buckets (`hash_index_algos.is_empty()`) incur zero DB writes.
///
/// A failure is only logged: stale entries are ignored (and removed) by readers.
pub(crate) async fn tombstone_object_versions(ctx: &ReqCtx, object: &Object) {
	if ctx.bucket_params.hash_index_algos().is_empty() {
		return;
	}
	let mut tombstones = Vec::new();
	for v in object.versions() {
		let meta = match &v.state {
			ObjectVersionState::Complete(
				ObjectVersionData::Inline(meta, _) | ObjectVersionData::FirstBlock(meta, _),
			) => meta,
			_ => continue,
		};
		tombstones.extend(HashIndexEntry::build_for_version(
			object.bucket_id,
			ctx.bucket_params.hash_index_algos(),
			v.uuid,
			&object.key,
			meta.size,
			&meta.content_digests(),
			true,
		));
	}
	let res: Result<(), Error> = async {
		let scope = format!("{}/{}", ctx.bucket_name, object.key);
		garage_util::failpoint::hit("index_tombstone", &scope).await?;
		if !tombstones.is_empty() {
			ctx.garage.hash_index_table.insert_many(tombstones).await?;
		}
		Ok(())
	}
	.await;
	if let Err(e) = res {
		warn!(
			"Could not remove old versions of {:?} from the hash index: {}",
			object.key, e
		);
	}
}

const CANDIDATE_PAGE: usize = 100;
const CANDIDATE_BUDGET: usize = 10_000;

/// Iterates over the index entries of one digest that still designate a live
/// object version, page by page.
pub(crate) struct LiveCandidates {
	key: HashIndexKey,
	page: VecDeque<HashIndexEntry>,
	after: Option<Uuid>,
	scanned: usize,
	exhausted: bool,
}

impl LiveCandidates {
	pub(crate) fn new(key: HashIndexKey) -> Self {
		Self {
			key,
			page: VecDeque::new(),
			after: None,
			scanned: 0,
			exhausted: false,
		}
	}

	/// Next live candidate. Fails if there are more stale entries than one
	/// request is allowed to look at (the next request resumes the clean-up).
	pub(crate) async fn next(
		&mut self,
		ctx: &ReqCtx,
	) -> Result<Option<(HashIndexEntry, ObjectVersion)>, Error> {
		loop {
			let Some(entry) = self.page.pop_front() else {
				if self.exhausted {
					return Ok(None);
				}
				if self.scanned >= CANDIDATE_BUDGET {
					return Err(Error::from(GarageError::RemoteError(
						"Too many stale hash index entries for this digest, please retry".into(),
					)));
				}
				// The start bound is inclusive
				let limit = CANDIDATE_PAGE + usize::from(self.after.is_some());
				let entries = ctx
					.garage
					.hash_index_table
					.get_range(
						&self.key,
						self.after,
						Some(DeletedFilter::NotDeleted),
						limit,
						Default::default(),
					)
					.await?;
				self.exhausted = entries.len() < limit;
				let after = self.after;
				self.page = entries
					.into_iter()
					.filter(|e| Some(e.version_uuid) != after)
					.collect();
				match self.page.back() {
					Some(last) => self.after = Some(last.version_uuid),
					None => self.exhausted = true,
				}
				continue;
			};
			self.scanned += 1;
			match live_version(ctx, &entry).await? {
				Some(version) => return Ok(Some((entry, version))),
				None => remove_stale_entry(ctx, entry).await,
			}
		}
	}
}

/// The object version designated by an index entry, if it is still live
async fn live_version(
	ctx: &ReqCtx,
	entry: &HashIndexEntry,
) -> Result<Option<ObjectVersion>, Error> {
	let Some(obj) = ctx
		.garage
		.object_table
		.get(&ctx.bucket_id, &entry.object_key)
		.await?
	else {
		return Ok(None);
	};
	let Some(ver) = obj
		.versions()
		.iter()
		.find(|v| v.uuid == entry.version_uuid && v.is_data())
	else {
		return Ok(None);
	};
	let is_live = match &ver.state {
		ObjectVersionState::Complete(ObjectVersionData::Inline(_, _)) => true,
		ObjectVersionState::Complete(ObjectVersionData::FirstBlock(_, _)) => ctx
			.garage
			.version_table
			.get(&entry.version_uuid, &EmptyKey)
			.await?
			.map(|v| !v.deleted.get())
			.unwrap_or(false),
		_ => false,
	};
	Ok(is_live.then(|| ver.clone()))
}

/// Entries are written after the object is committed, so a version that cannot
/// be found is gone for good. Only trust such an absence in consistent mode.
async fn remove_stale_entry(ctx: &ReqCtx, mut entry: HashIndexEntry) {
	if ctx.garage.config.consistency_mode != "consistent" {
		return;
	}
	entry.deleted.set();
	entry.checksums.clear();
	if let Err(e) = ctx.garage.hash_index_table.insert(&entry).await {
		debug!("Could not remove a stale hash index entry: {}", e);
	}
}

fn parse_probe_algo(algo: &str) -> Result<(ChecksumAlgorithm, usize), Error> {
	match algo.to_ascii_lowercase().as_str() {
		"sha1" => Ok((ChecksumAlgorithm::Sha1, 20)),
		"sha256" => Ok((ChecksumAlgorithm::Sha256, 32)),
		"blake3" => Ok((ChecksumAlgorithm::Blake3, 32)),
		_ => Err(Error::bad_request(
			"Unsupported checksum-algo for digest probe (expected sha1, sha256, or blake3)",
		)),
	}
}

async fn probe_live_entry(
	ctx: &ReqCtx,
	algo: ChecksumAlgorithm,
	digest: Vec<u8>,
	size: u64,
) -> Result<Option<Vec<ChecksumValue>>, Error> {
	let key = HashIndexKey {
		bucket_id: ctx.bucket_id,
		algo,
		digest,
		size,
	};
	Ok(LiveCandidates::new(key)
		.next(ctx)
		.await?
		.map(|(entry, _)| entry.checksums))
}

/// Read-only digest probe API:
/// `HEAD /{bucket}?checksum-algo={sha1|sha256|blake3}&checksum={hex}&size={bytes}`
pub async fn handle_probe_digest(
	ctx: ReqCtx,
	checksum_algo: String,
	checksum_hex: String,
	size: u64,
) -> Result<Response<ResBody>, Error> {
	let (algo, expected_len) = parse_probe_algo(&checksum_algo)?;
	let digest = hex::decode(checksum_hex.trim())
		.map_err(|_| Error::bad_request("Invalid hex digest in checksum parameter"))?;
	if digest.len() != expected_len {
		return Err(Error::bad_request(format!(
			"Invalid digest length for {}: expected {} bytes, got {}",
			checksum_algo,
			expected_len,
			digest.len()
		)));
	}

	if let Some(checksums) = probe_live_entry(&ctx, algo, digest, size).await? {
		let resp = Response::builder()
			.status(StatusCode::OK)
			.header(http::header::CONTENT_LENGTH, size.to_string());
		let resp = add_multi_checksum_response_headers(&checksums, None, None, resp)?;
		return Ok(resp.body(empty_body())?);
	}

	Ok(Response::builder()
		.status(StatusCode::NOT_FOUND)
		.body(empty_body())?)
}

const LINK_CHECKSUM_BLAKE3: &str = "x-amz-link-checksum-blake3";
const LINK_CHECKSUM_SHA256: &str = "x-amz-link-checksum-sha256";
const LINK_CHECKSUM_SHA1: &str = "x-amz-link-checksum-sha1";
const LINK_SIZE: &str = "x-amz-link-size";
const LINK_VERIFY_BLAKE3: &str = "x-amz-link-verify-blake3";
const LINK_VERIFY_SHA256: &str = "x-amz-link-verify-sha256";

/// Returns true if the request carries any link-by-hash headers.
pub(crate) fn has_link_headers(headers: &HeaderMap) -> bool {
	[
		LINK_CHECKSUM_BLAKE3,
		LINK_CHECKSUM_SHA256,
		LINK_CHECKSUM_SHA1,
		LINK_SIZE,
		LINK_VERIFY_BLAKE3,
		LINK_VERIFY_SHA256,
	]
	.iter()
	.any(|name| headers.contains_key(*name))
}

struct LinkRequest {
	algo: ChecksumAlgorithm,
	digest: Vec<u8>,
	size: u64,
	verify_checksums: Vec<ChecksumValue>,
}

/// Decode a hex or base64 digest string and verify its exact byte length.
fn decode_digest_str(raw: &str, expected_len: usize, header_name: &str) -> Result<Vec<u8>, Error> {
	let trimmed = raw.trim();
	let bytes =
		if trimmed.len() == expected_len * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
			hex::decode(trimmed)
				.map_err(|_| Error::bad_request(format!("Invalid hex digest in {}", header_name)))?
		} else {
			BASE64_STANDARD
				.decode(trimmed)
				.map_err(|_| Error::bad_request(format!("Invalid digest in {}", header_name)))?
		};
	if bytes.len() != expected_len {
		return Err(Error::bad_request(format!(
			"Invalid digest length in {}: expected {} bytes, got {}",
			header_name,
			expected_len,
			bytes.len()
		)));
	}
	Ok(bytes)
}

fn decode_digest_32(raw: &str, header_name: &str) -> Result<[u8; 32], Error> {
	let bytes = decode_digest_str(raw, 32, header_name)?;
	bytes
		.try_into()
		.map_err(|_| Error::bad_request(format!("Invalid digest length in {}", header_name)))
}

fn parse_link_request(headers: &HeaderMap) -> Result<LinkRequest, Error> {
	let size = headers
		.get(LINK_SIZE)
		.ok_or_bad_request("Missing required x-amz-link-size header")?
		.to_str()
		.map_err(|_| Error::bad_request("Invalid x-amz-link-size header"))?
		.trim()
		.parse::<u64>()
		.map_err(|_| Error::bad_request("Invalid x-amz-link-size header"))?;

	let mut primary = Vec::new();
	for (hdr, algo, len) in [
		(LINK_CHECKSUM_BLAKE3, ChecksumAlgorithm::Blake3, 32),
		(LINK_CHECKSUM_SHA256, ChecksumAlgorithm::Sha256, 32),
		(LINK_CHECKSUM_SHA1, ChecksumAlgorithm::Sha1, 20),
	] {
		if let Some(val) = headers.get(hdr) {
			let s = val
				.to_str()
				.map_err(|_| Error::bad_request(format!("Invalid {} header", hdr)))?;
			let digest = decode_digest_str(s, len, hdr)?;
			primary.push((algo, digest));
		}
	}

	if primary.is_empty() {
		return Err(Error::bad_request(
			"Missing x-amz-link-checksum-blake3, x-amz-link-checksum-sha256, or x-amz-link-checksum-sha1 header",
		));
	}
	if primary.len() > 1 {
		return Err(Error::bad_request(
			"Specify only one x-amz-link-checksum-* header",
		));
	}
	let (algo, digest) = primary.pop().unwrap();

	let mut verify_checksums = Vec::new();
	if let Some(val) = headers.get(LINK_VERIFY_BLAKE3) {
		let s = val
			.to_str()
			.map_err(|_| Error::bad_request("Invalid x-amz-link-verify-blake3 header"))?;
		verify_checksums.push(ChecksumValue::Blake3(decode_digest_32(
			s,
			LINK_VERIFY_BLAKE3,
		)?));
	}
	if let Some(val) = headers.get(LINK_VERIFY_SHA256) {
		let s = val
			.to_str()
			.map_err(|_| Error::bad_request("Invalid x-amz-link-verify-sha256 header"))?;
		verify_checksums.push(ChecksumValue::Sha256(decode_digest_32(
			s,
			LINK_VERIFY_SHA256,
		)?));
	}

	require_strong_digest(algo, &verify_checksums)?;

	Ok(LinkRequest {
		algo,
		digest,
		size,
		verify_checksums,
	})
}

/// SHA-1 collisions can be built on purpose: it cannot select a source alone
fn require_strong_digest(
	algo: ChecksumAlgorithm,
	verify_checksums: &[ChecksumValue],
) -> Result<(), Error> {
	if algo == ChecksumAlgorithm::Sha1 && verify_checksums.is_empty() {
		return Err(Error::bad_request(
			"Linking by SHA-1 requires a SHA-256 or BLAKE3 verification digest as well",
		));
	}
	Ok(())
}

fn verify_secondary_digests(
	expected: &[ChecksumValue],
	actual: &[ChecksumValue],
) -> Result<(), Error> {
	for exp in expected {
		let matched = actual
			.iter()
			.find(|c| c.algorithm() == exp.algorithm())
			.map(|c| c == exp)
			.unwrap_or(false);
		if !matched {
			return Err(Error::BadDigest(format!(
				"Secondary verification digest mismatch for {:?}",
				exp.algorithm()
			)));
		}
	}
	Ok(())
}

/// Linking turns knowledge of a digest into access to the bytes: it needs the
/// permission to read them, on top of the permission to write.
pub(crate) fn require_read(ctx: &ReqCtx) -> Result<(), Error> {
	if ctx.api_key.allow_read(&ctx.bucket_id) {
		Ok(())
	} else {
		Err(Error::forbidden(
			"This operation gives access to existing content and requires read permission on the bucket",
		))
	}
}

/// Check that a link request has no body, and that the checksums it announces
/// are those of the empty body. The body is not buffered.
async fn require_empty_body(req: Request<ReqBody>) -> Result<(), Error> {
	let provided = request_checksum_values(req.headers())?;
	let trailer_algo = request_trailer_checksum_algorithm(req.headers())?;
	let expected = ExpectedChecksums {
		md5: match req.headers().get("content-md5") {
			Some(x) => Some(x.to_str()?.to_string()),
			None => None,
		},
		sha256: None,
		extra: provided.first().copied(),
		extras: provided,
		compute_algos: trailer_algo.into_iter().collect(),
	};
	let mut body = req.into_body();
	body.add_expected_checksums(expected);
	let (mut stream, checksummer) = body.streaming_with_checksums();
	while let Some(chunk) = stream.next().await {
		if !chunk?.is_empty() {
			return Err(Error::bad_request(
				"Link-by-hash requests must have an empty body",
			));
		}
	}
	drop(stream);
	checksummer
		.await
		.ok_or_internal_error("checksum calculation")??;
	Ok(())
}

struct LinkOutcome {
	dest_uuid: Uuid,
	etag: String,
	persisted_checksums: Vec<ChecksumValue>,
	resp_checksum_type: Option<ChecksumType>,
}

/// Link `key` to a live object matching `link_req`. `None` if there is none.
async fn link_by_hash_core(
	ctx: &ReqCtx,
	key: &String,
	dest_headers: Option<HeaderList>,
	link_req: LinkRequest,
	conditions: &PutOptions,
	quotas: &mut QuotaBudget,
) -> Result<Option<LinkOutcome>, Error> {
	let existing_object = ctx.garage.object_table.get(&ctx.bucket_id, key).await?;
	let new_timestamp = next_timestamp(existing_object.as_ref());
	check_put_preconditions(conditions, existing_object.as_ref())?;
	quotas.check(link_req.size, existing_object.as_ref())?;

	let mut candidates = LiveCandidates::new(HashIndexKey {
		bucket_id: ctx.bucket_id,
		algo: link_req.algo,
		digest: link_req.digest,
		size: link_req.size,
	});
	let mut verify_mismatch = None;

	while let Some((entry, source_ver)) = candidates.next(ctx).await? {
		let ObjectVersionState::Complete(source_data) = &source_ver.state else {
			continue;
		};
		let source_meta = match source_data {
			ObjectVersionData::Inline(meta, _) | ObjectVersionData::FirstBlock(meta, _) => meta,
			ObjectVersionData::DeleteMarker => continue,
		};
		if source_meta.size != link_req.size {
			continue;
		}
		let ObjectVersionEncryption::Plaintext {
			inner: source_inner,
		} = &source_meta.encryption
		else {
			continue;
		};

		if let Err(e) =
			verify_secondary_digests(&link_req.verify_checksums, &source_meta.content_digests())
		{
			// Another object may match all the digests
			verify_mismatch = Some(e);
			continue;
		}

		let dest_meta_inner = ObjectVersionMetaInner {
			// By default the new object keeps the headers of its source
			headers: dest_headers
				.clone()
				.unwrap_or_else(|| source_inner.headers.clone()),
			checksum: source_inner.checksum,
			checksum_type: source_inner
				.checksum_type
				.or_else(|| source_inner.checksum.map(|_| ChecksumType::FullObject)),
			extra_checksums: source_inner.extra_checksums.clone(),
			content_digests: source_inner.content_digests.clone(),
		};
		let persisted_checksums = dest_meta_inner.all_checksums();
		let resp_checksum_type = dest_meta_inner
			.checksum_type
			.filter(|t| *t == ChecksumType::FullObject);
		let new_meta = ObjectVersionMeta {
			encryption: ObjectVersionEncryption::Plaintext {
				inner: dest_meta_inner,
			},
			size: link_req.size,
			etag: source_meta.etag.clone(),
		};
		let content_digests = new_meta.content_digests();
		// Every attempt has its own identity, so that giving up on a source
		// only undoes what this attempt wrote
		let dest_uuid = gen_uuid();

		match source_data {
			ObjectVersionData::DeleteMarker => continue,
			ObjectVersionData::Inline(_, bytes) => {
				if bytes.len() as u64 != link_req.size {
					continue;
				}
				let dest_object_version = ObjectVersion {
					uuid: dest_uuid,
					timestamp: new_timestamp,
					state: ObjectVersionState::Complete(ObjectVersionData::Inline(
						new_meta,
						bytes.clone(),
					)),
				};
				let dest_object =
					Object::new(ctx.bucket_id, key.clone(), vec![dest_object_version]);
				let guard = lock_and_check(ctx, key, conditions, new_timestamp).await?;
				insert_committed(&ctx.garage, dest_object, guard).await?;
			}
			ObjectVersionData::FirstBlock(_, first_block_hash) => {
				let Some(source_version) = ctx
					.garage
					.version_table
					.get(&entry.version_uuid, &EmptyKey)
					.await?
				else {
					continue;
				};
				if source_version.deleted.get() {
					continue;
				}
				let total_block_size: u64 = source_version
					.blocks
					.items()
					.iter()
					.map(|(_, b)| b.size)
					.sum();
				if total_block_size != link_req.size {
					continue;
				}

				// Aborts the new version, releasing its block references,
				// unless we get to the end
				let mut cleanup = InterruptedCleanup::new(
					&ctx.garage,
					ctx.bucket_id,
					key,
					dest_uuid,
					new_timestamp,
				);

				let tmp_dest_object_version = ObjectVersion {
					uuid: dest_uuid,
					timestamp: new_timestamp,
					state: ObjectVersionState::Uploading {
						encryption: new_meta.encryption.clone(),
						checksum_algorithm: None,
						multipart: false,
					},
				};
				let tmp_dest_object =
					Object::new(ctx.bucket_id, key.clone(), vec![tmp_dest_object_version]);
				ctx.garage.object_table.insert(&tmp_dest_object).await?;

				let mut dest_version = Version::new(
					dest_uuid,
					VersionBacklink::Object {
						bucket_id: ctx.bucket_id,
						key: key.clone(),
					},
					false,
				);
				ctx.garage.version_table.insert(&dest_version).await?;

				for (bk, bv) in source_version.blocks.items().iter() {
					dest_version.blocks.put(*bk, *bv);
				}
				let dest_block_refs = dest_version
					.blocks
					.items()
					.iter()
					.map(|b| BlockRef {
						block: b.1.hash,
						version: dest_uuid,
						deleted: false.into(),
					})
					.collect::<Vec<_>>();
				futures::try_join!(
					ctx.garage.version_table.insert(&dest_version),
					ctx.garage.block_ref_table.insert_many(&dest_block_refs[..]),
				)?;

				garage_util::failpoint::hit(
					"link_before_recheck",
					&format!("{}/{}", ctx.bucket_name, key),
				)
				.await?;

				// The object table knows of a delete as soon as it is
				// acknowledged, the version table only once it has propagated
				let source_still_current = ctx
					.garage
					.object_table
					.get(&ctx.bucket_id, &entry.object_key)
					.await?
					.is_some_and(|o| {
						o.versions()
							.iter()
							.any(|v| v.uuid == entry.version_uuid && v.is_data())
					});
				let source_still_live = source_still_current
					&& ctx
						.garage
						.version_table
						.get(&entry.version_uuid, &EmptyKey)
						.await?
						.is_some_and(|v| !v.deleted.get());
				if !source_still_live {
					cleanup.abort().await?;
					continue;
				}

				let dest_object_version = ObjectVersion {
					uuid: dest_uuid,
					timestamp: new_timestamp,
					state: ObjectVersionState::Complete(ObjectVersionData::FirstBlock(
						new_meta,
						*first_block_hash,
					)),
				};
				let dest_object =
					Object::new(ctx.bucket_id, key.clone(), vec![dest_object_version]);
				let guard = lock_and_check(ctx, key, conditions, new_timestamp).await?;
				insert_committed(&ctx.garage, dest_object, guard).await?;
				cleanup.cancel();
			}
		}

		if let Some(existing) = existing_object.as_ref() {
			tombstone_object_versions(ctx, existing).await;
		}
		quotas.reserve(link_req.size, existing_object.as_ref());
		index_version(ctx, key, dest_uuid, link_req.size, true, &content_digests).await;

		return Ok(Some(LinkOutcome {
			dest_uuid,
			etag: source_meta.etag.clone(),
			persisted_checksums,
			resp_checksum_type,
		}));
	}

	match verify_mismatch {
		Some(e) => Err(e),
		None => Ok(None),
	}
}

/// Zero-payload `PUT /{bucket}/{target_key}` extension: link an existing live
/// object's inline data or blocks by content hash without transferring payload bytes.
pub(crate) async fn handle_link_by_hash(
	ctx: ReqCtx,
	req: Request<ReqBody>,
	key: &String,
) -> Result<Response<ResBody>, Error> {
	require_read(&ctx)?;
	let conditions = PutOptions::parse(req.headers())?;
	authorize(&ctx, &conditions)?;
	let link_req = parse_link_request(req.headers())?;
	let dest_headers = extract_metadata_headers(req.headers())?;

	let encryption = EncryptionParams::new_from_headers(
		&ctx.garage,
		req.headers(),
		OekDerivationInfo {
			bucket_id: ctx.bucket_id,
			version_id: gen_uuid(),
			object_key: key,
		},
	)?;
	if encryption.is_encrypted() {
		return Err(Error::bad_request(
			"Server-side encryption is not supported for link-by-hash",
		));
	}

	require_empty_body(req).await?;

	let mut quotas = QuotaBudget::load(&ctx).await?;
	let Some(outcome) = link_by_hash_core(
		&ctx,
		key,
		Some(dest_headers),
		link_req,
		&conditions,
		&mut quotas,
	)
	.await?
	else {
		return Err(Error::PreconditionFailed);
	};

	let resp = Response::builder()
		.status(StatusCode::OK)
		.header("x-amz-version-id", hex::encode(outcome.dest_uuid))
		.header("ETag", format!("\"{}\"", outcome.etag));
	let resp = add_multi_checksum_response_headers(
		&outcome.persisted_checksums,
		outcome.resp_checksum_type,
		None,
		resp,
	)?;
	Ok(resp.body(empty_body())?)
}

const MAX_BATCH_BODY_BYTES: usize = 1_048_576; // 1 MiB
const MAX_BATCH_ITEMS: usize = 2048;

async fn read_capped_json_body<T: serde::de::DeserializeOwned>(
	req: Request<ReqBody>,
) -> Result<T, Error> {
	if let Some(cl) = req.headers().get(http::header::CONTENT_LENGTH) {
		let cl_val = cl
			.to_str()
			.map_err(|_| Error::bad_request("Invalid Content-Length header"))?
			.trim()
			.parse::<u64>()
			.map_err(|_| Error::bad_request("Invalid Content-Length header"))?;
		if cl_val > MAX_BATCH_BODY_BYTES as u64 {
			return Err(Error::PayloadTooLarge(format!(
				"Request body exceeds maximum size of {} bytes",
				MAX_BATCH_BODY_BYTES
			)));
		}
	}

	let (mut stream, checksum_rx) = req.into_body().streaming_with_checksums();
	let mut buf = Vec::new();
	while let Some(chunk) = stream.next().await {
		let data = chunk?;
		if buf.len().saturating_add(data.len()) > MAX_BATCH_BODY_BYTES {
			return Err(Error::PayloadTooLarge(format!(
				"Request body exceeds maximum size of {} bytes",
				MAX_BATCH_BODY_BYTES
			)));
		}
		buf.extend_from_slice(&data);
	}
	drop(stream);
	checksum_rx
		.await
		.ok_or_internal_error("checksum calculation")??;

	serde_json::from_slice(&buf)
		.map_err(|e| Error::bad_request(format!("Invalid JSON request body: {}", e)))
}

#[derive(Debug, Default, Serialize)]
struct BatchChecksums {
	#[serde(skip_serializing_if = "Option::is_none")]
	sha1: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	sha256: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	blake3: Option<String>,
}

impl BatchChecksums {
	fn from_checksums(checksums: &[ChecksumValue]) -> Self {
		let mut out = Self::default();
		for c in checksums {
			match c {
				ChecksumValue::Sha1(b) => out.sha1 = Some(hex::encode(b)),
				ChecksumValue::Sha256(b) => out.sha256 = Some(hex::encode(b)),
				ChecksumValue::Blake3(b) => out.blake3 = Some(hex::encode(b)),
				_ => {}
			}
		}
		out
	}
}

#[derive(Deserialize)]
struct BatchHashProbeRequest {
	items: Vec<BatchHashProbeItem>,
}

#[derive(Deserialize)]
struct BatchHashProbeItem {
	algo: String,
	digest: String,
	size: u64,
}

#[derive(Serialize)]
struct BatchHashProbeResponse {
	results: Vec<BatchHashProbeResult>,
}

#[derive(Serialize)]
struct BatchHashProbeResult {
	present: bool,
	checksums: BatchChecksums,
}

/// Batch digest probe API:
/// `POST /{bucket}?hash-probe`
pub async fn handle_batch_hash_probe(
	ctx: ReqCtx,
	req: Request<ReqBody>,
) -> Result<Response<ResBody>, Error> {
	let body: BatchHashProbeRequest = read_capped_json_body(req).await?;
	if body.items.len() > MAX_BATCH_ITEMS {
		return Err(Error::bad_request(format!(
			"Batch request exceeds maximum of {} items (got {})",
			MAX_BATCH_ITEMS,
			body.items.len()
		)));
	}

	let mut parsed_items = Vec::with_capacity(body.items.len());
	for item in body.items {
		let (algo, expected_len) = parse_probe_algo(&item.algo)?;
		let digest = decode_digest_str(&item.digest, expected_len, "digest")?;
		parsed_items.push((algo, digest, item.size));
	}

	let ctx_ref = &ctx;
	let results = stream::iter(
		parsed_items
			.into_iter()
			.map(|(algo, digest, size)| async move {
				match probe_live_entry(ctx_ref, algo, digest, size).await? {
					Some(checksums) => Ok(BatchHashProbeResult {
						present: true,
						checksums: BatchChecksums::from_checksums(&checksums),
					}),
					None => Ok(BatchHashProbeResult {
						present: false,
						checksums: BatchChecksums::default(),
					}),
				}
			}),
	)
	.buffered(32)
	.collect::<Vec<Result<BatchHashProbeResult, Error>>>()
	.await
	.into_iter()
	.collect::<Result<Vec<_>, _>>()?;

	let json = serde_json::to_string(&BatchHashProbeResponse { results }).map_err(|e| {
		Error::Common(garage_api_common::common_error::CommonError::InternalError(
			garage_util::error::Error::Message(format!("JSON serialization error: {}", e)),
		))
	})?;
	Ok(Response::builder()
		.status(StatusCode::OK)
		.header(http::header::CONTENT_TYPE, "application/json")
		.body(string_body(json))?)
}

#[derive(Deserialize)]
struct BatchHashLinkRequest {
	items: Vec<BatchHashLinkItem>,
}

#[derive(Deserialize)]
struct BatchHashLinkItem {
	target_key: String,
	algo: String,
	digest: String,
	size: u64,
	#[serde(default)]
	verify_blake3: Option<String>,
	#[serde(default)]
	verify_sha256: Option<String>,
	/// Metadata headers of the new object, instead of those of the source
	#[serde(default)]
	headers: Option<BTreeMap<String, String>>,
	/// Same meaning as the `If-Match` header of a `PutObject` on the target
	#[serde(default)]
	if_match: Option<String>,
	/// Same meaning as the `If-None-Match` header of a `PutObject` on the target
	#[serde(default)]
	if_none_match: Option<String>,
}

fn parse_item_conditions(item: &BatchHashLinkItem) -> Result<PutOptions, Error> {
	let mut headers = HeaderMap::new();
	for (name, value) in [
		(IF_MATCH, &item.if_match),
		(IF_NONE_MATCH, &item.if_none_match),
	] {
		if let Some(value) = value {
			let value = HeaderValue::from_str(value)
				.map_err(|_| Error::bad_request(format!("Invalid value for {}", name)))?;
			headers.insert(name, value);
		}
	}
	PutOptions::parse(&headers)
}

#[derive(Serialize)]
struct BatchHashLinkResponse {
	results: Vec<BatchHashLinkResult>,
}

#[derive(Serialize)]
struct BatchHashLinkResult {
	target_key: String,
	status: &'static str,
	#[serde(skip_serializing_if = "Option::is_none")]
	etag: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	version_id: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	checksums: Option<BatchChecksums>,
	#[serde(skip_serializing_if = "Option::is_none")]
	error: Option<String>,
}

fn validate_target_key(key: &str) -> Result<(), Error> {
	if key.is_empty() {
		return Err(Error::bad_request("target_key must not be empty"));
	}
	if key.len() > 1024 {
		return Err(Error::bad_request(
			"target_key exceeds maximum length of 1024 bytes",
		));
	}
	if key.contains('\0') {
		return Err(Error::bad_request("target_key must not contain null bytes"));
	}
	Ok(())
}

fn parse_item_headers(
	headers: &Option<BTreeMap<String, String>>,
) -> Result<Option<HeaderList>, Error> {
	let Some(headers) = headers else {
		return Ok(None);
	};
	let mut map = HeaderMap::new();
	for (name, value) in headers {
		let name = hyper::header::HeaderName::from_bytes(name.as_bytes())
			.map_err(|_| Error::bad_request(format!("Invalid header name: {:?}", name)))?;
		let value = hyper::header::HeaderValue::from_str(value)
			.map_err(|_| Error::bad_request(format!("Invalid value for header {}", name)))?;
		map.insert(name, value);
	}
	Ok(Some(extract_metadata_headers(&map)?))
}

fn parse_batch_link_item(item: &BatchHashLinkItem) -> Result<LinkRequest, Error> {
	validate_target_key(&item.target_key)?;
	let (algo, expected_len) = parse_probe_algo(&item.algo)?;
	let digest = decode_digest_str(&item.digest, expected_len, "digest")?;

	let mut verify_checksums = Vec::new();
	if let Some(ref b3) = item.verify_blake3 {
		verify_checksums.push(ChecksumValue::Blake3(decode_digest_32(
			b3,
			"verify_blake3",
		)?));
	}
	if let Some(ref s256) = item.verify_sha256 {
		verify_checksums.push(ChecksumValue::Sha256(decode_digest_32(
			s256,
			"verify_sha256",
		)?));
	}

	require_strong_digest(algo, &verify_checksums)?;

	Ok(LinkRequest {
		algo,
		digest,
		size: item.size,
		verify_checksums,
	})
}

/// Batch zero-wire link-by-hash API:
/// `POST /{bucket}?hash-link`
pub async fn handle_batch_hash_link(
	ctx: ReqCtx,
	req: Request<ReqBody>,
) -> Result<Response<ResBody>, Error> {
	require_read(&ctx)?;
	// Never ignore a condition: here they are given per item
	if req.headers().contains_key(IF_MATCH) || req.headers().contains_key(IF_NONE_MATCH) {
		return Err(Error::bad_request(
			"Set if_match / if_none_match on each item of a hash-link batch",
		));
	}
	let body: BatchHashLinkRequest = read_capped_json_body(req).await?;
	if body.items.len() > MAX_BATCH_ITEMS {
		return Err(Error::bad_request(format!(
			"Batch request exceeds maximum of {} items (got {})",
			MAX_BATCH_ITEMS,
			body.items.len()
		)));
	}

	// Usage counters lag behind writes: account for this batch ourselves
	let mut quotas = QuotaBudget::load(&ctx).await?;
	let mut results = Vec::with_capacity(body.items.len());
	for item in body.items {
		let target_key = item.target_key.clone();
		let parsed = parse_batch_link_item(&item).and_then(|req| {
			let conditions = parse_item_conditions(&item)?;
			authorize(&ctx, &conditions)?;
			Ok((req, parse_item_headers(&item.headers)?, conditions))
		});
		let (link_req, dest_headers, conditions) = match parsed {
			Ok(parsed) => parsed,
			Err(e) => {
				results.push(BatchHashLinkResult {
					target_key,
					status: "error",
					etag: None,
					version_id: None,
					checksums: None,
					error: Some(e.to_string()),
				});
				continue;
			}
		};

		let outcome = link_by_hash_core(
			&ctx,
			&target_key,
			dest_headers,
			link_req,
			&conditions,
			&mut quotas,
		)
		.await;
		match outcome {
			Ok(Some(outcome)) => results.push(BatchHashLinkResult {
				target_key,
				status: "linked",
				etag: Some(format!("\"{}\"", outcome.etag)),
				version_id: Some(hex::encode(outcome.dest_uuid)),
				checksums: Some(BatchChecksums::from_checksums(&outcome.persisted_checksums)),
				error: None,
			}),
			Ok(None) => results.push(BatchHashLinkResult {
				target_key,
				status: "missing",
				etag: None,
				version_id: None,
				checksums: None,
				error: None,
			}),
			Err(e) => results.push(BatchHashLinkResult {
				target_key,
				status: match e {
					Error::PreconditionFailed => "precondition_failed",
					_ => "error",
				},
				etag: None,
				version_id: None,
				checksums: None,
				error: Some(e.to_string()),
			}),
		}
	}

	let json = serde_json::to_string(&BatchHashLinkResponse { results }).map_err(|e| {
		Error::Common(garage_api_common::common_error::CommonError::InternalError(
			garage_util::error::Error::Message(format!("JSON serialization error: {}", e)),
		))
	})?;
	Ok(Response::builder()
		.status(StatusCode::OK)
		.header(http::header::CONTENT_TYPE, "application/json")
		.body(string_body(json))?)
}
