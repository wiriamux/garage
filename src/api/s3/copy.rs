use std::pin::Pin;
use std::sync::Arc;

use futures::{stream, stream::Stream, StreamExt, TryStreamExt};

use base64::prelude::*;
use bytes::Bytes;
use http::header::HeaderName;
use hyper::{Request, Response};
use serde::Serialize;

use garage_net::bytes_buf::BytesBuf;
use garage_net::stream::read_stream_to_end;
use garage_rpc::rpc_helper::OrderTag;
use garage_table::*;
use garage_util::data::*;
use garage_util::error::Error as GarageError;
use garage_util::time::*;

use garage_model::garage::Garage;
use garage_model::s3::block_ref_table::*;
use garage_model::s3::ec_block_ref_table::EcBlockRef;
use garage_model::s3::mpu_table::*;
use garage_model::s3::object_table::*;
use garage_model::s3::version_table::*;

use garage_api_common::helpers::*;
use garage_api_common::signature::checksum::*;

use crate::api_server::{ReqBody, ResBody};
use crate::encryption::{EncryptionParams, OekDerivationInfo};
use crate::error::*;
use crate::get::{check_version_not_deleted, full_object_byte_stream, PreconditionHeaders};
use crate::multipart;
use crate::put::{
	check_quotas, extract_metadata_headers, next_timestamp, save_stream_with_options, ChecksumMode,
	InterruptedCleanup, PutOptions, SaveStreamResult,
};
use crate::website::X_AMZ_WEBSITE_REDIRECT_LOCATION;
use crate::xml::{self as s3_xml, xmlns_tag};

pub const X_AMZ_COPY_SOURCE_IF_MATCH: HeaderName =
	HeaderName::from_static("x-amz-copy-source-if-match");
pub const X_AMZ_COPY_SOURCE_IF_NONE_MATCH: HeaderName =
	HeaderName::from_static("x-amz-copy-source-if-none-match");
pub const X_AMZ_COPY_SOURCE_IF_MODIFIED_SINCE: HeaderName =
	HeaderName::from_static("x-amz-copy-source-if-modified-since");
pub const X_AMZ_COPY_SOURCE_IF_UNMODIFIED_SINCE: HeaderName =
	HeaderName::from_static("x-amz-copy-source-if-unmodified-since");

// -------- CopyObject ---------

pub async fn handle_copy(
	ctx: ReqCtx,
	req: &Request<ReqBody>,
	dest_key: &String,
) -> Result<Response<ResBody>, Error> {
	let copy_precondition = PreconditionHeaders::parse_copy_source(req)?;

	// Preconditions on the destination key
	let conditions = PutOptions::parse(req.headers())?;
	crate::conditional::check_early(&ctx, dest_key, &conditions).await?;

	let checksum_algorithm = request_checksum_algorithm(req.headers())?;

	let source_object = get_copy_source(&ctx, req).await?;

	let (source_version, source_version_data, source_version_meta) =
		extract_source_info(&source_object)?;

	// Check precondition, e.g. x-amz-copy-source-if-match
	copy_precondition.check_copy_source(source_version, &source_version_meta.etag)?;

	// Determine encryption parameters
	let (source_encryption, source_object_meta_inner) =
		EncryptionParams::check_decrypt_for_copy_source(
			&ctx.garage,
			req.headers(),
			&source_version_meta.encryption,
			OekDerivationInfo::for_object(&source_object, source_version),
		)?;
	let dest_uuid = gen_uuid();
	let dest_encryption = EncryptionParams::new_from_headers(
		&ctx.garage,
		req.headers(),
		OekDerivationInfo {
			bucket_id: ctx.bucket_id,
			version_id: dest_uuid,
			object_key: dest_key,
		},
	)?;

	let was_multipart = source_version_meta.etag.contains('-') // HACK
        || source_object_meta_inner.checksum_type == Some(ChecksumType::Composite);

	// Extract source checksum info before source_object_meta_inner is consumed
	let source_checksum = source_object_meta_inner.checksum;
	let source_checksum_type = match (source_object_meta_inner.checksum_type, source_checksum) {
		(Some(ct), _) => Some(ct),
		(None, Some(_)) => {
			// Migrated object from garage v1.x or older
			// determine checksum type depending if this is a multipart upload or not
			if was_multipart {
				Some(ChecksumType::Composite)
			} else {
				Some(ChecksumType::FullObject)
			}
		}
		(None, None) => None,
	};
	let source_checksum_algorithm = source_checksum.map(|x| x.algorithm());

	// If source object has a checksum, the destination object must as well.
	// The x-amz-checksum-algorithm header allows to change that algorithm,
	// but if it is absent, we must use the same as before
	let checksum_algorithm = checksum_algorithm.or(source_checksum_algorithm);

	// Determine metadata of destination object
	let dest_object_meta = ObjectVersionMetaInner {
		headers: match req.headers().get("x-amz-metadata-directive") {
			Some(v) if v == hyper::header::HeaderValue::from_static("REPLACE") => {
				extract_metadata_headers(req.headers())?
			}
			_ => {
				// The x-amz-website-redirect-location header is not copied, instead
				// it is replaced by the value from the request (or removed if no
				// value was specified)
				let is_redirect =
					|(key, _): &(String, String)| key == X_AMZ_WEBSITE_REDIRECT_LOCATION.as_str();
				let mut headers: Vec<_> = source_object_meta_inner.headers.clone();
				headers.retain(|h| !is_redirect(h));
				let new_headers = extract_metadata_headers(req.headers())?;
				headers.extend(new_headers.into_iter().filter(is_redirect));
				headers
			}
		},
		checksum: source_checksum,
		checksum_type: source_checksum_type,
		extra_checksums: source_object_meta_inner.extra_checksums.clone(),
		content_digests: source_object_meta_inner.content_digests.clone(),
	};

	// Do actual object copying
	//
	// In any of the following scenarios, we need to read the whole object
	// data and re-write it again:
	//
	// - the data needs to be decrypted or encrypted
	// - the requested checksum algorithm requires us to recompute a checksum
	// - the original object was a multipart upload and a checksum algorithm
	//   is defined (AWS specifies that in this case, we must recompute the
	//   checksum from scratch as if this was a single big object and not
	//   a multipart object, as the checksums are not computed in the same way)
	//
	// In other cases, we can just copy the metadata and reference the same blocks.
	//
	// See: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html

	let must_recopy = !EncryptionParams::is_same(&source_encryption, &dest_encryption)
		|| (checksum_algorithm.is_some()
			&& (was_multipart || checksum_algorithm != source_checksum_algorithm));

	// When recopying, the checksum is only verified (i.e. kept identical to the
	// source) if the source was not a multipart upload and the checksum algorithm
	// is unchanged; otherwise it is recalculated from scratch as a full-object
	// checksum.
	let checksum_mode_is_verify = !was_multipart && source_checksum_algorithm == checksum_algorithm;

	// Determine checksum & checksum type of the destination object,
	// as returned in the CopyObjectResult XML body.
	// In the recopy + recalculate case, the checksum value is only known
	// after the copy has been done, so we don't return it here.
	let (dest_checksum, dest_checksum_type, dest_extra_checksums) = if !must_recopy {
		(
			dest_object_meta.checksum,
			dest_object_meta.checksum_type,
			dest_object_meta.extra_checksums.clone(),
		)
	} else {
		(
			match checksum_mode_is_verify {
				true => source_checksum,
				false => None,
			},
			checksum_algorithm.map(|_| ChecksumType::FullObject),
			match checksum_mode_is_verify {
				true => dest_object_meta.extra_checksums.clone(),
				false => vec![],
			},
		)
	};

	let res = if !must_recopy {
		let dest_info = DestInfo {
			key: dest_key,
			uuid: dest_uuid,
			object_meta: dest_object_meta,
			encryption: dest_encryption,
		};

		// In most cases, we can just copy the metadata and link blocks of the
		// old object from the new object.
		handle_copy_metaonly(
			ctx,
			dest_info,
			source_version,
			source_version_data,
			source_version_meta,
			&conditions,
		)
		.await?
	} else {
		let checksum_mode = if !checksum_mode_is_verify {
			ChecksumMode::Calculate(checksum_algorithm)
		} else {
			ChecksumMode::Verify(ExpectedChecksums {
				md5: None,
				sha256: None,
				extra: source_checksum,
				extras: source_object_meta_inner.all_checksums(),
				compute_algos: vec![],
			})
		};
		// For multipart uploads that had a composite checksum, set checksum type
		// to full object as it will be recalculated.
		let dest_object_meta = ObjectVersionMetaInner {
			checksum_type: checksum_algorithm.map(|_| ChecksumType::FullObject),
			extra_checksums: dest_extra_checksums.clone(),
			..dest_object_meta
		};

		let dest_info = DestInfo {
			key: dest_key,
			uuid: dest_uuid,
			object_meta: dest_object_meta,
			encryption: dest_encryption,
		};
		handle_copy_reencrypt(
			ctx,
			dest_info,
			source_version,
			source_version_data,
			source_encryption,
			checksum_mode,
			conditions,
		)
		.await?
	};

	let mut all_dest_checksums = dest_extra_checksums;
	if let Some(c) = dest_checksum {
		if !all_dest_checksums
			.iter()
			.any(|existing| existing.algorithm() == c.algorithm())
		{
			all_dest_checksums.insert(0, c);
		}
	}
	let find_checksum = |algo: ChecksumAlgorithm| {
		all_dest_checksums
			.iter()
			.find(|c| c.algorithm() == algo)
			.map(|c| match c {
				ChecksumValue::Crc32(x) => s3_xml::Value(BASE64_STANDARD.encode(x)),
				ChecksumValue::Crc32c(x) => s3_xml::Value(BASE64_STANDARD.encode(x)),
				ChecksumValue::Crc64Nvme(x) => s3_xml::Value(BASE64_STANDARD.encode(x)),
				ChecksumValue::Sha1(x) => s3_xml::Value(BASE64_STANDARD.encode(x)),
				ChecksumValue::Sha256(x) => s3_xml::Value(BASE64_STANDARD.encode(x)),
				ChecksumValue::Blake3(x) => s3_xml::Value(BASE64_STANDARD.encode(x)),
			})
	};

	let last_modified = msec_to_rfc3339(res.version_timestamp);
	let result = CopyObjectResult {
		last_modified: s3_xml::Value(last_modified),
		etag: s3_xml::Value(format!("\"{}\"", res.etag)),
		checksum_crc32: find_checksum(ChecksumAlgorithm::Crc32),
		checksum_crc32c: find_checksum(ChecksumAlgorithm::Crc32c),
		checksum_crc64nvme: find_checksum(ChecksumAlgorithm::Crc64Nvme),
		checksum_sha1: find_checksum(ChecksumAlgorithm::Sha1),
		checksum_sha256: find_checksum(ChecksumAlgorithm::Sha256),
		checksum_blake3: find_checksum(ChecksumAlgorithm::Blake3),
		checksum_type: dest_checksum_type.map(|ty| {
			s3_xml::Value(
				match ty {
					ChecksumType::Composite => COMPOSITE,
					ChecksumType::FullObject => FULL_OBJECT,
				}
				.into(),
			)
		}),
	};
	let xml = s3_xml::to_xml_with_header(&result)?;

	let mut resp = Response::builder()
		.header("Content-Type", "application/xml")
		.header("x-amz-version-id", hex::encode(res.version_uuid))
		.header(
			"x-amz-copy-source-version-id",
			hex::encode(source_version.uuid),
		);
	dest_encryption.add_response_headers(&mut resp);
	Ok(resp.body(string_body(xml))?)
}

struct DestInfo<'a> {
	key: &'a String,
	uuid: Uuid,
	object_meta: ObjectVersionMetaInner,
	encryption: EncryptionParams,
}

async fn handle_copy_metaonly(
	ctx: ReqCtx,
	dest_info: DestInfo<'_>,
	source_version: &ObjectVersion,
	source_version_data: &ObjectVersionData,
	source_version_meta: &ObjectVersionMeta,
	conditions: &PutOptions,
) -> Result<SaveStreamResult, Error> {
	let ReqCtx {
		ref garage,
		bucket_id: dest_bucket_id,
		..
	} = ctx;

	// Compute new timestamp, taking into account any existing object in the bucket
	let existing_object = garage
		.object_table
		.get(&dest_bucket_id, dest_info.key)
		.await?;
	let new_timestamp = next_timestamp(existing_object.as_ref());

	let preserved_checksums = dest_info.object_meta.all_checksums();
	let content_digests = ObjectVersionMeta {
		encryption: ObjectVersionEncryption::Plaintext {
			inner: dest_info.object_meta.clone(),
		},
		size: source_version_meta.size,
		etag: source_version_meta.etag.clone(),
	}
	.content_digests();
	let new_meta = ObjectVersionMeta {
		encryption: dest_info.encryption.encrypt_meta(dest_info.object_meta)?,
		size: source_version_meta.size,
		etag: source_version_meta.etag.clone(),
	};

	let res = SaveStreamResult {
		version_uuid: dest_info.uuid,
		version_timestamp: new_timestamp,
		etag: new_meta.etag.clone(),
		checksums: preserved_checksums,
	};

	// Check quotas taking into account new object copy
	check_quotas(&ctx, source_version_meta.size, existing_object.as_ref()).await?;

	// Save object copy
	match source_version_data {
		ObjectVersionData::DeleteMarker => unreachable!(),
		ObjectVersionData::Inline(_meta, bytes) => {
			// bytes is either plaintext before&after or encrypted with the
			// same keys, so it's ok to just copy it as is
			let dest_object_version = ObjectVersion {
				uuid: dest_info.uuid,
				timestamp: new_timestamp,
				state: ObjectVersionState::Complete(ObjectVersionData::Inline(
					new_meta,
					bytes.clone(),
				)),
			};
			let dest_object = Object::new(
				dest_bucket_id,
				dest_info.key.to_string(),
				vec![dest_object_version],
			);
			let guard =
				crate::conditional::lock_and_check(&ctx, dest_info.key, conditions, new_timestamp)
					.await?;
			crate::conditional::insert_committed(garage, dest_object, guard).await?;
		}
		ObjectVersionData::FirstBlock(_meta, first_block_hash) => {
			// Get block list from source version
			let source_version = garage
				.version_table
				.get(&source_version.uuid, &EmptyKey)
				.await?;
			let source_version = source_version.ok_or(Error::NoSuchKey)?;
			check_version_not_deleted(&source_version)?;

			// Aborts the copy, releasing its block references, unless we get
			// to the end
			let mut cleanup = InterruptedCleanup::new(
				garage,
				dest_bucket_id,
				dest_info.key,
				dest_info.uuid,
				new_timestamp,
			);

			// Write an "uploading" marker in Object table
			// This holds a reference to the object in the Version table
			// so that it won't be deleted, e.g. by repair_versions.
			let tmp_dest_object_version = ObjectVersion {
				uuid: dest_info.uuid,
				timestamp: new_timestamp,
				state: ObjectVersionState::Uploading {
					encryption: new_meta.encryption.clone(),
					checksum_algorithm: None,
					multipart: false,
				},
			};
			let tmp_dest_object = Object::new(
				dest_bucket_id,
				dest_info.key.to_string(),
				vec![tmp_dest_object_version],
			);
			garage.object_table.insert(&tmp_dest_object).await?;

			let dest_uuid = dest_info.uuid;

			// Write version in the version table. Even with empty block list,
			// this means that the BlockRef entries linked to this version cannot be
			// marked as deleted (they are marked as deleted only if the Version
			// doesn't exist or is marked as deleted).
			let mut dest_version = Version::new(
				dest_uuid,
				VersionBacklink::Object {
					bucket_id: dest_bucket_id,
					key: dest_info.key.to_string(),
				},
				false,
			);
			garage.version_table.insert(&dest_version).await?;

			// Fill in block list for version and insert block refs
			for (bk, bv) in source_version.blocks.items().iter() {
				dest_version.blocks.put(*bk, *bv);
			}
			let (dest_block_refs, dest_ec_refs) = garage_model::s3::ec_block_ref_table::split_refs(
				dest_uuid,
				dest_version.blocks.items().iter().map(|b| &b.1),
				false,
			);
			futures::try_join!(
				garage.version_table.insert(&dest_version),
				garage.block_ref_table.insert_many(&dest_block_refs[..]),
				async {
					// no erasure coded block: nothing to write, and a cluster
					// without shard slots could not take the write
					if dest_ec_refs.is_empty() {
						return Ok(());
					}
					garage
						.ec_block_ref_table
						.insert_many(&dest_ec_refs[..])
						.await
				},
			)?;

			// Insert final object
			// We do this last because otherwise there is a race condition in the case where
			// the copy call has the same source and destination (this happens, rclone does
			// it to update the modification timestamp for instance). If we did this concurrently
			// with the stuff before, the block's reference counts could be decremented before
			// they are incremented again for the new version, leading to data being deleted.
			let dest_object_version = ObjectVersion {
				uuid: dest_info.uuid,
				timestamp: new_timestamp,
				state: ObjectVersionState::Complete(ObjectVersionData::FirstBlock(
					new_meta,
					*first_block_hash,
				)),
			};
			let dest_object = Object::new(
				dest_bucket_id,
				dest_info.key.to_string(),
				vec![dest_object_version],
			);
			let guard =
				crate::conditional::lock_and_check(&ctx, dest_info.key, conditions, new_timestamp)
					.await?;
			crate::conditional::insert_committed(garage, dest_object, guard).await?;
			cleanup.cancel();
		}
	}

	if let Some(existing) = existing_object.as_ref() {
		crate::hash_index::tombstone_object_versions(&ctx, existing).await;
	}
	crate::hash_index::index_version(
		&ctx,
		dest_info.key,
		dest_info.uuid,
		source_version_meta.size,
		!dest_info.encryption.is_encrypted(),
		&content_digests,
	)
	.await;

	Ok(res)
}

async fn handle_copy_reencrypt(
	ctx: ReqCtx,
	dest_info: DestInfo<'_>,
	source_version: &ObjectVersion,
	source_version_data: &ObjectVersionData,
	source_encryption: EncryptionParams,
	checksum_mode: ChecksumMode,
	conditions: PutOptions,
) -> Result<SaveStreamResult, Error> {
	// basically we will read the source data (decrypt if necessary)
	// and save that in a new object (encrypt if necessary),
	// by combining the code used in getobject and putobject
	let source_stream = full_object_byte_stream(
		ctx.garage.clone(),
		source_version,
		source_version_data,
		source_encryption,
	);

	save_stream_with_options(
		&ctx,
		dest_info.uuid,
		dest_info.object_meta,
		dest_info.encryption,
		source_stream.map_err(|e| Error::from(GarageError::from(e))),
		&dest_info.key.to_string(),
		checksum_mode,
		conditions,
	)
	.await
}

// -------- UploadPartCopy ---------

pub async fn handle_upload_part_copy(
	ctx: ReqCtx,
	req: &Request<ReqBody>,
	dest_key: &str,
	part_number: u64,
	upload_id: &str,
) -> Result<Response<ResBody>, Error> {
	let copy_precondition = PreconditionHeaders::parse_copy_source(req)?;

	let dest_upload_id = multipart::decode_upload_id(upload_id)?;
	let failpoint_scope = format!("{}/{}", ctx.bucket_name, dest_key);

	let dest_key = dest_key.to_string();
	let (source_object, (dest_object, dest_version, mut dest_mpu)) = futures::try_join!(
		get_copy_source(&ctx, req),
		multipart::get_upload(&ctx, &dest_key, &dest_upload_id)
	)?;

	let ReqCtx { garage, .. } = ctx;

	let (source_object_version, source_version_data, source_version_meta) =
		extract_source_info(&source_object)?;

	// Check precondition on source, e.g. x-amz-copy-source-if-match
	copy_precondition.check_copy_source(source_object_version, &source_version_meta.etag)?;

	// Determine encryption parameters
	let (source_encryption, _) = EncryptionParams::check_decrypt_for_copy_source(
		&garage,
		req.headers(),
		&source_version_meta.encryption,
		OekDerivationInfo::for_object(&source_object, source_object_version),
	)?;

	let dest_oek_params = OekDerivationInfo::for_object(&dest_object, &dest_version);
	let (dest_object_encryption, dest_object_checksum_algorithm) = match dest_version.state {
		ObjectVersionState::Uploading {
			encryption,
			checksum_algorithm,
			..
		} => (encryption, checksum_algorithm),
		_ => unreachable!(),
	};
	let (dest_encryption, _) = EncryptionParams::check_decrypt(
		&garage,
		req.headers(),
		&dest_object_encryption,
		dest_oek_params,
	)?;
	let same_encryption = EncryptionParams::is_same(&source_encryption, &dest_encryption);

	// Check source range is valid
	let source_range = match req.headers().get("x-amz-copy-source-range") {
		Some(range) => {
			let range_str = range.to_str()?;
			let mut ranges = http_range::HttpRange::parse(range_str, source_version_meta.size)
				.map_err(|e| (e, source_version_meta.size))?;
			if ranges.len() != 1 {
				return Err(Error::bad_request(
					"Invalid x-amz-copy-source-range header: exactly 1 range must be given",
				));
			} else {
				ranges.pop().unwrap()
			}
		}
		None => http_range::HttpRange {
			start: 0,
			length: source_version_meta.size,
		},
	};

	// Check source version is not inlined
	if matches!(source_version_data, ObjectVersionData::Inline(_, _)) {
		// This is only for small files, we don't bother handling this.
		// (in AWS UploadPartCopy works for parts at least 5MB which
		// is never the case of an inline object)
		return Err(Error::bad_request(
			"Source object is too small (minimum part size is 5Mb)",
		));
	}

	// Fetch source version with its block list
	let source_version = garage
		.version_table
		.get(&source_object_version.uuid, &EmptyKey)
		.await?
		.ok_or(Error::NoSuchKey)?;
	check_version_not_deleted(&source_version)?;

	// We want to reuse blocks from the source version as much as possible.
	// However, we still need to get the data from these blocks
	// because we need to know it to calculate the MD5sum of the part
	// which is used as its ETag. For encrypted sources or destinations,
	// we must always read(+decrypt) and then write(+encrypt), so we
	// can never reuse data blocks as is.

	// First, calculate what blocks we want to keep,
	// and the subrange of the block to take, if the bounds of the
	// requested range are in the middle.
	let (range_begin, range_end) = (source_range.start, source_range.start + source_range.length);

	let mut blocks_to_copy = vec![];
	let mut current_offset = 0;
	for (_bk, block) in source_version.blocks.items().iter() {
		let (block_begin, block_end) = (current_offset, current_offset + block.size);

		if block_begin < range_end && block_end > range_begin {
			let slice_start_in_vb = range_begin.saturating_sub(block_begin);
			let slice_end_in_vb = std::cmp::min(range_end, block_end) - block_begin;
			let slice_len = slice_end_in_vb - slice_start_in_vb;
			let phys_offset = block.block_offset.unwrap_or(0) + slice_start_in_vb;
			blocks_to_copy.push((block.hash, phys_offset, slice_len, block.scheme_id));
		}

		current_offset = block_end;
	}

	// Calculate the identity of destination part: timestamp, version id
	let dest_version_id = gen_uuid();
	let dest_mpu_part_key = MpuPartKey {
		part_number,
		timestamp: dest_mpu.next_timestamp(part_number),
	};

	// Create the uploaded part
	dest_mpu.parts.clear();
	dest_mpu.parts.put(
		dest_mpu_part_key,
		MpuPart {
			version: dest_version_id,
			// These are all filled in later (bottom of this function)
			etag: None,
			checksum: None,
			size: None,
		},
	);
	garage.mpu_table.insert(&dest_mpu).await?;

	let mut dest_version = Version::new(
		dest_version_id,
		VersionBacklink::MultipartUpload {
			upload_id: dest_upload_id,
		},
		false,
	);
	// write an empty version now to be the parent of the block_ref entries
	garage.version_table.insert(&dest_version).await?;

	// Now, actually copy the blocks
	let mut checksummer = Checksummer::init(&Default::default(), !dest_encryption.is_encrypted())
		.add_algorithm(dest_object_checksum_algorithm.map(|(algo, _)| algo));

	// First, create a stream that is able to read the source blocks
	// and extract the subrange if necessary.
	// The second returned value is an Option<Hash>, that is Some
	// if and only if the block returned is a block that already existed
	// in the Garage data store and can be reused as-is instead of having
	// to save it again. This excludes encrypted source blocks that we had
	// to decrypt.
	let order_stream = OrderTag::stream();
	let mut current_offset = 0;
	let mut blocks_to_dup = dest_version.clone();

	if !source_encryption.is_encrypted() && !dest_encryption.is_encrypted() {
		// Zero-copy path for unencrypted source & destination:
		// stream each source block slice to compute MD5/checksums, and reference
		// the existing physical block slice directly via VersionBlock.block_offset
		// without re-writing any block data.
		// Reference the blocks before reading them: once we hold references,
		// deleting the source cannot free them under our feet
		let mut source_offset = current_offset;
		for (block_hash, phys_offset, slice_len, scheme_id) in blocks_to_copy.iter() {
			blocks_to_dup.blocks.put(
				VersionBlockKey {
					part_number,
					offset: source_offset,
				},
				VersionBlock {
					hash: *block_hash,
					size: *slice_len,
					block_offset: Some(*phys_offset).filter(|o| *o != 0),
					scheme_id: *scheme_id,
				},
			);
			source_offset += *slice_len;
		}
		insert_version_and_refs(&garage, &blocks_to_dup).await?;

		for (i, (block_hash, phys_offset, slice_len, scheme_id)) in
			blocks_to_copy.iter().enumerate()
		{
			let stream = source_encryption
				.get_block(
					&garage,
					block_hash,
					*scheme_id,
					Some(order_stream.order(i as u64)),
				)
				.await?;
			let mut sliced = crate::get::slice_block_stream(stream, *phys_offset, *slice_len);
			while let Some(chunk) = sliced.next().await {
				let chunk = chunk.map_err(garage_util::error::Error::from)?;
				checksummer.update(&chunk);
			}
			current_offset += *slice_len;
			garage_util::failpoint::hit("copy_part_after_block", &failpoint_scope).await?;
		}
	} else {
		let garage2 = garage.clone();
		let source_blocks = stream::iter(blocks_to_copy)
			.enumerate()
			.map(|(i, (block_hash, phys_offset, slice_len, scheme_id))| {
				let garage3 = garage2.clone();
				async move {
					let stream = source_encryption
						.get_block(
							&garage3,
							&block_hash,
							scheme_id,
							Some(order_stream.order(i as u64)),
						)
						.await?;
					let data = read_stream_to_end(stream).await?.into_bytes();
					// The block may be a slice of the physical block, including
					// a prefix of it
					let end = (phys_offset + slice_len) as usize;
					if end > data.len() {
						return Err(garage_util::error::Error::Message(
							"Source block is shorter than the range it should hold".into(),
						));
					}
					let whole = phys_offset == 0 && end == data.len();
					let hash = Some(block_hash).filter(|_| whole && same_encryption);
					Ok((data.slice(phys_offset as usize..end), hash))
				}
			})
			.buffered(2)
			.peekable();

		let mut defragmenter = Defragmenter::new(garage.config.block_size, Box::pin(source_blocks));
		let mut next_block = defragmenter.next().await?;

		loop {
			let (data, existing_block_hash) = next_block;
			if data.is_empty() {
				break;
			}

			let data_len = data.len() as u64;

			let (checksummer_updated, (data_to_upload, final_hash)) =
				tokio::task::spawn_blocking(move || {
					checksummer.update(&data[..]);

					let tup = match existing_block_hash {
						Some(hash) if same_encryption => (None, hash),
						_ => {
							let data_enc = dest_encryption.encrypt_block(data)?;
							let hash = blake2sum(&data_enc);
							(Some(data_enc), hash)
						}
					};
					Ok::<_, Error>((checksummer, tup))
				})
				.await
				.unwrap()?;
			checksummer = checksummer_updated;

			// a block written afresh goes to the destination bucket's storage
			// policy; a reused one keeps the scheme it already has
			let compression_level = ctx.bucket_params.compression_level();
			let scheme = match &data_to_upload {
				Some(_) => crate::put::erasure_scheme_for(&ctx.bucket_params, data_len)?,
				None => None,
			};
			let (version_block_key, version_block) = (
				VersionBlockKey {
					part_number,
					offset: current_offset,
				},
				VersionBlock {
					hash: final_hash,
					size: data_len,
					block_offset: None,
					scheme_id: scheme.map_or(0, |s| s.id()),
				},
			);
			current_offset += data_len;

			let next = if let (Some(final_data), Some(scheme)) = (&data_to_upload, scheme) {
				dest_version.blocks.clear();
				dest_version.blocks.put(version_block_key, version_block);
				let ec_ref = EcBlockRef {
					block: final_hash,
					version: dest_version_id,
					scheme_id: scheme.id(),
					deleted: false.into(),
				};
				let (_, _, _, next) = futures::try_join!(
					async {
						garage
							.block_manager
							.rpc_put_ec_block(
								final_hash,
								final_data,
								scheme,
								dest_encryption.is_encrypted(),
								compression_level,
							)
							.await
							.map(|_| ())
					},
					garage.version_table.insert(&dest_version),
					garage.ec_block_ref_table.insert(&ec_ref),
					defragmenter.next(),
				)?;
				next
			} else if let Some(final_data) = data_to_upload {
				dest_version.blocks.clear();
				dest_version.blocks.put(version_block_key, version_block);
				let block_ref = BlockRef {
					block: final_hash,
					version: dest_version_id,
					deleted: false.into(),
				};
				let (_, _, _, next) = futures::try_join!(
					garage.block_manager.rpc_put_block(
						final_hash,
						final_data,
						dest_encryption.is_encrypted(),
						ctx.bucket_params.compression_level(),
						None
					),
					garage.version_table.insert(&dest_version),
					garage.block_ref_table.insert(&block_ref),
					defragmenter.next(),
				)?;
				next
			} else {
				blocks_to_dup.blocks.put(version_block_key, version_block);
				defragmenter.next().await?
			};
			next_block = next;
		}
	}

	if current_offset != source_range.length {
		return Err(Error::from(garage_util::error::Error::Message(format!(
			"Copied {} bytes instead of {}",
			current_offset, source_range.length
		))));
	}

	// Put the duplicated blocks into the version & block_refs tables
	insert_version_and_refs(&garage, &blocks_to_dup).await?;

	// Blocks reused by the re-encrypting path were only referenced just now:
	// a source that is still there has kept them alive until this point
	if source_encryption.is_encrypted() || dest_encryption.is_encrypted() {
		let source_version = garage
			.version_table
			.get(&source_object_version.uuid, &EmptyKey)
			.await?
			.ok_or(Error::NoSuchKey)?;
		check_version_not_deleted(&source_version)?;
	}

	let checksums = checksummer.finalize();
	let etag = dest_encryption.etag_from_md5(&checksums.md5);
	let checksum = checksums.extract(dest_object_checksum_algorithm.map(|(algo, _)| algo))?;

	// Put the part's ETag in the Versiontable
	dest_mpu.parts.put(
		dest_mpu_part_key,
		MpuPart {
			version: dest_version_id,
			etag: Some(etag.clone()),
			checksum,
			size: Some(current_offset),
		},
	);
	garage.mpu_table.insert(&dest_mpu).await?;

	// LGTM
	let resp_xml = s3_xml::to_xml_with_header(&CopyPartResult {
		xmlns: (),
		etag: s3_xml::Value(format!("\"{}\"", etag)),
		last_modified: s3_xml::Value(msec_to_rfc3339(source_object_version.timestamp)),
	})?;

	let mut resp = Response::builder()
		.header("Content-Type", "application/xml")
		.header(
			"x-amz-copy-source-version-id",
			hex::encode(source_object_version.uuid),
		);
	dest_encryption.add_response_headers(&mut resp);
	Ok(resp.body(string_body(resp_xml))?)
}

async fn get_copy_source(ctx: &ReqCtx, req: &Request<ReqBody>) -> Result<Object, Error> {
	let ReqCtx {
		garage, api_key, ..
	} = ctx;

	let copy_source = req.headers().get("x-amz-copy-source").unwrap().to_str()?;
	let copy_source = percent_encoding::percent_decode_str(copy_source).decode_utf8()?;

	let (source_bucket, source_key) = parse_bucket_key(&copy_source, None)?;
	let source_bucket = garage
		.bucket_helper()
		.resolve_bucket_fast(&source_bucket.to_string(), api_key)
		.map_err(pass_helper_error)?;

	if !api_key.allow_read(&source_bucket.id) {
		return Err(Error::forbidden(format!(
			"Reading from bucket {:?} not allowed for this key",
			source_bucket.id
		)));
	}

	let source_key = source_key.ok_or_bad_request("No source key specified")?;

	let source_object = garage
		.object_table
		.get(&source_bucket.id, &source_key.to_string())
		.await?
		.ok_or(Error::NoSuchKey)?;

	Ok(source_object)
}

fn extract_source_info(
	source_object: &Object,
) -> Result<(&ObjectVersion, &ObjectVersionData, &ObjectVersionMeta), Error> {
	let source_version = source_object
		.versions()
		.iter()
		.rev()
		.find(|v| v.is_complete())
		.ok_or(Error::NoSuchKey)?;

	let source_version_data = match &source_version.state {
		ObjectVersionState::Complete(x) => x,
		_ => unreachable!(),
	};

	let source_version_meta = match source_version_data {
		ObjectVersionData::DeleteMarker => {
			return Err(Error::NoSuchKey);
		}
		ObjectVersionData::Inline(meta, _bytes) => meta,
		ObjectVersionData::FirstBlock(meta, _fbh) => meta,
	};

	Ok((source_version, source_version_data, source_version_meta))
}

type BlockStreamItemOk = (Bytes, Option<Hash>);
type BlockStreamItem = Result<BlockStreamItemOk, garage_util::error::Error>;

struct Defragmenter<S: Stream<Item = BlockStreamItem>> {
	block_size: usize,
	block_stream: Pin<Box<stream::Peekable<S>>>,
	buffer: BytesBuf,
	hash: Option<Hash>,
}

impl<S: Stream<Item = BlockStreamItem>> Defragmenter<S> {
	fn new(block_size: usize, block_stream: Pin<Box<stream::Peekable<S>>>) -> Self {
		Self {
			block_size,
			block_stream,
			buffer: BytesBuf::new(),
			hash: None,
		}
	}

	async fn next(&mut self) -> BlockStreamItem {
		// Fill buffer while we can
		while let Some(res) = self.block_stream.as_mut().peek().await {
			let (peeked_next_block, _) = match res {
				Ok(t) => t,
				Err(_) => {
					self.block_stream.next().await.unwrap()?;
					unreachable!()
				}
			};

			if self.buffer.is_empty() {
				let (next_block, next_block_hash) = self.block_stream.next().await.unwrap()?;
				self.buffer.extend(next_block);
				self.hash = next_block_hash;
			} else if self.buffer.len() + peeked_next_block.len() > self.block_size {
				break;
			} else {
				let (next_block, _) = self.block_stream.next().await.unwrap()?;
				self.buffer.extend(next_block);
				self.hash = None;
			}
		}

		Ok((self.buffer.take_all(), self.hash.take()))
	}
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CopyObjectResult {
	#[serde(rename = "LastModified")]
	pub last_modified: s3_xml::Value,
	#[serde(rename = "ETag")]
	pub etag: s3_xml::Value,
	#[serde(rename = "ChecksumCRC32", skip_serializing_if = "Option::is_none")]
	pub checksum_crc32: Option<s3_xml::Value>,
	#[serde(rename = "ChecksumCRC32C", skip_serializing_if = "Option::is_none")]
	pub checksum_crc32c: Option<s3_xml::Value>,
	#[serde(rename = "ChecksumCRC64NVME", skip_serializing_if = "Option::is_none")]
	pub checksum_crc64nvme: Option<s3_xml::Value>,
	#[serde(rename = "ChecksumSHA1", skip_serializing_if = "Option::is_none")]
	pub checksum_sha1: Option<s3_xml::Value>,
	#[serde(rename = "ChecksumSHA256", skip_serializing_if = "Option::is_none")]
	pub checksum_sha256: Option<s3_xml::Value>,
	#[serde(rename = "ChecksumBLAKE3", skip_serializing_if = "Option::is_none")]
	pub checksum_blake3: Option<s3_xml::Value>,
	#[serde(rename = "ChecksumType", skip_serializing_if = "Option::is_none")]
	pub checksum_type: Option<s3_xml::Value>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CopyPartResult {
	#[serde(rename = "@xmlns", serialize_with = "xmlns_tag")]
	pub xmlns: (),
	#[serde(rename = "LastModified")]
	pub last_modified: s3_xml::Value,
	#[serde(rename = "ETag")]
	pub etag: s3_xml::Value,
}

async fn insert_version_and_refs(garage: &Arc<Garage>, version: &Version) -> Result<(), Error> {
	let (block_refs, ec_refs) = garage_model::s3::ec_block_ref_table::split_refs(
		version.uuid,
		version.blocks.items().iter().map(|b| &b.1),
		false,
	);
	// The version first, so that references never point to a missing one
	garage.version_table.insert(version).await?;
	garage.block_ref_table.insert_many(&block_refs[..]).await?;
	if !ec_refs.is_empty() {
		garage.ec_block_ref_table.insert_many(&ec_refs[..]).await?;
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::xml::to_xml_with_header;

	#[test]
	fn copy_object_result() -> Result<(), Error> {
		let copy_result = CopyObjectResult {
			last_modified: s3_xml::Value(msec_to_rfc3339(0)),
			etag: s3_xml::Value("\"9b2cf535f27731c974343645a3985328\"".to_string()),
			checksum_crc32: None,
			checksum_crc32c: None,
			checksum_crc64nvme: None,
			checksum_sha1: None,
			checksum_sha256: None,
			checksum_blake3: None,
			checksum_type: None,
		};
		assert_eq!(
			to_xml_with_header(&copy_result)?,
			"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<CopyObjectResult>\
    <LastModified>1970-01-01T00:00:00.000Z</LastModified>\
    <ETag>&quot;9b2cf535f27731c974343645a3985328&quot;</ETag>\
</CopyObjectResult>\
			"
		);

		// With a checksum, the corresponding Checksum* and ChecksumType
		// elements are included in the XML output
		let copy_result = CopyObjectResult {
			checksum_sha256: Some(s3_xml::Value(BASE64_STANDARD.encode([0x42; 32]))),
			checksum_type: Some(s3_xml::Value(FULL_OBJECT.into())),
			..copy_result
		};
		assert_eq!(
			to_xml_with_header(&copy_result)?,
			"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<CopyObjectResult>\
    <LastModified>1970-01-01T00:00:00.000Z</LastModified>\
    <ETag>&quot;9b2cf535f27731c974343645a3985328&quot;</ETag>\
    <ChecksumSHA256>QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=</ChecksumSHA256>\
    <ChecksumType>FULL_OBJECT</ChecksumType>\
</CopyObjectResult>\
			"
		);
		Ok(())
	}

	#[test]
	fn serialize_copy_part_result() -> Result<(), Error> {
		let expected_retval = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<CopyPartResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
	<LastModified>2011-04-11T20:34:56.000Z</LastModified>\
	<ETag>&quot;9b2cf535f27731c974343645a3985328&quot;</ETag>\
</CopyPartResult>";
		let v = CopyPartResult {
			xmlns: (),
			last_modified: s3_xml::Value("2011-04-11T20:34:56.000Z".into()),
			etag: s3_xml::Value("\"9b2cf535f27731c974343645a3985328\"".into()),
		};

		assert_eq!(to_xml_with_header(&v)?, expected_retval);

		Ok(())
	}
}
