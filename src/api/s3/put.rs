use std::collections::HashMap;
use std::collections::HashSet;
use std::convert::TryFrom;
use std::sync::Arc;

use futures::prelude::*;
use futures::stream::FuturesOrdered;
use futures::try_join;

use tokio::sync::mpsc;

use hyper::body::Bytes;
use hyper::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_LENGTH, IF_MATCH, IF_NONE_MATCH};
use hyper::{Request, Response};

use opentelemetry::{
	trace::{FutureExt as OtelFutureExt, TraceContextExt, Tracer},
	Context,
};

use garage_rpc::rpc_helper::OrderTag;
use garage_table::*;
use garage_util::data::*;
use garage_util::error::Error as GarageError;
use garage_util::time::*;

use garage_block::ec::Scheme;
use garage_block::manager::INLINE_THRESHOLD;
use garage_model::bucket_table::{BucketParams, StoragePolicy};
use garage_model::garage::Garage;
use garage_model::index_counter::CountedItem;
use garage_model::s3::block_ref_table::*;
use garage_model::s3::ec_block_ref_table::EcBlockRef;
use garage_model::s3::object_table::*;
use garage_model::s3::version_table::*;

use garage_api_common::helpers::*;
use garage_api_common::signature::body::StreamingChecksumReceiver;
use garage_api_common::signature::checksum::*;

use crate::api_server::{ReqBody, ResBody};
pub(crate) use crate::chunker::StreamChunker;
use crate::encryption::{EncryptionParams, OekDerivationInfo};
use crate::error::*;
use crate::website::X_AMZ_WEBSITE_REDIRECT_LOCATION;

pub(crate) struct SaveStreamResult {
	pub(crate) version_uuid: Uuid,
	pub(crate) version_timestamp: u64,
	/// Etag WITHOUT THE QUOTES (just the hex value)
	pub(crate) etag: String,
	/// All verified/computed checksums persisted for this object
	pub(crate) checksums: Vec<ChecksumValue>,
}

pub(crate) enum ChecksumMode {
	Verify(ExpectedChecksums),
	VerifyFrom {
		checksummer: StreamingChecksumReceiver,
		trailer_algo: Option<ChecksumAlgorithm>,
	},
	Calculate(Option<ChecksumAlgorithm>),
}

#[derive(Default)]
pub(crate) struct PutOptions {
	pub(crate) if_match: Option<Vec<String>>,
	pub(crate) if_none_match: Option<Vec<String>>,
	pub(crate) content_length: Option<u64>,
	pub(crate) provided_checksums: Vec<ChecksumValue>,
}

impl PutOptions {
	/// The destination preconditions of a request
	pub(crate) fn parse(headers: &HeaderMap<HeaderValue>) -> Result<Self, Error> {
		Ok(Self {
			if_match: parse_etag_header(headers, &IF_MATCH)?,
			if_none_match: parse_etag_header(headers, &IF_NONE_MATCH)?,
			..Default::default()
		})
	}

	pub(crate) fn has_preconditions(&self) -> bool {
		self.if_match.is_some() || self.if_none_match.is_some()
	}

	/// `If-None-Match: *` alone: only asks whether the key exists
	pub(crate) fn is_create_only(&self) -> bool {
		self.if_match.is_none()
			&& matches!(&self.if_none_match, Some(tags) if tags.len() == 1 && tags[0] == "*")
	}
}

pub async fn handle_put(
	ctx: ReqCtx,
	req: Request<ReqBody>,
	key: &String,
) -> Result<Response<ResBody>, Error> {
	if crate::hash_index::has_link_headers(req.headers()) {
		return crate::hash_index::handle_link_by_hash(ctx, req, key).await;
	}
	if let Some(val) = req.headers().get("x-amz-extent-manifest") {
		let val_str = val.to_str()?;
		if val_str.eq_ignore_ascii_case("true") {
			return crate::extents::handle_put_extent_manifest(ctx, req, key).await;
		} else if !val_str.eq_ignore_ascii_case("false") {
			return Err(Error::bad_request(
				"Invalid x-amz-extent-manifest header: expected 'true' or 'false'",
			));
		}
	}

	// Generate version uuid now, because it is necessary to compute SSE-C
	// encryption parameters
	let version_uuid = gen_uuid();

	// Retrieve interesting headers from request
	let headers = extract_metadata_headers(req.headers())?;
	debug!("Object headers: {:?}", headers);

	let conditions = PutOptions::parse(req.headers())?;
	crate::conditional::authorize(&ctx, &conditions)?;
	let content_length = req
		.headers()
		.get(CONTENT_LENGTH)
		.and_then(|v| v.to_str().ok())
		.and_then(|s| s.parse::<u64>().ok());

	let provided_checksums = request_checksum_values(req.headers())?;
	let put_options = PutOptions {
		content_length,
		provided_checksums: provided_checksums.clone(),
		..conditions
	};
	let trailer_checksum_algorithm = request_trailer_checksum_algorithm(req.headers())?;
	let mut compute_algos = ctx.bucket_params.default_checksum_algos().to_vec();
	crate::hash_index::merge_hash_index_algos(
		&mut compute_algos,
		ctx.bucket_params.hash_index_algos(),
	);
	if let Some(algo) = trailer_checksum_algorithm {
		if !compute_algos.contains(&algo) {
			compute_algos.push(algo);
		}
	}

	let expected_checksums = ExpectedChecksums {
		md5: match req.headers().get("content-md5") {
			Some(x) => Some(x.to_str()?.to_string()),
			None => None,
		},
		sha256: None,
		extra: provided_checksums.first().copied(),
		extras: provided_checksums.clone(),
		compute_algos,
	};

	let mut meta = ObjectVersionMetaInner {
		headers,
		checksum: expected_checksums.extra,
		checksum_type: expected_checksums.extra.map(|_| ChecksumType::FullObject),
		extra_checksums: vec![],
		content_digests: vec![],
	};
	meta.merge_checksums(provided_checksums);

	// Determine whether object should be encrypted, and if so the key
	let encryption = EncryptionParams::new_from_headers(
		&ctx.garage,
		req.headers(),
		OekDerivationInfo {
			bucket_id: ctx.bucket_id,
			version_id: version_uuid,
			object_key: key,
		},
	)?;

	// The request body is a special ReqBody object (see garage_api_common::signature::body)
	// which supports calculating checksums while streaming the data.
	// Before we start streaming, we configure it to calculate all the checksums we need.
	let mut req_body = req.into_body();
	req_body.add_expected_checksums(expected_checksums.clone());
	if !encryption.is_encrypted() {
		// For non-encrypted objects, we need to compute the md5sum in all cases
		// (even if content-md5 is not set), because it is used as the object etag
		req_body.add_md5();
	}

	let (stream, checksummer) = req_body.streaming_with_checksums();
	let stream = stream.map_err(Error::from);

	let res = save_stream_with_options(
		&ctx,
		version_uuid,
		meta,
		encryption,
		stream,
		key,
		ChecksumMode::VerifyFrom {
			checksummer,
			trailer_algo: trailer_checksum_algorithm,
		},
		put_options,
	)
	.await?;

	let mut resp = Response::builder()
		.header("x-amz-version-id", hex::encode(res.version_uuid))
		.header("ETag", format!("\"{}\"", res.etag));
	encryption.add_response_headers(&mut resp);
	// For single-part PutObject uploads, the checksum type is always FULL_OBJECT
	let resp = add_multi_checksum_response_headers(
		&res.checksums,
		Some(ChecksumType::FullObject),
		None,
		resp,
	)?;
	Ok(resp.body(empty_body())?)
}

/// `save_stream_with_options` for a caller that has no write conditions
#[allow(dead_code)]
pub(crate) async fn save_stream<S: Stream<Item = Result<Bytes, Error>> + Unpin>(
	ctx: &ReqCtx,
	version_uuid: Uuid,
	meta: ObjectVersionMetaInner,
	encryption: EncryptionParams,
	body: S,
	key: &String,
	checksum_mode: ChecksumMode,
) -> Result<SaveStreamResult, Error> {
	save_stream_with_options(
		ctx,
		version_uuid,
		meta,
		encryption,
		body,
		key,
		checksum_mode,
		PutOptions::default(),
	)
	.await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn save_stream_with_options<S: Stream<Item = Result<Bytes, Error>> + Unpin>(
	ctx: &ReqCtx,
	version_uuid: Uuid,
	mut meta: ObjectVersionMetaInner,
	encryption: EncryptionParams,
	body: S,
	key: &String,
	checksum_mode: ChecksumMode,
	options: PutOptions,
) -> Result<SaveStreamResult, Error> {
	let ReqCtx {
		garage, bucket_id, ..
	} = ctx;

	let mut chunker = StreamChunker::with_mode(
		body,
		garage.config.block_size,
		&ctx.bucket_params.chunking_mode(),
	);
	let (first_block_opt, existing_object) = if options.has_preconditions() {
		let existing_object = garage.object_table.get(bucket_id, key).await?;
		check_put_preconditions(&options, existing_object.as_ref())?;
		let first_block_opt = chunker.next().await?;
		(first_block_opt, existing_object)
	} else {
		try_join!(
			chunker.next(),
			garage.object_table.get(bucket_id, key).map_err(Error::from),
		)?
	};

	let first_block = first_block_opt.unwrap_or_default();

	let failpoint_scope = format!("{}/{}", ctx.bucket_name, key);

	// Overwrite with identical content, in a bucket that opted in: the blocks
	// of the current version need not be sent again. Everything else is a
	// normal write: new version, new metadata and new modification time.
	let mut dedup_blocks = HashSet::new();
	if *ctx.bucket_params.cas_dedup_overwrite.get()
		&& matches!(checksum_mode, ChecksumMode::VerifyFrom { .. })
	{
		if let Some((existing_ver, _, _)) =
			can_cas_short_circuit(&options, &encryption, existing_object.as_ref())
		{
			garage_util::failpoint::hit("cas_after_source_read", &failpoint_scope).await?;
			if let Some(existing) = garage
				.version_table
				.get(&existing_ver.uuid, &EmptyKey)
				.await?
			{
				dedup_blocks.extend(existing.blocks.items().iter().map(|(_, b)| b.hash));
			}
		}
	}

	// Generate identity of new version
	let version_timestamp = next_timestamp(existing_object.as_ref());

	// Algorithms the bucket wants computed, whatever the way the data gets in
	let mut bucket_algos = ctx.bucket_params.default_checksum_algos().to_vec();
	crate::hash_index::merge_hash_index_algos(
		&mut bucket_algos,
		ctx.bucket_params.hash_index_algos(),
	);

	let mut checksummer = match &checksum_mode {
		ChecksumMode::Verify(expected) => {
			Checksummer::init(expected, !encryption.is_encrypted()).add_algorithms(&bucket_algos)
		}
		ChecksumMode::Calculate(algo) => {
			Checksummer::init(&Default::default(), !encryption.is_encrypted())
				.add_algorithm(*algo)
				.add_algorithms(&bucket_algos)
		}
		ChecksumMode::VerifyFrom { .. } => {
			// Checksums are calculated by the garage_api_common::signature module
			// so here we can just have an empty checksummer that does nothing
			Checksummer::new()
		}
	};

	// If body is small enough, store it directly in the object table
	// as "inline data". We can then return immediately.
	if first_block.len() < INLINE_THRESHOLD && chunker.is_finished() {
		checksummer.update(&first_block);
		let mut checksums = checksummer.finalize();

		match checksum_mode {
			ChecksumMode::Verify(expected) => {
				checksums.verify(&expected)?;
				persist_verified_checksums(&mut meta, &checksums, None, &bucket_algos)?;
			}
			ChecksumMode::Calculate(algo) => {
				meta.checksum = checksums.extract(algo)?;
				persist_verified_checksums(&mut meta, &checksums, None, &bucket_algos)?;
			}
			ChecksumMode::VerifyFrom {
				checksummer,
				trailer_algo,
			} => {
				drop(chunker);
				checksums = checksummer
					.await
					.ok_or_internal_error("checksum calculation")??;
				persist_verified_checksums(&mut meta, &checksums, trailer_algo, &bucket_algos)?;
			}
		}

		let size = first_block.len() as u64;
		check_quotas(ctx, size, existing_object.as_ref()).await?;

		let etag = encryption.etag_from_md5(&checksums.md5);
		let inline_data = encryption.encrypt_blob(&first_block)?.to_vec();
		let persisted_checksums = meta.all_checksums();
		let object_meta = ObjectVersionMeta {
			encryption: ObjectVersionEncryption::Plaintext {
				inner: meta.clone(),
			},
			size,
			etag: etag.clone(),
		};
		let content_digests = object_meta.content_digests();

		let object_version = ObjectVersion {
			uuid: version_uuid,
			timestamp: version_timestamp,
			state: ObjectVersionState::Complete(ObjectVersionData::Inline(
				ObjectVersionMeta {
					encryption: encryption.encrypt_meta(meta)?,
					size,
					etag: etag.clone(),
				},
				inline_data,
			)),
		};

		let object = Object::new(*bucket_id, key.into(), vec![object_version]);
		let guard =
			crate::conditional::lock_and_check(ctx, key, &options, version_timestamp).await?;
		crate::conditional::insert_committed(garage, object, guard).await?;

		if let Some(existing) = existing_object.as_ref() {
			crate::hash_index::tombstone_object_versions(ctx, existing).await;
		}
		crate::hash_index::index_version(
			ctx,
			key,
			version_uuid,
			size,
			!encryption.is_encrypted(),
			&content_digests,
		)
		.await;

		return Ok(SaveStreamResult {
			version_uuid,
			version_timestamp,
			etag,
			checksums: persisted_checksums,
		});
	}

	// The following consists in many steps that can each fail.
	// Keep track that some cleanup will be needed if things fail
	// before everything is finished (cleanup is done using the Drop trait).
	let mut interrupted_cleanup = InterruptedCleanup(Some(InterruptedCleanupInner {
		garage: garage.clone(),
		bucket_id: *bucket_id,
		key: key.into(),
		version_uuid,
		version_timestamp,
	}));

	// Write version identifier in object table so that we have a trace
	// that we are uploading something
	let mut object_version = ObjectVersion {
		uuid: version_uuid,
		timestamp: version_timestamp,
		state: ObjectVersionState::Uploading {
			encryption: encryption.encrypt_meta(meta.clone())?,
			checksum_algorithm: None, // don't care; overwritten later
			multipart: false,
		},
	};
	let object = Object::new(*bucket_id, key.into(), vec![object_version.clone()]);
	garage.object_table.insert(&object).await?;

	// Initialize corresponding entry in version table
	// Write this entry now, even with empty block list,
	// to prevent block_ref entries from being deleted (they can be deleted
	// if the reference a version that isn't found in the version table)
	let version = Version::new(
		version_uuid,
		VersionBacklink::Object {
			bucket_id: *bucket_id,
			key: key.into(),
		},
		false,
	);
	garage.version_table.insert(&version).await?;

	// Transfer data
	let (total_size, mut checksums, first_block_hash) = read_and_put_blocks(
		ctx,
		&version,
		encryption,
		1,
		first_block,
		chunker,
		checksummer,
		&dedup_blocks,
	)
	.await?;

	// Verify checksums are ok / add calculated checksum to metadata
	match checksum_mode {
		ChecksumMode::Verify(expected) => {
			checksums.verify(&expected)?;
			persist_verified_checksums(&mut meta, &checksums, None, &bucket_algos)?;
		}
		ChecksumMode::Calculate(algo) => {
			meta.checksum = checksums.extract(algo)?;
			persist_verified_checksums(&mut meta, &checksums, None, &bucket_algos)?;
		}
		ChecksumMode::VerifyFrom {
			checksummer,
			trailer_algo,
		} => {
			checksums = checksummer
				.await
				.ok_or_internal_error("checksum calculation")??;
			persist_verified_checksums(&mut meta, &checksums, trailer_algo, &bucket_algos)?;
		}
	}

	// Verify quotas are respsected
	check_quotas(ctx, total_size, existing_object.as_ref()).await?;

	// Prepare final object state, marked as Complete, to be saved
	let etag = encryption.etag_from_md5(&checksums.md5);
	let persisted_checksums = meta.all_checksums();
	let content_digests = ObjectVersionMeta {
		encryption: ObjectVersionEncryption::Plaintext {
			inner: meta.clone(),
		},
		size: total_size,
		etag: etag.clone(),
	}
	.content_digests();

	object_version.state = ObjectVersionState::Complete(ObjectVersionData::FirstBlock(
		ObjectVersionMeta {
			encryption: encryption.encrypt_meta(meta)?,
			size: total_size,
			etag: etag.clone(),
		},
		first_block_hash,
	));
	let object = Object::new(*bucket_id, key.into(), vec![object_version]);

	// Check preconditions again, now that all the data is in: the lock is held
	// until the object is inserted (see the `conditional` module for what this
	// guarantees). On failure the drop guard aborts our version.
	let guard = crate::conditional::lock_and_check(ctx, key, &options, version_timestamp).await?;

	// Make sure the finalized version will be saved asynchronously even if the
	// (synchronous) call to `.insert()` below is canceled
	garage
		.db
		.transaction(|tx| garage.object_table.queue_insert(tx, &object))
		.map_err(GarageError::from)?;

	// From now on, we are sure that the finalized object will be saved,
	// so disarm the drop guard
	interrupted_cleanup.cancel();

	// Do a synchronous insert of the finalized object to ensure that the
	// object is readable immediately once we return OK to the client
	crate::conditional::insert_committed(garage, object, guard).await?;

	if let Some(existing) = existing_object.as_ref() {
		crate::hash_index::tombstone_object_versions(ctx, existing).await;
	}
	crate::hash_index::index_version(
		ctx,
		key,
		version_uuid,
		total_size,
		!encryption.is_encrypted(),
		&content_digests,
	)
	.await;

	Ok(SaveStreamResult {
		version_uuid,
		version_timestamp,
		etag,
		checksums: persisted_checksums,
	})
}

pub(crate) fn persist_verified_checksums(
	meta: &mut ObjectVersionMetaInner,
	checksums: &Checksums,
	trailer_algo: Option<ChecksumAlgorithm>,
	default_algos: &[ChecksumAlgorithm],
) -> Result<(), Error> {
	let mut persist_algos: Vec<ChecksumAlgorithm> = meta
		.all_checksums()
		.into_iter()
		.map(|c| c.algorithm())
		.collect();
	if let Some(algo) = trailer_algo {
		if !persist_algos.contains(&algo) {
			persist_algos.push(algo);
		}
	}
	for &algo in default_algos {
		if !persist_algos.contains(&algo) {
			persist_algos.push(algo);
		}
	}
	let computed = checksums.extract_many(&persist_algos)?;
	meta.merge_checksums(computed);
	if !meta.all_checksums().is_empty() && meta.checksum_type.is_none() {
		meta.checksum_type = Some(ChecksumType::FullObject);
	}
	Ok(())
}

/// Bytes added by writing `size` bytes over `prev_size` bytes. Saturates, so
/// that an absurd size can never look like a small or negative one.
fn quota_size_diff(size: u64, prev_size: i64) -> i64 {
	i64::try_from(size)
		.unwrap_or(i64::MAX)
		.saturating_sub(prev_size)
}

/// Check that inserting this object with this size doesn't exceed bucket quotas
pub(crate) async fn check_quotas(
	ctx: &ReqCtx,
	size: u64,
	prev_object: Option<&Object>,
) -> Result<(), Error> {
	QuotaBudget::load(ctx).await?.check(size, prev_object)
}

/// Bucket quotas and usage, as read once, plus what the current request added
pub(crate) struct QuotaBudget {
	max_objects: Option<u64>,
	max_size: Option<u64>,
	objects: i64,
	size: i64,
}

impl QuotaBudget {
	pub(crate) async fn load(ctx: &ReqCtx) -> Result<Self, Error> {
		let ReqCtx {
			garage,
			bucket_id,
			bucket_params,
			..
		} = ctx;

		let quotas = bucket_params.quotas.get();
		let mut ret = Self {
			max_objects: quotas.max_objects,
			max_size: quotas.max_size,
			objects: 0,
			size: 0,
		};
		if ret.max_objects.is_none() && ret.max_size.is_none() {
			return Ok(ret);
		}

		let counters = garage
			.object_counter_table
			.table
			.get(bucket_id, &EmptyKey)
			.await?;

		let counters = counters
			.map(|x| x.filtered_values(&garage.system.cluster_layout()))
			.unwrap_or_default();

		ret.objects = counters.get(OBJECTS).cloned().unwrap_or_default();
		ret.size = counters.get(BYTES).cloned().unwrap_or_default();
		Ok(ret)
	}

	/// How much writing `size` bytes over `prev_object` adds: (objects, bytes)
	fn diff(size: u64, prev_object: Option<&Object>) -> (i64, i64) {
		let (prev_cnt_obj, prev_cnt_size) = match prev_object {
			Some(o) => {
				let prev_cnt = o.counts().into_iter().collect::<HashMap<_, _>>();
				(
					prev_cnt.get(OBJECTS).cloned().unwrap_or_default(),
					prev_cnt.get(BYTES).cloned().unwrap_or_default(),
				)
			}
			None => (0, 0),
		};
		(1 - prev_cnt_obj, quota_size_diff(size, prev_cnt_size))
	}

	pub(crate) fn check(&self, size: u64, prev_object: Option<&Object>) -> Result<(), Error> {
		let (cnt_obj_diff, cnt_size_diff) = Self::diff(size, prev_object);

		if let Some(mo) = self.max_objects {
			if cnt_obj_diff > 0 && self.objects + cnt_obj_diff > mo as i64 {
				return Err(Error::forbidden(format!(
					"Object quota is reached, maximum objects for this bucket: {}",
					mo
				)));
			}
		}

		if let Some(ms) = self.max_size {
			if cnt_size_diff > 0
				&& self.size.saturating_add(cnt_size_diff) > i64::try_from(ms).unwrap_or(i64::MAX)
			{
				return Err(Error::forbidden(format!(
					"Bucket size quota is reached, maximum total size of objects for this bucket: {}. The bucket is already {} bytes, and this object would add {} bytes.",
					ms, self.size, cnt_size_diff
				)));
			}
		}

		Ok(())
	}

	/// Account for a write made by this request
	pub(crate) fn reserve(&mut self, size: u64, prev_object: Option<&Object>) {
		let (objects, size) = Self::diff(size, prev_object);
		self.objects += objects;
		self.size = self.size.saturating_add(size);
	}
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn read_and_put_blocks<S: Stream<Item = Result<Bytes, Error>> + Unpin>(
	ctx: &ReqCtx,
	version: &Version,
	encryption: EncryptionParams,
	part_number: u64,
	first_block: Bytes,
	mut chunker: StreamChunker<S>,
	checksummer: Checksummer,
	dedup_blocks: &HashSet<Hash>,
) -> Result<(u64, Checksums, Hash), Error> {
	let tracer = opentelemetry::global::tracer("garage");

	let (block_tx, mut block_rx) = mpsc::channel::<Result<Bytes, Error>>(2);
	let read_blocks = async {
		block_tx.send(Ok(first_block)).await?;
		loop {
			let res = chunker
				.next()
				.with_context(Context::current_with_span(
					tracer.start("Read block from client"),
				))
				.await;
			match res {
				Ok(Some(block)) => block_tx.send(Ok(block)).await?,
				Ok(None) => break,
				Err(e) => {
					block_tx.send(Err(e)).await?;
					break;
				}
			}
		}
		drop(block_tx);
		Ok::<_, mpsc::error::SendError<_>>(())
	};

	let (block_tx2, mut block_rx2) = mpsc::channel::<Result<Bytes, Error>>(1);
	let hash_stream = async {
		let mut checksummer = checksummer;
		while let Some(next) = block_rx.recv().await {
			match next {
				Ok(block) => {
					block_tx2.send(Ok(block.clone())).await?;
					checksummer = tokio::task::spawn_blocking(move || {
						checksummer.update(&block);
						checksummer
					})
					.with_context(Context::current_with_span(
						tracer.start("Hash block (md5, sha256)"),
					))
					.await
					.unwrap();
				}
				Err(e) => {
					block_tx2.send(Err(e)).await?;
					break;
				}
			}
		}
		drop(block_tx2);
		Ok::<_, mpsc::error::SendError<_>>(checksummer)
	};

	let (block_tx3, mut block_rx3) = mpsc::channel::<Result<(Bytes, u64, Hash), Error>>(1);
	let encrypt_hash_blocks = async {
		let mut first_block_hash = None;
		while let Some(next) = block_rx2.recv().await {
			match next {
				Ok(block) => {
					let unencrypted_len = block.len() as u64;
					let res = tokio::task::spawn_blocking(move || {
						let block = encryption.encrypt_block(block)?;
						let hash = blake2sum(&block);
						Ok((block, hash))
					})
					.with_context(Context::current_with_span(
						tracer.start("Encrypt and hash (blake2) block"),
					))
					.await
					.unwrap();
					match res {
						Ok((block, hash)) => {
							if first_block_hash.is_none() {
								first_block_hash = Some(hash);
							}
							block_tx3.send(Ok((block, unencrypted_len, hash))).await?;
						}
						Err(e) => {
							block_tx3.send(Err(e)).await?;
							break;
						}
					}
				}
				Err(e) => {
					block_tx3.send(Err(e)).await?;
					break;
				}
			}
		}
		drop(block_tx3);
		Ok::<_, mpsc::error::SendError<_>>(first_block_hash.unwrap())
	};

	let put_blocks = async {
		// Structure for handling several concurrent writes to storage nodes
		let order_stream = OrderTag::stream();
		let mut write_futs = FuturesOrdered::new();
		let mut written_bytes = 0u64;
		loop {
			// Simultaneously write blocks to storage nodes & await for next block to be written
			let currently_running = write_futs.len();
			let write_futs_next = async {
				if write_futs.is_empty() {
					futures::future::pending().await
				} else {
					write_futs.next().await.unwrap()
				}
			};
			let recv_next = async {
				// If more than a maximum number of writes are in progress, don't add more for now
				if currently_running >= ctx.garage.config.block_max_concurrent_writes_per_request {
					futures::future::pending().await
				} else {
					block_rx3.recv().await
				}
			};
			let (block, unencrypted_len, hash) = tokio::select! {
				result = write_futs_next => {
					result?;
					continue;
				},
				recv = recv_next => match recv {
					Some(next) => next?,
					None => break,
				},
			};

			// For next block to be written: count its size and spawn future to write it
			write_futs.push_back(put_block_and_meta(
				ctx,
				version,
				part_number,
				written_bytes,
				hash,
				block,
				unencrypted_len,
				encryption.is_encrypted(),
				order_stream.order(written_bytes),
				dedup_blocks.contains(&hash),
			));
			written_bytes += unencrypted_len;
		}
		while let Some(res) = write_futs.next().await {
			res?;
		}
		Ok::<_, Error>(written_bytes)
	};

	let (_, stream_hash_result, block_hash_result, final_result) =
		futures::join!(read_blocks, hash_stream, encrypt_hash_blocks, put_blocks);

	let total_size = final_result?;
	// unwrap here is ok, because if hasher failed, it is because something failed
	// later in the pipeline which already caused a return at the ? on previous line
	let first_block_hash = block_hash_result.unwrap();
	let checksums = stream_hash_result.unwrap().finalize();

	Ok((total_size, checksums, first_block_hash))
}

/// The erasure coding scheme in which a new block of `size` bytes is stored in
/// this bucket, if its policy asks for one and the block is big enough
/// (smaller blocks stay replicated)
pub(crate) fn erasure_scheme_for(
	params: &BucketParams,
	size: u64,
) -> Result<Option<Scheme>, GarageError> {
	match params.storage_policy() {
		StoragePolicy::ErasureCoded {
			data_shards,
			parity_shards,
			min_block_size,
		} if size >= min_block_size as u64 => Scheme::new(data_shards, parity_shards)
			.map(Some)
			.map_err(|e| GarageError::Message(e.to_string())),
		_ => Ok(None),
	}
}

#[expect(clippy::too_many_arguments)]
async fn put_block_and_meta(
	ctx: &ReqCtx,
	version: &Version,
	part_number: u64,
	offset: u64,
	hash: Hash,
	block: Bytes,
	size: u64,
	is_encrypted: bool,
	order_tag: OrderTag,
	may_be_stored: bool,
) -> Result<(), GarageError> {
	let ReqCtx { garage, .. } = ctx;

	// A bucket which asks for erasure coding stores its blocks of at least
	// `min_block_size` as shards: all `k + m` durable before the write is
	// acknowledged, or the write fails. Smaller blocks stay replicated.
	if let Some(scheme) = erasure_scheme_for(&ctx.bucket_params, size)? {
		let mut version = version.clone();
		version.blocks.put(
			VersionBlockKey {
				part_number,
				offset,
			},
			VersionBlock {
				hash,
				size,
				block_offset: None,
				scheme_id: scheme.id(),
			},
		);
		let ec_ref = EcBlockRef {
			block: hash,
			version: version.uuid,
			scheme_id: scheme.id(),
			deleted: false.into(),
		};
		futures::try_join!(
			async {
				garage
					.block_manager
					.rpc_put_ec_block(
						hash,
						&block,
						scheme,
						is_encrypted,
						ctx.bucket_params.compression_level(),
					)
					.await
					.map(|_| ())
			},
			garage.version_table.insert(&version),
			garage.ec_block_ref_table.insert(&ec_ref),
		)?;
		return Ok(());
	}

	let mut version = version.clone();
	version.blocks.put(
		VersionBlockKey {
			part_number,
			offset,
		},
		VersionBlock {
			hash,
			size,
			block_offset: None,
			scheme_id: 0,
		},
	);

	let block_ref = BlockRef {
		block: hash,
		version: version.uuid,
		deleted: false.into(),
	};

	if may_be_stored {
		// Take our reference first, so that a block confirmed to be there
		// cannot be collected afterwards
		garage.version_table.insert(&version).await?;
		garage.block_ref_table.insert(&block_ref).await?;
		if !garage.block_manager.rpc_all_have_block(hash).await? {
			garage
				.block_manager
				.rpc_put_block(
					hash,
					block,
					is_encrypted,
					ctx.bucket_params.compression_level(),
					Some(order_tag),
				)
				.await?;
		}
		return Ok(());
	}

	futures::try_join!(
		garage.block_manager.rpc_put_block(
			hash,
			block,
			is_encrypted,
			ctx.bucket_params.compression_level(),
			Some(order_tag),
		),
		garage.version_table.insert(&version),
		garage.block_ref_table.insert(&block_ref),
	)?;
	Ok(())
}

/// Marks a version being written as aborted if it is dropped before `cancel`
pub(crate) struct InterruptedCleanup(Option<InterruptedCleanupInner>);
struct InterruptedCleanupInner {
	garage: Arc<Garage>,
	bucket_id: Uuid,
	key: String,
	version_uuid: Uuid,
	version_timestamp: u64,
}

impl InterruptedCleanup {
	pub(crate) fn new(
		garage: &Arc<Garage>,
		bucket_id: Uuid,
		key: &str,
		version_uuid: Uuid,
		version_timestamp: u64,
	) -> Self {
		Self(Some(InterruptedCleanupInner {
			garage: garage.clone(),
			bucket_id,
			key: key.into(),
			version_uuid,
			version_timestamp,
		}))
	}

	pub(crate) fn cancel(&mut self) {
		drop(self.0.take());
	}

	/// Mark the version as aborted now, and report whether that worked
	pub(crate) async fn abort(&mut self) -> Result<(), Error> {
		if let Some(info) = &self.0 {
			info.insert_aborted().await?;
			self.cancel();
		}
		Ok(())
	}
}
impl InterruptedCleanupInner {
	async fn insert_aborted(&self) -> Result<(), GarageError> {
		let object_version = ObjectVersion {
			uuid: self.version_uuid,
			timestamp: self.version_timestamp,
			state: ObjectVersionState::Aborted,
		};
		let object = Object::new(self.bucket_id, self.key.clone(), vec![object_version]);
		self.garage.object_table.insert(&object).await
	}
}
impl Drop for InterruptedCleanup {
	fn drop(&mut self) {
		if let Some(info) = self.0.take() {
			tokio::spawn(async move {
				if let Err(e) = info.insert_aborted().await {
					warn!("Cannot cleanup after aborted PutObject: {}", e);
				}
			});
		}
	}
}

// ============ helpers ============

pub(crate) fn extract_metadata_headers(
	headers: &HeaderMap<HeaderValue>,
) -> Result<HeaderList, Error> {
	let mut ret = Vec::new();

	// Preserve standard headers
	let standard_header = [
		hyper::header::CONTENT_TYPE,
		hyper::header::CACHE_CONTROL,
		hyper::header::CONTENT_DISPOSITION,
		hyper::header::CONTENT_ENCODING,
		hyper::header::CONTENT_LANGUAGE,
		hyper::header::EXPIRES,
	];
	for name in standard_header.iter() {
		if let Some(value) = headers.get(name) {
			ret.push((
				name.to_string(),
				std::str::from_utf8(value.as_bytes())?.to_string(),
			));
		}
	}

	// Preserve x-amz-meta- headers
	for (name, value) in headers.iter() {
		if name.as_str().starts_with("x-amz-meta-") {
			ret.push((
				name.as_str().to_ascii_lowercase(),
				std::str::from_utf8(value.as_bytes())?.to_string(),
			));
		}
		if name == X_AMZ_WEBSITE_REDIRECT_LOCATION {
			let value = std::str::from_utf8(value.as_bytes())?.to_string();
			if !(value.starts_with("/")
				|| value.starts_with("http://")
				|| value.starts_with("https://"))
			{
				return Err(Error::bad_request(format!(
					"Invalid {X_AMZ_WEBSITE_REDIRECT_LOCATION} header",
				)));
			}
			ret.push((X_AMZ_WEBSITE_REDIRECT_LOCATION.to_string(), value));
		}
	}

	Ok(ret)
}

pub(crate) fn next_timestamp(existing_object: Option<&Object>) -> u64 {
	existing_object
		.as_ref()
		.and_then(|obj| obj.versions().iter().map(|v| v.timestamp).max())
		.map(|t| std::cmp::max(t + 1, now_msec()))
		.unwrap_or_else(now_msec)
}

fn parse_etag_header(
	headers: &HeaderMap<HeaderValue>,
	name: &HeaderName,
) -> Result<Option<Vec<String>>, Error> {
	headers
		.get(name)
		.map(|x| x.to_str())
		.transpose()?
		.map(|x| {
			x.split(',')
				.map(|m| m.trim().trim_matches('"').to_string())
				.collect::<Vec<_>>()
		})
		.map(Ok)
		.transpose()
}

fn live_complete_version(object: &Object) -> Option<&ObjectVersion> {
	object
		.versions()
		.iter()
		.rev()
		.find(|v| v.is_complete())
		.filter(|v| v.is_data())
}

fn version_meta(version: &ObjectVersion) -> Option<&ObjectVersionMeta> {
	match &version.state {
		ObjectVersionState::Complete(ObjectVersionData::Inline(meta, _))
		| ObjectVersionState::Complete(ObjectVersionData::FirstBlock(meta, _)) => Some(meta),
		_ => None,
	}
}

pub(crate) fn check_put_preconditions(
	options: &PutOptions,
	existing_object: Option<&Object>,
) -> Result<(), Error> {
	let live_meta = existing_object
		.and_then(live_complete_version)
		.and_then(version_meta);

	if let Some(im) = &options.if_match {
		match live_meta {
			None => return Err(Error::PreconditionFailed),
			Some(meta) => {
				if !im.iter().any(|x| x == "*" || x == &meta.etag) {
					return Err(Error::PreconditionFailed);
				}
			}
		}
	}

	if let Some(inm) = &options.if_none_match {
		if let Some(meta) = live_meta {
			if inm.iter().any(|x| x == "*" || x == &meta.etag) {
				return Err(Error::PreconditionFailed);
			}
		}
	}

	Ok(())
}

fn is_strong_digest(c: &ChecksumValue) -> bool {
	matches!(c, ChecksumValue::Blake3(_) | ChecksumValue::Sha256(_))
}

fn can_cas_short_circuit<'a>(
	options: &PutOptions,
	encryption: &EncryptionParams,
	existing_object: Option<&'a Object>,
) -> Option<(&'a ObjectVersion, &'a ObjectVersionMeta, Vec<ChecksumValue>)> {
	if encryption.is_encrypted() {
		return None;
	}

	let content_length = options.content_length?;
	if !options.provided_checksums.iter().any(is_strong_digest) {
		return None;
	}

	let existing_ver = existing_object.and_then(live_complete_version)?;
	let existing_meta = version_meta(existing_ver)?;
	if existing_meta.size != content_length {
		return None;
	}

	let existing_inner = match &existing_meta.encryption {
		ObjectVersionEncryption::Plaintext { inner } => inner,
		ObjectVersionEncryption::SseC { .. } => return None,
	};

	if !matches!(
		existing_inner.checksum_type,
		None | Some(ChecksumType::FullObject)
	) {
		return None;
	}

	let existing_checksums = existing_inner.all_checksums();
	let has_matching_strong_digest = options
		.provided_checksums
		.iter()
		.filter(|c| is_strong_digest(c))
		.any(|c| existing_checksums.contains(c));
	if !has_matching_strong_digest {
		return None;
	}

	// Ensure no provided checksum conflicts with a stored checksum of the same algorithm.
	for provided in &options.provided_checksums {
		if let Some(stored) = existing_checksums
			.iter()
			.find(|s| s.algorithm() == provided.algorithm())
		{
			if stored != provided {
				return None;
			}
		}
	}

	Some((existing_ver, existing_meta, existing_checksums))
}

#[cfg(test)]
mod tests {
	use super::*;

	fn make_complete_object(
		size: u64,
		etag: &str,
		checksums: Vec<ChecksumValue>,
		checksum_type: Option<ChecksumType>,
	) -> Object {
		let mut inner = ObjectVersionMetaInner {
			headers: vec![],
			checksum: checksums.first().copied(),
			checksum_type,
			extra_checksums: vec![],
			content_digests: vec![],
		};
		inner.merge_checksums(checksums);
		let version = ObjectVersion {
			uuid: gen_uuid(),
			timestamp: 1000,
			state: ObjectVersionState::Complete(ObjectVersionData::Inline(
				ObjectVersionMeta {
					encryption: ObjectVersionEncryption::Plaintext { inner },
					size,
					etag: etag.to_string(),
				},
				vec![],
			)),
		};
		Object::new(gen_uuid(), "k".to_string(), vec![version])
	}

	#[test]
	fn test_preconditions_live_and_tombstone() {
		let obj = make_complete_object(10, "abc", vec![], None);
		let inm_star = PutOptions {
			if_none_match: Some(vec!["*".to_string()]),
			..Default::default()
		};
		assert!(matches!(
			check_put_preconditions(&inm_star, Some(&obj)),
			Err(Error::PreconditionFailed)
		));
		assert!(check_put_preconditions(&inm_star, None).is_ok());

		// DeleteMarker tombstone after complete version -> treated as absent
		let mut deleted_obj = obj.clone();
		deleted_obj
			.add_version(ObjectVersion {
				uuid: gen_uuid(),
				timestamp: 2000,
				state: ObjectVersionState::Complete(ObjectVersionData::DeleteMarker),
			})
			.unwrap();
		assert!(check_put_preconditions(&inm_star, Some(&deleted_obj)).is_ok());

		let im_abc = PutOptions {
			if_match: Some(vec!["abc".to_string()]),
			..Default::default()
		};
		assert!(check_put_preconditions(&im_abc, Some(&obj)).is_ok());
		assert!(matches!(
			check_put_preconditions(&im_abc, Some(&deleted_obj)),
			Err(Error::PreconditionFailed)
		));
	}

	#[test]
	fn test_cas_short_circuit_requires_strong_digest_and_exact_size() {
		let b3 = ChecksumValue::Blake3([7u8; 32]);
		let sha1 = ChecksumValue::Sha1([3u8; 20]);
		let obj = make_complete_object(
			42,
			"deadbeef",
			vec![b3, sha1],
			Some(ChecksumType::FullObject),
		);
		let enc = EncryptionParams::Plaintext;

		// SHA-1 alone never short-circuits
		let opts_sha1 = PutOptions {
			content_length: Some(42),
			provided_checksums: vec![sha1],
			..Default::default()
		};
		assert!(can_cas_short_circuit(&opts_sha1, &enc, Some(&obj)).is_none());

		// Matching BLAKE3 + size short-circuits
		let opts_b3 = PutOptions {
			content_length: Some(42),
			provided_checksums: vec![b3],
			..Default::default()
		};
		assert!(can_cas_short_circuit(&opts_b3, &enc, Some(&obj)).is_some());

		// Wrong size does not short-circuit
		let opts_wrong_size = PutOptions {
			content_length: Some(43),
			provided_checksums: vec![b3],
			..Default::default()
		};
		assert!(can_cas_short_circuit(&opts_wrong_size, &enc, Some(&obj)).is_none());

		// Composite checksum type does not short-circuit
		let composite_obj =
			make_complete_object(42, "deadbeef", vec![b3], Some(ChecksumType::Composite));
		assert!(can_cas_short_circuit(&opts_b3, &enc, Some(&composite_obj)).is_none());
	}
}
