//! Conditional writes (`If-Match` / `If-None-Match` on the destination key).
//!
//! Garage has no consensus: `object_table` is a quorum-replicated CRDT ordered by
//! `(timestamp, uuid)`. A precondition can only be made atomic with the write
//! that depends on it when a single process serves all writes, i.e. a layout
//! with one storage node and `replication_factor = 1`, where the check and the
//! insert are serialized by an in-process lock. In any other layout two nodes
//! can both accept a conditional write, so such writes are refused unless the
//! operator sets `[s3_api] allow_non_atomic_conditional_writes = true`.
//!
//! Unconditional writes do not take the lock: they keep last-writer-wins
//! ordering by the time at which they started.

use std::sync::Arc;

use tokio::sync::{Mutex, MutexGuard};

use garage_api_common::common_error::{CommonError, CommonErrorDerivative};
use garage_api_common::helpers::ReqCtx;
use garage_model::garage::Garage;
use garage_model::s3::object_table::Object;
use garage_util::data::blake2sum;

use crate::error::Error;
use crate::put::{check_put_preconditions, PutOptions};

const STRIPES: usize = 256;
static COMMIT_LOCKS: [Mutex<()>; STRIPES] = [const { Mutex::const_new(()) }; STRIPES];

/// Held from the last precondition check until the write is committed
pub(crate) type CommitGuard = Option<MutexGuard<'static, ()>>;

/// Can this cluster make a precondition atomic with its write?
fn is_atomic(garage: &Garage) -> Result<bool, Error> {
	let layout = garage.system.cluster_layout();
	let single_node = layout
		.versions()?
		.iter()
		.all(|v| v.all_nodes() == [garage.system.id]);
	Ok(usize::from(garage.replication_factor) == 1 && single_node)
}

/// Whether this request may make the conditional write it asks for
pub(crate) fn authorize(ctx: &ReqCtx, options: &PutOptions) -> Result<(), Error> {
	if !options.has_preconditions() {
		return Ok(());
	}
	// Anything but "create if absent" tells the caller something about the
	// content of the current object
	if !options.is_create_only() && !ctx.api_key.allow_read(&ctx.bucket_id) {
		return Err(Error::forbidden(
			"Conditional writes that compare ETags require read permission on the bucket",
		));
	}
	if !ctx.garage.config.s3_api.allow_non_atomic_conditional_writes && !is_atomic(&ctx.garage)? {
		return Err(Error::Common(CommonError::NotImplemented(
			"Conditional writes cannot be made atomic on a replicated or multi-node cluster. \
			 Set allow_non_atomic_conditional_writes in [s3_api] to accept races between nodes."
				.into(),
		)));
	}
	Ok(())
}

/// Lock the key and check the preconditions of a write stamped `timestamp`.
/// The returned guard must be kept until the write is inserted.
pub(crate) async fn lock_and_check(
	ctx: &ReqCtx,
	key: &str,
	options: &PutOptions,
	timestamp: u64,
) -> Result<CommitGuard, Error> {
	if !options.has_preconditions() {
		return Ok(None);
	}
	let scope = format!("{}/{}", ctx.bucket_name, key);
	garage_util::failpoint::hit("cond_before_lock", &scope).await?;

	let mut id = ctx.bucket_id.as_slice().to_vec();
	id.extend_from_slice(key.as_bytes());
	let guard = COMMIT_LOCKS[usize::from(blake2sum(&id).as_slice()[0]) % STRIPES]
		.lock()
		.await;

	let object = ctx
		.garage
		.object_table
		.get(&ctx.bucket_id, &key.to_string())
		.await?;
	check_put_preconditions(options, object.as_ref())?;
	// A write stamped later than ours was accepted while we were receiving
	// data: ours would be acknowledged and then be invisible
	let superseded = object.as_ref().is_some_and(|o| {
		o.versions()
			.iter()
			.any(|v| v.is_complete() && v.timestamp >= timestamp)
	});
	if superseded {
		return Err(Error::ConditionalRequestConflict);
	}
	garage_util::failpoint::hit("cond_before_commit", &scope).await?;
	Ok(Some(guard))
}

/// Insert the final state of an object, keeping the lock until that is done
/// even if the request is canceled.
pub(crate) async fn insert_committed(
	garage: &Arc<Garage>,
	object: Object,
	guard: CommitGuard,
) -> Result<(), Error> {
	let garage = garage.clone();
	tokio::spawn(async move {
		let result = garage.object_table.insert(&object).await;
		drop(guard);
		result
	})
	.await
	.map_err(|e| garage_util::error::Error::Message(format!("Commit task failed: {}", e)))??;
	Ok(())
}

/// Check the destination preconditions of a request that uploads nothing
/// before spending work on it
pub(crate) async fn check_early(
	ctx: &ReqCtx,
	key: &str,
	options: &PutOptions,
) -> Result<(), Error> {
	authorize(ctx, options)?;
	if options.has_preconditions() {
		let object = ctx
			.garage
			.object_table
			.get(&ctx.bucket_id, &key.to_string())
			.await?;
		check_put_preconditions(options, object.as_ref())?;
	}
	Ok(())
}
