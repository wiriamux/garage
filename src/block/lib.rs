#[macro_use]
extern crate tracing;

pub mod ec;
pub mod ec_coord;
pub mod ec_rpc;
pub mod ec_shards;
pub mod ec_store;
pub mod manager;
pub mod repair;
pub mod resync;
pub mod resync_queue;
#[cfg(feature = "acid-wal")]
pub mod wal;

mod block;
mod layout;
mod metrics;
mod rc;

pub use block::zstd_encode;
pub use rc::{CalculateRefcount, ShardKey, ShardRc};
