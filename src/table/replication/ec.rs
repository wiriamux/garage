use std::sync::Arc;
use std::time::Duration;

use garage_rpc::layout::*;
use garage_rpc::replication_mode::ConsistencyMode;
use garage_util::data::*;
use garage_util::error::Error;

use crate::replication::*;
use garage_rpc::layout::manager::LayoutManager;

/// Replication of the references to erasure coded blocks
/// (`docs/adr/ADR-003-erasure-coding.md`, section 2).
///
/// The references to a block must be held by the nodes which hold its shards,
/// so that each of them can count the references to its own shard. Where
/// `TableShardedReplication` uses the `replication_factor` nodes of the
/// partition, this uses the `k + m` slot nodes of the partition, from the
/// `ec_slots` of the layout.
///
/// Quorums: a write is stored by `k` of the `k + m` nodes and a read asks
/// `m + 1` of them, so that every read meets every write, and that up to `m`
/// nodes can be down for both. The data itself is acknowledged separately,
/// only when all of its shards are durable; the others catch up by the usual
/// table synchronization.
#[derive(Clone)]
pub struct TableEcReplication {
	pub layout_manager: Arc<LayoutManager>,
	pub consistency_mode: ConsistencyMode,
}

/// The slot nodes of `hash` in every version of the layout which has an
/// assignment of slots
pub fn ec_write_sets(layout_versions: &[LayoutVersion], hash: &Hash) -> Vec<Vec<Uuid>> {
	layout_versions
		.iter()
		.filter_map(|v| v.ec_nodes_of(hash))
		.collect()
}

fn shape(version: &LayoutVersion) -> Result<(usize, usize), Error> {
	if !version.has_ec() {
		return Err(Error::Message(
			"this cluster layout has no erasure coding".into(),
		));
	}
	Ok((
		version.ec_data_shards as usize,
		version.ec_parity_shards as usize,
	))
}

impl TableReplication for TableEcReplication {
	const ANTI_ENTROPY_INTERVAL: Duration = Duration::from_secs(10 * 60);

	type WriteSets = WriteLock<Vec<Vec<Uuid>>>;

	fn storage_nodes(&self, hash: &Hash) -> Result<Vec<Uuid>, Error> {
		let mut ret: Vec<Uuid> = ec_write_sets(self.layout_manager.layout().versions()?, hash)
			.into_iter()
			.flatten()
			.collect();
		ret.sort();
		ret.dedup();
		Ok(ret)
	}

	fn read_nodes(&self, hash: &Hash) -> Result<Vec<Uuid>, Error> {
		self.layout_manager
			.layout()
			.read_version()?
			.ec_nodes_of(hash)
			.ok_or_else(|| Error::Message("no erasure coding slots in the layout".into()))
	}

	fn read_quorum(&self) -> Result<usize, Error> {
		let layout = self.layout_manager.layout();
		let (_, m) = shape(layout.read_version()?)?;
		Ok(m + 1)
	}

	fn write_sets(&self, hash: &Hash) -> Result<Self::WriteSets, Error> {
		{
			let layout = self.layout_manager.layout();
			shape(layout.current()?)?;
		}
		self.layout_manager
			.write_lock_with(|lvs| ec_write_sets(lvs, hash))
	}

	fn write_quorum(&self) -> Result<usize, Error> {
		let layout = self.layout_manager.layout();
		let (k, _) = shape(layout.current()?)?;
		Ok(k)
	}

	fn partition_of(&self, hash: &Hash) -> Result<Partition, Error> {
		Ok(self.layout_manager.layout().current()?.partition_of(hash))
	}

	fn sync_partitions(&self) -> Result<SyncPartitions, Error> {
		let layout = self.layout_manager.layout();
		let layout_versions = layout.versions()?;
		let layout_version = layout.ack_map_min();

		let mut partitions = layout
			.current()?
			.partitions()
			.map(|(partition, first_hash)| SyncPartition {
				partition,
				first_hash,
				last_hash: [0u8; 32].into(),
				storage_sets: ec_write_sets(layout_versions, &first_hash),
			})
			.collect::<Vec<_>>();

		for i in 0..partitions.len() {
			partitions[i].last_hash = if i + 1 < partitions.len() {
				partitions[i + 1].first_hash
			} else {
				[0xFFu8; 32].into()
			};
		}

		Ok(SyncPartitions {
			layout_version,
			partitions,
		})
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_read_meets_every_write_and_m_nodes_may_be_down() {
		// the quorums are k to write and m + 1 to read, of k + m
		for (k, m) in [(2usize, 1usize), (4, 2), (6, 3), (8, 4), (10, 4)] {
			let (w, r, n) = (k, m + 1, k + m);
			assert!(w + r > n, "({}, {}): a read can miss a write", k, m);
			assert!(
				n - m >= w,
				"({}, {}): writes need more than n - m nodes",
				k,
				m
			);
			assert!(
				n - m >= r,
				"({}, {}): reads need more than n - m nodes",
				k,
				m
			);
		}
	}

	fn layout(with_ec: bool) -> LayoutHistory {
		use garage_rpc::replication_mode::ReplicationFactor;
		let mut cl = LayoutHistory::new(ReplicationFactor::new(3).unwrap());
		let staging = cl.staging.get_mut();
		for (i, zone) in ["A", "A", "B", "B", "C", "C"].iter().enumerate() {
			let update = staging.roles.update_mutator(
				[i as u8; 32].into(),
				NodeRoleV(Some(NodeRole {
					zone: zone.to_string(),
					capacity: Some(1000),
					tags: vec![],
				})),
			);
			use garage_util::crdt::Crdt;
			staging.roles.merge(&update);
		}
		let (mut cl, _) = cl.apply_staged_changes(1).unwrap();
		if with_ec {
			cl.versions.last_mut().unwrap().set_ec(4, 2).unwrap();
		}
		cl
	}

	#[test]
	fn the_nodes_of_a_block_are_its_slot_nodes_in_every_version_which_has_slots() {
		let with = layout(true);
		let hash = Hash::from([5u8; 32]);
		let sets = ec_write_sets(&with.versions, &hash);
		assert_eq!(sets.len(), 1);
		assert_eq!(sets[0].len(), 6, "k + m nodes, not replication_factor");
		assert_eq!(Some(sets[0].clone()), with.current().ec_nodes_of(&hash));

		// a layout without slots has no node to write references to
		let without = layout(false);
		assert!(ec_write_sets(&without.versions, &hash).is_empty());
		assert!(shape(without.current()).is_err());
		assert_eq!(shape(with.current()).unwrap(), (4, 2));
	}
}
