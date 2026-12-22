use std::cmp::min;
use std::collections::HashMap;

use garage_util::crdt::Crdt;
use garage_util::data::Hash;

use crate::layout::*;
use crate::replication_mode::ReplicationFactor;

// This function checks that the partition size S computed is at least better than the
// one given by a very naive algorithm. To do so, we try to run the naive algorithm
// assuming a partition size of S+1. If we succeed, it means that the optimal assignment
// was not optimal. The naive algorithm is the following :
// - we compute the max number of partitions associated to every node, capped at the
// partition number. It gives the number of tokens of every node.
// - every zone has a number of tokens equal to the sum of the tokens of its nodes.
// - we cycle over the partitions and associate zone tokens while respecting the
// zone redundancy constraint.
// NOTE: the naive algorithm is not optimal. Counter example:
// take nb_partition = 3  ; replication_factor = 5; redundancy = 4;
// number of tokens by zone : (A, 4), (B,1), (C,4), (D, 4), (E, 2)
// With these parameters, the naive algo fails, whereas there is a solution:
// (A,A,C,D,E) , (A,B,C,D,D) (A,C,C,D,E)
fn check_against_naive(cl: &LayoutVersion) -> bool {
	let over_size = cl.partition_size + 1;
	let mut zone_token = HashMap::<String, usize>::new();

	let (zones, zone_to_id) = cl.generate_nongateway_zone_ids();

	if zones.is_empty() {
		return false;
	}

	for z in zones.iter() {
		zone_token.insert(z.clone(), 0);
	}
	for uuid in cl.nongateway_nodes() {
		let z = cl.expect_get_node_zone(uuid);
		let c = cl.expect_get_node_capacity(uuid);
		zone_token.insert(
			z.to_string(),
			zone_token[z] + min(NB_PARTITIONS, (c / over_size) as usize),
		);
	}

	// For every partition, we count the number of zone already associated and
	// the name of the last zone associated

	let mut id_zone_token = vec![0; zones.len()];
	for (z, t) in zone_token.iter() {
		id_zone_token[zone_to_id[z]] = *t;
	}

	let mut nb_token = vec![0; NB_PARTITIONS];
	let mut last_zone = vec![zones.len(); NB_PARTITIONS];

	let mut curr_zone = 0;

	let redundancy = cl.effective_zone_redundancy();

	for replic in 0..cl.replication_factor {
		for p in 0..NB_PARTITIONS {
			while id_zone_token[curr_zone] == 0
				|| (last_zone[p] == curr_zone
					&& redundancy - nb_token[p] <= cl.replication_factor - replic)
			{
				curr_zone += 1;
				if curr_zone >= zones.len() {
					return true;
				}
			}
			id_zone_token[curr_zone] -= 1;
			if last_zone[p] != curr_zone {
				nb_token[p] += 1;
				last_zone[p] = curr_zone;
			}
		}
	}

	false
}

fn show_stat(stat: &ComputationStat) {
	for s in stat.to_message().iter() {
		println!("{}", s);
	}
}

fn update_layout(
	cl: &mut LayoutHistory,
	node_capacity_vec: &[u64],
	node_zone_vec: &[&'static str],
	zone_redundancy: usize,
) {
	let staging = cl.staging.get_mut();

	for (i, (capacity, zone)) in node_capacity_vec
		.iter()
		.zip(node_zone_vec.iter())
		.enumerate()
	{
		let node_id = [i as u8; 32].into();

		let update = staging.roles.update_mutator(
			node_id,
			NodeRoleV(Some(NodeRole {
				zone: zone.to_string(),
				capacity: Some(*capacity),
				tags: (vec![]),
			})),
		);
		staging.roles.merge(&update);
	}
	let mut parameters = *staging.parameters.get();
	parameters.zone_redundancy = ZoneRedundancy::AtLeast(zone_redundancy);
	staging.parameters.update(parameters);
}

#[test]
fn test_assignment() {
	let mut node_capacity_vec = vec![4000, 1000, 2000];
	let mut node_zone_vec = vec!["A", "B", "C"];

	let mut cl = LayoutHistory::new(ReplicationFactor::new(3).unwrap());
	update_layout(&mut cl, &node_capacity_vec, &node_zone_vec, 3);
	let v = cl.current().version;
	let (mut cl, stat) = cl.apply_staged_changes(v + 1).unwrap();
	show_stat(&stat);
	assert_eq!(cl.check(), Ok(()));
	assert!(check_against_naive(cl.current()));

	node_capacity_vec = vec![4000, 1000, 1000, 3000, 1000, 1000, 2000, 10000, 2000];
	node_zone_vec = vec!["A", "B", "C", "C", "C", "B", "G", "H", "I"];
	update_layout(&mut cl, &node_capacity_vec, &node_zone_vec, 2);
	let v = cl.current().version;
	let (mut cl, stat) = cl.apply_staged_changes(v + 1).unwrap();
	show_stat(&stat);
	assert_eq!(cl.check(), Ok(()));
	assert!(check_against_naive(cl.current()));

	node_capacity_vec = vec![4000, 1000, 2000, 7000, 1000, 1000, 2000, 10000, 2000];
	update_layout(&mut cl, &node_capacity_vec, &node_zone_vec, 3);
	let v = cl.current().version;
	let (mut cl, stat) = cl.apply_staged_changes(v + 1).unwrap();
	show_stat(&stat);
	assert_eq!(cl.check(), Ok(()));
	assert!(check_against_naive(cl.current()));

	node_capacity_vec = vec![
		4000000, 4000000, 2000000, 7000000, 1000000, 9000000, 2000000, 10000, 2000000,
	];
	update_layout(&mut cl, &node_capacity_vec, &node_zone_vec, 1);
	let v = cl.current().version;
	let (cl, stat) = cl.apply_staged_changes(v + 1).unwrap();
	show_stat(&stat);
	assert_eq!(cl.check(), Ok(()));
	assert!(check_against_naive(cl.current()));
}

fn layout_with_nodes(
	caps: &[u64],
	zones: &[&'static str],
	rf: usize,
	redundancy: usize,
) -> LayoutHistory {
	let mut cl = LayoutHistory::new(ReplicationFactor::new(rf).unwrap());
	update_layout(&mut cl, caps, zones, redundancy);
	let v = cl.current().version;
	let (cl, _) = cl.apply_staged_changes(v + 1).unwrap();
	cl
}

/// Ask for erasure coding in the staged parameters and apply them
fn enable_ec(mut cl: LayoutHistory, data: u8, parity: u8) -> LayoutHistory {
	let staging = cl.staging.get_mut();
	let mut parameters = *staging.parameters.get();
	parameters.ec_data_shards = data;
	parameters.ec_parity_shards = parity;
	staging.parameters.update(parameters);
	let v = cl.current().version;
	cl.apply_staged_changes(v + 1).unwrap().0
}

#[test]
fn a_layout_without_erasure_coding_has_no_slots() {
	let cl = layout_with_nodes(&[1000; 3], &["A", "B", "C"], 3, 3);
	let v = cl.current();
	assert!(!v.has_ec());
	assert!(v.ec_slots.is_empty());
	assert!(v.ec_nodes_of(&Hash::from([9u8; 32])).is_none());
	assert_eq!(cl.check(), Ok(()));
}

#[test]
fn slots_name_distinct_nodes_and_at_most_m_in_a_zone() {
	let zones = ["A", "A", "B", "B", "C", "C"];
	let mut cl = layout_with_nodes(&[1000; 6], &zones, 3, 3);
	cl.versions.last_mut().unwrap().set_ec(4, 2).unwrap();
	assert_eq!(cl.check(), Ok(()));
	let v = cl.current();
	for seed in 0..=255u8 {
		let hash = Hash::from([seed; 32]);
		let nodes = v.ec_nodes_of(&hash).unwrap();
		assert_eq!(nodes.len(), 6);
		let mut sorted = nodes.clone();
		sorted.sort();
		sorted.dedup();
		assert_eq!(sorted.len(), 6, "a node holds two shards of one block");
		for z in ["A", "B", "C"] {
			let n = nodes
				.iter()
				.filter(|n| v.get_node_zone(n) == Some(z))
				.count();
			assert!(n <= 2, "zone {} holds {} of the 6 shards", z, n);
		}
	}
}

#[test]
fn a_cluster_too_small_for_the_stripe_is_refused_and_unchanged() {
	let mut cl = layout_with_nodes(&[1000; 3], &["A", "B", "C"], 3, 3);
	let before = cl.current().clone();
	assert!(cl.versions.last_mut().unwrap().set_ec(4, 2).is_err());
	assert_eq!(cl.current(), &before);
}

#[test]
fn a_change_of_nodes_keeps_the_slots_valid_and_moves_few() {
	let zones = ["A", "A", "B", "B", "C", "C", "A", "B"];
	let cl = layout_with_nodes(&[1000; 6], &zones[..6], 3, 3);
	let mut cl = enable_ec(cl, 4, 2);
	let before = cl.current().clone();

	// two more nodes join
	update_layout(&mut cl, &[1000; 8], &zones, 3);
	let v = cl.current().version;
	let (cl, _) = cl.apply_staged_changes(v + 1).unwrap();
	assert_eq!(cl.check(), Ok(()));
	let after = cl.current();
	assert!(after.has_ec());

	let mut moved = 0;
	let mut total = 0;
	for seed in 0..=255u8 {
		let hash = Hash::from([seed; 32]);
		let (a, b) = (
			before.ec_nodes_of(&hash).unwrap(),
			after.ec_nodes_of(&hash).unwrap(),
		);
		for (x, y) in a.iter().zip(b.iter()) {
			total += 1;
			moved += (x != y) as usize;
		}
	}
	// the new nodes take their share, but most shards stay where they were
	assert!(moved * 2 < total, "{} of {} shards moved", moved, total);
}

#[test]
fn a_layout_saved_before_the_slots_existed_still_decodes() {
	// the fields with their defaults: a version as an older build wrote it
	let cl = layout_with_nodes(&[1000; 3], &["A", "B", "C"], 3, 3);
	let mut v = cl.current().clone();
	let with = garage_util::encode::nonversioned_encode(&v).unwrap();
	let back: LayoutVersion = garage_util::encode::nonversioned_decode(&with).unwrap();
	assert_eq!(back, v);

	// an older build's encoding has no `ec_*` keys at all
	#[derive(serde::Serialize)]
	struct OldVersion<'a> {
		version: u64,
		roles: &'a garage_util::crdt::LwwMap<garage_util::data::Uuid, NodeRoleV>,
		parameters: &'a LayoutParameters,
		replication_factor: usize,
		partition_size: u64,
		node_id_vec: &'a Vec<garage_util::data::Uuid>,
		nongateway_node_count: usize,
		#[serde(with = "serde_bytes")]
		ring_assignment_data: &'a Vec<u8>,
	}
	let old = OldVersion {
		version: v.version,
		roles: &v.roles,
		parameters: &v.parameters,
		replication_factor: v.replication_factor,
		partition_size: v.partition_size,
		node_id_vec: &v.node_id_vec,
		nongateway_node_count: v.nongateway_node_count,
		ring_assignment_data: &v.ring_assignment_data,
	};
	let bytes = garage_util::encode::nonversioned_encode(&old).unwrap();
	let decoded: LayoutVersion = garage_util::encode::nonversioned_decode(&bytes).unwrap();
	assert!(!decoded.has_ec());
	v.ec_slots.clear();
	assert_eq!(decoded, v);
}

#[test]
fn a_node_leaving_gives_its_slots_to_others_and_the_layout_stays_valid() {
	let zones = ["A", "A", "B", "B", "C", "C", "A", "B"];
	let cl = layout_with_nodes(&[1000; 8], &zones, 3, 3);
	let mut cl = enable_ec(cl, 4, 2);
	let gone: garage_util::data::Uuid = [3u8; 32].into();
	let before = cl.current().clone();

	let staging = cl.staging.get_mut();
	let update = staging.roles.update_mutator(gone, NodeRoleV(None));
	staging.roles.merge(&update);
	let v = cl.current().version;
	let (cl, _) = cl.apply_staged_changes(v + 1).unwrap();
	assert_eq!(cl.check(), Ok(()));
	let after = cl.current();
	let (mut kept, mut unaffected) = (0, 0);
	for seed in 0..=255u8 {
		let nodes = after.ec_nodes_of(&Hash::from([seed; 32])).unwrap();
		assert!(!nodes.contains(&gone), "a departed node still owns a slot");
		let old = before.ec_nodes_of(&Hash::from([seed; 32])).unwrap();
		for (a, b) in old.iter().zip(nodes.iter()) {
			if *a != gone {
				unaffected += 1;
				kept += (a == b) as usize;
			}
		}
	}
	// the slots of the others mostly stay: only what the rules force moves
	assert!(
		kept * 10 >= unaffected * 7,
		"only {} of {} other slots kept their node",
		kept,
		unaffected
	);
}

#[test]
fn the_staged_parameters_turn_erasure_coding_on_and_off() {
	let cl = layout_with_nodes(&[1000; 6], &["A", "A", "B", "B", "C", "C"], 3, 3);
	assert!(!cl.current().has_ec());
	let cl = enable_ec(cl, 4, 2);
	assert!(cl.current().has_ec());
	assert_eq!(cl.check(), Ok(()));
	// a cluster which cannot hold the stripes cannot apply the parameters
	let mut small = layout_with_nodes(&[1000; 3], &["A", "B", "C"], 3, 3);
	let staging = small.staging.get_mut();
	let mut p = *staging.parameters.get();
	p.ec_data_shards = 4;
	p.ec_parity_shards = 2;
	staging.parameters.update(p);
	let v = small.current().version;
	assert!(small.apply_staged_changes(v + 1).is_err());
	// and asking for none removes the slots
	let off = enable_ec(cl, 0, 0);
	assert!(!off.current().has_ec());
	assert!(off.current().ec_slots.is_empty());
	assert_eq!(off.check(), Ok(()));
}
