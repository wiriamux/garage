// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shard slots for erasure coding: for every partition, an ordered list of
//! `k + m` distinct nodes, where slot `i` owns shard `i` of every block of the
//! partition (`docs/adr/ADR-003-erasure-coding.md`, section 4).
//!
//! This is a pure function of the nodes and of the previous assignment, and
//! nothing calls it yet. The rules, which the tests check:
//!
//! 1. the `k + m` nodes of a partition are pairwise distinct;
//! 2. no zone holds more than `m` slots of a partition, so that losing a whole
//!    zone loses at most `m` shards;
//! 3. a slot keeps its node from one assignment to the next whenever rules 1
//!    and 2 still allow it, so that a layout change moves as few shards as
//!    possible;
//! 4. the number of slots of each node follows its capacity.

use std::collections::{HashMap, HashSet};
use std::fmt;

/// A node which can hold shards
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
	pub id: u64,
	pub zone: u64,
	pub capacity: u64,
}

/// `slots[partition][slot]` is the id of the node which owns that slot
pub type Slots = Vec<Vec<u64>>;

#[derive(Debug, PartialEq, Eq)]
pub enum SlotError {
	Invalid(String),
	/// The nodes cannot hold `k + m` shards while keeping to the rules
	Infeasible(String),
}

impl fmt::Display for SlotError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			SlotError::Invalid(m) => write!(f, "invalid erasure coding layout request: {}", m),
			SlotError::Infeasible(m) => write!(f, "this cluster cannot hold the stripes: {}", m),
		}
	}
}

impl std::error::Error for SlotError {}

fn mix(a: u64, b: u64, c: u64) -> u64 {
	// SplitMix64 over the three values: a fixed, portable tie-break
	let mut z = a
		.wrapping_mul(0x9E37_79B9_7F4A_7C15)
		.wrapping_add(b.wrapping_mul(0xBF58_476D_1CE4_E5B9))
		.wrapping_add(c.wrapping_mul(0x94D0_49BB_1331_11EB));
	z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
	z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
	z ^ (z >> 31)
}

struct State<'a> {
	nodes: &'a [Candidate],
	by_id: HashMap<u64, usize>,
	width: usize,
	m: usize,
	/// slot owners as node indices; `None` while unassigned
	slots: Vec<Vec<Option<usize>>>,
	load: Vec<u64>,
}

impl State<'_> {
	fn zone_count(&self, part: usize, zone: u64, except_slot: Option<usize>) -> usize {
		self.slots[part]
			.iter()
			.enumerate()
			.filter(|(s, _)| Some(*s) != except_slot)
			.filter_map(|(_, n)| *n)
			.filter(|n| self.nodes[*n].zone == zone)
			.count()
	}

	fn holds(&self, part: usize, node: usize, except_slot: Option<usize>) -> bool {
		self.slots[part]
			.iter()
			.enumerate()
			.any(|(s, n)| Some(s) != except_slot && *n == Some(node))
	}

	/// Whether `node` may own `slot` of `part` without breaking rules 1 and 2
	fn allowed(&self, part: usize, slot: usize, node: usize) -> bool {
		!self.holds(part, node, Some(slot))
			&& self.zone_count(part, self.nodes[node].zone, Some(slot)) < self.m
	}
}

/// Compute the assignment. `previous` is the one of the layout being replaced:
/// every slot which can stay where it was, stays.
pub fn assign(
	nodes: &[Candidate],
	partitions: usize,
	k: usize,
	m: usize,
	previous: Option<&Slots>,
) -> Result<Slots, SlotError> {
	let width = k + m;
	if k < 2 || m < 1 || m > k || width > 255 || partitions == 0 {
		return Err(SlotError::Invalid(format!(
			"RS({}, {}) over {} partitions",
			k, m, partitions
		)));
	}
	if nodes.iter().any(|n| n.capacity == 0) {
		return Err(SlotError::Invalid("a node has no capacity".into()));
	}
	let ids: HashSet<u64> = nodes.iter().map(|n| n.id).collect();
	if ids.len() != nodes.len() {
		return Err(SlotError::Invalid("two nodes share an id".into()));
	}
	if nodes.len() < width {
		return Err(SlotError::Infeasible(format!(
			"{} nodes for stripes of {}",
			nodes.len(),
			width
		)));
	}
	let mut per_zone: HashMap<u64, usize> = HashMap::new();
	for n in nodes {
		*per_zone.entry(n.zone).or_default() += 1;
	}
	let usable: usize = per_zone.values().map(|c| (*c).min(m)).sum();
	if usable < width {
		return Err(SlotError::Infeasible(format!(
			"the zones can hold {} slots of a stripe at most {} per zone, {} are needed",
			usable, m, width
		)));
	}

	let mut st = State {
		nodes,
		by_id: nodes.iter().enumerate().map(|(i, n)| (n.id, i)).collect(),
		width,
		m,
		slots: vec![vec![None; width]; partitions],
		load: vec![0; nodes.len()],
	};

	// Pass 1: what can stay, stays
	if let Some(prev) = previous {
		for (part, row) in prev.iter().enumerate().take(partitions) {
			for (slot, id) in row.iter().enumerate().take(width) {
				if let Some(&node) = st.by_id.get(id) {
					if st.allowed(part, slot, node) {
						st.slots[part][slot] = Some(node);
						st.load[node] += 1;
					}
				}
			}
		}
	}

	// Pass 2: fill the rest, each time the node which is the furthest below its share
	let total_cap: u128 = nodes.iter().map(|n| n.capacity as u128).sum();
	for part in 0..partitions {
		for slot in 0..width {
			if st.slots[part][slot].is_some() {
				continue;
			}
			let mut best: Option<(usize, u128, u64)> = None;
			for (i, n) in nodes.iter().enumerate() {
				if !st.allowed(part, slot, i) {
					continue;
				}
				// (load + 1) / capacity, compared by cross multiplication
				let score = (st.load[i] as u128 + 1) * total_cap / n.capacity as u128;
				let tie = mix(n.id, part as u64, slot as u64);
				if best.is_none_or(|(_, s, t)| (score, tie) < (s, t)) {
					best = Some((i, score, tie));
				}
			}
			let (node, _, _) = best.ok_or_else(|| {
				SlotError::Infeasible(format!(
					"no node can take slot {} of partition {}",
					slot, part
				))
			})?;
			st.slots[part][slot] = Some(node);
			st.load[node] += 1;
		}
	}

	rebalance(&mut st);

	Ok(st
		.slots
		.iter()
		.map(|row| row.iter().map(|n| nodes[n.unwrap()].id).collect())
		.collect())
}

/// Pass 3: move a slot from a node to another whenever that lowers the larger
/// of their loads relative to their capacities, and the rules allow it. It
/// stops at a layout where no such move exists: the zone limit can make the
/// loads unequal, and then this is as even as the rules permit.
fn rebalance(st: &mut State) {
	let ratio =
		|st: &State, i: usize| st.load[i] as u128 * 1_000_000 / st.nodes[i].capacity as u128;
	// A move cannot repeat forever: each one lowers the sum of squared ratios.
	// The bound is a guard against a mistake, not a limit which is ever reached.
	let mut budget = st.slots.len() * st.width * st.nodes.len();
	while budget > 0 {
		budget -= 1;
		let mut order: Vec<usize> = (0..st.nodes.len()).collect();
		order.sort_by_key(|i| (ratio(st, *i), st.nodes[*i].id));
		let mut moved = false;
		'search: for &from in order.iter().rev() {
			for &to in &order {
				if from == to {
					continue;
				}
				// after the move, `to` must still be below where `from` was
				let after_to = (st.load[to] as u128 + 1) * st.nodes[from].capacity as u128;
				let before_from = st.load[from] as u128 * st.nodes[to].capacity as u128;
				if after_to >= before_from {
					break;
				}
				for part in 0..st.slots.len() {
					for slot in 0..st.width {
						if st.slots[part][slot] == Some(from) && st.allowed(part, slot, to) {
							st.slots[part][slot] = Some(to);
							st.load[from] -= 1;
							st.load[to] += 1;
							moved = true;
							break 'search;
						}
					}
				}
			}
		}
		if !moved {
			break;
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	struct Rng(u64);
	impl Rng {
		fn next(&mut self) -> u64 {
			self.0 = mix(self.0, 1, 2);
			self.0
		}
		fn below(&mut self, n: u64) -> u64 {
			self.next() % n
		}
	}

	fn cluster(zones: &[usize], capacity: u64) -> Vec<Candidate> {
		let mut out = Vec::new();
		for (z, count) in zones.iter().enumerate() {
			for i in 0..*count {
				out.push(Candidate {
					id: (z * 100 + i) as u64 + 1,
					zone: z as u64,
					capacity,
				});
			}
		}
		out
	}

	fn check_rules(nodes: &[Candidate], slots: &Slots, k: usize, m: usize) {
		let zone: HashMap<u64, u64> = nodes.iter().map(|n| (n.id, n.zone)).collect();
		for (p, row) in slots.iter().enumerate() {
			assert_eq!(row.len(), k + m);
			let distinct: HashSet<_> = row.iter().collect();
			assert_eq!(distinct.len(), row.len(), "partition {} repeats a node", p);
			let mut per_zone: HashMap<u64, usize> = HashMap::new();
			for id in row {
				*per_zone.entry(zone[id]).or_default() += 1;
			}
			assert!(
				per_zone.values().all(|c| *c <= m),
				"partition {} puts more than {} slots in a zone",
				p,
				m
			);
		}
	}

	fn loads(nodes: &[Candidate], slots: &Slots) -> HashMap<u64, usize> {
		let mut out: HashMap<u64, usize> = nodes.iter().map(|n| (n.id, 0)).collect();
		for row in slots {
			for id in row {
				*out.get_mut(id).unwrap() += 1;
			}
		}
		out
	}

	fn moved(a: &Slots, b: &Slots) -> usize {
		a.iter()
			.zip(b)
			.map(|(x, y)| x.iter().zip(y).filter(|(p, q)| p != q).count())
			.sum()
	}

	#[test]
	fn the_rules_hold_for_many_clusters() {
		let mut rng = Rng(7);
		let mut checked = 0;
		for _ in 0..300 {
			let k = 2 + rng.below(5) as usize;
			let m = 1 + rng.below(k as u64) as usize;
			let zones = 1 + rng.below(6) as usize;
			let layout: Vec<usize> = (0..zones).map(|_| 1 + rng.below(5) as usize).collect();
			let mut nodes = cluster(&layout, 1);
			for n in &mut nodes {
				n.capacity = 1 + rng.below(8);
			}
			match assign(&nodes, 64, k, m, None) {
				Ok(slots) => {
					check_rules(&nodes, &slots, k, m);
					checked += 1;
				}
				Err(SlotError::Infeasible(_)) => {}
				Err(e) => panic!("{}", e),
			}
		}
		assert!(
			checked > 100,
			"too few feasible clusters tried: {}",
			checked
		);
	}

	#[test]
	fn an_even_cluster_is_even() {
		let nodes = cluster(&[3, 3, 3], 10);
		let slots = assign(&nodes, 256, 4, 2, None).unwrap();
		check_rules(&nodes, &slots, 4, 2);
		let loads = loads(&nodes, &slots);
		let share = 256 * 6 / 9;
		for (id, load) in loads {
			assert!(
				(load as i64 - share as i64).abs() <= 1,
				"node {} holds {} slots, its share is {}",
				id,
				load,
				share
			);
		}
	}

	#[test]
	fn loads_follow_capacity() {
		let mut nodes = cluster(&[3, 3, 3], 10);
		nodes[0].capacity = 15;
		let slots = assign(&nodes, 256, 4, 2, None).unwrap();
		check_rules(&nodes, &slots, 4, 2);
		let loads = loads(&nodes, &slots);
		// three zones each hold m = 2 slots of every partition, i.e. 512 slots
		// which the nodes of the zone share in proportion to their capacity
		for n in &nodes {
			let zone_cap: u64 = nodes
				.iter()
				.filter(|o| o.zone == n.zone)
				.map(|o| o.capacity)
				.sum();
			let share = 512.0 * n.capacity as f64 / zone_cap as f64;
			let load = loads[&n.id] as f64;
			assert!(
				(load - share).abs() <= 2.0,
				"node {} holds {} slots, its share is {:.1}",
				n.id,
				load,
				share
			);
		}
	}

	#[test]
	fn it_is_deterministic() {
		let nodes = cluster(&[3, 3, 2], 5);
		assert_eq!(
			assign(&nodes, 128, 4, 2, None).unwrap(),
			assign(&nodes, 128, 4, 2, None).unwrap()
		);
	}

	#[test]
	fn removing_a_node_moves_its_slots_and_few_more() {
		let nodes = cluster(&[3, 3, 3, 2], 10);
		let before = assign(&nodes, 256, 4, 2, None).unwrap();
		for gone in [1u64, 102, 203, 301] {
			let remaining: Vec<Candidate> =
				nodes.iter().filter(|n| n.id != gone).cloned().collect();
			let after = assign(&remaining, 256, 4, 2, Some(&before)).unwrap();
			check_rules(&remaining, &after, 4, 2);
			let owned = before.iter().flatten().filter(|id| **id == gone).count();
			let moves = moved(&before, &after);
			assert!(moves >= owned);
			// the slots of the node which left, plus what rebalancing needs, which
			// is at most the nodes' share of what the node held
			assert!(
				moves <= owned * 2,
				"removing {}: {} slots moved, the node held {}",
				gone,
				moves,
				owned
			);
		}
	}

	#[test]
	fn adding_a_node_moves_about_its_share() {
		let nodes = cluster(&[3, 3, 3], 10);
		let before = assign(&nodes, 256, 4, 2, None).unwrap();
		let mut grown = nodes.clone();
		grown.push(Candidate {
			id: 999,
			zone: 0,
			capacity: 10,
		});
		let after = assign(&grown, 256, 4, 2, Some(&before)).unwrap();
		check_rules(&grown, &after, 4, 2);
		// every zone holds exactly m = 2 slots of each partition, so zone 0 holds
		// 512 slots, which its four nodes now share
		let loads = loads(&grown, &after);
		for id in [1u64, 2, 3, 999] {
			let load = loads[&id];
			assert!(
				(load as i64 - 128).abs() <= 2,
				"node {} of zone 0 holds {} slots, 128 are its share",
				id,
				load
			);
		}
		let moves = moved(&before, &after);
		assert!(
			moves <= loads[&999] + 8,
			"{} slots moved for a new node which holds {}",
			moves,
			loads[&999]
		);
	}

	#[test]
	fn an_unchanged_cluster_moves_nothing() {
		let nodes = cluster(&[3, 3, 3], 10);
		let before = assign(&nodes, 256, 4, 2, None).unwrap();
		assert_eq!(assign(&nodes, 256, 4, 2, Some(&before)).unwrap(), before);
	}

	#[test]
	fn a_cluster_which_cannot_hold_the_stripes_is_refused() {
		// too few nodes
		assert!(matches!(
			assign(&cluster(&[3, 2], 1), 16, 4, 2, None),
			Err(SlotError::Infeasible(_))
		));
		// enough nodes, but one zone has them all and may hold only m = 2
		assert!(matches!(
			assign(&cluster(&[8], 1), 16, 4, 2, None),
			Err(SlotError::Infeasible(_))
		));
		// two zones of 8 may hold 2 each: 4 < 6
		assert!(matches!(
			assign(&cluster(&[8, 8], 1), 16, 4, 2, None),
			Err(SlotError::Infeasible(_))
		));
		assert!(matches!(
			assign(&cluster(&[3, 3, 3], 1), 16, 1, 1, None),
			Err(SlotError::Invalid(_))
		));
	}
}
