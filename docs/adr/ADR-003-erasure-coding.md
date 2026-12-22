# ADR-003: Reed-Solomon (`k + m`) erasure coding, corrected design

- **Status:** Design corrected, not implemented. Build only after the write-ahead log and the CAS features are validated on a real cluster.
- **Replaces:** [`ADR-003-erasure-coding-original.md`](ADR-003-erasure-coding-original.md), which is kept unchanged. This document keeps its goals, its codec choice (`reed-solomon-simd`), its small-block bypass, its healthy-read path and its test plan, and corrects the eight points which the audit (`docs/AUDIT-2026-12-19.md`, section "ADR-003") found.
- **Scope:** multi-node clusters, opt-in per bucket. Single-node (`replication_factor = 1`) stays replicated.

## What changed from the original, and why

| # | Problem in the original | Correction |
|---|---|---|
| 1 | Refcounts are keyed by block hash, but the policy is per bucket: one plaintext block can be stored whole by one bucket and as shards by another, and the two would share a counter | Everything which counts or locates a stored block is keyed by `(block_hash, scheme)`, see 2 |
| 2 | Scrub and resync cannot read `shard_hashes` from `VersionBlock` | Every shard file is self-describing, see 3 |
| 3 | "`nodes[i]` for shard `i`" has no layout behind it | A stable shard-slot assignment in the layout, see 4 |
| 4 | A write quorum of `k + 1` leaves only one shard of tolerance when the write is acknowledged, not `m` | The acknowledged durability is stated and enforced, see 5 |
| 5 | Old shards could be deleted once `k + m - 1` shards are durable | Each shard index must be confirmed at its new owner before its old copy goes, see 6 |
| 6 | `RF = min(RF, m + 1)` for small blocks: the ring has no per-block replication factor | Small blocks use the cluster's normal replication, see 7 |
| 7 | `StoragePolicy` derives `Ord`, so concurrent updates would merge by comparing values | The field is `Lww`, see 8 |
| 8 | No capability gate; the reconstructed block was not checked against its own hash; zones were not counted | See 9 |

## 1. Scheme and terms

A *scheme* is `Replicated` or `Rs { k, m }` with `k >= 2`, `1 <= m <= k`, `k + m <= 255`. Its id is a one byte code: `0` for `Replicated`, otherwise `(k, m)` packed as two bytes. A *shard* is one of the `k + m` equal pieces of a block, numbered `0..k+m`: indices `0..k` hold the data, `k..k+m` the parity. The block hash is `blake2sum` of the whole unencoded block, as today.

## 2. Keys: every stored artifact is keyed by `(block_hash, scheme)`

- **Correction while building (the original wording left a hole):** a `BlockRef` lives on the `replication_factor` nodes of the table partition, but the shard of a block lives on the slot nodes, which are another set. A slot node would never see the references to its shard and could not count them. So references to erasure coded blocks go in a **separate table**, `ec_block_ref` (`EcBlockRef { block, version, scheme_id, deleted }`), replicated by `TableEcReplication` over the `k + m` slot nodes of the partition instead. Each slot node counts the references to its own shard in `shard_local_rc` from the `updated` hook of that table. `block_ref` and its format stay exactly as they are, which is what keeps replicated data and old binaries untouched. Quorums of that table: a write is stored by `k` of the `k + m` nodes and a read asks `m + 1`, so every read meets every write and `m` nodes may be down for both (the data itself is acknowledged separately, only with all shards durable, see 5). The version table's `VersionBlock` records `scheme_id` (absent means `Replicated`, so every existing record reads unchanged, and a replicated block encodes byte for byte as before; built, with `split_refs` choosing the table for every reference, including the copy, multipart and deletion paths).
- The local reference counter of a replicated block stays keyed by `block_hash` alone. The counter of a shard is keyed by `(block_hash, scheme_id, shard_idx)` in its own tree, `shard_local_rc`.
- Two buckets with different schemes therefore never share a counter, a file or a deletion. The price is that identical content under two schemes is stored twice; this is documented, and the hash index (`HashIndexTable`) returns the entry of the requesting bucket's scheme.
- Shard files live at `<data_dir>/<aa>/<bb>/<block_hash_hex>.<scheme_id_hex>.s<idx:02>`, with `.zst` appended when compressed.

## 3. Self-describing shards

Every shard file starts with a header which uses the same fixed preamble as the log (`docs/WAL_FORMAT.md`: 4 byte magic `GSHD`, then major, minor and patch, so that any build can recognise and refuse a version it cannot read):

| Field | Content |
|---|---|
| preamble | `GSHD` and `major.minor.patch` |
| `block_hash` | 32 bytes: the hash of the whole block |
| `scheme_id`, `k`, `m`, `shard_idx` | which shard of which scheme |
| `original_len`, `shard_len` | length of the block, length of each shard |
| `shard_hash` | `blake2sum` of the shard payload |
| header checksum | CRC32C of everything above |

Scrub, resync and repair read this header and the payload only: they verify `shard_hash`, check that the header names the block, scheme and index which the file name says, and decide what to fetch or heal without consulting `VersionBlock`. `VersionBlock` also carries the `k + m` shard hashes, as a second copy to cross-check against the file; a disagreement is treated as corruption of the file with the wrong value, and the shard is rebuilt from peers.

`shard_len = ceil_even(ceil_div(original_len, k))`. The last data shard is zero padded in memory only; `original_len` in the header cuts the padding off.

## 4. Placement: stable shard slots in the layout

The layout today assigns each partition `replication_factor` nodes, without meaning attached to their order. EC needs shard `i` of every block of a partition to have one owner which survives layout changes.

- A `LayoutVersion` gets an optional shape (`ec_data_shards`, `ec_parity_shards`, so `ec_width = k + m`) and a second assignment, `ec_slots` (built: two bytes per slot, an index in `node_id_vec`, recomputed on every layout change, and a change which would leave the stripes without a home is refused): for every partition, an ordered list of `k + m` distinct nodes. Slot `i` owns shard `i`.
- The assignment is computed as `k + m` slot assignments which share one constraint: the nodes of one partition are pairwise distinct, and no zone holds more than `m` of the slots of a partition (so the loss of a zone never loses more than `m` shards; see 9).
- When a layout changes, a slot keeps its node whenever that node is still allowed, so that only the slots which must move move. A *proof obligation* for the implementation: a property test over random layout changes which checks that (a) the constraint always holds, (b) the number of moved slots is at most the number of slots which had to move plus a documented bound, (c) every partition always has all `k + m` slots filled.
- Clusters which have no EC bucket keep `ec_width` unset and behave exactly as today.

## 5. Writing, and what an acknowledgement promises

1. Refuse the write with a clear error unless the layout has `ec_width = k + m`, the capability gate of 9 holds, and every slot is filled.
2. Encode, compute and place the shard hashes, send `PutShard(block_hash, scheme_id, shard_idx)` to each slot's owner in parallel.
3. The write is acknowledged only when **all `k + m` shards are durable** (`consistent` mode, the default). A node's acknowledgement of a shard means the file is complete, fsynced and its reference counter entry written, as for a replicated block in WAL mode.
4. An optional `ec_degraded_ack = t` (`0 <= t < m`) acknowledges when `k + m - t` shards are durable. The response then promises tolerance of only `m - t` lost shards until the missing ones are rebuilt, the shortfall is queued to resync, and the object is counted in a `ec_under_protected` metric which an operator can alert on. Without that setting nothing is acknowledged below full protection.

The original's "`k + 1` quorum" is dropped: it promised `m`-tolerance and delivered one.

## 6. Reading and repair

- **Healthy read** (unchanged from the original): fetch only the data shards covering the range, verify each against its header `shard_hash`, no parity read, no decode.
- **Degraded read:** fetch any `k` valid shards, reconstruct, then **verify the hash of the whole reconstructed block against `block_hash`** before streaming (shard hashes alone do not prove the assembled block). A failure counts the participating shards as suspect and tries another set.
- **Repair** (resync worker): a node missing shard `j` of a block it owns fetches `k` valid shards, reconstructs shard `j`, verifies `shard_hash` and then the block hash, writes the file, its header and its counter entry.
- **Layout change:** the old owner of slot `i` keeps its shard until the new owner of slot `i` has confirmed, for that same index, a complete verified shard (`NeedShardQuery` answered "present and valid"). Never "enough shards in total": the rule is per index. Only then may the old shard go to the normal deletion path. Live shards per block therefore never drop below `k + m` during a transition, and never below `k` under any single failure during it.

## 7. Small blocks and inline objects

Blocks smaller than `min_block_size` (default 64 KiB) and inline objects use the normal replicated path with the cluster's own replication factor, unchanged: no second factor, no ring change. Setting an `Rs { k, m }` policy is refused unless `replication_factor >= m + 1`, so the small blocks tolerate at least as many losses as the stripes do.

## 8. Metadata

```rust
// bucket params: last writer wins as one value, never compared by Ord
pub storage_policy: Lww<StoragePolicy>,   // #[serde(default)] -> Replicated

pub enum StoragePolicy {
	Replicated,
	ErasureCoded { data_shards: u8, parity_shards: u8, min_block_size: u32 },
}

// version table: where the block is stored. Absent means Replicated.
pub struct VersionBlock {
	// ... existing fields ...
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub ec_stripe: Option<EcStripeMeta>,
}
pub struct EcStripeMeta {
	pub data_shards: u8,
	pub parity_shards: u8,
	pub shard_len: u32,
	pub shard_hashes: Vec<Hash>,   // k + m, second copy for cross-checking
}
```

Changing a bucket's policy affects only new writes: existing versions keep the scheme they were written with, recorded in their `VersionBlock`. Nothing rewrites old data automatically; a separate, explicit migration worker could, and would be its own change.

`StoragePolicy` is only ever merged inside `Lww`, as the other bucket parameters are: the later setting wins, and the order of the values decides only between two settings made in the same millisecond. It is never merged as a bare value. A test merges two updates in both orders and expects the same result (`the_storage_policy_is_replicated_by_default_and_merges_by_time`). **Built:** the field exists in `BucketParams` (default `Replicated`, so every existing bucket reads unchanged) with that test; no API or CLI sets it yet, because setting it before the write path exists would promise something the cluster cannot do.

`BlockRpc` gains `PutShard`, `GetShard` and `NeedShardQuery`, each carrying `(block_hash, scheme_id, shard_idx)`.

## 9. Gates and fault domains

- **Capability gate:** each node announces `ec: 1` (the highest EC format it reads) in its status. A policy of `Rs` can be set, and `ec_width` can be set in a layout, only when every node of the layout announces it. A node which does not know EC never receives a shard RPC, and a node refuses to start on a data directory holding shards of a format newer than it reads, with the same message style as the log: `uses format version X, this build reads Y: upgrade first`.
- **Fault domains:** the count that matters is zones, not nodes. A policy `Rs { k, m }` is accepted only if the layout has at least `k + m` nodes and the slot assignment can keep each zone to at most `m` slots per partition; otherwise the tolerance is claimed as the number of zone losses survivable, which the admin API reports next to the policy.
- **Codec:** `reed-solomon-simd` as in the original. A node never trusts a decoded result without the block hash check of 6.

## 10. Tests (the original's, plus the corrected points)

All the original's tests stand: codec property tests, partial `Range: GET`, silent bit-rot, `m` simultaneous `SIGKILL`s across a 6 node `RS(4,2)` cluster, layout rebalance chaos, throughput benchmark. Added:

| Test | Verifies |
|---|---|
| Two buckets, two schemes, one content | independent counters, files and deletion (point 1) |
| Delete the `VersionBlock` side data and scrub | the shard header alone drives scrub and repair (point 2) |
| Random layout changes | slot assignment constraints and bounded movement (point 3) |
| Kill `m` nodes immediately after an acknowledgement | the data is readable (point 4); and with `ec_degraded_ack = t`, readable after losing `m - t` (point 4) |
| Layout change with a slow new owner | the old shard stays until that exact index is confirmed (point 5) |
| Replication factor below `m + 1` | the policy is refused (point 6) |
| Concurrent policy updates | same merge in both orders (point 7) |
| Mixed cluster with an old node | the policy is refused; an old node never gets a shard (point 8) |
| A shard whose payload and hash were both altered consistently | the whole-block hash check catches it (point 8) |
| One zone down | no more than `m` shards of any stripe are lost (point 8) |

## 11. Not decided here

- Whether to allow changing `k` and `m` for an existing bucket (the design above keeps each version's scheme, so it works, but a migration tool is separate work).
- The exact `ec_slots` assignment algorithm: section 4 states the constraints and the tests which any algorithm must pass; the algorithm is chosen while implementing, against those tests.
