# ADR-003: Reed-Solomon (`k + m`) Erasure Coding for Multi-Node Garage

- **Status:** Proposed (Long-Term Roadmap — Implement After Current ACID/WAL & CAS Validation)
- **Date:** 2026-12-19
- **Target Scope:** Multi-node Garage clusters (`nodes >= k + m`), opt-in per-bucket `StoragePolicy`

---

## 1. Context & Decision Drivers

Today, Garage replicates every content-addressed block (`blake2(block)`) in full `RF` times (`replication_factor = 3` → **3.0× storage overhead**). While ideal for small clusters and low-latency reads, multi-terabyte/petabyte clusters storing large immutable CAS or media objects benefit from **Reed-Solomon (`k + m`) erasure coding**:

| Scheme | Data Shards (`k`) | Parity Shards (`m`) | Min Nodes / Zones | Fault Tolerance | Storage Overhead |
|---|---:|---:|---:|---:|---:|
| `RF=3` (current) | — | — | 3 | 2 nodes | **3.00×** |
| `RS(2, 1)` | 2 | 1 | 3 | 1 node | **1.50×** |
| `RS(4, 2)` | 4 | 2 | 6 | 2 nodes | **1.50×** |
| `RS(6, 2)` | 6 | 2 | 8 | 2 nodes | **1.33×** |
| `RS(8, 3)` | 8 | 3 | 11 | 3 nodes | **1.38×** |

### Core Design Drivers
1. **Opt-in per bucket & backward-compatible:** Existing `Replicated` buckets remain untouched; `BucketParams` and `VersionBlock` use additive `#[serde(default)]` MessagePack fields.
2. **Small-object / small-block bypass:** Blocks `< ec_min_block_size` (default `64 KiB`, plus inline objects `< 3072 B`) fall back to full `Replicated` storage (`RF = min(replication_factor, m + 1)`) to avoid `k + m` shard IOPS amplification.
3. **Zero-parity healthy reads:** Healthy `GetObject` and `Range: GET` requests read *only* the required data shard(s) (`0..k`) without touching parity shards or running RS decoding.
4. **Full compatibility with CAS / Dedup (`PRs 1–7`):** `HashIndexTable`, `LinkByHash`, `BatchHashOps`, `ExtentManifest`, `FastCDC`, and `If-None-Match: *` operate above `BlockManager` and work transparently over EC-striped blocks.
5. **Single-node (`RF=1`) scope:** Erasure coding requires `>= k + m` nodes; single-node (`RF=1` + `acid-wal`) continues to use `Replicated` (underlying ZFS/RAIDZ handles disk-level parity).

---

## 2. Algorithm & Crate Selection

- **RS Codec:** `reed-solomon-simd` (pure Rust, Leopard-RS $O(n \log n)$ FFT-based Reed-Solomon over $GF(2^{16})$ with runtime AVX2 / NEON SIMD acceleration, multi-GB/s throughput).
- **Padding & Alignment:** `reed-solomon-simd` requires shard lengths to be even and uniform across all `k` data shards.
  - Given a block of `original_len` bytes, compute `shard_len = ceil_even(ceil_div(original_len, k))`.
  - Split `block` into `k` slices of `shard_len` bytes (zero-padding the final data shard(s) in memory without storing trailing zeros in metadata beyond `original_len`), encode `m` parity shards of `shard_len` bytes.
- **Per-Shard Integrity:** Compute `shard_hashes: Vec<Hash>` (`blake2sum(&shard)` for all `k + m` shards) and store them in `EcStripeMeta` inside `VersionBlock`. This prevents silent bit-rot from poisoning RS reconstruction.

---

## 3. Additive Metadata & RPC Schema

### 3.1 `BucketParams` (`src/model/bucket_table.rs`)
```rust
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Debug, Default, Serialize, Deserialize)]
pub enum StoragePolicy {
	#[default]
	Replicated,
	ErasureCoded {
		data_shards: u8,      // k (e.g., 4)
		parity_shards: u8,    // m (e.g., 2)
		#[serde(default = "default_ec_min_block_size")]
		min_block_size: usize, // e.g., 65536 (64 KiB)
	},
}

// On BucketParams:
#[serde(default, skip_serializing_if = "StoragePolicy::is_replicated")]
pub storage_policy: StoragePolicy,
```

### 3.2 `VersionBlock` (`src/model/s3/version_table.rs`)
```rust
#[derive(PartialEq, Eq, Ord, PartialOrd, Clone, Debug, Serialize, Deserialize)]
pub struct EcStripeMeta {
	pub data_shards: u8,          // k
	pub parity_shards: u8,        // m
	pub shard_len: u32,           // uniform byte length of each shard
	pub shard_hashes: Vec<Hash>,  // k + m BLAKE2b hashes, indexed 0..(k+m)
}

// On VersionBlock:
#[serde(default, skip_serializing_if = "Option::is_none")]
pub ec_stripe: Option<EcStripeMeta>,
```
- `VersionBlock.hash` remains `blake2sum(unencoded_block)`.
- `VersionBlock.size` remains `unencoded_slice_len`, and `VersionBlock.block_offset` (PR 5) continues to slice `[block_offset .. block_offset + size]` of the reconstructed logical block!

### 3.3 Shard Addressing & Placement (`src/block/`, `src/rpc/`)
- **On-disk shard path:** `<data_dir>/<aa>/<bb>/<stripe_hash_hex>.s<idx:02>` (or `.s<idx:02>.zst` if compressed).
- **Deterministic placement:** Map `stripe_hash` to an ordered list of `>= k + m` distinct storage nodes across distinct zones (extending `LayoutHelper::nodes_of` to take `count: usize` instead of fixed `replication_factor`). Shard `i` (`0 <= i < k + m`) belongs on `nodes[i]`.
- **Refcounting (`BlockRefTable` & `block_local_rc`):**
  - Extend `BlockRef` / `block_local_rc` key (or add a dedicated `shard_local_rc` tree keyed by `(stripe_hash: Hash, shard_idx: u8)` or `shard_hash: Hash` paired with `stripe_hash`) so `BlockManager` tracks per-shard ownership and `RepairWorker` / `ResyncWorker` know which shard index a node should hold.

### 3.4 `BlockRpc` Extensions (`src/block/manager.rs`)
```rust
pub enum BlockRpc {
	// ... existing variants ...
	PutShard {
		stripe_hash: Hash,
		shard_idx: u8,
		header: DataBlockHeader,
	},
	GetShard {
		stripe_hash: Hash,
		shard_idx: u8,
		order_tag: Option<OrderTag>,
	},
	NeedShardQuery {
		stripe_hash: Hash,
		shard_idx: u8,
	},
}
```

---

## 4. Data Flows

```mermaid
flowchart TD
    W["PutObject Block (>= 64 KiB)"] --> E["RS Encode (k data + m parity)"]
    E --> P["Fan-out PutShard(i) to nodes[i] (0 <= i < k+m)"]
    P --> Q{"Ack >= write_quorum (e.g. k+1)?"}
    Q -->|Yes| C["Commit VersionBlock + EcStripeMeta + BlockRefs"]
    Q -->|No| F["Fail request (no metadata commit)"]
```

### 4.1 Write Path
1. Check `cluster_layout.storage_nodes_count() >= k + m` before accepting writes; fail closed if cluster is too small.
2. Encode `k` data + `m` parity shards with `reed-solomon-simd`, compute `shard_hashes[0..k+m]`.
3. Fan out `PutShard` RPCs to `nodes[0..k+m]` in parallel.
4. Require write quorum (`k + m` in `consistent` mode, or `>= k + 1` in `degraded` mode with missing shards queued to `ResyncWorker`).

### 4.2 Healthy Read & `Range: GET` Path
1. For a requested byte range `[start .. end)` within a block:
   - Compute affected data shard indices `first_shard = start / shard_len ..= (end - 1) / shard_len`.
   - Fetch **only** those data shards (`0..k`) from `nodes[idx]` and verify `blake2sum(&shard) == ec_stripe.shard_hashes[idx]`.
   - Concatenate/slice `[start .. end)` — **zero parity reads, zero RS decode CPU**.

### 4.3 Degraded Read & On-The-Fly Reconstruction
1. If any required data shard fails (node down, timeout, or `CorruptData` hash mismatch):
   - Fetch any `k` valid shards from the remaining `k + m` nodes (verifying each against `shard_hashes[idx]`).
   - Run `reed_solomon_simd::decode(k, m, recovered_shards)` to reconstruct the missing data shard(s).
   - Verify reconstructed shard matches `shard_hashes[idx]` before streaming to the S3 client.
   - If `< k` valid shards are reachable, return `500 InternalError` / `MissingBlock`.

---

## 5. Degraded Repair, Scrubbing & Safe Layout Transitions

- **Scrubbing (`ScrubWorker`):** Verifies each local shard file against its expected `shard_hashes[shard_idx]` (and moves corrupt shards to `.corrupted`, queueing repair).
- **Degraded Repair (`ResyncWorker`):**
  - When a node is missing shard `j` (either from a degraded write, scrub corruption, or node replacement), `ResyncWorker` queries `nodes[0..k+m]`, fetches any `k` valid shards, RS-decodes shard `j`, verifies `shard_hashes[j]`, and writes it locally.
- **Layout Rebalance Invariant:**
  - During `LayoutVersion` transitions, `nodes[i]` in the *old* layout must NOT delete its shard until the *new* layout's `nodes[i]` has confirmed `PutShard` (or `>= k + m - 1` shards are durable), ensuring live shard count never drops below `k`.

---

## 6. Testing & Fault-Injection Strategy

| Test Category | What It Verifies |
|---|---|
| **Codec Property Tests** | Arbitrary block sizes (`64 KiB` .. `4 MiB`, odd/unaligned lengths) across `RS(2,1)`, `RS(4,2)`, `RS(6,2)`: drop any `m` shards → exact bit-for-bit reconstruction. |
| **Partial `Range: GET` Tests** | Byte ranges spanning 1 shard, 2 shards, unaligned offsets, and trailing padding boundaries (both healthy and with `m` nodes killed). |
| **Silent Bit-Rot Test** | Corrupt 1 byte in a shard file on disk → read detects `shard_hashes[idx]` mismatch, renames `.corrupted`, reconstructs from `k` peers, and `ResyncWorker` heals the shard. |
| **Simultaneous `m`-Node `SIGKILL` Cluster Test** | 6-node cluster (`RS(4,2)`): upload CAS + FastCDC + ExtentManifest objects, `SIGKILL` 2 nodes simultaneously → verify `GetObject` & `Range:` GETs succeed → restart nodes → wait healthy → verify `ResyncWorker` heals all shards → `SIGKILL` 2 *other* nodes → verify 100% survival. |
| **Layout Rebalance Chaos Test** | Add/remove a 7th node in `RS(4,2)` while reads/writes are active; verify zero `MissingBlock` errors and shard count never drops below `k`. |
| **Throughput Benchmark** | Measure encode/decode MB/s (`reed-solomon-simd`) and compare `RF=3` vs `RS(4,2)` disk usage & write latency. |
