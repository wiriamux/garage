// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use garage_table::crdt::Crdt;
use garage_table::*;
use garage_util::data::{blake2sum, Hash, Uuid};

use crate::s3::object_table::{ChecksumAlgorithm, ChecksumValue};

mod v1 {
	use garage_util::crdt;
	use garage_util::data::Uuid;
	use serde::{Deserialize, Serialize};

	use crate::s3::object_table::{ChecksumAlgorithm, ChecksumValue};

	/// Partition key for the unmaterialized secondary hash index.
	/// Combines bucket, algorithm, raw digest bytes, and exact object byte length
	/// so weak digests cannot collide across different sizes.
	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
	pub struct HashIndexKey {
		pub bucket_id: Uuid,
		pub algo: ChecksumAlgorithm,
		#[serde(with = "serde_bytes")]
		pub digest: Vec<u8>,
		pub size: u64,
	}

	/// Secondary index entry mapping `(bucket_id, algo, digest, size)` + `version_uuid`
	/// to the owning object key and all stored verified checksums.
	#[derive(PartialEq, Eq, Clone, Debug, Serialize, Deserialize)]
	pub struct HashIndexEntry {
		pub key: HashIndexKey,
		pub version_uuid: Uuid,
		pub deleted: crdt::Bool,
		pub object_key: String,
		#[serde(default, skip_serializing_if = "Vec::is_empty")]
		pub checksums: Vec<ChecksumValue>,
	}

	impl garage_util::migrate::InitialFormat for HashIndexEntry {}
}

pub use v1::*;

fn algo_tag(algo: ChecksumAlgorithm) -> u8 {
	match algo {
		ChecksumAlgorithm::Crc32 => 0,
		ChecksumAlgorithm::Crc32c => 1,
		ChecksumAlgorithm::Crc64Nvme => 2,
		ChecksumAlgorithm::Sha1 => 3,
		ChecksumAlgorithm::Sha256 => 4,
		ChecksumAlgorithm::Blake3 => 5,
	}
}

impl PartitionKey for HashIndexKey {
	fn hash(&self) -> Hash {
		let mut buf = Vec::with_capacity(32 + 1 + 8 + self.digest.len() + 8);
		buf.extend_from_slice(self.bucket_id.as_slice());
		buf.push(algo_tag(self.algo));
		buf.extend_from_slice(&(self.digest.len() as u64).to_le_bytes());
		buf.extend_from_slice(&self.digest);
		buf.extend_from_slice(&self.size.to_le_bytes());
		blake2sum(&buf)
	}
}

impl Entry<HashIndexKey, Uuid> for HashIndexEntry {
	fn partition_key(&self) -> &HashIndexKey {
		&self.key
	}
	fn sort_key(&self) -> &Uuid {
		&self.version_uuid
	}
	fn is_tombstone(&self) -> bool {
		self.deleted.get()
	}
}

impl Crdt for HashIndexEntry {
	fn merge(&mut self, other: &Self) {
		self.deleted.merge(&other.deleted);
		// One checksum per algorithm, sorted: replicas must converge to the
		// same bytes whatever the order in which they see the updates
		let mut all = std::mem::take(&mut self.checksums);
		all.extend_from_slice(&other.checksums);
		all.sort();
		all.dedup_by_key(|c| c.algorithm());
		self.checksums = all;
		if other.object_key > self.object_key {
			self.object_key = other.object_key.clone();
		}
	}
}

impl HashIndexEntry {
	/// Build `HashIndexEntry` records for every configured `hash_index_algos`
	/// that has a matching verified checksum in `checksums`.
	pub fn build_for_version(
		bucket_id: Uuid,
		hash_index_algos: &[ChecksumAlgorithm],
		version_uuid: Uuid,
		object_key: &str,
		size: u64,
		checksums: &[ChecksumValue],
		deleted: bool,
	) -> Vec<Self> {
		let mut entries = Vec::new();
		for algo in hash_index_algos {
			if let Some(val) = checksums.iter().find(|c| c.algorithm() == *algo) {
				entries.push(HashIndexEntry {
					key: HashIndexKey {
						bucket_id,
						algo: *algo,
						digest: val.as_bytes().to_vec(),
						size,
					},
					version_uuid,
					deleted: deleted.into(),
					object_key: object_key.to_string(),
					checksums: if deleted {
						Vec::new()
					} else {
						checksums.to_vec()
					},
				});
			}
		}
		entries
	}
}

pub struct HashIndexTable;

impl TableSchema for HashIndexTable {
	const TABLE_NAME: &'static str = "hash_index";

	type P = HashIndexKey;
	type S = Uuid;
	type E = HashIndexEntry;
	type Filter = DeletedFilter;

	fn matches_filter(entry: &Self::E, filter: &Self::Filter) -> bool {
		filter.apply(entry.deleted.get())
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use garage_util::migrate::Migrate;

	#[test]
	fn hash_index_entry_roundtrip_and_crdt_merge() {
		let bucket_id = Uuid::from([1u8; 32]);
		let v1 = Uuid::from([2u8; 32]);
		let sha = ChecksumValue::Sha256([0xaa; 32]);
		let b3 = ChecksumValue::Blake3([0xbb; 32]);

		let mut live = HashIndexEntry {
			key: HashIndexKey {
				bucket_id,
				algo: ChecksumAlgorithm::Blake3,
				digest: b3.as_bytes().to_vec(),
				size: 123,
			},
			version_uuid: v1,
			deleted: false.into(),
			object_key: "obj1".to_string(),
			checksums: vec![sha, b3],
		};

		let tombstone = HashIndexEntry {
			key: live.key.clone(),
			version_uuid: v1,
			deleted: true.into(),
			object_key: "obj1".to_string(),
			checksums: vec![],
		};

		let encoded = live.encode().unwrap();
		let decoded = HashIndexEntry::decode(&encoded).unwrap();
		assert_eq!(decoded, live);

		live.merge(&tombstone);
		assert!(live.deleted.get());
		assert!(live.is_tombstone());
		assert_eq!(live.checksums, vec![sha, b3]);
	}

	#[test]
	fn hash_index_merge_does_not_depend_on_order() {
		let entry = |checksums: Vec<ChecksumValue>, object_key: &str| HashIndexEntry {
			key: HashIndexKey {
				bucket_id: Uuid::from([1u8; 32]),
				algo: ChecksumAlgorithm::Sha256,
				digest: vec![0x11; 32],
				size: 10,
			},
			version_uuid: Uuid::from([2u8; 32]),
			deleted: false.into(),
			object_key: object_key.to_string(),
			checksums,
		};
		let a = entry(vec![ChecksumValue::Blake3([9; 32])], "a");
		let b = entry(
			vec![
				ChecksumValue::Sha256([1; 32]),
				ChecksumValue::Blake3([3; 32]),
			],
			"b",
		);
		let mut ab = a.clone();
		ab.merge(&b);
		let mut ba = b.clone();
		ba.merge(&a);
		assert_eq!(ab, ba);
		assert_eq!(ab.encode().unwrap(), ba.encode().unwrap());
	}

	#[test]
	fn hash_index_key_partition_hash_distinguishes_size_and_algo() {
		let bucket_id = Uuid::from([1u8; 32]);
		let k1 = HashIndexKey {
			bucket_id,
			algo: ChecksumAlgorithm::Sha256,
			digest: vec![0x11; 32],
			size: 10,
		};
		let k2 = HashIndexKey {
			bucket_id,
			algo: ChecksumAlgorithm::Sha256,
			digest: vec![0x11; 32],
			size: 11,
		};
		let k3 = HashIndexKey {
			bucket_id,
			algo: ChecksumAlgorithm::Blake3,
			digest: vec![0x11; 32],
			size: 10,
		};
		assert_ne!(k1.hash(), k2.hash());
		assert_ne!(k1.hash(), k3.hash());
	}
}
