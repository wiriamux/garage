// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(dead_code)]

use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

use base64::prelude::*;
use futures::stream::{self, StreamExt};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub const SAMPLE_SIZES: &[usize] = &[
	0,
	512,
	3071,
	3072,
	16 * 1024,
	64 * 1024,
	256 * 1024,
	2 * 1024 * 1024,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadPattern {
	Compressible,
	Incompressible,
	ShiftedDuplicate { shift: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroundTruthDigest {
	pub key: String,
	pub size: usize,
	pub md5_b64: String,
	pub md5_hex: String,
	pub sha1_b64: String,
	pub sha256_b64: String,
	pub blake3_b64: String,
}

#[derive(Debug, Clone)]
pub struct SamplePayload {
	pub bytes: Vec<u8>,
	pub truth: GroundTruthDigest,
}

fn fill_incompressible(seed: u64, size: usize) -> Vec<u8> {
	let mut buf = vec![0u8; size];
	let mut hasher = blake3::Hasher::new();
	hasher.update(&seed.to_le_bytes());
	hasher.update(&(size as u64).to_le_bytes());
	hasher.finalize_xof().fill(&mut buf);
	buf
}

fn fill_compressible(seed: u64, size: usize) -> Vec<u8> {
	let mut unit = [0u8; 64];
	let tag = format!("GARAGE-COMP-{:016x}-", seed);
	for (i, b) in unit.iter_mut().enumerate() {
		*b = tag.as_bytes()[i % tag.len()];
	}
	let mut buf = Vec::with_capacity(size);
	while buf.len() < size {
		let rem = size - buf.len();
		let take = rem.min(unit.len());
		buf.extend_from_slice(&unit[..take]);
	}
	buf
}

pub fn compute_ground_truth(key: impl Into<String>, bytes: &[u8]) -> GroundTruthDigest {
	let md5_raw = Md5::digest(bytes);
	let sha1_raw = Sha1::digest(bytes);
	let sha256_raw = Sha256::digest(bytes);
	let blake3_raw = blake3::hash(bytes);

	GroundTruthDigest {
		key: key.into(),
		size: bytes.len(),
		md5_b64: BASE64_STANDARD.encode(md5_raw),
		md5_hex: hex::encode(md5_raw),
		sha1_b64: BASE64_STANDARD.encode(sha1_raw),
		sha256_b64: BASE64_STANDARD.encode(sha256_raw),
		blake3_b64: BASE64_STANDARD.encode(blake3_raw.as_bytes()),
	}
}

pub fn generate_payload(
	key: impl Into<String>,
	size: usize,
	seed: u64,
	pattern: PayloadPattern,
) -> SamplePayload {
	let key = key.into();
	let bytes = match pattern {
		PayloadPattern::Compressible => fill_compressible(seed, size),
		PayloadPattern::Incompressible => fill_incompressible(seed, size),
		PayloadPattern::ShiftedDuplicate { shift } => {
			let mut base = fill_incompressible(seed, size);
			if !base.is_empty() {
				let rot = shift % base.len();
				base.rotate_left(rot);
			}
			base
		}
	};
	let truth = compute_ground_truth(key, &bytes);
	SamplePayload { bytes, truth }
}

pub fn generate_standard_suite(seed: u64) -> Vec<SamplePayload> {
	let mut out = Vec::new();
	for (idx, &size) in SAMPLE_SIZES.iter().enumerate() {
		let s = seed.wrapping_add(idx as u64);
		out.push(generate_payload(
			format!("comp-{}", size),
			size,
			s,
			PayloadPattern::Compressible,
		));
		out.push(generate_payload(
			format!("incomp-{}", size),
			size,
			s,
			PayloadPattern::Incompressible,
		));
		if size > 0 {
			out.push(generate_payload(
				format!("shifted-{}", size),
				size,
				s,
				PayloadPattern::ShiftedDuplicate { shift: 13 },
			));
		}
	}
	out
}

pub struct LedgerWriter {
	writer: BufWriter<File>,
}

impl LedgerWriter {
	pub fn create(path: &Path) -> std::io::Result<Self> {
		let file = OpenOptions::new()
			.create(true)
			.write(true)
			.truncate(true)
			.open(path)?;
		Ok(Self {
			writer: BufWriter::new(file),
		})
	}

	pub fn append(&mut self, record: &GroundTruthDigest) -> std::io::Result<()> {
		serde_json::to_writer(&mut self.writer, record).map_err(std::io::Error::other)?;
		self.writer.write_all(b"\n")?;
		self.writer.flush()
	}
}

pub fn write_ledger(path: &Path, records: &[GroundTruthDigest]) -> std::io::Result<()> {
	let mut writer = LedgerWriter::create(path)?;
	for rec in records {
		writer.append(rec)?;
	}
	Ok(())
}

pub fn read_ledger(path: &Path) -> std::io::Result<Vec<GroundTruthDigest>> {
	let file = File::open(path)?;
	let reader = BufReader::new(file);
	let mut records = Vec::new();
	for line in reader.lines() {
		let line = line?;
		if line.trim().is_empty() {
			continue;
		}
		let rec: GroundTruthDigest = serde_json::from_str(&line)
			.map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
		records.push(rec);
	}
	Ok(records)
}

pub async fn run_concurrent_load<F, Fut, T>(
	concurrency: usize,
	items: Vec<SamplePayload>,
	worker: F,
) -> Vec<T>
where
	F: Fn(SamplePayload) -> Fut,
	Fut: Future<Output = T>,
{
	stream::iter(items)
		.map(worker)
		.buffer_unordered(concurrency.max(1))
		.collect()
		.await
}
