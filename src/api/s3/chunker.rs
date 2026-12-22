// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use bytes::{Bytes, BytesMut};
use futures::{Stream, StreamExt};
use garage_model::bucket_table::ChunkingMode;
use garage_net::bytes_buf::BytesBuf;

use crate::error::Error;

/// 256-entry Gear hash table for `FastCDC` (generated deterministically via `SplitMix64`).
const GEAR: [u64; 256] = {
	let mut table = [0u64; 256];
	let mut state: u64 = 0x243f_6a88_85a3_08d3;
	let mut i = 0;
	while i < 256 {
		state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
		let mut z = state;
		z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
		z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
		table[i] = z ^ (z >> 31);
		i += 1;
	}
	table
};

/// Finds the next `FastCDC` cut point in `data`, returning a length in `0..=data.len().min(max_size)`.
///
/// Uses normalized chunking (level 2) with a 64-byte Gear-hash warmup window before `min_size`.
pub fn fastcdc_cut(data: &[u8], min_size: usize, avg_size: usize, max_size: usize) -> usize {
	let len = data.len().min(max_size);
	if len <= min_size {
		return len;
	}

	let bits = (avg_size.max(2) as f64).log2().round() as u32;
	let bits = bits.clamp(1, 62);
	let mask_s = u64::MAX << (64 - (bits + 2).min(63));
	let mask_l = u64::MAX << (64 - bits.saturating_sub(2).max(1));

	let center = avg_size.clamp(min_size, len);

	// Warm up the 64-byte sliding window immediately preceding `min_size`.
	let warmup_start = min_size.saturating_sub(64);
	let mut h: u64 = 0;
	for &b in &data[warmup_start..min_size] {
		h = (h << 1).wrapping_add(GEAR[b as usize]);
	}

	for (i, &b) in data[min_size..center].iter().enumerate() {
		h = (h << 1).wrapping_add(GEAR[b as usize]);
		if (h & mask_s) == 0 {
			return min_size + i + 1;
		}
	}

	for (i, &b) in data[center..len].iter().enumerate() {
		h = (h << 1).wrapping_add(GEAR[b as usize]);
		if (h & mask_l) == 0 {
			return center + i + 1;
		}
	}

	len
}

enum ChunkerInner {
	Fixed {
		block_size: usize,
		buf: BytesBuf,
	},
	FastCdc {
		min_size: usize,
		avg_size: usize,
		max_size: usize,
		buf: BytesMut,
	},
}

pub(crate) struct StreamChunker<S: Stream<Item = Result<Bytes, Error>>> {
	stream: S,
	read_all: bool,
	inner: ChunkerInner,
}

impl<S: Stream<Item = Result<Bytes, Error>> + Unpin> StreamChunker<S> {
	pub(crate) fn with_mode(stream: S, block_size: usize, mode: &ChunkingMode) -> Self {
		let inner = match mode {
			ChunkingMode::Fixed => ChunkerInner::Fixed {
				block_size,
				buf: BytesBuf::new(),
			},
			ChunkingMode::FastCdc {
				min_size,
				avg_size,
				max_size,
			} => ChunkerInner::FastCdc {
				min_size: *min_size,
				avg_size: *avg_size,
				max_size: *max_size,
				buf: BytesMut::with_capacity(*max_size),
			},
		};
		Self {
			stream,
			read_all: false,
			inner,
		}
	}

	pub(crate) fn is_finished(&self) -> bool {
		if !self.read_all {
			return false;
		}
		match &self.inner {
			ChunkerInner::Fixed { buf, .. } => buf.is_empty(),
			ChunkerInner::FastCdc { buf, .. } => buf.is_empty(),
		}
	}

	pub(crate) async fn next(&mut self) -> Result<Option<Bytes>, Error> {
		let target_len = match &self.inner {
			ChunkerInner::Fixed { block_size, .. } => *block_size,
			ChunkerInner::FastCdc { max_size, .. } => *max_size,
		};

		while !self.read_all {
			let current_len = match &self.inner {
				ChunkerInner::Fixed { buf, .. } => buf.len(),
				ChunkerInner::FastCdc { buf, .. } => buf.len(),
			};
			if current_len >= target_len {
				break;
			}
			if let Some(block) = self.stream.next().await {
				let bytes = block?;
				trace!("Body next: {} bytes", bytes.len());
				match &mut self.inner {
					ChunkerInner::Fixed { buf, .. } => buf.extend(bytes),
					ChunkerInner::FastCdc { buf, .. } => buf.extend_from_slice(&bytes),
				}
			} else {
				self.read_all = true;
			}
		}

		match &mut self.inner {
			ChunkerInner::Fixed { block_size, buf } => {
				if buf.is_empty() {
					Ok(None)
				} else {
					Ok(Some(buf.take_max(*block_size)))
				}
			}
			ChunkerInner::FastCdc {
				min_size,
				avg_size,
				max_size,
				buf,
			} => {
				if buf.is_empty() {
					Ok(None)
				} else {
					let cut = fastcdc_cut(buf, *min_size, *avg_size, *max_size);
					Ok(Some(buf.split_to(cut).freeze()))
				}
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::collections::HashSet;

	#[test]
	fn test_fastcdc_bounds_and_determinism() {
		let data: Vec<u8> = (0..512 * 1024)
			.map(|i| ((i * 131 + 17) ^ (i >> 7)) as u8)
			.collect();
		let min = 16_384;
		let avg = 65_536;
		let max = 262_144;

		let mut chunks1 = Vec::new();
		let mut pos = 0;
		while pos < data.len() {
			let cut = fastcdc_cut(&data[pos..], min, avg, max);
			assert!(cut > 0);
			assert!(cut <= max);
			if pos + cut < data.len() {
				assert!(cut >= min);
			}
			chunks1.push(&data[pos..pos + cut]);
			pos += cut;
		}
		assert_eq!(pos, data.len());

		// Re-running on identical input yields identical chunks
		let mut pos2 = 0;
		for c in &chunks1 {
			let cut = fastcdc_cut(&data[pos2..], min, avg, max);
			assert_eq!(cut, c.len());
			pos2 += cut;
		}
	}

	#[test]
	fn test_fastcdc_shift_dedup_ratio() {
		// 4 MiB pseudo-random data
		let size = 4 * 1024 * 1024;
		let mut x: u64 = 0x1234_5678_9abc_def0;
		let mut base = Vec::with_capacity(size);
		for _ in 0..size {
			x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
			base.push((x >> 32) as u8);
		}

		// Shift by +137 bytes prepended
		let mut shifted = vec![0xAAu8; 137];
		shifted.extend_from_slice(&base);

		let chunk_hashes = |buf: &[u8]| -> Vec<garage_util::data::Hash> {
			let mut hashes = Vec::new();
			let mut pos = 0;
			while pos < buf.len() {
				let cut = fastcdc_cut(&buf[pos..], 16_384, 65_536, 262_144);
				hashes.push(garage_util::data::blake2sum(&buf[pos..pos + cut]));
				pos += cut;
			}
			hashes
		};

		let h1 = chunk_hashes(&base);
		let h2 = chunk_hashes(&shifted);

		let set1: HashSet<_> = h1.iter().copied().collect();
		let matched_chunks = h2.iter().filter(|h| set1.contains(h)).count();
		let dedup_ratio = matched_chunks as f64 / h2.len() as f64;
		assert!(
			dedup_ratio > 0.90,
			"expected >90% chunk deduplication on +137B shift, got {:.2}% ({}/{})",
			dedup_ratio * 100.0,
			matched_chunks,
			h2.len()
		);
	}

	#[tokio::test]
	async fn test_fastcdc_edge_sizes_and_stream_chunker() {
		use futures::stream;

		let min = ChunkingMode::DEFAULT_FASTCDC_MIN_SIZE;
		let avg = ChunkingMode::DEFAULT_FASTCDC_AVG_SIZE;
		let max = ChunkingMode::DEFAULT_FASTCDC_MAX_SIZE;
		let mode = ChunkingMode::fast_cdc_default();

		// 0 B
		assert_eq!(fastcdc_cut(&[], min, avg, max), 0);
		let mut chunker = StreamChunker::with_mode(
			stream::iter(Vec::<Result<Bytes, Error>>::new()),
			1024 * 1024,
			&mode,
		);
		assert!(chunker.next().await.unwrap().is_none());
		assert!(chunker.is_finished());

		// 1 B, 3071 B, 3072 B, exact min_size, exact max_size, max_size + 1
		for len in [1usize, 3071, 3072, min, max, max + 1] {
			let payload: Vec<u8> = (0..len)
				.map(|i| (i.wrapping_mul(73) ^ (i >> 5)) as u8)
				.collect();
			// Feed in 1 KiB stream pieces to exercise buffering across boundaries
			let pieces: Vec<Result<Bytes, Error>> = payload
				.chunks(1024)
				.map(|c| Ok(Bytes::copy_from_slice(c)))
				.collect();
			let mut chunker = StreamChunker::with_mode(stream::iter(pieces), 1024 * 1024, &mode);

			let mut reassembled = Vec::with_capacity(len);
			let mut chunks = Vec::new();
			while let Some(c) = chunker.next().await.unwrap() {
				chunks.push(c.len());
				reassembled.extend_from_slice(&c);
			}
			assert!(chunker.is_finished());
			assert_eq!(reassembled, payload, "mismatch for len={len}");
			if len <= min {
				assert_eq!(chunks, vec![len]);
			} else {
				for (idx, &clen) in chunks.iter().enumerate() {
					assert!(clen <= max);
					if idx + 1 < chunks.len() {
						assert!(clen >= min);
					}
				}
			}
		}

		// Verify is_finished() is false when first chunk < INLINE_THRESHOLD (e.g. custom min_size=1024)
		let small_mode = ChunkingMode::FastCdc {
			min_size: 1024,
			avg_size: 2048,
			max_size: 4096,
		};
		let payload = vec![0xABu8; 8192];
		let pieces: Vec<Result<Bytes, Error>> = payload
			.chunks(512)
			.map(|c| Ok(Bytes::copy_from_slice(c)))
			.collect();
		let mut chunker = StreamChunker::with_mode(stream::iter(pieces), 1024 * 1024, &small_mode);
		let first = chunker.next().await.unwrap().unwrap();
		assert!(first.len() >= 1024 && first.len() <= 4096);
		if first.len() < payload.len() {
			assert!(!chunker.is_finished());
		}
	}
}
