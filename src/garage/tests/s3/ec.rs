// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Erasure coding on a real three node cluster, over real processes and the
//! S3 API: `docs/adr/ADR-003-erasure-coding.md`, sections 5, 6 and 10.

use std::path::{Path, PathBuf};

use crate::common::cluster::{ClusterNode, TestCluster};
use crate::common::verifiable_load::{generate_payload, PayloadPattern};
use http_body_util::BodyExt;
use hyper::{Method, StatusCode};

/// Run the CLI; on failure, say what it printed
/// Run the `garage` CLI against a node. A command which does not return in
/// three minutes is killed and counts as failed, so that a node which stopped
/// answering fails the test instead of hanging the whole suite.
fn garage(node: &ClusterNode, args: &[&str]) -> std::process::Output {
	let mut child = node
		.command()
		.args(args)
		.stdout(std::process::Stdio::piped())
		.stderr(std::process::Stdio::piped())
		.spawn()
		.unwrap();
	let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
	let mut timed_out = false;
	while child.try_wait().unwrap().is_none() {
		if std::time::Instant::now() > deadline {
			timed_out = true;
			let _ = child.kill();
			break;
		}
		std::thread::sleep(std::time::Duration::from_millis(100));
	}
	let out = child.wait_with_output().unwrap();
	if timed_out {
		eprintln!("garage {:?} did not return in 180 s: killed", args);
	}
	if !out.status.success() {
		eprintln!(
			"garage {:?} failed:\n{}{}",
			args,
			String::from_utf8_lossy(&out.stdout),
			String::from_utf8_lossy(&out.stderr)
		);
	}
	out
}

fn shard_files(node: &ClusterNode) -> Vec<PathBuf> {
	let dir: PathBuf = Path::new(&node.path).join("data").join("ec-shards");
	match std::fs::read_dir(&dir) {
		Ok(rd) => rd
			.map(|e| e.unwrap().path())
			.filter(|p| {
				p.to_string_lossy()
					.rsplit('.')
					.next()
					.is_some_and(|ext| ext.starts_with('s') && ext[1..].parse::<u8>().is_ok())
			})
			.collect(),
		Err(_) => vec![],
	}
}

async fn put(
	cluster: &TestCluster,
	node: usize,
	bucket: &str,
	key: &str,
	body: &[u8],
) -> StatusCode {
	cluster
		.requester(node)
		.builder(bucket.to_string())
		.method(Method::PUT)
		.path(key)
		.body(body.to_vec())
		.send()
		.await
		.unwrap()
		.status()
}

async fn get(cluster: &TestCluster, node: usize, bucket: &str, key: &str) -> (StatusCode, Vec<u8>) {
	let resp = cluster
		.requester(node)
		.builder(bucket.to_string())
		.method(Method::GET)
		.path(key)
		.send()
		.await
		.unwrap();
	let status = resp.status();
	let body = resp
		.into_body()
		.collect()
		.await
		.unwrap()
		.to_bytes()
		.to_vec();
	(status, body)
}

#[tokio::test]
async fn test_3node_erasure_coding_write_read_loss_and_bit_rot() {
	let cluster = TestCluster::start(3, "lmdb").await;
	let n0 = &cluster.nodes[0];

	// Ask for 2 data + 1 parity shards: three zones, one slot in each
	// the nodes announce what they serve by gossip: the first tries may be
	// refused because a node has not reported yet, which is the safe answer
	let mut out = garage(n0, &["layout", "config", "--erasure-coding", "2+1"]);
	for _ in 0..30 {
		if out.status.success() {
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(2)).await;
		out = garage(n0, &["layout", "config", "--erasure-coding", "2+1"]);
	}
	assert!(out.status.success(), "{:?}", out);
	let out = garage(n0, &["layout", "apply", "--version", "2"]);
	assert!(out.status.success(), "{:?}", out);
	cluster.wait_healthy().await;

	let bucket = cluster.create_bucket("ec-cluster");
	// refused until the layout has the shape: a different one is rejected
	let bad = garage(
		n0,
		&[
			"bucket",
			"set-storage",
			&bucket,
			"--storage-policy",
			"erasure:4+2",
		],
	);
	assert!(
		!bad.status.success(),
		"a policy the layout cannot hold was accepted"
	);
	let ok = garage(
		n0,
		&[
			"bucket",
			"set-storage",
			&bucket,
			"--storage-policy",
			"erasure:2+1,1024",
		],
	);
	assert!(ok.status.success(), "{:?}", ok);
	let info = garage(n0, &["bucket", "info", &bucket]);
	assert!(
		String::from_utf8_lossy(&info.stdout).contains("erasure coding 2+1"),
		"{:?}",
		info
	);

	// Write on one node, read on another
	let data = generate_payload("ec.bin", 3_000_000, 7, PayloadPattern::Incompressible).bytes;
	assert_eq!(
		put(&cluster, 0, &bucket, "ec.bin", &data).await,
		StatusCode::OK
	);
	let (status, back) = get(&cluster, 1, &bucket, "ec.bin").await;
	assert_eq!(status, StatusCode::OK);
	assert!(
		back == data,
		"the object read back differs from what was written"
	);

	// Every block is three shards, one on each node, and no whole replicas
	let counts: Vec<usize> = cluster.nodes.iter().map(|n| shard_files(n).len()).collect();
	assert!(
		counts[0] >= 3 && counts.iter().all(|c| *c == counts[0]),
		"{:?}",
		counts
	);

	// Compressible data is stored compressed: its shards are a fraction of it
	let bytes_on_disk = |cluster: &TestCluster| -> u64 {
		cluster
			.nodes
			.iter()
			.flat_map(shard_files)
			.map(|p| std::fs::metadata(p).unwrap().len())
			.sum()
	};
	let disk_before = bytes_on_disk(&cluster);
	let squashy = generate_payload("sq.bin", 3_000_000, 5, PayloadPattern::Compressible).bytes;
	assert_eq!(
		put(&cluster, 2, &bucket, "sq.bin", &squashy).await,
		StatusCode::OK
	);
	let grown = bytes_on_disk(&cluster) - disk_before;
	// three blocks, each cut into 2 + 1 shards, would take 4.5 MB if stored as they are
	assert!(
		grown < 1_500_000,
		"compressible data was stored uncompressed: {} bytes",
		grown
	);
	let (status, back) = get(&cluster, 0, &bucket, "sq.bin").await;
	assert_eq!(status, StatusCode::OK);
	assert!(
		back == squashy,
		"the compressed object reads back differently"
	);

	// A ranged copy reuses the stored blocks, shards included: it reads back
	// the same and writes no new shard file (blocks it would write afresh, as
	// when the encryption changes, go to the bucket's policy in `copy.rs`)
	let shards_before: usize = cluster.nodes.iter().map(|n| shard_files(n).len()).sum();
	let tag = |xml: &str, t: &str| {
		let open = format!("<{t}>");
		let start = xml.find(&open).unwrap() + open.len();
		let end = xml[start..].find(&format!("</{t}>")).unwrap() + start;
		xml[start..end].to_string()
	};
	let body_text = |r: hyper::Response<_>| async move {
		String::from_utf8(
			http_body_util::BodyExt::collect(r.into_body())
				.await
				.unwrap_or_else(|_| panic!("body"))
				.to_bytes()
				.to_vec(),
		)
		.unwrap()
	};
	let init = cluster
		.requester(0)
		.builder(bucket.clone())
		.method(Method::POST)
		.path("copied.bin")
		.query_param("uploads", None::<&str>)
		.send()
		.await
		.unwrap();
	let upload_id = tag(&body_text(init).await, "UploadId");
	let part = cluster
		.requester(0)
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("copied.bin")
		.query_param("partNumber", Some("1"))
		.query_param("uploadId", Some(&upload_id))
		.signed_header("x-amz-copy-source", format!("/{}/ec.bin", bucket))
		.signed_header("x-amz-copy-source-range", "bytes=500000-1799999")
		.send()
		.await
		.unwrap();
	assert_eq!(part.status(), StatusCode::OK);
	let etag = tag(&body_text(part).await, "ETag");
	let done = cluster
		.requester(0)
		.builder(bucket.clone())
		.method(Method::POST)
		.path("copied.bin")
		.query_param("uploadId", Some(&upload_id))
		.body(
			format!(
				"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part></CompleteMultipartUpload>",
				etag
			)
			.into_bytes(),
		)
		.send()
		.await
		.unwrap();
	assert_eq!(done.status(), StatusCode::OK);
	let (status, copied) = get(&cluster, 1, &bucket, "copied.bin").await;
	assert_eq!(status, StatusCode::OK);
	assert!(
		copied == data[500_000..1_800_000],
		"the copy differs from its source range"
	);
	let shards_after: usize = cluster.nodes.iter().map(|n| shard_files(n).len()).sum();
	assert_eq!(
		shards_after, shards_before,
		"a zero-copy range copy wrote shard files"
	);

	// A copy into an encrypted object cannot reuse the stored blocks: it
	// writes new ones, and they go to the bucket's policy
	const KEY: &str = "u8zCfnEyt5Imo/krN+sxA1DQXxLWtPJavU6T6gOVj1Y=";
	const KEY_MD5: &str = "jMGbs3GyZkYjJUP6q5jA7g==";
	let before: usize = cluster.nodes.iter().map(|n| shard_files(n).len()).sum();
	let enc_copy = cluster
		.requester(1)
		.builder(bucket.clone())
		.method(Method::PUT)
		.path("enc-copy.bin")
		.signed_header("x-amz-copy-source", format!("/{}/ec.bin", bucket))
		.signed_header("x-amz-server-side-encryption-customer-algorithm", "AES256")
		.signed_header("x-amz-server-side-encryption-customer-key", KEY)
		.signed_header("x-amz-server-side-encryption-customer-key-md5", KEY_MD5)
		.send()
		.await
		.unwrap();
	assert_eq!(enc_copy.status(), StatusCode::OK);
	let after: usize = cluster.nodes.iter().map(|n| shard_files(n).len()).sum();
	assert!(
		after > before,
		"the blocks of the encrypted copy were not stored as shards: {} then {}",
		before,
		after
	);
	let read = cluster
		.requester(2)
		.builder(bucket.clone())
		.method(Method::GET)
		.path("enc-copy.bin")
		.signed_header("x-amz-server-side-encryption-customer-algorithm", "AES256")
		.signed_header("x-amz-server-side-encryption-customer-key", KEY)
		.signed_header("x-amz-server-side-encryption-customer-key-md5", KEY_MD5)
		.send()
		.await
		.unwrap();
	assert_eq!(read.status(), StatusCode::OK);
	let read = read
		.into_body()
		.collect()
		.await
		.unwrap()
		.to_bytes()
		.to_vec();
	assert!(read == data, "the encrypted copy reads back differently");

	// One node lost: reads rebuild from the others
	cluster.kill_node(2);
	let (status, back) = get(&cluster, 0, &bucket, "ec.bin").await;
	assert_eq!(status, StatusCode::OK);
	assert!(
		back == data,
		"a read with one node down returned other data"
	);
	// ... and a write is not acknowledged below full protection
	let other = generate_payload("ec2.bin", 2_000_000, 8, PayloadPattern::Incompressible).bytes;
	assert_ne!(
		put(&cluster, 0, &bucket, "ec2.bin", &other).await,
		StatusCode::OK,
		"a write was acknowledged with a shard missing"
	);
	cluster.restart_node(2);
	cluster.wait_healthy().await;
	assert_eq!(
		put(&cluster, 0, &bucket, "ec2.bin", &other).await,
		StatusCode::OK
	);

	// Bit rot: flip one bit in a shard on disk. It is never returned.
	let victim = shard_files(&cluster.nodes[1])[0].clone();
	let original = std::fs::read(&victim).unwrap();
	let mut bytes = original.clone();
	let mid = bytes.len() / 2;
	bytes[mid] ^= 0x04;
	std::fs::write(&victim, bytes).unwrap();
	for node in 0..3 {
		let (status, back) = get(&cluster, node, &bucket, "ec.bin").await;
		assert_eq!(status, StatusCode::OK);
		assert!(back == data, "node {} returned damaged data", node);
	}
	// A block of `ec.bin` is set aside when it is read, any other when the
	// scrub reaches it; the repair worker then puts back the same bytes. The
	// next step must wait for that: damage in two shards of one block could
	// not be repaired.
	let mut mended = false;
	for _ in 0..90 {
		if std::fs::read(&victim).is_ok_and(|b| b == original) {
			mended = true;
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(1)).await;
	}
	assert!(mended, "the damaged shard was not rebuilt as it was");

	// Silent damage nobody reads: the scrub finds it, sets the file aside,
	// and the repair worker puts back exactly the bytes which were there
	let quiet = shard_files(&cluster.nodes[2])
		.into_iter()
		.find(|p| std::fs::read(p).is_ok_and(|b| b.len() > 1000))
		.unwrap();
	let good = std::fs::read(&quiet).unwrap();
	let mut hurt = good.clone();
	let at = hurt.len() - 7;
	hurt[at] ^= 0x10;
	std::fs::write(&quiet, &hurt).unwrap();
	let mut healed = false;
	for _ in 0..90 {
		if std::fs::read(&quiet).is_ok_and(|b| b == good) {
			healed = true;
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(1)).await;
	}
	assert!(
		healed,
		"silent damage was not found and repaired: node 2 {}; files {:?}",
		std::fs::read_to_string(cluster.nodes[2].path.join("stderr.log"))
			.unwrap_or_default()
			.lines()
			.rev()
			.filter(|l| l.contains("shard"))
			.take(2)
			.collect::<Vec<_>>()
			.join(" | "),
		cluster
			.nodes
			.iter()
			.map(|n| {
				std::fs::read_dir(n.path.join("data").join("ec-shards"))
					.unwrap()
					.map(|e| {
						let name = e.unwrap().file_name().to_string_lossy().to_string();
						format!("{}{}", &name[..8], &name[64..])
					})
					.collect::<Vec<_>>()
			})
			.collect::<Vec<_>>()
	);

	// Every shard of a node lost outright (a disk replaced): the repair
	// worker rebuilds the ones which are referenced from the others. A shard
	// left by the refused write above has no reference and is not rebuilt, so
	// the wait is for the three blocks of `ec.bin`, not for every file.
	let all = shard_files(&cluster.nodes[0]);
	for f in &all {
		std::fs::remove_file(f).unwrap();
	}
	let mut back = false;
	for _ in 0..120 {
		if shard_files(&cluster.nodes[0]).len() >= 3 {
			back = true;
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(1)).await;
	}
	assert!(back, "the missing shards were not rebuilt");
	tokio::time::sleep(std::time::Duration::from_secs(5)).await;
	// ... and they are the right ones: with another node down, the object is
	// read from the rebuilt shards and one other
	cluster.kill_node(1);
	let (status, again) = get(&cluster, 0, &bucket, "ec.bin").await;
	assert_eq!(status, StatusCode::OK);
	assert!(
		again == data,
		"the rebuilt shards do not give back the object"
	);
}

#[tokio::test]
async fn test_4node_erasure_coding_degraded_ack_and_repair() {
	// 2 data + 2 parity shards on four nodes; `ec_degraded_ack` lets a write
	// through with one shard missing
	let cluster = TestCluster::start_with_config(4, "lmdb", "", "ec_degraded_ack = true").await;
	let n0 = &cluster.nodes[0];
	let mut out = garage(n0, &["layout", "config", "--erasure-coding", "2+2"]);
	for _ in 0..30 {
		if out.status.success() {
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(2)).await;
		out = garage(n0, &["layout", "config", "--erasure-coding", "2+2"]);
	}
	assert!(out.status.success(), "{:?}", out);
	assert!(garage(n0, &["layout", "apply", "--version", "2"])
		.status
		.success());
	cluster.wait_healthy().await;

	let bucket = cluster.create_bucket("ec-degraded");
	let set = garage(
		n0,
		&[
			"bucket",
			"set-storage",
			&bucket,
			"--storage-policy",
			"erasure:2+2,1024",
		],
	);
	assert!(set.status.success(), "{:?}", set);

	// a node is away: the write is acknowledged with its shard missing
	cluster.kill_node(3);
	let data = generate_payload("deg.bin", 1_500_000, 11, PayloadPattern::Incompressible).bytes;
	assert_eq!(
		put(&cluster, 0, &bucket, "deg.bin", &data).await,
		StatusCode::OK
	);
	let held: usize = cluster.nodes[..3]
		.iter()
		.map(|n| shard_files(n).len())
		.sum();
	let blocks = held / 3;
	assert!(blocks >= 1, "no shards were written");
	let (status, back) = get(&cluster, 1, &bucket, "deg.bin").await;
	assert_eq!(status, StatusCode::OK);
	assert!(back == data, "the object differs");

	// the node returns: the repair worker gives it the shards it missed
	cluster.restart_node(3);
	cluster.wait_healthy().await;
	// (the node learns which shards it should hold from the table which
	// records the references; that is the table's anti-entropy, every ten
	// minutes, or at once when asked)
	let sync = garage(&cluster.nodes[0], &["repair", "--yes", "tables"]);
	assert!(sync.status.success(), "{:?}", sync);
	let mut healed = false;
	for _ in 0..120 {
		if shard_files(&cluster.nodes[3]).len() >= blocks {
			healed = true;
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(1)).await;
	}
	assert!(healed, "the returning node was not given its shards");

	// the counters say what happened: a write acknowledged with a shard
	// missing on the node which took it, a shard rebuilt on the node which
	// came back
	let metric = |node: usize, name: &'static str| {
		let url = format!("{}/metrics", cluster.nodes[node].admin_uri());
		let client = cluster.admin_client.clone();
		async move {
			let text = client.get(url).send().await.unwrap().text().await.unwrap();
			text.lines()
				.find(|l| l.starts_with(name))
				.and_then(|l| l.rsplit(' ').next())
				.and_then(|v| v.parse::<f64>().ok())
				.unwrap_or(0.0)
		}
	};
	assert!(
		metric(0, "block_ec_degraded_writes").await >= 1.0,
		"the degraded write was not counted"
	);
	assert!(
		metric(3, "block_ec_shards_rebuilt").await >= 1.0,
		"the rebuilt shards were not counted"
	);
	// nothing is left missing once the repair is done
	let status = garage(&cluster.nodes[0], &["status"]);
	assert!(
		!String::from_utf8_lossy(&status.stdout).contains("under-protected"),
		"{}",
		String::from_utf8_lossy(&status.stdout)
	);

	// one more node lost, and the object is read through the node which
	// came back, whose shard was rebuilt
	// (first wait until the node which came back has the object's metadata,
	// which it missed while away: that is the table synchronization, not the
	// shards)
	let mut synced = false;
	for _ in 0..90 {
		if get(&cluster, 3, &bucket, "deg.bin").await.0 == StatusCode::OK {
			synced = true;
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(1)).await;
	}
	assert!(
		synced,
		"the node which came back never learned of the object"
	);
	cluster.kill_node(0);
	let (status, back) = get(&cluster, 3, &bucket, "deg.bin").await;
	assert_eq!(status, StatusCode::OK);
	assert!(back == data, "the object differs after the repair");
}

#[tokio::test]
async fn test_4node_erasure_coding_node_removed_shards_move() {
	// 2 data + 1 parity shards over four nodes; one node is taken out of the
	// layout: the shards it held are handed to the nodes which take its slots
	let cluster = TestCluster::start(4, "lmdb").await;
	let n0 = &cluster.nodes[0];
	let mut out = garage(n0, &["layout", "config", "--erasure-coding", "2+1"]);
	for _ in 0..30 {
		if out.status.success() {
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(2)).await;
		out = garage(n0, &["layout", "config", "--erasure-coding", "2+1"]);
	}
	assert!(out.status.success(), "{:?}", out);
	assert!(garage(n0, &["layout", "apply", "--version", "2"])
		.status
		.success());
	cluster.wait_healthy().await;

	let bucket = cluster.create_bucket("ec-move");
	let set = garage(
		n0,
		&[
			"bucket",
			"set-storage",
			&bucket,
			"--storage-policy",
			"erasure:2+1,1024",
		],
	);
	assert!(set.status.success(), "{:?}", set);
	let mut keys = vec![];
	for i in 0..6u64 {
		let data = generate_payload(
			format!("m{i}.bin"),
			1_200_000,
			40 + i,
			PayloadPattern::Incompressible,
		)
		.bytes;
		assert_eq!(
			put(&cluster, 0, &bucket, &format!("m{i}.bin"), &data).await,
			StatusCode::OK
		);
		keys.push((format!("m{i}.bin"), data));
	}
	let blocks: usize = cluster
		.nodes
		.iter()
		.map(|n| shard_files(n).len())
		.sum::<usize>()
		/ 3;

	// take the node which holds the most shards out of the layout
	let leaving = (1..4)
		.max_by_key(|i| shard_files(&cluster.nodes[*i]).len())
		.unwrap();
	assert!(!shard_files(&cluster.nodes[leaving]).is_empty());
	let out = garage(n0, &["layout", "remove", &cluster.nodes[leaving].short_id]);
	assert!(out.status.success(), "{:?}", out);
	let out = garage(n0, &["layout", "apply", "--version", "3"]);
	assert!(out.status.success(), "{:?}", out);

	// the three nodes which stay each end up with a shard of every block
	let staying: Vec<usize> = (0..4).filter(|i| *i != leaving).collect();
	let mut moved = false;
	for _ in 0..240 {
		let counts: Vec<usize> = staying
			.iter()
			.map(|i| shard_files(&cluster.nodes[*i]).len())
			.collect();
		if counts.iter().all(|c| *c >= blocks) {
			moved = true;
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(1)).await;
	}
	assert!(
		moved,
		"the shards did not reach the nodes which stay: {:?}",
		staying
			.iter()
			.map(|i| shard_files(&cluster.nodes[*i]).len())
			.collect::<Vec<_>>()
	);

	// the node which left is gone, and every object is still whole
	cluster.kill_node(leaving);
	for (key, data) in &keys {
		let (status, back) = get(&cluster, staying[0], &bucket, key).await;
		assert_eq!(status, StatusCode::OK, "{}", key);
		assert!(&back == data, "{} differs after the move", key);
	}
}

#[tokio::test]
async fn test_3node_erasure_coding_concurrent_writers() {
	let cluster = TestCluster::start(3, "lmdb").await;
	let n0 = &cluster.nodes[0];
	let mut out = garage(n0, &["layout", "config", "--erasure-coding", "2+1"]);
	for _ in 0..30 {
		if out.status.success() {
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(2)).await;
		out = garage(n0, &["layout", "config", "--erasure-coding", "2+1"]);
	}
	assert!(out.status.success(), "{:?}", out);
	assert!(garage(n0, &["layout", "apply", "--version", "2"])
		.status
		.success());
	cluster.wait_healthy().await;
	let bucket = cluster.create_bucket("ec-concurrent");
	assert!(garage(
		n0,
		&[
			"bucket",
			"set-storage",
			&bucket,
			"--storage-policy",
			"erasure:2+1,1024"
		]
	)
	.status
	.success());

	// Twelve writers on the three nodes at once: four distinct contents, each
	// written under three keys, so that the same block is written by several
	// nodes at the same moment, and one key is overwritten from two nodes
	let contents: Vec<Vec<u8>> = (0..4u64)
		.map(|i| {
			generate_payload(
				format!("c{i}"),
				900_000,
				70 + i,
				PayloadPattern::Incompressible,
			)
			.bytes
		})
		.collect();
	let mut writes = vec![];
	for w in 0..12usize {
		let (c, bucket) = (&contents[w % 4], &bucket);
		let cluster = &cluster;
		writes.push(async move {
			let key = if w < 10 {
				format!("k{w}")
			} else {
				"contested".to_string()
			};
			(
				key.clone(),
				c.clone(),
				put(cluster, w % 3, bucket, &key, c).await,
			)
		});
	}
	let results = futures::future::join_all(writes).await;
	for (key, _, status) in &results {
		assert_eq!(*status, StatusCode::OK, "{}", key);
	}
	for (key, data, _) in results.iter().filter(|(k, _, _)| k != "contested") {
		for node in 0..3 {
			let (status, back) = get(&cluster, node, &bucket, key).await;
			assert_eq!(status, StatusCode::OK);
			assert!(&back == data, "{} differs when read on node {}", key, node);
		}
	}
	// the contested key holds one of the two contents written to it, whole,
	// and the same from every node
	let candidates: Vec<&Vec<u8>> = results
		.iter()
		.filter(|(k, _, _)| k == "contested")
		.map(|(_, d, _)| d)
		.collect();
	let (_, first) = get(&cluster, 0, &bucket, "contested").await;
	assert!(
		candidates.iter().any(|c| **c == first),
		"the contested key holds neither write"
	);
	for node in 1..3 {
		let (_, other) = get(&cluster, node, &bucket, "contested").await;
		assert!(other == first, "nodes disagree on the contested key");
	}

	// four distinct blocks (900 kB each is one block): one shard of each on
	// every node, however many writers wrote it
	let counts: Vec<usize> = cluster.nodes.iter().map(|n| shard_files(n).len()).collect();
	assert!(counts.iter().all(|c| *c == 4), "{:?}", counts);
}

#[tokio::test]
async fn test_4node_erasure_coding_node_leaves_and_comes_back() {
	// A node leaves the layout, its shards move, and it joins again: every
	// object stays whole through both changes, read from every node
	let cluster = TestCluster::start(4, "lmdb").await;
	let n0 = &cluster.nodes[0];
	let mut out = garage(n0, &["layout", "config", "--erasure-coding", "2+1"]);
	for _ in 0..30 {
		if out.status.success() {
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(2)).await;
		out = garage(n0, &["layout", "config", "--erasure-coding", "2+1"]);
	}
	assert!(out.status.success(), "{:?}", out);
	assert!(garage(n0, &["layout", "apply", "--version", "2"])
		.status
		.success());
	cluster.wait_healthy().await;
	let bucket = cluster.create_bucket("ec-rejoin");
	assert!(garage(
		n0,
		&[
			"bucket",
			"set-storage",
			&bucket,
			"--storage-policy",
			"erasure:2+1,1024"
		]
	)
	.status
	.success());

	let mut keys = vec![];
	for i in 0..5u64 {
		let name = format!("r{i}.bin");
		let data = generate_payload(
			name.clone(),
			1_100_000,
			90 + i,
			PayloadPattern::Incompressible,
		)
		.bytes;
		assert_eq!(
			put(&cluster, 0, &bucket, &name, &data).await,
			StatusCode::OK
		);
		keys.push((name, data));
	}
	let blocks: usize = cluster
		.nodes
		.iter()
		.map(|n| shard_files(n).len())
		.sum::<usize>()
		/ 3;

	let leaving = 3;
	assert!(
		garage(n0, &["layout", "remove", &cluster.nodes[leaving].short_id])
			.status
			.success()
	);
	assert!(garage(n0, &["layout", "apply", "--version", "3"])
		.status
		.success());
	let staying = [0usize, 1, 2];
	let mut moved = false;
	for _ in 0..240 {
		if staying
			.iter()
			.all(|i| shard_files(&cluster.nodes[*i]).len() >= blocks)
		{
			moved = true;
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(1)).await;
	}
	assert!(moved, "the shards did not reach the three nodes which stay");

	// the node joins again, in its zone
	let back = garage(
		n0,
		&[
			"layout",
			"assign",
			&cluster.nodes[leaving].short_id,
			"-c",
			"1G",
			"-z",
			&cluster.nodes[leaving].zone,
		],
	);
	assert!(back.status.success(), "{:?}", back);
	assert!(garage(n0, &["layout", "apply", "--version", "4"])
		.status
		.success());
	// while the layout settles a read may fail now and then: reads must
	// succeed and be exact within two minutes. A failure is printed with the
	// nodes' logs, since a client would see it.
	for node in 0..4 {
		for (key, data) in &keys {
			let mut last = String::new();
			let mut good = false;
			for _ in 0..60 {
				let resp = cluster
					.requester(node)
					.builder(bucket.clone())
					.method(Method::GET)
					.path(key)
					.send()
					.await;
				match resp {
					Ok(r) if r.status() == StatusCode::OK => match r.into_body().collect().await {
						Ok(b) => {
							let got = b.to_bytes().to_vec();
							assert!(
								&got == data,
								"{} differs on node {} after the node came back",
								key,
								node
							);
							good = true;
							break;
						}
						Err(e) => last = format!("body: {}", e),
					},
					Ok(r) => last = format!("status {}", r.status()),
					Err(e) => last = format!("request: {}", e),
				}
				eprintln!("REJOIN-READ-FAILED {} on node {}: {}", key, node, last);
				for n in 0..4 {
					for f in ["stdout.log", "stderr.log"] {
						if let Ok(t) = std::fs::read_to_string(cluster.nodes[n].path.join(f)) {
							for l in t.lines().rev().take(40) {
								if l.contains("WARN") || l.contains("ERROR") {
									eprintln!("REJOIN-LOG node {}: {}", n, l);
								}
							}
						}
					}
				}
				tokio::time::sleep(std::time::Duration::from_secs(2)).await;
			}
			assert!(
				good,
				"{} on node {} never read back whole: {}",
				key, node, last
			);
		}
	}
	// and writes still go through, and reach the node which came back
	let fresh = generate_payload("after.bin", 1_100_000, 99, PayloadPattern::Incompressible).bytes;
	assert_eq!(
		put(&cluster, 1, &bucket, "after.bin", &fresh).await,
		StatusCode::OK
	);
	let (status, got) = get(&cluster, 3, &bucket, "after.bin").await;
	assert_eq!(status, StatusCode::OK);
	assert!(got == fresh);
}

#[tokio::test]
async fn test_6node_erasure_coding_a_whole_zone_is_lost() {
	// Three zones of two nodes, 4 data + 2 parity shards: a zone holds two
	// shards, which is all the parity can lose. Every object must still read
	// with both nodes of a zone gone.
	let cluster = TestCluster::start(6, "lmdb").await;
	let n0 = &cluster.nodes[0];
	// pair the nodes: (0,1) dc1, (2,3) dc2, (4,5) dc3
	for (node, zone) in [
		(0usize, "dc1"),
		(1, "dc1"),
		(2, "dc2"),
		(3, "dc2"),
		(4, "dc3"),
		(5, "dc3"),
	] {
		let out = garage(
			n0,
			&[
				"layout",
				"assign",
				&cluster.nodes[node].short_id,
				"-c",
				"1G",
				"-z",
				zone,
			],
		);
		assert!(out.status.success(), "{:?}", out);
	}
	let mut out = garage(n0, &["layout", "config", "--erasure-coding", "4+2"]);
	for _ in 0..30 {
		if out.status.success() {
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(2)).await;
		out = garage(n0, &["layout", "config", "--erasure-coding", "4+2"]);
	}
	assert!(out.status.success(), "{:?}", out);
	let out = garage(n0, &["layout", "apply", "--version", "2"]);
	assert!(out.status.success(), "{:?}", out);
	cluster.wait_healthy().await;
	let bucket = cluster.create_bucket("ec-zone");
	let set = garage(
		n0,
		&[
			"bucket",
			"set-storage",
			&bucket,
			"--storage-policy",
			"erasure:4+2,1024",
		],
	);
	assert!(set.status.success(), "{:?}", set);

	let mut keys = vec![];
	for i in 0..4u64 {
		let name = format!("z{i}.bin");
		let data = generate_payload(
			name.clone(),
			1_300_000,
			120 + i,
			PayloadPattern::Incompressible,
		)
		.bytes;
		assert_eq!(
			put(&cluster, 2 * (i as usize % 3), &bucket, &name, &data).await,
			StatusCode::OK
		);
		keys.push((name, data));
	}
	// every block has a shard on each of the six nodes
	let counts: Vec<usize> = cluster.nodes.iter().map(|n| shard_files(n).len()).collect();
	assert!(
		counts.iter().all(|c| *c == counts[0] && *c >= 4),
		"{:?}",
		counts
	);

	// zone dc2 is gone
	cluster.kill_node(2);
	cluster.kill_node(3);
	for (key, data) in &keys {
		for node in [0usize, 4] {
			let resp = cluster
				.requester(node)
				.builder(bucket.clone())
				.method(Method::GET)
				.path(key)
				.send()
				.await;
			let diag = || {
				["stdout.log", "stderr.log"]
					.iter()
					.flat_map(|f| {
						std::fs::read_to_string(cluster.nodes[node].path.join(f))
							.unwrap_or_default()
							.lines()
							.rev()
							.take(12)
							.map(|l| l.to_string())
							.collect::<Vec<_>>()
					})
					.collect::<Vec<_>>()
					.join("\n")
			};
			let resp =
				resp.unwrap_or_else(|e| panic!("{} on node {}: {}\n{}", key, node, e, diag()));
			assert_eq!(
				resp.status(),
				StatusCode::OK,
				"{} on node {}\n{}",
				key,
				node,
				diag()
			);
			let got = resp
				.into_body()
				.collect()
				.await
				.unwrap_or_else(|e| panic!("{} on node {}: body {}\n{}", key, node, e, diag()))
				.to_bytes()
				.to_vec();
			assert!(
				&got == data,
				"{} differs on node {} with a zone down",
				key,
				node
			);
		}
	}
}

#[tokio::test]
async fn test_4node_erasure_coding_a_new_node_joins_a_cluster_holding_data() {
	// Three nodes hold erasure coded data; a fourth, never in the layout, is
	// added. Everything stays readable from all four nodes, and what is
	// written afterwards reads back from the new one.
	let cluster = TestCluster::start_with_assigned(4, 3, "lmdb", "", "").await;
	let n0 = &cluster.nodes[0];
	let mut out = garage(n0, &["layout", "config", "--erasure-coding", "2+1"]);
	for _ in 0..30 {
		if out.status.success() {
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(2)).await;
		out = garage(n0, &["layout", "config", "--erasure-coding", "2+1"]);
	}
	assert!(out.status.success(), "{:?}", out);
	assert!(garage(n0, &["layout", "apply", "--version", "2"])
		.status
		.success());
	tokio::time::sleep(std::time::Duration::from_secs(5)).await;
	let bucket = cluster.create_bucket("ec-newnode");
	let set = garage(
		n0,
		&[
			"bucket",
			"set-storage",
			&bucket,
			"--storage-policy",
			"erasure:2+1,1024",
		],
	);
	assert!(set.status.success(), "{:?}", set);

	let mut keys = vec![];
	for i in 0..4u64 {
		let name = format!("n{i}.bin");
		let data = generate_payload(
			name.clone(),
			1_100_000,
			150 + i,
			PayloadPattern::Incompressible,
		)
		.bytes;
		assert_eq!(
			put(&cluster, (i % 3) as usize, &bucket, &name, &data).await,
			StatusCode::OK
		);
		keys.push((name, data));
	}
	assert!(shard_files(&cluster.nodes[3]).is_empty());

	// the fourth node joins the layout
	let join = garage(
		n0,
		&[
			"layout",
			"assign",
			&cluster.nodes[3].short_id,
			"-c",
			"1G",
			"-z",
			&cluster.nodes[3].zone,
		],
	);
	assert!(join.status.success(), "{:?}", join);
	let apply = garage(n0, &["layout", "apply", "--version", "3"]);
	assert!(apply.status.success(), "{:?}", apply);

	let read_whole = |node: usize, key: String, data: Vec<u8>| {
		let cluster = &cluster;
		let bucket = bucket.clone();
		async move {
			let mut last = String::new();
			for _ in 0..60 {
				let resp = cluster
					.requester(node)
					.builder(bucket.clone())
					.method(Method::GET)
					.path(&key)
					.send()
					.await;
				match resp {
					Ok(r) if r.status() == StatusCode::OK => match r.into_body().collect().await {
						Ok(b) => {
							assert!(
								b.to_bytes().to_vec() == data,
								"{} differs on node {}",
								key,
								node
							);
							return;
						}
						Err(e) => last = format!("body: {}", e),
					},
					Ok(r) => last = format!("status {}", r.status()),
					Err(e) => last = format!("request: {}", e),
				}
				tokio::time::sleep(std::time::Duration::from_secs(2)).await;
			}
			panic!("{} on node {} never read back whole: {}", key, node, last);
		}
	};
	for node in 0..4 {
		for (key, data) in &keys {
			read_whole(node, key.clone(), data.clone()).await;
		}
	}
	let fresh = generate_payload("later.bin", 1_100_000, 160, PayloadPattern::Incompressible).bytes;
	assert_eq!(
		put(&cluster, 3, &bucket, "later.bin", &fresh).await,
		StatusCode::OK
	);
	for node in 0..4 {
		read_whole(node, "later.bin".to_string(), fresh.clone()).await;
	}
}

#[tokio::test]
async fn test_3node_erasure_coding_missing_shards_are_reported_until_rebuilt() {
	// A node loses its shards while another is away: it cannot rebuild them,
	// and says so (the gauge, and the warning in `garage status` on the
	// other nodes). When the node returns the shards are rebuilt and the
	// gauge and the warning go.
	let cluster = TestCluster::start(3, "lmdb").await;
	let n0 = &cluster.nodes[0];
	let mut out = garage(n0, &["layout", "config", "--erasure-coding", "2+1"]);
	for _ in 0..30 {
		if out.status.success() {
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(2)).await;
		out = garage(n0, &["layout", "config", "--erasure-coding", "2+1"]);
	}
	assert!(out.status.success(), "{:?}", out);
	assert!(garage(n0, &["layout", "apply", "--version", "2"])
		.status
		.success());
	cluster.wait_healthy().await;
	let bucket = cluster.create_bucket("ec-gauge");
	assert!(garage(
		n0,
		&[
			"bucket",
			"set-storage",
			&bucket,
			"--storage-policy",
			"erasure:2+1,1024"
		]
	)
	.status
	.success());
	let data = generate_payload("g.bin", 1_300_000, 170, PayloadPattern::Incompressible).bytes;
	assert_eq!(
		put(&cluster, 0, &bucket, "g.bin", &data).await,
		StatusCode::OK
	);

	let metric = |node: usize, name: &'static str| {
		let url = format!("{}/metrics", cluster.nodes[node].admin_uri());
		let client = cluster.admin_client.clone();
		async move {
			let text = client.get(url).send().await.unwrap().text().await.unwrap();
			text.lines()
				.find(|l| l.starts_with(name))
				.and_then(|l| l.rsplit(' ').next())
				.and_then(|v| v.parse::<f64>().ok())
				.unwrap_or(0.0)
		}
	};
	assert_eq!(metric(0, "block_ec_shards_missing").await, 0.0);

	// node 0 loses its shard files; node 1 goes away: only one other shard
	// is left, and two are needed
	for f in shard_files(&cluster.nodes[0]) {
		std::fs::remove_file(f).unwrap();
	}
	cluster.kill_node(1);
	let mut reported = false;
	for _ in 0..120 {
		if metric(0, "block_ec_shards_missing").await >= 1.0 {
			reported = true;
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(1)).await;
	}
	assert!(reported, "node 0 did not report its missing shards");
	// the others hear of it with the next status exchange
	let mut warned = false;
	for _ in 0..90 {
		let status = garage(&cluster.nodes[2], &["status"]);
		if String::from_utf8_lossy(&status.stdout).contains("under-protected") {
			warned = true;
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(1)).await;
	}
	assert!(warned, "`garage status` on node 2 did not warn");

	// the node returns: rebuilt, reported no more
	cluster.restart_node(1);
	cluster.wait_healthy().await;
	let mut healed = false;
	for _ in 0..180 {
		if !shard_files(&cluster.nodes[0]).is_empty()
			&& metric(0, "block_ec_shards_missing").await == 0.0
		{
			healed = true;
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(1)).await;
	}
	assert!(healed, "node 0 did not rebuild its shards");
	let mut clean = false;
	for _ in 0..90 {
		let status = garage(&cluster.nodes[2], &["status"]);
		if !String::from_utf8_lossy(&status.stdout).contains("under-protected") {
			clean = true;
			break;
		}
		tokio::time::sleep(std::time::Duration::from_secs(1)).await;
	}
	assert!(clean, "the warning stayed after the rebuild");
	let (status, back) = get(&cluster, 0, &bucket, "g.bin").await;
	assert_eq!(status, StatusCode::OK);
	assert!(back == data);
}
