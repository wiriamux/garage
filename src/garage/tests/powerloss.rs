// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Simulated power loss: after killing the server, the metadata and data trees
//! are rebuilt from what had been fsync'd (see `powerloss/shim.c`).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::wal_common::*;

struct PowerLoss {
	shim: PathBuf,
	store: PathBuf,
}

impl PowerLoss {
	fn new(node: &Node) -> Self {
		let shim = node.path("shim.so");
		let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/powerloss/shim.c");
		let mut cc = Command::new("cc");
		cc.args(["-shared", "-fPIC", "-O1", "-Wall", "-o"])
			.arg(&shim)
			.arg(source)
			.arg("-ldl");
		let out = run_timeout(cc, Duration::from_secs(60));
		assert!(
			out.status.success(),
			"cannot build the shim: {}",
			String::from_utf8_lossy(&out.stderr)
		);
		let store = node.path("durable");
		for dir in [&store, &node.meta, &node.data] {
			std::fs::create_dir_all(dir).unwrap();
		}
		Self { shim, store }
	}

	async fn start(&self, node: &Node, ignore: &str) -> Server {
		let mut cmd = node.command(&["server"]);
		cmd.env("LD_PRELOAD", &self.shim)
			.env("PL_STORE", &self.store)
			.env("PL_IGNORE", ignore)
			.env(
				"PL_ROOTS",
				format!("{}:{}", node.meta.display(), node.data.display()),
			);
		node.start_command(cmd).await
	}

	/// Kill the server and keep only what was durable
	fn cut(&self, node: &Node, mut server: Server) {
		use std::os::unix::fs::MetadataExt;
		server.kill();
		for root in [&node.meta, &node.data] {
			let inode = std::fs::metadata(root).unwrap().ino();
			let rebuilt = root.with_extension("rebuilt");
			std::fs::create_dir(&rebuilt).unwrap();
			self.rebuild(inode, &rebuilt);
			// Keep the root directory itself: its inode names its manifest
			for entry in std::fs::read_dir(root).unwrap() {
				let path = entry.unwrap().path();
				if path.is_dir() {
					std::fs::remove_dir_all(path).unwrap();
				} else {
					std::fs::remove_file(path).unwrap();
				}
			}
			for entry in std::fs::read_dir(&rebuilt).unwrap() {
				let entry = entry.unwrap();
				std::fs::rename(entry.path(), root.join(entry.file_name())).unwrap();
			}
			std::fs::remove_dir(&rebuilt).unwrap();
		}
		// The rebuilt files are new inodes, and all of them are durable
		std::fs::remove_dir_all(&self.store).unwrap();
		std::fs::create_dir(&self.store).unwrap();
		for root in [&node.meta, &node.data] {
			self.record_all(root);
		}
	}

	fn rebuild(&self, inode: u64, into: &Path) {
		let manifest =
			std::fs::read_to_string(self.store.join(format!("d.{}", inode))).unwrap_or_default();
		for line in manifest.lines() {
			let mut fields = line.splitn(3, ' ');
			let kind = fields.next().unwrap();
			let child: u64 = fields.next().unwrap().parse().unwrap();
			let path = into.join(fields.next().unwrap());
			if kind == "d" {
				std::fs::create_dir(&path).unwrap();
				self.rebuild(child, &path);
			} else {
				// a durable entry whose content was never synced is empty
				let content =
					std::fs::read(self.store.join(format!("f.{}", child))).unwrap_or_default();
				std::fs::write(&path, content).unwrap();
			}
		}
	}

	fn record_all(&self, dir: &Path) {
		use std::os::unix::fs::MetadataExt;
		let mut manifest = String::new();
		for entry in std::fs::read_dir(dir).unwrap() {
			let entry = entry.unwrap();
			let meta = entry.metadata().unwrap();
			let kind = if meta.is_dir() { 'd' } else { 'f' };
			manifest += &format!(
				"{} {} {}\n",
				kind,
				meta.ino(),
				entry.file_name().to_str().unwrap()
			);
			if meta.is_dir() {
				self.record_all(&entry.path());
			} else {
				let store = self.store.join(format!("f.{}", meta.ino()));
				std::fs::copy(entry.path(), store).unwrap();
				std::fs::hard_link(entry.path(), self.store.join(format!("pin.{}", meta.ino())))
					.unwrap();
			}
		}
		let inode = std::fs::metadata(dir).unwrap().ino();
		std::fs::write(self.store.join(format!("d.{}", inode)), manifest).unwrap();
	}
}

fn config(extra: &str) -> String {
	format!(
		"metadata_fsync = true\ndata_fsync = true\n\n[wal]\nenabled = true\n{}",
		extra
	)
}

/// Objects stored in the database, inlined in the log, and staged as files
fn object(cycle: u64, i: u64) -> (String, Vec<u8>) {
	let len = [100, 20_000, 200_000][(i % 3) as usize];
	(
		format!("c{}-{}", cycle, i),
		gen_payload(cycle * 100 + i, len),
	)
}

async fn repeated_power_cuts(engine: &'static str, extra: &str) {
	let mut node = Node::with_engine(engine, &config(extra));
	let power = PowerLoss::new(&node);
	let mut server = power.start(&node, "").await;
	node.setup();

	let mut acked: Vec<(String, Vec<u8>)> = Vec::new();
	let mut deleted: Vec<String> = Vec::new();
	for cycle in 0..4u64 {
		for i in 0..9 {
			let (key, data) = object(cycle, i);
			node.put(&key, &data).await;
			acked.push((key, data));
		}
		let (key, _) = acked.remove(acked.len() - 2);
		node.client()
			.delete_object()
			.bucket(BUCKET)
			.key(&key)
			.send()
			.await
			.expect("delete");
		deleted.push(key);

		power.cut(&node, server);
		server = power.start(&node, "").await;
		for (key, data) in &acked {
			node.assert_object(key, data).await;
		}
		for key in &deleted {
			assert!(node.get(key).await.is_err(), "deleted {} came back", key);
		}
	}
}

#[tokio::test]
async fn power_loss_sqlite() {
	repeated_power_cuts("sqlite", "").await;
}

/// Same, with checkpoints running all along
#[tokio::test]
async fn power_loss_sqlite_frequent_checkpoints() {
	repeated_power_cuts(
		"sqlite",
		"checkpoint_size = \"64 KiB\"\ncheckpoint_interval_secs = 1\n",
	)
	.await;
}

#[cfg(feature = "lmdb")]
#[tokio::test]
async fn power_loss_lmdb() {
	repeated_power_cuts("lmdb", "checkpoint_size = \"256 KiB\"\n").await;
}

#[tokio::test]
async fn power_loss_sqlite_full_sync() {
	repeated_power_cuts("sqlite", "underlying_db_sync = \"full\"\n").await;
}

#[cfg(feature = "fjall")]
#[tokio::test]
async fn power_loss_fjall() {
	repeated_power_cuts("fjall", "checkpoint_size = \"256 KiB\"\n").await;
}

/// Control: with the fsyncs of the log taken away, the simulation loses data.
/// This shows that the tests above would notice a missing fsync.
#[tokio::test]
async fn power_loss_simulation_detects_missing_fsync() {
	let mut node = Node::new(&config("checkpoint_interval_secs = 3600\n"));
	let power = PowerLoss::new(&node);
	let mut server = power.start(&node, "/wal/wal-").await;
	node.setup();
	let data = gen_payload(1, 20_000);
	node.put("o", &data).await;
	power.cut(&node, server);

	server = node.start_raw("");
	let survived = match tokio::time::timeout(Duration::from_secs(5), server.wait_exit()).await {
		// refusing to start is one way of noticing the loss
		Ok(_) => false,
		Err(_) => {
			drop(server);
			let _server = node.start().await;
			node.get("o").await.map(|got| got == data).unwrap_or(false)
		}
	};
	assert!(!survived, "the simulation does not notice a missing fsync");
}
