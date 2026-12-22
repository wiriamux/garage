// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(dead_code)]

use std::fs::{self, OpenOptions};
use std::path::PathBuf;
use std::process::{self, Child};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use rand::Rng;
use serde_json::json;

use super::custom_requester::CustomRequester;
use super::ext::*;
use super::garage::{self, Key};

static NEXT_PORT_BASE: AtomicU16 = AtomicU16::new(21100);
static CLUSTER_RPC_SECRET: &str =
	"b1d9f0a7e4c8231f6a5049d28c7e1b3a9f0c2e4d6b8a1c3e5f7092b4d6e8a0c2";

pub struct ClusterNode {
	process: Mutex<Option<Child>>,
	pub index: usize,
	pub zone: String,
	pub path: PathBuf,
	pub s3_port: u16,
	pub k2v_port: u16,
	pub rpc_port: u16,
	pub web_port: u16,
	pub admin_port: u16,
	pub admin_token: String,
	pub node_id: String,
	pub short_id: String,
}

impl ClusterNode {
	pub fn config_path(&self) -> PathBuf {
		self.path.join("config.toml")
	}

	pub fn command(&self) -> process::Command {
		garage::command(&self.config_path())
	}

	pub fn s3_uri(&self) -> http::Uri {
		format!("http://127.0.0.1:{}", self.s3_port)
			.parse()
			.expect("valid s3 uri")
	}

	pub fn admin_uri(&self) -> String {
		format!("http://127.0.0.1:{}", self.admin_port)
	}

	pub fn is_running(&self) -> bool {
		let mut guard = self.process.lock().unwrap();
		match guard.as_mut() {
			Some(child) => match child.try_wait() {
				Ok(None) => true,
				_ => {
					*guard = None;
					false
				}
			},
			None => false,
		}
	}

	fn spawn_server(&self) -> Child {
		let stdout = OpenOptions::new()
			.create(true)
			.append(true)
			.open(self.path.join("stdout.log"))
			.expect("open stdout.log");
		let stderr = OpenOptions::new()
			.create(true)
			.append(true)
			.open(self.path.join("stderr.log"))
			.expect("open stderr.log");

		self.command()
			.arg("server")
			.stdout(stdout)
			.stderr(stderr)
			.env("RUST_LOG", "garage=info,garage_api_s3=debug")
			.env("GARAGE_FAILPOINT_DIR", self.path.join("failpoints"))
			.env("GARAGE_EC_WORKER_PAUSE_SECS", "3")
			.env("GARAGE_EC_SCRUB_INTERVAL_SECS", "5")
			.spawn()
			.expect("spawn garage server")
	}

	/// The end of the node's logs, for failure messages: they are deleted with
	/// the cluster
	fn log_tail(&self) -> String {
		let mut out = String::new();
		for name in ["stdout.log", "stderr.log"] {
			let log = fs::read_to_string(self.path.join(name)).unwrap_or_default();
			let lines: Vec<&str> = log.lines().collect();
			let tail = lines[lines.len().saturating_sub(15)..].join("\n");
			out.push_str(&format!("\n--- node {} {} ---\n{}", self.index, name, tail));
		}
		out
	}

	fn wait_for_status(&self, timeout: Duration) {
		let deadline = Instant::now() + timeout;
		while Instant::now() < deadline {
			let status = self
				.command()
				.args(["status"])
				.timed_output("status")
				.status;
			if status.success() {
				return;
			}
			thread::sleep(Duration::from_millis(200));
		}
		panic!(
			"node {} ({}) did not become ready within {:?}{}",
			self.index,
			self.zone,
			timeout,
			self.log_tail()
		);
	}
}

pub struct TestCluster {
	pub nodes: Vec<ClusterNode>,
	pub root_dir: PathBuf,
	pub replication_factor: usize,
	pub admin_client: reqwest::Client,
	pub default_key: Key,
}

impl TestCluster {
	/// Spawn a multi-node Garage cluster on loopback with distinct metadata/data
	/// directories, `dc1..dcN` zones, `consistency_mode = "consistent"`, and
	/// `replication_factor = num_nodes.min(3)`.
	pub async fn start(num_nodes: usize, db_engine: &str) -> Self {
		Self::start_with(num_nodes, db_engine, "").await
	}

	/// Like [`Self::start`], with extra lines in the `[s3_api]` section
	pub async fn start_with(num_nodes: usize, db_engine: &str, s3_api_extra: &str) -> Self {
		Self::start_with_config(num_nodes, db_engine, s3_api_extra, "").await
	}

	/// Like [`Self::start_with`], with extra top-level lines of `config.toml`
	pub async fn start_with_config(
		num_nodes: usize,
		db_engine: &str,
		s3_api_extra: &str,
		top_extra: &str,
	) -> Self {
		Self::start_with_assigned(num_nodes, num_nodes, db_engine, s3_api_extra, top_extra).await
	}

	/// Like [`Self::start_with_config`], with only the first `assigned` nodes
	/// in the first layout: the others run and are connected, and are added
	/// to the layout by the test
	pub async fn start_with_assigned(
		num_nodes: usize,
		assigned: usize,
		db_engine: &str,
		s3_api_extra: &str,
		top_extra: &str,
	) -> Self {
		assert!(num_nodes >= 1, "num_nodes must be >= 1");
		assert!(assigned >= 1 && assigned <= num_nodes);
		let replication_factor = assigned.min(3);
		let root_dir = std::env::temp_dir().join(format!(
			"garage-cluster-test-{:016x}",
			rand::rng().random::<u64>()
		));
		fs::create_dir_all(&root_dir).expect("create cluster root_dir");

		let admin_token = hex::encode(rand::rng().random::<[u8; 16]>());
		let mut nodes = Vec::with_capacity(num_nodes);

		for i in 0..num_nodes {
			let base_port = NEXT_PORT_BASE.fetch_add(10, Ordering::SeqCst);
			let node_dir = root_dir.join(format!("node-{}", i));
			fs::create_dir_all(node_dir.join("meta")).expect("create meta dir");
			fs::create_dir_all(node_dir.join("data")).expect("create data dir");
			fs::create_dir_all(node_dir.join("failpoints")).expect("create failpoint dir");

			let s3_port = base_port;
			let k2v_port = base_port + 1;
			let rpc_port = base_port + 2;
			let web_port = base_port + 3;
			let admin_port = base_port + 4;
			let zone = format!("dc{}", i + 1);

			let config = format!(
				r#"
metadata_dir = "{path}/meta"
data_dir = "{path}/data"
db_engine = "{db_engine}"

replication_factor = {replication_factor}
consistency_mode = "consistent"

rpc_bind_addr = "127.0.0.1:{rpc_port}"
rpc_public_addr = "127.0.0.1:{rpc_port}"
rpc_secret = "{secret}"

allow_punycode = true
{top_extra}

[s3_api]
s3_region = "{region}"
api_bind_addr = "127.0.0.1:{s3_port}"
root_domain = ".s3.garage"
public_endpoint = "http://s3.garage"
{s3_api_extra}

[k2v_api]
api_bind_addr = "127.0.0.1:{k2v_port}"
public_endpoint = "http://s3.garage"

[s3_web]
bind_addr = "127.0.0.1:{web_port}"
root_domain = ".web.garage"
index = "index.html"

[admin]
api_bind_addr = "127.0.0.1:{admin_port}"
admin_token = "{admin_token}"
"#,
				path = node_dir.display(),
				db_engine = db_engine,
				s3_api_extra = s3_api_extra,
				top_extra = top_extra,
				replication_factor = replication_factor,
				rpc_port = rpc_port,
				secret = CLUSTER_RPC_SECRET,
				region = super::REGION,
				s3_port = s3_port,
				k2v_port = k2v_port,
				web_port = web_port,
				admin_port = admin_port,
				admin_token = admin_token,
			);
			fs::write(node_dir.join("config.toml"), config).expect("write node config.toml");

			let node = ClusterNode {
				process: Mutex::new(None),
				index: i,
				zone,
				path: node_dir,
				s3_port,
				k2v_port,
				rpc_port,
				web_port,
				admin_port,
				admin_token: admin_token.clone(),
				node_id: String::new(),
				short_id: String::new(),
			};
			let child = node.spawn_server();
			*node.process.lock().unwrap() = Some(child);
			nodes.push(node);
		}

		for node in &mut nodes {
			node.wait_for_status(Duration::from_secs(30));
			let output = node
				.command()
				.args(["node", "id"])
				.expect_success_output("get node id");
			let full_id = String::from_utf8(output.stdout).unwrap().trim().to_string();
			node.short_id = full_id[..64].to_string();
			node.node_id = full_id;
		}

		// Connect nodes into a cluster
		// Every pair, so that the full mesh does not depend on peer gossip
		for i in 0..nodes.len() {
			for j in (i + 1)..nodes.len() {
				nodes[i]
					.command()
					.args(["node", "connect", &nodes[j].node_id])
					.quiet()
					.expect_success_status("connect cluster nodes");
			}
		}

		// Assign layout across dc1..dcN and apply version 1
		for node in nodes.iter().take(assigned) {
			nodes[0]
				.command()
				.args([
					"layout",
					"assign",
					&node.short_id,
					"-c",
					"1G",
					"-z",
					&node.zone,
				])
				.quiet()
				.expect_success_status("assign node layout");
		}
		nodes[0]
			.command()
			.args(["layout", "apply", "--version", "1"])
			.quiet()
			.expect_success_status("apply cluster layout");

		let mut cluster = TestCluster {
			nodes,
			root_dir,
			replication_factor,
			admin_client: super::http_client(),
			default_key: Key::default(),
		};

		if assigned == num_nodes {
			cluster.wait_healthy().await;
		} else {
			tokio::time::sleep(Duration::from_secs(5)).await;
		}
		cluster.default_key = cluster.create_key("cluster_default_key");
		cluster
	}

	fn first_running_node(&self) -> &ClusterNode {
		self.nodes
			.iter()
			.find(|n| n.is_running())
			.expect("at least one cluster node must be running")
	}

	pub fn create_key(&self, name: &str) -> Key {
		let node = self.first_running_node();
		let output = node
			.command()
			.args([
				"json-api",
				"CreateKey",
				&serde_json::to_string(&json!({ "name": name })).unwrap(),
			])
			.expect_success_output("create cluster key");
		let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
		Key {
			id: stdout["accessKeyId"].as_str().unwrap().to_string(),
			secret: stdout["secretAccessKey"].as_str().unwrap().to_string(),
		}
	}

	pub fn create_bucket(&self, prefix: &str) -> String {
		let bucket = format!("{}-{:016x}", prefix, rand::rng().random::<u64>());
		let node = self.first_running_node();
		node.command()
			.args(["bucket", "create", &bucket])
			.quiet()
			.expect_success_status("create cluster bucket");
		node.command()
			.args([
				"bucket",
				"allow",
				"--read",
				"--write",
				"--owner",
				&bucket,
				"--key",
				&self.default_key.id,
			])
			.quiet()
			.expect_success_status("allow default_key on cluster bucket");
		bucket
	}

	pub fn requester(&self, node_idx: usize) -> CustomRequester {
		CustomRequester::new_s3_at(self.nodes[node_idx].s3_uri(), self.default_key.clone())
	}

	pub fn kill_node(&self, node_idx: usize) {
		let mut guard = self.nodes[node_idx].process.lock().unwrap();
		if let Some(mut child) = guard.take() {
			let _ = child.kill();
			let _ = child.wait();
		}
	}

	pub fn restart_node(&self, node_idx: usize) {
		let node = &self.nodes[node_idx];
		{
			let mut guard = node.process.lock().unwrap();
			if let Some(mut child) = guard.take() {
				let _ = child.kill();
				let _ = child.wait();
			}
			let child = node.spawn_server();
			*guard = Some(child);
		}
		node.wait_for_status(Duration::from_secs(30));
	}

	pub async fn wait_healthy(&self) {
		let expected_nodes = self.nodes.iter().filter(|n| n.is_running()).count();
		let deadline = Instant::now() + Duration::from_secs(45);
		let mut last = String::new();
		while Instant::now() < deadline {
			let mut all_ok = true;
			for node in self.nodes.iter().filter(|n| n.is_running()) {
				let url = format!("{}/v2/GetClusterHealth", node.admin_uri());
				let node_ok = match self
					.admin_client
					.get(&url)
					.bearer_auth(&node.admin_token)
					.send()
					.await
				{
					Ok(resp) if resp.status().is_success() => {
						if let Ok(body) = resp.json::<serde_json::Value>().await {
							last = format!("{}: {}", node.admin_port, body);
							let status = body["status"].as_str().unwrap_or("");
							let connected = body["connectedNodes"].as_u64().unwrap_or(0) as usize;
							let partitions = body["partitions"].as_u64().unwrap_or(0);
							let partitions_ok = body["partitionsAllOk"].as_u64().unwrap_or(0);
							status == "healthy"
								&& connected == expected_nodes
								&& partitions > 0
								&& partitions_ok == partitions
						} else {
							false
						}
					}
					_ => false,
				};
				if !node_ok {
					all_ok = false;
					break;
				}
			}
			if all_ok {
				return;
			}
			tokio::time::sleep(Duration::from_millis(250)).await;
		}
		panic!(
			"cluster did not become healthy across all {} running nodes; last health {}{}",
			expected_nodes,
			last,
			self.nodes
				.iter()
				.filter(|n| n.is_running())
				.map(ClusterNode::log_tail)
				.collect::<String>()
		);
	}
}

impl Drop for TestCluster {
	fn drop(&mut self) {
		for node in &self.nodes {
			if let Ok(mut guard) = node.process.lock() {
				if let Some(mut child) = guard.take() {
					let _ = child.kill();
					let _ = child.wait();
				}
			}
		}
		let _ = fs::remove_dir_all(&self.root_dir);
	}
}
