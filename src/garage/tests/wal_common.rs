// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Harness for the single-node durability tests. Every subprocess, HTTP request
//! and wait has a deadline, so that a broken server fails a test instead of
//! hanging it.

// Only the tests of the `acid-wal` feature use all of it
#![cfg_attr(not(feature = "acid-wal"), allow(dead_code))]

use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use aws_sdk_s3::config::timeout::TimeoutConfig;
use aws_sdk_s3::config::{Credentials, Region};
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::Client;

pub const BUCKET: &str = "wal-test-bucket";
pub const CLI_TIMEOUT: Duration = Duration::from_secs(60);
pub const BOOT_TIMEOUT: Duration = Duration::from_secs(60);
pub const WAIT_TIMEOUT: Duration = Duration::from_secs(60);

pub fn garage_bin() -> &'static str {
	env!("CARGO_BIN_EXE_garage")
}

/// A free port, never handed out twice by this process: the kernel may give a
/// port which was just released to the next caller, and tests run in parallel
pub fn free_port() -> u16 {
	static GIVEN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
	let mut given = GIVEN.lock().unwrap();
	loop {
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let port = listener.local_addr().unwrap().port();
		if !given.contains(&port) {
			given.push(port);
			return port;
		}
	}
}

fn drain_pipe<R: Read + Send + 'static>(r: Option<R>) -> std::thread::JoinHandle<Vec<u8>> {
	std::thread::spawn(move || {
		let mut out = Vec::new();
		if let Some(mut r) = r {
			let _ = r.read_to_end(&mut out);
		}
		out
	})
}

/// Run a command to completion, killing it if it exceeds `timeout`
pub fn run_timeout(mut cmd: Command, timeout: Duration) -> Output {
	let mut child = cmd
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.expect("spawn command");
	let out = drain_pipe(child.stdout.take());
	let err = drain_pipe(child.stderr.take());
	let start = Instant::now();
	let status = loop {
		if let Some(status) = child.try_wait().unwrap() {
			break status;
		}
		if start.elapsed() > timeout {
			let _ = child.kill();
			let _ = child.wait();
			panic!(
				"command {:?} did not finish within {:?}\nstderr: {}",
				cmd,
				timeout,
				String::from_utf8_lossy(&err.join().unwrap())
			);
		}
		std::thread::sleep(Duration::from_millis(5));
	};
	Output {
		status,
		stdout: out.join().unwrap(),
		stderr: err.join().unwrap(),
	}
}

/// Wait until `cond` holds, or fail the test
pub async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
	let start = Instant::now();
	while !cond() {
		assert!(
			start.elapsed() < WAIT_TIMEOUT,
			"timed out waiting for {}",
			what
		);
		tokio::time::sleep(Duration::from_millis(5)).await;
	}
}

pub fn init_crypto() {
	if rustls::crypto::CryptoProvider::get_default().is_none() {
		let _ = rustls::crypto::ring::default_provider().install_default();
	}
}

pub fn gen_payload(seed: u64, len: usize) -> Vec<u8> {
	let mut hasher = blake3::Hasher::new();
	hasher.update(&seed.to_le_bytes());
	hasher.update(&(len as u64).to_le_bytes());
	let mut reader = hasher.finalize_xof();
	let mut out = vec![0u8; len];
	reader.fill(&mut out);
	out
}

/// All regular files below `root`, with their sizes
pub fn files_under(root: &Path) -> Vec<(PathBuf, u64)> {
	let mut out = Vec::new();
	let mut stack = vec![root.to_path_buf()];
	while let Some(dir) = stack.pop() {
		if let Ok(entries) = std::fs::read_dir(&dir) {
			for entry in entries.flatten() {
				let path = entry.path();
				if path.is_dir() {
					stack.push(path);
				} else {
					let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
					out.push((path, len));
				}
			}
		}
	}
	out.sort();
	out
}

pub struct Server {
	child: Option<Child>,
}

impl Server {
	pub fn pid(&self) -> u32 {
		self.child.as_ref().unwrap().id()
	}

	fn signal(&mut self, sig: &str) {
		let pid = self.pid().to_string();
		let mut cmd = Command::new("kill");
		cmd.args([sig, &pid]);
		assert!(run_timeout(cmd, CLI_TIMEOUT).status.success());
	}

	/// SIGKILL
	pub fn kill(&mut self) {
		if let Some(mut c) = self.child.take() {
			let _ = c.kill();
			let _ = c.wait();
		}
	}

	/// SIGTERM the process traced by this `strace`, then wait for strace to end
	pub async fn kill_tracee(&mut self) {
		let mut cmd = Command::new("pkill");
		cmd.args(["-TERM", "-P", &self.pid().to_string()]);
		assert!(run_timeout(cmd, CLI_TIMEOUT).status.success());
		self.wait_exit().await;
	}

	/// SIGTERM, and require a clean exit
	pub async fn terminate(&mut self) {
		self.signal("-TERM");
		let status = self.wait_exit().await;
		assert!(status.success(), "unclean shutdown: {:?}", status);
	}

	/// Wait for the process to exit by itself
	pub async fn wait_exit(&mut self) -> std::process::ExitStatus {
		// The child stays owned by `self`, so that giving up on this wait (or
		// dropping this future) still kills it
		let start = Instant::now();
		loop {
			let child = self.child.as_mut().expect("server is running");
			if let Some(status) = child.try_wait().unwrap() {
				self.child = None;
				return status;
			}
			assert!(
				start.elapsed() <= WAIT_TIMEOUT,
				"server did not exit in time"
			);
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
	}
}

impl Drop for Server {
	fn drop(&mut self) {
		self.kill();
	}
}

pub struct Node {
	pub tmp: mktemp::Temp,
	pub config: PathBuf,
	pub meta: PathBuf,
	pub data: PathBuf,
	pub engine: &'static str,
	rpc_port: u16,
	s3_port: u16,
	admin_port: u16,
	pub key: (String, String),
}

impl Node {
	pub fn new(extra: &str) -> Self {
		Self::with_engine("sqlite", extra)
	}

	pub fn with_engine(engine: &'static str, extra: &str) -> Self {
		init_crypto();
		let tmp = mktemp::Temp::new_dir().unwrap();
		let meta = tmp.as_path().join("meta");
		let data = tmp.as_path().join("data");
		let config = tmp.as_path().join("garage.toml");
		let node = Self {
			tmp,
			config,
			meta,
			data,
			engine,
			rpc_port: free_port(),
			s3_port: free_port(),
			admin_port: free_port(),
			key: Default::default(),
		};
		node.write_config(extra);
		node
	}

	pub fn s3_port(&self) -> u16 {
		self.s3_port
	}

	pub fn path(&self, name: &str) -> PathBuf {
		self.tmp.as_path().join(name)
	}

	pub fn write_config(&self, extra: &str) {
		let toml = format!(
			r#"
metadata_dir = "{meta}"
data_dir = "{data}"
db_engine = "{engine}"
replication_factor = 1
consistency_mode = "consistent"
rpc_bind_addr = "127.0.0.1:{rpc}"
rpc_public_addr = "127.0.0.1:{rpc}"
rpc_secret = "{secret}"
allow_world_readable_secrets = true

{extra}

[s3_api]
s3_region = "garage-wal-test"
api_bind_addr = "127.0.0.1:{s3}"

[admin]
api_bind_addr = "127.0.0.1:{admin}"
"#,
			meta = self.meta.display(),
			data = self.data.display(),
			engine = self.engine,
			rpc = self.rpc_port,
			s3 = self.s3_port,
			admin = self.admin_port,
			secret = hex::encode([0x42u8; 32]),
		);
		std::fs::write(&self.config, toml).unwrap();
	}

	pub fn command(&self, args: &[&str]) -> Command {
		let mut cmd = Command::new(garage_bin());
		cmd.arg("-c").arg(&self.config).args(args);
		cmd.env("TOKIO_WORKER_THREADS", "8");
		cmd
	}

	pub fn cli_output(&self, args: &[&str]) -> Output {
		run_timeout(self.command(args), CLI_TIMEOUT)
	}

	pub fn cli(&self, args: &[&str]) -> String {
		let out = self.cli_output(args);
		assert!(
			out.status.success(),
			"garage CLI {:?} failed ({:?}):\nstdout: {}\nstderr: {}",
			args,
			out.status,
			String::from_utf8_lossy(&out.stdout),
			String::from_utf8_lossy(&out.stderr)
		);
		String::from_utf8_lossy(&out.stdout).into_owned()
	}

	fn spawn(&self, mut cmd: Command) -> Server {
		let log = std::fs::OpenOptions::new()
			.create(true)
			.append(true)
			.open(self.path("server.log"))
			.unwrap();
		cmd.stdout(Stdio::null()).stderr(log);
		Server {
			child: Some(cmd.spawn().expect("spawn garage server")),
		}
	}

	pub fn log(&self) -> String {
		let log = std::fs::read_to_string(self.path("server.log")).unwrap_or_default();
		// a panic report is long: show its cause rather than its backtrace
		if let Some(at) = log.rfind("======== PANIC") {
			return log[at..].chars().take(2000).collect();
		}
		let start = log.len().saturating_sub(4000);
		log.get(start..).unwrap_or_default().to_string()
	}

	/// Start the server process without waiting for it to be ready
	pub fn start_raw(&self, failpoints: &str) -> Server {
		let mut cmd = self.command(&["server"]);
		cmd.env("GARAGE_FAILPOINTS", failpoints);
		self.spawn(cmd)
	}

	pub async fn wait_ready(&self, server: &mut Server) {
		let client = reqwest::Client::builder()
			.timeout(Duration::from_secs(2))
			.build()
			.unwrap();
		let url = format!("http://127.0.0.1:{}/health", self.admin_port);
		let start = Instant::now();
		loop {
			if let Some(status) = server.child.as_mut().unwrap().try_wait().unwrap() {
				panic!("server exited early ({:?}):\n{}", status, self.log());
			}
			if let Ok(resp) = client.get(&url).send().await {
				if matches!(resp.status().as_u16(), 200 | 503) {
					return;
				}
			}
			assert!(start.elapsed() < BOOT_TIMEOUT, "server did not come up");
			tokio::time::sleep(Duration::from_millis(20)).await;
		}
	}

	pub async fn start(&self) -> Server {
		self.start_with("").await
	}

	pub async fn start_with(&self, failpoints: &str) -> Server {
		let mut server = self.start_raw(failpoints);
		self.wait_ready(&mut server).await;
		server
	}

	pub async fn start_command(&self, cmd: Command) -> Server {
		let mut server = self.spawn(cmd);
		self.wait_ready(&mut server).await;
		server
	}

	/// Run `garage server` expecting it to refuse to start; returns its stderr
	pub fn expect_refusal(&self) -> String {
		let out = run_timeout(self.command(&["server"]), Duration::from_secs(20));
		assert!(!out.status.success(), "server unexpectedly exited cleanly");
		String::from_utf8_lossy(&out.stderr).into_owned()
	}

	/// Layout, bucket and key, against a running server
	pub fn setup(&mut self) {
		let node_id = self.cli(&["node", "id", "-q"]);
		let node_id = node_id.trim().split('@').next().unwrap().to_string();
		self.cli(&["layout", "assign", "-z", "dc1", "-c", "1G", &node_id]);
		self.cli(&["layout", "apply", "--version", "1"]);
		self.cli(&["bucket", "create", BUCKET]);
		let out = self.cli(&["key", "create", "wal-test-key"]);
		let field = |name: &str| {
			out.lines()
				.find_map(|l| l.strip_prefix(name).map(|s| s.trim().to_string()))
				.expect("key field")
		};
		self.key = (field("Key ID:"), field("Secret key:"));
		self.cli(&[
			"bucket",
			"allow",
			"--read",
			"--write",
			"--owner",
			BUCKET,
			"--key",
			&self.key.0,
		]);
	}

	pub fn client(&self) -> Client {
		let creds = Credentials::new(&self.key.0, &self.key.1, None, None, "wal-test");
		let cfg = aws_sdk_s3::Config::builder()
			.behavior_version_latest()
			.credentials_provider(creds)
			.region(Region::new("garage-wal-test"))
			.endpoint_url(format!("http://127.0.0.1:{}", self.s3_port))
			.timeout_config(
				TimeoutConfig::builder()
					.operation_timeout(Duration::from_secs(60))
					.build(),
			)
			.force_path_style(true)
			.build();
		Client::from_conf(cfg)
	}

	pub async fn put(&self, key: &str, data: &[u8]) {
		self.try_put(key, data)
			.await
			.unwrap_or_else(|e| panic!("put {}: {}\n{}", key, e, self.log()));
	}

	pub async fn try_put(&self, key: &str, data: &[u8]) -> Result<(), String> {
		self.client()
			.put_object()
			.bucket(BUCKET)
			.key(key)
			.body(ByteStream::from(data.to_vec()))
			.send()
			.await
			.map(|_| ())
			.map_err(|e| format!("{:?}", e))
	}

	pub async fn get(&self, key: &str) -> Result<Vec<u8>, String> {
		let out = self
			.client()
			.get_object()
			.bucket(BUCKET)
			.key(key)
			.send()
			.await
			.map_err(|e| format!("{:?}", e))?;
		let body = tokio::time::timeout(Duration::from_secs(60), out.body.collect())
			.await
			.map_err(|_| "timed out reading body".to_string())?
			.map_err(|e| format!("{:?}", e))?;
		Ok(body.into_bytes().to_vec())
	}

	pub async fn assert_object(&self, key: &str, data: &[u8]) {
		match self.get(key).await {
			Ok(got) => assert!(got == data, "object {} differs after restart", key),
			Err(e) => panic!("acknowledged object {} lost: {}\n{}", key, e, self.log()),
		}
	}
}
