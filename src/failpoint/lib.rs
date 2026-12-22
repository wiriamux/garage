// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Test-only fault injection. Without the `enabled` feature every function here
//! is a no-op. With it, points are armed either with [`set`] (in-process tests)
//! or with the `GARAGE_FAILPOINTS` environment variable (server tests), as a
//! `;`-separated list of `name=action`, where action is one of:
//!
//! - `error` / `error@N`: fail every hit / only the Nth hit
//! - `abort` / `abort@N`: kill the process on the first / Nth hit
//! - `pause_if:PATH`: while `PATH` exists, create `PATH.reached` and block
//! - `notify:PATH`: append a line to `PATH` on each hit
//!
//! A name may be restricted to one instance with `name|scope`.

use std::path::Path;

/// Returns an injected error if the point `name` is armed to fail.
pub fn hit(name: &str) -> std::io::Result<()> {
	#[cfg(feature = "enabled")]
	return imp::hit(name, None);
	#[cfg(not(feature = "enabled"))]
	{
		let _ = name;
		Ok(())
	}
}

/// Same as [`hit`], also matching points armed as `name|scope`.
pub fn hit_scoped(name: &str, scope: &Path) -> std::io::Result<()> {
	#[cfg(feature = "enabled")]
	return imp::hit(name, Some(scope));
	#[cfg(not(feature = "enabled"))]
	{
		let _ = (name, scope);
		Ok(())
	}
}

/// Same as [`hit_scoped`] for async code: a pause suspends only the task.
pub async fn hit_async(name: &str, scope: Option<&Path>) -> std::io::Result<()> {
	#[cfg(feature = "enabled")]
	return imp::hit_async(name, scope).await;
	#[cfg(not(feature = "enabled"))]
	{
		let _ = (name, scope);
		Ok(())
	}
}

/// Arm a failpoint (does nothing without the `enabled` feature).
pub fn set(name: &str, action: &str) {
	#[cfg(feature = "enabled")]
	imp::set(name, action);
	#[cfg(not(feature = "enabled"))]
	let _ = (name, action);
}

/// Disarm a failpoint.
pub fn clear(name: &str) {
	#[cfg(feature = "enabled")]
	imp::clear(name);
	#[cfg(not(feature = "enabled"))]
	let _ = name;
}

#[cfg(feature = "enabled")]
mod imp {
	use std::collections::HashMap;
	use std::io::{Error, Result, Write};
	use std::path::{Path, PathBuf};
	use std::sync::{Mutex, MutexGuard, OnceLock};
	use std::time::{Duration, Instant};

	/// Upper bound on a pause, so that a failed test cannot hang a process
	const MAX_PAUSE: Duration = Duration::from_secs(60);

	#[derive(Clone)]
	struct Point {
		action: String,
		hits: u64,
	}

	fn points() -> MutexGuard<'static, HashMap<String, Point>> {
		static POINTS: OnceLock<Mutex<HashMap<String, Point>>> = OnceLock::new();
		POINTS
			.get_or_init(|| {
				let mut map = HashMap::new();
				if let Ok(spec) = std::env::var("GARAGE_FAILPOINTS") {
					for item in spec.split(';').filter(|s| !s.is_empty()) {
						if let Some((name, action)) = item.split_once('=') {
							map.insert(
								name.to_string(),
								Point {
									action: action.to_string(),
									hits: 0,
								},
							);
						}
					}
				}
				Mutex::new(map)
			})
			.lock()
			.unwrap_or_else(|e| e.into_inner())
	}

	pub fn set(name: &str, action: &str) {
		points().insert(
			name.to_string(),
			Point {
				action: action.to_string(),
				hits: 0,
			},
		);
	}

	pub fn clear(name: &str) {
		points().remove(name);
	}

	pub fn hit(name: &str, scope: Option<&Path>) -> Result<()> {
		if let Some(gate) = evaluate(name, scope)? {
			let start = Instant::now();
			while gate.exists() {
				if start.elapsed() > MAX_PAUSE {
					return Err(Error::other(format!("failpoint {}: pause too long", name)));
				}
				std::thread::sleep(Duration::from_millis(2));
			}
		}
		Ok(())
	}

	pub async fn hit_async(name: &str, scope: Option<&Path>) -> Result<()> {
		if let Some(gate) = evaluate(name, scope)? {
			let start = Instant::now();
			while gate.exists() {
				if start.elapsed() > MAX_PAUSE {
					return Err(Error::other(format!("failpoint {}: pause too long", name)));
				}
				tokio::time::sleep(Duration::from_millis(2)).await;
			}
		}
		Ok(())
	}

	/// Run the action of a point; a returned path means "block while it exists"
	fn evaluate(name: &str, scope: Option<&Path>) -> Result<Option<PathBuf>> {
		let point = {
			let mut map = points();
			let scoped = scope.map(|s| format!("{}|{}", name, s.display()));
			let key = match scoped {
				Some(k) if map.contains_key(&k) => k,
				_ => name.to_string(),
			};
			match map.get_mut(&key) {
				Some(p) => {
					p.hits += 1;
					p.clone()
				}
				None => return Ok(None),
			}
		};

		let (kind, arg) = match point.action.split_once(':') {
			Some((k, a)) => (k, Some(a)),
			None => (point.action.as_str(), None),
		};
		let (kind, nth) = match kind.split_once('@') {
			Some((k, n)) => (k, n.parse::<u64>().ok()),
			None => (kind, None),
		};
		let injected = || Error::other(format!("failpoint {}", name));

		match (kind, arg) {
			("error", _) if nth.is_none() || nth == Some(point.hits) => Err(injected()),
			("abort", _) if nth.unwrap_or(1) == point.hits => {
				eprintln!("failpoint {}: aborting", name);
				std::process::abort();
			}
			("pause_if", Some(path)) => {
				let gate = PathBuf::from(path);
				if !gate.exists() {
					return Ok(None);
				}
				let mut reached = gate.clone().into_os_string();
				reached.push(".reached");
				std::fs::write(&reached, b"")?;
				Ok(Some(gate))
			}
			("notify", Some(path)) => {
				let mut f = std::fs::OpenOptions::new()
					.create(true)
					.append(true)
					.open(path)?;
				f.write_all(b"x\n")?;
				Ok(None)
			}
			_ => Ok(None),
		}
	}
}
