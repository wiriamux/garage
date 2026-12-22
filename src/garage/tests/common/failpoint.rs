//! Drive the server's test-only failpoints (`garage_util::failpoint`).

// Without the feature the tests that use these are compiled out
#![cfg_attr(not(feature = "failpoints"), allow(dead_code))]

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// An armed failpoint; disarmed (and any waiter released) on drop.
pub struct Failpoint {
	armed: PathBuf,
	hits: PathBuf,
}

impl Failpoint {
	fn arm(name: &str, bucket: &str, key: &str, mode: &str) -> Self {
		let scope: String = format!("{}/{}", bucket, key)
			.chars()
			.map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
			.collect();
		let dir = super::garage::instance().path.join("failpoints");
		let armed = dir.join(format!("{}@{}.{}", name, scope, mode));
		let hits = dir.join(format!("{}@{}.hit", name, scope));
		let _ = fs::remove_file(&hits);
		fs::write(&armed, b"").expect("arm failpoint");
		Failpoint { armed, hits }
	}

	pub fn pause(name: &str, bucket: &str, key: &str) -> Self {
		Self::arm(name, bucket, key, "pause")
	}

	pub fn fail(name: &str, bucket: &str, key: &str) -> Self {
		Self::arm(name, bucket, key, "fail")
	}

	pub fn watch(name: &str, bucket: &str, key: &str) -> Self {
		Self::arm(name, bucket, key, "watch")
	}

	pub fn hits(&self) -> u64 {
		fs::metadata(&self.hits).map(|m| m.len()).unwrap_or(0)
	}

	/// Wait until the point has been reached `n` times.
	pub async fn wait_hits(&self, n: u64) {
		let deadline = Instant::now() + Duration::from_secs(30);
		while self.hits() < n {
			assert!(
				Instant::now() < deadline,
				"failpoint {:?} not reached",
				self.armed
			);
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
	}

	pub fn release(&self) {
		let _ = fs::remove_file(&self.armed);
	}
}

impl Drop for Failpoint {
	fn drop(&mut self) {
		self.release();
	}
}
