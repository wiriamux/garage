//! Test-only failpoints.
//!
//! Without the `failpoints` cargo feature, [`hit`] does nothing. With it, the
//! directory named by `GARAGE_FAILPOINT_DIR` controls each point through files
//! named `<name>@<scope>.<mode>` (non-alphanumeric scope bytes become `_`):
//!
//! - `pause`: block until the file is removed
//! - `fail`: return an error
//! - `watch`: only record that the point was reached
//!
//! Every time an armed point is reached, a byte is appended to `<name>@<scope>.hit`.

use crate::error::Error;

#[cfg(not(feature = "failpoints"))]
#[inline]
pub async fn hit(_name: &str, _scope: &str) -> Result<(), Error> {
	Ok(())
}

#[cfg(feature = "failpoints")]
pub async fn hit(name: &str, scope: &str) -> Result<(), Error> {
	use std::io::Write;
	use std::time::Duration;

	let Some(dir) = std::env::var_os("GARAGE_FAILPOINT_DIR") else {
		return Ok(());
	};
	let scope: String = scope
		.chars()
		.map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
		.collect();
	let path = |mode: &str| std::path::Path::new(&dir).join(format!("{name}@{scope}.{mode}"));

	let (pause, fail, watch) = (path("pause"), path("fail"), path("watch"));
	if !(pause.exists() || fail.exists() || watch.exists()) {
		return Ok(());
	}
	std::fs::OpenOptions::new()
		.create(true)
		.append(true)
		.open(path("hit"))?
		.write_all(b".")?;

	if fail.exists() {
		return Err(Error::Message(format!("failpoint {name} fired")));
	}
	for _ in 0..6000 {
		if !pause.exists() {
			return Ok(());
		}
		tokio::time::sleep(Duration::from_millis(10)).await;
	}
	Err(Error::Message(format!("failpoint {name} never released")))
}

/// Whether a `fail` point is armed, for synchronous code that skips a step
/// instead of returning an error
pub fn is_armed(name: &str, scope: &str) -> bool {
	#[cfg(feature = "failpoints")]
	if let Some(dir) = std::env::var_os("GARAGE_FAILPOINT_DIR") {
		let scope: String = scope
			.chars()
			.map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
			.collect();
		return std::path::Path::new(&dir)
			.join(format!("{name}@{scope}.fail"))
			.exists();
	}
	let _ = (name, scope);
	false
}
