use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::Error;
use crate::migrate::Migrate;

pub struct Persister<T: Migrate> {
	path: PathBuf,

	_marker: std::marker::PhantomData<T>,
}

impl<T: Migrate> Persister<T> {
	pub fn new(base_dir: &Path, file_name: &str) -> Self {
		let tmp_prefix = format!("{}.tmp.", file_name);
		// Only the files which `temp_path` creates: `.tmp.` and eight hex digits
		let is_temporary = |name: &str| {
			name.strip_prefix(&tmp_prefix).is_some_and(|suffix| {
				suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_hexdigit())
			})
		};
		if let Ok(entries) = std::fs::read_dir(base_dir) {
			for entry in entries.flatten() {
				if entry.file_name().to_str().is_some_and(is_temporary)
					&& entry.file_type().is_ok_and(|t| t.is_file())
				{
					let _ = std::fs::remove_file(entry.path());
				}
			}
		}
		let mut path = base_dir.to_path_buf();
		path.push(file_name);
		Self {
			path,
			_marker: Default::default(),
		}
	}

	fn decode(&self, bytes: &[u8]) -> Result<T, Error> {
		match T::decode(bytes) {
			Some(v) => Ok(v),
			None => {
				error!(
					"Unable to decode persisted data file {}",
					self.path.display()
				);
				for line in hexdump::hexdump_iter(bytes) {
					debug!("{}", line);
				}
				Err(Error::Message(format!(
					"Unable to decode persisted data file {}",
					self.path.display()
				)))
			}
		}
	}

	pub fn load(&self) -> Result<T, Error> {
		let mut file = std::fs::OpenOptions::new().read(true).open(&self.path)?;

		let mut bytes = vec![];
		file.read_to_end(&mut bytes)?;

		let value = self.decode(&bytes[..])?;
		Ok(value)
	}

	fn temp_path(&self) -> PathBuf {
		let mut tmp_os = self.path.as_os_str().to_os_string();
		tmp_os.push(format!(".tmp.{:08x}", rand::random::<u32>()));
		PathBuf::from(tmp_os)
	}

	/// Permissions of the file being replaced, which the new one keeps
	fn current_permissions(&self) -> Option<std::fs::Permissions> {
		std::fs::metadata(&self.path).ok().map(|m| m.permissions())
	}

	pub fn save(&self, t: &T) -> Result<(), Error> {
		let bytes = t.encode()?;
		let tmp_path = self.temp_path();

		let mut file = std::fs::OpenOptions::new()
			.write(true)
			.create_new(true)
			.open(&tmp_path)?;

		let written = self
			.current_permissions()
			.map_or(Ok(()), |mode| file.set_permissions(mode))
			.and_then(|_| file.write_all(&bytes[..]))
			.and_then(|_| garage_failpoint::hit_scoped("persister.write", &self.path))
			.and_then(|_| file.sync_all());
		if let Err(e) = written {
			drop(file);
			let _ = std::fs::remove_file(&tmp_path);
			return Err(e.into());
		}
		drop(file);

		if let Err(e) = std::fs::rename(&tmp_path, &self.path) {
			let _ = std::fs::remove_file(&tmp_path);
			return Err(e.into());
		}

		if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
			let dir = std::fs::File::open(parent)?;
			dir.sync_all()?;
		}

		Ok(())
	}

	pub async fn load_async(&self) -> Result<T, Error> {
		let mut file = tokio::fs::File::open(&self.path).await?;

		let mut bytes = vec![];
		file.read_to_end(&mut bytes).await?;

		let value = self.decode(&bytes[..])?;
		Ok(value)
	}

	pub async fn save_async(&self, t: &T) -> Result<(), Error> {
		let bytes = t.encode()?;
		let tmp_path = self.temp_path();

		let mut file = tokio::fs::OpenOptions::new()
			.write(true)
			.create_new(true)
			.open(&tmp_path)
			.await?;

		let write_res = async {
			if let Some(mode) = self.current_permissions() {
				file.set_permissions(mode).await?;
			}
			file.write_all(&bytes[..]).await?;
			garage_failpoint::hit_scoped("persister.write", &self.path)?;
			file.sync_all().await?;
			Ok::<(), std::io::Error>(())
		}
		.await;
		if let Err(e) = write_res {
			drop(file);
			let _ = tokio::fs::remove_file(&tmp_path).await;
			return Err(e.into());
		}
		drop(file);

		if let Err(e) = tokio::fs::rename(&tmp_path, &self.path).await {
			let _ = tokio::fs::remove_file(&tmp_path).await;
			return Err(e.into());
		}

		if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
			let dir = tokio::fs::File::open(parent).await?;
			dir.sync_all().await?;
		}

		Ok(())
	}
}

pub struct PersisterShared<V: Migrate + Default>(Arc<(Persister<V>, RwLock<V>)>);

impl<V: Migrate + Default> Clone for PersisterShared<V> {
	fn clone(&self) -> PersisterShared<V> {
		PersisterShared(self.0.clone())
	}
}

impl<V: Migrate + Default> PersisterShared<V> {
	pub fn new(base_dir: &Path, file_name: &str) -> Self {
		let persister = Persister::new(base_dir, file_name);
		let value = persister.load().unwrap_or_default();
		Self(Arc::new((persister, RwLock::new(value))))
	}

	pub fn get_with<F, R>(&self, f: F) -> R
	where
		F: FnOnce(&V) -> R,
	{
		let value = self.0 .1.read().unwrap();
		f(&value)
	}

	pub fn set_with<F>(&self, f: F) -> Result<(), Error>
	where
		F: FnOnce(&mut V),
	{
		let mut value = self.0 .1.write().unwrap();
		f(&mut value);
		self.0 .0.save(&value)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde::{Deserialize, Serialize};

	#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
	struct TestState {
		seq: u64,
		label: String,
	}

	impl Migrate for TestState {
		const VERSION_MARKER: &'static [u8] = b"TST";
		type Previous = Self;
		fn migrate(previous: Self::Previous) -> Self {
			previous
		}
	}

	#[test]
	fn test_persister_save_atomic_roundtrip() {
		let dir = mktemp::Temp::new_dir().unwrap();
		let persister = Persister::<TestState>::new(dir.as_path(), "state");

		let v1 = TestState {
			seq: 1,
			label: "first".into(),
		};
		persister.save(&v1).unwrap();
		assert_eq!(persister.load().unwrap(), v1);

		let v2 = TestState {
			seq: 2,
			label: "second".into(),
		};
		persister.save(&v2).unwrap();
		assert_eq!(persister.load().unwrap(), v2);

		let entries: Vec<_> = std::fs::read_dir(dir.as_path())
			.unwrap()
			.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
			.collect();
		assert_eq!(entries, vec!["state".to_string()]);
	}

	#[tokio::test]
	async fn test_persister_save_async_atomic_roundtrip() {
		let dir = mktemp::Temp::new_dir().unwrap();
		let persister = Persister::<TestState>::new(dir.as_path(), "state_async");

		let v1 = TestState {
			seq: 10,
			label: "async-first".into(),
		};
		persister.save_async(&v1).await.unwrap();
		assert_eq!(persister.load_async().await.unwrap(), v1);

		let v2 = TestState {
			seq: 20,
			label: "async-second".into(),
		};
		persister.save_async(&v2).await.unwrap();
		assert_eq!(persister.load_async().await.unwrap(), v2);

		let entries: Vec<_> = std::fs::read_dir(dir.as_path())
			.unwrap()
			.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
			.collect();
		assert_eq!(entries, vec!["state_async".to_string()]);
	}

	fn state(seq: u64) -> TestState {
		TestState {
			seq,
			label: "s".into(),
		}
	}

	/// Only the persister's own temporary files may be swept at startup
	#[test]
	fn test_persister_sweep_is_exact() {
		let dir = mktemp::Temp::new_dir().unwrap();
		let keep = [
			"state.tmp.backup",
			"state.tmp.0011223",
			"state.tmp.00112233.keep",
		];
		for name in keep {
			std::fs::write(dir.as_path().join(name), b"x").unwrap();
		}
		std::fs::write(dir.as_path().join("state.tmp.00112233"), b"x").unwrap();
		let _p = Persister::<TestState>::new(dir.as_path(), "state");
		for name in keep {
			assert!(dir.as_path().join(name).exists(), "{} was removed", name);
		}
		assert!(!dir.as_path().join("state.tmp.00112233").exists());
	}

	/// Replacing a file keeps its permissions
	#[cfg(unix)]
	#[tokio::test]
	async fn test_persister_save_keeps_mode() {
		use std::os::unix::fs::PermissionsExt;
		let dir = mktemp::Temp::new_dir().unwrap();
		let persister = Persister::<TestState>::new(dir.as_path(), "state");
		let path = dir.as_path().join("state");
		let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
		persister.save(&state(1)).unwrap();
		std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
		persister.save(&state(2)).unwrap();
		assert_eq!(mode(), 0o600);
		persister.save_async(&state(3)).await.unwrap();
		assert_eq!(mode(), 0o600);
	}

	/// WAL-U2: a failed save leaves the previous file and no temporary file
	#[tokio::test]
	async fn test_persister_failed_save_keeps_previous() {
		let dir = mktemp::Temp::new_dir().unwrap();
		let persister = Persister::<TestState>::new(dir.as_path(), "state");
		persister.save(&state(1)).unwrap();
		let point = format!("persister.write|{}", dir.as_path().join("state").display());
		garage_failpoint::set(&point, "error");
		assert!(persister.save(&state(2)).is_err());
		assert!(persister.save_async(&state(3)).await.is_err());
		garage_failpoint::clear(&point);
		assert_eq!(persister.load().unwrap(), state(1));
		assert_eq!(std::fs::read_dir(dir.as_path()).unwrap().count(), 1);
	}
}
