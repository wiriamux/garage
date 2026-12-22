// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::path::PathBuf;

use garage_util::config::read_config;
use garage_util::error::*;

use crate::cli::structs::WalOperation;

pub fn run(config_file: PathBuf, op: WalOperation) -> Result<(), Error> {
	let config = read_config(config_file)?;
	match op {
		#[cfg(feature = "acid-wal")]
		WalOperation::Drain => {
			let count = garage_model::wal::drain(&config)?;
			println!("Applied {} records; the database holds everything.", count);
		}
		#[cfg(not(feature = "acid-wal"))]
		WalOperation::Drain => {
			let _ = config;
			return Err(Error::Message(
				"`garage wal drain` requires the `acid-wal` compile-time feature.".into(),
			));
		}
		#[cfg(feature = "acid-wal")]
		WalOperation::Upgrade => {
			let done = garage_model::wal::upgrade(&config)?;
			println!(
				"Applied {} records of the log of format 1; the database holds everything.",
				done.applied
			);
			if done.torn_tail_bytes > 0 {
				println!(
					"{} bytes at its end were an unfinished write, which had not been \
					 acknowledged.",
					done.torn_tail_bytes
				);
			}
			println!("The old log is now `{}`", done.moved_to.display());
		}
		#[cfg(not(feature = "acid-wal"))]
		WalOperation::Upgrade => {
			return Err(Error::Message(
				"`garage wal upgrade` requires the `acid-wal` compile-time feature.".into(),
			));
		}
		WalOperation::Detach(opt) => {
			if !opt.accept_data_loss {
				return Err(Error::Message(
					"Writes which only the log holds will be lost. Add --accept-data-loss to do \
					 this."
						.into(),
				));
			}
			for moved in garage_model::wal::detach(&config)? {
				println!("The log has been moved to `{}`", moved.display());
			}
		}
	}
	Ok(())
}
