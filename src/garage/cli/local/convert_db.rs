use std::path::PathBuf;

use structopt::StructOpt;

use garage_db::*;

/// K2V command line interface
#[derive(StructOpt, Debug)]
pub struct ConvertDbOpt {
	/// Input database path (not the same as `metadata_dir`, see
	/// <https://garagehq.deuxfleurs.fr/documentation/reference-manual/configuration/#db_engine>
	#[structopt(short = "i")]
	input_path: PathBuf,
	/// Input database engine (lmdb or sqlite; limited by db engines
	/// enabled in this build)
	#[structopt(short = "a")]
	input_engine: Engine,

	/// Output database path
	#[structopt(short = "o")]
	output_path: PathBuf,
	/// Output database engine
	#[structopt(short = "b")]
	output_engine: Engine,

	#[structopt(flatten)]
	#[allow(dead_code)]
	db_open: OpenDbOpt,
}

/// Overrides for database open operation
#[derive(StructOpt, Debug, Default)]
pub struct OpenDbOpt {
	#[cfg(feature = "lmdb")]
	#[structopt(flatten)]
	lmdb: OpenLmdbOpt,
}

/// Overrides for LMDB database open operation
#[cfg(feature = "lmdb")]
#[derive(StructOpt, Debug, Default)]
pub struct OpenLmdbOpt {
	/// LMDB map size override
	/// (supported suffixes: B, KiB, MiB, GiB, TiB, PiB)
	#[cfg(feature = "lmdb")]
	#[structopt(long = "lmdb-map-size", name = "bytes", display_order = 1_000)]
	map_size: Option<bytesize::ByteSize>,
}

pub(crate) fn do_conversion(args: ConvertDbOpt, config_file: PathBuf) -> Result<()> {
	if args.input_engine == args.output_engine {
		return Err(DbError("input and output database engine must differ".into()).into());
	}

	let opt = OpenOpt {
		#[cfg(feature = "lmdb")]
		lmdb_map_size: args.db_open.lmdb.map_size.map(|x| x.as_u64() as usize),
		..Default::default()
	};

	let input = open_db(&args.input_path, args.input_engine, &opt)?;
	// Held until the conversion is over, so that no server changes the input
	let (input, _wal_locks) = apply_wal(&args, &opt, input, config_file)?;
	let output = open_db(&args.output_path, args.output_engine, &opt)?;
	output.import(&input)?;
	Ok(())
}

fn db_error<E: std::fmt::Display>(e: E) -> Error {
	DbError(e.to_string().into()).into()
}

/// The input of a conversion must contain what its write-ahead log holds: apply
/// it first, or refuse
fn apply_wal(
	args: &ConvertDbOpt,
	opt: &OpenOpt,
	input: Db,
	config_file: PathBuf,
) -> Result<(Db, Vec<garage_wal::WalLock>)> {
	let meta = wal_meta::read(&input)?;
	let parent = match args.input_path.parent() {
		Some(p) if !p.as_os_str().is_empty() => p,
		_ => std::path::Path::new("."),
	};
	let mut dirs = vec![parent.join("wal")];
	dirs.extend(meta.and_then(|m| m.wal_dir));

	let mut unapplied = 0;
	for dir in &dirs {
		if let Some(log) = garage_wal::inspect(dir).map_err(db_error)? {
			unapplied += log.unapplied;
		}
	}

	let input = if unapplied > 0 {
		drop(input);
		drain(args, parent, config_file)?;
		open_db(&args.input_path, args.input_engine, opt)?
	} else {
		input
	};

	let mut locks = Vec::new();
	let mut locked = Vec::new();
	for dir in dirs.iter().filter(|d| d.is_dir()) {
		let canonical = std::fs::canonicalize(dir).map_err(db_error)?;
		if !locked.contains(&canonical) {
			locks.push(garage_wal::lock_dir(&canonical).map_err(db_error)?);
			locked.push(canonical);
		}
	}
	Ok((input, locks))
}

#[cfg(feature = "acid-wal")]
fn drain(args: &ConvertDbOpt, input_dir: &std::path::Path, config_file: PathBuf) -> Result<()> {
	let same = |a: &std::path::Path, b: &std::path::Path| {
		matches!(
			(std::fs::canonicalize(a), std::fs::canonicalize(b)),
			(Ok(a), Ok(b)) if a == b
		)
	};
	let config = garage_util::config::read_config(config_file.clone())
		.ok()
		.filter(|c| same(&c.metadata_dir, input_dir))
		.filter(|c| {
			garage_model::wal::db_path(c).is_ok_and(|(engine, path)| {
				engine == args.input_engine && same(&path, &args.input_path)
			})
		})
		.ok_or_else(|| needs_drain(args))?;
	println!("Applying the write-ahead log to the input database first...");
	let count = garage_model::wal::drain(&config).map_err(db_error)?;
	println!("Applied {} records", count);
	Ok(())
}

#[cfg(not(feature = "acid-wal"))]
fn drain(args: &ConvertDbOpt, _input_dir: &std::path::Path, _config_file: PathBuf) -> Result<()> {
	Err(needs_drain(args))
}

fn needs_drain(args: &ConvertDbOpt) -> Error {
	db_error(format!(
		"Refusing to convert `{}`: its write-ahead log holds records which are not in it yet. Run \
		 `garage -c <config of this node> wal drain` first.",
		args.input_path.display()
	))
}
