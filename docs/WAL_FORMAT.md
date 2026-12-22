# Write-ahead log format: compatibility policy

The log directory (`wal/`, or `wal.dir`) holds three kinds of file, and each
starts with a magic number and a format version: `wal.id`, `checkpoint.meta`
and the `wal-<n>.log` segments. A running build writes exactly one version, the
current one (`SEGMENT_VERSION`, `CHECKPOINT_VERSION` in `src/wal/format.rs`).

## The preamble: fixed forever

Every file of the log begins with the same 8 bytes, and **this layout never
changes in any version**:

| Bytes | Content |
|---|---|
| 0 to 3 | magic number of the kind of file: `GWAL` (segment), `GWCK` (`checkpoint.meta`), `GWID` (`wal.id`) |
| 4 to 5 | `major`, u16, little endian |
| 6 | `minor`, u8 |
| 7 | `patch`, u8 |

A build reads these 8 bytes first, before it looks at the size, the checksum or
anything else, so that it can tell any log of any future version apart from
damage, and can say so: `uses format version 2.3.5, this build reads 2.2.3: it
was written by a newer Garage: upgrade this one before starting it on this data`.

- `major` changes when older readers cannot read the file at all.
- `minor` changes when something is added which an older reader could not
  safely ignore. A build refuses a log with a higher minor than its own.
- `patch` changes when the format does not: every build of that major and
  minor reads it.

Version 2 of the segments and checkpoint is exactly `2.0.0`, and `wal.id` is
`1.0.0`, each file kind having its own number. The test `the_preamble_is_fixed`
pins these bytes.

## Rules

1. **Every released format stays readable.** A build which introduces a new
   version keeps the reader of every earlier released version. Logs written
   by an older build are read by their own reader, then continued in the
   current format: the next checkpoint ends the old segments, and the new log
   is written in the latest version. No manual step is needed for a format
   change.
2. **A newer format is refused by name.** A build which meets a version it does
   not know stops with `unsupported WAL ... format version N` (never
   "corruption"): the log is fine, the binary is too old. Nothing is modified.
3. **A format change needs three things in the same change:**
   - a new version number, and a reader which still decodes the previous one;
   - a frozen sample of the new format in `src/wal/testdata/format<N>/`, written
     once with the ignored `write_format<N>_fixture` test and never
     regenerated;
   - tests in `src/wal/compat_tests.rs` which read every frozen sample, append
     to it, and read it again.
4. **Frozen samples are never edited.** If a compatibility test fails, the code
   is wrong, not the sample.
5. **The metadata database records which log it belongs to** (`wal_meta`), and
   that is independent of the format version; changing it follows the same
   rules.

## Released formats

| Version | Introduced | Status |
|---|---|---|
| 1 | early pre-release builds (never deployed) | read only by `garage wal upgrade`, which converts it |
| 2 | first release | current |

Binaries without any log code (upstream Garage) do not read the log directory
at all, and cannot be made to refuse it. A node with a log must be upgraded
offline, and cannot be downgraded to a build without the log.
