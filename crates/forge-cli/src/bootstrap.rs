//! Shared CLI bootstrap helpers: store path resolution and broken-pipe-safe stdout.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use forge_store::SqliteStore;

use crate::SCHEMA;

pub const DEFAULT_STORE_PATH: &str = ".supremal/supremal.db";

/// Resolve the SQLite store path using a single precedence order:
/// 1. Explicit CLI flag (`--store`, or deprecated `--db` alias)
/// 2. `SUP_STORE_PATH` environment variable (when set and non-empty)
/// 3. `.supremal/supremal.db`
pub fn resolve_store_path(explicit: Option<&Path>) -> PathBuf {
    explicit
        .map(Path::to_path_buf)
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH))
}

/// Resolve an optional SQLite cache path (used by `sup rehearse` / `sup next`).
///
/// Honors `--store`/`--db` and `SUP_STORE_PATH`, and uses `.supremal/supremal.db`
/// only if it already exists so read-only rehearsal in an uninitialized directory
/// does not create an unexpected database file.
pub fn resolve_optional_store_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    if let Some(path) = SqliteStore::configured_path() {
        return Some(path);
    }
    let default = PathBuf::from(DEFAULT_STORE_PATH);
    if default.exists() {
        Some(default)
    } else {
        None
    }
}

/// Write a line to stdout, exiting cleanly with status 0 if the downstream pipe
/// closes (`BrokenPipe`).
pub fn write_stdout_line(line: &str) {
    let mut stdout = io::stdout().lock();
    if let Err(err) = stdout
        .write_all(line.as_bytes())
        .and_then(|()| stdout.write_all(b"\n"))
    {
        handle_stdout_error(err);
    }
}

/// Emit a standard `ordinality.forge.v1` JSON envelope line safely.
pub fn emit_json(command: &str, ok: bool, data_json: &str) {
    let line =
        format!(r#"{{"schema":"{SCHEMA}","command":"{command}","ok":{ok},"data":{data_json}}}"#);
    write_stdout_line(&line);
}

fn handle_stdout_error(err: io::Error) -> ! {
    if err.kind() == io::ErrorKind::BrokenPipe {
        std::process::exit(0);
    }
    let _ = writeln!(io::stderr(), "stdout write error: {err}");
    std::process::exit(1);
}
