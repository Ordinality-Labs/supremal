use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_server::why::{
    WhyReplay, explain_from_db_path, render_change_json, render_change_page_html,
    render_change_text,
};
use forge_store::SqliteStore;
use serde_json::json;

use crate::{DEFAULT_STORE_PATH, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

pub fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup why <change> [--json] [--events <path>] [--store <path>] [--html <path>]"
    );
    ExitCode::from(EXIT_USAGE)
}

pub fn run(
    json: bool,
    changes: &[&str],
    events: Option<&str>,
    html: Option<&str>,
    store: Option<&str>,
) -> ExitCode {
    if json && html.is_some() {
        return usage();
    }
    let [change] = changes else {
        if json {
            let data = if changes.is_empty() {
                r#"{"error":"missing change identifier"}"#
            } else {
                r#"{"error":"expected exactly one change identifier"}"#
            };
            emit_json("why", false, data);
        } else {
            eprintln!(
                "Usage: sup why <change> [--json] [--events <path>] [--store <path>] [--html <path>]"
            );
        }
        return ExitCode::from(EXIT_USAGE);
    };
    if change.is_empty() {
        return ExitCode::from(EXIT_UNREADABLE);
    }

    let store_path = store
        .map(PathBuf::from)
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));

    let explanation = if let Some(events_path) = events {
        let Ok(replay) = WhyReplay::load(Path::new(events_path)) else {
            return unreadable(json, "could not read change events");
        };
        replay.explain(change)
    } else {
        match explain_from_db_path(&store_path, change) {
            Ok(explanation) => explanation,
            Err(_) => return unreadable(json, "could not read local Supremal store"),
        }
    };

    let result = match html {
        Some("-") => io::stdout()
            .lock()
            .write_all(render_change_page_html(&explanation).as_bytes()),
        Some(path) => {
            let destination = Path::new(path);
            if let Some(events_path) = events
                && is_same_existing_path(Path::new(events_path), destination)
            {
                return unreadable(json, "HTML output cannot be the source replay");
            }
            if events.is_none() && is_same_existing_path(&store_path, destination) {
                return unreadable(json, "HTML output cannot overwrite the Supremal store");
            }
            atomic_write(
                destination,
                render_change_page_html(&explanation).as_bytes(),
            )
        }
        None => {
            let output = if json {
                render_change_json(&explanation)
            } else {
                render_change_text(&explanation)
            };
            writeln!(io::stdout().lock(), "{}", output.trim_end())
        }
    };
    if result.is_err() {
        return unreadable(json, "could not write change explanation");
    }
    ExitCode::from(EXIT_OK)
}

fn is_same_existing_path(source: &Path, destination: &Path) -> bool {
    fs::canonicalize(source).ok().is_some_and(|src| {
        fs::canonicalize(destination)
            .ok()
            .is_some_and(|dst| src == dst)
    })
}

fn atomic_write(destination: &Path, content: &[u8]) -> io::Result<()> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(".sup-why-{pid}-{seq}.tmp"));

    let write_result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }

    match fs::rename(&temp_path, destination) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(_) if destination.exists() => {
            fs::remove_file(destination)?;
            fs::rename(&temp_path, destination).inspect_err(|_| {
                let _ = fs::remove_file(&temp_path);
            })
        }
        Err(err) => {
            let _ = fs::remove_file(&temp_path);
            Err(err)
        }
    }
}

fn unreadable(json: bool, message: &str) -> ExitCode {
    if json {
        emit_json("why", false, &json!({"error":message}).to_string());
    } else {
        eprintln!("sup why: {message}");
    }
    ExitCode::from(EXIT_UNREADABLE)
}
