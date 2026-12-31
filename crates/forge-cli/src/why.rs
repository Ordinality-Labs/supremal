use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::Path;
use std::process::ExitCode;

use forge_server::why::{
    WhyReplay, render_change_json, render_change_page_html, render_change_text,
};
use serde_json::json;

use crate::{EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, default_freshness, emit_json};

pub fn usage() -> ExitCode {
    eprintln!("Usage: sup why <change> [--json] [--events <path>] [--html <path>]");
    ExitCode::from(EXIT_USAGE)
}

pub fn run(json: bool, changes: &[&str], events: Option<&str>, html: Option<&str>) -> ExitCode {
    if json && html.is_some() {
        return usage();
    }
    let Some(events) = events else { return usage() };
    let [change] = changes else {
        return super::cmd_why(json, changes);
    };
    if change.is_empty() {
        return ExitCode::from(EXIT_UNREADABLE);
    }
    let Ok(replay) = WhyReplay::load(Path::new(events)) else {
        return unreadable(json, "could not read change events");
    };
    let explanation = replay.explain(change);
    let result = match html {
        Some("-") => io::stdout()
            .lock()
            .write_all(render_change_page_html(&explanation).as_bytes()),
        Some(path) => {
            let same_path = fs::canonicalize(events).ok().is_some_and(|source| {
                fs::canonicalize(path).is_ok_and(|destination| source == destination)
            });
            if same_path {
                return unreadable(json, "HTML output cannot be the source replay");
            }
            File::create_new(path).and_then(|mut file| {
                file.write_all(render_change_page_html(&explanation).as_bytes())
            })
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

fn unreadable(json: bool, message: &str) -> ExitCode {
    if json {
        emit_json(
            "why",
            false,
            default_freshness(),
            &json!({"error":message}).to_string(),
        );
    } else {
        eprintln!("sup why: {message}");
    }
    ExitCode::from(EXIT_UNREADABLE)
}
