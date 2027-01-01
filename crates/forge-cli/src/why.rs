use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::Path;
use std::process::ExitCode;

use forge_server::why::{
    WhyReplay, render_change_json, render_change_page_html, render_change_text,
};

use crate::refusal::CliRefusal;
use crate::{EXIT_OK, EXIT_UNREADABLE};

pub fn usage(json: bool) -> ExitCode {
    CliRefusal::usage(
        "why",
        "invalid arguments for sup why",
        "Usage: sup why <change> [--json] [--events <path>] [--html <path>]",
    )
    .emit(json)
}

pub fn run(json: bool, changes: &[&str], events: Option<&str>, html: Option<&str>) -> ExitCode {
    if json && html.is_some() {
        return CliRefusal::usage(
            "why",
            "--json and --html cannot be used together",
            "pass either --json or --html <path>, not both",
        )
        .emit(json);
    }
    let Some(events) = events else {
        return usage(json);
    };
    let [change] = changes else {
        return super::cmd_why(json, changes);
    };
    if change.is_empty() {
        return CliRefusal::new(
            "why",
            EXIT_UNREADABLE,
            "change identifier is empty",
            "command arguments",
            "pass a non-empty change identifier such as 'sup why pr-42'",
        )
        .emit(json);
    }
    let Ok(replay) = WhyReplay::load(Path::new(events)) else {
        return unreadable(
            json,
            "could not read change events",
            events,
            "verify that the --events file exists and contains valid replay JSONL",
        );
    };
    let explanation = replay.explain(change);
    let result = match html {
        Some("-") => io::stdout()
            .lock()
            .write_all(render_change_page_html(&explanation).as_bytes()),
        Some(path) => {
            let same_path = fs::canonicalize(events)
                .ok()
                .is_some_and(|source| fs::canonicalize(path).ok_and_eq(&source));
            if same_path {
                return unreadable(
                    json,
                    "HTML output cannot be the source replay",
                    path,
                    "choose a different --html output path that does not overwrite --events",
                );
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
        return unreadable(
            json,
            "could not write change explanation",
            html.unwrap_or("stdout"),
            "ensure the output path does not already exist and is writable",
        );
    }
    ExitCode::from(EXIT_OK)
}

trait PathEqExt {
    fn ok_and_eq(self, other: &Path) -> bool;
}

impl PathEqExt for io::Result<std::path::PathBuf> {
    fn ok_and_eq(self, other: &Path) -> bool {
        self.ok().is_some_and(|destination| other == destination)
    }
}

fn unreadable(json: bool, message: &str, source: &str, next_step: &str) -> ExitCode {
    CliRefusal::new("why", EXIT_UNREADABLE, message, source, next_step).emit(json)
}
