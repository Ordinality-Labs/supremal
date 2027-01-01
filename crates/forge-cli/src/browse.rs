use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use forge_git::browse::{BrowseLimits, RepositoryReader, TreeEntry};
use serde_json::{Value, json};

use crate::cli::{BrowseArgs, BrowseCommand, GlobalContext};
use crate::{
    EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json, redact_secrets,
};

const USAGE: &str = "Usage: sup browse <tree|file|history|blame> --repo PATH [--rev REV] [--path PATH | --path-hex HEX] [--limit N] [--max-bytes N] [--start-line N | --skip N] [--json | --raw]";

struct Options<'a> {
    command: &'a str,
    repo: &'a Path,
    revision: &'a str,
    path: Option<Vec<u8>>,
    limits: BrowseLimits,
    start: u64,
    skip: usize,
    json: bool,
    raw: bool,
}

fn build_options<'a>(args: &'a BrowseArgs, global: &GlobalContext) -> Option<Options<'a>> {
    let (command, repo, rev, path, hex, limit, max_bytes, start, skip, raw) = match &args.command {
        BrowseCommand::Tree {
            repo,
            rev,
            path,
            path_hex,
            limit,
            max_bytes,
        } => (
            "tree",
            repo.as_path(),
            rev.as_str(),
            path.as_deref(),
            path_hex.as_deref(),
            *limit,
            *max_bytes,
            None,
            None,
            false,
        ),
        BrowseCommand::File {
            repo,
            rev,
            path,
            path_hex,
            max_bytes,
            raw,
        } => (
            "file",
            repo.as_path(),
            rev.as_str(),
            path.as_deref(),
            path_hex.as_deref(),
            None,
            *max_bytes,
            None,
            None,
            *raw,
        ),
        BrowseCommand::History {
            repo,
            rev,
            path,
            path_hex,
            limit,
            max_bytes,
            skip,
        } => (
            "history",
            repo.as_path(),
            rev.as_str(),
            path.as_deref(),
            path_hex.as_deref(),
            *limit,
            *max_bytes,
            None,
            *skip,
            false,
        ),
        BrowseCommand::Blame {
            repo,
            rev,
            path,
            path_hex,
            limit,
            max_bytes,
            start_line,
        } => (
            "blame",
            repo.as_path(),
            rev.as_str(),
            path.as_deref(),
            path_hex.as_deref(),
            *limit,
            *max_bytes,
            *start_line,
            None,
            false,
        ),
    };
    if repo.as_os_str().is_empty() || rev.is_empty() || (raw && global.json) {
        return None;
    }
    let path = match (path, hex) {
        (Some(path), None) if !path.is_empty() => Some(path.as_bytes().to_vec()),
        (None, Some(hex)) => Some(unhex(hex)?),
        (None, None) => None,
        _ => return None,
    };
    if matches!(command, "file" | "blame") && path.is_none() {
        return None;
    }
    let limits = BrowseLimits {
        max_bytes: max_bytes.unwrap_or(1024 * 1024),
        max_items: limit.unwrap_or(100),
        ..BrowseLimits::default()
    };
    let start = start.unwrap_or(1);
    let skip = skip.unwrap_or(0);
    if limits.max_bytes == 0
        || limits.max_bytes > 16 * 1024 * 1024
        || limits.max_items == 0
        || limits.max_items > 1000
        || start == 0
    {
        return None;
    }
    Some(Options {
        command,
        repo,
        revision: rev,
        path,
        limits,
        start,
        skip,
        json: global.json,
        raw,
    })
}

pub fn run(args: &BrowseArgs, global: &GlobalContext) -> ExitCode {
    let Some(options) = build_options(args, global) else {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    };
    let result = read(&options);
    match result {
        Ok((data, raw, incomplete)) => {
            if options.raw {
                if io::stdout().lock().write_all(&raw).is_err() {
                    return ExitCode::from(EXIT_UNREADABLE);
                }
            } else if options.json {
                emit_json(
                    &format!("browse {}", options.command),
                    !incomplete,
                    &data.to_string(),
                );
            } else {
                println!("{data:#}");
            }
            ExitCode::from(if incomplete { EXIT_INCOMPLETE } else { EXIT_OK })
        }
        Err(error) => {
            let message = redact_secrets(&error.to_string());
            if options.json {
                emit_json(
                    &format!("browse {}", options.command),
                    false,
                    &json!({"error":message}).to_string(),
                );
            } else {
                eprintln!("sup browse: {message}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn read(options: &Options<'_>) -> Result<(Value, Vec<u8>, bool), forge_git::GitError> {
    let reader = RepositoryReader::open(options.repo, options.revision, options.limits)?;
    let path = options.path.as_deref();
    let mut raw = Vec::new();
    let (mut data, truncated) = match options.command {
        "tree" => {
            let page = reader.tree(path.unwrap_or_default())?;
            let items: Vec<_> = page.items.iter().map(entry_json).collect();
            (json!({"entries":items}), page.truncated)
        }
        "file" => {
            let file = reader.file(path.expect("required path"))?;
            let text = std::str::from_utf8(&file.bytes)
                .ok()
                .filter(|text| !text.contains('\0'));
            let value = json!({"entry":entry_json(&file.entry), "bytes_returned":file.bytes.len(),
                "content":text.map(redact_secrets), "binary":text.is_none(), "symlink":file.entry.mode == "120000"});
            raw = file.bytes;
            (value, file.truncated)
        }
        "history" => {
            let page = reader.history_from(path, options.skip)?;
            let next_skip = if page.truncated && !page.items.is_empty() {
                options.skip.checked_add(page.items.len())
            } else {
                None
            };
            let items: Vec<_> = page.items.iter().map(|entry| json!({
                "commit":entry.commit, "timestamp_seconds":entry.timestamp,
                "author":redact_secrets(&entry.author), "subject":redact_secrets(&entry.subject),
            })).collect();
            (
                json!({"commits":items,"next_skip":next_skip}),
                page.truncated,
            )
        }
        "blame" => {
            let page = reader.blame(path.expect("required path"), options.start)?;
            let next_line = page
                .truncated
                .then(|| page.items.last().and_then(|line| line.line.checked_add(1)))
                .flatten();
            let items: Vec<_> = page.items.iter().map(|line| json!({
                "commit":line.commit, "original_line":line.original_line, "line":line.line,
                "author":redact_secrets(&line.author), "summary":redact_secrets(&line.summary), "text":redact_secrets(&line.text),
            })).collect();
            (json!({"lines":items,"next_line":next_line}), page.truncated)
        }
        _ => unreachable!("validated command"),
    };
    if !options.raw && matches!(options.command, "tree" | "file") {
        let derived = reader.derived_paths().ok();
        data["derived_status"] = json!(if derived.is_some() {
            "evaluated"
        } else {
            "unknown"
        });
        let mark = |entry: &mut Value| {
            let path = entry["path_hex"]
                .as_str()
                .and_then(unhex)
                .unwrap_or_default();
            entry["derived"] = json!(derived.as_ref().map(|paths| paths.contains(&path)));
        };
        if let Some(entries) = data["entries"].as_array_mut() {
            entries.iter_mut().for_each(mark);
        } else if data["entry"].is_object() {
            mark(&mut data["entry"]);
        }
    }
    data["revision"] = json!(reader.revision());
    data["truncated"] = json!(truncated);
    data["trust"] = json!("untrusted_repository_data");
    Ok((data, raw, truncated))
}

fn entry_json(entry: &TreeEntry) -> Value {
    json!({"path":redact_secrets(&String::from_utf8_lossy(&entry.path)), "path_hex":hex(&entry.path),
        "path_utf8":std::str::from_utf8(&entry.path).is_ok(), "mode":entry.mode, "kind":entry.kind,
        "oid":entry.oid, "size_bytes":entry.size})
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(value: &str) -> Option<Vec<u8>> {
    if value.is_empty() || !value.len().is_multiple_of(2) || !value.is_ascii() {
        return None;
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            Some((pair[0] as char).to_digit(16)? as u8 * 16 + (pair[1] as char).to_digit(16)? as u8)
        })
        .collect()
}
