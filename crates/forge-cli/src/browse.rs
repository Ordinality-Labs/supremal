use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use forge_git::browse::{BrowseLimits, RepositoryReader, TreeEntry};
use serde_json::{Value, json};

use crate::output::{OutputMode, emit_error, emit_usage_error, format_path_hex};
use crate::{EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_UNREADABLE, emit_json, redact_secrets};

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

fn options(args: &[String]) -> Option<Options<'_>> {
    let command = args.first()?.as_str();
    if !matches!(command, "tree" | "file" | "history" | "blame") {
        return None;
    }
    let (mut repo, mut rev, mut path, mut hex, mut limit, mut max_bytes, mut start, mut skip) =
        (None, None, None, None, None, None, None, None);
    let (mut json, mut raw) = (false, false);
    let mut args = args[1..].iter().map(String::as_str);
    while let Some(flag) = args.next() {
        let slot = match flag {
            "--json" if !json && !raw => {
                json = true;
                continue;
            }
            "--raw" if !raw && !json => {
                raw = true;
                continue;
            }
            "--repo" => &mut repo,
            "--rev" => &mut rev,
            "--path" => &mut path,
            "--path-hex" => &mut hex,
            "--limit" => &mut limit,
            "--max-bytes" => &mut max_bytes,
            "--start-line" => &mut start,
            "--skip" => &mut skip,
            _ => return None,
        };
        if slot
            .replace(
                args.next()
                    .filter(|s| !s.is_empty() && !s.starts_with('-'))?,
            )
            .is_some()
        {
            return None;
        }
    }
    if path.is_some() && hex.is_some()
        || raw && command != "file"
        || start.is_some() && command != "blame"
        || skip.is_some() && command != "history"
        || limit.is_some() && command == "file"
    {
        return None;
    }
    let path = match (path, hex) {
        (Some(path), None) => Some(path.as_bytes().to_vec()),
        (None, Some(hex)) => Some(unhex(hex)?),
        (None, None) => None,
        _ => return None,
    };
    if matches!(command, "file" | "blame") && path.is_none() {
        return None;
    }
    let limits = BrowseLimits {
        max_bytes: max_bytes
            .map(str::parse)
            .transpose()
            .ok()?
            .unwrap_or(1024 * 1024),
        max_items: limit.map(str::parse).transpose().ok()?.unwrap_or(100),
        ..BrowseLimits::default()
    };
    let start = start.map(str::parse).transpose().ok()?.unwrap_or(1);
    let skip = skip.map(str::parse).transpose().ok()?.unwrap_or(0);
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
        repo: Path::new(repo?),
        revision: rev.unwrap_or("HEAD"),
        path,
        limits,
        start,
        skip,
        json,
        raw,
    })
}

pub fn run(args: &[String]) -> ExitCode {
    if args == ["--help"] {
        println!("{USAGE}");
        return ExitCode::from(EXIT_OK);
    }
    let mode = OutputMode::from_args(args);
    let Some(options) = options(args) else {
        return emit_usage_error("browse", mode, USAGE);
    };
    let label = format!("browse {}", options.command);
    let result = read(&options);
    match result {
        Ok((data, raw, incomplete)) => {
            if options.raw {
                if io::stdout().lock().write_all(&raw).is_err() {
                    return ExitCode::from(EXIT_UNREADABLE);
                }
            } else if options.json {
                emit_json(&label, !incomplete, &data.to_string());
            } else {
                format_human(options.command, &data);
            }
            ExitCode::from(if incomplete { EXIT_INCOMPLETE } else { EXIT_OK })
        }
        Err(error) => {
            if options.json {
                emit_error(&label, OutputMode::Json, &error.to_string(), EXIT_FAILED)
            } else {
                let message = redact_secrets(&error.to_string());
                eprintln!("sup browse: {message}");
                ExitCode::from(EXIT_FAILED)
            }
        }
    }
}

fn format_human(command: &str, data: &Value) {
    let rev = data["revision"].as_str().unwrap_or("HEAD");
    let short_rev = &rev[..rev.len().min(12)];
    let truncated = data["truncated"].as_bool().unwrap_or(false);
    match command {
        "tree" => {
            let derived_status = data["derived_status"].as_str().unwrap_or("unknown");
            println!("Tree at {short_rev} (derived: {derived_status})");
            let entries = data["entries"].as_array();
            if entries.is_none_or(Vec::is_empty) {
                println!("  (empty)");
            } else if let Some(entries) = entries {
                for entry in entries {
                    let mode = entry["mode"].as_str().unwrap_or("------");
                    let kind = entry["kind"].as_str().unwrap_or("blob");
                    let size = entry["size_bytes"]
                        .as_u64()
                        .map_or_else(|| "-".to_owned(), |s| s.to_string());
                    let path = entry["path_hex"].as_str().map_or_else(
                        || entry["path"].as_str().unwrap_or_default().to_owned(),
                        format_path_hex,
                    );
                    let derived = if entry["derived"].as_bool() == Some(true) {
                        " [derived]"
                    } else {
                        ""
                    };
                    println!("  {mode} {kind:4} {size:>8}  {path}{derived}");
                }
            }
            if truncated {
                println!("(truncated)");
            }
        }
        "file" => {
            let entry = &data["entry"];
            let path = entry["path_hex"].as_str().map_or_else(
                || entry["path"].as_str().unwrap_or_default().to_owned(),
                format_path_hex,
            );
            let bytes = data["bytes_returned"].as_u64().unwrap_or(0);
            let binary = data["binary"].as_bool().unwrap_or(false);
            let symlink = data["symlink"].as_bool().unwrap_or(false);
            let trunc = if truncated { ", truncated" } else { "" };
            if binary {
                println!("Binary file: {path} ({bytes} bytes at {short_rev}{trunc})");
            } else {
                let kind = if symlink { "Symlink" } else { "File" };
                println!("{kind}: {path} ({bytes} bytes at {short_rev}{trunc})");
                if let Some(content) = data["content"].as_str() {
                    print!("{content}");
                    if !content.is_empty() && !content.ends_with('\n') {
                        println!();
                    }
                }
            }
        }
        "history" => {
            let commits = data["commits"].as_array();
            if commits.is_none_or(Vec::is_empty) {
                println!("No commits.");
                return;
            }
            if let Some(commits) = commits {
                for commit in commits {
                    let sha = commit["commit"].as_str().unwrap_or_default();
                    let short = &sha[..sha.len().min(12)];
                    let author = commit["author"].as_str().unwrap_or_default();
                    let subject = commit["subject"].as_str().unwrap_or_default();
                    println!("{short}  {author}  {subject}");
                }
            }
            if truncated {
                if let Some(next) = data["next_skip"].as_u64() {
                    println!("(truncated; continue with --skip {next})");
                } else {
                    println!("(truncated)");
                }
            }
        }
        "blame" => {
            let lines = data["lines"].as_array();
            if lines.is_none_or(Vec::is_empty) {
                println!("No lines.");
                return;
            }
            if let Some(lines) = lines {
                for line in lines {
                    let sha = line["commit"].as_str().unwrap_or_default();
                    let short = &sha[..sha.len().min(8)];
                    let num = line["line"].as_u64().unwrap_or(0);
                    let author = line["author"].as_str().unwrap_or_default();
                    let text = line["text"].as_str().unwrap_or_default();
                    println!("{short} {num:>5} ({author}) {text}");
                }
            }
            if truncated {
                if let Some(next) = data["next_line"].as_u64() {
                    println!("(truncated; continue with --start-line {next})");
                } else {
                    println!("(truncated)");
                }
            }
        }
        _ => println!("{data:#}"),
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
