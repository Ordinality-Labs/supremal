use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use forge_git::ManagedMirror;
use forge_git::browse::{BrowseLimits, RepositoryReader, TreeEntry};
use serde_json::{Value, json};

use crate::{
    EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, MirrorRefreshMetadata,
    emit_json, redact_secrets,
};

const USAGE: &str = "Usage: sup browse <tree|file|history|blame> (--repo PATH | --data-dir DIR --mirror-id ID) [--rev REV] [--path PATH | --path-hex HEX] [--limit N] [--max-bytes N] [--start-line N | --skip N] [--json | --raw]";

enum RepoSource<'a> {
    Path(&'a Path),
    ManagedMirror {
        data_dir: &'a Path,
        mirror_id: &'a str,
    },
}

struct Options<'a> {
    command: &'a str,
    source: RepoSource<'a>,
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
    let (
        mut repo,
        mut data_dir,
        mut mirror_id,
        mut rev,
        mut path,
        mut hex,
        mut limit,
        mut max_bytes,
        mut start,
        mut skip,
    ) = (None, None, None, None, None, None, None, None, None, None);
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
            "--data-dir" => &mut data_dir,
            "--mirror-id" => &mut mirror_id,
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
    let source = match (repo, data_dir, mirror_id) {
        (Some(repo), None, None) => RepoSource::Path(Path::new(repo)),
        (None, Some(data_dir), Some(mirror_id)) => RepoSource::ManagedMirror {
            data_dir: Path::new(data_dir),
            mirror_id,
        },
        _ => return None,
    };
    Some(Options {
        command,
        source,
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
    let Some(options) = options(args) else {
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
    let (mirror, mirror_meta) = match options.source {
        RepoSource::Path(_) => (None, None),
        RepoSource::ManagedMirror {
            data_dir,
            mirror_id,
        } => {
            let mirror = ManagedMirror::open_existing(data_dir, mirror_id)?;
            let meta = MirrorRefreshMetadata::from_mirror(&mirror);
            (Some(mirror), Some(meta))
        }
    };
    let repo_path = match (&options.source, &mirror) {
        (RepoSource::Path(path), None) => *path,
        (_, Some(mirror)) => mirror.mirror_dir(),
        _ => unreachable!("validated source"),
    };
    let reader = RepositoryReader::open(repo_path, options.revision, options.limits)?;
    let path = options.path.as_deref();
    let mut raw = Vec::new();
    let mut derived = None;
    let (mut data, truncated) = match options.command {
        "tree" => {
            let tree_path = path.unwrap_or_default();
            let page = reader.tree(tree_path)?;
            derived = Some(reader.derived_paths_for_tree(tree_path, &page).ok());
            let items: Vec<_> = page.items.iter().map(entry_json).collect();
            (json!({"entries":items}), page.truncated)
        }
        "file" => {
            let file_path = path.expect("required path");
            let file = if options.raw {
                reader.file(file_path)?
            } else {
                let (file, derived_result) = reader.file_with_derived_paths(file_path)?;
                derived = Some(derived_result.ok());
                file
            };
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
    if let Some(derived) = derived {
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
    if let Some(meta) = mirror_meta {
        data["mirror_last_refreshed_at_ms"] = json!(meta.last_refreshed_at_ms);
        data["mirror_refresh_age_ms"] = json!(meta.refresh_age_ms);
    }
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
