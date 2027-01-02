use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;

use forge_core::mirror::{DEFAULT_RETENTION_SECS, MirrorConfig, PushDecision};
use forge_core::packet::redact_secrets;
use forge_git::mirror as git;
use forge_server::mirror::{
    due_run_json, prune_mirror_retained, prune_report_json, run_due_mirrors, status_data,
    status_text, sync_mirror, sync_result_json,
};
use forge_server::{claims::now_ms, views};
use forge_store::mirror::mirror_repository_name;
use forge_store::{SqliteStore, StorageConfig};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE};

const USAGE: &str = "Usage: sup mirror <command> [--db PATH] [--json]
  add --repo ID --direction incoming|outgoing --remote ADDRESS [--path BARE_PATH] [--retention-days N] [--interval-secs N]
  schedule --repo ID (--interval-secs N | --disable) [--now-ms MS]
  remove --repo ID
  run-due [--now-ms MS]
  sync --repo ID
  status [--repo ID]
  push-check --repo ID
  prune-retained --repo ID [--now-ms MS] [--dry-run] [--pin-oid OID]";

#[derive(Default)]
struct Options<'a> {
    repo: Option<&'a str>,
    direction: Option<&'a str>,
    remote: Option<&'a str>,
    path: Option<&'a str>,
    retention_days: Option<&'a str>,
    interval_secs: Option<&'a str>,
    disable_schedule: bool,
    now_ms: Option<&'a str>,
    dry_run: bool,
    pinned_oids: Vec<&'a str>,
    db: Option<&'a str>,
    json: bool,
}

struct Reply {
    code: u8,
    text: String,
    data: Value,
}

impl Reply {
    fn ok(text: String, data: Value) -> Self {
        Self {
            code: EXIT_OK,
            text,
            data,
        }
    }

    fn error(code: u8, message: impl AsRef<str>) -> Self {
        let text = redact_secrets(message.as_ref());
        let data = json!({"error": text});
        Self { code, text, data }
    }
}

pub fn run(args: &[String]) -> ExitCode {
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return ExitCode::from(EXIT_OK);
    }
    let json_mode = args.iter().any(|arg| arg == "--json");
    let reply = parse(args).map_or_else(
        || Reply::error(EXIT_USAGE, USAGE),
        |(command, options)| {
            execute(command, &options)
                .unwrap_or_else(|err| Reply::error(EXIT_FAILED, err.to_string()))
        },
    );
    if json_mode {
        println!(
            "{}",
            views::envelope("mirror", reply.code == EXIT_OK, reply.data)
        );
    } else if reply.code == EXIT_OK {
        println!("{}", reply.text);
    } else {
        eprintln!("{}", reply.text);
    }
    ExitCode::from(reply.code)
}

fn parse(args: &[String]) -> Option<(&str, Options<'_>)> {
    let (command, rest) = args.split_first()?;
    let command = command.as_str();
    if !matches!(
        command,
        "add"
            | "schedule"
            | "remove"
            | "run-due"
            | "sync"
            | "status"
            | "push-check"
            | "prune-retained"
    ) {
        return None;
    }
    let mut options = Options::default();
    let mut args = rest.iter().map(String::as_str);
    while let Some(flag) = args.next() {
        match flag {
            "--json" if !options.json => {
                options.json = true;
                continue;
            }
            "--disable" if command == "schedule" && !options.disable_schedule => {
                options.disable_schedule = true;
                continue;
            }
            "--dry-run" if command == "prune-retained" && !options.dry_run => {
                options.dry_run = true;
                continue;
            }
            "--pin-oid" if command == "prune-retained" => {
                let value = args
                    .next()
                    .filter(|arg| !arg.is_empty() && !arg.starts_with("--"))?;
                options.pinned_oids.push(value);
                continue;
            }
            _ => {}
        }
        let slot = match flag {
            "--repo" if command != "run-due" => &mut options.repo,
            "--db" => &mut options.db,
            "--direction" if command == "add" => &mut options.direction,
            "--remote" if command == "add" => &mut options.remote,
            "--path" if command == "add" => &mut options.path,
            "--retention-days" if command == "add" => &mut options.retention_days,
            "--interval-secs" if matches!(command, "add" | "schedule") => {
                &mut options.interval_secs
            }
            "--now-ms" if matches!(command, "prune-retained" | "schedule" | "run-due" | "add") => {
                &mut options.now_ms
            }
            _ => return None,
        };
        let value = args
            .next()
            .filter(|arg| !arg.is_empty() && !arg.starts_with("--"))?;
        if slot.replace(value).is_some() {
            return None;
        }
    }
    if (!matches!(command, "status" | "run-due") && options.repo.is_none())
        || (command == "add"
            && (!matches!(options.direction, Some("incoming" | "outgoing"))
                || options.remote.is_none()))
        || (command == "schedule" && (options.interval_secs.is_some() == options.disable_schedule))
    {
        return None;
    }
    Some((command, options))
}

fn execute(command: &str, options: &Options<'_>) -> Result<Reply, Box<dyn std::error::Error>> {
    let retention_secs = match options.retention_days {
        None => DEFAULT_RETENTION_SECS,
        Some(days) => match days
            .parse::<u64>()
            .ok()
            .and_then(|days| days.checked_mul(24 * 60 * 60))
            .filter(|seconds| *seconds <= i64::MAX as u64 / 1_000)
        {
            Some(seconds) => seconds,
            None => {
                return Ok(Reply::error(
                    EXIT_USAGE,
                    "--retention-days must be a nonnegative number of days",
                ));
            }
        },
    };
    let interval_secs = match options.interval_secs {
        None => None,
        Some(secs) => match secs.parse::<u64>().ok().filter(|&v| v > 0) {
            Some(v) => Some(v),
            None => {
                return Ok(Reply::error(
                    EXIT_USAGE,
                    "--interval-secs must be a positive integer",
                ));
            }
        },
    };
    let time = match options.now_ms {
        None => now_ms(),
        Some(value) => match value.parse::<i64>() {
            Ok(value) if value >= 0 => value,
            _ => {
                return Ok(Reply::error(
                    EXIT_USAGE,
                    "--now-ms must be a nonnegative epoch timestamp",
                ));
            }
        },
    };
    let db = options
        .db
        .map(PathBuf::from)
        .or_else(SqliteStore::configured_path);
    let root = StorageConfig::data_root(db.as_deref());
    let db = db.unwrap_or_else(|| root.join("supremal.db"));
    if command == "run-due" {
        let report = run_due_mirrors(&db, time)?;
        let text = format!(
            "Checked due mirrors: {} due, {} synced, {} failed.",
            report.due_count, report.synced_count, report.failed_count
        );
        return Ok(Reply::ok(text, due_run_json(&report)));
    }
    let mut store = SqliteStore::open(db)?;
    if command == "status" && options.repo.is_none() {
        let mirrors = store.list_mirrors()?;
        let text = if mirrors.is_empty() {
            "No repository mirrors configured.".into()
        } else {
            mirrors
                .iter()
                .map(status_text)
                .collect::<Vec<_>>()
                .join("\n")
        };
        return Ok(Reply::ok(
            text,
            json!({"mirrors": mirrors.iter().map(status_data).collect::<Vec<_>>()}),
        ));
    }
    let repo = options.repo.unwrap();
    let existing = store.get_mirror(repo)?;
    if command == "add" {
        if existing.is_some() {
            return Ok(Reply::error(
                EXIT_FAILED,
                format!("mirror already configured: {repo}"),
            ));
        }
        let remote = git::resolve_remote(options.remote.unwrap())?;
        let config = match options.direction {
            Some("incoming") => MirrorConfig::Incoming { source: remote },
            _ => MirrorConfig::Outgoing {
                destination: remote,
            },
        };
        let path = options
            .path
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("git").join(mirror_repository_name(repo)));
        git::init_bare_mirror(&path)?;
        let path = path.canonicalize()?;
        let path_str = path.to_str().ok_or("mirror path must be UTF-8")?;
        if store
            .list_mirrors()?
            .iter()
            .any(|existing| existing.local_path == path_str)
        {
            return Ok(Reply::error(
                EXIT_FAILED,
                "local bare repository is already configured as a mirror",
            ));
        }
        if let MirrorConfig::Incoming { source } = &config {
            git::protect_incoming(&path, source)?;
        }
        store.create_mirror_with_schedule(
            repo,
            &config,
            path_str,
            retention_secs,
            interval_secs,
            time,
        )?;
        let mirror = store.get_mirror(repo)?.ok_or("mirror was not saved")?;
        return Ok(Reply::ok(
            format!("Added {}", status_text(&mirror)),
            status_data(&mirror),
        ));
    }
    let Some(mirror) = existing else {
        return Ok(Reply::error(
            EXIT_FAILED,
            format!("mirror not found: {repo}"),
        ));
    };
    match command {
        "status" => Ok(Reply::ok(status_text(&mirror), status_data(&mirror))),
        "schedule" => {
            let next_interval = if options.disable_schedule {
                None
            } else {
                interval_secs
            };
            store.set_mirror_schedule(repo, next_interval, time)?;
            let updated = store.get_mirror(repo)?.ok_or("mirror not found")?;
            Ok(Reply::ok(
                format!("Scheduled {}", status_text(&updated)),
                status_data(&updated),
            ))
        }
        "remove" => {
            store.remove_mirror(repo)?;
            Ok(Reply::ok(
                format!("Removed mirror {}.", redact_secrets(repo)),
                json!({"repo_id": redact_secrets(repo), "removed": true}),
            ))
        }
        "push-check" => match git::check_incoming_push(&mirror.config) {
            PushDecision::Allowed => Ok(Reply::ok(
                "Push allowed: Supremal is authoritative.".into(),
                json!({"allowed": true}),
            )),
            PushDecision::Refused {
                reason,
                authoritative_address,
            } => {
                let address = redact_secrets(authoritative_address);
                Ok(Reply {
                    code: EXIT_FAILED,
                    text: format!("{reason}: {address}"),
                    data: json!({"allowed": false, "reason": reason, "authoritative_address": address}),
                })
            }
        },
        "sync" => {
            let outcome = sync_mirror(&mut store, &mirror, time)?;
            if outcome.ok {
                Ok(Reply::ok(
                    format!(
                        "Synced {}: {} refs updated, {} retained.",
                        outcome.repo_id, outcome.updated_refs, outcome.retained
                    ),
                    sync_result_json(&outcome),
                ))
            } else {
                Ok(Reply::error(
                    EXIT_FAILED,
                    outcome.error.unwrap_or_else(|| "mirror sync failed".into()),
                ))
            }
        }
        "prune-retained" => {
            let pinned: BTreeSet<String> = options
                .pinned_oids
                .iter()
                .map(|oid| (*oid).to_owned())
                .collect();
            let report =
                prune_mirror_retained(&mut store, &mirror, time, &pinned, options.dry_run)?;
            let verb = if report.dry_run {
                format!(
                    "Dry-run retention maintenance: {} removable, {} pinned, {} in grace.",
                    report.summary.remove, report.summary.keep_pinned, report.summary.keep_grace
                )
            } else {
                format!("Pruned {} retention refs.", report.pruned)
            };
            Ok(Reply::ok(verb, prune_report_json(&report)))
        }
        _ => unreachable!(),
    }
}
