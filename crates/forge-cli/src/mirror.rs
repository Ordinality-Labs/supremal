use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::mirror::{
    DEFAULT_RETENTION_SECS, MirrorConfig, MirrorState, PushDecision, RepositoryAuthority,
    mirror_lag,
};
use forge_core::packet::redact_secrets;
use forge_git::mirror as git;
use forge_server::{claims::now_ms, views};
use forge_store::mirror::{RepositoryMirror, RetainedCommit, mirror_repository_name};
use forge_store::{SqliteStore, StorageConfig};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE};

const USAGE: &str = "Usage: sup mirror <command> [--db PATH] [--json]
  add --repo ID --direction incoming|outgoing --remote ADDRESS [--path BARE_PATH] [--retention-days N]
  sync --repo ID
  status [--repo ID]
  push-check --repo ID
  prune-retained --repo ID [--now-ms MS]";

#[derive(Default)]
struct Options<'a> {
    repo: Option<&'a str>,
    direction: Option<&'a str>,
    remote: Option<&'a str>,
    path: Option<&'a str>,
    retention_days: Option<&'a str>,
    now_ms: Option<&'a str>,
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
        "add" | "sync" | "status" | "push-check" | "prune-retained"
    ) {
        return None;
    }
    let mut options = Options::default();
    let mut args = rest.iter().map(String::as_str);
    while let Some(flag) = args.next() {
        let slot = match flag {
            "--json" if !options.json => {
                options.json = true;
                continue;
            }
            "--repo" => &mut options.repo,
            "--db" => &mut options.db,
            "--direction" if command == "add" => &mut options.direction,
            "--remote" if command == "add" => &mut options.remote,
            "--path" if command == "add" => &mut options.path,
            "--retention-days" if command == "add" => &mut options.retention_days,
            "--now-ms" if command == "prune-retained" => &mut options.now_ms,
            _ => return None,
        };
        let value = args
            .next()
            .filter(|arg| !arg.is_empty() && !arg.starts_with("--"))?;
        if slot.replace(value).is_some() {
            return None;
        }
    }
    if (command != "status" && options.repo.is_none())
        || (command == "add"
            && (!matches!(options.direction, Some("incoming" | "outgoing"))
                || options.remote.is_none()))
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
        store.create_mirror(repo, &config, path_str, retention_secs, time)?;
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
    let path = Path::new(&mirror.local_path);
    match command {
        "status" => Ok(Reply::ok(status_text(&mirror), status_data(&mirror))),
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
        "sync" => sync(&mut store, &mirror, time),
        "prune-retained" => {
            let pruned = git::prune_expired_retained(path, time)?;
            store.prune_retained_mirror_commits(repo, time)?;
            Ok(Reply::ok(
                format!("Pruned {pruned} retention refs."),
                json!({"repo_id": redact_secrets(repo), "pruned": pruned}),
            ))
        }
        _ => unreachable!(),
    }
}

fn sync(
    store: &mut SqliteStore,
    mirror: &RepositoryMirror,
    time: i64,
) -> Result<Reply, Box<dyn std::error::Error>> {
    let repo = &mirror.repo_id;
    let path = Path::new(&mirror.local_path);
    let result = match &mirror.config {
        MirrorConfig::Incoming { source } => {
            let pending: Vec<git::RetainedCommit> = store
                .pending_retained_mirror_commits(repo)?
                .into_iter()
                .map(|commit| git::RetainedCommit {
                    ref_name: commit.ref_name,
                    old_oid: commit.old_oid,
                    change_kind: commit.change_kind,
                    retention_ref: commit.retention_ref,
                    retained_at_ms: commit.retained_at_ms,
                    expires_at_ms: commit.expires_at_ms,
                })
                .collect();
            git::sync_incoming_with_intent(
                path,
                source,
                mirror.retention_secs,
                time,
                &pending,
                |planned| {
                    let rows: Vec<RetainedCommit> = planned
                        .iter()
                        .map(|commit| RetainedCommit {
                            ref_name: commit.ref_name.clone(),
                            old_oid: commit.old_oid.clone(),
                            change_kind: commit.change_kind.clone(),
                            retention_ref: commit.retention_ref.clone(),
                            retained_at_ms: commit.retained_at_ms,
                            expires_at_ms: commit.expires_at_ms,
                        })
                        .collect();
                    store
                        .record_pending_retained_commits(repo, &rows)
                        .map_err(|err| err.to_string())
                },
            )
        }
        MirrorConfig::Outgoing { destination } => {
            let expected = store.mirror_remote_refs(repo)?;
            let pending = store.pending_outgoing_refs(repo)?;
            git::sync_outgoing_with_intent(path, destination, &expected, &pending, |planned| {
                store
                    .record_pending_outgoing_refs(repo, planned)
                    .map_err(|err| err.to_string())
            })
        }
    };
    match result {
        Ok(summary) => {
            let retained: Vec<_> = summary
                .retained
                .into_iter()
                .map(|commit| RetainedCommit {
                    ref_name: commit.ref_name,
                    old_oid: commit.old_oid,
                    change_kind: commit.change_kind,
                    retention_ref: commit.retention_ref,
                    retained_at_ms: commit.retained_at_ms,
                    expires_at_ms: commit.expires_at_ms,
                })
                .collect();
            let outgoing = matches!(mirror.config, MirrorConfig::Outgoing { .. })
                .then_some(&summary.remote_refs);
            store.record_mirror_success(
                repo,
                time,
                summary.source_commit_at_ms,
                &retained,
                outgoing,
            )?;
            let updated = summary.updated_refs;
            let retained = retained.len();
            Ok(Reply::ok(
                format!(
                    "Synced {}: {updated} refs updated, {retained} retained.",
                    redact_secrets(repo)
                ),
                json!({"repo_id": redact_secrets(repo), "updated_refs": updated, "refs_behind": 0, "retained": retained}),
            ))
        }
        Err(err) => {
            store.record_mirror_stop(repo, time, &err.reason, err.refs_behind)?;
            Ok(Reply::error(EXIT_FAILED, err.reason))
        }
    }
}

fn status_data(mirror: &RepositoryMirror) -> Value {
    let lag = mirror_lag(
        &mirror.state,
        mirror.last_success_at_ms,
        mirror.last_attempt_at_ms,
        mirror.refs_behind,
    );
    let state = match mirror.state {
        MirrorState::NeverSynced => "never_synced",
        MirrorState::Active => "active",
        MirrorState::Stopped { .. } => "stopped",
    };
    let (authority, address) = match mirror.config.authority() {
        RepositoryAuthority::Remote { address } => ("remote", Some(redact_secrets(address))),
        RepositoryAuthority::Local => ("local", None),
    };
    json!({
        "repo_id": redact_secrets(&mirror.repo_id),
        "direction": mirror.config.direction().as_str(),
        "authority": authority,
        "authoritative_address": address,
        "remote": redact_secrets(mirror.config.remote_address()),
        "path": redact_secrets(&mirror.local_path),
        "retention_secs": mirror.retention_secs,
        "state": state,
        "lag_secs": lag.lag_secs,
        "refs_behind": lag.refs_behind,
        "reason": lag.reason.map(redact_secrets),
        "last_attempt_at_ms": mirror.last_attempt_at_ms,
        "last_success_at_ms": mirror.last_success_at_ms,
        "last_source_commit_at_ms": mirror.last_source_commit_at_ms,
    })
}

fn status_text(mirror: &RepositoryMirror) -> String {
    let data = status_data(mirror);
    let reason = data["reason"]
        .as_str()
        .map_or_else(String::new, |reason| format!(" — {reason}"));
    let behind = data["refs_behind"]
        .as_u64()
        .map_or_else(|| "unknown".into(), |refs| refs.to_string());
    let lag = data["lag_secs"]
        .as_u64()
        .map_or_else(|| "unknown".into(), |seconds| format!("{seconds}s"));
    format!(
        "{} ({}, {} authority): {}; refs behind: {behind}; lag: {lag}{reason}",
        data["repo_id"].as_str().unwrap(),
        data["direction"].as_str().unwrap(),
        data["authority"].as_str().unwrap(),
        data["state"].as_str().unwrap()
    )
}
