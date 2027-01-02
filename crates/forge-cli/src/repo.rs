use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::fork_maintenance::MIN_UNREACHABLE_RETENTION_SECS;
use forge_core::hosted_repo::{HostedRepoId, RepoLimits, RepoVisibility, validate_owner};
use forge_core::repo_import::ImportRecordKind;
use forge_server::hosted_repo::{
    default_switch_json, import_run_json, lookup_json, parse_import_run_value, repo_json,
    switch_state_json,
};
use forge_store::SqliteStore;
use forge_store::hosted_repo::{HostedRepoError, NewHostedRepo, RestoreTarget};
use forge_store::repo_migration::{
    NewImportRun, PersistedLossEntry, parse_import_source, parse_switch_step,
};
use serde_json::{Value, json};

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json};

pub(super) fn run(args: &[String]) -> ExitCode {
    let Some((command, rest)) = args.split_first() else {
        return usage();
    };
    match command.as_str() {
        "import" => return run_import(rest),
        "switch" => return run_switch(rest),
        "fork" => return run_fork(rest),
        "maintenance" => return run_maintenance(rest),
        _ => {}
    }
    let command = command.as_str();
    let mut args = rest.iter();
    let mut positionals = Vec::new();
    let (mut actor, mut store, mut description, mut new_name) = (None, None, None, None);
    let (mut max_repos, mut max_bytes, mut visibility) = (None, None, None);
    let (mut json_output, mut include_deleted) = (false, false);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" if !json_output => json_output = true,
            "--include-deleted" if command == "list" && !include_deleted => include_deleted = true,
            "--public" | "--private" if command == "create" && visibility.is_none() => {
                visibility = Some(if arg == "--public" {
                    RepoVisibility::Public
                } else {
                    RepoVisibility::Private
                });
            }
            "--max-repos" if command == "create" && max_repos.is_none() => {
                max_repos = args.next().and_then(|value| value.parse().ok());
                if max_repos.is_none() {
                    return usage();
                }
            }
            "--max-size-bytes" if command == "create" && max_bytes.is_none() => {
                max_bytes = args.next().and_then(|value| value.parse().ok());
                if max_bytes.is_none() {
                    return usage();
                }
            }
            "--actor" | "--store" | "--description" | "--as" => {
                let slot = match arg.as_str() {
                    "--actor" => &mut actor,
                    "--store" => &mut store,
                    "--description" if command == "create" => &mut description,
                    "--as" if command == "restore" => &mut new_name,
                    _ => return usage(),
                };
                if slot.is_some() {
                    return usage();
                }
                *slot = args
                    .next()
                    .filter(|value| arg == "--description" || !value.starts_with("--"))
                    .map(String::as_str);
                if slot.is_none() {
                    return usage();
                }
            }
            value if !value.starts_with('-') => positionals.push(value),
            _ => return usage(),
        }
    }
    let target = match (command, positionals.as_slice()) {
        ("list", []) => None,
        ("create" | "show" | "archive" | "unarchive" | "delete" | "restore", [target])
        | ("rename", [target, _]) => Some(*target),
        _ => return usage(),
    };
    let actor = actor.unwrap_or("local");
    if validate_owner(actor).is_err() {
        return usage();
    }
    let pair = target.and_then(|target| target.split_once('/'));
    if !matches!(command, "restore" | "list") && pair.is_none() {
        return usage();
    }
    let db = resolve_store(store);
    let mut limits = RepoLimits::default();
    if let Some(max) = max_repos {
        limits.max_repos = max;
    }
    if let Some(max) = max_bytes {
        limits.max_repo_bytes = max;
    }
    let result: Result<Value, HostedRepoError> = (|| {
        let (owner, name) = pair.unwrap_or_default();
        if matches!(command, "list" | "show") {
            if !db.try_exists().map_err(forge_store::StoreError::from)? {
                return if command == "list" {
                    Ok(json!([]))
                } else {
                    Err(HostedRepoError::NotFound)
                };
            }
            let store = SqliteStore::open_readonly(&db)?;
            return if command == "list" {
                Ok(json!(
                    store
                        .list_hosted_repos(actor, include_deleted)?
                        .iter()
                        .map(repo_json)
                        .collect::<Vec<_>>()
                ))
            } else {
                Ok(lookup_json(&store.get_hosted_repo(actor, owner, name)?))
            };
        }
        let now = forge_server::claims::now_ms();
        let mut store = SqliteStore::open(db)?;
        let repo = match command {
            "create" => store.create_hosted_repo(
                actor,
                NewHostedRepo {
                    owner,
                    name,
                    visibility: visibility.unwrap_or_default(),
                    description: description.unwrap_or_default(),
                },
                limits,
                now,
            ),
            "rename" => store.rename_hosted_repo(actor, owner, name, positionals[1], now),
            "archive" => store.archive_hosted_repo(actor, owner, name, now),
            "unarchive" => store.unarchive_hosted_repo(actor, owner, name, now),
            "delete" => store.delete_hosted_repo(actor, owner, name, now),
            "restore" => {
                let id = HostedRepoId(target.unwrap_or_default().into());
                let target = pair.map_or(RestoreTarget::Id(&id), |(owner, name)| {
                    RestoreTarget::Name { owner, name }
                });
                store.restore_hosted_repo(actor, target, new_name, limits, now)
            }
            _ => unreachable!(),
        }?;
        Ok(repo_json(&repo))
    })();
    match result {
        Ok(data) => {
            if json_output {
                emit_json(&format!("repo {command}"), true, &data.to_string());
            } else if let Some(items) = data.as_array() {
                if items.is_empty() {
                    println!("No repositories.");
                }
                for repo in items {
                    print_repo(repo);
                }
            } else if command == "show" {
                print_repo(&data["repo"]);
                if let Some(previous) = data["redirected_from"].as_str() {
                    println!("Redirected from {previous}");
                }
            } else {
                print_repo(&data);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            if json_output {
                emit_json(
                    &format!("repo {command}"),
                    false,
                    &json!({"error": error.to_string()}).to_string(),
                );
            } else {
                eprintln!("sup repo {command}: {error}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn run_import(args: &[String]) -> ExitCode {
    let mut iter = args.iter();
    let mut target: Option<&str> = None;
    let mut actor: Option<&str> = None;
    let mut store: Option<&str> = None;
    let mut source: Option<&str> = None;
    let mut report_file: Option<&str> = None;
    let mut read_only: Option<bool> = None;
    let mut estimated_duration_secs: Option<u64> = None;
    let mut estimated_api_requests: Option<u64> = None;
    let mut api_budget_remaining: Option<u64> = None;
    let mut commits: Option<u64> = None;
    let mut dry_run = false;
    let mut list = false;
    let mut json_output = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json_output => json_output = true,
            "--dry-run" if !dry_run => dry_run = true,
            "--list" if !list => list = true,
            "--actor" => {
                actor = iter.next().map(String::as_str);
                if actor.is_none() {
                    return usage();
                }
            }
            "--store" | "--db" => {
                store = iter.next().map(String::as_str);
                if store.is_none() {
                    return usage();
                }
            }
            "--source" => {
                source = iter.next().map(String::as_str);
                if source.is_none() {
                    return usage();
                }
            }
            "--report-file" => {
                report_file = iter.next().map(String::as_str);
                if report_file.is_none() {
                    return usage();
                }
            }
            "--read-only" => {
                read_only = match iter.next().map(String::as_str) {
                    Some("true") => Some(true),
                    Some("false") => Some(false),
                    _ => return usage(),
                };
            }
            "--estimated-duration-secs" => {
                estimated_duration_secs = iter.next().and_then(|v| v.parse().ok());
                if estimated_duration_secs.is_none() {
                    return usage();
                }
            }
            "--estimated-api-requests" => {
                estimated_api_requests = iter.next().and_then(|v| v.parse().ok());
                if estimated_api_requests.is_none() {
                    return usage();
                }
            }
            "--api-budget-remaining" => {
                api_budget_remaining = iter.next().and_then(|v| v.parse().ok());
                if api_budget_remaining.is_none() {
                    return usage();
                }
            }
            "--commits" => {
                commits = iter.next().and_then(|v| v.parse().ok());
                if commits.is_none() {
                    return usage();
                }
            }
            value if !value.starts_with('-') && target.is_none() => target = Some(value),
            _ => return usage(),
        }
    }

    let Some((owner, name)) = target.and_then(|t| t.split_once('/')) else {
        return usage();
    };
    let actor = actor.unwrap_or("local");
    if validate_owner(actor).is_err() {
        return usage();
    }
    let db = resolve_store(store);

    let outcome: Result<(String, Value), String> = (|| {
        if list {
            if !db.try_exists().map_err(|e| e.to_string())? {
                return Err("repository not found".into());
            }
            let store = SqliteStore::open_readonly(&db).map_err(|e| e.to_string())?;
            let lookup = store
                .get_hosted_repo(actor, owner, name)
                .map_err(|e| e.to_string())?;
            let runs = store
                .list_import_runs(&lookup.repo.owner, &lookup.repo.name)
                .map_err(|e| e.to_string())?;
            let text = format!(
                "{}/{}: {} import run(s).",
                lookup.repo.owner,
                lookup.repo.name,
                runs.len()
            );
            return Ok((
                text,
                json!({
                    "owner": lookup.repo.owner,
                    "name": lookup.repo.name,
                    "runs": runs.iter().map(import_run_json).collect::<Vec<_>>(),
                }),
            ));
        }

        let mut run = if let Some(path) = report_file {
            let raw = fs::read_to_string(Path::new(path))
                .map_err(|e| format!("failed to read report file: {e}"))?;
            let value: Value = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid JSON in report file: {e}"))?;
            parse_import_run_value(&value)?
        } else {
            let Some(src) = source.and_then(parse_import_source) else {
                return Err("--source (github|gitlab|forgejo) or --report-file is required".into());
            };
            let mut entries = Vec::new();
            if let Some(count) = commits {
                entries.push(PersistedLossEntry {
                    kind: ImportRecordKind::Commit,
                    source_count: count,
                    exact_count: count,
                    changed_count: 0,
                    dropped_count: 0,
                    note: None,
                });
            }
            NewImportRun {
                source: src,
                read_only_source: read_only.unwrap_or(true),
                estimated_duration_secs: estimated_duration_secs.unwrap_or(0),
                estimated_api_requests: estimated_api_requests.unwrap_or(0),
                api_budget_remaining: api_budget_remaining.unwrap_or(0),
                entries,
                authors: Vec::new(),
                approvals: Vec::new(),
                dry_run,
            }
        };
        if dry_run {
            run.dry_run = true;
        }
        if let Some(ro) = read_only {
            run.read_only_source = ro;
        }

        let mut store = SqliteStore::open(db).map_err(|e| e.to_string())?;
        let lookup = store
            .get_hosted_repo(actor, owner, name)
            .map_err(|e| e.to_string())?;
        if !lookup.repo.owner.eq_ignore_ascii_case(actor) {
            return Err("repository not found".into());
        }
        let saved = store
            .record_import_run(
                &lookup.repo.owner,
                &lookup.repo.name,
                &run,
                forge_server::claims::now_ms(),
            )
            .map_err(|e| e.to_string())?;
        let text = format!(
            "Recorded {} import run #{} for {}/{} (approvals_authorizing: {}).",
            saved.status, saved.id, saved.repo_owner, saved.repo_name, saved.approvals_authorizing
        );
        Ok((text, import_run_json(&saved)))
    })();

    emit_subcommand("repo import", json_output, outcome)
}

fn run_switch(args: &[String]) -> ExitCode {
    let mut iter = args.iter();
    let mut target: Option<&str> = None;
    let mut actor: Option<&str> = None;
    let mut store: Option<&str> = None;
    let mut step: Option<&str> = None;
    let mut epoch: Option<u64> = None;
    let mut status_only = false;
    let mut rollback = false;
    let mut refs_matched = false;
    let mut writes_carried_back = false;
    let mut approve = false;
    let mut json_output = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json_output => json_output = true,
            "--status" if !status_only => status_only = true,
            "--rollback" if !rollback => rollback = true,
            "--refs-matched" if !refs_matched => refs_matched = true,
            "--writes-carried-back" if !writes_carried_back => writes_carried_back = true,
            "--approve" if !approve => approve = true,
            "--actor" => {
                actor = iter.next().map(String::as_str);
                if actor.is_none() {
                    return usage();
                }
            }
            "--store" | "--db" => {
                store = iter.next().map(String::as_str);
                if store.is_none() {
                    return usage();
                }
            }
            "--step" => {
                step = iter.next().map(String::as_str);
                if step.is_none() {
                    return usage();
                }
            }
            "--epoch" => {
                epoch = iter.next().and_then(|v| v.parse().ok());
                if epoch.is_none() {
                    return usage();
                }
            }
            value if !value.starts_with('-') && target.is_none() => target = Some(value),
            _ => return usage(),
        }
    }

    let Some((owner, name)) = target.and_then(|t| t.split_once('/')) else {
        return usage();
    };
    let actor = actor.unwrap_or("local");
    if validate_owner(actor).is_err() {
        return usage();
    }
    if (rollback && step.is_some()) || (status_only && (rollback || step.is_some())) {
        return usage();
    }
    let db = resolve_store(store);

    let outcome: Result<(String, Value), String> = (|| {
        if status_only || (!rollback && step.is_none()) {
            if !db.try_exists().map_err(|e| e.to_string())? {
                return Err("repository not found".into());
            }
            let store = SqliteStore::open_readonly(&db).map_err(|e| e.to_string())?;
            let lookup = store
                .get_hosted_repo(actor, owner, name)
                .map_err(|e| e.to_string())?;
            let state = store
                .get_authority_switch(&lookup.repo.owner, &lookup.repo.name)
                .map_err(|e| e.to_string())?;
            let data = match state {
                Some(ref persisted) => switch_state_json(persisted),
                None => default_switch_json(&lookup.repo.owner, &lookup.repo.name),
            };
            let text = format!(
                "{}/{}: step={} authority={} epoch={} sealed={}",
                lookup.repo.owner,
                lookup.repo.name,
                data["step"].as_str().unwrap_or_default(),
                data["authority"].as_str().unwrap_or_default(),
                data["epoch"],
                data["sealed"]
            );
            return Ok((text, data));
        }

        let mut store = SqliteStore::open(db).map_err(|e| e.to_string())?;
        let lookup = store
            .get_hosted_repo(actor, owner, name)
            .map_err(|e| e.to_string())?;
        if !lookup.repo.owner.eq_ignore_ascii_case(actor) {
            return Err("repository not found".into());
        }
        let now = forge_server::claims::now_ms();
        let persisted = if rollback {
            store
                .rollback_authority_switch(
                    &lookup.repo.owner,
                    &lookup.repo.name,
                    epoch,
                    writes_carried_back,
                    approve,
                    now,
                )
                .map_err(|e| e.to_string())?
        } else {
            let parsed = step
                .and_then(parse_switch_step)
                .ok_or_else(|| "unknown authority-switch step".to_owned())?;
            store
                .advance_authority_switch(
                    &lookup.repo.owner,
                    &lookup.repo.name,
                    epoch,
                    parsed,
                    refs_matched,
                    approve,
                    now,
                )
                .map_err(|e| e.to_string())?
        };
        let data = switch_state_json(&persisted);
        let text = format!(
            "{}/{}: step={} authority={} epoch={} sealed={}",
            persisted.repo_owner,
            persisted.repo_name,
            data["step"].as_str().unwrap_or_default(),
            data["authority"].as_str().unwrap_or_default(),
            persisted.state.epoch,
            persisted.state.sealed
        );
        Ok((text, data))
    })();

    emit_subcommand("repo switch", json_output, outcome)
}

fn run_fork(args: &[String]) -> ExitCode {
    let mut iter = args.iter();
    let mut positionals: Vec<&str> = Vec::new();
    let mut actor: Option<&str> = None;
    let mut store: Option<&str> = None;
    let mut visibility: Option<RepoVisibility> = None;
    let mut opt_in_share = false;
    let mut json_output = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json_output => json_output = true,
            "--opt-in-share" if !opt_in_share => opt_in_share = true,
            "--public" if visibility.is_none() => visibility = Some(RepoVisibility::Public),
            "--private" if visibility.is_none() => visibility = Some(RepoVisibility::Private),
            "--actor" => {
                actor = iter.next().map(String::as_str);
                if actor.is_none() {
                    return usage();
                }
            }
            "--store" | "--db" => {
                store = iter.next().map(String::as_str);
                if store.is_none() {
                    return usage();
                }
            }
            value if !value.starts_with('-') => positionals.push(value),
            _ => return usage(),
        }
    }
    let [upstream, fork_name] = positionals.as_slice() else {
        return usage();
    };
    let Some((upstream_owner, upstream_name)) = upstream.split_once('/') else {
        return usage();
    };
    let actor = actor.unwrap_or("local");
    if validate_owner(actor).is_err() {
        return usage();
    }
    let db = resolve_store(store);
    let outcome: Result<(String, Value), String> = (|| {
        let mut store = SqliteStore::open(db).map_err(|e| e.to_string())?;
        let forked = store
            .fork_hosted_repo(
                actor,
                upstream_owner,
                upstream_name,
                fork_name,
                visibility,
                opt_in_share,
                RepoLimits::default(),
                forge_server::claims::now_ms(),
            )
            .map_err(|e| e.to_string())?;
        let text = format!(
            "Forked {}/{} -> {}/{} (shares_object_store: {})",
            upstream_owner,
            upstream_name,
            forked.repo.owner,
            forked.repo.name,
            forked.shares_object_store
        );
        Ok((
            text,
            json!({
                "repo": repo_json(&forked.repo),
                "upstream_id": forked.upstream_id.0,
                "shares_object_store": forked.shares_object_store,
            }),
        ))
    })();
    emit_subcommand("repo fork", json_output, outcome)
}

fn run_maintenance(args: &[String]) -> ExitCode {
    let mut iter = args.iter();
    let mut target: Option<&str> = None;
    let mut actor: Option<&str> = None;
    let mut store: Option<&str> = None;
    let mut retention_days: Option<u64> = None;
    let mut dry_run = false;
    let mut json_output = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json_output => json_output = true,
            "--dry-run" if !dry_run => dry_run = true,
            "--actor" => {
                actor = iter.next().map(String::as_str);
                if actor.is_none() {
                    return usage();
                }
            }
            "--store" | "--db" => {
                store = iter.next().map(String::as_str);
                if store.is_none() {
                    return usage();
                }
            }
            "--retention-days" => {
                retention_days = iter.next().and_then(|v| v.parse().ok());
                if retention_days.is_none() {
                    return usage();
                }
            }
            value if !value.starts_with('-') && target.is_none() => target = Some(value),
            _ => return usage(),
        }
    }
    let Some((owner, name)) = target.and_then(|t| t.split_once('/')) else {
        return usage();
    };
    let actor = actor.unwrap_or("local");
    if validate_owner(actor).is_err() {
        return usage();
    }
    let db = resolve_store(store);
    let requested_secs = retention_days.unwrap_or(14).saturating_mul(24 * 60 * 60);
    let effective_secs = requested_secs.max(MIN_UNREACHABLE_RETENTION_SECS);
    let outcome: Result<(String, Value), String> = (|| {
        let store = SqliteStore::open_readonly(&db).map_err(|e| e.to_string())?;
        let now_secs = u64::try_from(forge_server::claims::now_ms().max(0)).unwrap_or(0) / 1_000;
        let summary = store
            .dry_run_hosted_maintenance(actor, owner, name, &[], now_secs, requested_secs)
            .map_err(|e| e.to_string())?;
        let text = format!(
            "{owner}/{name}: maintenance dry-run (effective_retention_secs={effective_secs}, remove={})",
            summary.remove
        );
        Ok((
            text,
            json!({
                "owner": owner,
                "name": name,
                "dry_run": true,
                "effective_retention_secs": effective_secs,
                "maintenance_summary": {
                    "keep_reachable": summary.keep_reachable,
                    "keep_pinned": summary.keep_pinned,
                    "keep_grace": summary.keep_grace,
                    "remove": summary.remove,
                },
            }),
        ))
    })();
    emit_subcommand("repo maintenance", json_output, outcome)
}

fn emit_subcommand(
    command: &str,
    json_output: bool,
    outcome: Result<(String, Value), String>,
) -> ExitCode {
    match outcome {
        Ok((text, data)) => {
            if json_output {
                emit_json(command, true, &data.to_string());
            } else {
                println!("{text}");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            if json_output {
                emit_json(command, false, &json!({"error": error}).to_string());
            } else {
                eprintln!("sup {command}: {error}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn resolve_store(store: Option<&str>) -> PathBuf {
    store
        .map(PathBuf::from)
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH))
}

fn print_repo(repo: &Value) {
    let text = |key: &str| repo[key].as_str().unwrap_or_default();
    println!(
        "{}/{} ({}; {}; ID: {})",
        text("owner"),
        text("name"),
        text("visibility"),
        text("state"),
        text("id")
    );
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup repo <create|list|show|rename|archive|unarchive|delete|restore|import|switch|fork|maintenance> [--actor NAME] [--store PATH] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
