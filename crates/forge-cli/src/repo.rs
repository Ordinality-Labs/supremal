use std::path::PathBuf;
use std::process::ExitCode;

use forge_core::hosted_repo::{HostedRepoId, RepoLimits, RepoVisibility, validate_owner};
use forge_server::hosted_repo::{lookup_json, repo_json};
use forge_store::SqliteStore;
use forge_store::hosted_repo::{HostedRepoError, NewHostedRepo, RestoreTarget};
use serde_json::{Value, json};

use crate::refusal::{CliRefusal, has_json_flag};
use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, emit_json};

pub(super) fn run(args: &[String]) -> ExitCode {
    let json_requested = has_json_flag(args);
    let Some((command, args)) = args.split_first() else {
        return usage(json_requested);
    };
    let command = command.as_str();
    let mut iter = args.iter();
    let mut positionals = Vec::new();
    let (mut actor, mut store, mut description, mut new_name) = (None, None, None, None);
    let (mut max_repos, mut max_bytes, mut visibility) = (None, None, None);
    let (mut json_output, mut include_deleted) = (false, false);
    while let Some(arg) = iter.next() {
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
                max_repos = iter.next().and_then(|value| value.parse().ok());
                if max_repos.is_none() {
                    return usage(json_requested);
                }
            }
            "--max-size-bytes" if command == "create" && max_bytes.is_none() => {
                max_bytes = iter.next().and_then(|value| value.parse().ok());
                if max_bytes.is_none() {
                    return usage(json_requested);
                }
            }
            "--actor" | "--store" | "--description" | "--as" => {
                let slot = match arg.as_str() {
                    "--actor" => &mut actor,
                    "--store" => &mut store,
                    "--description" if command == "create" => &mut description,
                    "--as" if command == "restore" => &mut new_name,
                    _ => return usage(json_requested),
                };
                if slot.is_some() {
                    return usage(json_requested);
                }
                *slot = iter
                    .next()
                    .filter(|value| arg == "--description" || !value.starts_with("--"))
                    .map(String::as_str);
                if slot.is_none() {
                    return usage(json_requested);
                }
            }
            value if !value.starts_with('-') => positionals.push(value),
            _ => return usage(json_requested),
        }
    }
    let target = match (command, positionals.as_slice()) {
        ("list", []) => None,
        ("create" | "show" | "archive" | "unarchive" | "delete" | "restore", [target])
        | ("rename", [target, _]) => Some(*target),
        _ => return usage(json_requested),
    };
    let actor = actor.unwrap_or("local");
    if validate_owner(actor).is_err() {
        return usage(json_requested);
    }
    let pair = target.and_then(|target| target.split_once('/'));
    if !matches!(command, "restore" | "list") && pair.is_none() {
        return usage(json_requested);
    }
    let db = store
        .map(PathBuf::from)
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));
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
        let mut store = SqliteStore::open(&db)?;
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
            let label = format!("repo {command}");
            let source = db.display().to_string();
            match error {
                HostedRepoError::Store(store_err) => {
                    CliRefusal::from_store_error(label, source, &store_err)
                        .with_exit_code(EXIT_FAILED)
                        .emit(json_output)
                }
                other => CliRefusal::new(
                    label,
                    EXIT_FAILED,
                    other.to_string(),
                    source,
                    "check the repository name, actor permissions, and store state, then retry",
                )
                .emit(json_output),
            }
        }
    }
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

fn usage(json: bool) -> ExitCode {
    CliRefusal::usage(
        "repo",
        "invalid arguments for sup repo",
        "Usage: sup repo <create|list|show|rename|archive|unarchive|delete|restore> [--actor NAME] [--store PATH] [--json]",
    )
    .emit(json)
}
