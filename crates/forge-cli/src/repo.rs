use std::path::PathBuf;
use std::process::ExitCode;

use forge_core::hosted_repo::{HostedRepoId, RepoLimits, RepoVisibility, validate_owner};
use forge_core::write_policy::ActorRole;
use forge_server::hosted_repo::{lookup_json, member_json, repo_json};
use forge_store::SqliteStore;
use forge_store::hosted_repo::{
    HostedRepoError, HostedRepoSettingsUpdate, NewHostedRepo, RestoreTarget,
};
use serde_json::{Value, json};

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json};

pub(super) fn run(args: &[String]) -> ExitCode {
    let Some((command, rest)) = args.split_first() else {
        return usage();
    };
    let command = command.as_str();
    if command == "member" {
        return run_member(rest);
    }
    let mut args = rest.iter();
    let mut positionals = Vec::new();
    let (mut actor, mut store, mut description, mut new_name) = (None, None, None, None);
    let (mut max_repos, mut max_bytes, mut visibility) = (None, None, None);
    let (mut json_output, mut include_deleted) = (false, false);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" if !json_output => json_output = true,
            "--include-deleted" if command == "list" && !include_deleted => include_deleted = true,
            "--public" | "--private"
                if matches!(command, "create" | "edit") && visibility.is_none() =>
            {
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
                    "--description" if matches!(command, "create" | "edit") => &mut description,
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
        ("create" | "show" | "edit" | "archive" | "unarchive" | "delete" | "restore", [target])
        | ("rename", [target, _]) => Some(*target),
        _ => return usage(),
    };
    if command == "edit" && description.is_none() && visibility.is_none() {
        return usage();
    }
    let actor = actor.unwrap_or("local");
    if validate_owner(actor).is_err() {
        return usage();
    }
    let pair = target.and_then(|target| target.split_once('/'));
    if !matches!(command, "restore" | "list") && pair.is_none() {
        return usage();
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
                let repos = store.list_hosted_repos(actor, include_deleted)?;
                let mut items = Vec::with_capacity(repos.len());
                for repo in &repos {
                    let role = store.effective_hosted_repo_role(repo, actor)?;
                    items.push(repo_json(repo, role));
                }
                Ok(json!(items))
            } else {
                let lookup = store.get_hosted_repo(actor, owner, name)?;
                let role = store.effective_hosted_repo_role(&lookup.repo, actor)?;
                Ok(lookup_json(&lookup, role))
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
            "edit" => store.update_hosted_repo_settings(
                actor,
                owner,
                name,
                HostedRepoSettingsUpdate {
                    description,
                    visibility,
                },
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
        let role = store.effective_hosted_repo_role(&repo, actor)?;
        Ok(repo_json(&repo, role))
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

fn run_member(args: &[String]) -> ExitCode {
    let Some((action, rest)) = args.split_first() else {
        return usage();
    };
    let action = action.as_str();
    if !matches!(action, "list" | "add" | "remove") {
        return usage();
    }
    let mut args = rest.iter();
    let mut positionals = Vec::new();
    let (mut actor, mut store, mut role_arg) = (None, None, None);
    let mut json_output = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" if !json_output => json_output = true,
            "--actor" | "--store" | "--role" => {
                let slot = match arg.as_str() {
                    "--actor" => &mut actor,
                    "--store" => &mut store,
                    "--role" if action == "add" => &mut role_arg,
                    _ => return usage(),
                };
                if slot.is_some() {
                    return usage();
                }
                *slot = args
                    .next()
                    .filter(|value| !value.starts_with("--"))
                    .map(String::as_str);
                if slot.is_none() {
                    return usage();
                }
            }
            value if !value.starts_with('-') => positionals.push(value),
            _ => return usage(),
        }
    }
    let (target, member_actor, role) = match (action, positionals.as_slice()) {
        ("list", [target]) => (*target, None, None),
        ("add", [target, member]) => {
            let Some(role) = role_arg.and_then(ActorRole::parse) else {
                return usage();
            };
            (*target, Some(*member), Some(role))
        }
        ("add", [target, member, positional_role]) if role_arg.is_none() => {
            let Some(role) = ActorRole::parse(positional_role) else {
                return usage();
            };
            (*target, Some(*member), Some(role))
        }
        ("remove", [target, member]) => (*target, Some(*member), None),
        _ => return usage(),
    };
    let actor = actor.unwrap_or("local");
    if validate_owner(actor).is_err() {
        return usage();
    }
    let Some((owner, name)) = target.split_once('/') else {
        return usage();
    };
    let db = store
        .map(PathBuf::from)
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));
    let result: Result<Value, HostedRepoError> = (|| {
        if action == "list" {
            if !db.try_exists().map_err(forge_store::StoreError::from)? {
                return Err(HostedRepoError::NotFound);
            }
            let store = SqliteStore::open_readonly(&db)?;
            let members = store.list_hosted_repo_members(actor, owner, name)?;
            return Ok(json!(members.iter().map(member_json).collect::<Vec<_>>()));
        }
        let now = forge_server::claims::now_ms();
        let mut store = SqliteStore::open(db)?;
        let member_actor = member_actor.unwrap_or_default();
        match action {
            "add" => {
                let member = store.upsert_hosted_repo_member(
                    actor,
                    owner,
                    name,
                    member_actor,
                    role.unwrap(),
                    now,
                )?;
                Ok(member_json(&member))
            }
            "remove" => {
                store.remove_hosted_repo_member(actor, owner, name, member_actor)?;
                Ok(json!({"actor": member_actor, "removed": true}))
            }
            _ => unreachable!(),
        }
    })();
    match result {
        Ok(data) => {
            if json_output {
                emit_json(&format!("repo member {action}"), true, &data.to_string());
            } else if let Some(items) = data.as_array() {
                if items.is_empty() {
                    println!("No members.");
                }
                for member in items {
                    println!(
                        "{} ({})",
                        member["actor"].as_str().unwrap_or_default(),
                        member["role"].as_str().unwrap_or_default()
                    );
                }
            } else if action == "remove" {
                println!(
                    "Removed {} from {owner}/{name}.",
                    data["actor"].as_str().unwrap_or_default()
                );
            } else {
                println!(
                    "{} ({})",
                    data["actor"].as_str().unwrap_or_default(),
                    data["role"].as_str().unwrap_or_default()
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            if json_output {
                emit_json(
                    &format!("repo member {action}"),
                    false,
                    &json!({"error": error.to_string()}).to_string(),
                );
            } else {
                eprintln!("sup repo member {action}: {error}");
            }
            ExitCode::from(EXIT_FAILED)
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

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup repo <create|list|show|edit|rename|archive|unarchive|delete|restore|member> [--actor NAME] [--store PATH] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
