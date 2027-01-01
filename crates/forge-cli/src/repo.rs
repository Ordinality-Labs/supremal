use std::process::ExitCode;

use forge_core::hosted_repo::{HostedRepoId, RepoLimits, RepoVisibility, validate_owner};
use forge_server::hosted_repo::{lookup_json, repo_json};
use forge_store::SqliteStore;
use forge_store::hosted_repo::{HostedRepoError, NewHostedRepo, RestoreTarget};
use serde_json::{Value, json};

use crate::cli::{GlobalContext, RepoArgs, RepoCommand};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json};

pub(super) fn run(args: &RepoArgs, global: &GlobalContext) -> ExitCode {
    let (
        command,
        target,
        rename_to,
        actor,
        description,
        as_name,
        max_repos,
        max_bytes,
        visibility,
        include_deleted,
    ) = match &args.command {
        RepoCommand::Create {
            target,
            actor,
            public,
            private,
            description,
            max_repos,
            max_size_bytes,
        } => {
            let visibility = if *public {
                Some(RepoVisibility::Public)
            } else if *private {
                Some(RepoVisibility::Private)
            } else {
                None
            };
            (
                "create",
                Some(target.as_str()),
                None,
                actor.as_deref(),
                description.as_deref(),
                None,
                *max_repos,
                *max_size_bytes,
                visibility,
                false,
            )
        }
        RepoCommand::List {
            actor,
            include_deleted,
        } => (
            "list",
            None,
            None,
            actor.as_deref(),
            None,
            None,
            None,
            None,
            None,
            *include_deleted,
        ),
        RepoCommand::Show { target, actor } => (
            "show",
            Some(target.as_str()),
            None,
            actor.as_deref(),
            None,
            None,
            None,
            None,
            None,
            false,
        ),
        RepoCommand::Rename {
            target,
            new_name,
            actor,
        } => (
            "rename",
            Some(target.as_str()),
            Some(new_name.as_str()),
            actor.as_deref(),
            None,
            None,
            None,
            None,
            None,
            false,
        ),
        RepoCommand::Archive { target, actor } => (
            "archive",
            Some(target.as_str()),
            None,
            actor.as_deref(),
            None,
            None,
            None,
            None,
            None,
            false,
        ),
        RepoCommand::Unarchive { target, actor } => (
            "unarchive",
            Some(target.as_str()),
            None,
            actor.as_deref(),
            None,
            None,
            None,
            None,
            None,
            false,
        ),
        RepoCommand::Delete { target, actor } => (
            "delete",
            Some(target.as_str()),
            None,
            actor.as_deref(),
            None,
            None,
            None,
            None,
            None,
            false,
        ),
        RepoCommand::Restore {
            target,
            actor,
            as_name,
        } => (
            "restore",
            Some(target.as_str()),
            None,
            actor.as_deref(),
            None,
            as_name.as_deref(),
            None,
            None,
            None,
            false,
        ),
    };
    let json_output = global.json;
    let actor = actor.unwrap_or("local");
    if validate_owner(actor).is_err() {
        return usage();
    }
    let pair = target.and_then(|target| target.split_once('/'));
    if !matches!(command, "restore" | "list") && pair.is_none() {
        return usage();
    }
    let db = global.store_path();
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
            "rename" => {
                store.rename_hosted_repo(actor, owner, name, rename_to.unwrap_or_default(), now)
            }
            "archive" => store.archive_hosted_repo(actor, owner, name, now),
            "unarchive" => store.unarchive_hosted_repo(actor, owner, name, now),
            "delete" => store.delete_hosted_repo(actor, owner, name, now),
            "restore" => {
                let id = HostedRepoId(target.unwrap_or_default().into());
                let target = pair.map_or(RestoreTarget::Id(&id), |(owner, name)| {
                    RestoreTarget::Name { owner, name }
                });
                store.restore_hosted_repo(actor, target, as_name, limits, now)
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
        "Usage: sup repo <create|list|show|rename|archive|unarchive|delete|restore> [--actor NAME] [--store PATH] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
