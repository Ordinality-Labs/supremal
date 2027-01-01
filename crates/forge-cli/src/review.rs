use std::path::PathBuf;
use std::process::ExitCode;

use forge_connect::review::{
    ForgejoReviewInboxSource, GitHubReviewInboxSource, GitLabReviewInboxSource, sync_review_inbox,
};
use forge_connect::{CurlForgejoTransport, CurlGitLabTransport, GhCliTransport, RateBudget};
use forge_core::account::AccountId;
use forge_core::review::{DraftRevisionStatus, ReviewAccount, ReviewTarget, check_draft_revision};
use forge_store::profile::Profile;
use forge_store::review::{
    ReviewCheckpoint, parse_review_draft, review_checkpoint_json, review_draft_json,
    review_item_json,
};
use forge_store::{SqliteStore, StoreError};
use serde_json::{Map, Value, json};

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

#[derive(Clone, Copy)]
enum Command {
    Inbox,
    List,
    Save,
    Check,
    Delete,
    CheckpointSave,
    CheckpointGet,
    CheckpointList,
    CheckpointDelete,
    Sync,
}

impl Command {
    fn name(self) -> &'static str {
        match self {
            Self::Inbox => "reviews",
            Self::List => "reviews draft list",
            Self::Save => "reviews draft save",
            Self::Check => "reviews draft check",
            Self::Delete => "reviews draft delete",
            Self::CheckpointSave => "reviews checkpoint save",
            Self::CheckpointGet => "reviews checkpoint get",
            Self::CheckpointList => "reviews checkpoint list",
            Self::CheckpointDelete => "reviews checkpoint delete",
            Self::Sync => "reviews sync",
        }
    }

    fn fields(self) -> &'static [&'static str] {
        match self {
            Self::Inbox | Self::List | Self::CheckpointList => &[],
            Self::Save => &[
                "id",
                "provider",
                "instance",
                "account",
                "repository",
                "change",
                "revision",
                "body",
            ],
            Self::Check => &["id", "revision"],
            Self::Delete => &["id"],
            Self::CheckpointSave => &[
                "provider",
                "instance",
                "account",
                "repository",
                "change",
                "base",
                "head",
            ],
            Self::CheckpointGet | Self::CheckpointDelete => {
                &["provider", "instance", "account", "repository", "change"]
            }
            Self::Sync => &[],
        }
    }

    fn optional_fields(self) -> &'static [&'static str] {
        match self {
            Self::Sync => &["provider", "instance", "account"],
            _ => &[],
        }
    }
}

struct Options {
    command: Command,
    path: PathBuf,
    values: Value,
    json: bool,
}

fn parse(args: &[String]) -> Option<Options> {
    let (command, args) = match args.first().map(String::as_str) {
        Some("draft") => {
            let command = match args.get(1)?.as_str() {
                "list" => Command::List,
                "save" => Command::Save,
                "check" => Command::Check,
                "delete" => Command::Delete,
                _ => return None,
            };
            (command, &args[2..])
        }
        Some("checkpoint") => {
            let command = match args.get(1)?.as_str() {
                "save" => Command::CheckpointSave,
                "get" => Command::CheckpointGet,
                "list" => Command::CheckpointList,
                "delete" => Command::CheckpointDelete,
                _ => return None,
            };
            (command, &args[2..])
        }
        Some("sync") => (Command::Sync, &args[1..]),
        _ => (Command::Inbox, args),
    };
    let mut path = None;
    let mut values = Map::new();
    let mut json = false;
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let name = flag.strip_prefix("--")?;
        match name {
            "json" if !json => json = true,
            "store" if path.is_none() => {
                path = Some(PathBuf::from(args.next().filter(|arg| !arg.is_empty())?));
            }
            name if command.fields().contains(&name)
                || command.optional_fields().contains(&name) =>
            {
                let value = args.next().filter(|arg| !arg.trim().is_empty())?;
                if values.insert(name.to_owned(), json!(value)).is_some() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let has_all_required = command
        .fields()
        .iter()
        .all(|field| values.contains_key(*field));
    has_all_required.then(|| Options {
        command,
        path: path
            .or_else(SqliteStore::configured_path)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH)),
        values: Value::Object(values),
        json,
    })
}

#[allow(clippy::disallowed_methods)]
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn target_from_values(values: &Value) -> ReviewTarget {
    ReviewTarget {
        source: ReviewAccount {
            provider: values["provider"].as_str().unwrap_or_default().to_owned(),
            instance: values["instance"].as_str().unwrap_or_default().to_owned(),
            account: values["account"].as_str().unwrap_or_default().to_owned(),
        },
        repository: values["repository"].as_str().unwrap_or_default().to_owned(),
        change: values["change"].as_str().unwrap_or_default().to_owned(),
    }
}

impl Options {
    fn execute(&self) -> Result<(u8, Value), StoreError> {
        let mut store = if matches!(
            self.command,
            Command::Save
                | Command::Delete
                | Command::CheckpointSave
                | Command::CheckpointDelete
                | Command::Sync
        ) {
            SqliteStore::open(&self.path)?
        } else {
            SqliteStore::open_readonly(&self.path)?
        };
        let id = || self.values["id"].as_str().expect("parsed id");
        let result = match self.command {
            Command::Inbox => {
                json!({"items": store.list_review_items()?.iter().map(review_item_json).collect::<Vec<_>>()})
            }
            Command::List => {
                json!({"items": store.list_review_drafts()?.iter().map(review_draft_json).collect::<Vec<_>>()})
            }
            Command::Save => {
                let draft = parse_review_draft(&self.values)?;
                store.save_review_draft(&draft)?;
                review_draft_json(&draft)
            }
            Command::Check => {
                let Some(draft) = store.get_review_draft(id())? else {
                    return Ok((EXIT_FAILED, json!({"error": "unknown review draft"})));
                };
                let revision = self.values["revision"].as_str().expect("parsed revision");
                match check_draft_revision(&draft, revision) {
                    DraftRevisionStatus::Current => json!({"id": draft.id, "status": "current"}),
                    DraftRevisionStatus::Stale => {
                        return Ok((
                            EXIT_FAILED,
                            json!({
                                "id": draft.id, "status": "stale", "draft_revision": draft.revision,
                                "current_revision": revision, "warning": "target revision changed; update the draft before sending"
                            }),
                        ));
                    }
                }
            }
            Command::Delete => {
                if !store.delete_review_draft(id())? {
                    return Ok((EXIT_FAILED, json!({"error": "unknown review draft"})));
                }
                json!({"id": id(), "deleted": true})
            }
            Command::CheckpointSave => {
                let checkpoint = ReviewCheckpoint {
                    target: target_from_values(&self.values),
                    base_rev: self.values["base"]
                        .as_str()
                        .expect("parsed base")
                        .to_owned(),
                    head_rev: self.values["head"]
                        .as_str()
                        .expect("parsed head")
                        .to_owned(),
                    updated_at_ms: now_ms(),
                };
                store.save_review_checkpoint(&checkpoint)?;
                review_checkpoint_json(&checkpoint)
            }
            Command::CheckpointGet => {
                let target = target_from_values(&self.values);
                let Some(checkpoint) = store.get_review_checkpoint(&target)? else {
                    return Ok((EXIT_FAILED, json!({"error": "unknown review checkpoint"})));
                };
                review_checkpoint_json(&checkpoint)
            }
            Command::CheckpointList => {
                json!({"items": store.list_review_checkpoints()?.iter().map(review_checkpoint_json).collect::<Vec<_>>()})
            }
            Command::CheckpointDelete => {
                let target = target_from_values(&self.values);
                if !store.delete_review_checkpoint(&target)? {
                    return Ok((EXIT_FAILED, json!({"error": "unknown review checkpoint"})));
                }
                json!({"deleted": true})
            }
            Command::Sync => return self.execute_sync(&mut store),
        };
        Ok((EXIT_OK, result))
    }

    fn execute_sync(&self, store: &mut SqliteStore) -> Result<(u8, Value), StoreError> {
        let provider_filter = self.values.get("provider").and_then(Value::as_str);
        let instance_filter = self.values.get("instance").and_then(Value::as_str);
        let account_filter = self.values.get("account").and_then(Value::as_str);
        let refs = store.credential_refs()?;
        let now = now_ms();
        let mut results = Vec::new();
        let mut any_failed = false;

        for cred in refs {
            let provider_str = cred.provider.as_str();
            if provider_filter.is_some_and(|p| p != provider_str)
                || instance_filter.is_some_and(|i| i != cred.instance)
                || account_filter.is_some_and(|a| a != cred.login && a != cred.provider_user_id)
            {
                continue;
            }
            let account = ReviewAccount {
                provider: provider_str.to_owned(),
                instance: cred.instance.clone(),
                account: cred.login.clone(),
            };
            let outcome = match provider_str {
                "github" => {
                    let Some(profile) = Profile::from_database(&self.path) else {
                        any_failed = true;
                        results.push(json!({
                            "provider": provider_str,
                            "instance": cred.instance,
                            "account": cred.login,
                            "status": "error",
                            "message": "GitHub review sync requires a profile database",
                        }));
                        continue;
                    };
                    let Some(account_id) =
                        AccountId::new(provider_str, &cred.instance, &cred.provider_user_id)
                    else {
                        any_failed = true;
                        results.push(json!({
                            "provider": provider_str,
                            "instance": cred.instance,
                            "account": cred.login,
                            "status": "error",
                            "message": "invalid GitHub account ID",
                        }));
                        continue;
                    };
                    match GhCliTransport::new(profile, account_id) {
                        Ok(transport) => {
                            let mut source = GitHubReviewInboxSource::new(
                                account,
                                transport,
                                RateBudget::default_at(now),
                                now,
                            );
                            sync_review_inbox(store, &mut source)?
                        }
                        Err(err) => {
                            any_failed = true;
                            results.push(json!({
                                "provider": provider_str,
                                "instance": cred.instance,
                                "account": cred.login,
                                "status": "error",
                                "message": err.to_string(),
                            }));
                            continue;
                        }
                    }
                }
                "gitlab" => {
                    let token = std::env::var("GITLAB_TOKEN").ok();
                    let base_url = if cred.instance.starts_with("http://")
                        || cred.instance.starts_with("https://")
                    {
                        cred.instance.clone()
                    } else {
                        format!("https://{}", cred.instance)
                    };
                    match CurlGitLabTransport::new(token) {
                        Ok(transport) => {
                            let mut source =
                                GitLabReviewInboxSource::new(account, base_url, transport, now);
                            sync_review_inbox(store, &mut source)?
                        }
                        Err(err) => {
                            any_failed = true;
                            results.push(json!({
                                "provider": provider_str,
                                "instance": cred.instance,
                                "account": cred.login,
                                "status": "error",
                                "message": err.to_string(),
                            }));
                            continue;
                        }
                    }
                }
                "forgejo" | "gitea" => {
                    let token = std::env::var("FORGEJO_TOKEN").ok();
                    let base_url = if cred.instance.starts_with("http://")
                        || cred.instance.starts_with("https://")
                    {
                        cred.instance.clone()
                    } else {
                        format!("https://{}", cred.instance)
                    };
                    match CurlForgejoTransport::new(token) {
                        Ok(transport) => {
                            let mut source =
                                ForgejoReviewInboxSource::new(account, base_url, transport, now);
                            sync_review_inbox(store, &mut source)?
                        }
                        Err(err) => {
                            any_failed = true;
                            results.push(json!({
                                "provider": provider_str,
                                "instance": cred.instance,
                                "account": cred.login,
                                "status": "error",
                                "message": err.to_string(),
                            }));
                            continue;
                        }
                    }
                }
                other => {
                    results.push(json!({
                        "provider": other,
                        "instance": cred.instance,
                        "account": cred.login,
                        "status": "skipped",
                        "message": "provider does not support review inbox sync",
                    }));
                    continue;
                }
            };
            let count = match &outcome {
                forge_connect::FetchOutcome::Complete { value, .. }
                | forge_connect::FetchOutcome::Partial { value, .. } => value.len(),
                _ => 0,
            };
            if !matches!(
                outcome,
                forge_connect::FetchOutcome::Complete { .. }
                    | forge_connect::FetchOutcome::Empty { .. }
            ) {
                any_failed = true;
            }
            results.push(json!({
                "provider": provider_str,
                "instance": cred.instance,
                "account": cred.login,
                "status": outcome.kind(),
                "items": count,
            }));
        }

        let exit = if any_failed { EXIT_FAILED } else { EXIT_OK };
        Ok((
            exit,
            json!({
                "accounts": results.len(),
                "synced": results,
            }),
        ))
    }
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let (command, exit, data, json) = match parse(args) {
        Some(options) => {
            let (exit, data) = options.execute().unwrap_or_else(|error| {
                (
                    EXIT_UNREADABLE,
                    json!({"error": crate::redact_secrets(&error.to_string())}),
                )
            });
            (options.command.name(), exit, data, options.json)
        }
        None => (
            "reviews",
            EXIT_USAGE,
            json!({"error": concat!(
                "Usage: sup reviews [--store PATH] [--json]\n",
                "       sup reviews sync [--provider PROVIDER] [--instance HOST] [--account LOGIN] [--store PATH] [--json]\n",
                "       sup reviews checkpoint save|get|list|delete [--store PATH] [--json]\n",
                "       sup reviews draft list|save|check|delete [--store PATH] [--json]\n",
                "       save: --id ID --provider PROVIDER --instance HOST --account LOGIN ",
                "--repository REPO --change CHANGE --revision REV --body TEXT\n",
                "       check: --id ID --revision CURRENT_REV; delete: --id ID"
            )}),
            args.iter().any(|arg| arg == "--json"),
        ),
    };
    if json {
        emit_json(command, exit == EXIT_OK, &data.to_string());
    } else if exit == EXIT_OK {
        println!("{data:#}");
    } else if let Some(error) = data["error"].as_str().or_else(|| data["warning"].as_str()) {
        eprintln!("{command}: {error}");
    }
    ExitCode::from(exit)
}
