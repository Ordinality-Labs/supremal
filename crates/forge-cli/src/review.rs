use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_connect::action::{ActionConditions, ActionError, ActionRequest};
use forge_connect::review::{
    GhCliReviewInboxSource, GhCliReviewTransport, ReviewAction, ReviewExecution, sync_review_inbox,
};
use forge_connect::{FetchOutcome, GhCliTransport};
use forge_core::account::AccountId;
use forge_core::action::{ActionActors, ActionKind, ActionPreview, ActionState};
use forge_core::review::{DraftRevisionStatus, ReviewAccount, ReviewTarget, check_draft_revision};
use forge_store::profile::Profile;
use forge_store::review::{parse_review_draft, review_draft_json, review_item_json};
use forge_store::{ActionRecord, SqliteStore};
use serde_json::{Map, Value, json};

use crate::{
    DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE,
    emit_json,
};

#[derive(Clone, Copy)]
enum Command {
    Inbox,
    Sync,
    Send,
    List,
    Save,
    Check,
    Delete,
    DraftSend,
}

impl Command {
    fn name(self) -> &'static str {
        match self {
            Self::Inbox => "reviews",
            Self::Sync => "reviews sync",
            Self::Send => "reviews send",
            Self::List => "reviews draft list",
            Self::Save => "reviews draft save",
            Self::Check => "reviews draft check",
            Self::Delete => "reviews draft delete",
            Self::DraftSend => "reviews draft send",
        }
    }

    fn required_fields(self) -> &'static [&'static str] {
        match self {
            Self::Inbox | Self::List => &[],
            Self::Sync => &["account"],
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
            Self::DraftSend => &["id", "actor", "account", "idempotency-key"],
            Self::Send => &[
                "kind",
                "repository",
                "change",
                "revision",
                "actor",
                "account",
                "idempotency-key",
            ],
        }
    }

    fn optional_fields(self) -> &'static [&'static str] {
        match self {
            Self::Sync => &["profile"],
            Self::DraftSend => &["kind", "thread", "grant-id", "profile"],
            Self::Send => &["body", "thread", "grant-id", "profile"],
            _ => &[],
        }
    }

    fn allows_preview(self) -> bool {
        matches!(self, Self::DraftSend | Self::Send)
    }
}

struct Options {
    command: Command,
    store_arg: Option<PathBuf>,
    values: Value,
    preview: bool,
    json: bool,
}

fn parse(args: &[String]) -> Option<Options> {
    let (command, args) = match args.first().map(String::as_str) {
        Some("sync") => (Command::Sync, &args[1..]),
        Some("send") => (Command::Send, &args[1..]),
        Some("draft") => {
            let command = match args.get(1)?.as_str() {
                "list" => Command::List,
                "save" => Command::Save,
                "check" => Command::Check,
                "delete" => Command::Delete,
                "send" => Command::DraftSend,
                _ => return None,
            };
            (command, &args[2..])
        }
        _ => (Command::Inbox, args),
    };
    let mut store_arg = None;
    let mut values = Map::new();
    let mut preview = false;
    let mut json = false;
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let name = flag.strip_prefix("--")?;
        match name {
            "json" if !json => json = true,
            "preview" if command.allows_preview() && !preview => preview = true,
            "store" if store_arg.is_none() => {
                store_arg = Some(PathBuf::from(args.next().filter(|arg| !arg.is_empty())?));
            }
            name if command.required_fields().contains(&name)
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
    if store_arg.is_some() && values.contains_key("profile") {
        return None;
    }
    let has_all_required = command
        .required_fields()
        .iter()
        .all(|field| values.contains_key(*field));
    has_all_required.then_some(Options {
        command,
        store_arg,
        values: Value::Object(values),
        preview,
        json,
    })
}

#[allow(clippy::disallowed_methods)]
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

impl Options {
    fn store_path(&self) -> Result<PathBuf, String> {
        if let Some(profile_name) = self.values.get("profile").and_then(Value::as_str) {
            return Ok(resolve_profile_by_name(profile_name)?.database());
        }
        Ok(self
            .store_arg
            .clone()
            .or_else(SqliteStore::configured_path)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH)))
    }

    fn resolve_profile(&self) -> Result<Profile, String> {
        if let Some(profile_name) = self.values.get("profile").and_then(Value::as_str) {
            return resolve_profile_by_name(profile_name);
        }
        let path = self.store_path()?;
        Profile::from_database(&path).ok_or_else(|| {
            "host review operations require --profile NAME or a --store PATH inside a profile"
                .to_owned()
        })
    }

    fn str_field(&self, name: &str) -> Option<&str> {
        self.values.get(name).and_then(Value::as_str)
    }

    fn execute(&self) -> Result<(u8, Value), String> {
        match self.command {
            Command::Sync => self.execute_sync(),
            Command::DraftSend => self.execute_draft_send(),
            Command::Send => self.execute_send(),
            _ => self.execute_local(),
        }
    }

    fn execute_local(&self) -> Result<(u8, Value), String> {
        let path = self.store_path()?;
        let store = if matches!(self.command, Command::Save | Command::Delete) {
            SqliteStore::open(&path).map_err(|e| e.to_string())?
        } else {
            SqliteStore::open_readonly(&path).map_err(|e| e.to_string())?
        };
        let id = || self.str_field("id").expect("parsed id");
        let result = match self.command {
            Command::Inbox => {
                let items = store.list_review_items().map_err(|e| e.to_string())?;
                json!({"items": items.iter().map(review_item_json).collect::<Vec<_>>()})
            }
            Command::List => {
                let drafts = store.list_review_drafts().map_err(|e| e.to_string())?;
                json!({"items": drafts.iter().map(review_draft_json).collect::<Vec<_>>()})
            }
            Command::Save => {
                let draft = parse_review_draft(&self.values).map_err(|e| e.to_string())?;
                store.save_review_draft(&draft).map_err(|e| e.to_string())?;
                review_draft_json(&draft)
            }
            Command::Check => {
                let Some(draft) = store.get_review_draft(id()).map_err(|e| e.to_string())? else {
                    return Ok((EXIT_FAILED, json!({"error": "unknown review draft"})));
                };
                let revision = self.str_field("revision").expect("parsed revision");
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
                if !store.delete_review_draft(id()).map_err(|e| e.to_string())? {
                    return Ok((EXIT_FAILED, json!({"error": "unknown review draft"})));
                }
                json!({"id": id(), "deleted": true})
            }
            Command::Sync | Command::DraftSend | Command::Send => unreachable!(),
        };
        Ok((EXIT_OK, result))
    }

    fn execute_sync(&self) -> Result<(u8, Value), String> {
        let profile = self.resolve_profile()?;
        let account = parse_account(self.str_field("account").expect("parsed account"))?;
        let transport =
            GhCliTransport::new(profile.clone(), account.clone()).map_err(|err| err.to_string())?;
        let mut source = GhCliReviewInboxSource::new(transport);
        let mut store = SqliteStore::open(profile.database()).map_err(|e| e.to_string())?;
        let outcome = sync_review_inbox(&mut store, &mut source).map_err(|e| e.to_string())?;
        let provider = account.provider();
        let instance = account.instance();
        let user_id = account.user_id();
        match outcome {
            FetchOutcome::Complete {
                value,
                fetched_at_ms,
            } => Ok((
                EXIT_OK,
                json!({
                    "provider": provider,
                    "instance": instance,
                    "account": user_id,
                    "outcome": "complete",
                    "count": value.len(),
                    "fetched_at_ms": fetched_at_ms,
                    "items": value.iter().map(review_item_json).collect::<Vec<_>>(),
                }),
            )),
            FetchOutcome::Empty { fetched_at_ms } => Ok((
                EXIT_OK,
                json!({
                    "provider": provider,
                    "instance": instance,
                    "account": user_id,
                    "outcome": "empty",
                    "count": 0,
                    "fetched_at_ms": fetched_at_ms,
                    "items": [],
                }),
            )),
            FetchOutcome::Partial {
                value,
                reason,
                fetched_at_ms,
            } => Ok((
                EXIT_INCOMPLETE,
                json!({
                    "provider": provider,
                    "instance": instance,
                    "account": user_id,
                    "outcome": "partial",
                    "count": value.len(),
                    "fetched_at_ms": fetched_at_ms,
                    "error": crate::redact_secrets(&reason),
                }),
            )),
            FetchOutcome::Denied {
                message,
                fetched_at_ms,
            }
            | FetchOutcome::RateLimited {
                message,
                fetched_at_ms,
                ..
            }
            | FetchOutcome::Deleted {
                message,
                fetched_at_ms,
                ..
            } => Ok((
                EXIT_FAILED,
                json!({
                    "provider": provider,
                    "instance": instance,
                    "account": user_id,
                    "outcome": "failed",
                    "fetched_at_ms": fetched_at_ms,
                    "error": crate::redact_secrets(&message),
                }),
            )),
            FetchOutcome::Stale { reason, .. } => Ok((
                EXIT_INCOMPLETE,
                json!({
                    "provider": provider,
                    "instance": instance,
                    "account": user_id,
                    "outcome": "stale",
                    "error": crate::redact_secrets(&reason),
                }),
            )),
        }
    }

    fn execute_draft_send(&self) -> Result<(u8, Value), String> {
        let id = self.str_field("id").expect("parsed id");
        let actor = self.str_field("actor").expect("parsed actor");
        let account = parse_account(self.str_field("account").expect("parsed account"))?;
        let key = validate_idempotency_key(
            self.str_field("idempotency-key")
                .expect("parsed idempotency-key"),
        )?;
        let kind_name = self.str_field("kind").unwrap_or("comment");
        let thread = self.str_field("thread");
        let grant_id = self.str_field("grant-id").map(str::to_owned);

        let path = self.store_path()?;
        let store = if self.preview {
            SqliteStore::open_readonly(&path).map_err(|e| e.to_string())?
        } else {
            let profile = self.resolve_profile()?;
            SqliteStore::open(profile.database()).map_err(|e| e.to_string())?
        };
        let Some(draft) = store.get_review_draft(id).map_err(|e| e.to_string())? else {
            return Ok((EXIT_FAILED, json!({"error": "unknown review draft"})));
        };
        let bound_account = ReviewAccount {
            provider: account.provider().to_owned(),
            instance: account.instance().to_owned(),
            account: account.user_id().to_owned(),
        };
        if draft.target.source != bound_account {
            return Ok((
                EXIT_FAILED,
                json!({"error": "draft account does not match --account"}),
            ));
        }
        let action = match kind_name {
            "comment" if thread.is_none() => ReviewAction::Comment {
                body: draft.body.clone(),
            },
            "reply_review" if thread.is_some() => ReviewAction::Reply {
                thread: thread.expect("checked").to_owned(),
                body: draft.body.clone(),
            },
            "request_changes" if thread.is_none() => ReviewAction::RequestChanges {
                body: draft.body.clone(),
            },
            _ => {
                return Ok((
                    EXIT_FAILED,
                    json!({"error": "draft send supports comment, reply_review (with --thread), or request_changes"}),
                ));
            }
        };
        let preview = action
            .preview_draft(&draft, key)
            .map_err(|err| err.to_string())?;
        if self.preview {
            return Ok((EXIT_OK, preview_json(&preview, Some(&draft.id))));
        }

        let profile = self.resolve_profile()?;
        let transport = GhCliReviewTransport::new(
            GhCliTransport::new(profile, account).map_err(|e| e.to_string())?,
        );
        let request = ActionRequest {
            id: format!("cli-{}", forge_store::sha256_hex(key.as_bytes())),
            preview,
            grant_id,
            approval: None,
            actors: ActionActors {
                initiator: actor.to_owned(),
                agent: None,
                executor: "sup reviews".to_owned(),
                account: draft.target.source.account.clone(),
            },
        };
        let mut store = store;
        let execution = ReviewExecution {
            target: &draft.target,
            action: &action,
            draft_id: Some(&draft.id),
        };
        execute_review(&mut store, &transport, &execution, &request)
    }

    fn execute_send(&self) -> Result<(u8, Value), String> {
        let kind_name = self.str_field("kind").expect("parsed kind");
        let repository = self.str_field("repository").expect("parsed repository");
        let raw_change = self.str_field("change").expect("parsed change");
        let revision = self.str_field("revision").expect("parsed revision");
        let actor = self.str_field("actor").expect("parsed actor");
        let account = parse_account(self.str_field("account").expect("parsed account"))?;
        let key = validate_idempotency_key(
            self.str_field("idempotency-key")
                .expect("parsed idempotency-key"),
        )?;
        let body = self.str_field("body");
        let thread = self.str_field("thread");
        let grant_id = self.str_field("grant-id").map(str::to_owned);

        let change = raw_change.strip_prefix("pull/").unwrap_or(raw_change);
        if change
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0 && n.to_string() == change)
            .is_none()
        {
            return Ok((
                EXIT_FAILED,
                json!({"error": "expected a positive pull request number for --change"}),
            ));
        }

        let Some(kind) = ActionKind::parse(kind_name) else {
            return Ok((
                EXIT_FAILED,
                json!({"error": "unsupported review action kind"}),
            ));
        };
        let action = match kind {
            ActionKind::Comment if body.is_some() && thread.is_none() => ReviewAction::Comment {
                body: body.expect("checked").to_owned(),
            },
            ActionKind::ReplyReview if body.is_some() && thread.is_some() => ReviewAction::Reply {
                thread: thread.expect("checked").to_owned(),
                body: body.expect("checked").to_owned(),
            },
            ActionKind::ResolveThread if body.is_none() && thread.is_some() => {
                ReviewAction::ResolveThread {
                    thread: thread.expect("checked").to_owned(),
                }
            }
            ActionKind::ApproveReview if body.is_none() && thread.is_none() => {
                ReviewAction::Approve
            }
            ActionKind::RequestChanges if body.is_some() && thread.is_none() => {
                ReviewAction::RequestChanges {
                    body: body.expect("checked").to_owned(),
                }
            }
            _ => {
                return Ok((
                    EXIT_FAILED,
                    json!({"error": "invalid combination of --kind, --body, and --thread"}),
                ));
            }
        };

        let target = ReviewTarget {
            source: ReviewAccount {
                provider: account.provider().to_owned(),
                instance: account.instance().to_owned(),
                account: account.user_id().to_owned(),
            },
            repository: repository.to_owned(),
            change: change.to_owned(),
        };
        let preview = action
            .preview(&target, revision, key)
            .map_err(|err| err.to_string())?;
        if self.preview {
            return Ok((EXIT_OK, preview_json(&preview, None)));
        }

        let profile = self.resolve_profile()?;
        let mut store = SqliteStore::open(profile.database()).map_err(|e| e.to_string())?;
        let transport = GhCliReviewTransport::new(
            GhCliTransport::new(profile, account).map_err(|e| e.to_string())?,
        );
        let request = ActionRequest {
            id: format!("cli-{}", forge_store::sha256_hex(key.as_bytes())),
            preview,
            grant_id,
            approval: None,
            actors: ActionActors {
                initiator: actor.to_owned(),
                agent: None,
                executor: "sup reviews".to_owned(),
                account: target.source.account.clone(),
            },
        };
        let execution = ReviewExecution {
            target: &target,
            action: &action,
            draft_id: None,
        };
        execute_review(&mut store, &transport, &execution, &request)
    }
}

fn execute_review(
    store: &mut SqliteStore,
    transport: &GhCliReviewTransport,
    execution: &ReviewExecution<'_>,
    request: &ActionRequest,
) -> Result<(u8, Value), String> {
    match execution.execute(store, transport, request, |_| {
        Ok(ActionConditions {
            now_ms: now_ms(),
            permission_allowed: true,
            policy_allowed: true,
        })
    }) {
        Ok(record) => Ok(action_result(&record)),
        Err(ActionError::Invalid(reason)) => Ok((EXIT_FAILED, json!({"error": reason}))),
        Err(err) => Ok((
            EXIT_FAILED,
            json!({"error": crate::redact_secrets(&err.to_string())}),
        )),
    }
}

fn action_result(record: &ActionRecord) -> (u8, Value) {
    let confirmed = ActionState::parse(&record.state) == Some(ActionState::Confirmed);
    let mut payload = json!({
        "id": record.id,
        "class": record.action_class,
        "state": record.state,
        "actor": crate::redact_secrets(&record.actor),
        "account": crate::redact_secrets(&record.account),
        "grant_id": record.grant_id.as_deref().map(crate::redact_secrets),
        "outcome": record.outcome.as_deref().map(crate::redact_secrets),
        "created_at_ms": record.created_at_ms,
        "updated_at_ms": record.updated_at_ms,
    });
    if !confirmed {
        payload["error"] = json!(
            record
                .outcome
                .as_deref()
                .map(crate::redact_secrets)
                .unwrap_or_else(|| "review action was not confirmed".to_owned())
        );
    }
    (if confirmed { EXIT_OK } else { EXIT_FAILED }, payload)
}

fn preview_json(preview: &ActionPreview, draft_id: Option<&str>) -> Value {
    json!({
        "preview": true,
        "draft_id": draft_id,
        "kind": preview.action_kind.as_str(),
        "class": preview.action_class.as_str(),
        "account": preview.account,
        "repository": preview.target.repository,
        "subject": preview.target.subject,
        "expected_revision": preview.expected_revision,
        "effect": preview.effect,
        "cost": preview.cost,
        "idempotency_key": preview.idempotency_key,
    })
}

fn resolve_profile_by_name(name: &str) -> Result<Profile, String> {
    let root =
        std::env::var_os("SUP_DATA_DIR").map_or_else(|| PathBuf::from(".supremal"), PathBuf::from);
    Profile::new(Path::new(&root), name).map_err(|err| err.to_string())
}

fn parse_account(value: &str) -> Result<AccountId, String> {
    AccountId::parse(value)
        .ok_or_else(|| "expected --account in provider:instance:permanent-user-id form".to_owned())
}

fn validate_idempotency_key(key: &str) -> Result<&str, String> {
    if key.is_empty() || key.len() > 128 || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(
            "expected --idempotency-key to be 1-128 printable ASCII characters without spaces"
                .to_owned(),
        );
    }
    Ok(key)
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let (command, exit, data, json) = match parse(args) {
        Some(options) => {
            let (exit, data) = options.execute().unwrap_or_else(|error| {
                (
                    EXIT_UNREADABLE,
                    json!({"error": crate::redact_secrets(&error)}),
                )
            });
            (options.command.name(), exit, data, options.json)
        }
        None => (
            "reviews",
            EXIT_USAGE,
            json!({"error": concat!(
                "Usage: sup reviews [--store PATH] [--json]\n",
                "       sup reviews sync --account PROVIDER:HOST:USER-ID [--profile NAME | --store PATH] [--json]\n",
                "       sup reviews send --kind comment|reply_review|resolve_thread|approve_review|request_changes ",
                "--repository OWNER/REPO --change PR --revision SHA --actor ACTOR --account PROVIDER:HOST:USER-ID ",
                "--idempotency-key KEY [--body TEXT] [--thread ID] [--grant-id ID] [--profile NAME | --store PATH] [--preview] [--json]\n",
                "       sup reviews draft list|save|check|send|delete [--store PATH] [--json]\n",
                "       save: --id ID --provider PROVIDER --instance HOST --account LOGIN ",
                "--repository REPO --change CHANGE --revision REV --body TEXT\n",
                "       check: --id ID --revision CURRENT_REV; delete: --id ID\n",
                "       send: --id ID --actor ACTOR --account PROVIDER:HOST:USER-ID --idempotency-key KEY ",
                "[--kind comment|reply_review|request_changes] [--thread ID] [--grant-id ID] [--profile NAME | --store PATH] [--preview]"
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
