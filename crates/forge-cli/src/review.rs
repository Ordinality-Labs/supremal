use std::path::PathBuf;
use std::process::ExitCode;

use forge_core::review::{DraftRevisionStatus, check_draft_revision};
use forge_store::review::{parse_review_draft, review_draft_json, review_item_json};
use forge_store::{SqliteStore, StoreError};
use serde_json::{Map, Value, json};

use crate::output::{OutputMode, emit_ok};
use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

#[derive(Clone, Copy)]
enum Command {
    Inbox,
    List,
    Save,
    Check,
    Delete,
}

impl Command {
    fn name(self) -> &'static str {
        match self {
            Self::Inbox => "reviews",
            Self::List => "reviews draft list",
            Self::Save => "reviews draft save",
            Self::Check => "reviews draft check",
            Self::Delete => "reviews draft delete",
        }
    }

    fn fields(self) -> &'static [&'static str] {
        match self {
            Self::Inbox | Self::List => &[],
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
            name if command.fields().contains(&name) => {
                let value = args.next().filter(|arg| !arg.trim().is_empty())?;
                if values.insert(name.to_owned(), json!(value)).is_some() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    (values.len() == command.fields().len()).then(|| Options {
        command,
        path: path
            .or_else(SqliteStore::configured_path)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH)),
        values: Value::Object(values),
        json,
    })
}

impl Options {
    fn execute(&self) -> Result<(u8, Value), StoreError> {
        let store = if matches!(self.command, Command::Save | Command::Delete) {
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
        };
        Ok((EXIT_OK, result))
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
                "       sup reviews draft list|save|check|delete [--store PATH] [--json]\n",
                "       save: --id ID --provider PROVIDER --instance HOST --account LOGIN ",
                "--repository REPO --change CHANGE --revision REV --body TEXT\n",
                "       check: --id ID --revision CURRENT_REV; delete: --id ID"
            )}),
            args.iter().any(|arg| arg == "--json"),
        ),
    };
    let mode = OutputMode::from_json_flag(json);
    if exit == EXIT_OK {
        emit_ok(command, mode, &data, || format_human(command, &data));
    } else if mode.is_json() {
        emit_json(command, false, &data.to_string());
    } else if let Some(error) = data["error"].as_str().or_else(|| data["warning"].as_str()) {
        eprintln!("{command}: {error}");
    }
    ExitCode::from(exit)
}

fn format_human(command: &str, data: &Value) {
    match command {
        "reviews" => {
            let items = data["items"].as_array();
            if items.is_none_or(Vec::is_empty) {
                println!("No review items.");
                return;
            }
            if let Some(items) = items {
                for item in items {
                    let id = item["id"].as_str().unwrap_or_default();
                    let kind = item["kind"].as_str().unwrap_or("review");
                    let repo = item["repository"].as_str().unwrap_or_default();
                    let change = item["change"].as_str().unwrap_or_default();
                    let title = item["title"].as_str().unwrap_or_default();
                    let next = item["next_action"].as_str().unwrap_or("-");
                    let approval = item["host_says"]["approval_state"].as_str().unwrap_or("-");
                    let proof = item["proof_verifies"].as_str().unwrap_or("-");
                    println!(
                        "{id} [{kind}] {repo}#{change}: {title} (next: {next}, approval: {approval}, proof: {proof})"
                    );
                }
            }
        }
        "reviews draft list" => {
            let items = data["items"].as_array();
            if items.is_none_or(Vec::is_empty) {
                println!("No review drafts.");
                return;
            }
            if let Some(items) = items {
                for draft in items {
                    let id = draft["id"].as_str().unwrap_or_default();
                    let repo = draft["repository"].as_str().unwrap_or_default();
                    let change = draft["change"].as_str().unwrap_or_default();
                    let rev = draft["revision"].as_str().unwrap_or_default();
                    let body = draft["body"].as_str().unwrap_or_default();
                    println!("{id} {repo}#{change} @ {rev}: {body}");
                }
            }
        }
        "reviews draft save" => {
            println!(
                "Saved review draft {} for {}#{} @ {}.",
                data["id"].as_str().unwrap_or_default(),
                data["repository"].as_str().unwrap_or_default(),
                data["change"].as_str().unwrap_or_default(),
                data["revision"].as_str().unwrap_or_default(),
            );
        }
        "reviews draft check" => {
            println!(
                "Review draft {}: {}.",
                data["id"].as_str().unwrap_or_default(),
                data["status"].as_str().unwrap_or("unknown"),
            );
        }
        "reviews draft delete" => {
            println!(
                "Deleted review draft {}.",
                data["id"].as_str().unwrap_or_default(),
            );
        }
        _ => println!("{data:#}"),
    }
}
