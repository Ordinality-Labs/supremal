use std::path::PathBuf;
use std::process::ExitCode;

use forge_core::review::{DraftRevisionStatus, check_draft_revision};
use forge_store::review::{parse_review_draft, review_draft_json, review_item_json};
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
        let id = || self.values["id"].as_str().expect("parsed id");
        if matches!(self.command, Command::Save | Command::Delete)
            && let Some(client) = crate::client::ServeClient::connect(&self.path)
        {
            match self.command {
                Command::Save => {
                    let draft = parse_review_draft(&self.values)?;
                    let resp = client
                        .post("/api/v1/reviews/drafts", &self.values)
                        .map_err(StoreError::InvalidInput)?;
                    if resp.is_ok() {
                        return Ok((EXIT_OK, resp.data().clone()));
                    }
                    return Err(StoreError::InvalidInput(format!(
                        "draft {}: {}",
                        draft.id,
                        resp.error_message()
                    )));
                }
                Command::Delete => {
                    let query_id = crate::client::percent_encode(id());
                    let resp = client
                        .delete(&format!("/api/v1/reviews/drafts?id={query_id}"))
                        .map_err(StoreError::InvalidInput)?;
                    if resp.is_ok() {
                        return Ok((EXIT_OK, resp.data().clone()));
                    }
                    if resp.status == 404 {
                        return Ok((EXIT_FAILED, json!({"error": "unknown review draft"})));
                    }
                    return Err(StoreError::InvalidInput(resp.error_message()));
                }
                _ => unreachable!(),
            }
        }
        let store = if matches!(self.command, Command::Save | Command::Delete) {
            SqliteStore::open(&self.path)?
        } else {
            SqliteStore::open_readonly(&self.path)?
        };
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
    if json {
        emit_json(command, exit == EXIT_OK, &data.to_string());
    } else if exit == EXIT_OK {
        println!("{data:#}");
    } else if let Some(error) = data["error"].as_str().or_else(|| data["warning"].as_str()) {
        eprintln!("{command}: {error}");
    }
    ExitCode::from(exit)
}
