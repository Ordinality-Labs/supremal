use std::path::PathBuf;
use std::process::ExitCode;

use forge_core::review::{DraftRevisionStatus, check_draft_revision};
use forge_store::review::{parse_review_draft, review_draft_json, review_item_json};
use forge_store::{SqliteStore, StoreError};
use serde_json::{Map, Value, json};

use crate::cli::{GlobalContext, ReviewsArgs, ReviewsCommand, ReviewsDraftCommand};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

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
}

struct Options {
    command: Command,
    path: PathBuf,
    values: Value,
    json: bool,
}

fn build_options(args: &ReviewsArgs, global: &GlobalContext) -> Option<Options> {
    let mut values = Map::new();
    let command = match &args.command {
        None => Command::Inbox,
        Some(ReviewsCommand::Draft(draft)) => match &draft.command {
            ReviewsDraftCommand::List => Command::List,
            ReviewsDraftCommand::Save {
                id,
                provider,
                instance,
                account,
                repository,
                change,
                revision,
                body,
            } => {
                for (name, val) in [
                    ("id", id),
                    ("provider", provider),
                    ("instance", instance),
                    ("account", account),
                    ("repository", repository),
                    ("change", change),
                    ("revision", revision),
                    ("body", body),
                ] {
                    if val.trim().is_empty() {
                        return None;
                    }
                    values.insert(name.to_owned(), json!(val));
                }
                Command::Save
            }
            ReviewsDraftCommand::Check { id, revision } => {
                if id.trim().is_empty() || revision.trim().is_empty() {
                    return None;
                }
                values.insert("id".to_owned(), json!(id));
                values.insert("revision".to_owned(), json!(revision));
                Command::Check
            }
            ReviewsDraftCommand::Delete { id } => {
                if id.trim().is_empty() {
                    return None;
                }
                values.insert("id".to_owned(), json!(id));
                Command::Delete
            }
        },
    };
    Some(Options {
        command,
        path: global.store_path(),
        values: Value::Object(values),
        json: global.json,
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

pub(crate) fn run(args: &ReviewsArgs, global: &GlobalContext) -> ExitCode {
    let (command, exit, data, json) = match build_options(args, global) {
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
            global.json,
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
