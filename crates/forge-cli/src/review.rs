use std::path::PathBuf;
use std::process::ExitCode;

use forge_core::review::{DraftRevisionStatus, check_draft_revision};
use forge_store::review::{parse_review_draft, review_draft_json, review_item_json};
use forge_store::{SqliteStore, StoreError};
use serde_json::{Map, Value, json};

use crate::refusal::{CliRefusal, has_json_flag};
use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, emit_json};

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
    fn execute(&self) -> Result<Result<Value, CliRefusal>, StoreError> {
        let store = if matches!(self.command, Command::Save | Command::Delete) {
            SqliteStore::open(&self.path)?
        } else {
            SqliteStore::open_readonly(&self.path)?
        };
        let source = format!("sqlite store {}", self.path.display());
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
                    return Ok(Err(CliRefusal::new(
                        self.command.name(),
                        EXIT_FAILED,
                        "unknown review draft",
                        source,
                        "Run `sup reviews draft list` to inspect available review drafts.",
                    )));
                };
                let revision = self.values["revision"].as_str().expect("parsed revision");
                match check_draft_revision(&draft, revision) {
                    DraftRevisionStatus::Current => json!({"id": draft.id, "status": "current"}),
                    DraftRevisionStatus::Stale => {
                        let warning = "target revision changed; update the draft before sending";
                        return Ok(Err(CliRefusal::new(
                            self.command.name(),
                            EXIT_FAILED,
                            warning,
                            source,
                            "Update the saved review draft with `sup reviews draft save` for the current revision.",
                        )
                        .with_extra("id", json!(draft.id))
                        .with_extra("status", json!("stale"))
                        .with_extra("draft_revision", json!(draft.revision))
                        .with_extra("current_revision", json!(revision))
                        .with_extra("warning", json!(warning))));
                    }
                }
            }
            Command::Delete => {
                if !store.delete_review_draft(id())? {
                    return Ok(Err(CliRefusal::new(
                        self.command.name(),
                        EXIT_FAILED,
                        "unknown review draft",
                        source,
                        "Run `sup reviews draft list` to inspect available review drafts.",
                    )));
                }
                json!({"id": id(), "deleted": true})
            }
        };
        Ok(Ok(result))
    }
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let Some(options) = parse(args) else {
        return CliRefusal::usage(
            "reviews",
            "invalid arguments for reviews",
            concat!(
                "Usage: sup reviews [--store PATH] [--json]\n",
                "       sup reviews draft list|save|check|delete [--store PATH] [--json]\n",
                "       save: --id ID --provider PROVIDER --instance HOST --account LOGIN ",
                "--repository REPO --change CHANGE --revision REV --body TEXT\n",
                "       check: --id ID --revision CURRENT_REV; delete: --id ID"
            ),
        )
        .emit(has_json_flag(args));
    };
    let command = options.command.name();
    match options.execute() {
        Ok(Ok(data)) => {
            if options.json {
                emit_json(command, true, &data.to_string());
            } else {
                println!("{data:#}");
            }
            ExitCode::from(EXIT_OK)
        }
        Ok(Err(refusal)) => refusal.emit(options.json),
        Err(error) => CliRefusal::from_store_error(
            command,
            format!("sqlite store {}", options.path.display()),
            &error,
        )
        .emit(options.json),
    }
}
