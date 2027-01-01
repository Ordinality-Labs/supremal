use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use forge_core::review::{DraftRevisionStatus, check_draft_revision};
use forge_store::review::{parse_review_draft, review_draft_json, review_item_json};
use forge_store::{DerivedRecord, RecordKind, SqliteStore, StoreError};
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
        let store = if matches!(self.command, Command::Save | Command::Delete) {
            SqliteStore::open(&self.path)?
        } else {
            SqliteStore::open_readonly(&self.path)?
        };
        let id = || self.values["id"].as_str().expect("parsed id");
        let result = match self.command {
            Command::Inbox => {
                let raw_items = store.list_review_items()?;
                let stack_records = store.list_view_records(RecordKind::Stack)?;
                let stack_index = index_stored_stacks(&stack_records);
                let mut grouped_stacks: BTreeMap<String, Vec<(usize, Value)>> = BTreeMap::new();
                let mut items = Vec::with_capacity(raw_items.len());
                for item in &raw_items {
                    let mut value = review_item_json(item);
                    let membership = stack_index
                        .get(item.target.change.as_str())
                        .or_else(|| stack_index.get(item.id.as_str()));
                    if let Some(m) = membership {
                        if let Some(obj) = value.as_object_mut() {
                            obj.insert(
                                "stack".to_owned(),
                                json!({
                                    "stack_id": m.stack_id,
                                    "position": m.position,
                                    "total": m.total,
                                    "parent_change": m.parent_change,
                                }),
                            );
                        }
                        grouped_stacks
                            .entry(m.stack_id.clone())
                            .or_default()
                            .push((m.position, value.clone()));
                    }
                    items.push(value);
                }
                if grouped_stacks.is_empty() {
                    json!({"items": items})
                } else {
                    let stacks: Vec<Value> = grouped_stacks
                        .into_iter()
                        .map(|(stack_id, mut entries)| {
                            entries.sort_by_key(|(pos, _)| *pos);
                            let ordered: Vec<Value> = entries.into_iter().map(|(_, v)| v).collect();
                            json!({
                                "stack_id": stack_id,
                                "items": ordered,
                            })
                        })
                        .collect();
                    json!({"items": items, "stacks": stacks})
                }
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

struct StoredStackMembership {
    stack_id: String,
    position: usize,
    total: usize,
    parent_change: Option<String>,
}

fn index_stored_stacks(records: &[DerivedRecord]) -> BTreeMap<String, StoredStackMembership> {
    let mut index = BTreeMap::new();
    for record in records {
        let Ok(value) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        let stack_id = value
            .get("stack_id")
            .or_else(|| value.get("id"))
            .and_then(Value::as_str)
            .unwrap_or(&record.id)
            .to_owned();
        let Some(nodes) = value.get("nodes").and_then(Value::as_array) else {
            continue;
        };
        let total = nodes.len();
        for (idx, node) in nodes.iter().enumerate() {
            let Some(proposal_id) = node
                .get("id")
                .or_else(|| node.get("proposal_id"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let position = node
                .get("position")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(idx);
            let parent_change = node
                .get("parent_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            index.insert(
                proposal_id.to_owned(),
                StoredStackMembership {
                    stack_id: stack_id.clone(),
                    position,
                    total,
                    parent_change,
                },
            );
        }
    }
    index
}
