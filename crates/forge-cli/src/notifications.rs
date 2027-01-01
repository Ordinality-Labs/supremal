use std::path::PathBuf;
use std::process::ExitCode;

use forge_server::{claims, views};
use forge_store::SqliteStore;
use serde_json::json;

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

pub fn run(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) == Some("ack") {
        return run_ack(&args[1..]);
    }
    let mut unread = false;
    let mut limit: Option<usize> = None;
    let mut db: Option<PathBuf> = None;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--unread" if !unread => unread = true,
            "--json" if !json_output => json_output = true,
            "--limit" if limit.is_none() => {
                let Some(value) = args.get(i + 1).and_then(|v| v.parse::<usize>().ok()) else {
                    return usage();
                };
                if value == 0 {
                    return usage();
                }
                limit = Some(value);
                i += 1;
            }
            "--db" | "--store" if db.is_none() => {
                let Some(path) = args
                    .get(i + 1)
                    .filter(|p| !p.is_empty() && !p.starts_with("--"))
                else {
                    return usage();
                };
                db = Some(PathBuf::from(path));
                i += 1;
            }
            _ => return usage(),
        }
        i += 1;
    }

    let db_path = db
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));
    let items = if !db_path.exists() {
        Vec::new()
    } else {
        match SqliteStore::open_readonly(&db_path)
            .and_then(|store| store.list_notifications(unread))
        {
            Ok(items) => items,
            Err(error) => {
                if json_output {
                    emit_json(
                        "notifications",
                        false,
                        &json!({"error": views::redact_secrets(&error.to_string())}).to_string(),
                    );
                } else {
                    eprintln!(
                        "sup notifications: {}",
                        views::redact_secrets(&error.to_string())
                    );
                }
                return ExitCode::from(EXIT_UNREADABLE);
            }
        }
    };

    let total = items.len();
    let shown_items: Vec<_> = match limit {
        Some(n) => items.into_iter().take(n).collect(),
        None => items,
    };
    let unread_count = shown_items
        .iter()
        .filter(|n| n.acknowledged_at_ms.is_none())
        .count();

    if json_output {
        let json_items: Vec<_> = shown_items.iter().map(views::notification_json).collect();
        let data = json!({
            "items": json_items,
            "total": total,
            "shown": json_items.len(),
            "unread": unread_count,
        });
        emit_json("notifications", true, &data.to_string());
    } else if shown_items.is_empty() {
        if unread {
            println!("No unread notifications.");
        } else {
            println!("No notifications.");
        }
    } else {
        for item in &shown_items {
            let status = if item.acknowledged_at_ms.is_some() {
                "read"
            } else {
                "unread"
            };
            println!(
                "[{}] {} ({}) {} - {}",
                status,
                views::redact_secrets(&item.id),
                item.kind,
                views::redact_secrets(&item.account),
                views::redact_secrets(&item.summary),
            );
        }
    }
    ExitCode::from(EXIT_OK)
}

fn run_ack(args: &[String]) -> ExitCode {
    let mut id: Option<&str> = None;
    let mut db: Option<PathBuf> = None;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" if !json_output => json_output = true,
            "--db" | "--store" if db.is_none() => {
                let Some(path) = args
                    .get(i + 1)
                    .filter(|p| !p.is_empty() && !p.starts_with("--"))
                else {
                    return usage();
                };
                db = Some(PathBuf::from(path));
                i += 1;
            }
            arg if !arg.starts_with("--") && id.is_none() => id = Some(arg),
            _ => return usage(),
        }
        i += 1;
    }
    let Some(id) = id else {
        return usage();
    };
    let db_path = db
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));
    let mut store = match SqliteStore::open_notifications(&db_path) {
        Ok(store) => store,
        Err(error) => {
            if json_output {
                emit_json(
                    "notifications ack",
                    false,
                    &json!({"error": views::redact_secrets(&error.to_string())}).to_string(),
                );
            } else {
                eprintln!(
                    "sup notifications ack: {}",
                    views::redact_secrets(&error.to_string())
                );
            }
            return ExitCode::from(EXIT_UNREADABLE);
        }
    };
    match store.acknowledge_notification(id, claims::now_ms()) {
        Ok(Some(record)) => {
            if json_output {
                emit_json(
                    "notifications ack",
                    true,
                    &views::notification_json(&record).to_string(),
                );
            } else {
                println!(
                    "Acknowledged notification {}",
                    views::redact_secrets(&record.id)
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Ok(None) => {
            if json_output {
                emit_json(
                    "notifications ack",
                    false,
                    &json!({"error": "unknown notification", "id": views::redact_secrets(id)})
                        .to_string(),
                );
            } else {
                eprintln!(
                    "sup notifications ack: unknown notification {}",
                    views::redact_secrets(id)
                );
            }
            ExitCode::from(EXIT_FAILED)
        }
        Err(error) => {
            if json_output {
                emit_json(
                    "notifications ack",
                    false,
                    &json!({"error": views::redact_secrets(&error.to_string())}).to_string(),
                );
            } else {
                eprintln!(
                    "sup notifications ack: {}",
                    views::redact_secrets(&error.to_string())
                );
            }
            ExitCode::from(EXIT_UNREADABLE)
        }
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup notifications [--unread] [--limit N] [--db PATH] [--json]\n       sup notifications ack <ID> [--db PATH] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
