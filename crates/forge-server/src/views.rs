//! JSON responses shared by the CLI and the local API.

use std::fs;
use std::path::Path;

use forge_store::backup::{BackupState, format_interval, format_utc_timestamp};
use forge_store::{SqliteStore, StorageConfig, StoreError};
use serde_json::{Value, json};

use crate::SCHEMA;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreStatus {
    Missing,
    Ready {
        repo_count: usize,
        auth_account_count: usize,
    },
    Unreadable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorWorkspace {
    pub store: StoreStatus,
    pub profile_account_count: usize,
}

pub fn inspect_workspace(store_path: &Path, data_root: &Path) -> DoctorWorkspace {
    let store = match store_path.try_exists() {
        Ok(false) => StoreStatus::Missing,
        Ok(true) => match SqliteStore::open_readonly(store_path).and_then(|store| {
            let repo_count = store.count_hosted_repos()?;
            let auth_account_count = store.active_credential_count()?;
            Ok((repo_count, auth_account_count))
        }) {
            Ok((repo_count, auth_account_count)) => StoreStatus::Ready {
                repo_count,
                auth_account_count,
            },
            Err(err) => StoreStatus::Unreadable(err.to_string()),
        },
        Err(err) => StoreStatus::Unreadable(err.to_string()),
    };

    let mut profile_account_count = 0;
    if let Ok(entries) = fs::read_dir(data_root.join("profiles")) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !name.starts_with("profile-") {
                continue;
            }
            let db = entry.path().join("supremal.db");
            if db.try_exists().unwrap_or(false)
                && let Ok(profile_store) = SqliteStore::open_readonly(&db)
            {
                profile_account_count += profile_store.active_account_count().unwrap_or(0);
            }
        }
    }

    DoctorWorkspace {
        store,
        profile_account_count,
    }
}

pub fn envelope(command: &str, ok: bool, data: Value) -> Value {
    json!({"schema": SCHEMA, "command": command, "ok": ok, "data": data})
}

pub fn trunk() -> Value {
    envelope(
        "trunk",
        true,
        json!({
            "health": "unknown", "host_gate": "unknown", "checks": [], "reason": "no_observations"
        }),
    )
}

pub fn next(limit: Option<usize>) -> Value {
    let total = 0;
    let shown = limit.map_or(total, |limit| total.min(limit));
    let partial = shown < total;
    envelope(
        "next",
        !partial,
        json!({
            "items": [], "total": total, "shown": shown, "partial": partial,
            "next_cursor": null, "has_more": false
        }),
    )
}

pub fn why(change: &str) -> Value {
    envelope(
        "why",
        true,
        json!({
            "change": redact_secrets(change), "step": "unknown",
            "reason_code": "data_missing_or_stale", "do_not_push": false
        }),
    )
}

pub fn incidents() -> Value {
    envelope(
        "incident",
        true,
        json!({
            "open_incidents": [], "items": [], "next_cursor": null, "has_more": false
        }),
    )
}

pub fn doctor(
    warnings: Result<Vec<String>, StoreError>,
    config: Result<&StorageConfig, &StoreError>,
    backup: Result<Option<BackupState>, StoreError>,
    workspace: &DoctorWorkspace,
) -> Value {
    let local_store_finding = match &workspace.store {
        StoreStatus::Missing => json!({
            "check": "local_store",
            "status": "unknown",
            "value": "not_initialized",
            "next_step": "run sup init to create the local SQLite store",
        }),
        StoreStatus::Ready { repo_count, .. } => {
            let repo_word = if *repo_count == 1 {
                "repository"
            } else {
                "repositories"
            };
            let next_step = if *repo_count == 0 {
                "optional: run sup repo create <owner/name> to register a local repository"
            } else {
                "none"
            };
            json!({
                "check": "local_store",
                "status": "ok",
                "value": format!("ready ({repo_count} {repo_word} configured)"),
                "next_step": next_step,
            })
        }
        StoreStatus::Unreadable(err) => json!({
            "check": "local_store",
            "status": "warning",
            "value": format!("local store unreadable: {}", redact_secrets(err)),
            "next_step": "check access to the Supremal store",
        }),
    };

    let auth_count = match &workspace.store {
        StoreStatus::Ready {
            auth_account_count, ..
        } => *auth_account_count,
        StoreStatus::Missing | StoreStatus::Unreadable(_) => 0,
    };
    let profile_count = workspace.profile_account_count;
    let api_allowance_finding = if auth_count == 0 && profile_count == 0 {
        json!({
            "check": "api_allowance_left",
            "status": "unknown",
            "value": "not_connected",
            "next_step": "optional: run sup profile <name> connect <account> or sup auth login to connect a remote account",
        })
    } else {
        let mut parts = Vec::new();
        if auth_count > 0 {
            let word = if auth_count == 1 {
                "account"
            } else {
                "accounts"
            };
            parts.push(format!("{auth_count} auth {word}"));
        }
        if profile_count > 0 {
            let word = if profile_count == 1 {
                "account"
            } else {
                "accounts"
            };
            parts.push(format!("{profile_count} profile {word}"));
        }
        json!({
            "check": "api_allowance_left",
            "status": "ok",
            "value": format!("connected ({}; offline check)", parts.join(", ")),
            "next_step": "none",
        })
    };

    let mut findings = vec![
        json!({"check":"stalled_reads","status":"ok","value":"0","next_step":"none"}),
        json!({"check":"unevaluated_checks","status":"ok","value":"0","next_step":"none"}),
        json!({"check":"disk_use","status":"ok","value":"0B","next_step":"none"}),
        local_store_finding,
        api_allowance_finding,
        json!({"check":"endpoints_contacted","status":"ok","value":"none","next_step":"none"}),
    ];
    let (warnings, next_step) = match warnings {
        Ok(warnings) => (warnings, "check the Mergify queue with the operator"),
        Err(_) => (
            vec!["could not read local queue pause state".to_owned()],
            "check access to the Supremal store",
        ),
    };
    findings.extend(warnings.into_iter().map(|warning| {
        json!({
            "check":"queue_pause","status":"warning",
            "value":redact_secrets(&warning),"next_step":next_step
        })
    }));
    let ok = config.is_ok();
    let storage: Vec<_> = match config {
        Ok(config) => config.role_statuses().into_iter().map(|status| {
            let authority = if status.authoritative { "authoritative" } else { "rebuildable" };
            findings.push(json!({
                "check": format!("storage_{}", status.role), "status": "ok",
                "value": format!("{} ({authority})", status.backend), "next_step": "none",
            }));
            json!({
                "role": status.role.as_str(), "backend": status.backend,
                "authoritative": status.authoritative,
                "guarantees": status.guarantees.iter().map(ToString::to_string).collect::<Vec<_>>(),
            })
        }).collect(),
        Err(err) => {
            findings.push(json!({
                "check": "storage_config", "status": "error",
                "value": redact_secrets(&err.to_string()), "next_step": "check the Supremal storage configuration",
            }));
            Vec::new()
        }
    };
    let backup_json = match backup {
        Ok(Some(state)) => {
            let tested = match (
                state.last_tested_restore_at_ms,
                state.last_tested_restore_ok,
            ) {
                (Some(ts), Some(true)) => {
                    format!("last tested restore: {} (ok)", format_utc_timestamp(ts))
                }
                (Some(ts), Some(false)) => {
                    format!("last tested restore: {} (failed)", format_utc_timestamp(ts))
                }
                _ => "last tested restore: never".to_owned(),
            };
            let sched = match &state.schedule {
                Some(s) => format!("every {}", format_interval(s.interval_secs)),
                None => "unscheduled".to_owned(),
            };
            let last = match state.last_backup_at_ms {
                Some(ts) => format!("last backup: {}", format_utc_timestamp(ts)),
                None => "last backup: never".to_owned(),
            };
            let (status, next_step) = match state.last_tested_restore_ok {
                Some(true) => ("ok", "none"),
                Some(false) => (
                    "warning",
                    "investigate backup and run sup backup test-restore",
                ),
                None => ("warning", "run sup backup test-restore to verify a restore"),
            };
            findings.push(json!({
                "check": "backups",
                "status": status,
                "value": format!("{sched}, {last}, {tested}"),
                "next_step": next_step,
            }));
            state.to_json_value()
        }
        Ok(None) => {
            findings.push(json!({
                "check": "backups",
                "status": "unknown",
                "value": "not configured, last tested restore: never",
                "next_step": "run sup backup schedule --interval 24h --destination <dir>",
            }));
            Value::Null
        }
        Err(err) => {
            findings.push(json!({
                "check": "backups",
                "status": "error",
                "value": redact_secrets(&err.to_string()),
                "next_step": "check backup.json in the Supremal data directory",
            }));
            Value::Null
        }
    };
    envelope(
        "doctor",
        ok,
        json!({
            "telemetry": false, "endpoints_contacted": [], "findings": findings,
            "storage": storage, "backup": backup_json
        }),
    )
}

pub const LANDING_REPORT_DATA: &str = concat!(
    r#"{"merged":{"count":0,"median_minutes":null,"p90_minutes":null},"#,
    r#""open":{"count":0,"median_minutes":null,"p90_minutes":null},"#,
    r#""abandoned":{"count":0,"median_minutes":null,"p90_minutes":null},"#,
    r#""breakdown":{"broken_trunk_secs":0,"queue_secs":0,"ci_secs":0,"repair_secs":0,"review_secs":0},"#,
    r#""largest_cause":"none","#,
    r#""caveat":"Concurrent waiting overlaps across changes and must not be read as working hours or proven savings.","#,
    r#""data_limits":["Does not show when an agent started working before first publication.","#,
    r#""Commit timestamps stand in for push times when push events are absent.","#,
    r#""Review timing is unmeasured when review events are absent."]}"#,
);

pub fn landing_report() -> Value {
    envelope(
        "report landing",
        true,
        serde_json::from_str(LANDING_REPORT_DATA).expect("valid landing report"),
    )
}

pub use forge_core::packet::redact_secrets;
