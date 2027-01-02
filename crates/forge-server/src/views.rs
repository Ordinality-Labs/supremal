//! JSON responses shared by the CLI and the local API.

use forge_core::mirror::format_age_secs;
use forge_store::backup::{BackupState, format_interval, format_utc_timestamp};
use forge_store::hosting_health::{HostedRepoHealth, HostingHealth, MirrorHealth, PushHealth};
use forge_store::migrations::{
    HOSTED_REPOS_SCHEMA_VERSION, MIRROR_SCHEMA_VERSION, PUSH_SCHEMA_VERSION,
};
use forge_store::{StorageConfig, StoreError};
use serde_json::{Value, json};

use crate::SCHEMA;

pub fn envelope(command: &str, ok: bool, data: Value) -> Value {
    json!({"schema": SCHEMA, "command": command, "ok": ok, "data": data})
}

pub fn trunk() -> Value {
    trunk_for_repo(None)
}

/// Analyze trunk exposure for `repo_path` (or the discovered current repository)
/// and render the `sup trunk --json` envelope from the resulting [`crate::web::TrunkView`].
pub fn trunk_for_repo(repo_path: Option<&std::path::Path>) -> Value {
    trunk_from_view(&trunk_view_for_repo(repo_path))
}

/// Build a [`crate::web::TrunkView`] for `repo_path` (or the discovered current repository).
pub fn trunk_view_for_repo(repo_path: Option<&std::path::Path>) -> crate::web::TrunkView {
    let resolved_root = match repo_path {
        Some(path) => Some(path.to_path_buf()),
        None => std::env::current_dir()
            .ok()
            .and_then(|cwd| crate::exposure::discover_repo_root(&cwd)),
    };
    match resolved_root {
        Some(root) => match crate::exposure::analyze_repo_offline(&root) {
            Ok(view) => view,
            Err(_) => crate::web::TrunkView {
                data_status: crate::web::DataStatus::Partial,
                missing_sources: vec![
                    "workflows".to_owned(),
                    "rulesets".to_owned(),
                    "historical_checks".to_owned(),
                ],
                ..crate::web::TrunkView::default()
            },
        },
        None => crate::web::TrunkView {
            data_status: crate::web::DataStatus::Partial,
            missing_sources: vec!["rulesets".to_owned(), "historical_checks".to_owned()],
            ..crate::web::TrunkView::default()
        },
    }
}

/// Build the `sup trunk --json` envelope from the same derived [`crate::web::TrunkView`]
/// state rendered by the web UI.
pub fn trunk_from_view(view: &crate::web::TrunkView) -> Value {
    let rendered = view.to_json();
    let reason = if view.checks.is_empty() && view.exposure.is_empty() {
        "no_observations"
    } else if view.checks.is_empty() {
        "no_trunk_verdicts_static_exposure_analyzed"
    } else {
        "evaluated"
    };
    envelope(
        "trunk",
        true,
        json!({
            "health": "unknown",
            "host_gate": "unknown",
            "checks": rendered["checks"],
            "reason": reason,
            "data_status": rendered["data_status"],
            "missing_sources": rendered["missing_sources"],
            "exposure": rendered["exposure"],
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
    hosting: Result<Option<HostingHealth>, StoreError>,
) -> Value {
    let mut findings = vec![
        json!({"check":"stalled_reads","status":"ok","value":"0","next_step":"none"}),
        json!({"check":"unevaluated_checks","status":"ok","value":"0","next_step":"none"}),
        json!({"check":"disk_use","status":"ok","value":"0B","next_step":"none"}),
        json!({"check":"api_allowance_left","status":"unknown","value":"not_connected","next_step":"run sup init to configure a repository"}),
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
    let hosting_json = hosting_section(hosting, &mut findings);
    envelope(
        "doctor",
        ok,
        json!({
            "telemetry": false, "endpoints_contacted": [], "findings": findings,
            "storage": storage, "backup": backup_json, "hosting": hosting_json
        }),
    )
}

fn hosting_section(
    hosting: Result<Option<HostingHealth>, StoreError>,
    findings: &mut Vec<Value>,
) -> Value {
    match hosting {
        Ok(Some(health)) => {
            let mirrors = match &health.mirrors {
                Some(mirrors) => mirror_section(mirrors, findings),
                None => {
                    findings.push(json!({
                        "check": "hosting_mirrors",
                        "status": "skipped",
                        "value": format!(
                            "schema v{} predates repository_mirrors (v{MIRROR_SCHEMA_VERSION})",
                            health.schema_version
                        ),
                        "next_step": "none",
                    }));
                    json!({"status": "skipped", "required_schema_version": MIRROR_SCHEMA_VERSION})
                }
            };
            let pushes = match &health.pushes {
                Some(pushes) => push_section(pushes, findings),
                None => {
                    findings.push(json!({
                        "check": "hosting_pushes",
                        "status": "skipped",
                        "value": format!(
                            "schema v{} predates push_records (v{PUSH_SCHEMA_VERSION})",
                            health.schema_version
                        ),
                        "next_step": "none",
                    }));
                    json!({"status": "skipped", "required_schema_version": PUSH_SCHEMA_VERSION})
                }
            };
            let hosted_repos = match &health.hosted_repos {
                Some(repos) => hosted_repo_section(repos, findings),
                None => {
                    findings.push(json!({
                        "check": "hosting_repos",
                        "status": "skipped",
                        "value": format!(
                            "schema v{} predates hosted_repos (v{HOSTED_REPOS_SCHEMA_VERSION})",
                            health.schema_version
                        ),
                        "next_step": "none",
                    }));
                    json!({
                        "status": "skipped",
                        "required_schema_version": HOSTED_REPOS_SCHEMA_VERSION,
                    })
                }
            };
            json!({
                "schema_version": health.schema_version,
                "mirrors": mirrors,
                "pushes": pushes,
                "hosted_repos": hosted_repos,
            })
        }
        Ok(None) => Value::Null,
        Err(err) => {
            findings.push(json!({
                "check": "hosting",
                "status": "warning",
                "value": redact_secrets(&format!("could not read hosting health: {err}")),
                "next_step": "check access to the Supremal store",
            }));
            Value::Null
        }
    }
}

fn mirror_section(mirrors: &MirrorHealth, findings: &mut Vec<Value>) -> Value {
    let all_healthy =
        mirrors.stale.is_empty() && mirrors.stopped.is_empty() && mirrors.never_synced.is_empty();
    if all_healthy {
        let value = if mirrors.total == 0 {
            "0 configured".to_owned()
        } else if let Some(oldest) = mirrors.oldest_sync_age_secs {
            format!(
                "{} active (oldest sync {} ago)",
                mirrors.active,
                format_age_secs(oldest)
            )
        } else {
            format!("{} active", mirrors.active)
        };
        findings.push(json!({
            "check": "hosting_mirrors",
            "status": "ok",
            "value": value,
            "next_step": "none",
        }));
    }
    for stale in &mirrors.stale {
        let repo_id = redact_secrets(&stale.repo_id);
        let age = format_age_secs(stale.last_sync_age_secs);
        let threshold = format_age_secs(mirrors.stale_after_secs);
        findings.push(json!({
            "check": "hosting_mirror",
            "status": "warning",
            "value": format!(
                "mirror {repo_id} ({}) is stale (last synced {age} ago; threshold {threshold})",
                stale.direction
            ),
            "next_step": format!("run sup mirror sync --repo {repo_id}"),
        }));
    }
    for stopped in &mirrors.stopped {
        let repo_id = redact_secrets(&stopped.repo_id);
        let reason = redact_secrets(&stopped.reason);
        let lag = match stopped.refs_behind {
            Some(n) => format!("{n} refs behind"),
            None => "refs behind unknown".to_owned(),
        };
        let sync_age = match stopped.last_sync_age_secs {
            Some(age) => format!("last synced {} ago", format_age_secs(age)),
            None => "never synced".to_owned(),
        };
        findings.push(json!({
            "check": "hosting_mirror",
            "status": "warning",
            "value": format!(
                "mirror {repo_id} ({}) stopped ({lag}, {sync_age}): {reason}",
                stopped.direction
            ),
            "next_step": format!(
                "run sup mirror status --repo {repo_id} and sup mirror sync --repo {repo_id}"
            ),
        }));
    }
    for never_synced in &mirrors.never_synced {
        let repo_id = redact_secrets(&never_synced.repo_id);
        findings.push(json!({
            "check": "hosting_mirror",
            "status": "warning",
            "value": format!(
                "mirror {repo_id} ({}) has never synced",
                never_synced.direction
            ),
            "next_step": format!("run sup mirror sync --repo {repo_id}"),
        }));
    }
    let status = if all_healthy { "ok" } else { "warning" };
    json!({
        "status": status,
        "total": mirrors.total,
        "active": mirrors.active,
        "stale_after_secs": mirrors.stale_after_secs,
        "oldest_sync_age_secs": mirrors.oldest_sync_age_secs,
        "stale": mirrors.stale.iter().map(|s| json!({
            "repo_id": redact_secrets(&s.repo_id),
            "direction": s.direction,
            "last_attempt_at_ms": s.last_attempt_at_ms,
            "last_success_at_ms": s.last_success_at_ms,
            "last_sync_age_secs": s.last_sync_age_secs,
        })).collect::<Vec<_>>(),
        "stopped": mirrors.stopped.iter().map(|s| json!({
            "repo_id": redact_secrets(&s.repo_id),
            "direction": s.direction,
            "reason": redact_secrets(&s.reason),
            "refs_behind": s.refs_behind,
            "last_attempt_at_ms": s.last_attempt_at_ms,
            "last_success_at_ms": s.last_success_at_ms,
            "last_sync_age_secs": s.last_sync_age_secs,
            "stale": s.stale,
        })).collect::<Vec<_>>(),
        "never_synced": mirrors.never_synced.iter().map(|n| json!({
            "repo_id": redact_secrets(&n.repo_id),
            "direction": n.direction,
            "last_attempt_at_ms": n.last_attempt_at_ms,
        })).collect::<Vec<_>>(),
    })
}

fn push_section(pushes: &PushHealth, findings: &mut Vec<Value>) -> Value {
    if pushes.pending.is_empty() {
        findings.push(json!({
            "check": "hosting_pushes",
            "status": "ok",
            "value": "0 pending",
            "next_step": "none",
        }));
    } else {
        let repos: Vec<String> = pushes
            .pending
            .iter()
            .map(|record| redact_secrets(&record.repository))
            .collect();
        let summary = if repos.len() <= 10 {
            repos.join(", ")
        } else {
            format!(
                "{}, ... (+{} more)",
                repos[..10].join(", "),
                repos.len() - 10
            )
        };
        findings.push(json!({
            "check": "hosting_pushes",
            "status": "warning",
            "value": format!("{} pending push(es) in: {summary}", pushes.pending.len()),
            "next_step": "open or restart the push service to recover pending push records",
        }));
    }
    let status = if pushes.pending.is_empty() {
        "ok"
    } else {
        "warning"
    };
    json!({
        "status": status,
        "pending_count": pushes.pending.len(),
        "pending": pushes.pending.iter().map(|record| json!({
            "id": record.id,
            "repository": redact_secrets(&record.repository),
            "actor": record.actor.as_deref().map(redact_secrets),
            "git_pid": record.git_pid,
        })).collect::<Vec<_>>(),
    })
}

fn hosted_repo_section(repos: &HostedRepoHealth, findings: &mut Vec<Value>) -> Value {
    if repos.transitional.is_empty() && repos.expired_deleted.is_empty() {
        findings.push(json!({
            "check": "hosting_repos",
            "status": "ok",
            "value": format!(
                "{} active, {} archived, {} deleted",
                repos.active, repos.archived, repos.deleted
            ),
            "next_step": "none",
        }));
    }
    for repo in &repos.transitional {
        let owner = redact_secrets(&repo.owner);
        let name = redact_secrets(&repo.name);
        let id = redact_secrets(&repo.id);
        findings.push(json!({
            "check": "hosting_repo_transitional",
            "status": "warning",
            "value": format!("hosted repository {owner}/{name} ({id}) is stuck in {} state", repo.state),
            "next_step": "open the store with a writer (e.g. start sup serve) to reconcile transitional hosted repositories",
        }));
    }
    for repo in &repos.expired_deleted {
        let owner = redact_secrets(&repo.owner);
        let name = redact_secrets(&repo.name);
        let id = redact_secrets(&repo.id);
        findings.push(json!({
            "check": "hosting_repo_expired",
            "status": "warning",
            "value": format!(
                "deleted hosted repository {owner}/{name} ({id}) is past purge deadline ({})",
                format_utc_timestamp(repo.purge_after_ms),
            ),
            "next_step": "open the store with a writer (e.g. start sup serve) to purge expired deleted repositories",
        }));
    }
    let status = if repos.transitional.is_empty() && repos.expired_deleted.is_empty() {
        "ok"
    } else {
        "warning"
    };
    json!({
        "status": status,
        "active": repos.active,
        "archived": repos.archived,
        "deleted": repos.deleted,
        "transitional": repos.transitional.iter().map(|r| json!({
            "id": redact_secrets(&r.id),
            "owner": redact_secrets(&r.owner),
            "name": redact_secrets(&r.name),
            "state": r.state,
        })).collect::<Vec<_>>(),
        "expired_deleted": repos.expired_deleted.iter().map(|r| json!({
            "id": redact_secrets(&r.id),
            "owner": redact_secrets(&r.owner),
            "name": redact_secrets(&r.name),
            "purge_after_ms": r.purge_after_ms,
        })).collect::<Vec<_>>(),
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use forge_core::mirror::DEFAULT_STALE_AFTER_SECS;
    use forge_store::hosting_health::{
        ExpiredDeletedHostedRepo, NeverSyncedMirror, PendingPush, StaleMirror, StoppedMirror,
        TransitionalHostedRepo,
    };

    fn storage_config() -> StorageConfig {
        StorageConfig::local_defaults()
    }

    #[test]
    fn doctor_reports_ok_hosting_findings_when_healthy() {
        let config = storage_config();
        let health = HostingHealth {
            schema_version: 23,
            mirrors: Some(MirrorHealth {
                total: 2,
                active: 2,
                stale_after_secs: DEFAULT_STALE_AFTER_SECS,
                oldest_sync_age_secs: Some(300),
                stale: Vec::new(),
                stopped: Vec::new(),
                never_synced: Vec::new(),
            }),
            pushes: Some(PushHealth {
                pending: Vec::new(),
            }),
            hosted_repos: Some(HostedRepoHealth {
                active: 3,
                archived: 1,
                deleted: 1,
                transitional: Vec::new(),
                expired_deleted: Vec::new(),
            }),
        };

        let response = doctor(Ok(Vec::new()), Ok(&config), Ok(None), Ok(Some(health)));
        assert_eq!(response["ok"], true);
        let findings = response["data"]["findings"].as_array().unwrap();
        for (check, expected_value) in [
            ("hosting_mirrors", "2 active (oldest sync 5m ago)"),
            ("hosting_pushes", "0 pending"),
            ("hosting_repos", "3 active, 1 archived, 1 deleted"),
        ] {
            let finding = findings
                .iter()
                .find(|item| item["check"] == check)
                .unwrap_or_else(|| panic!("missing finding {check}"));
            assert_eq!(finding["status"], "ok");
            assert_eq!(finding["value"], expected_value);
            assert_eq!(finding["next_step"], "none");
        }
        assert_eq!(response["data"]["hosting"]["mirrors"]["status"], "ok");
        assert_eq!(
            response["data"]["hosting"]["mirrors"]["oldest_sync_age_secs"],
            300
        );
        assert_eq!(
            response["data"]["hosting"]["mirrors"]["stale_after_secs"],
            DEFAULT_STALE_AFTER_SECS
        );
        assert_eq!(response["data"]["hosting"]["pushes"]["status"], "ok");
        assert_eq!(response["data"]["hosting"]["hosted_repos"]["status"], "ok");
    }

    #[test]
    fn doctor_reports_degraded_hosting_and_redacts_credentials() {
        let config = storage_config();
        let credential = format!("{}1234567890abcdefghijklmnopqrstuv", "ghp_");
        let health = HostingHealth {
            schema_version: 23,
            mirrors: Some(MirrorHealth {
                total: 2,
                active: 0,
                stale_after_secs: DEFAULT_STALE_AFTER_SECS,
                oldest_sync_age_secs: Some(7_200),
                stale: Vec::new(),
                stopped: vec![StoppedMirror {
                    repo_id: "org/mirror-a".into(),
                    direction: "incoming".into(),
                    reason: format!("auth failed with token {credential}"),
                    refs_behind: Some(5),
                    last_attempt_at_ms: Some(10_000),
                    last_success_at_ms: Some(2_000),
                    last_sync_age_secs: Some(7_200),
                    stale: false,
                }],
                never_synced: vec![NeverSyncedMirror {
                    repo_id: "org/mirror-b".into(),
                    direction: "outgoing".into(),
                    last_attempt_at_ms: None,
                }],
            }),
            pushes: Some(PushHealth {
                pending: vec![PendingPush {
                    id: 7,
                    repository: "alice/app".into(),
                    actor: Some("alice".into()),
                    git_pid: Some(999),
                }],
            }),
            hosted_repos: Some(HostedRepoHealth {
                active: 0,
                archived: 0,
                deleted: 1,
                transitional: vec![TransitionalHostedRepo {
                    id: "00000000000000000000000000000001".into(),
                    owner: "alice".into(),
                    name: "stuck".into(),
                    state: "creating".into(),
                }],
                expired_deleted: vec![ExpiredDeletedHostedRepo {
                    id: "00000000000000000000000000000002".into(),
                    owner: "alice".into(),
                    name: "old".into(),
                    purge_after_ms: 1_700_000_000_000,
                }],
            }),
        };

        let response = doctor(Ok(Vec::new()), Ok(&config), Ok(None), Ok(Some(health)));
        let serialized = response.to_string();
        assert!(
            !serialized.contains(&credential),
            "credential leaked into doctor output: {serialized}"
        );

        let findings = response["data"]["findings"].as_array().unwrap();
        let stopped = findings
            .iter()
            .find(|item| {
                item["check"] == "hosting_mirror"
                    && item["value"].as_str().unwrap().contains("org/mirror-a")
            })
            .expect("stopped mirror finding");
        assert_eq!(stopped["status"], "warning");
        assert!(stopped["value"].as_str().unwrap().contains("5 refs behind"));
        assert!(
            stopped["value"]
                .as_str()
                .unwrap()
                .contains("last synced 2h ago")
        );
        assert!(
            stopped["next_step"]
                .as_str()
                .unwrap()
                .contains("sup mirror status")
        );
        assert!(
            stopped["next_step"]
                .as_str()
                .unwrap()
                .contains("sup mirror sync")
        );

        let never_synced = findings
            .iter()
            .find(|item| {
                item["check"] == "hosting_mirror"
                    && item["value"].as_str().unwrap().contains("org/mirror-b")
            })
            .expect("never_synced mirror finding");
        assert_eq!(never_synced["status"], "warning");
        assert!(
            never_synced["next_step"]
                .as_str()
                .unwrap()
                .contains("sup mirror sync")
        );

        let pushes = findings
            .iter()
            .find(|item| item["check"] == "hosting_pushes")
            .expect("pending push finding");
        assert_eq!(pushes["status"], "warning");
        assert!(
            pushes["value"]
                .as_str()
                .unwrap()
                .contains("1 pending push(es) in: alice/app")
        );
        assert!(
            pushes["next_step"]
                .as_str()
                .unwrap()
                .contains("push service")
        );

        let transitional = findings
            .iter()
            .find(|item| item["check"] == "hosting_repo_transitional")
            .expect("transitional repo finding");
        assert_eq!(transitional["status"], "warning");
        assert!(
            transitional["value"]
                .as_str()
                .unwrap()
                .contains("alice/stuck")
        );
        assert!(transitional["value"].as_str().unwrap().contains("creating"));

        let expired = findings
            .iter()
            .find(|item| item["check"] == "hosting_repo_expired")
            .expect("expired repo finding");
        assert_eq!(expired["status"], "warning");
        assert!(expired["value"].as_str().unwrap().contains("alice/old"));

        assert_eq!(response["data"]["hosting"]["mirrors"]["status"], "warning");
        assert_eq!(response["data"]["hosting"]["pushes"]["status"], "warning");
        assert_eq!(response["data"]["hosting"]["pushes"]["pending_count"], 1);
        assert_eq!(
            response["data"]["hosting"]["hosted_repos"]["status"],
            "warning"
        );
    }

    #[test]
    fn doctor_skips_absent_tables_on_legacy_schema_and_redacts_store_errors() {
        let config = storage_config();
        let legacy = HostingHealth {
            schema_version: 20,
            mirrors: None,
            pushes: None,
            hosted_repos: None,
        };
        let response = doctor(Ok(Vec::new()), Ok(&config), Ok(None), Ok(Some(legacy)));
        let findings = response["data"]["findings"].as_array().unwrap();
        for check in ["hosting_mirrors", "hosting_pushes", "hosting_repos"] {
            let finding = findings
                .iter()
                .find(|item| item["check"] == check)
                .unwrap_or_else(|| panic!("missing skipped finding {check}"));
            assert_eq!(finding["status"], "skipped");
        }
        assert_eq!(response["data"]["hosting"]["mirrors"]["status"], "skipped");
        assert_eq!(response["data"]["hosting"]["pushes"]["status"], "skipped");
        assert_eq!(
            response["data"]["hosting"]["hosted_repos"]["status"],
            "skipped"
        );

        let credential = format!("{}9876543210zyxwvutsrqponmlkjihgfe", "ghp_");
        let errored = doctor(
            Ok(Vec::new()),
            Ok(&config),
            Ok(None),
            Err(StoreError::InvalidInput(format!("bad token {credential}"))),
        );
        let serialized = errored.to_string();
        assert!(!serialized.contains(&credential));
        assert!(errored["data"]["hosting"].is_null());
        let finding = errored["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["check"] == "hosting")
            .expect("hosting error finding");
        assert_eq!(finding["status"], "warning");
    }

    #[test]
    fn doctor_warns_on_stale_active_mirrors_and_redacts_repo_identifiers() {
        let config = storage_config();
        let credential = format!("{}11223344556677889900aabbccddeeff", "ghp_");
        let health = HostingHealth {
            schema_version: 23,
            mirrors: Some(MirrorHealth {
                total: 2,
                active: 2,
                stale_after_secs: DEFAULT_STALE_AFTER_SECS,
                oldest_sync_age_secs: Some(3 * 86_400),
                stale: vec![StaleMirror {
                    repo_id: format!("org/stale-{credential}"),
                    direction: "incoming".into(),
                    last_attempt_at_ms: Some(10_000),
                    last_success_at_ms: Some(10_000),
                    last_sync_age_secs: 3 * 86_400,
                }],
                stopped: Vec::new(),
                never_synced: Vec::new(),
            }),
            pushes: Some(PushHealth::default()),
            hosted_repos: Some(HostedRepoHealth::default()),
        };

        let response = doctor(Ok(Vec::new()), Ok(&config), Ok(None), Ok(Some(health)));
        let serialized = response.to_string();
        assert!(!serialized.contains(&credential));

        assert_eq!(response["data"]["hosting"]["mirrors"]["status"], "warning");
        assert_eq!(
            response["data"]["hosting"]["mirrors"]["stale"][0]["last_sync_age_secs"],
            3 * 86_400
        );
        let findings = response["data"]["findings"].as_array().unwrap();
        assert!(
            !findings
                .iter()
                .any(|item| item["check"] == "hosting_mirrors")
        );
        let stale_finding = findings
            .iter()
            .find(|item| item["check"] == "hosting_mirror")
            .expect("stale mirror finding");
        assert_eq!(stale_finding["status"], "warning");
        let value = stale_finding["value"].as_str().unwrap();
        assert!(value.contains("is stale"));
        assert!(value.contains("3d ago"));
        assert!(value.contains("threshold 1d"));
        assert!(
            stale_finding["next_step"]
                .as_str()
                .unwrap()
                .contains("sup mirror sync --repo")
        );
    }
}
