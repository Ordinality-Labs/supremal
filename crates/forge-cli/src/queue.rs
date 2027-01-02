use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::process::ExitCode;

use forge_connect::queue_control::resolve_queue_grant;
use forge_core::queue_control::{
    DequeuedCandidate, OperatorAttention, PauseOwner, QueueAction, QueueDecision, QueueInput,
    QueuePolicy, QueueRepairStrategy, TRUNK_FIX_LABEL, TrunkFixCandidate, TrunkIncident,
};
use forge_store::SqliteStore;
use serde_json::{Value, json};

use crate::{
    DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json,
    redact_secrets,
};

pub(super) fn run(args: &[String]) -> ExitCode {
    if args.is_empty() || args[0] != "reconcile" {
        return usage();
    }
    let mut json = false;
    let mut dry_run = false;
    let mut input: Option<&str> = None;
    let mut store_path: Option<&str> = None;
    let mut grant_id: Option<&str> = None;
    let mut actor_override: Option<&str> = None;
    let mut strategy_override: Option<&str> = None;
    let mut now_ms_override: Option<i64> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--dry-run" => dry_run = true,
            "--input" => {
                let Some(val) = args.get(i + 1) else {
                    return usage();
                };
                input = Some(val.as_str());
                i += 1;
            }
            "--store" => {
                let Some(val) = args.get(i + 1) else {
                    return usage();
                };
                store_path = Some(val.as_str());
                i += 1;
            }
            "--grant" => {
                let Some(val) = args.get(i + 1) else {
                    return usage();
                };
                grant_id = Some(val.as_str());
                i += 1;
            }
            "--actor" => {
                let Some(val) = args.get(i + 1) else {
                    return usage();
                };
                actor_override = Some(val.as_str());
                i += 1;
            }
            "--strategy" => {
                let Some(val) = args.get(i + 1) else {
                    return usage();
                };
                strategy_override = Some(val.as_str());
                i += 1;
            }
            "--now-ms" => {
                let Some(val) = args.get(i + 1).and_then(|v| v.parse::<i64>().ok()) else {
                    return usage();
                };
                now_ms_override = Some(val);
                i += 1;
            }
            _ => return usage(),
        }
        i += 1;
    }

    let Some(input_path) = input else {
        return usage();
    };
    let Ok(file) = File::open(input_path) else {
        return error(json, "cannot read queue reconcile input", EXIT_UNREADABLE);
    };
    let value: Value = match serde_json::from_reader(BufReader::new(file)) {
        Ok(val) => val,
        Err(err) => {
            return error(
                json,
                &format!("invalid queue reconcile input: {err}"),
                EXIT_FAILED,
            );
        }
    };
    let Some(map) = value.as_object() else {
        return error(
            json,
            "queue reconcile input must be a JSON object",
            EXIT_FAILED,
        );
    };
    let Some(repository) = map.get("repository").and_then(Value::as_str) else {
        return error(
            json,
            "queue reconcile input requires repository",
            EXIT_FAILED,
        );
    };
    let actor = actor_override
        .or_else(|| map.get("actor").and_then(Value::as_str))
        .unwrap_or("forge");
    let now_ms = now_ms_override
        .or_else(|| map.get("now_ms").and_then(Value::as_i64))
        .unwrap_or_else(forge_server::claims::now_ms);
    let strategy_str = strategy_override.or_else(|| map.get("strategy").and_then(Value::as_str));
    let strategy = match strategy_str {
        None | Some("priority_only") => QueueRepairStrategy::PriorityOnly,
        Some("freeze_excluding_repair_label") => QueueRepairStrategy::FreezeExcludingRepairLabel,
        Some("pause_then_priority") => QueueRepairStrategy::PauseThenPriority,
        Some(_) => return error(json, "invalid queue repair strategy", EXIT_FAILED),
    };
    let policy = QueuePolicy {
        strategy,
        ..QueuePolicy::default()
    };

    let confirmed_reason: String;
    let incident = match map.get("incident") {
        None | Some(Value::Null) => TrunkIncident::Passing,
        Some(Value::String(s)) if s == "passing" => TrunkIncident::Passing,
        Some(Value::String(s)) if s == "suspected" => TrunkIncident::Suspected,
        Some(Value::Object(obj)) => {
            if let Some(reason) = obj
                .get("confirmed")
                .and_then(|c| c.get("reason"))
                .and_then(Value::as_str)
                .or_else(|| obj.get("reason").and_then(Value::as_str))
            {
                confirmed_reason = reason.to_owned();
                TrunkIncident::Confirmed {
                    reason: &confirmed_reason,
                }
            } else {
                return error(json, "invalid confirmed incident object", EXIT_FAILED);
            }
        }
        _ => return error(json, "invalid incident field", EXIT_FAILED),
    };

    let failing_checks_owned: Vec<String> = map
        .get("failing_checks")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let failing_checks: Vec<&str> = failing_checks_owned.iter().map(String::as_str).collect();

    let owned_trunk_fix: Vec<OwnedTrunkFix> = map
        .get("trunk_fix_candidates")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().map(parse_trunk_fix).collect::<Option<Vec<_>>>())
        .unwrap_or_else(|| Some(Vec::new()))
        .unwrap_or_default();
    let file_refs: Vec<Vec<&str>> = owned_trunk_fix
        .iter()
        .map(|c| c.changed_files.iter().map(String::as_str).collect())
        .collect();
    let trunk_fix_candidates: Vec<TrunkFixCandidate<'_>> = owned_trunk_fix
        .iter()
        .zip(file_refs.iter())
        .map(|(c, files)| TrunkFixCandidate {
            pull_request: c.pull_request,
            head_sha: &c.head_sha,
            is_draft: c.is_draft,
            has_hold_label: c.has_hold_label,
            has_trunk_fix_label: c.has_trunk_fix_label,
            is_same_repo: c.is_same_repo,
            is_mergify_pr: c.is_mergify_pr,
            required_checks_passing: c.required_checks_passing,
            has_failing_full_ci: c.has_failing_full_ci,
            changed_files: files,
            changed_lines: c.changed_lines,
            created_at_ms: c.created_at_ms,
        })
        .collect();

    let owned_dequeued: Vec<OwnedDequeued> = map
        .get("dequeued_candidates")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().map(parse_dequeued).collect::<Option<Vec<_>>>())
        .unwrap_or_else(|| Some(Vec::new()))
        .unwrap_or_default();

    let db_path = PathBuf::from(store_path.unwrap_or(DEFAULT_STORE_PATH));
    let store = match SqliteStore::open(&db_path) {
        Ok(store) => store,
        Err(err) => {
            return error(
                json,
                &format!("cannot open Supremal store: {err}"),
                EXIT_UNREADABLE,
            );
        }
    };

    let supremal_labels: Vec<u64> = match store.list_trunk_fix_labels(repository) {
        Ok(rows) => rows.into_iter().map(|r| r.pull_request).collect(),
        Err(err) => return error(json, &format!("store error: {err}"), EXIT_FAILED),
    };
    let mut dequeued_candidates = Vec::with_capacity(owned_dequeued.len());
    for c in &owned_dequeued {
        let persisted = match store.requeue_attempt(repository, c.pull_request, &c.head_sha) {
            Ok(row) => row.map_or(0, |r| r.attempts),
            Err(err) => return error(json, &format!("store error: {err}"), EXIT_FAILED),
        };
        dequeued_candidates.push(DequeuedCandidate {
            pull_request: c.pull_request,
            head_sha: &c.head_sha,
            is_draft: c.is_draft,
            has_hold_label: c.has_hold_label,
            has_dequeued_label: c.has_dequeued_label,
            is_mergify_pr: c.is_mergify_pr,
            merge_state_clean: c.merge_state_clean,
            required_checks_passing: c.required_checks_passing,
            has_failing_full_ci: c.has_failing_full_ci,
            unproven_stacked_batch: c.unproven_stacked_batch,
            dequeued_at_ms: c.dequeued_at_ms,
            prior_attempts_for_sha: c.prior_attempts_for_sha.max(persisted),
        });
    }
    let pause = match store.queue_pause(repository) {
        Ok(Some(p)) => Some(PauseOwner::Supremal {
            deadline_ms: p.deadline_ms,
        }),
        Ok(None) => None,
        Err(err) => return error(json, &format!("store error: {err}"), EXIT_FAILED),
    };

    let effective_grant_id = grant_id.or_else(|| map.get("grant_id").and_then(Value::as_str));
    let resolved_grant = match effective_grant_id {
        Some(id) => match resolve_queue_grant(&store, id, actor, repository, now_ms) {
            Ok(g) => g,
            Err(err) => return error(json, &format!("store error: {err}"), EXIT_FAILED),
        },
        None => None,
    };
    let grant = if dry_run {
        None
    } else {
        resolved_grant.as_ref().map(|g| g.as_grant())
    };

    let decisions = policy.decide(
        QueueInput {
            repository,
            actor,
            now_ms,
            incident,
            repair: None,
            pause,
            supremal_trunk_fix_labels: &supremal_labels,
            trunk_fix_candidates: &trunk_fix_candidates,
            failing_checks: &failing_checks,
            dequeued_candidates: &dequeued_candidates,
        },
        grant,
    );

    if json {
        let outcomes: Vec<Value> = decisions.iter().map(|d| decision_json(*d)).collect();
        let data = json!({
            "repository": redact_secrets(repository),
            "actor": redact_secrets(actor),
            "dry_run": dry_run,
            "outcomes": outcomes,
        });
        emit_json("queue reconcile", true, &data.to_string());
    } else if decisions.is_empty() {
        println!(
            "No queue recovery actions needed for {}.",
            redact_secrets(repository)
        );
    } else {
        println!(
            "Queue recovery decisions for {}:",
            redact_secrets(repository)
        );
        for decision in decisions {
            println!("  - {}", format_decision(decision));
        }
    }
    ExitCode::from(EXIT_OK)
}

fn decision_json(decision: QueueDecision<'_>) -> Value {
    match decision {
        QueueDecision::Recommended(action) => action_json("recommended", action),
        QueueDecision::Granted(action) => action_json("granted", action),
        QueueDecision::AskOperator(attention) => json!({
            "status": "ask_operator",
            "attention": match attention {
                OperatorAttention::PauseTimeLimitExceeded => "pause_time_limit_exceeded",
                OperatorAttention::PauseStateUnconfirmed => "pause_state_unconfirmed",
            },
        }),
    }
}

fn action_json(status: &str, action: QueueAction<'_>) -> Value {
    match action {
        QueueAction::Pause {
            reason,
            deadline_ms,
        } => json!({
            "status": status,
            "kind": "pause_queue",
            "reason": redact_secrets(reason),
            "deadline_ms": deadline_ms,
        }),
        QueueAction::Resume => json!({
            "status": status,
            "kind": "resume_queue",
        }),
        QueueAction::LabelTrunkFix { pull_request } => json!({
            "status": status,
            "kind": "add_label",
            "pull_request": pull_request,
            "label": TRUNK_FIX_LABEL,
        }),
        QueueAction::RemoveTrunkFixLabel { pull_request } => json!({
            "status": status,
            "kind": "remove_label",
            "pull_request": pull_request,
            "label": TRUNK_FIX_LABEL,
        }),
        QueueAction::RequeuePullRequest {
            pull_request,
            head_sha,
            unproven_stacked_batch,
        } => json!({
            "status": status,
            "kind": "requeue_pull_request",
            "pull_request": pull_request,
            "head_sha": redact_secrets(head_sha),
            "unproven_stacked_batch": unproven_stacked_batch,
        }),
    }
}

fn format_decision(decision: QueueDecision<'_>) -> String {
    match decision {
        QueueDecision::Recommended(action) => format!("recommended: {}", format_action(action)),
        QueueDecision::Granted(action) => format!("granted: {}", format_action(action)),
        QueueDecision::AskOperator(OperatorAttention::PauseTimeLimitExceeded) => {
            "ask_operator: pause time limit exceeded".to_owned()
        }
        QueueDecision::AskOperator(OperatorAttention::PauseStateUnconfirmed) => {
            "ask_operator: pause state unconfirmed".to_owned()
        }
    }
}

fn format_action(action: QueueAction<'_>) -> String {
    match action {
        QueueAction::Pause { reason, .. } => format!("pause_queue ({})", redact_secrets(reason)),
        QueueAction::Resume => "resume_queue".to_owned(),
        QueueAction::LabelTrunkFix { pull_request } => {
            format!("add_label {TRUNK_FIX_LABEL} on pull/{pull_request}")
        }
        QueueAction::RemoveTrunkFixLabel { pull_request } => {
            format!("remove_label {TRUNK_FIX_LABEL} on pull/{pull_request}")
        }
        QueueAction::RequeuePullRequest {
            pull_request,
            head_sha,
            ..
        } => format!(
            "requeue_pull_request pull/{pull_request} ({})",
            redact_secrets(head_sha)
        ),
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup queue reconcile --input FILE [--store DB] [--grant ID] [--actor ACTOR] [--strategy STRATEGY] [--now-ms MS] [--dry-run] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}

fn error(json: bool, message: &str, code: u8) -> ExitCode {
    if json {
        emit_json(
            "queue reconcile",
            false,
            &json!({ "error": message }).to_string(),
        );
    } else {
        eprintln!("{message}");
    }
    ExitCode::from(code)
}

struct OwnedTrunkFix {
    pull_request: u64,
    head_sha: String,
    is_draft: bool,
    has_hold_label: bool,
    has_trunk_fix_label: bool,
    is_same_repo: bool,
    is_mergify_pr: bool,
    required_checks_passing: bool,
    has_failing_full_ci: bool,
    changed_files: Vec<String>,
    changed_lines: usize,
    created_at_ms: i64,
}

struct OwnedDequeued {
    pull_request: u64,
    head_sha: String,
    is_draft: bool,
    has_hold_label: bool,
    has_dequeued_label: bool,
    is_mergify_pr: bool,
    merge_state_clean: bool,
    required_checks_passing: bool,
    has_failing_full_ci: bool,
    unproven_stacked_batch: bool,
    dequeued_at_ms: i64,
    prior_attempts_for_sha: u32,
}

fn parse_trunk_fix(value: &Value) -> Option<OwnedTrunkFix> {
    let obj = value.as_object()?;
    let changed_files = obj
        .get("changed_files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();
    Some(OwnedTrunkFix {
        pull_request: obj.get("pull_request")?.as_u64()?,
        head_sha: obj
            .get("head_sha")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        is_draft: obj
            .get("is_draft")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        has_hold_label: obj
            .get("has_hold_label")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        has_trunk_fix_label: obj
            .get("has_trunk_fix_label")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        is_same_repo: obj
            .get("is_same_repo")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        is_mergify_pr: obj
            .get("is_mergify_pr")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        required_checks_passing: obj
            .get("required_checks_passing")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        has_failing_full_ci: obj
            .get("has_failing_full_ci")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        changed_files,
        changed_lines: obj
            .get("changed_lines")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize,
        created_at_ms: obj
            .get("created_at_ms")
            .and_then(Value::as_i64)
            .unwrap_or(0),
    })
}

fn parse_dequeued(value: &Value) -> Option<OwnedDequeued> {
    let obj = value.as_object()?;
    Some(OwnedDequeued {
        pull_request: obj.get("pull_request")?.as_u64()?,
        head_sha: obj.get("head_sha")?.as_str()?.to_owned(),
        is_draft: obj
            .get("is_draft")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        has_hold_label: obj
            .get("has_hold_label")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        has_dequeued_label: obj
            .get("has_dequeued_label")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        is_mergify_pr: obj
            .get("is_mergify_pr")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        merge_state_clean: obj
            .get("merge_state_clean")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        required_checks_passing: obj
            .get("required_checks_passing")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        has_failing_full_ci: obj
            .get("has_failing_full_ci")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        unproven_stacked_batch: obj
            .get("unproven_stacked_batch")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        dequeued_at_ms: obj
            .get("dequeued_at_ms")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        prior_attempts_for_sha: obj
            .get("prior_attempts_for_sha")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32,
    })
}
