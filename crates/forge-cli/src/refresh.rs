use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use forge_connect::GhCliTransport;
use forge_connect::action::{ActionConditions, ActionRequest, GitHubRefresh};
use forge_core::account::AccountId;
use forge_core::action::ActionActors;
use forge_core::batch_rehearsal::CandidateCheckSpec;
use forge_core::check_class::CheckClass;
use forge_core::refresh::{
    RefreshContext, RefreshCounts, RefreshMade, RefreshOutcome, RefreshReport,
};
use forge_git::refresh::{RefreshPreparation, RehearsedRefresh};
use forge_git::{ManagedMirror, TrunkCheckCommand, resolve_commits};
use forge_store::profile::Profile;
use forge_store::{ObservationInput, RecordKind, SqliteStore, sha256_hex};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets, warn_on_startup_pause};

const REFRESH_PROVIDER: &str = "supremal";
const REFRESH_INSTANCE: &str = "local";
const REFRESH_ACCOUNT: &str = "refresh";
const DEFAULT_CHECK_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Json,
    Text,
}

struct ExecuteOptions {
    account: String,
    repo_slug: String,
    pull: u64,
    branch: String,
    grant: Option<String>,
    actor: String,
    initiator: String,
    idempotency_key: Option<String>,
}

struct Options {
    repo: String,
    data_dir: String,
    trunk: String,
    head: String,
    context: RefreshContext,
    format: OutputFormat,
    db: Option<PathBuf>,
    checks: Option<PathBuf>,
    execute: Option<ExecuteOptions>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, ()> {
        let mut positional: Vec<&str> = Vec::new();
        let mut format: Option<OutputFormat> = None;
        let mut db: Option<PathBuf> = None;
        let mut checks: Option<PathBuf> = None;
        let mut execute_flag = false;
        let mut account: Option<String> = None;
        let mut repo_slug: Option<String> = None;
        let mut pull: Option<u64> = None;
        let mut branch: Option<String> = None;
        let mut grant: Option<String> = None;
        let mut actor: Option<String> = None;
        let mut initiator: Option<String> = None;
        let mut idempotency_key: Option<String> = None;

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--json" => {
                    if format.replace(OutputFormat::Json).is_some() {
                        return Err(());
                    }
                }
                "--text" => {
                    if format.replace(OutputFormat::Text).is_some() {
                        return Err(());
                    }
                }
                "--execute" => {
                    if execute_flag {
                        return Err(());
                    }
                    execute_flag = true;
                }
                flag @ ("--db" | "--checks" | "--account" | "--repo-slug" | "--pull"
                | "--branch" | "--grant" | "--actor" | "--initiator"
                | "--idempotency-key") => {
                    let Some(value) = args
                        .get(i + 1)
                        .filter(|v| !v.is_empty() && !v.starts_with('-'))
                    else {
                        return Err(());
                    };
                    match flag {
                        "--db" if db.is_none() => db = Some(PathBuf::from(value)),
                        "--checks" if checks.is_none() => checks = Some(PathBuf::from(value)),
                        "--account" if account.is_none() => account = Some(value.clone()),
                        "--repo-slug" if repo_slug.is_none() => repo_slug = Some(value.clone()),
                        "--pull" if pull.is_none() => {
                            let parsed = value.parse::<u64>().ok().filter(|n| *n > 0).ok_or(())?;
                            pull = Some(parsed);
                        }
                        "--branch" if branch.is_none() => branch = Some(value.clone()),
                        "--grant" if grant.is_none() => grant = Some(value.clone()),
                        "--actor" if actor.is_none() => actor = Some(value.clone()),
                        "--initiator" if initiator.is_none() => initiator = Some(value.clone()),
                        "--idempotency-key" if idempotency_key.is_none() => {
                            idempotency_key = Some(value.clone())
                        }
                        _ => return Err(()),
                    }
                    i += 1;
                }
                other if other.starts_with('-') => return Err(()),
                other => positional.push(other),
            }
            i += 1;
        }

        let [repo, data_dir, trunk, head, proximity, incident] = positional.as_slice() else {
            return Err(());
        };
        let context = match (*proximity, *incident) {
            ("near" | "waiting", "incident-open" | "no-incident") => RefreshContext {
                near_landing: *proximity == "near",
                incident_open: *incident == "incident-open",
            },
            _ => return Err(()),
        };

        let any_exec_arg = account.is_some()
            || repo_slug.is_some()
            || pull.is_some()
            || branch.is_some()
            || grant.is_some()
            || actor.is_some()
            || initiator.is_some()
            || idempotency_key.is_some();

        let execute = if execute_flag {
            Some(ExecuteOptions {
                account: account.ok_or(())?,
                repo_slug: repo_slug.ok_or(())?,
                pull: pull.ok_or(())?,
                branch: branch.ok_or(())?,
                grant,
                actor: actor.unwrap_or_else(|| "sup-refresh".to_owned()),
                initiator: initiator.unwrap_or_else(|| "operator".to_owned()),
                idempotency_key,
            })
        } else if any_exec_arg {
            return Err(());
        } else {
            None
        };

        Ok(Self {
            repo: (*repo).to_owned(),
            data_dir: (*data_dir).to_owned(),
            trunk: (*trunk).to_owned(),
            head: (*head).to_owned(),
            context,
            format: format.unwrap_or(OutputFormat::Json),
            db,
            checks,
            execute,
        })
    }
}

pub(super) fn run(args: &[String]) -> ExitCode {
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(()) => return usage(),
    };
    warn_on_startup_pause();

    let mut report = RefreshReport::new();
    let db_path = options.db.clone().or_else(SqliteStore::configured_path);
    let mut store = match db_path.as_deref().map(SqliteStore::open).transpose() {
        Ok(store) => store,
        Err(error) => {
            return emit_error(
                options.format,
                "store_failed",
                &error.to_string(),
                &report.counts,
            );
        }
    };

    let mut context = options.context;
    if let Some(store_ref) = store.as_ref() {
        match load_refresh_report(store_ref) {
            Ok(loaded) => report = loaded,
            Err(error) => {
                return emit_error(
                    options.format,
                    "store_failed",
                    &error.to_string(),
                    &report.counts,
                );
            }
        }
        if !context.incident_open {
            match has_open_incident(store_ref) {
                Ok(true) => context.incident_open = true,
                Ok(false) => {}
                Err(error) => {
                    return emit_error(
                        options.format,
                        "store_failed",
                        &error.to_string(),
                        &report.counts,
                    );
                }
            }
        }
    }

    let checks = match options
        .checks
        .as_deref()
        .map(load_checks_config)
        .transpose()
    {
        Ok(Some(checks)) => checks,
        Ok(None) => Vec::new(),
        Err(error) => {
            return emit_error(
                options.format,
                "invalid_checks_config",
                &error,
                &report.counts,
            );
        }
    };

    let preparation = (|| {
        let mirror = ManagedMirror::ensure_from_local(&options.data_dir, "refresh", &options.repo)?;
        if context.near_landing && !context.incident_open {
            let revisions =
                resolve_commits(Path::new(&options.repo), &[&options.trunk, &options.head])?;
            mirror.prepare_refresh(&revisions[0], &revisions[1], context, &checks)
        } else {
            mirror.prepare_refresh(&options.trunk, &options.head, context, &checks)
        }
    })();

    let (ok, data) = match preparation {
        Ok(RefreshPreparation::Avoided(reason)) => {
            let outcome = RefreshOutcome::Avoided(reason);
            record_outcome(store.as_mut(), &mut report, outcome);
            (
                true,
                json!({
                    "status": "avoided",
                    "reason": reason.reason(),
                    "counts": counts_json(&report.counts),
                }),
            )
        }
        Ok(RefreshPreparation::Agent(packet)) => {
            record_outcome(store.as_mut(), &mut report, RefreshOutcome::AgentPacket);
            (
                true,
                json!({
                    "status": "agent_packet",
                    "reason": "source_conflict",
                    "trunk": packet.trunk,
                    "head": packet.head,
                    "do_not_push": packet.do_not_push,
                    "paths_truncated": packet.paths_truncated,
                    "untrusted_conflict_paths": packet
                        .untrusted_conflict_paths
                        .iter()
                        .map(|path| redact_secrets(path))
                        .collect::<Vec<_>>(),
                    "counts": counts_json(&report.counts),
                }),
            )
        }
        Ok(RefreshPreparation::RehearsalDidNotPass) => {
            record_outcome(store.as_mut(), &mut report, RefreshOutcome::Blocked);
            (
                false,
                json!({
                    "status": "blocked",
                    "reason": "rehearsal_did_not_pass",
                    "counts": counts_json(&report.counts),
                }),
            )
        }
        Ok(RefreshPreparation::Ready(rehearsal)) => {
            if let Some(exec) = options.execute.as_ref() {
                execute_refresh_push(
                    store.as_mut(),
                    db_path.as_deref(),
                    &rehearsal,
                    exec,
                    &checks,
                    &mut report,
                )
            } else {
                record_outcome(
                    store.as_mut(),
                    &mut report,
                    RefreshOutcome::Made(RefreshMade::Rehearsed),
                );
                (true, rehearsed_json(&rehearsal, &checks, &report.counts))
            }
        }
        Err(error) => {
            return emit_error(
                options.format,
                "preparation_failed",
                &error.to_string(),
                &report.counts,
            );
        }
    };

    emit_output(options.format, ok, &data);
    ExitCode::from(if ok { EXIT_OK } else { EXIT_FAILED })
}

fn execute_refresh_push(
    store: Option<&mut SqliteStore>,
    db_path: Option<&Path>,
    rehearsal: &RehearsedRefresh,
    exec: &ExecuteOptions,
    checks: &[TrunkCheckCommand],
    report: &mut RefreshReport,
) -> (bool, Value) {
    let (Some(store), Some(db_path)) = (store, db_path) else {
        return (
            false,
            json!({
                "status": "error",
                "reason": "push_failed",
                "detail": "execute mode requires a profile database via --db or SUP_STORE_PATH",
                "counts": counts_json(&report.counts),
            }),
        );
    };
    let Some(profile) = Profile::from_database(db_path) else {
        return (
            false,
            json!({
                "status": "error",
                "reason": "push_failed",
                "detail": "execute mode requires a profile database",
                "counts": counts_json(&report.counts),
            }),
        );
    };
    let Some(account) = AccountId::parse(&exec.account) else {
        return (
            false,
            json!({
                "status": "error",
                "reason": "push_failed",
                "detail": "expected a permanent GitHub account ID (github:<host>:<user-id>)",
                "counts": counts_json(&report.counts),
            }),
        );
    };
    let transport = match GhCliTransport::new(profile, account.clone()) {
        Ok(transport) => transport,
        Err(error) => {
            return (
                false,
                json!({
                    "status": "error",
                    "reason": "push_failed",
                    "detail": redact_secrets(&error.to_string()),
                    "counts": counts_json(&report.counts),
                }),
            );
        }
    };
    let github_refresh = match GitHubRefresh::new(
        transport,
        &exec.repo_slug,
        exec.pull,
        &exec.branch,
        rehearsal,
    ) {
        Ok(refresh) => refresh,
        Err(error) => {
            return (
                false,
                json!({
                    "status": "error",
                    "reason": "push_failed",
                    "detail": redact_secrets(&error.to_string()),
                    "counts": counts_json(&report.counts),
                }),
            );
        }
    };

    let idempotency_key = exec.idempotency_key.clone().unwrap_or_else(|| {
        format!(
            "refresh:{}:pull/{}:{}:{}",
            exec.repo_slug,
            exec.pull,
            rehearsal.head(),
            rehearsal.candidate()
        )
    });
    let preview = github_refresh.preview(&idempotency_key);
    if let Err(error) = github_refresh.validate_preview(&preview) {
        return (
            false,
            json!({
                "status": "error",
                "reason": "push_failed",
                "detail": redact_secrets(&error.to_string()),
                "counts": counts_json(&report.counts),
            }),
        );
    }

    let request = ActionRequest {
        id: idempotency_key,
        preview,
        actors: ActionActors {
            initiator: exec.initiator.clone(),
            agent: Some(exec.actor.clone()),
            executor: "sup-refresh".to_owned(),
            account: account.to_string(),
        },
        grant_id: exec.grant.clone(),
        approval: None,
    };

    let record = match github_refresh.execute(store, &request, |_| {
        Ok(ActionConditions {
            now_ms: now_ms(),
            permission_allowed: true,
            policy_allowed: true,
        })
    }) {
        Ok(record) => record,
        Err(error) => {
            return (
                false,
                json!({
                    "status": "error",
                    "reason": "push_failed",
                    "detail": redact_secrets(&error.to_string()),
                    "counts": counts_json(&report.counts),
                }),
            );
        }
    };

    if record.state == "confirmed" {
        record_outcome(
            Some(store),
            report,
            RefreshOutcome::Made(RefreshMade::Pushed),
        );
        (
            true,
            pushed_json(
                rehearsal,
                checks,
                &exec.repo_slug,
                exec.pull,
                &exec.branch,
                &record.id,
                &report.counts,
            ),
        )
    } else {
        record_outcome(Some(store), report, RefreshOutcome::Blocked);
        let reason = match record.state.as_str() {
            "refused" => "action_refused",
            "superseded" => "action_superseded",
            "not_sent" => "action_not_sent",
            _ => "action_unconfirmed",
        };
        let mut data = json!({
            "status": "blocked",
            "reason": reason,
            "action_id": record.id,
            "action_state": record.state,
            "counts": counts_json(&report.counts),
        });
        if let Some(detail) = record.outcome.as_deref() {
            data["detail"] = json!(redact_secrets(detail));
        }
        (false, data)
    }
}

fn rehearsed_json(
    rehearsal: &RehearsedRefresh,
    checks: &[TrunkCheckCommand],
    counts: &RefreshCounts,
) -> Value {
    let checks_label = if checks.is_empty() {
        "text_merge_and_derived_rules"
    } else {
        "text_merge_derived_rules_and_whole_tree"
    };
    let mut data = json!({
        "status": "rehearsed",
        "reason": "derived_conflict",
        "trunk": rehearsal.trunk(),
        "head": rehearsal.head(),
        "candidate": rehearsal.candidate(),
        "checks": checks_label,
        "counts": counts_json(counts),
    });
    if !checks.is_empty() {
        data["whole_tree_checks"] = json!(
            checks
                .iter()
                .map(|c| c.spec.name.as_str())
                .collect::<Vec<_>>()
        );
    }
    data
}

pub(crate) fn pushed_json(
    rehearsal: &RehearsedRefresh,
    checks: &[TrunkCheckCommand],
    repository: &str,
    pull: u64,
    branch: &str,
    action_id: &str,
    counts: &RefreshCounts,
) -> Value {
    let checks_label = if checks.is_empty() {
        "text_merge_and_derived_rules"
    } else {
        "text_merge_derived_rules_and_whole_tree"
    };
    let mut data = json!({
        "status": "pushed",
        "reason": "derived_conflict",
        "trunk": rehearsal.trunk(),
        "head": rehearsal.head(),
        "candidate": rehearsal.candidate(),
        "checks": checks_label,
        "repository": repository,
        "pull": pull,
        "branch": branch,
        "action_id": action_id,
        "action_state": "confirmed",
        "counts": counts_json(counts),
    });
    if !checks.is_empty() {
        data["whole_tree_checks"] = json!(
            checks
                .iter()
                .map(|c| c.spec.name.as_str())
                .collect::<Vec<_>>()
        );
    }
    data
}

fn counts_json(counts: &RefreshCounts) -> Value {
    json!({
        "avoided": counts.avoided(),
        "avoided_incident_open": counts.avoided_incident_open,
        "avoided_not_near_landing": counts.avoided_not_near_landing,
        "avoided_clean_text_merge": counts.avoided_clean_text_merge,
        "avoided_conflict_not_established": counts.avoided_conflict_not_established,
        "made": counts.made(),
        "made_rehearsed": counts.made_rehearsed,
        "made_pushed": counts.made_pushed,
        "agent_packet": counts.agent_packet,
        "blocked": counts.blocked,
        "total": counts.total(),
    })
}

fn load_refresh_report(store: &SqliteStore) -> Result<RefreshReport, forge_store::StoreError> {
    let mut report = RefreshReport::new();
    for obs in store.list_observations()? {
        if obs.provider != REFRESH_PROVIDER
            || obs.instance != REFRESH_INSTANCE
            || obs.account != REFRESH_ACCOUNT
        {
            continue;
        }
        let Ok(payload) = serde_json::from_str::<Value>(&obs.payload) else {
            continue;
        };
        let status = payload.get("status").and_then(Value::as_str);
        let reason = payload.get("reason").and_then(Value::as_str);
        if let Some(outcome) = status.and_then(|s| RefreshOutcome::parse(s, reason)) {
            report.record(outcome);
        }
    }
    Ok(report)
}

fn record_outcome(
    store: Option<&mut SqliteStore>,
    report: &mut RefreshReport,
    outcome: RefreshOutcome,
) {
    report.record(outcome);
    let Some(store) = store else {
        return;
    };
    let timestamp = now_ms();
    let payload = json!({
        "status": outcome.status(),
        "reason": outcome.reason(),
        "recorded_at_ms": timestamp,
    })
    .to_string();
    let native_id = format!("refresh:{}:{}", timestamp, report.total());
    let input = ObservationInput {
        provider: REFRESH_PROVIDER.to_owned(),
        instance: REFRESH_INSTANCE.to_owned(),
        account: REFRESH_ACCOUNT.to_owned(),
        native_id,
        observed_at_ms: timestamp,
        occurred_at_ms: timestamp,
        payload_digest: sha256_hex(payload.as_bytes()),
        payload,
    };
    let _ = store.append_observation(&input);
}

fn has_open_incident(store: &SqliteStore) -> Result<bool, forge_store::StoreError> {
    let incidents = store.list_view_records(RecordKind::Incident)?;
    Ok(incidents.iter().any(|record| {
        serde_json::from_str::<Value>(&record.payload)
            .ok()
            .is_some_and(|payload| {
                let status = payload
                    .get("status")
                    .or_else(|| payload.get("state"))
                    .and_then(Value::as_str);
                match status {
                    Some("open" | "active" | "investigating" | "mitigating") => true,
                    Some("closed" | "resolved") => false,
                    _ => payload.get("resolved_at_ms").is_some_and(Value::is_null),
                }
            })
    }))
}

fn load_checks_config(path: &Path) -> Result<Vec<TrunkCheckCommand>, String> {
    let raw =
        fs::read_to_string(path).map_err(|err| format!("cannot read checks config: {err}"))?;
    let parsed: Value =
        serde_json::from_str(&raw).map_err(|err| format!("invalid checks config JSON: {err}"))?;
    let items = match &parsed {
        Value::Array(items) => items,
        Value::Object(map) => map
            .get("checks")
            .and_then(Value::as_array)
            .ok_or_else(|| "checks config object must contain a 'checks' array".to_owned())?,
        _ => return Err("checks config must be a JSON array or object".to_owned()),
    };

    let mut checks = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("check #{idx} must be a JSON object"))?;
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("check #{idx} requires a non-empty 'name'"))?;
        let program = obj
            .get("program")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("check '{name}' requires a non-empty 'program'"))?;
        let args = parse_string_array(obj.get("args"), "args", name)?;
        let checker_paths = parse_string_array(obj.get("checker_paths"), "checker_paths", name)?;
        let timeout_secs = match obj.get("timeout_secs") {
            None => DEFAULT_CHECK_TIMEOUT_SECS,
            Some(v) => v
                .as_u64()
                .filter(|n| *n > 0)
                .ok_or_else(|| format!("check '{name}' has invalid 'timeout_secs'"))?,
        };
        let fast = match obj.get("fast") {
            None => true,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| format!("check '{name}' has invalid 'fast'"))?,
        };
        let requires_sandbox = match obj.get("requires_sandbox") {
            None => false,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| format!("check '{name}' has invalid 'requires_sandbox'"))?,
        };
        let class = match obj.get("class").and_then(Value::as_str) {
            None | Some("whole-tree" | "whole_tree") => CheckClass::WholeTree,
            Some(other) => CheckClass::parse(other)
                .ok_or_else(|| format!("check '{name}' has unknown class '{other}'"))?,
        };

        checks.push(TrunkCheckCommand {
            spec: CandidateCheckSpec {
                name: name.to_owned(),
                class,
                fast,
                requires_sandbox,
            },
            program: program.to_owned(),
            args,
            checker_paths,
            timeout: Duration::from_secs(timeout_secs),
            sandbox: None,
        });
    }
    Ok(checks)
}

fn parse_string_array(
    value: Option<&Value>,
    field: &str,
    check_name: &str,
) -> Result<Vec<String>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let arr = value
        .as_array()
        .ok_or_else(|| format!("check '{check_name}' field '{field}' must be an array"))?;
    arr.iter()
        .map(|entry| {
            entry
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("check '{check_name}' field '{field}' must contain strings"))
        })
        .collect()
}

#[allow(clippy::disallowed_methods)]
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn emit_error(
    format: OutputFormat,
    reason: &str,
    detail: &str,
    counts: &RefreshCounts,
) -> ExitCode {
    let data = json!({
        "status": "error",
        "reason": reason,
        "detail": redact_secrets(detail),
        "counts": counts_json(counts),
    });
    emit_output(format, false, &data);
    ExitCode::from(EXIT_FAILED)
}

fn emit_output(format: OutputFormat, ok: bool, data: &Value) {
    match format {
        OutputFormat::Json => emit_json("refresh", ok, &data.to_string()),
        OutputFormat::Text => {
            let status = data["status"].as_str().unwrap_or("unknown");
            let reason = data["reason"].as_str().unwrap_or("unknown");
            let counts = &data["counts"];
            println!(
                "Refresh: {status} ({reason}). Counts: avoided={}, made={}, agent_packet={}, blocked={}, total={}.",
                counts["avoided"],
                counts["made"],
                counts["agent_packet"],
                counts["blocked"],
                counts["total"],
            );
            if let Some(candidate) = data["candidate"].as_str() {
                println!("  candidate: {candidate}");
            }
            if let Some(branch) = data["branch"].as_str() {
                println!("  branch: {branch}");
            }
            if let Some(paths) = data["untrusted_conflict_paths"].as_array()
                && !paths.is_empty()
            {
                let joined = paths
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                println!("  conflict_paths: {joined}");
            }
            if let Some(detail) = data["detail"].as_str() {
                println!("  detail: {detail}");
            }
        }
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup refresh REPO DATA_DIR TRUNK HEAD <near|waiting> <no-incident|incident-open> [--db PATH] [--checks PATH] [--json|--text] [--execute --account ID --repo-slug OWNER/REPO --pull N --branch refs/heads/NAME [--grant ID] [--actor NAME] [--initiator NAME] [--idempotency-key KEY]]"
    );
    ExitCode::from(EXIT_USAGE)
}
