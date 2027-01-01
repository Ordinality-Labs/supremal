//! Authenticated `/api/v1` write endpoints for mutating CLI commands.
//!
//! Every handler serializes SQLite mutations through the server's single
//! [`SqliteStore`] writer handle (`state.writer`).

use std::sync::MutexGuard;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use forge_connect::GhCliTransport;
use forge_connect::runner_report::{
    Authorization, CurlTransport, Destination, Host, Outcome, publish,
};
use forge_connect::stop::stop_all_automation;
use forge_core::account::AccountId;
use forge_core::action::ActorRole;
use forge_core::auth::{CredentialRef, CredentialStatus, Provider};
use forge_core::budget::{Cost, Credit, DAY_MS, Limits, Period, Scope as BudgetScope, Usage};
use forge_core::claim::Actor;
use forge_core::result_applicability::{
    Applicability, EvidenceField, ReusePolicy, RunEvidence, UnknownReason,
};
use forge_core::routing::TrustClass;
use forge_core::runner::{
    HashedBlobRef, JobResultSubmission, JobSpec, LogChunk, RunnerConstraints, RunnerRecord,
    RunnerStatus, resolve_job_policy,
};
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::budget::{BudgetStore, Job, JobRequest};
use forge_store::profile::{CachedRepository, Profile};
use forge_store::result_applicability::{
    SaveDeclarationError, declaration_json, parse_candidate, parse_declaration, parse_history,
    parse_result, verdict_name,
};
use forge_store::runner::{LeaseClaim, RunnerStoreError, wire};
use forge_store::{CachedMerge, RehearsalKey, RehearsalKind, SqliteStore, StoreError, sha256_hex};
use serde_json::{Value, json};

use super::State;
use super::http::{Fault, Result};
use crate::{claims, views};

fn lock_writer(state: &State) -> Result<MutexGuard<'_, SqliteStore>> {
    state
        .writer
        .lock()
        .map_err(|_| Fault::new(503, "store_unavailable", "the local store is unavailable"))
}

fn required_str<'a>(body: &'a Value, key: &str) -> Result<&'a str> {
    body.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Fault::bad_request(format!("missing or invalid string field '{key}'")))
}

fn optional_str<'a>(body: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        _ => Err(Fault::bad_request(format!("invalid string field '{key}'"))),
    }
}

fn optional_u64(body: &Value, key: &str) -> Result<Option<u64>> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| Fault::bad_request(format!("invalid u64 field '{key}'"))),
    }
}

fn required_i64(body: &Value, key: &str) -> Result<i64> {
    body.get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| Fault::bad_request(format!("missing or invalid integer field '{key}'")))
}

fn store_fault(error: StoreError) -> Fault {
    match error {
        StoreError::InvalidInput(message) => {
            Fault::new(400, "invalid_input", message).non_retryable()
        }
        other => Fault::new(503, "store_unavailable", other.to_string()),
    }
}

// ---------------------------------------------------------------------------
// POST /api/v1/auth
// ---------------------------------------------------------------------------

pub(super) fn auth(state: &State, body: Value) -> Result<(u16, Value)> {
    let command = required_str(&body, "command")?;
    let mut store = lock_writer(state)?;
    match command {
        "save" => {
            let row = parse_credential_ref(
                body.get("credential")
                    .ok_or_else(|| Fault::bad_request("missing credential object"))?,
            )?;
            store.save_credential_ref(&row).map_err(store_fault)?;
            Ok((
                200,
                views::envelope("auth save", true, json!({"id": row.id})),
            ))
        }
        "update-status" => {
            let row = parse_credential_ref(
                body.get("credential")
                    .ok_or_else(|| Fault::bad_request("missing credential object"))?,
            )?;
            store.update_credential_status(&row).map_err(store_fault)?;
            Ok((
                200,
                views::envelope("auth update-status", true, json!({"id": row.id})),
            ))
        }
        "delete" => {
            let id = required_str(&body, "id")?;
            store.delete_credential_ref(id).map_err(store_fault)?;
            Ok((
                200,
                views::envelope("auth delete", true, json!({"id": id, "deleted": true})),
            ))
        }
        _ => Err(Fault::bad_request("unsupported auth command")),
    }
}

fn parse_credential_ref(value: &Value) -> Result<CredentialRef> {
    let provider = Provider::parse(required_str(value, "provider")?)
        .ok_or_else(|| Fault::bad_request("invalid credential provider"))?;
    let status = CredentialStatus::parse(required_str(value, "status")?)
        .ok_or_else(|| Fault::bad_request("invalid credential status"))?;
    let expires_at_ms = match value.get("expires_at_ms") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_i64()
                .ok_or_else(|| Fault::bad_request("invalid expires_at_ms"))?,
        ),
    };
    Ok(CredentialRef {
        id: required_str(value, "id")?.to_owned(),
        provider,
        instance: required_str(value, "instance")?.to_owned(),
        provider_user_id: required_str(value, "provider_user_id")?.to_owned(),
        login: required_str(value, "login")?.to_owned(),
        scopes: required_str(value, "scopes")?.to_owned(),
        store_backend: required_str(value, "store_backend")?.to_owned(),
        status,
        expires_at_ms,
        created_at_ms: required_i64(value, "created_at_ms")?,
        updated_at_ms: required_i64(value, "updated_at_ms")?,
    })
}

// ---------------------------------------------------------------------------
// POST /api/v1/profile
// ---------------------------------------------------------------------------

pub(super) fn profile(state: &State, body: Value) -> Result<(u16, Value)> {
    let command = required_str(&body, "command")?;
    let mut store = lock_writer(state)?;
    match command {
        "connect" => {
            let account = AccountId::parse(required_str(&body, "account")?)
                .ok_or_else(|| Fault::bad_request("invalid account ID"))?;
            let gh_user = optional_str(&body, "gh_user")?;
            let profile = Profile::from_database(&state.db)
                .ok_or_else(|| Fault::bad_request("database is not a profile database"))?;
            let transport = GhCliTransport::new(profile, account.clone())
                .map_err(|err| Fault::new(400, "profile_error", err.to_string()))?;
            transport
                .connect_account(&mut store, gh_user)
                .map_err(|err| Fault::new(400, "profile_error", err.to_string()))?;
            Ok((
                200,
                views::envelope(
                    "profile connect",
                    true,
                    json!({ "account": account.to_string(), "active": true }),
                ),
            ))
        }
        "disconnect" => {
            let account = AccountId::parse(required_str(&body, "account")?)
                .ok_or_else(|| Fault::bad_request("invalid account ID"))?;
            let profile = Profile::from_database(&state.db)
                .ok_or_else(|| Fault::bad_request("database is not a profile database"))?;
            let transport = GhCliTransport::new(profile, account.clone())
                .map_err(|err| Fault::new(400, "profile_error", err.to_string()))?;
            transport
                .disconnect_account(&mut store)
                .map_err(|err| Fault::new(400, "profile_error", err.to_string()))?;
            Ok((
                200,
                views::envelope(
                    "profile disconnect",
                    true,
                    json!({ "account": account.to_string(), "active": false }),
                ),
            ))
        }
        "bind" => {
            let repository = required_str(&body, "repository")?;
            let account = AccountId::parse(required_str(&body, "account")?)
                .ok_or_else(|| Fault::bad_request("invalid account ID"))?;
            store
                .bind_repository(repository, &account)
                .map_err(store_fault)?;
            Ok((
                200,
                views::envelope(
                    "profile bind",
                    true,
                    json!({ "account": account.to_string(), "repository": repository }),
                ),
            ))
        }
        "cache" => {
            let account = AccountId::parse(required_str(&body, "account")?)
                .ok_or_else(|| Fault::bad_request("invalid account ID"))?;
            let repository = required_str(&body, "repository")?.to_ascii_lowercase();
            let payload = required_str(&body, "payload")?.to_owned();
            let row = CachedRepository {
                account,
                repository,
                payload,
            };
            store.cache_repository(&row).map_err(store_fault)?;
            let parsed_payload: Value = serde_json::from_str(&row.payload)
                .map_err(|_| Fault::bad_request("invalid cached payload JSON"))?;
            Ok((
                200,
                views::envelope(
                    "profile fetch",
                    true,
                    json!({
                        "account": row.account.to_string(),
                        "repository": row.repository,
                        "payload": parsed_payload,
                    }),
                ),
            ))
        }
        _ => Err(Fault::bad_request("unsupported profile command")),
    }
}

// ---------------------------------------------------------------------------
// POST /api/v1/rehearsal/cache
// ---------------------------------------------------------------------------

pub(super) fn rehearsal_cache(state: &State, body: Value) -> Result<(u16, Value)> {
    let entries = body
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| Fault::bad_request("missing entries array"))?;
    struct Entry {
        kind: RehearsalKind,
        left: String,
        right: String,
        attributes: String,
        result: CachedMerge,
    }
    let mut parsed = Vec::with_capacity(entries.len());
    for entry in entries {
        let kind = match required_str(entry, "kind")? {
            "trunk" => RehearsalKind::Trunk,
            "pair" => RehearsalKind::Pair,
            _ => return Err(Fault::bad_request("invalid rehearsal kind")),
        };
        let clean = entry
            .get("clean")
            .and_then(Value::as_bool)
            .ok_or_else(|| Fault::bad_request("missing clean boolean"))?;
        let tree_oid = optional_str(entry, "tree_oid")?.map(str::to_owned);
        let conflict_paths = entry
            .get("conflict_paths")
            .and_then(Value::as_array)
            .ok_or_else(|| Fault::bad_request("missing conflict_paths array"))?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Fault::bad_request("conflict_paths must be strings"))
            })
            .collect::<Result<Vec<_>>>()?;
        parsed.push(Entry {
            kind,
            left: required_str(entry, "left")?.to_owned(),
            right: required_str(entry, "right")?.to_owned(),
            attributes: required_str(entry, "attributes")?.to_owned(),
            result: CachedMerge {
                clean,
                tree_oid,
                conflict_paths,
                computed_at_ms: required_i64(entry, "computed_at_ms")?,
            },
        });
    }
    let count = parsed.len();
    let mut store = lock_writer(state)?;
    store
        .put_rehearsal_batch(parsed.iter().map(|entry| {
            (
                RehearsalKey {
                    kind: entry.kind,
                    left_commit: &entry.left,
                    right_commit: &entry.right,
                    attributes: &entry.attributes,
                },
                &entry.result,
            )
        }))
        .map_err(store_fault)?;
    Ok((
        200,
        views::envelope("rehearsal cache", true, json!({ "saved": count })),
    ))
}

// ---------------------------------------------------------------------------
// POST /api/v1/results
// ---------------------------------------------------------------------------

pub(super) fn results(state: &State, body: Value) -> Result<(u16, Value)> {
    let command = required_str(&body, "command")?;
    let store = lock_writer(state)?;
    match command {
        "explain" => {
            let result_val = body
                .get("result")
                .ok_or_else(|| Fault::bad_request("missing result"))?;
            let candidate_val = body
                .get("candidate")
                .ok_or_else(|| Fault::bad_request("missing candidate"))?;
            let result = parse_result(result_val).map_err(store_fault)?;
            let candidate = parse_candidate(candidate_val).map_err(store_fault)?;
            let applicability = store
                .explain_result(&result, &candidate)
                .map_err(store_fault)?;
            let (exit_code, data, message) =
                explain_outcome(applicability, verdict_name(result.verdict));
            Ok((
                200,
                views::envelope(
                    "result explain",
                    exit_code == 0,
                    json!({
                        "exit_code": exit_code,
                        "result": data,
                        "message": message,
                    }),
                ),
            ))
        }
        "declare-inputs" => {
            let decl_val = body
                .get("declaration")
                .ok_or_else(|| Fault::bad_request("missing declaration"))?;
            let history_val = body
                .get("history")
                .ok_or_else(|| Fault::bad_request("missing history"))?;
            let declaration = parse_declaration(decl_val).map_err(store_fault)?;
            let history = parse_history(history_val).map_err(store_fault)?;
            match store.save_check_input_declaration(&declaration, &history) {
                Ok(()) => Ok((
                    200,
                    views::envelope(
                        "result declare-inputs",
                        true,
                        declaration_json(&declaration),
                    ),
                )),
                Err(SaveDeclarationError::Store(error)) => Err(store_fault(error)),
                Err(SaveDeclarationError::Contradiction(example)) => {
                    let message = example.to_string();
                    let details = json!({
                        "error": message,
                        "contradiction": {
                            "first": run_json(&example.first),
                            "second": run_json(&example.second),
                        },
                    });
                    Err(Fault::new(409, "contradiction", message)
                        .non_retryable()
                        .with_details(details))
                }
            }
        }
        "reuse-policy" => {
            let check = required_str(&body, "check")?;
            let enabled = body
                .get("enabled")
                .and_then(Value::as_bool)
                .ok_or_else(|| Fault::bad_request("missing enabled boolean"))?;
            store
                .set_result_reuse_policy(check, ReusePolicy { enabled })
                .map_err(store_fault)?;
            Ok((
                200,
                views::envelope(
                    "result reuse-policy",
                    true,
                    json!({ "check_name": check, "enabled": enabled }),
                ),
            ))
        }
        _ => Err(Fault::bad_request("unsupported results command")),
    }
}

fn run_json(run: &RunEvidence) -> Value {
    json!({"id": run.id, "tree": run.tree, "verdict": verdict_name(run.verdict)})
}

fn field_json(field: &EvidenceField) -> Value {
    match field {
        EvidenceField::Binding(field) => json!({"binding": field.as_str()}),
        EvidenceField::Input(key) => {
            json!({"input": {"kind": key.kind.as_str(), "name": key.name}})
        }
    }
}

fn explain_outcome(applicability: Applicability, verdict: &str) -> (u8, Value, String) {
    let (exit, status, reused, reasons) = match &applicability {
        Applicability::Applies {
            reused_across_trees,
        } => (0u8, "applies", *reused_across_trees, Vec::new()),
        Applicability::Stale { reasons } => (
            1u8,
            "stale",
            false,
            reasons
                .iter()
                .map(|reason| {
                    json!({
                        "reason": "changed",
                        "field": field_json(&reason.field),
                        "recorded": reason.recorded,
                        "candidate": reason.candidate,
                    })
                })
                .collect(),
        ),
        Applicability::CannotTell { reasons } => (
            2u8,
            "cannot-tell",
            false,
            reasons
                .iter()
                .map(|reason| match reason {
                    UnknownReason::Missing {
                        field,
                        recorded,
                        candidate,
                    } => json!({
                        "reason": "missing",
                        "field": field_json(field),
                        "recorded_missing": recorded,
                        "candidate_missing": candidate,
                    }),
                    UnknownReason::UntrustedReporter => json!({"reason": "untrusted-reporter"}),
                    UnknownReason::NoVerdict => json!({"reason": "no-verdict"}),
                    UnknownReason::MissingResultId => json!({"reason": "missing-result-id"}),
                })
                .collect(),
        ),
    };
    let message = applicability.explain();
    (
        exit,
        json!({
            "status": status,
            "verdict": verdict,
            "reused_across_trees": reused,
            "reasons": reasons,
            "explanation": message,
        }),
        message,
    )
}

// ---------------------------------------------------------------------------
// POST /api/v1/runner
// ---------------------------------------------------------------------------

pub(super) fn runner(state: &State, body: Value) -> Result<(u16, Value)> {
    let command = required_str(&body, "command")?;
    let mut store = lock_writer(state)?;
    let now = u64::try_from(claims::now_ms()).unwrap_or(0);
    let runner_fault = |err: RunnerStoreError| match err {
        RunnerStoreError::Store(e) => store_fault(e),
        other => Fault::new(409, "runner_error", other.to_string()).non_retryable(),
    };
    let data = match command {
        "register" => {
            let id = required_str(&body, "id")?;
            let trust_class = wire::parse_trust(required_str(&body, "trust")?)
                .ok_or_else(|| Fault::bad_request("invalid runner trust class"))?;
            let platform = required_str(&body, "platform")?;
            let arch = required_str(&body, "arch")?;
            let tools = body
                .get("tools")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|v| {
                            v.as_str()
                                .map(str::to_owned)
                                .ok_or_else(|| Fault::bad_request("tools must be strings"))
                        })
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default();
            let runner = RunnerRecord {
                id: id.into(),
                status: RunnerStatus::Pending,
                trust_class,
                capabilities: RunnerConstraints {
                    platform: platform.into(),
                    arch: arch.into(),
                    tools,
                },
            };
            wire::runner(&store.register_runner(runner).map_err(runner_fault)?)
        }
        "approve" => wire::runner(
            &store
                .approve_runner(required_str(&body, "id")?)
                .map_err(runner_fault)?,
        ),
        "drain" => wire::runner(
            &store
                .drain_runner(required_str(&body, "id")?)
                .map_err(runner_fault)?,
        ),
        "revoke" => wire::runner(
            &store
                .revoke_runner(required_str(&body, "id")?)
                .map_err(runner_fault)?,
        ),
        "list" => Value::Array(
            store
                .list_runners()
                .map_err(runner_fault)?
                .iter()
                .map(wire::runner)
                .collect(),
        ),
        "enqueue" => {
            let trunk_input = body
                .get("trunk")
                .ok_or_else(|| Fault::bad_request("missing trunk job specification"))?;
            let invalid = || Fault::bad_request("invalid trunk job specification");
            let field = |name| {
                trunk_input
                    .get(name)
                    .and_then(Value::as_str)
                    .map(String::from)
                    .ok_or_else(invalid)
            };
            let flag = |name| match trunk_input.get(name) {
                Some(value) => value.as_bool().ok_or_else(invalid),
                None => Ok(false),
            };
            let trunk = wire::parse_policy(trunk_input.get("policy").ok_or_else(invalid)?)
                .ok_or_else(invalid)?;
            let change = match body.get("change") {
                None | Some(Value::Null) => Default::default(),
                Some(value) => wire::parse_change(value)
                    .ok_or_else(|| Fault::bad_request("invalid change overrides"))?,
            };
            let spec = JobSpec {
                id: field("id")?,
                repository: field("repository")?,
                policy: resolve_job_policy(&trunk, &change, flag("is_fork")?),
                publishes: flag("publishes")?,
                protected_approved: flag("protected_approved")?,
            };
            wire::job(&store.enqueue_runner_job(spec).map_err(runner_fault)?)
        }
        "lease" => {
            let runner_id = required_str(&body, "runner")?;
            let duration_ms = optional_u64(&body, "duration_ms")?
                .filter(|&d| d > 0)
                .ok_or_else(|| Fault::bad_request("duration_ms must be positive"))?;
            let job = store
                .lease_runner_job(runner_id, now, duration_ms)
                .map_err(runner_fault)?;
            job.as_ref().map_or(Value::Null, wire::job)
        }
        "renew" => {
            let claim = parse_lease_claim(&body)?;
            let duration_ms = optional_u64(&body, "duration_ms")?
                .filter(|&d| d > 0)
                .ok_or_else(|| Fault::bad_request("duration_ms must be positive"))?;
            wire::lease(
                &store
                    .renew_runner_lease(claim, now, duration_ms)
                    .map_err(runner_fault)?,
            )
        }
        "log" => {
            let claim = parse_lease_claim(&body)?;
            let stream = wire::parse_stream(required_str(&body, "stream")?)
                .ok_or_else(|| Fault::bad_request("invalid log stream"))?;
            let text = required_str(&body, "text")?;
            store
                .append_runner_log(
                    claim,
                    now,
                    &LogChunk {
                        stream,
                        text: text.into(),
                    },
                )
                .map_err(runner_fault)?;
            json!({"logged": true})
        }
        "result" => {
            let claim = parse_lease_claim(&body)?;
            let outcome = wire::parse_outcome(required_str(&body, "outcome")?)
                .ok_or_else(|| Fault::bad_request("invalid runner outcome"))?;
            let mut artifacts = Vec::new();
            if let Some(items) = body.get("artifacts").and_then(Value::as_array)
                && !items.is_empty()
            {
                let blobs = store.runner_blobs(claim, now).map_err(runner_fault)?;
                for item in items {
                    let name = required_str(item, "name")?;
                    let bytes_b64 = required_str(item, "content_base64")?;
                    let bytes = BASE64
                        .decode(bytes_b64)
                        .map_err(|_| Fault::bad_request("invalid base64 artifact content"))?;
                    let reference = HashedBlobRef {
                        name: name.into(),
                        sha256: sha256_hex(&bytes),
                        size_bytes: bytes.len() as u64,
                    };
                    blobs
                        .write_artifact(&reference, &bytes)
                        .map_err(runner_fault)?;
                    artifacts.push(reference);
                }
            }
            wire::job(
                &store
                    .submit_runner_result(claim, now, JobResultSubmission { outcome, artifacts })
                    .map_err(runner_fault)?,
            )
        }
        "status" => {
            store.expire_runner_leases(now).map_err(runner_fault)?;
            match optional_str(&body, "job")? {
                None => Value::Array(
                    store
                        .list_runner_jobs()
                        .map_err(runner_fault)?
                        .iter()
                        .map(wire::job)
                        .collect(),
                ),
                Some(id) => store
                    .get_runner_job(id)
                    .map_err(runner_fault)?
                    .as_ref()
                    .map_or(Value::Null, wire::job),
            }
        }
        _ => return Err(Fault::bad_request("unsupported runner command")),
    };
    Ok((200, views::envelope("runner", true, data)))
}

fn parse_lease_claim(body: &Value) -> Result<LeaseClaim<'_>> {
    let runner_id = required_str(body, "runner")?;
    let job_id = required_str(body, "job")?;
    let fence = body
        .get("fence")
        .and_then(Value::as_u64)
        .filter(|&f| f > 0)
        .ok_or_else(|| Fault::bad_request("fence must be a positive integer"))?;
    Ok(LeaseClaim {
        runner_id,
        job_id,
        fence,
    })
}

// ---------------------------------------------------------------------------
// POST /api/v1/runner/report
// ---------------------------------------------------------------------------

pub(super) fn runner_report(state: &State, body: Value) -> Result<(u16, Value)> {
    let host = match required_str(&body, "host")? {
        "github" => Host::GitHub,
        "gitlab" => Host::GitLab,
        "forgejo" | "gitea" => Host::Forgejo,
        _ => return Err(Fault::bad_request("unknown runner result host")),
    };
    let trust_class = match required_str(&body, "trust_class")? {
        "untrusted" => TrustClass::Untrusted,
        "trusted" => TrustClass::Trusted,
        "protected" => TrustClass::Protected,
        _ => return Err(Fault::bad_request("unknown runner trust class")),
    };
    let conclusion = match required_str(&body, "conclusion")? {
        "success" => Conclusion::Success,
        "failure" => Conclusion::Failure,
        "cancelled" => Conclusion::Cancelled,
        _ => return Err(Fault::bad_request("unknown runner result conclusion")),
    };
    let attempt = body
        .get("attempt")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| Fault::bad_request("invalid runner attempt"))?;
    let destination = Destination::new(
        host,
        required_str(&body, "origin")?,
        required_str(&body, "repository")?,
    )
    .map_err(|err| Fault::bad_request(err.to_string()))?;
    let destination = match optional_str(&body, "source_ref")? {
        Some(source_ref) => destination
            .with_source_ref(source_ref)
            .map_err(|err| Fault::bad_request(err.to_string()))?,
        None => destination,
    };
    let report = RunnerReport::new(
        RunnerResult {
            tested: Revision {
                commit: required_str(&body, "tested_commit")?,
                tree: required_str(&body, "tested_tree")?,
            },
            check: required_str(&body, "check")?,
            attempt,
            conclusion,
            log_url: required_str(&body, "log_url")?,
        },
        Revision {
            commit: required_str(&body, "current_commit")?,
            tree: required_str(&body, "current_tree")?,
        },
        trust_class,
    )
    .map_err(|err| Fault::bad_request(err.to_string()))?;
    let token = optional_str(&body, "token")?.unwrap_or_default();
    let auth = match host {
        Host::GitHub => Authorization::GitHubApp {
            installation_id: optional_u64(&body, "installation_id")?.unwrap_or_default(),
            jwt: token,
        },
        Host::GitLab => Authorization::GitLabToken(token),
        Host::Forgejo => Authorization::ForgejoToken(token),
    };
    let mut store = lock_writer(state)?;
    let outcome = publish(&mut store, &mut CurlTransport, &destination, auth, &report)
        .map_err(|err| Fault::new(502, "publish_failed", err.to_string()).non_retryable())?;
    let status = match outcome {
        Outcome::Delivered => "delivered",
        Outcome::AlreadyDelivered => "already_delivered",
        Outcome::Superseded => "superseded",
    };
    Ok((
        200,
        views::envelope("runner", true, json!({ "outcome": status })),
    ))
}

// ---------------------------------------------------------------------------
// POST /api/v1/budget
// ---------------------------------------------------------------------------

pub(super) fn budget(state: &State, body: Value) -> Result<(u16, Value)> {
    let command = required_str(&body, "command")?;
    let _writer_guard = lock_writer(state)?;
    let mut store = BudgetStore::open(&state.db).map_err(store_fault)?;
    let now_fn = || Ok::<i64, StoreError>(claims::now_ms());
    let data = match command {
        "set" => {
            let period = match optional_str(&body, "period")? {
                None | Some("all_time") => Period::AllTime,
                Some("daily") => Period::Daily,
                Some("day") => Period::Day(required_i64(&body, "utc_day_since_epoch")?),
                _ => return Err(Fault::bad_request("invalid budget period")),
            };
            let scope = BudgetScope {
                period,
                repository: optional_str(&body, "repository")?,
                provider: optional_str(&body, "provider")?,
                agent: optional_str(&body, "agent")?,
            };
            let limits = Limits {
                money: optional_u64(&body, "money")?,
                minutes: optional_u64(&body, "minutes")?,
            };
            json!({ "id": store.set_budget(scope, limits).map_err(store_fault)? })
        }
        "list" => {
            let day = match body.get("utc_day_since_epoch") {
                None | Some(Value::Null) => claims::now_ms() / DAY_MS,
                Some(v) => v
                    .as_i64()
                    .ok_or_else(|| Fault::bad_request("invalid utc_day_since_epoch"))?,
            };
            let budgets: Vec<_> = store
                .list(day)
                .map_err(store_fault)?
                .into_iter()
                .map(|record| {
                    let budget = record.budget;
                    let (period, utc_day) = match budget.period {
                        Period::AllTime => ("all_time", None),
                        Period::Daily => ("daily", Some(day)),
                        Period::Day(d) => ("day", Some(d)),
                    };
                    json!({
                        "id": budget.id,
                        "period": period,
                        "utc_day_since_epoch": utc_day,
                        "repository": budget.repository.as_deref().map(views::redact_secrets),
                        "provider": budget.provider.as_deref().map(views::redact_secrets),
                        "agent": budget.agent.as_deref().map(views::redact_secrets),
                        "limits": { "usd_micros": budget.limits.money, "minutes": budget.limits.minutes },
                        "spent": usage_json(record.spent),
                        "reserved": usage_json(record.reserved),
                    })
                })
                .collect();
            json!({ "budgets": budgets })
        }
        "credit" => {
            let provider = required_str(&body, "provider")?;
            let account = required_str(&body, "account")?;
            if let Some(credit_obj) = body.get("credit").filter(|v| !v.is_null()) {
                let credit = Credit {
                    balance: optional_u64(credit_obj, "balance")?
                        .ok_or_else(|| Fault::bad_request("missing credit balance"))?,
                    expires_at_ms: required_i64(credit_obj, "expires_at_ms")?,
                };
                let billed_jobs = body
                    .get("billed_jobs")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .map(|v| {
                                v.as_str().ok_or_else(|| {
                                    Fault::bad_request("billed_jobs must be strings")
                                })
                            })
                            .collect::<Result<Vec<_>>>()
                    })
                    .transpose()?
                    .unwrap_or_default();
                store
                    .set_credit(provider, account, credit, &billed_jobs)
                    .map_err(store_fault)?;
            }
            let now = claims::now_ms();
            json!({ "credit": store.credit(provider, account).map_err(store_fault)?.map(|credit| json!({
                "balance_usd_micros": credit.balance,
                "expires_at_ms": credit.expires_at_ms,
                "expired": credit.expires_at_ms <= now,
            })) })
        }
        "reserve" => {
            let req = JobRequest {
                id: required_str(&body, "id")?,
                repository: required_str(&body, "repository")?,
                provider: required_str(&body, "provider")?,
                account: required_str(&body, "account")?,
                agent: required_str(&body, "agent")?,
                list_money: optional_u64(&body, "money")?,
                minutes: optional_u64(&body, "minutes")?,
                quota_minutes: optional_u64(&body, "quota_minutes")?,
            };
            job_json(store.reserve(req, now_fn).map_err(store_fault)?)
        }
        "status" => {
            let id = required_str(&body, "id")?;
            let job = store.status(id).map_err(store_fault)?.ok_or_else(|| {
                Fault::new(400, "invalid_input", "unknown job ID").non_retryable()
            })?;
            job_json(job)
        }
        "approve" => {
            let id = required_str(&body, "id")?;
            let limits = Limits {
                money: optional_u64(&body, "money")?,
                minutes: optional_u64(&body, "minutes")?,
            };
            job_json(store.approve(id, limits, now_fn).map_err(store_fault)?)
        }
        "deny" => job_json(
            store
                .deny(required_str(&body, "id")?)
                .map_err(store_fault)?,
        ),
        "cancel" => job_json(
            store
                .cancel(required_str(&body, "id")?)
                .map_err(store_fault)?,
        ),
        "settle" => {
            let id = required_str(&body, "id")?;
            let cost = Cost {
                money: optional_u64(&body, "money")?
                    .ok_or_else(|| Fault::bad_request("missing money"))?,
                minutes: optional_u64(&body, "minutes")?
                    .ok_or_else(|| Fault::bad_request("missing minutes"))?,
            };
            let net = optional_u64(&body, "net_money")?
                .ok_or_else(|| Fault::bad_request("missing net_money"))?;
            job_json(store.settle(id, cost, net).map_err(store_fault)?)
        }
        _ => return Err(Fault::bad_request("unsupported budget command")),
    };
    Ok((
        200,
        views::envelope(&format!("budget {command}"), true, data),
    ))
}

fn usage_json(usage: Usage) -> Value {
    json!({ "usd_micros": usage.money.to_string(), "minutes": usage.minutes.to_string() })
}

fn job_json(job: Job) -> Value {
    json!({
        "id": views::redact_secrets(&job.id),
        "utc_day_since_epoch": job.day,
        "repository": views::redact_secrets(&job.repository),
        "provider": views::redact_secrets(&job.provider),
        "agent": views::redact_secrets(&job.agent),
        "account": views::redact_secrets(&job.account),
        "state": job.state.as_str(),
        "reason": job.reason,
        "estimate": {
            "list_usd_micros": job.estimate.list_money,
            "net_usd_micros": job.estimate.net_money,
            "minutes": job.estimate.minutes,
            "credit_expires_at_ms": job.credit_expires_at_ms,
        },
        "authorization": job.authorization.map(|cost| json!({ "list_usd_micros": cost.money, "minutes": cost.minutes })),
        "actual": job.actual.map(|cost| json!({
            "list_usd_micros": cost.money, "net_usd_micros": job.actual_net_money, "minutes": cost.minutes
        })),
        "actual_minus_estimate": job.comparison().map(|comparison| json!({
            "list_usd_micros": comparison.list_money,
            "net_usd_micros": comparison.net_money,
            "minutes": comparison.minutes,
        })),
    })
}

// ---------------------------------------------------------------------------
// POST /api/v1/claims
// ---------------------------------------------------------------------------

pub(super) fn submit_claim(state: &State, body: Value) -> Result<(u16, Value)> {
    let command = required_str(&body, "command")?;
    let actor_obj = body
        .get("actor")
        .ok_or_else(|| Fault::bad_request("missing actor"))?;
    let actor_name = required_str(actor_obj, "name")?;
    let actor_role = match required_str(actor_obj, "role")? {
        "human" => ActorRole::Human,
        "agent" => ActorRole::Agent,
        "repository_text" => ActorRole::RepositoryText,
        _ => return Err(Fault::bad_request("invalid actor role")),
    };
    let args = body
        .get("args")
        .ok_or_else(|| Fault::bad_request("missing args"))?;
    let _writer_guard = lock_writer(state)?;
    let mut store = SqliteStore::open_claims(&state.db).map_err(Fault::store)?;
    match claims::dispatch(
        &mut store,
        Actor {
            name: actor_name,
            role: actor_role,
        },
        command,
        args,
        claims::now_ms,
    ) {
        Ok(data) => Ok((200, views::envelope(command, true, data))),
        Err(error) => {
            let (status, code) = match &error {
                claims::RequestError::Usage => (400, "invalid_arguments"),
                claims::RequestError::Store => (503, "store_unavailable"),
                claims::RequestError::Claim(forge_store::claim::ClaimError::Store(_)) => {
                    (503, "store_unavailable")
                }
                claims::RequestError::Claim(_) => (409, "claim_refused"),
            };
            Err(Fault::new(status, code, code)
                .non_retryable()
                .with_details(error.data()))
        }
    }
}

// ---------------------------------------------------------------------------
// POST /api/v1/stop & POST /api/v1/resume
// ---------------------------------------------------------------------------

pub(super) fn stop(state: &State, body: Value) -> Result<(u16, Value)> {
    let now_ms = body
        .get("now_ms")
        .and_then(Value::as_i64)
        .unwrap_or_else(claims::now_ms);
    let reason = optional_str(&body, "reason")?.unwrap_or("stopped by local operator");
    let _writer_guard = lock_writer(state)?;
    let report = stop_all_automation(&state.db, now_ms, reason).map_err(store_fault)?;
    let actions: Vec<_> = report
        .actions
        .iter()
        .map(|action| {
            json!({
                "id": views::redact_secrets(&action.id),
                "outcome": action.outcome.as_str(),
            })
        })
        .collect();
    let paused_queues: Vec<_> = report
        .paused_queues
        .iter()
        .map(|pause| {
            json!({
                "repository": views::redact_secrets(&pause.repository),
                "host_paused_at": pause.host_paused_at,
                "offer_resume": pause.host_paused_at.is_some(),
                "status": if pause.host_paused_at.is_some() { "pause_recorded" } else { "unknown" },
            })
        })
        .collect();
    let warnings: Vec<_> = report
        .warnings
        .iter()
        .map(|warning| views::redact_secrets(warning))
        .collect();
    Ok((
        200,
        views::envelope(
            "stop",
            true,
            json!({
                "stopped": true,
                "revoked_grants": report.revocations.as_ref().map(|summary| summary.revoked_grants),
                "revoked_claims": report.revocations.as_ref().map(|summary| summary.revoked_claims),
                "actions": actions,
                "paused_queues": paused_queues,
                "warnings": warnings,
            }),
        ),
    ))
}

pub(super) fn resume(state: &State, body: Value) -> Result<(u16, Value)> {
    let role = match optional_str(&body, "role")? {
        None | Some("human") => ActorRole::Human,
        Some("agent") => ActorRole::Agent,
        Some("repository_text") => ActorRole::RepositoryText,
        _ => return Err(Fault::bad_request("invalid actor role")),
    };
    let mut store = lock_writer(state)?;
    store.resume_automation(role).map_err(store_fault)?;
    Ok((
        200,
        views::envelope("resume", true, json!({ "resumed": true })),
    ))
}
