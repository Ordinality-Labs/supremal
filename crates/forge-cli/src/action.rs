use std::path::PathBuf;
use std::process::ExitCode;

use forge_connect::TransportError;
use forge_connect::action::{
    ActionConditions, ActionPipeline, ActionRequest, ActionTransport, Dispatch,
    GhCliActionTransport, action_request_from_record, preview_digest,
};
use forge_connect::github::GhCliTransport;
use forge_core::account::AccountId;
use forge_core::action::{
    ActionActors, ActionKind, ActionPreview, ActionTarget, ActorRole, HumanApproval,
};
use forge_store::profile::Profile;
use forge_store::{ActionRecord, SqliteStore};
use serde_json::{Value, json};

use crate::{
    DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json,
    redact_secrets,
};

struct PreviewOnlyTransport;

impl ActionTransport for PreviewOnlyTransport {
    fn read_revision(&self, _: &str, _: &str) -> Result<String, TransportError> {
        Err(TransportError::Failed(
            "transport is not available during preview or approval".to_owned(),
        ))
    }

    fn read_effect_applied(&self, _: &ActionPreview) -> Result<bool, TransportError> {
        Err(TransportError::Failed(
            "transport is not available during preview or approval".to_owned(),
        ))
    }

    fn send(&self, _: &ActionPreview, _: Dispatch<'_>) -> Result<String, TransportError> {
        Err(TransportError::Failed(
            "transport is not available during preview or approval".to_owned(),
        ))
    }
}

struct LocalRevisionTransport {
    current_revision: String,
}

impl ActionTransport for LocalRevisionTransport {
    fn read_revision(&self, _: &str, _: &str) -> Result<String, TransportError> {
        Ok(self.current_revision.clone())
    }

    fn read_effect_applied(&self, _: &ActionPreview) -> Result<bool, TransportError> {
        Ok(false)
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        dispatch.start(|| Ok(format!("executed: {}", preview.effect)))
    }
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let Some((subcommand, rest)) = args.split_first() else {
        return usage();
    };
    match subcommand.as_str() {
        "preview" => run_preview(rest),
        "approve" => run_approve(rest),
        "send" => run_send(rest),
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage:\n  \
         sup action preview --id ID --kind KIND --repository OWNER/REPO --subject SUBJECT --expected-revision REV --effect TEXT --account ACCOUNT [--idempotency-key KEY] [--cost TEXT] [--initiator NAME] [--agent NAME] [--executor NAME] [--grant-id ID] [--now-ms MS] [--store PATH] [--json]\n  \
         sup action approve --id ID [--approver NAME --expires-at-ms MS | --approver NAME --ttl-ms MS] [--role ROLE] [--approved-at-ms MS] [--preview-digest HEX] [--now-ms MS] [--store PATH] [--json]\n  \
         sup action send --id ID (--current-revision REV | --profile NAME) [--now-ms MS] [--store PATH] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}

fn default_now_ms() -> i64 {
    forge_server::claims::now_ms()
}

fn resolve_store_path(explicit: Option<PathBuf>) -> PathBuf {
    explicit
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH))
}

fn next_non_empty<'a>(args: &mut std::slice::Iter<'a, String>) -> Option<&'a str> {
    args.next()
        .map(String::as_str)
        .filter(|value| !value.trim().is_empty())
}

fn parse_i64<'a>(args: &mut std::slice::Iter<'a, String>) -> Option<i64> {
    args.next()?.parse::<i64>().ok()
}

fn action_json(record: &ActionRecord, request: Option<&ActionRequest>) -> Value {
    let digest = request.map(|req| preview_digest(&req.preview));
    json!({
        "id": record.id,
        "idempotency_key": record.idempotency_key,
        "class": record.action_class,
        "kind": request.map(|req| req.preview.action_kind.as_str()),
        "state": record.state,
        "actor": redact_secrets(&record.actor),
        "account": redact_secrets(&record.account),
        "grant_id": record.grant_id.as_deref().map(redact_secrets),
        "repository": request.map(|req| redact_secrets(&req.preview.target.repository)),
        "subject": request.map(|req| redact_secrets(&req.preview.target.subject)),
        "expected_revision": request.map(|req| redact_secrets(&req.preview.expected_revision)),
        "effect": request.map(|req| redact_secrets(&req.preview.effect)),
        "cost": request.map(|req| redact_secrets(&req.preview.cost)),
        "preview_digest": digest,
        "outcome": record.outcome.as_deref().map(redact_secrets),
        "approval": record.approval_approver.as_ref().map(|approver| json!({
            "approver": redact_secrets(approver),
            "role": record.approval_role,
            "approved_at_ms": record.approved_at_ms,
            "expires_at_ms": record.approval_expires_at_ms,
            "preview_digest": record.approval_preview_digest,
        })),
        "created_at_ms": record.created_at_ms,
        "updated_at_ms": record.updated_at_ms,
    })
}

fn print_human(record: &ActionRecord, request: Option<&ActionRequest>) {
    println!("Action: {} ({})", record.id, record.action_class);
    println!("State: {}", record.state);
    if let Some(req) = request {
        println!("Kind: {}", req.preview.action_kind.as_str());
        println!(
            "Target: {} {}",
            redact_secrets(&req.preview.target.repository),
            redact_secrets(&req.preview.target.subject)
        );
        println!(
            "Expected revision: {}",
            redact_secrets(&req.preview.expected_revision)
        );
        println!("Effect: {}", redact_secrets(&req.preview.effect));
        println!("Cost: {}", redact_secrets(&req.preview.cost));
        println!("Preview digest: {}", preview_digest(&req.preview));
    }
    if let Some(approver) = &record.approval_approver {
        println!(
            "Approval: {} ({}) expires_at_ms={}",
            redact_secrets(approver),
            record.approval_role.as_deref().unwrap_or("unknown"),
            record.approval_expires_at_ms.unwrap_or_default()
        );
    }
    if let Some(outcome) = &record.outcome {
        println!("Outcome: {}", redact_secrets(outcome));
    }
}

fn emit_result(
    command: &str,
    json: bool,
    exit: u8,
    record: Option<(&ActionRecord, Option<&ActionRequest>)>,
    error: Option<&str>,
) -> ExitCode {
    let ok = exit == EXIT_OK;
    if json {
        let data = match (record, error) {
            (Some((record, request)), _) => action_json(record, request),
            (None, Some(message)) => json!({"error": redact_secrets(message)}),
            (None, None) => json!({}),
        };
        emit_json(command, ok, &data.to_string());
    } else if let Some((record, request)) = record {
        print_human(record, request);
    } else if let Some(message) = error {
        eprintln!("{command}: {}", redact_secrets(message));
    }
    ExitCode::from(exit)
}

fn run_preview(args: &[String]) -> ExitCode {
    let mut store_path = None;
    let mut id = None;
    let mut idempotency_key = None;
    let mut kind = None;
    let mut repository = None;
    let mut subject = None;
    let mut expected_revision = None;
    let mut effect = None;
    let mut cost = None;
    let mut account = None;
    let mut initiator = None;
    let mut agent = None;
    let mut executor = None;
    let mut grant_id = None;
    let mut now_ms = None;
    let mut json = false;

    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--json" if !json => json = true,
            "--store" if store_path.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                store_path = Some(PathBuf::from(val));
            }
            "--id" if id.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                id = Some(val.to_owned());
            }
            "--idempotency-key" if idempotency_key.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                idempotency_key = Some(val.to_owned());
            }
            "--kind" if kind.is_none() => {
                let Some(val) = next_non_empty(&mut iter).and_then(ActionKind::parse) else {
                    return usage();
                };
                kind = Some(val);
            }
            "--repository" if repository.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                repository = Some(val.to_owned());
            }
            "--subject" if subject.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                subject = Some(val.to_owned());
            }
            "--expected-revision" if expected_revision.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                expected_revision = Some(val.to_owned());
            }
            "--effect" if effect.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                effect = Some(val.to_owned());
            }
            "--cost" if cost.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                cost = Some(val.to_owned());
            }
            "--account" if account.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                account = Some(val.to_owned());
            }
            "--initiator" if initiator.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                initiator = Some(val.to_owned());
            }
            "--agent" if agent.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                agent = Some(val.to_owned());
            }
            "--executor" if executor.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                executor = Some(val.to_owned());
            }
            "--grant-id" if grant_id.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                grant_id = Some(val.to_owned());
            }
            "--now-ms" if now_ms.is_none() => {
                let Some(val) = parse_i64(&mut iter) else {
                    return usage();
                };
                now_ms = Some(val);
            }
            _ => return usage(),
        }
    }

    let (
        Some(id),
        Some(kind),
        Some(repository),
        Some(subject),
        Some(expected_revision),
        Some(effect),
        Some(account),
    ) = (
        id,
        kind,
        repository,
        subject,
        expected_revision,
        effect,
        account,
    )
    else {
        return usage();
    };

    let key = idempotency_key.unwrap_or_else(|| id.clone());
    let now = now_ms.unwrap_or_else(default_now_ms);
    let request = ActionRequest {
        id,
        preview: ActionPreview {
            account: account.clone(),
            target: ActionTarget {
                repository,
                subject,
            },
            expected_revision,
            effect,
            cost: cost.unwrap_or_else(|| "no monetary cost".to_owned()),
            action_class: kind.class(),
            action_kind: kind,
            idempotency_key: key,
        },
        actors: ActionActors {
            initiator: initiator.unwrap_or_else(|| "operator".to_owned()),
            agent,
            executor: executor.unwrap_or_else(|| "sup action".to_owned()),
            account,
        },
        grant_id,
        approval: None,
    };

    let path = resolve_store_path(store_path);
    let mut store = match SqliteStore::open(&path) {
        Ok(store) => store,
        Err(error) => {
            return emit_result(
                "action preview",
                json,
                EXIT_UNREADABLE,
                None,
                Some(&error.to_string()),
            );
        }
    };

    match ActionPipeline::new(&mut store, &PreviewOnlyTransport).preview(&request, |_| {
        Ok(ActionConditions {
            now_ms: now,
            permission_allowed: true,
            policy_allowed: true,
        })
    }) {
        Ok(record) => emit_result(
            "action preview",
            json,
            EXIT_OK,
            Some((&record, Some(&request))),
            None,
        ),
        Err(error) => emit_result(
            "action preview",
            json,
            EXIT_FAILED,
            None,
            Some(&error.to_string()),
        ),
    }
}

fn run_approve(args: &[String]) -> ExitCode {
    let mut store_path = None;
    let mut id = None;
    let mut approver = None;
    let mut role = None;
    let mut approved_at_ms = None;
    let mut expires_at_ms = None;
    let mut ttl_ms = None;
    let mut expected_digest = None;
    let mut now_ms = None;
    let mut json = false;

    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--json" if !json => json = true,
            "--store" if store_path.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                store_path = Some(PathBuf::from(val));
            }
            "--id" if id.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                id = Some(val.to_owned());
            }
            "--approver" if approver.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                approver = Some(val.to_owned());
            }
            "--role" if role.is_none() => {
                let Some(val) = next_non_empty(&mut iter).and_then(ActorRole::parse) else {
                    return usage();
                };
                role = Some(val);
            }
            "--approved-at-ms" if approved_at_ms.is_none() => {
                let Some(val) = parse_i64(&mut iter) else {
                    return usage();
                };
                approved_at_ms = Some(val);
            }
            "--expires-at-ms" if expires_at_ms.is_none() && ttl_ms.is_none() => {
                let Some(val) = parse_i64(&mut iter) else {
                    return usage();
                };
                expires_at_ms = Some(val);
            }
            "--ttl-ms" if ttl_ms.is_none() && expires_at_ms.is_none() => {
                let Some(val) = parse_i64(&mut iter) else {
                    return usage();
                };
                ttl_ms = Some(val);
            }
            "--preview-digest" if expected_digest.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                expected_digest = Some(val.to_owned());
            }
            "--now-ms" if now_ms.is_none() => {
                let Some(val) = parse_i64(&mut iter) else {
                    return usage();
                };
                now_ms = Some(val);
            }
            _ => return usage(),
        }
    }

    let Some(id) = id else {
        return usage();
    };
    let now = now_ms.unwrap_or_else(default_now_ms);
    let computed_expiry = expires_at_ms.or_else(|| ttl_ms.map(|ttl| now.saturating_add(ttl)));
    if approver.is_some() && computed_expiry.is_none() {
        return usage();
    }

    let path = resolve_store_path(store_path);
    let mut store = match SqliteStore::open(&path) {
        Ok(store) => store,
        Err(error) => {
            return emit_result(
                "action approve",
                json,
                EXIT_UNREADABLE,
                None,
                Some(&error.to_string()),
            );
        }
    };

    let existing = match store.get_action(&id) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return emit_result(
                "action approve",
                json,
                EXIT_FAILED,
                None,
                Some("unknown action id"),
            );
        }
        Err(error) => {
            return emit_result(
                "action approve",
                json,
                EXIT_UNREADABLE,
                None,
                Some(&error.to_string()),
            );
        }
    };

    let request = match action_request_from_record(&existing) {
        Ok(request) => request,
        Err(error) => {
            return emit_result(
                "action approve",
                json,
                EXIT_FAILED,
                None,
                Some(&error.to_string()),
            );
        }
    };

    let approval = approver.map(|approver| {
        let mut approved_preview = request.preview.clone();
        if let Some(digest) = &expected_digest
            && *digest != preview_digest(&request.preview)
        {
            approved_preview.effect = format!("{}-digest-mismatch", approved_preview.effect);
        }
        HumanApproval {
            approver,
            approver_role: role.unwrap_or(ActorRole::Human),
            approved_at_ms: approved_at_ms.unwrap_or(now),
            expires_at_ms: computed_expiry.expect("checked above"),
            preview: approved_preview,
        }
    });

    match ActionPipeline::new(&mut store, &PreviewOnlyTransport).approve(
        &request,
        approval.as_ref(),
        |_| {
            Ok(ActionConditions {
                now_ms: now,
                permission_allowed: true,
                policy_allowed: true,
            })
        },
    ) {
        Ok(record) => {
            let exit = if record.state == "approved" {
                EXIT_OK
            } else {
                EXIT_FAILED
            };
            emit_result(
                "action approve",
                json,
                exit,
                Some((&record, Some(&request))),
                None,
            )
        }
        Err(error) => emit_result(
            "action approve",
            json,
            EXIT_FAILED,
            None,
            Some(&error.to_string()),
        ),
    }
}

fn run_send(args: &[String]) -> ExitCode {
    let mut store_path = None;
    let mut id = None;
    let mut current_revision = None;
    let mut profile_name = None;
    let mut now_ms = None;
    let mut json = false;

    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--json" if !json => json = true,
            "--store" if store_path.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                store_path = Some(PathBuf::from(val));
            }
            "--id" if id.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                id = Some(val.to_owned());
            }
            "--current-revision" if current_revision.is_none() && profile_name.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                current_revision = Some(val.to_owned());
            }
            "--profile" if profile_name.is_none() && current_revision.is_none() => {
                let Some(val) = next_non_empty(&mut iter) else {
                    return usage();
                };
                profile_name = Some(val.to_owned());
            }
            "--now-ms" if now_ms.is_none() => {
                let Some(val) = parse_i64(&mut iter) else {
                    return usage();
                };
                now_ms = Some(val);
            }
            _ => return usage(),
        }
    }

    let Some(id) = id else {
        return usage();
    };
    if current_revision.is_none() && profile_name.is_none() {
        return usage();
    }

    let now = now_ms.unwrap_or_else(default_now_ms);
    let path = resolve_store_path(store_path);
    let mut store = match SqliteStore::open(&path) {
        Ok(store) => store,
        Err(error) => {
            return emit_result(
                "action send",
                json,
                EXIT_UNREADABLE,
                None,
                Some(&error.to_string()),
            );
        }
    };

    let existing = match store.get_action(&id) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return emit_result(
                "action send",
                json,
                EXIT_FAILED,
                None,
                Some("unknown action id"),
            );
        }
        Err(error) => {
            return emit_result(
                "action send",
                json,
                EXIT_UNREADABLE,
                None,
                Some(&error.to_string()),
            );
        }
    };

    let request = match action_request_from_record(&existing) {
        Ok(request) => request,
        Err(error) => {
            return emit_result(
                "action send",
                json,
                EXIT_FAILED,
                None,
                Some(&error.to_string()),
            );
        }
    };

    let conditions = |_: &ActionPreview| {
        Ok(ActionConditions {
            now_ms: now,
            permission_allowed: true,
            policy_allowed: true,
        })
    };

    let result = if let Some(revision) = current_revision {
        let transport = LocalRevisionTransport {
            current_revision: revision,
        };
        ActionPipeline::new(&mut store, &transport).send(&request, conditions)
    } else {
        let profile_name = profile_name.expect("checked above");
        let data_dir = std::env::var_os("SUP_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(".supremal"));
        let profile = match Profile::new(&data_dir, &profile_name) {
            Ok(profile) => profile,
            Err(error) => {
                return emit_result(
                    "action send",
                    json,
                    EXIT_FAILED,
                    None,
                    Some(&error.to_string()),
                );
            }
        };
        let account_id = match AccountId::parse(&request.preview.account) {
            Some(account) => account,
            None => {
                return emit_result(
                    "action send",
                    json,
                    EXIT_FAILED,
                    None,
                    Some("action account is not a valid provider account id"),
                );
            }
        };
        let gh = match GhCliTransport::new(profile, account_id) {
            Ok(transport) => GhCliActionTransport::new(transport),
            Err(error) => {
                return emit_result(
                    "action send",
                    json,
                    EXIT_FAILED,
                    None,
                    Some(&error.to_string()),
                );
            }
        };
        ActionPipeline::new(&mut store, &gh).send(&request, conditions)
    };

    match result {
        Ok(record) => {
            let exit = if record.state == "confirmed" {
                EXIT_OK
            } else {
                EXIT_FAILED
            };
            emit_result(
                "action send",
                json,
                exit,
                Some((&record, Some(&request))),
                None,
            )
        }
        Err(error) => emit_result(
            "action send",
            json,
            EXIT_FAILED,
            None,
            Some(&error.to_string()),
        ),
    }
}
