use std::io::{self, BufRead, IsTerminal, Write};
use std::process::ExitCode;

use forge_connect::action::{ActionConditions, ActionPipeline, ActionRequest};
use forge_core::action::{
    ActionActors, ActionClass, ActionKind, ActionPreview, ActionTarget, ActorRole, HumanApproval,
};
use forge_store::{ActionRecord, SqliteStore};
use serde_json::{Value, json};

use crate::grant::{NoopTransport, now_ms, store_path};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, SCHEMA, redact_secrets};

pub(crate) fn run(args: &[String]) -> ExitCode {
    let stdin = io::stdin();
    let is_tty = stdin.is_terminal();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_with_io(
        args,
        is_tty,
        now_ms(),
        &mut reader,
        &mut stdout,
        &mut stderr,
    )
}

fn run_with_io(
    args: &[String],
    is_tty: bool,
    now: i64,
    reader: &mut dyn BufRead,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let Some((subcommand, rest)) = args.split_first() else {
        return usage(stderr);
    };
    match subcommand.as_str() {
        "preview" => cmd_preview(rest, stdout, stderr),
        "approve" => cmd_approve(rest, is_tty, now, reader, stdout, stderr),
        "list" => cmd_list(rest, stdout, stderr),
        _ => usage(stderr),
    }
}

fn usage(stderr: &mut dyn Write) -> ExitCode {
    let _ = writeln!(
        stderr,
        "Usage: sup action <preview|approve|list> [options] (approve requires interactive confirmation)"
    );
    ExitCode::from(EXIT_USAGE)
}

fn next_flag_value<'a>(args: &mut std::slice::Iter<'a, String>) -> Option<&'a str> {
    args.next()
        .map(String::as_str)
        .filter(|value| !value.trim().is_empty() && !value.starts_with("--"))
}

fn write_json(stdout: &mut dyn Write, command: &str, ok: bool, data: &Value) {
    let _ = writeln!(
        stdout,
        r#"{{"schema":"{SCHEMA}","command":"{command}","ok":{ok},"data":{data}}}"#
    );
}

fn preview_json(preview: &ActionPreview) -> Value {
    json!({
        "account": redact_secrets(&preview.account),
        "target": {
            "repository": redact_secrets(&preview.target.repository),
            "subject": redact_secrets(&preview.target.subject),
        },
        "expected_revision": redact_secrets(&preview.expected_revision),
        "effect": redact_secrets(&preview.effect),
        "cost": redact_secrets(&preview.cost),
        "class": preview.action_class.as_str(),
        "kind": preview.action_kind.as_str(),
        "idempotency_key": redact_secrets(&preview.idempotency_key),
    })
}

fn action_json(record: &ActionRecord) -> Value {
    json!({
        "id": redact_secrets(&record.id),
        "idempotency_key": redact_secrets(&record.idempotency_key),
        "class": record.action_class,
        "state": record.state,
        "actor": redact_secrets(&record.actor),
        "account": redact_secrets(&record.account),
        "grant_id": record.grant_id.as_deref().map(redact_secrets),
        "outcome": record.outcome.as_deref().map(redact_secrets),
        "created_at_ms": record.created_at_ms,
        "updated_at_ms": record.updated_at_ms,
    })
}

fn cmd_preview(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode {
    let mut kind = None;
    let mut repository = None;
    let mut subject = None;
    let mut expected_revision = None;
    let mut effect = None;
    let mut cost = None;
    let mut account = None;
    let mut idempotency_key = None;
    let mut json = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--kind" if kind.is_none() => {
                let Some(val) = next_flag_value(&mut iter).and_then(ActionKind::parse) else {
                    return usage(stderr);
                };
                kind = Some(val);
            }
            "--repository" if repository.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                repository = Some(val.to_owned());
            }
            "--subject" if subject.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                subject = Some(val.to_owned());
            }
            "--expected-revision" if expected_revision.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                expected_revision = Some(val.to_owned());
            }
            "--effect" if effect.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                effect = Some(val.to_owned());
            }
            "--cost" if cost.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                cost = Some(val.to_owned());
            }
            "--account" if account.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                account = Some(val.to_owned());
            }
            "--idempotency-key" if idempotency_key.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                idempotency_key = Some(val.to_owned());
            }
            _ => return usage(stderr),
        }
    }
    let (
        Some(action_kind),
        Some(repository),
        Some(subject),
        Some(expected_revision),
        Some(effect),
        Some(account),
        Some(idempotency_key),
    ) = (
        kind,
        repository,
        subject,
        expected_revision,
        effect,
        account,
        idempotency_key,
    )
    else {
        return usage(stderr);
    };
    let cost = match cost {
        Some(c) => c,
        None if action_kind == ActionKind::AddLabel => "no monetary cost".to_owned(),
        None => return usage(stderr),
    };
    let preview = ActionPreview {
        account,
        target: ActionTarget {
            repository,
            subject,
        },
        expected_revision,
        effect,
        cost,
        action_class: action_kind.class(),
        action_kind,
        idempotency_key,
    };
    if !preview.is_complete() {
        return usage(stderr);
    }

    if json {
        write_json(stdout, "action preview", true, &preview_json(&preview));
    } else {
        let _ = writeln!(stdout, "Action preview (side-effect-free):");
        let _ = writeln!(stdout, "  class: {}", preview.action_class.as_str());
        let _ = writeln!(stdout, "  kind: {}", preview.action_kind.as_str());
        let _ = writeln!(stdout, "  account: {}", redact_secrets(&preview.account));
        let _ = writeln!(
            stdout,
            "  target: {} ({})",
            redact_secrets(&preview.target.repository),
            redact_secrets(&preview.target.subject)
        );
        let _ = writeln!(
            stdout,
            "  expected_revision: {}",
            redact_secrets(&preview.expected_revision)
        );
        let _ = writeln!(stdout, "  effect: {}", redact_secrets(&preview.effect));
        let _ = writeln!(stdout, "  cost: {}", redact_secrets(&preview.cost));
        let _ = writeln!(
            stdout,
            "  idempotency_key: {}",
            redact_secrets(&preview.idempotency_key)
        );
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_approve(
    args: &[String],
    is_tty: bool,
    now: i64,
    reader: &mut dyn BufRead,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if !is_tty {
        let _ = writeln!(
            stderr,
            "Usage: sup action approve --kind KIND --repository OWNER/REPO --subject SUBJECT --expected-revision REV --effect EFFECT --cost COST --account ACCOUNT --idempotency-key KEY --approver HUMAN [--actor ACTOR] [--grant-id GRANT_ID] [--store PATH] [--json] (requires interactive confirmation)"
        );
        return ExitCode::from(EXIT_USAGE);
    }
    let mut kind = None;
    let mut repository = None;
    let mut subject = None;
    let mut expected_revision = None;
    let mut effect = None;
    let mut cost = None;
    let mut account = None;
    let mut idempotency_key = None;
    let mut approver = None;
    let mut actor = None;
    let mut grant_id = None;
    let mut store = None;
    let mut json = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--kind" if kind.is_none() => {
                let Some(val) = next_flag_value(&mut iter).and_then(ActionKind::parse) else {
                    return usage(stderr);
                };
                kind = Some(val);
            }
            "--repository" if repository.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                repository = Some(val.to_owned());
            }
            "--subject" if subject.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                subject = Some(val.to_owned());
            }
            "--expected-revision" if expected_revision.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                expected_revision = Some(val.to_owned());
            }
            "--effect" if effect.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                effect = Some(val.to_owned());
            }
            "--cost" if cost.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                cost = Some(val.to_owned());
            }
            "--account" if account.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                account = Some(val.to_owned());
            }
            "--idempotency-key" if idempotency_key.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                idempotency_key = Some(val.to_owned());
            }
            "--approver" | "--human" if approver.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                approver = Some(val.to_owned());
            }
            "--actor" if actor.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                actor = Some(val.to_owned());
            }
            "--grant-id" if grant_id.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                grant_id = Some(val.to_owned());
            }
            "--store" if store.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                store = Some(val.to_owned());
            }
            _ => return usage(stderr),
        }
    }
    let (
        Some(action_kind),
        Some(repository),
        Some(subject),
        Some(expected_revision),
        Some(effect),
        Some(cost),
        Some(account),
        Some(idempotency_key),
        Some(approver),
    ) = (
        kind,
        repository,
        subject,
        expected_revision,
        effect,
        cost,
        account,
        idempotency_key,
        approver,
    )
    else {
        return usage(stderr);
    };
    if action_kind.class() != ActionClass::A3 {
        let _ = writeln!(
            stderr,
            "sup action approve only approves A3 actions (got {} / {})",
            action_kind.as_str(),
            action_kind.class().as_str()
        );
        return ExitCode::from(EXIT_USAGE);
    }
    let preview = ActionPreview {
        account: account.clone(),
        target: ActionTarget {
            repository,
            subject,
        },
        expected_revision,
        effect,
        cost,
        action_class: action_kind.class(),
        action_kind,
        idempotency_key: idempotency_key.clone(),
    };
    if !preview.is_complete() {
        return usage(stderr);
    }

    let prompt_out: &mut dyn Write = if json { stderr } else { stdout };
    let _ = writeln!(
        prompt_out,
        "A3 preview: kind={} target={} ({}) revision={} effect={} cost={} account={}",
        preview.action_kind.as_str(),
        redact_secrets(&preview.target.repository),
        redact_secrets(&preview.target.subject),
        redact_secrets(&preview.expected_revision),
        redact_secrets(&preview.effect),
        redact_secrets(&preview.cost),
        redact_secrets(&preview.account),
    );
    if write!(
        prompt_out,
        "Approve A3 action '{}' on '{}' ({})? Type 'approve' to confirm: ",
        preview.action_kind.as_str(),
        redact_secrets(&preview.target.repository),
        redact_secrets(&preview.target.subject)
    )
    .is_err()
        || prompt_out.flush().is_err()
    {
        let _ = writeln!(stderr, "Action was not approved.");
        return ExitCode::from(EXIT_FAILED);
    }
    let mut answer = String::new();
    if reader.read_line(&mut answer).is_err() || answer.trim() != "approve" {
        let _ = writeln!(stderr, "Action was not approved.");
        return ExitCode::from(EXIT_FAILED);
    }

    let request = ActionRequest {
        id: format!(
            "cli-{}",
            forge_store::sha256_hex(idempotency_key.as_bytes())
        ),
        preview: preview.clone(),
        actors: ActionActors {
            initiator: approver.clone(),
            agent: actor,
            executor: "sup action approve".to_owned(),
            account,
        },
        grant_id,
        approval: Some(HumanApproval {
            approver,
            approver_role: ActorRole::Human,
            approved_at_ms: now,
            preview,
        }),
    };

    let path = store_path(store);
    let result = SqliteStore::open(&path)
        .map_err(|e| e.to_string())
        .and_then(|mut db| {
            ActionPipeline::new(&mut db, &NoopTransport)
                .approve_preview(
                    &request,
                    &ActionConditions {
                        now_ms: now,
                        permission_allowed: true,
                        policy_allowed: true,
                    },
                )
                .map_err(|e| e.to_string())
        });
    match result {
        Ok(record) => {
            let approved = record.state == "approved";
            if json {
                write_json(stdout, "action approve", approved, &action_json(&record));
            } else if approved {
                let _ = writeln!(stdout, "Approved action '{}'.", redact_secrets(&record.id));
            } else {
                let outcome = record
                    .outcome
                    .as_deref()
                    .map(redact_secrets)
                    .unwrap_or_else(|| "refused".to_owned());
                let _ = writeln!(
                    stderr,
                    "Action '{}' was not approved ({}): {}",
                    redact_secrets(&record.id),
                    record.state,
                    outcome
                );
            }
            ExitCode::from(if approved { EXIT_OK } else { EXIT_FAILED })
        }
        Err(error) => {
            let msg = redact_secrets(&error);
            if json {
                write_json(stdout, "action approve", false, &json!({"error": msg}));
            } else {
                let _ = writeln!(stderr, "Could not approve action: {msg}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn cmd_list(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode {
    let mut store = None;
    let mut json = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--store" if store.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                store = Some(val.to_owned());
            }
            _ => return usage(stderr),
        }
    }
    let path = store_path(store);
    let actions = if !path.exists() {
        Vec::new()
    } else {
        match SqliteStore::open_readonly(&path).and_then(|s| s.list_actions()) {
            Ok(actions) => actions,
            Err(error) => {
                let msg = redact_secrets(&error.to_string());
                if json {
                    write_json(stdout, "action list", false, &json!({"error": msg}));
                } else {
                    let _ = writeln!(stderr, "Could not list actions: {msg}");
                }
                return ExitCode::from(EXIT_FAILED);
            }
        }
    };
    if json {
        let items: Vec<Value> = actions.iter().map(action_json).collect();
        write_json(stdout, "action list", true, &json!({"actions": items}));
    } else if actions.is_empty() {
        let _ = writeln!(stdout, "No recorded actions.");
    } else {
        for action in &actions {
            let grant = action
                .grant_id
                .as_deref()
                .map(redact_secrets)
                .unwrap_or_else(|| "-".to_owned());
            let outcome = action
                .outcome
                .as_deref()
                .map(redact_secrets)
                .unwrap_or_else(|| "-".to_owned());
            let _ = writeln!(
                stdout,
                "{} class={} state={} actor={} grant={} outcome={}",
                redact_secrets(&action.id),
                action.action_class,
                action.state,
                redact_secrets(&action.actor),
                grant,
                outcome,
            );
        }
    }
    ExitCode::from(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_core::action::Grant;
    use std::io::Cursor;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn action_preview_approve_and_list_round_trip() {
        let root = std::env::temp_dir().join(format!("sup-action-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let db = root.join("forge.db");
        let db_str = db.to_str().unwrap();

        // Preview works non-interactively and does not create DB.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_io(
            &args(&[
                "preview",
                "--kind",
                "merge",
                "--repository",
                "org/repo",
                "--subject",
                "pull/7",
                "--expected-revision",
                "abc123",
                "--effect",
                "merge pull/7 into main",
                "--cost",
                "irreversible merge",
                "--account",
                "github:github.com:1",
                "--idempotency-key",
                "key-7",
                "--json",
            ]),
            false,
            1000,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::from(EXIT_OK));
        assert!(!db.exists());
        let preview: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(preview["data"]["class"], "A3");
        assert_eq!(preview["data"]["kind"], "merge");
        assert_eq!(preview["data"]["target"]["repository"], "org/repo");

        // Non-interactive approve fails closed with EXIT_USAGE (64).
        out.clear();
        err.clear();
        let code = run_with_io(
            &args(&[
                "approve",
                "--kind",
                "merge",
                "--repository",
                "org/repo",
                "--subject",
                "pull/7",
                "--expected-revision",
                "abc123",
                "--effect",
                "merge pull/7 into main",
                "--cost",
                "irreversible merge",
                "--account",
                "github:github.com:1",
                "--idempotency-key",
                "key-7",
                "--approver",
                "alice",
                "--grant-id",
                "g-merge",
                "--store",
                db_str,
            ]),
            false,
            1000,
            &mut Cursor::new(b"approve\n"),
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::from(EXIT_USAGE));
        assert!(!db.exists());

        // Seed an A3 grant for alice.
        let mut store = SqliteStore::open(&db).unwrap();
        ActionPipeline::new(&mut store, &NoopTransport)
            .create_grant(
                &Grant {
                    id: "g-merge".to_owned(),
                    actor: "alice".to_owned(),
                    repository: "org/repo".to_owned(),
                    max_class: ActionClass::A3,
                    kinds: vec![ActionKind::Merge],
                    expires_at_ms: 999_999,
                    rate_limit_count: 5,
                    rate_limit_window_ms: 60_000,
                    issued_by: "alice".to_owned(),
                    issued_by_role: ActorRole::Human,
                },
                1000,
            )
            .unwrap();
        drop(store);

        // Interactive approve records approved A3 action.
        out.clear();
        err.clear();
        let code = run_with_io(
            &args(&[
                "approve",
                "--kind",
                "merge",
                "--repository",
                "org/repo",
                "--subject",
                "pull/7",
                "--expected-revision",
                "abc123",
                "--effect",
                "merge pull/7 into main",
                "--cost",
                "irreversible merge",
                "--account",
                "github:github.com:1",
                "--idempotency-key",
                "key-7",
                "--approver",
                "alice",
                "--grant-id",
                "g-merge",
                "--store",
                db_str,
                "--json",
            ]),
            true,
            2000,
            &mut Cursor::new(b"approve\n"),
            &mut out,
            &mut err,
        );
        assert_eq!(
            code,
            ExitCode::from(EXIT_OK),
            "{}",
            String::from_utf8_lossy(&err)
        );
        let approved_line = String::from_utf8(out.clone())
            .unwrap()
            .lines()
            .last()
            .unwrap()
            .to_owned();
        let approved: Value = serde_json::from_str(&approved_line).unwrap();
        assert_eq!(approved["ok"], true);
        assert_eq!(approved["data"]["state"], "approved");

        // List returns recorded action with outcome.
        out.clear();
        err.clear();
        let code = run_with_io(
            &args(&["list", "--store", db_str, "--json"]),
            false,
            3000,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::from(EXIT_OK));
        let listed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(listed["data"]["actions"][0]["state"], "approved");
        assert_eq!(listed["data"]["actions"][0]["class"], "A3");

        let _ = std::fs::remove_dir_all(&root);
    }
}
