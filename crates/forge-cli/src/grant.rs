use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_connect::TransportError;
use forge_connect::action::{ActionPipeline, ActionTransport, Dispatch};
use forge_core::action::{ActionClass, ActionKind, ActionPreview, ActorRole, Grant};
use forge_store::{GrantRecord, SqliteStore};
use serde_json::{Value, json};

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_USAGE, redact_secrets};

pub(crate) struct NoopTransport;

impl ActionTransport for NoopTransport {
    fn read_revision(&self, _: &str, _: &str) -> Result<String, TransportError> {
        Err(TransportError::Offline("no host transport".to_owned()))
    }

    fn read_effect_applied(&self, _: &ActionPreview) -> Result<bool, TransportError> {
        Err(TransportError::Offline("no host transport".to_owned()))
    }

    fn send(&self, _: &ActionPreview, _: Dispatch<'_>) -> Result<String, TransportError> {
        Err(TransportError::Offline("no host transport".to_owned()))
    }
}

pub(crate) fn store_path(explicit: Option<String>) -> PathBuf {
    explicit
        .map(PathBuf::from)
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH))
}

#[allow(clippy::disallowed_methods)]
pub(crate) fn now_ms() -> i64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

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
        "list" => cmd_list(rest, stdout, stderr),
        "create" => cmd_create(rest, is_tty, now, reader, stdout, stderr),
        "widen" => cmd_widen(rest, is_tty, now, reader, stdout, stderr),
        "renew" => cmd_renew(rest, is_tty, now, reader, stdout, stderr),
        "revoke" => cmd_revoke(rest, is_tty, reader, stdout, stderr),
        _ => usage(stderr),
    }
}

fn usage(stderr: &mut dyn Write) -> ExitCode {
    let _ = writeln!(
        stderr,
        "Usage: sup grant <list|create|widen|renew|revoke> [options] (mutations require interactive confirmation)"
    );
    ExitCode::from(EXIT_USAGE)
}

fn next_flag_value<'a>(args: &mut std::slice::Iter<'a, String>) -> Option<&'a str> {
    args.next()
        .map(String::as_str)
        .filter(|value| !value.trim().is_empty() && !value.starts_with("--"))
}

fn parse_kinds(raw: &str, out: &mut Vec<ActionKind>) -> Result<(), ()> {
    for part in raw.split(',') {
        let kind = ActionKind::parse(part.trim()).ok_or(())?;
        if !out.contains(&kind) {
            out.push(kind);
        }
    }
    Ok(())
}

fn confirm(prompt: &str, expected: &str, reader: &mut dyn BufRead, stdout: &mut dyn Write) -> bool {
    if write!(stdout, "{prompt}").is_err() || stdout.flush().is_err() {
        return false;
    }
    let mut answer = String::new();
    reader.read_line(&mut answer).is_ok() && answer.trim() == expected
}

fn grant_json(record: &GrantRecord) -> Value {
    let kinds: Vec<String> = record
        .kinds
        .split(',')
        .filter(|kind| !kind.is_empty())
        .map(redact_secrets)
        .collect();
    json!({
        "id": redact_secrets(&record.id),
        "actor": redact_secrets(&record.actor),
        "repository": redact_secrets(&record.repository),
        "max_class": record.max_class,
        "kinds": kinds,
        "expires_at_ms": record.expires_at_ms,
        "rate_limit_count": record.rate_limit_count,
        "rate_limit_window_ms": record.rate_limit_window_ms,
        "issued_by": redact_secrets(&record.issued_by),
        "created_at_ms": record.created_at_ms,
    })
}

fn write_json(stdout: &mut dyn Write, command: &str, ok: bool, data: &Value) {
    let _ = writeln!(
        stdout,
        r#"{{"schema":"{}","command":"{command}","ok":{ok},"data":{data}}}"#,
        crate::SCHEMA
    );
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
    let grants = if !path.exists() {
        Vec::new()
    } else {
        match SqliteStore::open_readonly(&path).and_then(|s| s.list_grants()) {
            Ok(grants) => grants,
            Err(error) => {
                let msg = redact_secrets(&error.to_string());
                if json {
                    write_json(stdout, "grant list", false, &json!({"error": msg}));
                } else {
                    let _ = writeln!(stderr, "Could not list grants: {msg}");
                }
                return ExitCode::from(EXIT_FAILED);
            }
        }
    };
    if json {
        let items: Vec<Value> = grants.iter().map(grant_json).collect();
        write_json(stdout, "grant list", true, &json!({"grants": items}));
    } else if grants.is_empty() {
        let _ = writeln!(stdout, "No active grants.");
    } else {
        for grant in &grants {
            let _ = writeln!(
                stdout,
                "{} actor={} repo={} class={} kinds={} expires_at_ms={} rate={}/{}ms issued_by={}",
                redact_secrets(&grant.id),
                redact_secrets(&grant.actor),
                redact_secrets(&grant.repository),
                grant.max_class,
                redact_secrets(&grant.kinds),
                grant.expires_at_ms,
                grant.rate_limit_count,
                grant.rate_limit_window_ms,
                redact_secrets(&grant.issued_by),
            );
        }
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_create(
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
            "Usage: sup grant create --id ID --actor ACTOR --repository OWNER/REPO --max-class CLASS --kind KIND (--ttl-ms MS | --expires-at-ms MS) --rate-limit-count N --rate-limit-window-ms MS --issued-by HUMAN [--store PATH] [--json] (requires interactive confirmation)"
        );
        return ExitCode::from(EXIT_USAGE);
    }
    let mut id = None;
    let mut actor = None;
    let mut repository = None;
    let mut max_class = None;
    let mut kinds = Vec::new();
    let mut ttl_ms = None;
    let mut expires_at_ms = None;
    let mut rate_limit_count = None;
    let mut rate_limit_window_ms = None;
    let mut issued_by = None;
    let mut store = None;
    let mut json = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--id" if id.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                id = Some(val.to_owned());
            }
            "--actor" if actor.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                actor = Some(val.to_owned());
            }
            "--repository" if repository.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                repository = Some(val.to_owned());
            }
            "--max-class" if max_class.is_none() => {
                let Some(val) = next_flag_value(&mut iter).and_then(ActionClass::parse) else {
                    return usage(stderr);
                };
                max_class = Some(val);
            }
            "--kind" | "--kinds" => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                if parse_kinds(val, &mut kinds).is_err() {
                    return usage(stderr);
                }
            }
            "--ttl-ms" if ttl_ms.is_none() && expires_at_ms.is_none() => {
                let Some(val) = next_flag_value(&mut iter)
                    .and_then(|v| v.parse::<i64>().ok())
                    .filter(|v| *v > 0)
                else {
                    return usage(stderr);
                };
                ttl_ms = Some(val);
            }
            "--expires-at-ms" if expires_at_ms.is_none() && ttl_ms.is_none() => {
                let Some(val) = next_flag_value(&mut iter).and_then(|v| v.parse::<i64>().ok())
                else {
                    return usage(stderr);
                };
                expires_at_ms = Some(val);
            }
            "--rate-limit-count" if rate_limit_count.is_none() => {
                let Some(val) = next_flag_value(&mut iter)
                    .and_then(|v| v.parse::<u32>().ok())
                    .filter(|v| *v > 0)
                else {
                    return usage(stderr);
                };
                rate_limit_count = Some(val);
            }
            "--rate-limit-window-ms" if rate_limit_window_ms.is_none() => {
                let Some(val) = next_flag_value(&mut iter)
                    .and_then(|v| v.parse::<i64>().ok())
                    .filter(|v| *v > 0)
                else {
                    return usage(stderr);
                };
                rate_limit_window_ms = Some(val);
            }
            "--issued-by" | "--human" if issued_by.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                issued_by = Some(val.to_owned());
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
        Some(id),
        Some(actor),
        Some(repository),
        Some(max_class),
        Some(rate_limit_count),
        Some(rate_limit_window_ms),
        Some(issued_by),
    ) = (
        id,
        actor,
        repository,
        max_class,
        rate_limit_count,
        rate_limit_window_ms,
        issued_by,
    )
    else {
        return usage(stderr);
    };
    let Some(expires_at_ms) = expires_at_ms.or_else(|| ttl_ms.map(|ttl| now.saturating_add(ttl)))
    else {
        return usage(stderr);
    };
    if kinds.is_empty() {
        return usage(stderr);
    }

    let kind_list = kinds
        .iter()
        .map(|k| k.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let prompt_out: &mut dyn Write = if json { stderr } else { stdout };
    let _ = writeln!(
        prompt_out,
        "Grant '{}': actor={} repo={} max_class={} kinds={} expires_at_ms={} rate={}/{}ms issued_by={}",
        redact_secrets(&id),
        redact_secrets(&actor),
        redact_secrets(&repository),
        max_class.as_str(),
        kind_list,
        expires_at_ms,
        rate_limit_count,
        rate_limit_window_ms,
        redact_secrets(&issued_by),
    );
    if !confirm(
        &format!(
            "Create grant '{}'? Type 'create' to confirm: ",
            redact_secrets(&id)
        ),
        "create",
        reader,
        prompt_out,
    ) {
        let _ = writeln!(stderr, "Grant was not created.");
        return ExitCode::from(EXIT_FAILED);
    }

    let grant = Grant {
        id: id.clone(),
        actor,
        repository,
        max_class,
        kinds,
        expires_at_ms,
        rate_limit_count,
        rate_limit_window_ms,
        issued_by,
        issued_by_role: ActorRole::Human,
    };
    let path = store_path(store);
    let result = SqliteStore::open(&path)
        .map_err(|e| e.to_string())
        .and_then(|mut s| {
            ActionPipeline::new(&mut s, &NoopTransport)
                .create_grant(&grant, now)
                .map_err(|e| e.to_string())?;
            s.get_grant(&id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "grant missing after create".to_owned())
        });
    match result {
        Ok(record) => {
            if json {
                write_json(stdout, "grant create", true, &grant_json(&record));
            } else {
                let _ = writeln!(stdout, "Created grant '{}'.", redact_secrets(&record.id));
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            let msg = redact_secrets(&error);
            if json {
                write_json(stdout, "grant create", false, &json!({"error": msg}));
            } else {
                let _ = writeln!(stderr, "Could not create grant: {msg}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn cmd_widen(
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
            "Usage: sup grant widen --id ID --max-class CLASS --kind KIND [--ttl-ms MS | --expires-at-ms MS] [--rate-limit-count N] [--rate-limit-window-ms MS] [--issued-by HUMAN] [--store PATH] [--json] (requires interactive confirmation)"
        );
        return ExitCode::from(EXIT_USAGE);
    }
    let mut id = None;
    let mut max_class = None;
    let mut kinds = Vec::new();
    let mut ttl_ms = None;
    let mut expires_at_ms = None;
    let mut rate_limit_count = None;
    let mut rate_limit_window_ms = None;
    let mut issued_by = None;
    let mut store = None;
    let mut json = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--id" if id.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                id = Some(val.to_owned());
            }
            "--max-class" if max_class.is_none() => {
                let Some(val) = next_flag_value(&mut iter).and_then(ActionClass::parse) else {
                    return usage(stderr);
                };
                max_class = Some(val);
            }
            "--kind" | "--kinds" => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                if parse_kinds(val, &mut kinds).is_err() {
                    return usage(stderr);
                }
            }
            "--ttl-ms" if ttl_ms.is_none() && expires_at_ms.is_none() => {
                let Some(val) = next_flag_value(&mut iter)
                    .and_then(|v| v.parse::<i64>().ok())
                    .filter(|v| *v > 0)
                else {
                    return usage(stderr);
                };
                ttl_ms = Some(val);
            }
            "--expires-at-ms" if expires_at_ms.is_none() && ttl_ms.is_none() => {
                let Some(val) = next_flag_value(&mut iter).and_then(|v| v.parse::<i64>().ok())
                else {
                    return usage(stderr);
                };
                expires_at_ms = Some(val);
            }
            "--rate-limit-count" if rate_limit_count.is_none() => {
                let Some(val) = next_flag_value(&mut iter)
                    .and_then(|v| v.parse::<u32>().ok())
                    .filter(|v| *v > 0)
                else {
                    return usage(stderr);
                };
                rate_limit_count = Some(val);
            }
            "--rate-limit-window-ms" if rate_limit_window_ms.is_none() => {
                let Some(val) = next_flag_value(&mut iter)
                    .and_then(|v| v.parse::<i64>().ok())
                    .filter(|v| *v > 0)
                else {
                    return usage(stderr);
                };
                rate_limit_window_ms = Some(val);
            }
            "--issued-by" | "--human" if issued_by.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                issued_by = Some(val.to_owned());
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
    let (Some(id), Some(max_class)) = (id, max_class) else {
        return usage(stderr);
    };
    if kinds.is_empty() {
        return usage(stderr);
    }

    let path = store_path(store);
    let mut db = match SqliteStore::open(&path) {
        Ok(db) => db,
        Err(error) => {
            let msg = redact_secrets(&error.to_string());
            if json {
                write_json(stdout, "grant widen", false, &json!({"error": msg}));
            } else {
                let _ = writeln!(stderr, "Could not widen grant: {msg}");
            }
            return ExitCode::from(EXIT_FAILED);
        }
    };
    let existing = match db.get_grant(&id) {
        Ok(Some(record)) => record,
        Ok(None) => {
            let msg = format!("unknown grant: {}", redact_secrets(&id));
            if json {
                write_json(stdout, "grant widen", false, &json!({"error": msg}));
            } else {
                let _ = writeln!(stderr, "Could not widen grant: {msg}");
            }
            return ExitCode::from(EXIT_FAILED);
        }
        Err(error) => {
            let msg = redact_secrets(&error.to_string());
            if json {
                write_json(stdout, "grant widen", false, &json!({"error": msg}));
            } else {
                let _ = writeln!(stderr, "Could not widen grant: {msg}");
            }
            return ExitCode::from(EXIT_FAILED);
        }
    };

    let new_expires = expires_at_ms
        .or_else(|| ttl_ms.map(|ttl| now.saturating_add(ttl)))
        .unwrap_or(existing.expires_at_ms);
    let replacement = Grant {
        id: existing.id.clone(),
        actor: existing.actor.clone(),
        repository: existing.repository.clone(),
        max_class,
        kinds,
        expires_at_ms: new_expires,
        rate_limit_count: rate_limit_count.unwrap_or(existing.rate_limit_count),
        rate_limit_window_ms: rate_limit_window_ms.unwrap_or(existing.rate_limit_window_ms),
        issued_by: issued_by.unwrap_or(existing.issued_by),
        issued_by_role: ActorRole::Human,
    };

    let prompt_out: &mut dyn Write = if json { stderr } else { stdout };
    if !confirm(
        &format!(
            "Widen grant '{}' to max_class={} ({})? Type 'widen' to confirm: ",
            redact_secrets(&id),
            replacement.max_class.as_str(),
            replacement
                .kinds
                .iter()
                .map(|k| k.as_str())
                .collect::<Vec<_>>()
                .join(",")
        ),
        "widen",
        reader,
        prompt_out,
    ) {
        let _ = writeln!(stderr, "Grant was not widened.");
        return ExitCode::from(EXIT_FAILED);
    }

    let result = ActionPipeline::new(&mut db, &NoopTransport)
        .widen_grant(ActorRole::Human, &replacement)
        .map_err(|e| e.to_string())
        .and_then(|()| {
            db.get_grant(&id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "grant missing after widen".to_owned())
        });
    match result {
        Ok(record) => {
            if json {
                write_json(stdout, "grant widen", true, &grant_json(&record));
            } else {
                let _ = writeln!(stdout, "Widened grant '{}'.", redact_secrets(&record.id));
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            let msg = redact_secrets(&error);
            if json {
                write_json(stdout, "grant widen", false, &json!({"error": msg}));
            } else {
                let _ = writeln!(stderr, "Could not widen grant: {msg}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn cmd_renew(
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
            "Usage: sup grant renew --id ID (--ttl-ms MS | --expires-at-ms MS) [--store PATH] [--json] (requires interactive confirmation)"
        );
        return ExitCode::from(EXIT_USAGE);
    }
    let mut id = None;
    let mut ttl_ms = None;
    let mut expires_at_ms = None;
    let mut store = None;
    let mut json = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--id" if id.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                id = Some(val.to_owned());
            }
            "--ttl-ms" if ttl_ms.is_none() && expires_at_ms.is_none() => {
                let Some(val) = next_flag_value(&mut iter)
                    .and_then(|v| v.parse::<i64>().ok())
                    .filter(|v| *v > 0)
                else {
                    return usage(stderr);
                };
                ttl_ms = Some(val);
            }
            "--expires-at-ms" if expires_at_ms.is_none() && ttl_ms.is_none() => {
                let Some(val) = next_flag_value(&mut iter).and_then(|v| v.parse::<i64>().ok())
                else {
                    return usage(stderr);
                };
                expires_at_ms = Some(val);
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
    let Some(id) = id else {
        return usage(stderr);
    };
    let Some(new_expires) = expires_at_ms.or_else(|| ttl_ms.map(|ttl| now.saturating_add(ttl)))
    else {
        return usage(stderr);
    };

    let prompt_out: &mut dyn Write = if json { stderr } else { stdout };
    if !confirm(
        &format!(
            "Renew grant '{}' until {}? Type 'renew' to confirm: ",
            redact_secrets(&id),
            new_expires
        ),
        "renew",
        reader,
        prompt_out,
    ) {
        let _ = writeln!(stderr, "Grant was not renewed.");
        return ExitCode::from(EXIT_FAILED);
    }

    let path = store_path(store);
    let result = SqliteStore::open(&path)
        .map_err(|e| e.to_string())
        .and_then(|mut db| {
            ActionPipeline::new(&mut db, &NoopTransport)
                .renew_grant(ActorRole::Human, &id, new_expires)
                .map_err(|e| e.to_string())?;
            db.get_grant(&id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "grant missing after renew".to_owned())
        });
    match result {
        Ok(record) => {
            if json {
                write_json(stdout, "grant renew", true, &grant_json(&record));
            } else {
                let _ = writeln!(
                    stdout,
                    "Renewed grant '{}' until {}.",
                    redact_secrets(&record.id),
                    record.expires_at_ms
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            let msg = redact_secrets(&error);
            if json {
                write_json(stdout, "grant renew", false, &json!({"error": msg}));
            } else {
                let _ = writeln!(stderr, "Could not renew grant: {msg}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn cmd_revoke(
    args: &[String],
    is_tty: bool,
    reader: &mut dyn BufRead,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if !is_tty {
        let _ = writeln!(
            stderr,
            "Usage: sup grant revoke --id ID [--store PATH] [--json] (requires interactive confirmation)"
        );
        return ExitCode::from(EXIT_USAGE);
    }
    let mut id = None;
    let mut store = None;
    let mut json = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--id" if id.is_none() => {
                let Some(val) = next_flag_value(&mut iter) else {
                    return usage(stderr);
                };
                id = Some(val.to_owned());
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
    let Some(id) = id else {
        return usage(stderr);
    };

    let prompt_out: &mut dyn Write = if json { stderr } else { stdout };
    if !confirm(
        &format!(
            "Revoke grant '{}'? Type 'revoke' to confirm: ",
            redact_secrets(&id)
        ),
        "revoke",
        reader,
        prompt_out,
    ) {
        let _ = writeln!(stderr, "Grant was not revoked.");
        return ExitCode::from(EXIT_FAILED);
    }

    let path = store_path(store);
    let result = SqliteStore::open(&path)
        .map_err(|e| e.to_string())
        .and_then(|mut db| {
            ActionPipeline::new(&mut db, &NoopTransport)
                .revoke_grant(ActorRole::Human, &id)
                .map_err(|e| e.to_string())
        });
    match result {
        Ok(true) => {
            if json {
                write_json(
                    stdout,
                    "grant revoke",
                    true,
                    &json!({"id": redact_secrets(&id), "revoked": true}),
                );
            } else {
                let _ = writeln!(stdout, "Revoked grant '{}'.", redact_secrets(&id));
            }
            ExitCode::from(EXIT_OK)
        }
        Ok(false) => {
            let msg = format!("unknown grant: {}", redact_secrets(&id));
            if json {
                write_json(stdout, "grant revoke", false, &json!({"error": msg}));
            } else {
                let _ = writeln!(stderr, "Could not revoke grant: {msg}");
            }
            ExitCode::from(EXIT_FAILED)
        }
        Err(error) => {
            let msg = redact_secrets(&error);
            if json {
                write_json(stdout, "grant revoke", false, &json!({"error": msg}));
            } else {
                let _ = writeln!(stderr, "Could not revoke grant: {msg}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn grant_lifecycle_create_list_widen_renew_revoke_interactive() {
        let root = std::env::temp_dir().join(format!("sup-grant-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let db = root.join("forge.db");
        let db_str = db.to_str().unwrap();

        // Non-interactive create fails closed with EXIT_USAGE (64).
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_io(
            &args(&[
                "create",
                "--id",
                "g1",
                "--actor",
                "bot",
                "--repository",
                "org/repo",
                "--max-class",
                "A1",
                "--kind",
                "add_label",
                "--ttl-ms",
                "60000",
                "--rate-limit-count",
                "5",
                "--rate-limit-window-ms",
                "60000",
                "--issued-by",
                "alice",
                "--store",
                db_str,
            ]),
            false,
            1000,
            &mut Cursor::new(b"create\n"),
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::from(EXIT_USAGE));
        assert!(!db.exists());

        // Interactive create succeeds.
        out.clear();
        err.clear();
        let code = run_with_io(
            &args(&[
                "create",
                "--id",
                "g1",
                "--actor",
                "bot",
                "--repository",
                "org/repo",
                "--max-class",
                "A1",
                "--kind",
                "add_label",
                "--ttl-ms",
                "60000",
                "--rate-limit-count",
                "5",
                "--rate-limit-window-ms",
                "60000",
                "--issued-by",
                "alice",
                "--store",
                db_str,
                "--json",
            ]),
            true,
            1000,
            &mut Cursor::new(b"create\n"),
            &mut out,
            &mut err,
        );
        assert_eq!(
            code,
            ExitCode::from(EXIT_OK),
            "{}",
            String::from_utf8_lossy(&err)
        );

        // Widen to A2 with push_branch.
        out.clear();
        err.clear();
        let code = run_with_io(
            &args(&[
                "widen",
                "--id",
                "g1",
                "--max-class",
                "A2",
                "--kinds",
                "add_label,push_branch",
                "--store",
                db_str,
                "--json",
            ]),
            true,
            2000,
            &mut Cursor::new(b"widen\n"),
            &mut out,
            &mut err,
        );
        assert_eq!(
            code,
            ExitCode::from(EXIT_OK),
            "{}",
            String::from_utf8_lossy(&err)
        );

        // Renew expiry.
        out.clear();
        err.clear();
        let code = run_with_io(
            &args(&[
                "renew",
                "--id",
                "g1",
                "--expires-at-ms",
                "200000",
                "--store",
                db_str,
            ]),
            true,
            3000,
            &mut Cursor::new(b"renew\n"),
            &mut out,
            &mut err,
        );
        assert_eq!(
            code,
            ExitCode::from(EXIT_OK),
            "{}",
            String::from_utf8_lossy(&err)
        );

        // List shows updated grant.
        out.clear();
        err.clear();
        let code = run_with_io(
            &args(&["list", "--store", db_str, "--json"]),
            false,
            4000,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::from(EXIT_OK));
        let listed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(listed["data"]["grants"][0]["max_class"], "A2");
        assert_eq!(listed["data"]["grants"][0]["expires_at_ms"], 200000);

        // Revoke removes grant.
        out.clear();
        err.clear();
        let code = run_with_io(
            &args(&["revoke", "--id", "g1", "--store", db_str]),
            true,
            5000,
            &mut Cursor::new(b"revoke\n"),
            &mut out,
            &mut err,
        );
        assert_eq!(
            code,
            ExitCode::from(EXIT_OK),
            "{}",
            String::from_utf8_lossy(&err)
        );

        out.clear();
        let code = run_with_io(
            &args(&["list", "--store", db_str, "--json"]),
            false,
            6000,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::from(EXIT_OK));
        let listed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(listed["data"]["grants"], json!([]));

        let _ = std::fs::remove_dir_all(&root);
    }
}
