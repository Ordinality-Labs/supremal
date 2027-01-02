use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use forge_core::git_http::GitAction;
use forge_core::git_ssh::SshKeyOwnerKind;
use forge_server::git_ssh::{inspect_host_key_file, parse_openssh_public_key};
use forge_server::ssh_keys::{audit_event_json, host_key_json, ssh_key_json};
use forge_store::SqliteStore;
use forge_store::git_ssh::{NewHostKey, NewSshKey, SshStoreError};
use serde_json::{Value, json};

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json};

pub(super) fn run(args: &[String]) -> ExitCode {
    let Some((command, rest)) = args.split_first() else {
        return usage();
    };
    let command = command.as_str();
    let mut args = rest.iter();
    let mut positionals: Vec<&str> = Vec::new();
    let mut title: Option<&str> = None;
    let mut key_inline: Option<&str> = None;
    let mut key_file: Option<&str> = None;
    let mut repos: Vec<&str> = Vec::new();
    let mut actor: Option<&str> = None;
    let mut owner_override: Option<&str> = None;
    let mut store: Option<&str> = None;
    let mut id_override: Option<&str> = None;
    let mut action: Option<GitAction> = None;
    let mut expires_at_ms: Option<u64> = None;
    let mut active_from_ms: Option<u64> = None;
    let mut retire_after_ms: Option<u64> = None;
    let mut limit: Option<u32> = None;
    let mut include_revoked = false;
    let mut keep_old = false;
    let mut json_output = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" if !json_output => json_output = true,
            "--include-revoked" if !include_revoked => include_revoked = true,
            "--keep-old" if !keep_old => keep_old = true,
            "--read-only" if action.is_none() => action = Some(GitAction::Read),
            "--write" if action.is_none() => action = Some(GitAction::Write),
            "--title" => {
                if !assign_opt(&mut title, args.next()) {
                    return usage();
                }
            }
            "--key" => {
                if !assign_opt(&mut key_inline, args.next()) {
                    return usage();
                }
            }
            "--key-file" => {
                if !assign_opt(&mut key_file, args.next()) {
                    return usage();
                }
            }
            "--repo" => {
                let Some(val) = args
                    .next()
                    .filter(|v| !v.trim().is_empty() && !v.starts_with("--"))
                else {
                    return usage();
                };
                repos.push(val.as_str());
            }
            "--actor" => {
                if !assign_opt(&mut actor, args.next()) {
                    return usage();
                }
            }
            "--owner" => {
                if !assign_opt(&mut owner_override, args.next()) {
                    return usage();
                }
            }
            "--store" | "--db" => {
                if !assign_opt(&mut store, args.next()) {
                    return usage();
                }
            }
            "--id" => {
                if !assign_opt(&mut id_override, args.next()) {
                    return usage();
                }
            }
            "--expires-at-ms" => {
                let Some(v) = args.next().and_then(|s| s.parse::<u64>().ok()) else {
                    return usage();
                };
                if expires_at_ms.replace(v).is_some() {
                    return usage();
                }
            }
            "--active-from-ms" => {
                let Some(v) = args.next().and_then(|s| s.parse::<u64>().ok()) else {
                    return usage();
                };
                if active_from_ms.replace(v).is_some() {
                    return usage();
                }
            }
            "--retire-after-ms" => {
                let Some(v) = args.next().and_then(|s| s.parse::<u64>().ok()) else {
                    return usage();
                };
                if retire_after_ms.replace(v).is_some() {
                    return usage();
                }
            }
            "--limit" => {
                let Some(v) = args
                    .next()
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|&n| (1..=500).contains(&n))
                else {
                    return usage();
                };
                if limit.replace(v).is_some() {
                    return usage();
                }
            }
            value if !value.starts_with('-') => positionals.push(value),
            _ => return usage(),
        }
    }

    let db = store
        .map(PathBuf::from)
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));
    let actor = actor.unwrap_or("local");
    let now = u64::try_from(forge_server::claims::now_ms()).unwrap_or(0);

    let result: Result<Value, String> = (|| match command {
        "add" => {
            if !positionals.is_empty() {
                return Err("unexpected positional arguments".into());
            }
            let title = title.ok_or_else(|| "missing --title".to_owned())?;
            let (public_key, fingerprint) = load_public_key(key_inline, key_file)?;
            let mut store = SqliteStore::open(&db).map_err(|e| e.to_string())?;
            let record = store
                .create_ssh_key(
                    NewSshKey {
                        owner: actor,
                        owner_kind: SshKeyOwnerKind::Person,
                        title,
                        fingerprint: &fingerprint,
                        public_key: &public_key,
                        allowed_repos: &repos,
                        allowed_action: action.unwrap_or(GitAction::Write),
                        expires_at_ms,
                    },
                    now,
                )
                .map_err(|e| e.to_string())?;
            Ok(ssh_key_json(&record))
        }
        "list" => {
            if !positionals.is_empty() {
                return Err("unexpected positional arguments".into());
            }
            if !db.try_exists().map_err(|e| e.to_string())? {
                return Ok(json!([]));
            }
            let store = SqliteStore::open_readonly(&db).map_err(|e| e.to_string())?;
            let items = store
                .list_ssh_keys(
                    Some(actor),
                    Some(SshKeyOwnerKind::Person),
                    None,
                    include_revoked,
                )
                .map_err(|e| e.to_string())?;
            Ok(json!(items.iter().map(ssh_key_json).collect::<Vec<_>>()))
        }
        "show" => {
            let [id] = positionals.as_slice() else {
                return Err("expected key ID".into());
            };
            let store = SqliteStore::open_readonly(&db).map_err(|e| e.to_string())?;
            let record = store
                .get_ssh_key(id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| SshStoreError::NotFound.to_string())?;
            Ok(ssh_key_json(&record))
        }
        "rotate" | "deploy-rotate" => {
            let [id] = positionals.as_slice() else {
                return Err("expected key ID".into());
            };
            let (public_key, fingerprint) = load_public_key(key_inline, key_file)?;
            let mut store = SqliteStore::open(&db).map_err(|e| e.to_string())?;
            let record = store
                .rotate_ssh_key(id, &fingerprint, &public_key, expires_at_ms, !keep_old, now)
                .map_err(|e| e.to_string())?;
            Ok(ssh_key_json(&record))
        }
        "revoke" | "deploy-revoke" => {
            let [id] = positionals.as_slice() else {
                return Err("expected key ID".into());
            };
            let mut store = SqliteStore::open(&db).map_err(|e| e.to_string())?;
            let record = store.revoke_ssh_key(id, now).map_err(|e| e.to_string())?;
            Ok(ssh_key_json(&record))
        }
        "delete" | "deploy-delete" => {
            let [id] = positionals.as_slice() else {
                return Err("expected key ID".into());
            };
            let mut store = SqliteStore::open(&db).map_err(|e| e.to_string())?;
            if !store.delete_ssh_key(id).map_err(|e| e.to_string())? {
                return Err(SshStoreError::NotFound.to_string());
            }
            Ok(json!({"id": id, "deleted": true}))
        }
        "deploy-add" => {
            let [repo] = positionals.as_slice() else {
                return Err("expected OWNER/NAME repository argument".into());
            };
            let title = title.ok_or_else(|| "missing --title".to_owned())?;
            let (public_key, fingerprint) = load_public_key(key_inline, key_file)?;
            let machine_owner = owner_override.unwrap_or(title);
            let mut store = SqliteStore::open(&db).map_err(|e| e.to_string())?;
            let record = store
                .create_ssh_key(
                    NewSshKey {
                        owner: machine_owner,
                        owner_kind: SshKeyOwnerKind::Machine,
                        title,
                        fingerprint: &fingerprint,
                        public_key: &public_key,
                        allowed_repos: &[*repo],
                        allowed_action: action.unwrap_or(GitAction::Read),
                        expires_at_ms,
                    },
                    now,
                )
                .map_err(|e| e.to_string())?;
            Ok(ssh_key_json(&record))
        }
        "deploy-list" => {
            let [repo] = positionals.as_slice() else {
                return Err("expected OWNER/NAME repository argument".into());
            };
            if !db.try_exists().map_err(|e| e.to_string())? {
                return Ok(json!([]));
            }
            let store = SqliteStore::open_readonly(&db).map_err(|e| e.to_string())?;
            let items = store
                .list_ssh_keys(
                    None,
                    Some(SshKeyOwnerKind::Machine),
                    Some(repo),
                    include_revoked,
                )
                .map_err(|e| e.to_string())?;
            Ok(json!(items.iter().map(ssh_key_json).collect::<Vec<_>>()))
        }
        "host-add" => {
            let path = key_file.ok_or_else(|| "missing --key-file".to_owned())?;
            let canonical = fs::canonicalize(path).map_err(|e| e.to_string())?;
            let (algorithm, fingerprint) =
                inspect_host_key_file(&canonical).map_err(|e| e.to_string())?;
            let key_path_str = canonical.to_string_lossy().into_owned();
            let mut store = SqliteStore::open(&db).map_err(|e| e.to_string())?;
            let record = store
                .register_ssh_host_key(
                    NewHostKey {
                        id: id_override,
                        fingerprint: &fingerprint,
                        algorithm: &algorithm,
                        key_path: &key_path_str,
                        active_from_ms: active_from_ms.unwrap_or(now),
                        retire_after_ms,
                    },
                    now,
                )
                .map_err(|e| e.to_string())?;
            Ok(host_key_json(&record))
        }
        "host-list" => {
            if !db.try_exists().map_err(|e| e.to_string())? {
                return Ok(json!([]));
            }
            let store = SqliteStore::open_readonly(&db).map_err(|e| e.to_string())?;
            let items = store.list_ssh_host_keys().map_err(|e| e.to_string())?;
            Ok(json!(items.iter().map(host_key_json).collect::<Vec<_>>()))
        }
        "host-retire" => {
            let [id] = positionals.as_slice() else {
                return Err("expected host key ID".into());
            };
            let retire = retire_after_ms.ok_or_else(|| "missing --retire-after-ms".to_owned())?;
            let mut store = SqliteStore::open(&db).map_err(|e| e.to_string())?;
            let record = store
                .retire_ssh_host_key(id, retire)
                .map_err(|e| e.to_string())?;
            Ok(host_key_json(&record))
        }
        "audit" => {
            if !db.try_exists().map_err(|e| e.to_string())? {
                return Ok(json!([]));
            }
            let store = SqliteStore::open_readonly(&db).map_err(|e| e.to_string())?;
            let items = store
                .list_ssh_audit_events(limit.unwrap_or(50))
                .map_err(|e| e.to_string())?;
            Ok(json!(
                items.iter().map(audit_event_json).collect::<Vec<_>>()
            ))
        }
        _ => Err("unknown ssh-key subcommand".into()),
    })();

    match result {
        Ok(data) => {
            if json_output {
                emit_json(&format!("ssh-key {command}"), true, &data.to_string());
            } else if let Some(items) = data.as_array() {
                if items.is_empty() {
                    println!("No entries.");
                }
                for item in items {
                    println!("{item}");
                }
            } else {
                println!("{data}");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            if json_output {
                emit_json(
                    &format!("ssh-key {command}"),
                    false,
                    &json!({"error": error}).to_string(),
                );
            } else {
                eprintln!("sup ssh-key {command}: {error}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn assign_opt<'a>(slot: &mut Option<&'a str>, value: Option<&'a String>) -> bool {
    if slot.is_some() {
        return false;
    }
    let Some(val) = value.filter(|v| !v.trim().is_empty() && !v.starts_with("--")) else {
        return false;
    };
    *slot = Some(val.as_str());
    true
}

fn load_public_key(inline: Option<&str>, file: Option<&str>) -> Result<(String, String), String> {
    let raw = match (inline, file) {
        (Some(k), None) => k.to_owned(),
        (None, Some(path)) => fs::read_to_string(path).map_err(|e| e.to_string())?,
        _ => return Err("specify exactly one of --key or --key-file".into()),
    };
    parse_openssh_public_key(&raw)
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup ssh-key <add|list|show|rotate|revoke|delete|deploy-add|deploy-list|deploy-rotate|deploy-revoke|deploy-delete|host-add|host-list|host-retire|audit> [OPTIONS] [--store PATH] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
