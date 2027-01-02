//! HTTP API routes and JSON representations for SSH personal keys, repository
//! deploy keys, host keys, and SSH audit events.

use std::path::Path;

use forge_core::git_http::GitAction;
use forge_core::git_ssh::SshKeyOwnerKind;
use forge_store::SqliteStore;
use forge_store::git_ssh::{
    HostKeyRecord, NewSshKey, SshAuditRecord, SshKeyRecord, SshStoreError, git_action_str,
    owner_kind_str, parse_git_action,
};
use serde_json::{Value, json};

use crate::api::http::{Fault, Query, Request, Result, decode};
use crate::git_ssh::parse_openssh_public_key;
use crate::{claims, views};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route<'a> {
    PersonalList,
    PersonalCreate,
    PersonalShow(&'a str),
    PersonalRotate(&'a str),
    PersonalRevoke(&'a str),
    PersonalDelete(&'a str),
    DeployList(&'a str, &'a str),
    DeployCreate(&'a str, &'a str),
    DeployShow(&'a str, &'a str, &'a str),
    DeployRotate(&'a str, &'a str, &'a str),
    DeployRevoke(&'a str, &'a str, &'a str),
    DeployDelete(&'a str, &'a str, &'a str),
    HostKeysList,
    AuditList,
}

pub(crate) fn route<'a>(method: &str, path: &'a str) -> Option<Result<Route<'a>>> {
    if let Some(tail) = ["/api/v1/ssh-keys", "/v1/ssh-keys", "/api/ssh-keys"]
        .into_iter()
        .find_map(|prefix| path.strip_prefix(prefix))
    {
        return Some(match_personal(method, tail));
    }
    if let Some(tail) = [
        "/api/v1/ssh-host-keys",
        "/v1/ssh-host-keys",
        "/api/ssh-host-keys",
    ]
    .into_iter()
    .find_map(|prefix| path.strip_prefix(prefix))
        && tail.is_empty()
    {
        return Some(if method == "GET" {
            Ok(Route::HostKeysList)
        } else {
            Err(method_not_allowed())
        });
    }
    if let Some(tail) = ["/api/v1/ssh-audit", "/v1/ssh-audit", "/api/ssh-audit"]
        .into_iter()
        .find_map(|prefix| path.strip_prefix(prefix))
        && tail.is_empty()
    {
        return Some(if method == "GET" {
            Ok(Route::AuditList)
        } else {
            Err(method_not_allowed())
        });
    }
    let repo_tail = ["/api/v1/repos/", "/v1/repos/", "/api/repos/"]
        .into_iter()
        .find_map(|prefix| path.strip_prefix(prefix))?;
    let parts: Vec<_> = repo_tail.split('/').collect();
    if parts.get(2) != Some(&"deploy-keys") {
        return None;
    }
    let (owner, name) = (parts[0], parts[1]);
    if owner.is_empty() || name.is_empty() {
        return Some(Err(Fault::new(404, "not_found", "unknown API path")));
    }
    use Route::*;
    let (route, allowed) = match &parts[3..] {
        [] => {
            if method == "POST" {
                (DeployCreate(owner, name), "POST")
            } else {
                (DeployList(owner, name), "GET")
            }
        }
        [id] if !id.is_empty() => {
            if method == "DELETE" {
                (DeployDelete(owner, name, id), "DELETE")
            } else {
                (DeployShow(owner, name, id), "GET")
            }
        }
        [id, "rotate"] if !id.is_empty() => (DeployRotate(owner, name, id), "POST"),
        [id, "revoke"] if !id.is_empty() => (DeployRevoke(owner, name, id), "POST"),
        _ => return Some(Err(Fault::new(404, "not_found", "unknown API path"))),
    };
    Some(if method == allowed {
        Ok(route)
    } else {
        Err(method_not_allowed())
    })
}

fn match_personal<'a>(method: &str, tail: &'a str) -> Result<Route<'a>> {
    use Route::*;
    let (route, allowed) = if tail.is_empty() {
        if method == "POST" {
            (PersonalCreate, "POST")
        } else {
            (PersonalList, "GET")
        }
    } else {
        let Some(rest) = tail.strip_prefix('/') else {
            return Err(Fault::new(404, "not_found", "unknown API path"));
        };
        let parts: Vec<_> = rest.split('/').collect();
        match parts.as_slice() {
            [id] if !id.is_empty() => {
                if method == "DELETE" {
                    (PersonalDelete(id), "DELETE")
                } else {
                    (PersonalShow(id), "GET")
                }
            }
            [id, "rotate"] if !id.is_empty() => (PersonalRotate(id), "POST"),
            [id, "revoke"] if !id.is_empty() => (PersonalRevoke(id), "POST"),
            _ => return Err(Fault::new(404, "not_found", "unknown API path")),
        }
    };
    if method == allowed {
        Ok(route)
    } else {
        Err(method_not_allowed())
    }
}

fn method_not_allowed() -> Fault {
    Fault::new(
        405,
        "method_not_allowed",
        "method not supported on this path",
    )
}

pub(crate) fn reply(
    route: Route<'_>,
    db: &Path,
    actor: &str,
    _request: &Request,
    query: Query,
    body: impl FnOnce() -> Result<Value>,
) -> Result<(u16, Value)> {
    use Route::*;
    query.only(match route {
        PersonalList | DeployList(..) => &["actor", "include_revoked"],
        AuditList => &["limit"],
        _ => &["actor"],
    })?;
    let actor = query.get("actor").unwrap_or(actor);
    let now = u64::try_from(claims::now_ms()).unwrap_or(0);

    match route {
        PersonalList => {
            let include_revoked = parse_bool_query(query.get("include_revoked"))?;
            let items = if db.try_exists().map_err(|err| Fault::store(err.into()))? {
                SqliteStore::open_readonly(db)
                    .map_err(Fault::store)?
                    .list_ssh_keys(
                        Some(actor),
                        Some(SshKeyOwnerKind::Person),
                        None,
                        include_revoked,
                    )
                    .map_err(fault)?
            } else {
                Vec::new()
            };
            Ok((
                200,
                views::envelope(
                    "ssh-key list",
                    true,
                    json!({"actor": actor, "items": items.iter().map(ssh_key_json).collect::<Vec<_>>()}),
                ),
            ))
        }
        PersonalShow(id) => {
            let id = decode(id)?;
            let store = SqliteStore::open_readonly(db).map_err(Fault::store)?;
            let key = store
                .get_ssh_key(&id)
                .map_err(fault)?
                .filter(|k| k.owner_kind == SshKeyOwnerKind::Person && k.owner == actor)
                .ok_or_else(|| fault(SshStoreError::NotFound))?;
            Ok((
                200,
                views::envelope("ssh-key show", true, ssh_key_json(&key)),
            ))
        }
        PersonalCreate => {
            let data = body_object(
                body()?,
                &[
                    "title",
                    "public_key",
                    "allowed_repos",
                    "allowed_action",
                    "expires_at_ms",
                ],
            )?;
            let title = required_text(&data, "title")?;
            let (public_key, fingerprint) =
                parse_openssh_public_key(required_text(&data, "public_key")?)
                    .map_err(|_| Fault::bad_request("invalid OpenSSH public key"))?;
            let repos = required_string_list(&data, "allowed_repos")?;
            let repo_refs: Vec<&str> = repos.iter().map(String::as_str).collect();
            let allowed_action = parse_action_field(&data, GitAction::Write)?;
            let expires_at_ms = optional_u64(&data, "expires_at_ms")?;
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            let key = store
                .create_ssh_key(
                    NewSshKey {
                        owner: actor,
                        owner_kind: SshKeyOwnerKind::Person,
                        title,
                        fingerprint: &fingerprint,
                        public_key: &public_key,
                        allowed_repos: &repo_refs,
                        allowed_action,
                        expires_at_ms,
                    },
                    now,
                )
                .map_err(fault)?;
            Ok((
                201,
                views::envelope("ssh-key add", true, ssh_key_json(&key)),
            ))
        }
        PersonalRotate(id) => {
            let id = decode(id)?;
            let data = body_object(body()?, &["public_key", "expires_at_ms", "revoke_old"])?;
            let (public_key, fingerprint) =
                parse_openssh_public_key(required_text(&data, "public_key")?)
                    .map_err(|_| Fault::bad_request("invalid OpenSSH public key"))?;
            let expires_at_ms = optional_u64(&data, "expires_at_ms")?;
            let revoke_old = optional_bool(&data, "revoke_old")?.unwrap_or(true);
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            let existing = store
                .get_ssh_key(&id)
                .map_err(fault)?
                .filter(|k| k.owner_kind == SshKeyOwnerKind::Person && k.owner == actor)
                .ok_or_else(|| fault(SshStoreError::NotFound))?;
            let rotated = store
                .rotate_ssh_key(
                    &existing.id,
                    &fingerprint,
                    &public_key,
                    expires_at_ms,
                    revoke_old,
                    now,
                )
                .map_err(fault)?;
            Ok((
                200,
                views::envelope("ssh-key rotate", true, ssh_key_json(&rotated)),
            ))
        }
        PersonalRevoke(id) => {
            let id = decode(id)?;
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            let existing = store
                .get_ssh_key(&id)
                .map_err(fault)?
                .filter(|k| k.owner_kind == SshKeyOwnerKind::Person && k.owner == actor)
                .ok_or_else(|| fault(SshStoreError::NotFound))?;
            let revoked = store.revoke_ssh_key(&existing.id, now).map_err(fault)?;
            Ok((
                200,
                views::envelope("ssh-key revoke", true, ssh_key_json(&revoked)),
            ))
        }
        PersonalDelete(id) => {
            let id = decode(id)?;
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            let existing = store
                .get_ssh_key(&id)
                .map_err(fault)?
                .filter(|k| k.owner_kind == SshKeyOwnerKind::Person && k.owner == actor)
                .ok_or_else(|| fault(SshStoreError::NotFound))?;
            store.delete_ssh_key(&existing.id).map_err(fault)?;
            Ok((
                200,
                views::envelope(
                    "ssh-key delete",
                    true,
                    json!({"id": existing.id, "deleted": true}),
                ),
            ))
        }
        DeployList(owner, name) => {
            let repo = format!("{}/{}", decode(owner)?, decode(name)?);
            let include_revoked = parse_bool_query(query.get("include_revoked"))?;
            let items = if db.try_exists().map_err(|err| Fault::store(err.into()))? {
                SqliteStore::open_readonly(db)
                    .map_err(Fault::store)?
                    .list_ssh_keys(
                        None,
                        Some(SshKeyOwnerKind::Machine),
                        Some(&repo),
                        include_revoked,
                    )
                    .map_err(fault)?
            } else {
                Vec::new()
            };
            Ok((
                200,
                views::envelope(
                    "ssh-key deploy-list",
                    true,
                    json!({"repo": repo, "items": items.iter().map(ssh_key_json).collect::<Vec<_>>()}),
                ),
            ))
        }
        DeployShow(owner, name, id) => {
            let repo = format!("{}/{}", decode(owner)?, decode(name)?);
            let id = decode(id)?;
            let store = SqliteStore::open_readonly(db).map_err(Fault::store)?;
            let key = store
                .get_ssh_key(&id)
                .map_err(fault)?
                .filter(|k| {
                    k.owner_kind == SshKeyOwnerKind::Machine
                        && k.allowed_repos.iter().any(|r| r == &repo)
                })
                .ok_or_else(|| fault(SshStoreError::NotFound))?;
            Ok((
                200,
                views::envelope("ssh-key deploy-show", true, ssh_key_json(&key)),
            ))
        }
        DeployCreate(owner, name) => {
            let repo = format!("{}/{}", decode(owner)?, decode(name)?);
            let data = body_object(
                body()?,
                &[
                    "title",
                    "owner",
                    "public_key",
                    "allowed_action",
                    "expires_at_ms",
                ],
            )?;
            let title = required_text(&data, "title")?;
            let machine_owner = optional_text(&data, "owner")?.unwrap_or(title);
            let (public_key, fingerprint) =
                parse_openssh_public_key(required_text(&data, "public_key")?)
                    .map_err(|_| Fault::bad_request("invalid OpenSSH public key"))?;
            let allowed_action = parse_action_field(&data, GitAction::Read)?;
            let expires_at_ms = optional_u64(&data, "expires_at_ms")?;
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            let key = store
                .create_ssh_key(
                    NewSshKey {
                        owner: machine_owner,
                        owner_kind: SshKeyOwnerKind::Machine,
                        title,
                        fingerprint: &fingerprint,
                        public_key: &public_key,
                        allowed_repos: &[repo.as_str()],
                        allowed_action,
                        expires_at_ms,
                    },
                    now,
                )
                .map_err(fault)?;
            Ok((
                201,
                views::envelope("ssh-key deploy-add", true, ssh_key_json(&key)),
            ))
        }
        DeployRotate(owner, name, id) => {
            let repo = format!("{}/{}", decode(owner)?, decode(name)?);
            let id = decode(id)?;
            let data = body_object(body()?, &["public_key", "expires_at_ms", "revoke_old"])?;
            let (public_key, fingerprint) =
                parse_openssh_public_key(required_text(&data, "public_key")?)
                    .map_err(|_| Fault::bad_request("invalid OpenSSH public key"))?;
            let expires_at_ms = optional_u64(&data, "expires_at_ms")?;
            let revoke_old = optional_bool(&data, "revoke_old")?.unwrap_or(true);
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            let existing = store
                .get_ssh_key(&id)
                .map_err(fault)?
                .filter(|k| {
                    k.owner_kind == SshKeyOwnerKind::Machine
                        && k.allowed_repos.iter().any(|r| r == &repo)
                })
                .ok_or_else(|| fault(SshStoreError::NotFound))?;
            let rotated = store
                .rotate_ssh_key(
                    &existing.id,
                    &fingerprint,
                    &public_key,
                    expires_at_ms,
                    revoke_old,
                    now,
                )
                .map_err(fault)?;
            Ok((
                200,
                views::envelope("ssh-key deploy-rotate", true, ssh_key_json(&rotated)),
            ))
        }
        DeployRevoke(owner, name, id) => {
            let repo = format!("{}/{}", decode(owner)?, decode(name)?);
            let id = decode(id)?;
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            let existing = store
                .get_ssh_key(&id)
                .map_err(fault)?
                .filter(|k| {
                    k.owner_kind == SshKeyOwnerKind::Machine
                        && k.allowed_repos.iter().any(|r| r == &repo)
                })
                .ok_or_else(|| fault(SshStoreError::NotFound))?;
            let revoked = store.revoke_ssh_key(&existing.id, now).map_err(fault)?;
            Ok((
                200,
                views::envelope("ssh-key deploy-revoke", true, ssh_key_json(&revoked)),
            ))
        }
        DeployDelete(owner, name, id) => {
            let repo = format!("{}/{}", decode(owner)?, decode(name)?);
            let id = decode(id)?;
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            let existing = store
                .get_ssh_key(&id)
                .map_err(fault)?
                .filter(|k| {
                    k.owner_kind == SshKeyOwnerKind::Machine
                        && k.allowed_repos.iter().any(|r| r == &repo)
                })
                .ok_or_else(|| fault(SshStoreError::NotFound))?;
            store.delete_ssh_key(&existing.id).map_err(fault)?;
            Ok((
                200,
                views::envelope(
                    "ssh-key deploy-delete",
                    true,
                    json!({"id": existing.id, "deleted": true}),
                ),
            ))
        }
        HostKeysList => {
            let items = if db.try_exists().map_err(|err| Fault::store(err.into()))? {
                SqliteStore::open_readonly(db)
                    .map_err(Fault::store)?
                    .list_ssh_host_keys()
                    .map_err(fault)?
            } else {
                Vec::new()
            };
            Ok((
                200,
                views::envelope(
                    "ssh-key host-list",
                    true,
                    json!({"items": items.iter().map(host_key_json).collect::<Vec<_>>()}),
                ),
            ))
        }
        AuditList => {
            let limit = match query.get("limit") {
                None => 50u32,
                Some(raw) => raw
                    .parse::<u32>()
                    .ok()
                    .filter(|&n| (1..=500).contains(&n))
                    .ok_or_else(|| Fault::bad_request("limit must be between 1 and 500"))?,
            };
            let items = if db.try_exists().map_err(|err| Fault::store(err.into()))? {
                SqliteStore::open_readonly(db)
                    .map_err(Fault::store)?
                    .list_ssh_audit_events(limit)
                    .map_err(fault)?
            } else {
                Vec::new()
            };
            Ok((
                200,
                views::envelope(
                    "ssh-key audit",
                    true,
                    json!({"items": items.iter().map(audit_event_json).collect::<Vec<_>>()}),
                ),
            ))
        }
    }
}

pub fn ssh_key_json(key: &SshKeyRecord) -> Value {
    json!({
        "id": key.id,
        "owner": key.owner,
        "owner_kind": owner_kind_str(key.owner_kind),
        "title": key.title,
        "fingerprint": key.fingerprint,
        "allowed_repos": key.allowed_repos,
        "allowed_action": git_action_str(key.allowed_action),
        "created_at_ms": key.created_at_ms,
        "expires_at_ms": key.expires_at_ms,
        "revoked_at_ms": key.revoked_at_ms,
        "last_used_at_ms": key.last_used_at_ms,
        "rotated_from_id": key.rotated_from_id,
    })
}

pub fn host_key_json(key: &HostKeyRecord) -> Value {
    json!({
        "id": key.id,
        "fingerprint": key.fingerprint,
        "algorithm": key.algorithm,
        "key_path": key.key_path,
        "active_from_ms": key.active_from_ms,
        "retire_after_ms": key.retire_after_ms,
        "created_at_ms": key.created_at_ms,
    })
}

pub fn audit_event_json(event: &SshAuditRecord) -> Value {
    json!({
        "seq": event.seq,
        "timestamp_ms": event.timestamp_ms,
        "remote_addr": event.remote_addr,
        "key_id": event.key_id,
        "actor": event.actor,
        "repo": event.repo,
        "action": event.action.map(git_action_str),
        "allowed": event.allowed,
        "refusal": event.refusal,
    })
}

fn parse_bool_query(value: Option<&str>) -> Result<bool> {
    match value {
        None | Some("false" | "0") => Ok(false),
        Some("true" | "1") => Ok(true),
        Some(_) => Err(Fault::bad_request("include_revoked must be true or false")),
    }
}

fn body_object(value: Value, allowed: &[&str]) -> Result<Value> {
    if value
        .as_object()
        .is_some_and(|object| object.keys().all(|key| allowed.contains(&key.as_str())))
    {
        Ok(value)
    } else {
        Err(Fault::bad_request(
            "expected an SSH key request object with supported fields",
        ))
    }
}

fn optional_text<'a>(data: &'a Value, key: &str) -> Result<Option<&'a str>> {
    data.get(key)
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| Fault::bad_request("expected string field"))
        })
        .transpose()
}

fn required_text<'a>(data: &'a Value, key: &str) -> Result<&'a str> {
    optional_text(data, key)?.ok_or_else(|| Fault::bad_request("missing required string field"))
}

fn optional_u64(data: &Value, key: &str) -> Result<Option<u64>> {
    match data.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| Fault::bad_request("expected non-negative integer timestamp")),
    }
}

fn optional_bool(data: &Value, key: &str) -> Result<Option<bool>> {
    match data.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_bool()
            .map(Some)
            .ok_or_else(|| Fault::bad_request("expected boolean field")),
    }
}

fn required_string_list(data: &Value, key: &str) -> Result<Vec<String>> {
    let Some(arr) = data.get(key).and_then(Value::as_array) else {
        return Err(Fault::bad_request(
            "allowed_repos must be an array of strings",
        ));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(text) = item.as_str() else {
            return Err(Fault::bad_request("allowed_repos entries must be strings"));
        };
        out.push(text.to_owned());
    }
    Ok(out)
}

fn parse_action_field(data: &Value, default: GitAction) -> Result<GitAction> {
    match optional_text(data, "allowed_action")? {
        None => Ok(default),
        Some(raw) => parse_git_action(raw)
            .ok_or_else(|| Fault::bad_request("allowed_action must be read or write")),
    }
}

fn fault(error: SshStoreError) -> Fault {
    match error {
        SshStoreError::NotFound => Fault::new(404, "not_found", "SSH key not found"),
        SshStoreError::DuplicateFingerprint => Fault::new(
            409,
            "duplicate_fingerprint",
            "an SSH key with this fingerprint already exists",
        ),
        SshStoreError::InvalidInput(_) => Fault::bad_request("invalid SSH key request"),
        SshStoreError::Store(err) => Fault::store(err),
    }
}
