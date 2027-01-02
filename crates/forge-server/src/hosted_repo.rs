//! Local repository management shared by the API, web app and CLI output.

use std::fmt::Write as _;
use std::path::Path;

use forge_core::hosted_repo::{
    HostedRepo, HostedRepoId, RepoLimits, RepoRuleError, RepoVisibility,
};
use forge_store::SqliteStore;
use forge_store::hosted_repo::{HostedRepoError, NewHostedRepo, RestoreTarget};
use forge_store::write_policy::{
    PolicyAuditFilter, StoredPolicyAuditEvent, StoredRefProtectionRule, StoredWritePolicy,
    audit_outcome_as_str, parse_audit_outcome, parse_write_path_str, validate_rule_name,
    validate_rule_pattern,
};
use serde_json::{Value, json};

use crate::api::http::{Fault, Query, Request, Result, decode};
use crate::{claims, views};

const MAX_AUDIT_PAGE: usize = 100;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route<'a> {
    List,
    Create,
    Show(&'a str, &'a str),
    Rename(&'a str, &'a str),
    Archive(&'a str, &'a str),
    Unarchive(&'a str, &'a str),
    Delete(&'a str, &'a str),
    RestoreName(&'a str, &'a str),
    RestoreId(&'a str),
    GetWritePolicy(&'a str, &'a str),
    UpdateWritePolicy(&'a str, &'a str),
    CreateWritePolicyRule(&'a str, &'a str),
    UpdateWritePolicyRule(&'a str, &'a str, &'a str),
    DeleteWritePolicyRule(&'a str, &'a str, &'a str),
    ListPolicyAudit(&'a str, &'a str),
}

pub(crate) fn route<'a>(method: &str, path: &'a str) -> Option<Result<Route<'a>>> {
    let tail = ["/api/v1/repos", "/v1/repos", "/api/repos"]
        .into_iter()
        .find_map(|prefix| path.strip_prefix(prefix))?;
    use Route::*;
    let (route, allowed) = if tail.is_empty() {
        if method == "POST" {
            (Create, "POST")
        } else {
            (List, "GET")
        }
    } else {
        let parts: Vec<_> = tail.strip_prefix('/')?.split('/').collect();
        match parts.as_slice() {
            [owner, name] if !owner.is_empty() && !name.is_empty() => {
                if method == "DELETE" {
                    (Delete(owner, name), "DELETE")
                } else {
                    (Show(owner, name), "GET")
                }
            }
            ["id", id, "restore"]
                if id.len() == 32
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')) =>
            {
                (RestoreId(id), "POST")
            }
            [owner, name, "rename"] => (Rename(owner, name), "POST"),
            [owner, name, "archive"] => (Archive(owner, name), "POST"),
            [owner, name, "unarchive"] => (Unarchive(owner, name), "POST"),
            [owner, name, "restore"] => (RestoreName(owner, name), "POST"),
            [owner, name, "write-policy"] if !owner.is_empty() && !name.is_empty() => {
                if method == "PUT" {
                    (UpdateWritePolicy(owner, name), "PUT")
                } else {
                    (GetWritePolicy(owner, name), "GET")
                }
            }
            [owner, name, "write-policy", "rules"] if !owner.is_empty() && !name.is_empty() => {
                (CreateWritePolicyRule(owner, name), "POST")
            }
            [owner, name, "write-policy", "rules", rule_name]
                if !owner.is_empty() && !name.is_empty() && !rule_name.is_empty() =>
            {
                if method == "DELETE" {
                    (DeleteWritePolicyRule(owner, name, rule_name), "DELETE")
                } else {
                    (UpdateWritePolicyRule(owner, name, rule_name), "PUT")
                }
            }
            [owner, name, "policy-audit"] if !owner.is_empty() && !name.is_empty() => {
                (ListPolicyAudit(owner, name), "GET")
            }
            _ => return Some(Err(Fault::new(404, "not_found", "unknown API path"))),
        }
    };
    Some(if method == allowed {
        Ok(route)
    } else {
        Err(Fault::new(
            405,
            "method_not_allowed",
            "method not supported on this path",
        ))
    })
}

pub(crate) fn reply(
    route: Route<'_>,
    db: &Path,
    actor: &str,
    request: &Request,
    query: Query,
    body: impl FnOnce() -> Result<Value>,
) -> Result<(u16, Value)> {
    use Route::*;
    query.only(match route {
        List => &["actor", "include_deleted"],
        Rename(..)
        | Archive(..)
        | Unarchive(..)
        | Delete(..)
        | UpdateWritePolicy(..)
        | CreateWritePolicyRule(..)
        | UpdateWritePolicyRule(..)
        | DeleteWritePolicyRule(..) => &["actor", "expected_id"],
        ListPolicyAudit(..) => &[
            "actor",
            "limit",
            "cursor",
            "outcome",
            "write_path",
            "ref_name",
        ],
        _ => &["actor"],
    })?;
    let data = match route {
        List => {
            let include_deleted = match query.get("include_deleted") {
                None | Some("false" | "0") => false,
                Some("true" | "1") => true,
                Some(_) => return Err(Fault::bad_request("include_deleted must be true or false")),
            };
            let items = if db.try_exists().map_err(|err| Fault::store(err.into()))? {
                SqliteStore::open_readonly(db)
                    .map_err(Fault::store)?
                    .list_hosted_repos(actor, include_deleted)
                    .map_err(fault)?
            } else {
                Vec::new()
            };
            return Ok((
                200,
                views::envelope(
                    "repo list",
                    true,
                    json!({"actor": actor, "items": items.iter().map(repo_json).collect::<Vec<_>>()}),
                ),
            ));
        }
        Show(owner, name) => {
            let (owner, name) = (decode(owner)?, decode(name)?);
            if !db.try_exists().map_err(|err| Fault::store(err.into()))? {
                return Err(fault(HostedRepoError::NotFound));
            }
            let lookup = SqliteStore::open_readonly(db)
                .map_err(Fault::store)?
                .get_hosted_repo(actor, &owner, &name)
                .map_err(fault)?;
            return Ok((
                200,
                views::envelope("repo show", true, lookup_json(&lookup)),
            ));
        }
        GetWritePolicy(owner, name) => {
            let (owner, name) = (decode(owner)?, decode(name)?);
            if !db.try_exists().map_err(|err| Fault::store(err.into()))? {
                return Err(fault(HostedRepoError::NotFound));
            }
            let store = SqliteStore::open_readonly(db).map_err(Fault::store)?;
            let lookup = store.get_hosted_repo(actor, &owner, &name).map_err(fault)?;
            let policy = store
                .get_write_policy(&lookup.repo.id)
                .map_err(Fault::store)?;
            return Ok((
                200,
                views::envelope(
                    "repo policy show",
                    true,
                    write_policy_json(&lookup.repo.id, &policy),
                ),
            ));
        }
        ListPolicyAudit(owner, name) => {
            let (owner, name) = (decode(owner)?, decode(name)?);
            let limit = query.sequence("limit")?.unwrap_or(MAX_AUDIT_PAGE as i64);
            if !(1..=MAX_AUDIT_PAGE as i64).contains(&limit) {
                return Err(Fault::bad_request("limit must be between 1 and 100"));
            }
            let after_id = query
                .get("cursor")
                .map(|raw| {
                    decode_audit_cursor(raw).ok_or_else(|| Fault::bad_request("invalid cursor"))
                })
                .transpose()?;
            let outcome = query
                .get("outcome")
                .map(|raw| {
                    parse_audit_outcome(raw)
                        .ok_or_else(|| Fault::bad_request("invalid audit outcome filter"))
                })
                .transpose()?;
            let write_path = query
                .get("write_path")
                .map(|raw| {
                    parse_write_path_str(raw)
                        .ok_or_else(|| Fault::bad_request("invalid write_path filter"))
                })
                .transpose()?;
            let ref_name = query
                .get("ref_name")
                .map(|raw| {
                    if raw.is_empty() {
                        Err(Fault::bad_request("ref_name filter must not be empty"))
                    } else {
                        Ok(raw)
                    }
                })
                .transpose()?;
            if !db.try_exists().map_err(|err| Fault::store(err.into()))? {
                return Err(fault(HostedRepoError::NotFound));
            }
            let store = SqliteStore::open_readonly(db).map_err(Fault::store)?;
            let lookup = store.get_hosted_repo(actor, &owner, &name).map_err(fault)?;
            let limit = limit as usize;
            let mut events = store
                .query_policy_audit_events(
                    &lookup.repo.id.0,
                    &PolicyAuditFilter {
                        outcome,
                        write_path,
                        ref_name,
                        after_id,
                        limit: Some(limit + 1),
                    },
                )
                .map_err(Fault::store)?;
            let has_more = events.len() > limit;
            events.truncate(limit);
            let next_cursor =
                has_more.then(|| encode_audit_cursor(events.last().expect("nonempty page").id));
            return Ok((
                200,
                views::envelope(
                    "repo audit",
                    true,
                    json!({
                        "repo_id": lookup.repo.id.0,
                        "items": events.iter().map(policy_audit_event_json).collect::<Vec<_>>(),
                        "next_cursor": next_cursor,
                        "has_more": has_more,
                    }),
                ),
            ));
        }
        Create => body_object(body()?, &["owner", "name", "description", "visibility"])?,
        Rename(..) => body_object(body()?, &["new_name"])?,
        RestoreName(..) | RestoreId(_)
            if request
                .header("content-length")
                .is_some_and(|length| length != "0") =>
        {
            body_object(body()?, &["new_name"])?
        }
        UpdateWritePolicy(..) => body_object(
            body()?,
            &[
                "default_max_push_bytes",
                "default_max_blob_bytes",
                "scan_secrets_globally",
                "allow_owner_override",
            ],
        )?,
        CreateWritePolicyRule(..) | UpdateWritePolicyRule(..) => body_object(
            body()?,
            &[
                "name",
                "pattern",
                "allow_direct_push",
                "allow_force_push",
                "allow_delete",
                "require_signature",
                "max_push_bytes",
                "max_blob_bytes",
                "scan_secrets",
                "priority",
            ],
        )?,
        _ => json!({}),
    };
    let mut store = SqliteStore::open(db).map_err(Fault::store)?;
    if let UpdateWritePolicy(owner, name)
    | CreateWritePolicyRule(owner, name)
    | UpdateWritePolicyRule(owner, name, _)
    | DeleteWritePolicyRule(owner, name, _) = route
    {
        let (owner, name) = (decode(owner)?, decode(name)?);
        let current = store.get_hosted_repo(actor, &owner, &name).map_err(fault)?;
        if let Some(expected) = query.get("expected_id")
            && current.repo.id.0 != expected
        {
            return Err(fault(HostedRepoError::NotFound));
        }
        if !current.repo.owner.eq_ignore_ascii_case(actor) {
            return Err(fault(HostedRepoError::NotFound));
        }
        let now = claims::now_ms();
        return match route {
            UpdateWritePolicy(..) => {
                let existing = store
                    .get_write_policy(&current.repo.id)
                    .map_err(Fault::store)?;
                let default_max_push = match optional_nullable_u64(&data, "default_max_push_bytes")?
                {
                    FieldPatch::Missing => existing.default_max_push_bytes,
                    FieldPatch::Clear => None,
                    FieldPatch::Set(v) => Some(v),
                };
                let default_max_blob = match optional_nullable_u64(&data, "default_max_blob_bytes")?
                {
                    FieldPatch::Missing => existing.default_max_blob_bytes,
                    FieldPatch::Clear => None,
                    FieldPatch::Set(v) => Some(v),
                };
                let scan_secrets_globally = optional_bool(&data, "scan_secrets_globally")?
                    .unwrap_or(existing.scan_secrets_globally);
                let allow_owner_override = optional_bool(&data, "allow_owner_override")?
                    .unwrap_or(existing.allow_owner_override);
                let updated = store
                    .update_write_policy_defaults(
                        &current.repo.id,
                        default_max_push,
                        default_max_blob,
                        scan_secrets_globally,
                        allow_owner_override,
                        now,
                    )
                    .map_err(policy_store_fault)?;
                Ok((
                    200,
                    views::envelope(
                        "repo policy set",
                        true,
                        write_policy_json(&current.repo.id, &updated),
                    ),
                ))
            }
            CreateWritePolicyRule(..) => {
                let rule_name = optional_text(&data, "name")?
                    .ok_or_else(|| Fault::bad_request("missing rule name"))?;
                validate_rule_name(rule_name).map_err(Fault::bad_request)?;
                let pattern = optional_text(&data, "pattern")?
                    .ok_or_else(|| Fault::bad_request("missing rule pattern"))?;
                validate_rule_pattern(pattern).map_err(Fault::bad_request)?;
                let rule = StoredRefProtectionRule {
                    name: rule_name.to_owned(),
                    pattern: pattern.to_owned(),
                    allow_direct_push: optional_bool(&data, "allow_direct_push")?.unwrap_or(true),
                    allow_force_push: optional_bool(&data, "allow_force_push")?.unwrap_or(false),
                    allow_delete: optional_bool(&data, "allow_delete")?.unwrap_or(false),
                    require_signature: optional_bool(&data, "require_signature")?.unwrap_or(false),
                    max_push_bytes: match optional_nullable_u64(&data, "max_push_bytes")? {
                        FieldPatch::Missing | FieldPatch::Clear => None,
                        FieldPatch::Set(v) => Some(v),
                    },
                    max_blob_bytes: match optional_nullable_u64(&data, "max_blob_bytes")? {
                        FieldPatch::Missing | FieldPatch::Clear => None,
                        FieldPatch::Set(v) => Some(v),
                    },
                    scan_secrets: optional_bool(&data, "scan_secrets")?.unwrap_or(true),
                    priority: optional_i64(&data, "priority")?.unwrap_or(0),
                };
                let Some(created) = store
                    .create_ref_protection_rule(&current.repo.id, &rule)
                    .map_err(policy_store_fault)?
                else {
                    return Err(Fault::new(
                        409,
                        "rule_exists",
                        "ref protection rule already exists",
                    ));
                };
                Ok((
                    201,
                    views::envelope(
                        "repo policy rule add",
                        true,
                        ref_protection_rule_json(&created),
                    ),
                ))
            }
            UpdateWritePolicyRule(_, _, rule_name) => {
                let rule_name = decode(rule_name)?;
                let existing_policy = store
                    .get_write_policy(&current.repo.id)
                    .map_err(Fault::store)?;
                let Some(existing) = existing_policy
                    .rules
                    .into_iter()
                    .find(|rule| rule.name == rule_name)
                else {
                    return Err(Fault::new(
                        404,
                        "not_found",
                        "ref protection rule not found",
                    ));
                };
                let new_name = optional_text(&data, "name")?.unwrap_or(&rule_name);
                if new_name != rule_name {
                    return Err(Fault::bad_request("rule name in body must match URL path"));
                }
                let pattern = optional_text(&data, "pattern")?.unwrap_or(&existing.pattern);
                validate_rule_pattern(pattern).map_err(Fault::bad_request)?;
                let updated_rule = StoredRefProtectionRule {
                    name: existing.name,
                    pattern: pattern.to_owned(),
                    allow_direct_push: optional_bool(&data, "allow_direct_push")?
                        .unwrap_or(existing.allow_direct_push),
                    allow_force_push: optional_bool(&data, "allow_force_push")?
                        .unwrap_or(existing.allow_force_push),
                    allow_delete: optional_bool(&data, "allow_delete")?
                        .unwrap_or(existing.allow_delete),
                    require_signature: optional_bool(&data, "require_signature")?
                        .unwrap_or(existing.require_signature),
                    max_push_bytes: match optional_nullable_u64(&data, "max_push_bytes")? {
                        FieldPatch::Missing => existing.max_push_bytes,
                        FieldPatch::Clear => None,
                        FieldPatch::Set(v) => Some(v),
                    },
                    max_blob_bytes: match optional_nullable_u64(&data, "max_blob_bytes")? {
                        FieldPatch::Missing => existing.max_blob_bytes,
                        FieldPatch::Clear => None,
                        FieldPatch::Set(v) => Some(v),
                    },
                    scan_secrets: optional_bool(&data, "scan_secrets")?
                        .unwrap_or(existing.scan_secrets),
                    priority: optional_i64(&data, "priority")?.unwrap_or(existing.priority),
                };
                let Some(saved) = store
                    .update_ref_protection_rule(&current.repo.id, &rule_name, &updated_rule)
                    .map_err(policy_store_fault)?
                else {
                    return Err(Fault::new(
                        404,
                        "not_found",
                        "ref protection rule not found",
                    ));
                };
                Ok((
                    200,
                    views::envelope(
                        "repo policy rule update",
                        true,
                        ref_protection_rule_json(&saved),
                    ),
                ))
            }
            DeleteWritePolicyRule(_, _, rule_name) => {
                let rule_name = decode(rule_name)?;
                if !store
                    .delete_ref_protection_rule(&current.repo.id, &rule_name)
                    .map_err(Fault::store)?
                {
                    return Err(Fault::new(
                        404,
                        "not_found",
                        "ref protection rule not found",
                    ));
                }
                Ok((
                    200,
                    views::envelope(
                        "repo policy rule remove",
                        true,
                        json!({"name": rule_name, "deleted": true}),
                    ),
                ))
            }
            _ => unreachable!(),
        };
    }
    if let Some(expected) = query.get("expected_id")
        && let Rename(owner, name)
        | Archive(owner, name)
        | Unarchive(owner, name)
        | Delete(owner, name) = route
    {
        let current = store
            .get_hosted_repo(actor, &decode(owner)?, &decode(name)?)
            .map_err(fault)?;
        if current.repo.id.0 != expected {
            return Err(fault(HostedRepoError::NotFound));
        }
    }
    let now = claims::now_ms();
    let limits = RepoLimits::default();
    let repo = match route {
        Create => {
            let visibility = match optional_text(&data, "visibility")? {
                None | Some("private") => RepoVisibility::Private,
                Some("public") => RepoVisibility::Public,
                _ => return Err(Fault::bad_request("visibility must be private or public")),
            };
            store.create_hosted_repo(
                actor,
                NewHostedRepo {
                    owner: optional_text(&data, "owner")?.unwrap_or(actor),
                    name: required_text(&data, "name")?,
                    visibility,
                    description: optional_text(&data, "description")?.unwrap_or_default(),
                },
                limits,
                now,
            )
        }
        Rename(owner, name) => store.rename_hosted_repo(
            actor,
            &decode(owner)?,
            &decode(name)?,
            required_text(&data, "new_name")?,
            now,
        ),
        Archive(owner, name) => {
            store.archive_hosted_repo(actor, &decode(owner)?, &decode(name)?, now)
        }
        Unarchive(owner, name) => {
            store.unarchive_hosted_repo(actor, &decode(owner)?, &decode(name)?, now)
        }
        Delete(owner, name) => {
            store.delete_hosted_repo(actor, &decode(owner)?, &decode(name)?, now)
        }
        RestoreName(owner, name) => store.restore_hosted_repo(
            actor,
            RestoreTarget::Name {
                owner: &decode(owner)?,
                name: &decode(name)?,
            },
            optional_text(&data, "new_name")?,
            limits,
            now,
        ),
        RestoreId(id) => store.restore_hosted_repo(
            actor,
            RestoreTarget::Id(&HostedRepoId(decode(id)?)),
            optional_text(&data, "new_name")?,
            limits,
            now,
        ),
        List
        | Show(..)
        | GetWritePolicy(..)
        | UpdateWritePolicy(..)
        | CreateWritePolicyRule(..)
        | UpdateWritePolicyRule(..)
        | DeleteWritePolicyRule(..)
        | ListPolicyAudit(..) => unreachable!(),
    }
    .map_err(fault)?;
    Ok((
        if route == Create { 201 } else { 200 },
        views::envelope("repo", true, repo_json(&repo)),
    ))
}

enum FieldPatch<T> {
    Missing,
    Clear,
    Set(T),
}

fn optional_bool(data: &Value, key: &str) -> Result<Option<bool>> {
    data.get(key)
        .map(|value| {
            value
                .as_bool()
                .ok_or_else(|| Fault::bad_request("expected boolean field"))
        })
        .transpose()
}

fn optional_i64(data: &Value, key: &str) -> Result<Option<i64>> {
    data.get(key)
        .map(|value| {
            value
                .as_i64()
                .ok_or_else(|| Fault::bad_request("expected integer field"))
        })
        .transpose()
}

fn optional_nullable_u64(data: &Value, key: &str) -> Result<FieldPatch<u64>> {
    let Some(value) = data.get(key) else {
        return Ok(FieldPatch::Missing);
    };
    if value.is_null() {
        return Ok(FieldPatch::Clear);
    }
    let Some(num) = value.as_u64() else {
        return Err(Fault::bad_request(
            "byte limit must be a non-negative integer or null",
        ));
    };
    if i64::try_from(num).is_err() {
        return Err(Fault::bad_request("policy byte limit exceeds SQLite range"));
    }
    Ok(FieldPatch::Set(num))
}

fn policy_store_fault(error: forge_store::StoreError) -> Fault {
    match error {
        forge_store::StoreError::InvalidInput(_) => Fault::bad_request("invalid write policy"),
        other => Fault::store(other),
    }
}

pub fn encode_audit_cursor(id: i64) -> String {
    let key = format!("{id:019}");
    key.bytes().fold(String::new(), |mut encoded, byte| {
        write!(encoded, "{byte:02x}").expect("write to String");
        encoded
    })
}

pub fn decode_audit_cursor(value: &str) -> Option<i64> {
    if value.is_empty()
        || !value.len().is_multiple_of(2)
        || !value.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let bytes = (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16))
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()?;
    let text = String::from_utf8(bytes).ok()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<i64>().ok()
}

pub fn ref_protection_rule_json(rule: &StoredRefProtectionRule) -> Value {
    json!({
        "name": rule.name,
        "pattern": rule.pattern,
        "allow_direct_push": rule.allow_direct_push,
        "allow_force_push": rule.allow_force_push,
        "allow_delete": rule.allow_delete,
        "require_signature": rule.require_signature,
        "max_push_bytes": rule.max_push_bytes,
        "max_blob_bytes": rule.max_blob_bytes,
        "scan_secrets": rule.scan_secrets,
        "priority": rule.priority,
    })
}

pub fn write_policy_json(repo_id: &HostedRepoId, policy: &StoredWritePolicy) -> Value {
    json!({
        "repo_id": repo_id.0,
        "default_max_push_bytes": policy.default_max_push_bytes,
        "default_max_blob_bytes": policy.default_max_blob_bytes,
        "scan_secrets_globally": policy.scan_secrets_globally,
        "allow_owner_override": policy.allow_owner_override,
        "rules": policy.rules.iter().map(ref_protection_rule_json).collect::<Vec<_>>(),
    })
}

pub fn policy_audit_event_json(event: &StoredPolicyAuditEvent) -> Value {
    json!({
        "id": event.id,
        "repo_id": event.repo_id,
        "write_path": event.write_path.as_str(),
        "actor": event.actor,
        "ref_name": event.ref_name,
        "outcome": audit_outcome_as_str(event.outcome),
        "rule": event.rule,
        "detail": views::redact_secrets(&event.detail),
        "created_at_ms": event.created_at_ms,
    })
}

fn body_object(value: Value, allowed: &[&str]) -> Result<Value> {
    if value
        .as_object()
        .is_some_and(|object| object.keys().all(|key| allowed.contains(&key.as_str())))
    {
        Ok(value)
    } else {
        Err(Fault::bad_request(
            "expected a repository request object with supported fields",
        ))
    }
}

fn optional_text<'a>(data: &'a Value, key: &str) -> Result<Option<&'a str>> {
    data.get(key)
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| Fault::bad_request("expected string fields"))
        })
        .transpose()
}

fn required_text<'a>(data: &'a Value, key: &str) -> Result<&'a str> {
    optional_text(data, key)?.ok_or_else(|| Fault::bad_request("missing repository name"))
}

fn fault(error: HostedRepoError) -> Fault {
    use HostedRepoError::*;
    match error {
        NotFound => Fault::new(404, "not_found", "repository not found"),
        NameTaken => Fault::new(409, "name_taken", "repository name is already in use"),
        InvalidState => Fault::new(
            409,
            "invalid_state",
            "repository is not in the required state",
        ),
        RecoveryExpired => Fault::new(
            409,
            "recovery_expired",
            "repository recovery period has expired",
        ),
        AmbiguousDeletedName => Fault::new(
            409,
            "ambiguous_name",
            "multiple deleted repositories have this name; use the repository ID",
        ),
        Rule(RepoRuleError::InvalidName) => Fault::bad_request("invalid repository or owner name"),
        Rule(RepoRuleError::CountLimit) => {
            Fault::new(409, "count_limit", "hosted repository count limit reached")
        }
        Rule(RepoRuleError::SizeLimit) => {
            Fault::new(409, "size_limit", "hosted repository size limit exceeded")
        }
        Store(error) => Fault::store(error),
    }
}

pub fn repo_json(repo: &HostedRepo) -> Value {
    json!({
        "id": repo.id.0, "owner": repo.owner, "name": repo.name, "canonical_name": repo.canonical_name,
        "visibility": repo.visibility.as_str(), "state": repo.state.as_str(), "description": repo.description,
        "size_bytes": repo.size_bytes, "created_at_ms": repo.created_at_ms, "updated_at_ms": repo.updated_at_ms,
        "deleted_at_ms": repo.deleted_at_ms, "purge_after_ms": repo.purge_after_ms,
    })
}

pub fn lookup_json(lookup: &forge_core::hosted_repo::RepoLookup) -> Value {
    json!({"repo": repo_json(&lookup.repo), "redirected_from": lookup.redirected_from})
}
