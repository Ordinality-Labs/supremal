//! Local repository management shared by the API, web app and CLI output.

use std::path::Path;

use forge_core::action::ActionActors;
use forge_core::hosted_repo::{
    HostedRepo, HostedRepoId, RepoLimits, RepoRuleError, RepoVisibility,
};
use forge_store::SqliteStore;
use forge_store::hosted_repo::{HostedRepoContext, HostedRepoError, NewHostedRepo, RestoreTarget};
use serde_json::{Value, json};

use crate::api::http::{Fault, Query, Request, Result, decode};
use crate::{claims, views};

#[derive(Clone, Copy)]
pub(crate) struct CallerIdentity<'a> {
    pub initiator: &'a str,
    pub account: &'a str,
    pub executor: &'a str,
    pub implicit_local: bool,
}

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
    caller: CallerIdentity<'_>,
    request: &Request,
    query: Query,
    body: impl FnOnce() -> Result<Value>,
) -> Result<(u16, Value)> {
    use Route::*;
    let actor = caller.initiator;
    query.only(match route {
        List => &["actor", "include_deleted"],
        Rename(..) | Archive(..) | Unarchive(..) | Delete(..) => &["actor", "expected_id"],
        _ => &["actor"],
    })?;
    let has_body = request
        .header("content-length")
        .is_some_and(|length| length != "0");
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
        Create => body_object(
            body()?,
            &[
                "owner",
                "name",
                "description",
                "visibility",
                "agent",
                "grant_id",
            ],
        )?,
        Rename(..) => body_object(body()?, &["new_name", "agent", "grant_id"])?,
        RestoreName(..) | RestoreId(_) if has_body => {
            body_object(body()?, &["new_name", "agent", "grant_id"])?
        }
        Archive(..) | Unarchive(..) | Delete(..) if has_body => {
            body_object(body()?, &["agent", "grant_id"])?
        }
        _ => json!({}),
    };
    let agent = merge_optional_field(
        optional_nullable_text(&data, "agent")?,
        request.header("x-supremal-agent"),
        "agent",
    )?;
    let grant_id = merge_optional_field(
        optional_nullable_text(&data, "grant_id")?,
        request.header("x-supremal-grant-id"),
        "grant_id",
    )?;
    if agent.is_some() && caller.implicit_local {
        return Err(Fault::new(
            403,
            "actions_disabled",
            "automated repository mutations require a configured session identity",
        ));
    }
    let context = HostedRepoContext::new(
        ActionActors {
            initiator: caller.initiator.to_owned(),
            agent: agent.map(str::to_owned),
            executor: caller.executor.to_owned(),
            account: caller.account.to_owned(),
        },
        grant_id.map(str::to_owned),
    );
    let mut store = SqliteStore::open(db).map_err(Fault::store)?;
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
                &context,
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
            &context,
            &decode(owner)?,
            &decode(name)?,
            required_text(&data, "new_name")?,
            now,
        ),
        Archive(owner, name) => {
            store.archive_hosted_repo(&context, &decode(owner)?, &decode(name)?, now)
        }
        Unarchive(owner, name) => {
            store.unarchive_hosted_repo(&context, &decode(owner)?, &decode(name)?, now)
        }
        Delete(owner, name) => {
            store.delete_hosted_repo(&context, &decode(owner)?, &decode(name)?, now)
        }
        RestoreName(owner, name) => store.restore_hosted_repo(
            &context,
            RestoreTarget::Name {
                owner: &decode(owner)?,
                name: &decode(name)?,
            },
            optional_text(&data, "new_name")?,
            limits,
            now,
        ),
        RestoreId(id) => store.restore_hosted_repo(
            &context,
            RestoreTarget::Id(&HostedRepoId(decode(id)?)),
            optional_text(&data, "new_name")?,
            limits,
            now,
        ),
        List | Show(..) => unreachable!(),
    }
    .map_err(fault)?;
    Ok((
        if route == Create { 201 } else { 200 },
        views::envelope("repo", true, repo_json(&repo)),
    ))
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

fn optional_nullable_text<'a>(data: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match data.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.as_str())),
        Some(_) => Err(Fault::bad_request("expected string fields")),
    }
}

fn merge_optional_field<'a>(
    body: Option<&'a str>,
    header: Option<&'a str>,
    _name: &'static str,
) -> Result<Option<&'a str>> {
    let value = match (body, header) {
        (Some(body), Some(header)) if body != header => {
            return Err(Fault::bad_request(
                "conflicting agent or grant_id in request body and headers",
            ));
        }
        (Some(value), _) | (None, Some(value)) => Some(value),
        (None, None) => None,
    };
    if value.is_some_and(|v| v.trim().is_empty()) {
        return Err(Fault::bad_request("agent and grant_id must not be empty"));
    }
    Ok(value)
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
        AutomationStopped => {
            Fault::new(503, "automation_stopped", "automation is stopped").non_retryable()
        }
        GrantRequired => Fault::new(403, "grant_required", "no matching unexpired grant"),
        InvalidIdentity => Fault::new(
            400,
            "invalid_identity",
            "incomplete or invalid action identity",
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
