//! Local repository management shared by the API, web app and CLI output.

use std::path::Path;

use forge_core::hosted_repo::{
    HostedRepo, HostedRepoId, RepoLimits, RepoRuleError, RepoVisibility,
};
use forge_store::SqliteStore;
use forge_store::hosted_repo::{HostedRepoError, NewHostedRepo, RestoreTarget};
use serde_json::{Value, json};

use crate::api::http::{Fault, Query, Request, Result, decode};
use crate::{claims, views};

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
            _ => {
                return Some(Err(Fault::new(
                    404,
                    "not_found",
                    "unknown API path",
                    format!("no hosted repository endpoint matches path '{path}'"),
                    "http_router",
                    "check GET /api/v1/openapi.json for supported hosted repository routes",
                )));
            }
        }
    };
    Some(if method == allowed {
        Ok(route)
    } else {
        Err(Fault::new(
            405,
            "method_not_allowed",
            "method not supported on this path",
            format!("HTTP method '{method}' is not allowed for path '{path}'"),
            "http_router",
            format!("use HTTP {allowed} on this hosted repository path"),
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
        Rename(..) | Archive(..) | Unarchive(..) | Delete(..) => &["actor", "expected_id"],
        _ => &["actor"],
    })?;
    let data = match route {
        List => {
            let include_deleted = match query.get("include_deleted") {
                None | Some("false" | "0") => false,
                Some("true" | "1") => true,
                Some(_) => {
                    return Err(Fault::bad_request(
                        "include_deleted must be true or false",
                        "query parameter 'include_deleted' is not a valid boolean",
                        "hosted_repo",
                        "set include_deleted to true, false, 1, or 0",
                    ));
                }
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
        Create => body_object(body()?, &["owner", "name", "description", "visibility"])?,
        Rename(..) => body_object(body()?, &["new_name"])?,
        RestoreName(..) | RestoreId(_)
            if request
                .header("content-length")
                .is_some_and(|length| length != "0") =>
        {
            body_object(body()?, &["new_name"])?
        }
        _ => json!({}),
    };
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
                _ => {
                    return Err(Fault::bad_request(
                        "visibility must be private or public",
                        "repository visibility must be 'private' or 'public'",
                        "hosted_repo",
                        "set visibility to \"private\" or \"public\"",
                    ));
                }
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
            format!(
                "request body must be a JSON object using only fields: {}",
                allowed.join(", ")
            ),
            "hosted_repo",
            "send a JSON object containing only supported fields for this endpoint",
        ))
    }
}

fn optional_text<'a>(data: &'a Value, key: &str) -> Result<Option<&'a str>> {
    data.get(key)
        .map(|value| {
            value.as_str().ok_or_else(|| {
                Fault::bad_request(
                    "expected string fields",
                    format!("field '{key}' must be a JSON string"),
                    "hosted_repo",
                    format!("provide '{key}' as a JSON string"),
                )
            })
        })
        .transpose()
}

fn required_text<'a>(data: &'a Value, key: &str) -> Result<&'a str> {
    optional_text(data, key)?.ok_or_else(|| {
        Fault::bad_request(
            "missing repository name",
            format!("required string field '{key}' is missing"),
            "hosted_repo",
            format!("include non-empty string field '{key}' in the JSON body"),
        )
    })
}

fn fault(error: HostedRepoError) -> Fault {
    use HostedRepoError::*;
    match error {
        NotFound => Fault::new(
            404,
            "not_found",
            "repository not found",
            "repository does not exist or is not visible to the session actor",
            "hosted_repo",
            "verify the repository owner, name, and access permissions",
        ),
        NameTaken => Fault::new(
            409,
            "name_taken",
            "repository name is already in use",
            "another active or archived repository already uses this name",
            "hosted_repo",
            "choose a different repository name and retry",
        ),
        InvalidState => Fault::new(
            409,
            "invalid_state",
            "repository is not in the required state",
            "the repository's current lifecycle state does not allow this transition",
            "hosted_repo",
            "inspect the repository state with GET /v1/repos/{owner}/{name} before retrying",
        ),
        RecoveryExpired => Fault::new(
            409,
            "recovery_expired",
            "repository recovery period has expired",
            "the 30-day soft-delete recovery window has elapsed",
            "hosted_repo",
            "create a new repository or restore from an external backup",
        ),
        AmbiguousDeletedName => Fault::new(
            409,
            "ambiguous_name",
            "multiple deleted repositories have this name; use the repository ID",
            "more than one deleted repository matches this owner and name",
            "hosted_repo",
            "list deleted repositories with GET /v1/repos?include_deleted=true and restore by permanent ID via POST /v1/repos/id/{id}/restore",
        ),
        Rule(RepoRuleError::InvalidName) => Fault::bad_request(
            "invalid repository or owner name",
            "owner or repository name violates allowed naming rules",
            "hosted_repo",
            "use a valid non-reserved owner and repository name",
        ),
        Rule(RepoRuleError::CountLimit) => Fault::new(
            409,
            "count_limit",
            "hosted repository count limit reached",
            "the actor has reached the maximum number of hosted repositories",
            "hosted_repo",
            "delete unused repositories before creating a new one",
        ),
        Rule(RepoRuleError::SizeLimit) => Fault::new(
            409,
            "size_limit",
            "hosted repository size limit exceeded",
            "the repository exceeds the configured hosted repository size limit",
            "hosted_repo",
            "reduce repository size before retrying",
        ),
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
