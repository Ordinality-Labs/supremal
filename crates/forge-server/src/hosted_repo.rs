//! Local repository management shared by the API, web app and CLI output.

use std::path::Path;

use forge_core::hosted_repo::{
    HostedRepo, HostedRepoId, HostedRepoMember, RepoLimits, RepoRuleError, RepoVisibility,
};
use forge_core::write_policy::ActorRole;
use forge_store::SqliteStore;
use forge_store::hosted_repo::{
    HostedRepoError, HostedRepoSettingsUpdate, NewHostedRepo, RestoreTarget,
};
use serde_json::{Value, json};

use crate::api::http::{Fault, Query, Request, Result, decode};
use crate::{claims, views};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route<'a> {
    List,
    Create,
    Show(&'a str, &'a str),
    UpdateSettings(&'a str, &'a str),
    Rename(&'a str, &'a str),
    Archive(&'a str, &'a str),
    Unarchive(&'a str, &'a str),
    Delete(&'a str, &'a str),
    RestoreName(&'a str, &'a str),
    RestoreId(&'a str),
    ListMembers(&'a str, &'a str),
    UpsertMember(&'a str, &'a str),
    RemoveMember(&'a str, &'a str, &'a str),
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
            [owner, name] if !owner.is_empty() && !name.is_empty() => match method {
                "PATCH" => (UpdateSettings(owner, name), "PATCH"),
                "DELETE" => (Delete(owner, name), "DELETE"),
                _ => (Show(owner, name), "GET"),
            },
            ["id", id, "restore"]
                if id.len() == 32
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')) =>
            {
                (RestoreId(id), "POST")
            }
            [owner, name, "rename"] if !owner.is_empty() && !name.is_empty() => {
                (Rename(owner, name), "POST")
            }
            [owner, name, "archive"] if !owner.is_empty() && !name.is_empty() => {
                (Archive(owner, name), "POST")
            }
            [owner, name, "unarchive"] if !owner.is_empty() && !name.is_empty() => {
                (Unarchive(owner, name), "POST")
            }
            [owner, name, "restore"] if !owner.is_empty() && !name.is_empty() => {
                (RestoreName(owner, name), "POST")
            }
            [owner, name, "members"] if !owner.is_empty() && !name.is_empty() => {
                if method == "POST" {
                    (UpsertMember(owner, name), "POST")
                } else {
                    (ListMembers(owner, name), "GET")
                }
            }
            [owner, name, "members", member]
                if !owner.is_empty() && !name.is_empty() && !member.is_empty() =>
            {
                (RemoveMember(owner, name, member), "DELETE")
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
        UpdateSettings(..) | Rename(..) | Archive(..) | Unarchive(..) | Delete(..)
        | UpsertMember(..) | RemoveMember(..) => &["actor", "expected_id"],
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
                let store = SqliteStore::open_readonly(db).map_err(Fault::store)?;
                let repos = store
                    .list_hosted_repos(actor, include_deleted)
                    .map_err(fault)?;
                repos
                    .iter()
                    .map(|repo| {
                        let role = store
                            .effective_hosted_repo_role(repo, actor)
                            .map_err(fault)?;
                        Ok(repo_json(repo, role))
                    })
                    .collect::<Result<Vec<_>>>()?
            } else {
                Vec::new()
            };
            return Ok((
                200,
                views::envelope("repo list", true, json!({"actor": actor, "items": items})),
            ));
        }
        Show(owner, name) => {
            let (owner, name) = (decode(owner)?, decode(name)?);
            if !db.try_exists().map_err(|err| Fault::store(err.into()))? {
                return Err(fault(HostedRepoError::NotFound));
            }
            let store = SqliteStore::open_readonly(db).map_err(Fault::store)?;
            let lookup = store.get_hosted_repo(actor, &owner, &name).map_err(fault)?;
            let role = store
                .effective_hosted_repo_role(&lookup.repo, actor)
                .map_err(fault)?;
            return Ok((
                200,
                views::envelope("repo show", true, lookup_json(&lookup, role)),
            ));
        }
        ListMembers(owner, name) => {
            let (owner, name) = (decode(owner)?, decode(name)?);
            if !db.try_exists().map_err(|err| Fault::store(err.into()))? {
                return Err(fault(HostedRepoError::NotFound));
            }
            let store = SqliteStore::open_readonly(db).map_err(Fault::store)?;
            let lookup = store.get_hosted_repo(actor, &owner, &name).map_err(fault)?;
            let members = store
                .list_hosted_repo_members(actor, &owner, &name)
                .map_err(fault)?;
            return Ok((
                200,
                views::envelope(
                    "repo members",
                    true,
                    json!({
                        "owner": lookup.repo.owner,
                        "items": members.iter().map(member_json).collect::<Vec<_>>(),
                    }),
                ),
            ));
        }
        Create => body_object(body()?, &["owner", "name", "description", "visibility"])?,
        UpdateSettings(..) => body_object(body()?, &["description", "visibility"])?,
        UpsertMember(..) => body_object(body()?, &["actor", "role"])?,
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
        && let UpdateSettings(owner, name)
        | Rename(owner, name)
        | Archive(owner, name)
        | Unarchive(owner, name)
        | Delete(owner, name)
        | UpsertMember(owner, name)
        | RemoveMember(owner, name, _) = route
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
    match route {
        UpsertMember(owner, name) => {
            let member_actor = required_field(&data, "actor", "missing member actor")?;
            let role_str = required_field(&data, "role", "missing member role")?;
            let role = ActorRole::parse(role_str).ok_or_else(|| {
                Fault::bad_request("role must be reader, contributor, maintainer, or owner")
            })?;
            let member = store
                .upsert_hosted_repo_member(
                    actor,
                    &decode(owner)?,
                    &decode(name)?,
                    member_actor,
                    role,
                    now,
                )
                .map_err(fault)?;
            return Ok((
                200,
                views::envelope("repo member", true, member_json(&member)),
            ));
        }
        RemoveMember(owner, name, member) => {
            let member_actor = decode(member)?;
            store
                .remove_hosted_repo_member(actor, &decode(owner)?, &decode(name)?, &member_actor)
                .map_err(fault)?;
            return Ok((
                200,
                views::envelope(
                    "repo member",
                    true,
                    json!({"actor": member_actor, "removed": true}),
                ),
            ));
        }
        _ => {}
    }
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
        UpdateSettings(owner, name) => {
            let description = optional_text(&data, "description")?;
            let visibility = match optional_text(&data, "visibility")? {
                None => None,
                Some("private") => Some(RepoVisibility::Private),
                Some("public") => Some(RepoVisibility::Public),
                Some(_) => return Err(Fault::bad_request("visibility must be private or public")),
            };
            if description.is_none() && visibility.is_none() {
                return Err(Fault::bad_request(
                    "expected description or visibility field",
                ));
            }
            store.update_hosted_repo_settings(
                actor,
                &decode(owner)?,
                &decode(name)?,
                HostedRepoSettingsUpdate {
                    description,
                    visibility,
                },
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
        List | Show(..) | ListMembers(..) | UpsertMember(..) | RemoveMember(..) => unreachable!(),
    }
    .map_err(fault)?;
    let role = store
        .effective_hosted_repo_role(&repo, actor)
        .map_err(fault)?;
    Ok((
        if route == Create { 201 } else { 200 },
        views::envelope("repo", true, repo_json(&repo, role)),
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

fn required_text<'a>(data: &'a Value, key: &str) -> Result<&'a str> {
    required_field(data, key, "missing repository name")
}

fn required_field<'a>(data: &'a Value, key: &str, message: &'static str) -> Result<&'a str> {
    optional_text(data, key)?.ok_or_else(|| Fault::bad_request(message))
}

fn fault(error: HostedRepoError) -> Fault {
    use HostedRepoError::*;
    match error {
        NotFound => Fault::new(404, "not_found", "repository not found"),
        Forbidden => Fault::new(403, "forbidden", "insufficient repository permissions"),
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

pub fn repo_json(repo: &HostedRepo, role: Option<ActorRole>) -> Value {
    json!({
        "id": repo.id.0, "owner": repo.owner, "name": repo.name, "canonical_name": repo.canonical_name,
        "visibility": repo.visibility.as_str(), "state": repo.state.as_str(), "description": repo.description,
        "size_bytes": repo.size_bytes, "created_at_ms": repo.created_at_ms, "updated_at_ms": repo.updated_at_ms,
        "deleted_at_ms": repo.deleted_at_ms, "purge_after_ms": repo.purge_after_ms,
        "role": role.map(ActorRole::as_str),
    })
}

pub fn lookup_json(lookup: &forge_core::hosted_repo::RepoLookup, role: Option<ActorRole>) -> Value {
    json!({"repo": repo_json(&lookup.repo, role), "redirected_from": lookup.redirected_from})
}

pub fn member_json(member: &HostedRepoMember) -> Value {
    json!({
        "repo_id": member.repo_id.0,
        "actor": member.actor,
        "role": member.role.as_str(),
        "added_at_ms": member.added_at_ms,
        "updated_at_ms": member.updated_at_ms,
    })
}
