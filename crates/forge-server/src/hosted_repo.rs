//! Local repository management shared by the API, web app and CLI output.

use std::path::Path;

use forge_core::authority_switch::SwitchState;
use forge_core::hosted_repo::{
    HostedRepo, HostedRepoId, RepoLimits, RepoRuleError, RepoVisibility,
};
use forge_store::SqliteStore;
use forge_store::hosted_repo::{HostedRepoError, NewHostedRepo, RestoreTarget};
use forge_store::repo_migration::{
    ImportApprovalInput, ImportAuthorInput, NewImportRun, PersistedImportRun, PersistedLossEntry,
    PersistedSwitchState, RepoMigrationError, authority_as_str, import_source_as_str,
    parse_import_source, parse_record_kind, parse_switch_step,
};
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
    ImportList(&'a str, &'a str),
    ImportCreate(&'a str, &'a str),
    AuthoritySwitchShow(&'a str, &'a str),
    AuthoritySwitchTransition(&'a str, &'a str),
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
            [owner, name, "import"] if !owner.is_empty() && !name.is_empty() => {
                if method == "POST" {
                    (ImportCreate(owner, name), "POST")
                } else {
                    (ImportList(owner, name), "GET")
                }
            }
            [owner, name, "authority-switch"] if !owner.is_empty() && !name.is_empty() => {
                if method == "POST" {
                    (AuthoritySwitchTransition(owner, name), "POST")
                } else {
                    (AuthoritySwitchShow(owner, name), "GET")
                }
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
        Rename(..) | Archive(..) | Unarchive(..) | Delete(..) => &["actor", "expected_id"],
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
        ImportList(owner, name) => {
            let (owner, name) = (decode(owner)?, decode(name)?);
            if !db.try_exists().map_err(|err| Fault::store(err.into()))? {
                return Err(fault(HostedRepoError::NotFound));
            }
            let store = SqliteStore::open_readonly(db).map_err(Fault::store)?;
            let lookup = store.get_hosted_repo(actor, &owner, &name).map_err(fault)?;
            let runs = store
                .list_import_runs(&lookup.repo.owner, &lookup.repo.name)
                .map_err(Fault::store)?;
            return Ok((
                200,
                views::envelope(
                    "repo import",
                    true,
                    json!({
                        "owner": lookup.repo.owner,
                        "name": lookup.repo.name,
                        "runs": runs.iter().map(import_run_json).collect::<Vec<_>>(),
                    }),
                ),
            ));
        }
        ImportCreate(owner, name) => {
            let (owner, name) = (decode(owner)?, decode(name)?);
            let data = body_object(
                body()?,
                &[
                    "source",
                    "read_only_source",
                    "estimated_duration_secs",
                    "estimated_api_requests",
                    "api_budget_remaining",
                    "entries",
                    "authors",
                    "approvals",
                    "dry_run",
                ],
            )?;
            let run = parse_import_run_value(&data)
                .map_err(|_| Fault::bad_request("invalid import loss report payload"))?;
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            let lookup = store.get_hosted_repo(actor, &owner, &name).map_err(fault)?;
            if !lookup.repo.owner.eq_ignore_ascii_case(actor) {
                return Err(fault(HostedRepoError::NotFound));
            }
            let saved = store
                .record_import_run(
                    &lookup.repo.owner,
                    &lookup.repo.name,
                    &run,
                    claims::now_ms(),
                )
                .map_err(migration_fault)?;
            return Ok((
                201,
                views::envelope("repo import", true, import_run_json(&saved)),
            ));
        }
        AuthoritySwitchShow(owner, name) => {
            let (owner, name) = (decode(owner)?, decode(name)?);
            if !db.try_exists().map_err(|err| Fault::store(err.into()))? {
                return Err(fault(HostedRepoError::NotFound));
            }
            let store = SqliteStore::open_readonly(db).map_err(Fault::store)?;
            let lookup = store.get_hosted_repo(actor, &owner, &name).map_err(fault)?;
            let persisted = store
                .get_authority_switch(&lookup.repo.owner, &lookup.repo.name)
                .map_err(Fault::store)?;
            let data = match persisted {
                Some(ref state) => switch_state_json(state),
                None => default_switch_json(&lookup.repo.owner, &lookup.repo.name),
            };
            return Ok((200, views::envelope("repo switch", true, data)));
        }
        AuthoritySwitchTransition(owner, name) => {
            let (owner, name) = (decode(owner)?, decode(name)?);
            let data = body_object(
                body()?,
                &[
                    "action",
                    "step",
                    "expected_epoch",
                    "refs_matched",
                    "writes_carried_back",
                    "human_approved",
                ],
            )?;
            let action = optional_text(&data, "action")?.unwrap_or("advance");
            let expected_epoch = match data.get("expected_epoch") {
                None | Some(Value::Null) => None,
                Some(value) => Some(value.as_u64().ok_or_else(|| {
                    Fault::bad_request("expected_epoch must be a nonnegative integer")
                })?),
            };
            let refs_matched = optional_bool(&data, "refs_matched")?.unwrap_or(false);
            let writes_carried_back = optional_bool(&data, "writes_carried_back")?.unwrap_or(false);
            let human_approved = optional_bool(&data, "human_approved")?.unwrap_or(false);
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            let lookup = store.get_hosted_repo(actor, &owner, &name).map_err(fault)?;
            if !lookup.repo.owner.eq_ignore_ascii_case(actor) {
                return Err(fault(HostedRepoError::NotFound));
            }
            let now = claims::now_ms();
            let updated = match action {
                "advance" => {
                    let step_str = required_text(&data, "step")?;
                    let step = parse_switch_step(step_str)
                        .ok_or_else(|| Fault::bad_request("unknown authority-switch step"))?;
                    store
                        .advance_authority_switch(
                            &lookup.repo.owner,
                            &lookup.repo.name,
                            expected_epoch,
                            step,
                            refs_matched,
                            human_approved,
                            now,
                        )
                        .map_err(migration_fault)?
                }
                "rollback" => store
                    .rollback_authority_switch(
                        &lookup.repo.owner,
                        &lookup.repo.name,
                        expected_epoch,
                        writes_carried_back,
                        human_approved,
                        now,
                    )
                    .map_err(migration_fault)?,
                _ => return Err(Fault::bad_request("action must be advance or rollback")),
            };
            return Ok((
                200,
                views::envelope("repo switch", true, switch_state_json(&updated)),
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
        | ImportList(..)
        | ImportCreate(..)
        | AuthoritySwitchShow(..)
        | AuthoritySwitchTransition(..) => unreachable!(),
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

fn required_text<'a>(data: &'a Value, key: &str) -> Result<&'a str> {
    optional_text(data, key)?.ok_or_else(|| Fault::bad_request("missing required field"))
}

fn optional_bool(data: &Value, key: &str) -> Result<Option<bool>> {
    match data.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(Fault::bad_request("expected boolean field")),
    }
}

fn migration_fault(error: RepoMigrationError) -> Fault {
    use forge_core::authority_switch::SwitchError;
    use forge_core::repo_import::ImportValidationError;
    match error {
        RepoMigrationError::ImportValidation(ImportValidationError::SourceNotReadOnly) => {
            Fault::new(
                400,
                "source_not_read_only",
                "import source must be read-only",
            )
        }
        RepoMigrationError::ImportValidation(ImportValidationError::ExceedsApiBudget {
            ..
        }) => Fault::new(
            400,
            "exceeds_api_budget",
            "estimated API requests exceed remaining budget",
        ),
        RepoMigrationError::ImportValidation(ImportValidationError::UnreconciledRecordKind {
            ..
        }) => Fault::new(
            400,
            "unreconciled_records",
            "import loss report has unreconciled counts or missing explanation notes",
        ),
        RepoMigrationError::Switch(SwitchError::AlreadySealed) => {
            Fault::new(409, "already_sealed", "authority switch is already sealed")
        }
        RepoMigrationError::Switch(SwitchError::RefsNotMatched) => Fault::new(
            409,
            "refs_not_matched",
            "refs must match before switching or rolling back",
        ),
        RepoMigrationError::Switch(SwitchError::ApprovalRequired) => Fault::new(
            409,
            "approval_required",
            "explicit human approval is required for this transition",
        ),
        RepoMigrationError::Switch(SwitchError::InvalidStep { .. }) => Fault::new(
            409,
            "invalid_step",
            "invalid authority-switch step transition",
        ),
        RepoMigrationError::Switch(SwitchError::RollbackNotAllowed { .. }) => {
            Fault::new(409, "rollback_not_allowed", "rollback is not allowed")
        }
        RepoMigrationError::Switch(SwitchError::StaleEpoch { .. }) => {
            Fault::new(409, "stale_epoch", "stale fencing epoch")
        }
        RepoMigrationError::Switch(SwitchError::RepositoryFrozen) => {
            Fault::new(409, "repository_frozen", "repository is frozen")
        }
        RepoMigrationError::Switch(SwitchError::WrongAuthority { .. }) => {
            Fault::new(409, "wrong_authority", "wrong writable authority")
        }
        RepoMigrationError::InvalidInput(_) => Fault::bad_request("invalid migration request"),
        RepoMigrationError::Store(err) => Fault::store(err),
    }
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

pub fn import_run_json(run: &PersistedImportRun) -> Value {
    json!({
        "id": run.id,
        "owner": run.repo_owner,
        "name": run.repo_name,
        "source": import_source_as_str(run.source),
        "read_only_source": run.read_only_source,
        "estimated_duration_secs": run.estimated_duration_secs,
        "estimated_api_requests": run.estimated_api_requests,
        "api_budget_remaining": run.api_budget_remaining,
        "approvals_authorizing": run.approvals_authorizing,
        "unmapped_authors_count": run.unmapped_authors_count,
        "status": run.status,
        "created_at_ms": run.created_at_ms,
        "entries": run.entries.iter().map(|entry| json!({
            "kind": entry.kind.as_str(),
            "source_count": entry.source_count,
            "exact_count": entry.exact_count,
            "changed_count": entry.changed_count,
            "dropped_count": entry.dropped_count,
            "note": entry.note,
        })).collect::<Vec<_>>(),
    })
}

pub fn switch_state_json(persisted: &PersistedSwitchState) -> Value {
    json!({
        "owner": persisted.repo_owner,
        "name": persisted.repo_name,
        "step": persisted.state.step.as_str(),
        "authority": authority_as_str(persisted.state.authority),
        "epoch": persisted.state.epoch,
        "sealed": persisted.state.sealed,
        "refs_matched": persisted.state.refs_matched,
        "human_approved": persisted.state.human_approved,
        "updated_at_ms": persisted.updated_at_ms,
    })
}

pub fn default_switch_json(owner: &str, name: &str) -> Value {
    let initial = SwitchState::new(1);
    json!({
        "owner": owner,
        "name": name,
        "step": initial.step.as_str(),
        "authority": authority_as_str(initial.authority),
        "epoch": initial.epoch,
        "sealed": initial.sealed,
        "refs_matched": initial.refs_matched,
        "human_approved": initial.human_approved,
        "updated_at_ms": Value::Null,
    })
}

pub fn parse_import_run_value(value: &Value) -> std::result::Result<NewImportRun, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "import payload must be a JSON object".to_owned())?;
    let source = obj
        .get("source")
        .and_then(Value::as_str)
        .and_then(parse_import_source)
        .ok_or_else(|| "source must be github, gitlab, or forgejo".to_owned())?;
    let read_only_source = obj
        .get("read_only_source")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let estimated_duration_secs = obj
        .get("estimated_duration_secs")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let estimated_api_requests = obj
        .get("estimated_api_requests")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let api_budget_remaining = obj
        .get("api_budget_remaining")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let dry_run = obj.get("dry_run").and_then(Value::as_bool).unwrap_or(false);

    let mut entries = Vec::new();
    if let Some(raw_entries) = obj.get("entries") {
        let arr = raw_entries
            .as_array()
            .ok_or_else(|| "entries must be an array".to_owned())?;
        for item in arr {
            let entry = item
                .as_object()
                .ok_or_else(|| "entry must be an object".to_owned())?;
            let kind = entry
                .get("kind")
                .and_then(Value::as_str)
                .and_then(parse_record_kind)
                .ok_or_else(|| "unknown import record kind".to_owned())?;
            let count = |key: &str| {
                entry
                    .get(key)
                    .and_then(Value::as_u64)
                    .ok_or_else(|| format!("entry.{key} must be a nonnegative integer"))
            };
            let note = match entry.get("note") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(_) => return Err("entry.note must be a string or null".to_owned()),
            };
            entries.push(PersistedLossEntry {
                kind,
                source_count: count("source_count")?,
                exact_count: count("exact_count")?,
                changed_count: count("changed_count")?,
                dropped_count: count("dropped_count")?,
                note,
            });
        }
    }

    let mut authors = Vec::new();
    if let Some(raw_authors) = obj.get("authors") {
        let arr = raw_authors
            .as_array()
            .ok_or_else(|| "authors must be an array".to_owned())?;
        for item in arr {
            let author = item
                .as_object()
                .ok_or_else(|| "author must be an object".to_owned())?;
            let source_name = author
                .get("source_name")
                .and_then(Value::as_str)
                .ok_or_else(|| "author.source_name must be a string".to_owned())?;
            let supremal_account_id = match author.get("supremal_account_id") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(_) => return Err("author.supremal_account_id must be a string".to_owned()),
            };
            authors.push(ImportAuthorInput {
                source_name: source_name.to_owned(),
                supremal_account_id,
            });
        }
    }

    let mut approvals = Vec::new();
    if let Some(raw_approvals) = obj.get("approvals") {
        let arr = raw_approvals
            .as_array()
            .ok_or_else(|| "approvals must be an array".to_owned())?;
        for item in arr {
            let approval = item
                .as_object()
                .ok_or_else(|| "approval must be an object".to_owned())?;
            let source_id = approval
                .get("source_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "approval.source_id must be a string".to_owned())?;
            let author_name = approval
                .get("author")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let approved_at_ms = approval
                .get("approved_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let source_verdict_approved = approval
                .get("source_verdict_approved")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            approvals.push(ImportApprovalInput {
                source_id: source_id.to_owned(),
                author: ImportAuthorInput {
                    source_name: author_name.to_owned(),
                    supremal_account_id: None,
                },
                approved_at_ms,
                source_verdict_approved,
            });
        }
    }

    Ok(NewImportRun {
        source,
        read_only_source,
        estimated_duration_secs,
        estimated_api_requests,
        api_budget_remaining,
        entries,
        authors,
        approvals,
        dry_run,
    })
}
