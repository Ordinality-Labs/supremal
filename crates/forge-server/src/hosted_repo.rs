//! Local repository management shared by the API, web app and CLI output.

use std::path::Path;

use forge_core::hosted_repo::{
    HostedRepo, HostedRepoId, RepoLimits, RepoRuleError, RepoVisibility,
};
use forge_core::packet::redact_secrets;
use forge_git::GitError;
use forge_git::browse::{BrowseLimits, RepositoryReader, SearchOptions, TreeEntry};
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
    Refs(&'a str, &'a str),
    Tree(&'a str, &'a str),
    File(&'a str, &'a str),
    History(&'a str, &'a str),
    Blame(&'a str, &'a str),
    Search(&'a str, &'a str),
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
            [owner, name, "refs"] if !owner.is_empty() && !name.is_empty() => {
                (Refs(owner, name), "GET")
            }
            [owner, name, "tree"] if !owner.is_empty() && !name.is_empty() => {
                (Tree(owner, name), "GET")
            }
            [owner, name, "file"] if !owner.is_empty() && !name.is_empty() => {
                (File(owner, name), "GET")
            }
            [owner, name, "history"] if !owner.is_empty() && !name.is_empty() => {
                (History(owner, name), "GET")
            }
            [owner, name, "blame"] if !owner.is_empty() && !name.is_empty() => {
                (Blame(owner, name), "GET")
            }
            [owner, name, "search"] if !owner.is_empty() && !name.is_empty() => {
                (Search(owner, name), "GET")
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
    actor: &str,
    request: &Request,
    query: Query,
    body: impl FnOnce() -> Result<Value>,
) -> Result<(u16, Value)> {
    use Route::*;
    query.only(match route {
        List => &["actor", "include_deleted"],
        Refs(..) => &["actor", "rev", "limit", "max_bytes"],
        Tree(..) => &["actor", "rev", "path", "path_hex", "limit", "max_bytes"],
        File(..) => &["actor", "rev", "path", "path_hex", "max_bytes"],
        History(..) => &[
            "actor",
            "rev",
            "path",
            "path_hex",
            "skip",
            "limit",
            "max_bytes",
        ],
        Blame(..) => &[
            "actor",
            "rev",
            "path",
            "path_hex",
            "start_line",
            "limit",
            "max_bytes",
        ],
        Search(..) => &[
            "actor",
            "rev",
            "q",
            "path",
            "path_hex",
            "case_sensitive",
            "limit",
            "max_bytes",
        ],
        Rename(..) | Archive(..) | Unarchive(..) | Delete(..) => &["actor", "expected_id"],
        _ => &["actor"],
    })?;
    if matches!(
        route,
        Refs(..) | Tree(..) | File(..) | History(..) | Blame(..) | Search(..)
    ) {
        return reply_browse(route, db, actor, &query);
    }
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
        List | Show(..) | Refs(..) | Tree(..) | File(..) | History(..) | Blame(..) | Search(..) => {
            unreachable!()
        }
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

fn reply_browse(route: Route<'_>, db: &Path, actor: &str, query: &Query) -> Result<(u16, Value)> {
    use Route::*;
    let (owner, name) = match route {
        Refs(o, n) | Tree(o, n) | File(o, n) | History(o, n) | Blame(o, n) | Search(o, n) => {
            (decode(o)?, decode(n)?)
        }
        _ => unreachable!(),
    };
    if !db.try_exists().map_err(|err| Fault::store(err.into()))? {
        return Err(fault(HostedRepoError::NotFound));
    }
    let store = SqliteStore::open_readonly(db).map_err(Fault::store)?;
    let (_, git_dir) = store
        .hosted_repo_git_dir(actor, &owner, &name)
        .map_err(fault)?;

    let limits = parse_browse_limits(query)?;
    let path = parse_browse_path(query)?;
    if matches!(route, File(..) | Blame(..)) && path.is_none() {
        return Err(Fault::bad_request(
            "missing required path or path_hex parameter",
        ));
    }
    let skip = match query.get("skip") {
        None => 0,
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| Fault::bad_request("skip must be a nonnegative integer"))?,
    };
    let start_line = match query.get("start_line") {
        None => 1,
        Some(value) => {
            let line = value
                .parse::<u64>()
                .map_err(|_| Fault::bad_request("start_line must be a positive integer"))?;
            if line == 0 {
                return Err(Fault::bad_request("start_line must be at least 1"));
            }
            line
        }
    };
    let case_sensitive = match query.get("case_sensitive") {
        None | Some("true" | "1") => true,
        Some("false" | "0") => false,
        Some(_) => return Err(Fault::bad_request("case_sensitive must be true or false")),
    };
    let search_query = if matches!(route, Search(..)) {
        let q = query
            .get("q")
            .filter(|q| !q.is_empty())
            .ok_or_else(|| Fault::bad_request("missing required search query parameter q"))?;
        if q.contains('\0') || q.len() > 4096 {
            return Err(Fault::bad_request("invalid search query"));
        }
        Some(q)
    } else {
        None
    };

    let (command, mut data, truncated) = match route {
        Refs(..) => {
            let page = if let Some(rev) = query.get("rev") {
                RepositoryReader::open(&git_dir, rev, limits)
                    .map_err(git_fault)?
                    .refs()
                    .map_err(git_fault)?
            } else {
                RepositoryReader::list_refs(&git_dir, limits).map_err(git_fault)?
            };
            let default_branch = page
                .items
                .iter()
                .find(|entry| entry.is_default)
                .map(|entry| redact_secrets(&entry.name));
            let items: Vec<_> = page
                .items
                .iter()
                .map(|entry| {
                    json!({
                        "name": redact_secrets(&entry.name),
                        "kind": entry.kind.as_str(),
                        "commit": entry.commit,
                        "is_default": entry.is_default,
                    })
                })
                .collect();
            let revision = (!page.revision.is_empty()).then_some(page.revision);
            (
                "repo refs",
                json!({
                    "refs": items,
                    "default_branch": default_branch,
                    "revision": revision,
                }),
                page.truncated,
            )
        }
        Tree(..) => {
            let rev = query.get("rev").unwrap_or("HEAD");
            let reader = RepositoryReader::open(&git_dir, rev, limits).map_err(git_fault)?;
            let page = reader
                .tree(path.as_deref().unwrap_or_default())
                .map_err(git_fault)?;
            let mut value = json!({
                "entries": page.items.iter().map(entry_json).collect::<Vec<_>>(),
                "revision": reader.revision(),
            });
            attach_derived(&reader, &mut value);
            ("repo tree", value, page.truncated)
        }
        File(..) => {
            let rev = query.get("rev").unwrap_or("HEAD");
            let reader = RepositoryReader::open(&git_dir, rev, limits).map_err(git_fault)?;
            let file = reader
                .file(path.as_deref().expect("validated required path"))
                .map_err(git_fault)?;
            let text = std::str::from_utf8(&file.bytes)
                .ok()
                .filter(|text| !text.contains('\0'));
            let mut value = json!({
                "entry": entry_json(&file.entry),
                "bytes_returned": file.bytes.len(),
                "content": text.map(redact_secrets),
                "binary": text.is_none(),
                "symlink": file.entry.mode == "120000",
                "revision": reader.revision(),
            });
            attach_derived(&reader, &mut value);
            ("repo file", value, file.truncated)
        }
        History(..) => {
            let rev = query.get("rev").unwrap_or("HEAD");
            let reader = RepositoryReader::open(&git_dir, rev, limits).map_err(git_fault)?;
            let page = reader
                .history_from(path.as_deref(), skip)
                .map_err(git_fault)?;
            let next_skip = if page.truncated && !page.items.is_empty() {
                skip.checked_add(page.items.len())
            } else {
                None
            };
            let commits: Vec<_> = page
                .items
                .iter()
                .map(|entry| {
                    json!({
                        "commit": entry.commit,
                        "timestamp_seconds": entry.timestamp,
                        "author": redact_secrets(&entry.author),
                        "subject": redact_secrets(&entry.subject),
                    })
                })
                .collect();
            (
                "repo history",
                json!({
                    "commits": commits,
                    "next_skip": next_skip,
                    "revision": reader.revision(),
                }),
                page.truncated,
            )
        }
        Blame(..) => {
            let rev = query.get("rev").unwrap_or("HEAD");
            let reader = RepositoryReader::open(&git_dir, rev, limits).map_err(git_fault)?;
            let page = reader
                .blame(
                    path.as_deref().expect("validated required path"),
                    start_line,
                )
                .map_err(git_fault)?;
            let next_line = page
                .truncated
                .then(|| page.items.last().and_then(|line| line.line.checked_add(1)))
                .flatten();
            let lines: Vec<_> = page
                .items
                .iter()
                .map(|line| {
                    json!({
                        "commit": line.commit,
                        "original_line": line.original_line,
                        "line": line.line,
                        "author": redact_secrets(&line.author),
                        "summary": redact_secrets(&line.summary),
                        "text": redact_secrets(&line.text),
                    })
                })
                .collect();
            (
                "repo blame",
                json!({
                    "lines": lines,
                    "next_line": next_line,
                    "revision": reader.revision(),
                }),
                page.truncated,
            )
        }
        Search(..) => {
            let rev = query.get("rev").unwrap_or("HEAD");
            let reader = RepositoryReader::open(&git_dir, rev, limits).map_err(git_fault)?;
            let q = search_query.expect("validated query");
            let page = reader
                .search(
                    q,
                    SearchOptions {
                        case_sensitive,
                        path_prefix: path.as_deref(),
                    },
                )
                .map_err(git_fault)?;
            let matches: Vec<_> = page
                .items
                .iter()
                .map(|m| {
                    json!({
                        "path": redact_secrets(&String::from_utf8_lossy(&m.path)),
                        "path_hex": hex(&m.path),
                        "path_utf8": std::str::from_utf8(&m.path).is_ok(),
                        "line": m.line,
                        "text": redact_secrets(&m.text),
                    })
                })
                .collect();
            (
                "repo search",
                json!({
                    "query": redact_secrets(q),
                    "case_sensitive": case_sensitive,
                    "matches": matches,
                    "revision": reader.revision(),
                }),
                page.truncated,
            )
        }
        _ => unreachable!(),
    };
    data["truncated"] = json!(truncated);
    data["trust"] = json!("untrusted_repository_data");
    Ok((200, views::envelope(command, !truncated, data)))
}

fn parse_browse_limits(query: &Query) -> Result<BrowseLimits> {
    let defaults = BrowseLimits::default();
    let max_items = match query.get("limit") {
        None => defaults.max_items,
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| Fault::bad_request("limit must be an integer between 1 and 1000"))?,
    };
    let max_bytes = match query.get("max_bytes") {
        None => defaults.max_bytes,
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| Fault::bad_request("max_bytes must be between 1 and 16777216"))?,
    };
    if max_items == 0 || max_items > 1000 {
        return Err(Fault::bad_request(
            "limit must be an integer between 1 and 1000",
        ));
    }
    if max_bytes == 0 || max_bytes > 16 * 1024 * 1024 {
        return Err(Fault::bad_request(
            "max_bytes must be between 1 and 16777216",
        ));
    }
    Ok(BrowseLimits {
        max_bytes,
        max_items,
        ..defaults
    })
}

fn parse_browse_path(query: &Query) -> Result<Option<Vec<u8>>> {
    match (query.get("path"), query.get("path_hex")) {
        (Some(_), Some(_)) => Err(Fault::bad_request(
            "specify either path or path_hex, not both",
        )),
        (Some(""), None) => Ok(None),
        (Some(path), None) => Ok(Some(path.as_bytes().to_vec())),
        (None, Some(hex_str)) => unhex(hex_str)
            .map(Some)
            .ok_or_else(|| Fault::bad_request("invalid hexadecimal path_hex")),
        (None, None) => Ok(None),
    }
}

fn attach_derived(reader: &RepositoryReader, data: &mut Value) {
    let derived = reader.derived_paths().ok();
    data["derived_status"] = json!(if derived.is_some() {
        "evaluated"
    } else {
        "unknown"
    });
    let mark = |entry: &mut Value| {
        let path = entry["path_hex"]
            .as_str()
            .and_then(unhex)
            .unwrap_or_default();
        entry["derived"] = json!(derived.as_ref().map(|paths| paths.contains(&path)));
    };
    if let Some(entries) = data["entries"].as_array_mut() {
        entries.iter_mut().for_each(mark);
    } else if data["entry"].is_object() {
        mark(&mut data["entry"]);
    }
}

fn entry_json(entry: &TreeEntry) -> Value {
    json!({
        "path": redact_secrets(&String::from_utf8_lossy(&entry.path)),
        "path_hex": hex(&entry.path),
        "path_utf8": std::str::from_utf8(&entry.path).is_ok(),
        "mode": entry.mode,
        "kind": entry.kind,
        "oid": entry.oid,
        "size_bytes": entry.size,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(value: &str) -> Option<Vec<u8>> {
    if value.is_empty() || !value.len().is_multiple_of(2) || !value.is_ascii() {
        return None;
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            Some((pair[0] as char).to_digit(16)? as u8 * 16 + (pair[1] as char).to_digit(16)? as u8)
        })
        .collect()
}

fn git_fault(error: GitError) -> Fault {
    match error {
        GitError::InvalidArg(_) => {
            Fault::bad_request("invalid repository revision, path, or query")
        }
        GitError::Io(err) if err.kind() == std::io::ErrorKind::TimedOut => Fault::new(
            408,
            "request_timeout",
            "repository browsing time limit exceeded",
        ),
        GitError::MirrorNotFound(_) | GitError::CommandFailed { .. } | GitError::Io(_) => {
            Fault::new(503, "git_unavailable", "could not read repository data")
        }
    }
}
