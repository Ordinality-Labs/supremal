use std::path::PathBuf;
use std::process::ExitCode;

use forge_core::hosted_repo::{HostedRepoId, RepoLimits, RepoVisibility, validate_owner};
use forge_server::hosted_repo::{
    decode_audit_cursor, encode_audit_cursor, lookup_json, policy_audit_event_json,
    ref_protection_rule_json, repo_json, write_policy_json,
};
use forge_store::SqliteStore;
use forge_store::hosted_repo::{HostedRepoError, NewHostedRepo, RestoreTarget};
use forge_store::write_policy::{
    PolicyAuditFilter, StoredRefProtectionRule, parse_audit_outcome, parse_write_path_str,
    validate_rule_name, validate_rule_pattern,
};
use serde_json::{Value, json};

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json};

pub(super) fn run(args: &[String]) -> ExitCode {
    let Some((command, args)) = args.split_first() else {
        return usage();
    };
    let command = command.as_str();
    if command == "policy" {
        return run_policy(args);
    }
    if command == "audit" {
        return run_audit(args);
    }
    let mut args = args.iter();
    let mut positionals = Vec::new();
    let (mut actor, mut store, mut description, mut new_name) = (None, None, None, None);
    let (mut max_repos, mut max_bytes, mut visibility) = (None, None, None);
    let (mut json_output, mut include_deleted) = (false, false);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" if !json_output => json_output = true,
            "--include-deleted" if command == "list" && !include_deleted => include_deleted = true,
            "--public" | "--private" if command == "create" && visibility.is_none() => {
                visibility = Some(if arg == "--public" {
                    RepoVisibility::Public
                } else {
                    RepoVisibility::Private
                });
            }
            "--max-repos" if command == "create" && max_repos.is_none() => {
                max_repos = args.next().and_then(|value| value.parse().ok());
                if max_repos.is_none() {
                    return usage();
                }
            }
            "--max-size-bytes" if command == "create" && max_bytes.is_none() => {
                max_bytes = args.next().and_then(|value| value.parse().ok());
                if max_bytes.is_none() {
                    return usage();
                }
            }
            "--actor" | "--store" | "--description" | "--as" => {
                let slot = match arg.as_str() {
                    "--actor" => &mut actor,
                    "--store" => &mut store,
                    "--description" if command == "create" => &mut description,
                    "--as" if command == "restore" => &mut new_name,
                    _ => return usage(),
                };
                if slot.is_some() {
                    return usage();
                }
                *slot = args
                    .next()
                    .filter(|value| arg == "--description" || !value.starts_with("--"))
                    .map(String::as_str);
                if slot.is_none() {
                    return usage();
                }
            }
            value if !value.starts_with('-') => positionals.push(value),
            _ => return usage(),
        }
    }
    let target = match (command, positionals.as_slice()) {
        ("list", []) => None,
        ("create" | "show" | "archive" | "unarchive" | "delete" | "restore", [target])
        | ("rename", [target, _]) => Some(*target),
        _ => return usage(),
    };
    let actor = actor.unwrap_or("local");
    if validate_owner(actor).is_err() {
        return usage();
    }
    let pair = target.and_then(|target| target.split_once('/'));
    if !matches!(command, "restore" | "list") && pair.is_none() {
        return usage();
    }
    let db = store
        .map(PathBuf::from)
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));
    let mut limits = RepoLimits::default();
    if let Some(max) = max_repos {
        limits.max_repos = max;
    }
    if let Some(max) = max_bytes {
        limits.max_repo_bytes = max;
    }
    let result: Result<Value, HostedRepoError> = (|| {
        let (owner, name) = pair.unwrap_or_default();
        if matches!(command, "list" | "show") {
            if !db.try_exists().map_err(forge_store::StoreError::from)? {
                return if command == "list" {
                    Ok(json!([]))
                } else {
                    Err(HostedRepoError::NotFound)
                };
            }
            let store = SqliteStore::open_readonly(&db)?;
            return if command == "list" {
                Ok(json!(
                    store
                        .list_hosted_repos(actor, include_deleted)?
                        .iter()
                        .map(repo_json)
                        .collect::<Vec<_>>()
                ))
            } else {
                Ok(lookup_json(&store.get_hosted_repo(actor, owner, name)?))
            };
        }
        let now = forge_server::claims::now_ms();
        let mut store = SqliteStore::open(db)?;
        let repo = match command {
            "create" => store.create_hosted_repo(
                actor,
                NewHostedRepo {
                    owner,
                    name,
                    visibility: visibility.unwrap_or_default(),
                    description: description.unwrap_or_default(),
                },
                limits,
                now,
            ),
            "rename" => store.rename_hosted_repo(actor, owner, name, positionals[1], now),
            "archive" => store.archive_hosted_repo(actor, owner, name, now),
            "unarchive" => store.unarchive_hosted_repo(actor, owner, name, now),
            "delete" => store.delete_hosted_repo(actor, owner, name, now),
            "restore" => {
                let id = HostedRepoId(target.unwrap_or_default().into());
                let target = pair.map_or(RestoreTarget::Id(&id), |(owner, name)| {
                    RestoreTarget::Name { owner, name }
                });
                store.restore_hosted_repo(actor, target, new_name, limits, now)
            }
            _ => unreachable!(),
        }?;
        Ok(repo_json(&repo))
    })();
    match result {
        Ok(data) => {
            if json_output {
                emit_json(&format!("repo {command}"), true, &data.to_string());
            } else if let Some(items) = data.as_array() {
                if items.is_empty() {
                    println!("No repositories.");
                }
                for repo in items {
                    print_repo(repo);
                }
            } else if command == "show" {
                print_repo(&data["repo"]);
                if let Some(previous) = data["redirected_from"].as_str() {
                    println!("Redirected from {previous}");
                }
            } else {
                print_repo(&data);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            if json_output {
                emit_json(
                    &format!("repo {command}"),
                    false,
                    &json!({"error": error.to_string()}).to_string(),
                );
            } else {
                eprintln!("sup repo {command}: {error}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn print_repo(repo: &Value) {
    let text = |key: &str| repo[key].as_str().unwrap_or_default();
    println!(
        "{}/{} ({}; {}; ID: {})",
        text("owner"),
        text("name"),
        text("visibility"),
        text("state"),
        text("id")
    );
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup repo <create|list|show|rename|archive|unarchive|delete|restore|policy|audit> [--actor NAME] [--store PATH] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}

fn policy_usage() -> ExitCode {
    eprintln!(
        "Usage: sup repo policy <show|set|rule <add|update|remove>> <owner/name> [options] [--actor NAME] [--store PATH] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}

fn audit_usage() -> ExitCode {
    eprintln!(
        "Usage: sup repo audit <owner/name> [--outcome allowed|overridden|refused] [--write-path git_push|api|web|landing_queue] [--ref REF] [--limit N] [--cursor CURSOR] [--actor NAME] [--store PATH] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}

fn resolve_db(store: Option<&str>) -> PathBuf {
    store
        .map(PathBuf::from)
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH))
}

fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn parse_optional_u64_flag(raw: &str) -> Option<Option<u64>> {
    if raw.eq_ignore_ascii_case("none") || raw.eq_ignore_ascii_case("null") {
        return Some(None);
    }
    let value: u64 = raw.parse().ok()?;
    i64::try_from(value).ok()?;
    Some(Some(value))
}

fn run_policy(args: &[String]) -> ExitCode {
    let Some((sub, rest)) = args.split_first() else {
        return policy_usage();
    };
    let (action, rest) = match sub.as_str() {
        "show" => ("show", rest),
        "set" => ("set", rest),
        "rule" => {
            let Some((rule_sub, rule_rest)) = rest.split_first() else {
                return policy_usage();
            };
            match rule_sub.as_str() {
                "add" => ("rule add", rule_rest),
                "update" => ("rule update", rule_rest),
                "remove" => ("rule remove", rule_rest),
                _ => return policy_usage(),
            }
        }
        _ => return policy_usage(),
    };

    let mut iter = rest.iter();
    let mut positionals = Vec::new();
    let (mut actor, mut store) = (None, None);
    let mut json_output = false;
    let (mut max_push, mut max_blob) = (None, None);
    let (mut scan_secrets, mut allow_owner_override) = (None, None);
    let (mut pattern, mut priority) = (None, None);
    let (mut allow_direct_push, mut allow_force_push, mut allow_delete, mut require_signature) =
        (None, None, None, None);

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json_output => json_output = true,
            "--actor" if actor.is_none() => {
                actor = iter
                    .next()
                    .filter(|v| !v.starts_with("--"))
                    .map(String::as_str);
                if actor.is_none() {
                    return policy_usage();
                }
            }
            "--store" if store.is_none() => {
                store = iter
                    .next()
                    .filter(|v| !v.starts_with("--"))
                    .map(String::as_str);
                if store.is_none() {
                    return policy_usage();
                }
            }
            "--max-push-bytes"
                if matches!(action, "set" | "rule add" | "rule update") && max_push.is_none() =>
            {
                max_push = iter.next().and_then(|v| parse_optional_u64_flag(v));
                if max_push.is_none() {
                    return policy_usage();
                }
            }
            "--max-blob-bytes"
                if matches!(action, "set" | "rule add" | "rule update") && max_blob.is_none() =>
            {
                max_blob = iter.next().and_then(|v| parse_optional_u64_flag(v));
                if max_blob.is_none() {
                    return policy_usage();
                }
            }
            "--scan-secrets"
                if matches!(action, "set" | "rule add" | "rule update")
                    && scan_secrets.is_none() =>
            {
                scan_secrets = iter.next().and_then(|v| parse_bool_flag(v));
                if scan_secrets.is_none() {
                    return policy_usage();
                }
            }
            "--allow-owner-override" if action == "set" && allow_owner_override.is_none() => {
                allow_owner_override = iter.next().and_then(|v| parse_bool_flag(v));
                if allow_owner_override.is_none() {
                    return policy_usage();
                }
            }
            "--pattern" if matches!(action, "rule add" | "rule update") && pattern.is_none() => {
                pattern = iter
                    .next()
                    .filter(|v| !v.starts_with("--"))
                    .map(String::as_str);
                if pattern.is_none() {
                    return policy_usage();
                }
            }
            "--allow-direct-push"
                if matches!(action, "rule add" | "rule update") && allow_direct_push.is_none() =>
            {
                allow_direct_push = iter.next().and_then(|v| parse_bool_flag(v));
                if allow_direct_push.is_none() {
                    return policy_usage();
                }
            }
            "--allow-force-push"
                if matches!(action, "rule add" | "rule update") && allow_force_push.is_none() =>
            {
                allow_force_push = iter.next().and_then(|v| parse_bool_flag(v));
                if allow_force_push.is_none() {
                    return policy_usage();
                }
            }
            "--allow-delete"
                if matches!(action, "rule add" | "rule update") && allow_delete.is_none() =>
            {
                allow_delete = iter.next().and_then(|v| parse_bool_flag(v));
                if allow_delete.is_none() {
                    return policy_usage();
                }
            }
            "--require-signature"
                if matches!(action, "rule add" | "rule update") && require_signature.is_none() =>
            {
                require_signature = iter.next().and_then(|v| parse_bool_flag(v));
                if require_signature.is_none() {
                    return policy_usage();
                }
            }
            "--priority" if matches!(action, "rule add" | "rule update") && priority.is_none() => {
                priority = iter.next().and_then(|v| v.parse::<i64>().ok());
                if priority.is_none() {
                    return policy_usage();
                }
            }
            value if !value.starts_with('-') => positionals.push(value),
            _ => return policy_usage(),
        }
    }

    let (target, rule_name) = match (action, positionals.as_slice()) {
        ("show" | "set", [target]) => (*target, None),
        ("rule add" | "rule update" | "rule remove", [target, rule_name]) => {
            (*target, Some(*rule_name))
        }
        _ => return policy_usage(),
    };
    let actor = actor.unwrap_or("local");
    if validate_owner(actor).is_err() {
        return policy_usage();
    }
    let Some((owner, name)) = target.split_once('/') else {
        return policy_usage();
    };
    if action == "rule add" && pattern.is_none() {
        return policy_usage();
    }

    let db = resolve_db(store);
    let cmd_name = format!("repo policy {action}");
    let result: Result<Value, String> = (|| {
        if action == "show" {
            if !db.try_exists().map_err(|e| e.to_string())? {
                return Err(HostedRepoError::NotFound.to_string());
            }
            let store = SqliteStore::open_readonly(&db).map_err(|e| e.to_string())?;
            let lookup = store
                .get_hosted_repo(actor, owner, name)
                .map_err(|e| e.to_string())?;
            let policy = store
                .get_write_policy(&lookup.repo.id)
                .map_err(|e| e.to_string())?;
            return Ok(write_policy_json(&lookup.repo.id, &policy));
        }

        let mut store = SqliteStore::open(&db).map_err(|e| e.to_string())?;
        let lookup = store
            .get_hosted_repo(actor, owner, name)
            .map_err(|e| e.to_string())?;
        if !lookup.repo.owner.eq_ignore_ascii_case(actor) {
            return Err(HostedRepoError::NotFound.to_string());
        }
        let now = forge_server::claims::now_ms();
        match action {
            "set" => {
                let existing = store
                    .get_write_policy(&lookup.repo.id)
                    .map_err(|e| e.to_string())?;
                let updated = store
                    .update_write_policy_defaults(
                        &lookup.repo.id,
                        max_push.unwrap_or(existing.default_max_push_bytes),
                        max_blob.unwrap_or(existing.default_max_blob_bytes),
                        scan_secrets.unwrap_or(existing.scan_secrets_globally),
                        allow_owner_override.unwrap_or(existing.allow_owner_override),
                        now,
                    )
                    .map_err(|e| e.to_string())?;
                Ok(write_policy_json(&lookup.repo.id, &updated))
            }
            "rule add" => {
                let rule_name = rule_name.expect("rule_name checked");
                validate_rule_name(rule_name).map_err(str::to_owned)?;
                let pat = pattern.expect("pattern checked");
                validate_rule_pattern(pat).map_err(str::to_owned)?;
                let rule = StoredRefProtectionRule {
                    name: rule_name.to_owned(),
                    pattern: pat.to_owned(),
                    allow_direct_push: allow_direct_push.unwrap_or(true),
                    allow_force_push: allow_force_push.unwrap_or(false),
                    allow_delete: allow_delete.unwrap_or(false),
                    require_signature: require_signature.unwrap_or(false),
                    max_push_bytes: max_push.flatten(),
                    max_blob_bytes: max_blob.flatten(),
                    scan_secrets: scan_secrets.unwrap_or(true),
                    priority: priority.unwrap_or(0),
                };
                let Some(created) = store
                    .create_ref_protection_rule(&lookup.repo.id, &rule)
                    .map_err(|e| e.to_string())?
                else {
                    return Err("ref protection rule already exists".into());
                };
                Ok(ref_protection_rule_json(&created))
            }
            "rule update" => {
                let rule_name = rule_name.expect("rule_name checked");
                let existing_policy = store
                    .get_write_policy(&lookup.repo.id)
                    .map_err(|e| e.to_string())?;
                let Some(existing) = existing_policy
                    .rules
                    .into_iter()
                    .find(|rule| rule.name == rule_name)
                else {
                    return Err("ref protection rule not found".into());
                };
                let next_pattern = pattern.unwrap_or(&existing.pattern);
                validate_rule_pattern(next_pattern).map_err(str::to_owned)?;
                let updated = StoredRefProtectionRule {
                    name: existing.name,
                    pattern: next_pattern.to_owned(),
                    allow_direct_push: allow_direct_push.unwrap_or(existing.allow_direct_push),
                    allow_force_push: allow_force_push.unwrap_or(existing.allow_force_push),
                    allow_delete: allow_delete.unwrap_or(existing.allow_delete),
                    require_signature: require_signature.unwrap_or(existing.require_signature),
                    max_push_bytes: max_push.unwrap_or(existing.max_push_bytes),
                    max_blob_bytes: max_blob.unwrap_or(existing.max_blob_bytes),
                    scan_secrets: scan_secrets.unwrap_or(existing.scan_secrets),
                    priority: priority.unwrap_or(existing.priority),
                };
                let Some(saved) = store
                    .update_ref_protection_rule(&lookup.repo.id, rule_name, &updated)
                    .map_err(|e| e.to_string())?
                else {
                    return Err("ref protection rule not found".into());
                };
                Ok(ref_protection_rule_json(&saved))
            }
            "rule remove" => {
                let rule_name = rule_name.expect("rule_name checked");
                if !store
                    .delete_ref_protection_rule(&lookup.repo.id, rule_name)
                    .map_err(|e| e.to_string())?
                {
                    return Err("ref protection rule not found".into());
                }
                Ok(json!({"name": rule_name, "deleted": true}))
            }
            _ => unreachable!(),
        }
    })();

    match result {
        Ok(data) => {
            if json_output {
                emit_json(&cmd_name, true, &data.to_string());
            } else {
                match action {
                    "show" | "set" => print_policy(&data),
                    "rule add" | "rule update" => print_rule(&data),
                    "rule remove" => {
                        println!("Removed rule {}", data["name"].as_str().unwrap_or_default());
                    }
                    _ => unreachable!(),
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            if json_output {
                emit_json(&cmd_name, false, &json!({"error": error}).to_string());
            } else {
                eprintln!("sup {cmd_name}: {error}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn run_audit(args: &[String]) -> ExitCode {
    let mut iter = args.iter();
    let mut positionals = Vec::new();
    let (mut actor, mut store) = (None, None);
    let (mut outcome, mut write_path, mut ref_name) = (None, None, None);
    let (mut limit, mut cursor) = (None, None);
    let mut json_output = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json_output => json_output = true,
            "--actor" if actor.is_none() => {
                actor = iter
                    .next()
                    .filter(|v| !v.starts_with("--"))
                    .map(String::as_str);
                if actor.is_none() {
                    return audit_usage();
                }
            }
            "--store" if store.is_none() => {
                store = iter
                    .next()
                    .filter(|v| !v.starts_with("--"))
                    .map(String::as_str);
                if store.is_none() {
                    return audit_usage();
                }
            }
            "--outcome" if outcome.is_none() => {
                outcome = iter.next().and_then(|v| parse_audit_outcome(v));
                if outcome.is_none() {
                    return audit_usage();
                }
            }
            "--write-path" if write_path.is_none() => {
                write_path = iter.next().and_then(|v| parse_write_path_str(v));
                if write_path.is_none() {
                    return audit_usage();
                }
            }
            "--ref" if ref_name.is_none() => {
                ref_name = iter
                    .next()
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))
                    .map(String::as_str);
                if ref_name.is_none() {
                    return audit_usage();
                }
            }
            "--limit" if limit.is_none() => {
                limit = iter
                    .next()
                    .and_then(|v| v.parse::<usize>().ok())
                    .filter(|n| (1..=100).contains(n));
                if limit.is_none() {
                    return audit_usage();
                }
            }
            "--cursor" if cursor.is_none() => {
                cursor = iter.next().map(String::as_str);
                if cursor.is_none() {
                    return audit_usage();
                }
            }
            value if !value.starts_with('-') => positionals.push(value),
            _ => return audit_usage(),
        }
    }

    let [target] = positionals.as_slice() else {
        return audit_usage();
    };
    let actor = actor.unwrap_or("local");
    if validate_owner(actor).is_err() {
        return audit_usage();
    }
    let Some((owner, name)) = target.split_once('/') else {
        return audit_usage();
    };
    let after_id = match cursor {
        Some(raw) => match decode_audit_cursor(raw) {
            Some(id) => Some(id),
            None => return audit_usage(),
        },
        None => None,
    };

    let db = resolve_db(store);
    let page_limit = limit.unwrap_or(100);
    let result: Result<Value, String> = (|| {
        if !db.try_exists().map_err(|e| e.to_string())? {
            return Err(HostedRepoError::NotFound.to_string());
        }
        let store = SqliteStore::open_readonly(&db).map_err(|e| e.to_string())?;
        let lookup = store
            .get_hosted_repo(actor, owner, name)
            .map_err(|e| e.to_string())?;
        let mut events = store
            .query_policy_audit_events(
                &lookup.repo.id.0,
                &PolicyAuditFilter {
                    outcome,
                    write_path,
                    ref_name,
                    after_id,
                    limit: Some(page_limit + 1),
                },
            )
            .map_err(|e| e.to_string())?;
        let has_more = events.len() > page_limit;
        events.truncate(page_limit);
        let next_cursor =
            has_more.then(|| encode_audit_cursor(events.last().expect("nonempty page").id));
        Ok(json!({
            "repo_id": lookup.repo.id.0,
            "items": events.iter().map(policy_audit_event_json).collect::<Vec<_>>(),
            "next_cursor": next_cursor,
            "has_more": has_more,
        }))
    })();

    match result {
        Ok(data) => {
            if json_output {
                emit_json("repo audit", true, &data.to_string());
            } else {
                let items = data["items"].as_array().map(Vec::as_slice).unwrap_or(&[]);
                if items.is_empty() {
                    println!("No policy audit events.");
                }
                for item in items {
                    println!(
                        "#{} {} {} actor={} ref={} rule={} detail={}",
                        item["id"].as_i64().unwrap_or_default(),
                        item["outcome"].as_str().unwrap_or_default(),
                        item["write_path"].as_str().unwrap_or_default(),
                        item["actor"].as_str().unwrap_or_default(),
                        item["ref_name"].as_str().unwrap_or_default(),
                        item["rule"].as_str().unwrap_or_default(),
                        item["detail"].as_str().unwrap_or_default(),
                    );
                }
                if let Some(next) = data["next_cursor"].as_str() {
                    println!("Next cursor: {next}");
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            if json_output {
                emit_json("repo audit", false, &json!({"error": error}).to_string());
            } else {
                eprintln!("sup repo audit: {error}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn print_policy(policy: &Value) {
    let format_opt = |v: &Value| {
        v.as_u64()
            .map_or_else(|| "none".to_owned(), |n| n.to_string())
    };
    println!(
        "Policy (repo_id: {}): max_push_bytes={} max_blob_bytes={} scan_secrets_globally={} allow_owner_override={}",
        policy["repo_id"].as_str().unwrap_or_default(),
        format_opt(&policy["default_max_push_bytes"]),
        format_opt(&policy["default_max_blob_bytes"]),
        policy["scan_secrets_globally"].as_bool().unwrap_or(false),
        policy["allow_owner_override"].as_bool().unwrap_or(false),
    );
    let rules = policy["rules"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    if rules.is_empty() {
        println!("No ref protection rules.");
    } else {
        for rule in rules {
            print_rule(rule);
        }
    }
}

fn print_rule(rule: &Value) {
    let format_opt = |v: &Value| {
        v.as_u64()
            .map_or_else(|| "default".to_owned(), |n| n.to_string())
    };
    println!(
        "Rule {} (pattern: {}; priority: {}; direct_push={}; force_push={}; delete={}; signature={}; scan_secrets={}; max_push_bytes={}; max_blob_bytes={})",
        rule["name"].as_str().unwrap_or_default(),
        rule["pattern"].as_str().unwrap_or_default(),
        rule["priority"].as_i64().unwrap_or_default(),
        rule["allow_direct_push"].as_bool().unwrap_or(false),
        rule["allow_force_push"].as_bool().unwrap_or(false),
        rule["allow_delete"].as_bool().unwrap_or(false),
        rule["require_signature"].as_bool().unwrap_or(false),
        rule["scan_secrets"].as_bool().unwrap_or(false),
        format_opt(&rule["max_push_bytes"]),
        format_opt(&rule["max_blob_bytes"]),
    );
}
