use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::authority_switch::{SwitchStep, WritableAuthority};
use forge_core::mirror::{
    DEFAULT_RETENTION_SECS, MirrorConfig, MirrorState, PushDecision, RepositoryAuthority,
    mirror_lag,
};
use forge_core::packet::redact_secrets;
use forge_git::mirror as git;
use forge_server::{claims::now_ms, views};
use forge_store::authority_switch::RepositoryAuthoritySwitch;
use forge_store::mirror::{RepositoryMirror, RetainedCommit, mirror_repository_name};
use forge_store::{SqliteStore, StorageConfig};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE};

const USAGE: &str = "Usage: sup mirror <command> [--db PATH] [--json]
  add [--repo ID] [--hosted-repo ID_OR_OWNER_NAME] --direction incoming|outgoing --remote ADDRESS [--path BARE_PATH] [--retention-days N]
  sync --repo ID
  status [--repo ID]
  push-check --repo ID
  prune-retained --repo ID [--now-ms MS]
  switch status --repo ID
  switch advance --repo ID --step freeze_source|final_sync_and_compare|switch|mirror_back|seal [--refs-matched] [--sync] [--approve]
  switch rollback --repo ID [--writes-carried-back] [--approve]";

#[derive(Default)]
struct Options<'a> {
    switch_action: Option<&'a str>,
    repo: Option<&'a str>,
    hosted_repo: Option<&'a str>,
    direction: Option<&'a str>,
    remote: Option<&'a str>,
    path: Option<&'a str>,
    retention_days: Option<&'a str>,
    now_ms: Option<&'a str>,
    step: Option<&'a str>,
    refs_matched: bool,
    sync: bool,
    writes_carried_back: bool,
    approve: bool,
    db: Option<&'a str>,
    json: bool,
}

struct Reply {
    code: u8,
    text: String,
    data: Value,
}

impl Reply {
    fn ok(text: String, data: Value) -> Self {
        Self {
            code: EXIT_OK,
            text,
            data,
        }
    }

    fn error(code: u8, message: impl AsRef<str>) -> Self {
        let text = redact_secrets(message.as_ref());
        let data = json!({"error": text});
        Self { code, text, data }
    }
}

pub fn run(args: &[String]) -> ExitCode {
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return ExitCode::from(EXIT_OK);
    }
    let json_mode = args.iter().any(|arg| arg == "--json");
    let reply = parse(args).map_or_else(
        || Reply::error(EXIT_USAGE, USAGE),
        |(command, options)| {
            execute(command, &options)
                .unwrap_or_else(|err| Reply::error(EXIT_FAILED, err.to_string()))
        },
    );
    if json_mode {
        println!(
            "{}",
            views::envelope("mirror", reply.code == EXIT_OK, reply.data)
        );
    } else if reply.code == EXIT_OK {
        println!("{}", reply.text);
    } else {
        eprintln!("{}", reply.text);
    }
    ExitCode::from(reply.code)
}

fn parse(args: &[String]) -> Option<(&str, Options<'_>)> {
    let (command, rest) = args.split_first()?;
    let command = command.as_str();
    if !matches!(
        command,
        "add" | "sync" | "status" | "push-check" | "prune-retained" | "switch"
    ) {
        return None;
    }
    let mut options = Options::default();
    let mut args = rest.iter().map(String::as_str);
    while let Some(flag) = args.next() {
        if command == "switch"
            && options.switch_action.is_none()
            && matches!(flag, "status" | "advance" | "rollback")
        {
            options.switch_action = Some(flag);
            continue;
        }
        let slot = match flag {
            "--json" if !options.json => {
                options.json = true;
                continue;
            }
            "--refs-matched" if command == "switch" && !options.refs_matched => {
                options.refs_matched = true;
                continue;
            }
            "--sync" if command == "switch" && !options.sync => {
                options.sync = true;
                continue;
            }
            "--writes-carried-back" if command == "switch" && !options.writes_carried_back => {
                options.writes_carried_back = true;
                continue;
            }
            "--approve" if command == "switch" && !options.approve => {
                options.approve = true;
                continue;
            }
            "--repo" => &mut options.repo,
            "--db" => &mut options.db,
            "--hosted-repo" if command == "add" => &mut options.hosted_repo,
            "--direction" if command == "add" => &mut options.direction,
            "--remote" if command == "add" => &mut options.remote,
            "--path" if command == "add" => &mut options.path,
            "--retention-days" if command == "add" => &mut options.retention_days,
            "--now-ms" if command == "prune-retained" => &mut options.now_ms,
            "--step" if command == "switch" => &mut options.step,
            _ => return None,
        };
        let value = args
            .next()
            .filter(|arg| !arg.is_empty() && !arg.starts_with("--"))?;
        if slot.replace(value).is_some() {
            return None;
        }
    }
    if command == "add" {
        if (options.repo.is_none() && options.hosted_repo.is_none())
            || (options.hosted_repo.is_some() && options.path.is_some())
            || !matches!(options.direction, Some("incoming" | "outgoing"))
            || options.remote.is_none()
        {
            return None;
        }
    } else if command == "switch" {
        let action = options.switch_action?;
        options.repo?;
        if action == "advance" && (options.step.is_none() || options.writes_carried_back) {
            return None;
        }
        if action == "rollback" && (options.step.is_some() || options.refs_matched || options.sync)
        {
            return None;
        }
        if action == "status"
            && (options.step.is_some()
                || options.refs_matched
                || options.sync
                || options.writes_carried_back
                || options.approve)
        {
            return None;
        }
    } else if command != "status" && options.repo.is_none() {
        return None;
    }
    Some((command, options))
}

fn execute(command: &str, options: &Options<'_>) -> Result<Reply, Box<dyn std::error::Error>> {
    let retention_secs = match options.retention_days {
        None => DEFAULT_RETENTION_SECS,
        Some(days) => match days
            .parse::<u64>()
            .ok()
            .and_then(|days| days.checked_mul(24 * 60 * 60))
            .filter(|seconds| *seconds <= i64::MAX as u64 / 1_000)
        {
            Some(seconds) => seconds,
            None => {
                return Ok(Reply::error(
                    EXIT_USAGE,
                    "--retention-days must be a nonnegative number of days",
                ));
            }
        },
    };
    let time = match options.now_ms {
        None => now_ms(),
        Some(value) => match value.parse::<i64>() {
            Ok(value) if value >= 0 => value,
            _ => {
                return Ok(Reply::error(
                    EXIT_USAGE,
                    "--now-ms must be a nonnegative epoch timestamp",
                ));
            }
        },
    };
    let db = options
        .db
        .map(PathBuf::from)
        .or_else(SqliteStore::configured_path);
    let root = StorageConfig::data_root(db.as_deref());
    let db = db.unwrap_or_else(|| root.join("supremal.db"));
    let mut store = SqliteStore::open(db)?;
    if command == "status" && options.repo.is_none() {
        let mirrors = store.list_mirrors()?;
        let entries: Vec<_> = mirrors
            .iter()
            .map(|mirror| {
                let switch = mirror
                    .hosted_repo_id
                    .as_ref()
                    .and_then(|id| store.get_authority_switch(id).ok().flatten());
                (mirror, switch)
            })
            .collect();
        let text = if entries.is_empty() {
            "No repository mirrors configured.".into()
        } else {
            entries
                .iter()
                .map(|(mirror, switch)| status_text(mirror, switch.as_ref()))
                .collect::<Vec<_>>()
                .join("\n")
        };
        return Ok(Reply::ok(
            text,
            json!({
                "mirrors": entries
                    .iter()
                    .map(|(mirror, switch)| status_data(mirror, switch.as_ref()))
                    .collect::<Vec<_>>()
            }),
        ));
    }
    if command == "switch" {
        return execute_switch(&mut store, options, time);
    }
    let repo = options.repo.or(options.hosted_repo).unwrap();
    let existing = store.get_mirror(repo)?;
    if command == "add" {
        if existing.is_some() {
            return Ok(Reply::error(
                EXIT_FAILED,
                format!("mirror already configured: {repo}"),
            ));
        }
        let remote = git::resolve_remote(options.remote.unwrap())?;
        let config = match options.direction {
            Some("incoming") => MirrorConfig::Incoming { source: remote },
            _ => MirrorConfig::Outgoing {
                destination: remote,
            },
        };
        if let Some(hosted_target) = options.hosted_repo {
            let hosted = store.resolve_hosted_repo(hosted_target)?;
            if store.get_mirror_by_hosted_repo_id(&hosted.id)?.is_some() {
                return Ok(Reply::error(
                    EXIT_FAILED,
                    format!(
                        "hosted repository already has a mirror configured: {}/{}",
                        hosted.owner, hosted.name
                    ),
                ));
            }
            let path = store.hosted_repo_path(&hosted.id)?;
            git::init_bare_mirror(&path)?;
            let path = path.canonicalize()?;
            let path_str = path.to_str().ok_or("mirror path must be UTF-8")?;
            if store
                .list_mirrors()?
                .iter()
                .any(|existing| existing.local_path == path_str)
            {
                return Ok(Reply::error(
                    EXIT_FAILED,
                    "local bare repository is already configured as a mirror",
                ));
            }
            if let MirrorConfig::Incoming { source } = &config {
                git::protect_incoming(&path, source)?;
            }
            store.create_hosted_mirror(
                repo,
                &hosted.id,
                &config,
                path_str,
                retention_secs,
                time,
            )?;
            let mirror = store.get_mirror(repo)?.ok_or("mirror was not saved")?;
            let switch = store.get_authority_switch(&hosted.id)?;
            return Ok(Reply::ok(
                format!("Added {}", status_text(&mirror, switch.as_ref())),
                status_data(&mirror, switch.as_ref()),
            ));
        }
        let path = options
            .path
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("git").join(mirror_repository_name(repo)));
        git::init_bare_mirror(&path)?;
        let path = path.canonicalize()?;
        let path_str = path.to_str().ok_or("mirror path must be UTF-8")?;
        if store
            .list_mirrors()?
            .iter()
            .any(|existing| existing.local_path == path_str)
        {
            return Ok(Reply::error(
                EXIT_FAILED,
                "local bare repository is already configured as a mirror",
            ));
        }
        if let MirrorConfig::Incoming { source } = &config {
            git::protect_incoming(&path, source)?;
        }
        store.create_mirror(repo, &config, path_str, retention_secs, time)?;
        let mirror = store.get_mirror(repo)?.ok_or("mirror was not saved")?;
        return Ok(Reply::ok(
            format!("Added {}", status_text(&mirror, None)),
            status_data(&mirror, None),
        ));
    }
    let Some(mirror) = existing else {
        return Ok(Reply::error(
            EXIT_FAILED,
            format!("mirror not found: {repo}"),
        ));
    };
    let switch = mirror
        .hosted_repo_id
        .as_ref()
        .map(|id| store.get_authority_switch(id))
        .transpose()?
        .flatten();
    let path = Path::new(&mirror.local_path);
    match command {
        "status" => Ok(Reply::ok(
            status_text(&mirror, switch.as_ref()),
            status_data(&mirror, switch.as_ref()),
        )),
        "push-check" => {
            if let Some(ref sw) = switch {
                return match sw
                    .state
                    .allow_write(WritableAuthority::Supremal, sw.state.epoch)
                {
                    Ok(()) => Ok(Reply::ok(
                        "Push allowed: Supremal is authoritative.".into(),
                        json!({
                            "allowed": true,
                            "authority": sw.state.authority.as_str(),
                            "step": sw.state.step.as_str(),
                            "epoch": sw.state.epoch,
                        }),
                    )),
                    Err(err) => Ok(Reply {
                        code: EXIT_FAILED,
                        text: err.to_string(),
                        data: json!({
                            "allowed": false,
                            "reason": err.to_string(),
                            "authority": sw.state.authority.as_str(),
                            "step": sw.state.step.as_str(),
                            "epoch": sw.state.epoch,
                        }),
                    }),
                };
            }
            match git::check_incoming_push(&mirror.config) {
                PushDecision::Allowed => Ok(Reply::ok(
                    "Push allowed: Supremal is authoritative.".into(),
                    json!({"allowed": true}),
                )),
                PushDecision::Refused {
                    reason,
                    authoritative_address,
                } => {
                    let address = redact_secrets(authoritative_address);
                    Ok(Reply {
                        code: EXIT_FAILED,
                        text: format!("{reason}: {address}"),
                        data: json!({"allowed": false, "reason": reason, "authoritative_address": address}),
                    })
                }
            }
        }
        "sync" => sync(&mut store, &mirror, time),
        "prune-retained" => {
            let pruned = git::prune_expired_retained(path, time)?;
            store.prune_retained_mirror_commits(repo, time)?;
            Ok(Reply::ok(
                format!("Pruned {pruned} retention refs."),
                json!({"repo_id": redact_secrets(repo), "pruned": pruned}),
            ))
        }
        _ => unreachable!(),
    }
}

fn execute_switch(
    store: &mut SqliteStore,
    options: &Options<'_>,
    time: i64,
) -> Result<Reply, Box<dyn std::error::Error>> {
    let repo = options.repo.unwrap();
    let mirror = store.get_mirror(repo)?;
    let hosted_repo_id = match mirror.as_ref().and_then(|m| m.hosted_repo_id.clone()) {
        Some(id) => id,
        None => store.resolve_hosted_repo(repo)?.id,
    };
    let mirror = match mirror {
        Some(mirror) => Some(mirror),
        None => store.get_mirror_by_hosted_repo_id(&hosted_repo_id)?,
    };
    match options.switch_action.unwrap() {
        "status" => {
            let Some(switch) = store.get_authority_switch(&hosted_repo_id)? else {
                return Ok(Reply::error(
                    EXIT_FAILED,
                    format!("authority switch not configured: {repo}"),
                ));
            };
            Ok(Reply::ok(
                switch_text(repo, &switch),
                switch_data(repo, &switch),
            ))
        }
        "advance" => {
            let Some(next_step) = options.step.and_then(SwitchStep::parse) else {
                return Ok(Reply::error(
                    EXIT_USAGE,
                    "--step must be one of: freeze_source, final_sync_and_compare, switch, mirror_back, seal",
                ));
            };
            let mut refs_matched = options.refs_matched;
            if next_step == SwitchStep::FinalSyncAndCompare
                && options.sync
                && let Some(ref mirror) = mirror
            {
                let path = Path::new(&mirror.local_path);
                let remote = mirror.config.remote_address();
                let sync_reply = sync(store, mirror, time)?;
                if sync_reply.code != EXIT_OK {
                    return Ok(sync_reply);
                }
                refs_matched = git::compare_refs_with_remote(path, remote)?;
            }
            let updated = store.advance_authority_switch(
                &hosted_repo_id,
                next_step,
                refs_matched,
                options.approve,
                time,
            )?;
            if let Some(ref mirror) = mirror {
                sync_mirror_state_for_switch(store, mirror, &updated, time)?;
            }
            Ok(Reply::ok(
                switch_text(repo, &updated),
                switch_data(repo, &updated),
            ))
        }
        "rollback" => {
            let updated = store.rollback_authority_switch(
                &hosted_repo_id,
                options.writes_carried_back,
                options.approve,
                time,
            )?;
            if let Some(ref mirror) = mirror {
                sync_mirror_state_for_switch(store, mirror, &updated, time)?;
            }
            Ok(Reply::ok(
                switch_text(repo, &updated),
                switch_data(repo, &updated),
            ))
        }
        _ => unreachable!(),
    }
}

fn sync_mirror_state_for_switch(
    store: &mut SqliteStore,
    mirror: &RepositoryMirror,
    switch: &RepositoryAuthoritySwitch,
    time: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    let path = Path::new(&mirror.local_path);
    let remote = mirror.config.remote_address().to_owned();
    match switch.state.authority {
        WritableAuthority::Remote => {
            let desired = MirrorConfig::Incoming {
                source: remote.clone(),
            };
            if mirror.config != desired {
                store.update_mirror_direction(&mirror.repo_id, &desired, time)?;
            }
            git::protect_incoming(path, &remote)?;
        }
        WritableAuthority::Frozen => {
            git::protect_frozen(path)?;
        }
        WritableAuthority::Supremal => {
            let desired = MirrorConfig::Outgoing {
                destination: remote,
            };
            if mirror.config != desired {
                store.update_mirror_direction(&mirror.repo_id, &desired, time)?;
            }
            git::unprotect_for_supremal(path)?;
        }
    }
    Ok(())
}

fn switch_data(repo: &str, switch: &RepositoryAuthoritySwitch) -> Value {
    json!({
        "repo_id": redact_secrets(repo),
        "hosted_repo_id": switch.hosted_repo_id.0,
        "step": switch.state.step.as_str(),
        "authority": switch.state.authority.as_str(),
        "epoch": switch.state.epoch,
        "sealed": switch.state.sealed,
        "refs_matched": switch.state.refs_matched,
        "human_approved": switch.state.human_approved,
        "updated_at_ms": switch.updated_at_ms,
    })
}

fn switch_text(repo: &str, switch: &RepositoryAuthoritySwitch) -> String {
    format!(
        "{} (hosted {}): step={}, authority={}, epoch={}, sealed={}, refs_matched={}, human_approved={}",
        redact_secrets(repo),
        switch.hosted_repo_id.0,
        switch.state.step,
        switch.state.authority,
        switch.state.epoch,
        switch.state.sealed,
        switch.state.refs_matched,
        switch.state.human_approved,
    )
}

fn sync(
    store: &mut SqliteStore,
    mirror: &RepositoryMirror,
    time: i64,
) -> Result<Reply, Box<dyn std::error::Error>> {
    let repo = &mirror.repo_id;
    let path = Path::new(&mirror.local_path);
    let result = match &mirror.config {
        MirrorConfig::Incoming { source } => {
            git::sync_incoming(path, source, mirror.retention_secs, time)
        }
        MirrorConfig::Outgoing { destination } => {
            git::sync_outgoing(path, destination, &store.mirror_remote_refs(repo)?)
        }
    };
    match result {
        Ok(summary) => {
            let retained: Vec<_> = summary
                .retained
                .into_iter()
                .map(|commit| RetainedCommit {
                    ref_name: commit.ref_name,
                    old_oid: commit.old_oid,
                    change_kind: commit.change_kind.into(),
                    retention_ref: commit.retention_ref,
                    retained_at_ms: commit.retained_at_ms,
                    expires_at_ms: commit.expires_at_ms,
                })
                .collect();
            let outgoing = matches!(mirror.config, MirrorConfig::Outgoing { .. })
                .then_some(&summary.remote_refs);
            store.record_mirror_success(
                repo,
                time,
                summary.source_commit_at_ms,
                &retained,
                outgoing,
            )?;
            let updated = summary.updated_refs;
            let retained = retained.len();
            Ok(Reply::ok(
                format!(
                    "Synced {}: {updated} refs updated, {retained} retained.",
                    redact_secrets(repo)
                ),
                json!({"repo_id": redact_secrets(repo), "updated_refs": updated, "refs_behind": 0, "retained": retained}),
            ))
        }
        Err(err) => {
            store.record_mirror_stop(repo, time, &err.reason, err.refs_behind)?;
            Ok(Reply::error(EXIT_FAILED, err.reason))
        }
    }
}

fn status_data(mirror: &RepositoryMirror, switch: Option<&RepositoryAuthoritySwitch>) -> Value {
    let lag = mirror_lag(
        &mirror.state,
        mirror.last_success_at_ms,
        mirror.last_attempt_at_ms,
        mirror.refs_behind,
    );
    let state = match mirror.state {
        MirrorState::NeverSynced => "never_synced",
        MirrorState::Active => "active",
        MirrorState::Stopped { .. } => "stopped",
    };
    let (authority, address) = match mirror.config.authority() {
        RepositoryAuthority::Remote { address } => ("remote", Some(redact_secrets(address))),
        RepositoryAuthority::Local => ("local", None),
    };
    let switch_value = switch.map(|sw| {
        json!({
            "step": sw.state.step.as_str(),
            "authority": sw.state.authority.as_str(),
            "epoch": sw.state.epoch,
            "sealed": sw.state.sealed,
            "refs_matched": sw.state.refs_matched,
            "human_approved": sw.state.human_approved,
            "updated_at_ms": sw.updated_at_ms,
        })
    });
    json!({
        "repo_id": redact_secrets(&mirror.repo_id),
        "hosted_repo_id": mirror.hosted_repo_id.as_ref().map(|id| &id.0),
        "direction": mirror.config.direction().as_str(),
        "authority": authority,
        "authoritative_address": address,
        "remote": redact_secrets(mirror.config.remote_address()),
        "path": redact_secrets(&mirror.local_path),
        "retention_secs": mirror.retention_secs,
        "state": state,
        "lag_secs": lag.lag_secs,
        "refs_behind": lag.refs_behind,
        "reason": lag.reason.map(redact_secrets),
        "last_attempt_at_ms": mirror.last_attempt_at_ms,
        "last_success_at_ms": mirror.last_success_at_ms,
        "last_source_commit_at_ms": mirror.last_source_commit_at_ms,
        "switch": switch_value,
    })
}

fn status_text(mirror: &RepositoryMirror, switch: Option<&RepositoryAuthoritySwitch>) -> String {
    let data = status_data(mirror, switch);
    let reason = data["reason"]
        .as_str()
        .map_or_else(String::new, |reason| format!(" — {reason}"));
    let behind = data["refs_behind"]
        .as_u64()
        .map_or_else(|| "unknown".into(), |refs| refs.to_string());
    let lag = data["lag_secs"]
        .as_u64()
        .map_or_else(|| "unknown".into(), |seconds| format!("{seconds}s"));
    let switch_suffix = switch.map_or_else(String::new, |sw| {
        format!(
            "; switch: {} ({}, epoch {})",
            sw.state.step, sw.state.authority, sw.state.epoch
        )
    });
    format!(
        "{} ({}, {} authority): {}; refs behind: {behind}; lag: {lag}{switch_suffix}{reason}",
        data["repo_id"].as_str().unwrap(),
        data["direction"].as_str().unwrap(),
        data["authority"].as_str().unwrap(),
        data["state"].as_str().unwrap()
    )
}
