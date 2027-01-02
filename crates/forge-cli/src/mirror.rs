use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_connect::action::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, MirrorActionTransport,
    parse_effect_desired_digest,
};
use forge_core::action::{
    ActionActors, ActionClass, ActionDenial, ActionKind, ActionPreview, ActionState, ActionTarget,
};
use forge_core::mirror::{
    DEFAULT_RETENTION_SECS, MirrorConfig, MirrorState, PushDecision, Refs, RepositoryAuthority,
    mirror_lag,
};
use forge_core::packet::redact_secrets;
use forge_git::mirror as git;
use forge_server::{claims::now_ms, views};
use forge_store::mirror::{RepositoryMirror, RetainedCommit, mirror_repository_name};
use forge_store::{
    ActionRecord, NewAction, NewActionLogEntry, SqliteStore, StorageConfig, StoreError,
};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE};

const DEFAULT_INITIATOR: &str = "local-operator";
const DEFAULT_EXECUTOR: &str = "sup-mirror-cli";
const DEFAULT_ACCOUNT: &str = "local:mirror:operator";

const USAGE: &str = "Usage: sup mirror <command> [--db PATH] [--json]
  add --repo ID --direction incoming|outgoing --remote ADDRESS [--path BARE_PATH] [--retention-days N]
  sync --repo ID [--grant-id ID] [--initiator NAME] [--agent NAME] [--executor NAME] [--account ID] [--idempotency-key KEY]
  status [--repo ID]
  push-check --repo ID
  prune-retained --repo ID [--now-ms MS]";

#[derive(Default)]
struct Options<'a> {
    repo: Option<&'a str>,
    direction: Option<&'a str>,
    remote: Option<&'a str>,
    path: Option<&'a str>,
    retention_days: Option<&'a str>,
    now_ms: Option<&'a str>,
    grant_id: Option<&'a str>,
    initiator: Option<&'a str>,
    agent: Option<&'a str>,
    executor: Option<&'a str>,
    account: Option<&'a str>,
    idempotency_key: Option<&'a str>,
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
        "add" | "sync" | "status" | "push-check" | "prune-retained"
    ) {
        return None;
    }
    let mut options = Options::default();
    let mut args = rest.iter().map(String::as_str);
    while let Some(flag) = args.next() {
        let slot = match flag {
            "--json" if !options.json => {
                options.json = true;
                continue;
            }
            "--repo" => &mut options.repo,
            "--db" => &mut options.db,
            "--direction" if command == "add" => &mut options.direction,
            "--remote" if command == "add" => &mut options.remote,
            "--path" if command == "add" => &mut options.path,
            "--retention-days" if command == "add" => &mut options.retention_days,
            "--now-ms" if command == "prune-retained" => &mut options.now_ms,
            "--grant-id" if command == "sync" => &mut options.grant_id,
            "--initiator" if command == "sync" => &mut options.initiator,
            "--agent" if command == "sync" => &mut options.agent,
            "--executor" if command == "sync" => &mut options.executor,
            "--account" if command == "sync" => &mut options.account,
            "--idempotency-key" if command == "sync" => &mut options.idempotency_key,
            _ => return None,
        };
        let value = args
            .next()
            .filter(|arg| !arg.is_empty() && !arg.starts_with("--"))?;
        if slot.replace(value).is_some() {
            return None;
        }
    }
    if (command != "status" && options.repo.is_none())
        || (command == "add"
            && (!matches!(options.direction, Some("incoming" | "outgoing"))
                || options.remote.is_none()))
    {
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
        let text = if mirrors.is_empty() {
            "No repository mirrors configured.".into()
        } else {
            mirrors
                .iter()
                .map(status_text)
                .collect::<Vec<_>>()
                .join("\n")
        };
        return Ok(Reply::ok(
            text,
            json!({"mirrors": mirrors.iter().map(status_data).collect::<Vec<_>>()}),
        ));
    }
    let repo = options.repo.unwrap();
    let existing = store.get_mirror(repo)?;
    if command == "add" {
        if store.is_automation_stopped()? {
            return Ok(Reply::error(
                EXIT_FAILED,
                ActionDenial::AutomationStopped.reason(),
            ));
        }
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
            format!("Added {}", status_text(&mirror)),
            status_data(&mirror),
        ));
    }
    let Some(mirror) = existing else {
        return Ok(Reply::error(
            EXIT_FAILED,
            format!("mirror not found: {repo}"),
        ));
    };
    let path = Path::new(&mirror.local_path);
    match command {
        "status" => Ok(Reply::ok(status_text(&mirror), status_data(&mirror))),
        "push-check" => match git::check_incoming_push(&mirror.config) {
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
        },
        "sync" => sync(&mut store, &mirror, options, time),
        "prune-retained" => {
            if store.is_automation_stopped()? {
                return Ok(Reply::error(
                    EXIT_FAILED,
                    ActionDenial::AutomationStopped.reason(),
                ));
            }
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

fn sync(
    store: &mut SqliteStore,
    mirror: &RepositoryMirror,
    options: &Options<'_>,
    time: i64,
) -> Result<Reply, Box<dyn std::error::Error>> {
    match &mirror.config {
        MirrorConfig::Incoming { source } => sync_incoming(store, mirror, source, time),
        MirrorConfig::Outgoing { destination } => {
            sync_outgoing(store, mirror, destination, options, time)
        }
    }
}

fn sync_incoming(
    store: &mut SqliteStore,
    mirror: &RepositoryMirror,
    source: &str,
    time: i64,
) -> Result<Reply, Box<dyn std::error::Error>> {
    if store.is_automation_stopped()? {
        return Ok(Reply::error(
            EXIT_FAILED,
            ActionDenial::AutomationStopped.reason(),
        ));
    }
    let repo = &mirror.repo_id;
    let path = Path::new(&mirror.local_path);
    match git::sync_incoming(path, source, mirror.retention_secs, time) {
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
            store.record_mirror_success(
                repo,
                time,
                summary.source_commit_at_ms,
                &retained,
                None,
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
            if !store.is_automation_stopped()? {
                store.record_mirror_stop(repo, time, &err.reason, err.refs_behind)?;
            }
            Ok(Reply::error(EXIT_FAILED, err.reason))
        }
    }
}

struct OutgoingBatchExecution {
    action_id: String,
    updated_refs: usize,
}

fn sync_outgoing(
    store: &mut SqliteStore,
    mirror: &RepositoryMirror,
    destination: &str,
    options: &Options<'_>,
    time: i64,
) -> Result<Reply, Box<dyn std::error::Error>> {
    let repo = &mirror.repo_id;
    let path = Path::new(&mirror.local_path);
    let actors = ActionActors {
        initiator: options.initiator.unwrap_or(DEFAULT_INITIATOR).to_owned(),
        agent: options.agent.map(str::to_owned),
        executor: options.executor.unwrap_or(DEFAULT_EXECUTOR).to_owned(),
        account: options.account.unwrap_or(DEFAULT_ACCOUNT).to_owned(),
    };
    let grant_id = options.grant_id.map(str::to_owned);
    if store.is_automation_stopped()? {
        record_stopped_outgoing_sync(
            store,
            repo,
            destination,
            &actors,
            grant_id.as_deref(),
            options.idempotency_key,
            time,
        )?;
        return Ok(Reply::error(
            EXIT_FAILED,
            ActionDenial::AutomationStopped.reason(),
        ));
    }

    let (stored_single, stored_unblock, stored_apply) = match options.idempotency_key {
        Some(key) => (
            store.get_action_by_idempotency_key(key)?,
            store.get_action_by_idempotency_key(&format!("{key}:unblock"))?,
            store.get_action_by_idempotency_key(&format!("{key}:apply"))?,
        ),
        None => (None, None, None),
    };
    let has_stored = stored_single.is_some() || stored_unblock.is_some() || stored_apply.is_some();

    let expected = store.mirror_remote_refs(repo)?;
    let plan = match git::plan_outgoing(path, destination, &expected) {
        Ok(plan) => plan,
        Err(err) => {
            if !store.is_automation_stopped()? {
                store.record_mirror_stop(repo, time, &err.reason, err.refs_behind)?;
            }
            return Ok(Reply::error(EXIT_FAILED, err.reason));
        }
    };

    if !has_stored && plan.is_noop() && plan.conflicts().is_empty() {
        if expected != *plan.desired_refs() || mirror.state != MirrorState::Active {
            store.record_mirror_success(
                repo,
                time,
                plan.source_commit_at_ms(),
                &[],
                Some(plan.desired_refs()),
            )?;
        }
        return Ok(Reply::ok(
            format!(
                "Synced {}: 0 refs updated, 0 retained.",
                redact_secrets(repo)
            ),
            json!({
                "repo_id": redact_secrets(repo),
                "updated_refs": 0,
                "refs_behind": 0,
                "retained": 0,
            }),
        ));
    }

    let mut total_updated = 0usize;
    let final_action_id;

    if let Some(ref record) = stored_single {
        let first_batch = plan
            .into_single_batch_plans()
            .into_iter()
            .next()
            .expect("single-batch plan list is non-empty");
        let outcome = match execute_outgoing_batch(
            store,
            repo,
            path,
            destination,
            &actors,
            grant_id.as_deref(),
            expected,
            first_batch,
            options.idempotency_key,
            options.idempotency_key,
            Some(record),
            time,
        )? {
            Ok(done) => done,
            Err(reply) => return Ok(reply),
        };
        total_updated = outcome.updated_refs;
        final_action_id = outcome.action_id;
    } else if stored_unblock.is_some() || stored_apply.is_some() {
        let key = options
            .idempotency_key
            .expect("child keys require explicit key");
        let unblock_key = format!("{key}:unblock");
        let apply_key = format!("{key}:apply");
        let mut batches = plan.into_single_batch_plans().into_iter();
        let first = batches.next().expect("plan list is non-empty");
        if let Some(second) = batches.next() {
            let batch1 = match execute_outgoing_batch(
                store,
                repo,
                path,
                destination,
                &actors,
                grant_id.as_deref(),
                expected,
                first,
                Some(&unblock_key),
                options.idempotency_key,
                stored_unblock.as_ref(),
                time,
            )? {
                Ok(done) => done,
                Err(reply) => return Ok(reply),
            };
            total_updated += batch1.updated_refs;
            let expected_after_unblock = store.mirror_remote_refs(repo)?;
            let batch2 = match execute_outgoing_batch(
                store,
                repo,
                path,
                destination,
                &actors,
                grant_id.as_deref(),
                expected_after_unblock,
                second,
                Some(&apply_key),
                options.idempotency_key,
                stored_apply.as_ref(),
                time,
            )? {
                Ok(done) => done,
                Err(reply) => return Ok(reply),
            };
            total_updated += batch2.updated_refs;
            final_action_id = batch2.action_id;
        } else {
            let mut current_expected = expected;
            if let Some(ref unblock_record) = stored_unblock
                && ActionState::parse(&unblock_record.state) != Some(ActionState::Confirmed)
            {
                let read_back_plan = git::OutgoingPlan::for_read_back(
                    first.remote().to_owned(),
                    first.actual_refs().clone(),
                    first.actual_refs().clone(),
                    first.source_commit_at_ms(),
                );
                let batch1 = match execute_outgoing_batch(
                    store,
                    repo,
                    path,
                    destination,
                    &actors,
                    grant_id.as_deref(),
                    current_expected,
                    read_back_plan,
                    Some(&unblock_key),
                    options.idempotency_key,
                    Some(unblock_record),
                    time,
                )? {
                    Ok(done) => done,
                    Err(reply) => return Ok(reply),
                };
                total_updated += batch1.updated_refs;
                current_expected = store.mirror_remote_refs(repo)?;
            }
            let batch2 = match execute_outgoing_batch(
                store,
                repo,
                path,
                destination,
                &actors,
                grant_id.as_deref(),
                current_expected,
                first,
                Some(&apply_key),
                options.idempotency_key,
                stored_apply.as_ref(),
                time,
            )? {
                Ok(done) => done,
                Err(reply) => return Ok(reply),
            };
            total_updated += batch2.updated_refs;
            final_action_id = batch2.action_id;
        }
    } else {
        let mut batches = plan.into_single_batch_plans().into_iter();
        let first = batches.next().expect("plan list is non-empty");
        if let Some(second) = batches.next() {
            let unblock_key = options.idempotency_key.map(|k| format!("{k}:unblock"));
            let apply_key = options.idempotency_key.map(|k| format!("{k}:apply"));
            let batch1 = match execute_outgoing_batch(
                store,
                repo,
                path,
                destination,
                &actors,
                grant_id.as_deref(),
                expected,
                first,
                unblock_key.as_deref(),
                options.idempotency_key,
                None,
                time,
            )? {
                Ok(done) => done,
                Err(reply) => return Ok(reply),
            };
            total_updated += batch1.updated_refs;
            let expected_after_unblock = store.mirror_remote_refs(repo)?;
            let batch2 = match execute_outgoing_batch(
                store,
                repo,
                path,
                destination,
                &actors,
                grant_id.as_deref(),
                expected_after_unblock,
                second,
                apply_key.as_deref(),
                options.idempotency_key,
                None,
                time,
            )? {
                Ok(done) => done,
                Err(reply) => return Ok(reply),
            };
            total_updated += batch2.updated_refs;
            final_action_id = batch2.action_id;
        } else {
            let outcome = match execute_outgoing_batch(
                store,
                repo,
                path,
                destination,
                &actors,
                grant_id.as_deref(),
                expected,
                first,
                options.idempotency_key,
                options.idempotency_key,
                None,
                time,
            )? {
                Ok(done) => done,
                Err(reply) => return Ok(reply),
            };
            total_updated = outcome.updated_refs;
            final_action_id = outcome.action_id;
        }
    }

    Ok(Reply::ok(
        format!(
            "Synced {}: {total_updated} refs updated, 0 retained.",
            redact_secrets(repo)
        ),
        json!({
            "repo_id": redact_secrets(repo),
            "action_id": final_action_id,
            "updated_refs": total_updated,
            "refs_behind": 0,
            "retained": 0,
        }),
    ))
}

#[allow(clippy::too_many_arguments)]
fn execute_outgoing_batch(
    store: &mut SqliteStore,
    repo: &str,
    path: &Path,
    destination: &str,
    actors: &ActionActors,
    grant_id: Option<&str>,
    expected: Refs,
    plan: git::OutgoingPlan,
    explicit_batch_key: Option<&str>,
    caller_explicit_key: Option<&str>,
    stored: Option<&ActionRecord>,
    time: i64,
) -> Result<Result<OutgoingBatchExecution, Reply>, Box<dyn std::error::Error>> {
    let conflict_detail = plan.conflict_detail();
    let refs_behind = plan.updated_refs();
    let transport = MirrorActionTransport::new(repo, path, &actors.account, expected, plan);
    let desired_digest = transport.desired_digest();
    let request = stored
        .and_then(|record| {
            replay_request_from_record(
                record,
                repo,
                transport.plan().remote(),
                actors,
                grant_id,
                &desired_digest,
            )
        })
        .unwrap_or_else(|| {
            let idempotency_key = explicit_batch_key.map_or_else(
                || transport.default_idempotency_key(actors.requesting_actor(), grant_id),
                str::to_owned,
            );
            let action_id = MirrorActionTransport::action_id_for_key(&idempotency_key);
            let preview = transport.preview(&idempotency_key);
            ActionRequest {
                id: action_id,
                preview,
                actors: actors.clone(),
                grant_id: grant_id.map(str::to_owned),
                approval: None,
            }
        });

    let execution = ActionPipeline::new(store, &transport).execute(&request, |_| {
        Ok(ActionConditions {
            now_ms: time,
            permission_allowed: true,
            policy_allowed: true,
        })
    });

    match execution {
        Ok(record) => match ActionState::parse(&record.state) {
            Some(ActionState::Confirmed) => {
                let summary = transport.into_plan().into_summary();
                store.record_mirror_success(
                    repo,
                    time,
                    summary.source_commit_at_ms,
                    &[],
                    Some(&summary.remote_refs),
                )?;
                Ok(Ok(OutgoingBatchExecution {
                    action_id: record.id,
                    updated_refs: summary.updated_refs,
                }))
            }
            Some(ActionState::Refused) => {
                let reason = record
                    .outcome
                    .unwrap_or_else(|| "mirror push refused".to_owned());
                Ok(Err(Reply::error(EXIT_FAILED, reason)))
            }
            Some(ActionState::Superseded) => {
                let reason = conflict_detail
                    .or(record.outcome)
                    .unwrap_or_else(|| "mirror push superseded".to_owned());
                let reason = redact_secrets(&reason);
                if !store.is_automation_stopped()? {
                    store.record_mirror_stop(repo, time, &reason, Some(refs_behind))?;
                }
                Ok(Err(Reply::error(EXIT_FAILED, reason)))
            }
            _ => {
                let reason = record.outcome.unwrap_or_else(|| {
                    format!("mirror push did not complete (state: {})", record.state)
                });
                let reason = redact_secrets(&reason);
                if !store.is_automation_stopped()? {
                    store.record_mirror_stop(repo, time, &reason, Some(refs_behind))?;
                }
                Ok(Err(Reply::error(EXIT_FAILED, reason)))
            }
        },
        Err(ActionError::Store(StoreError::AutomationStopped)) => {
            record_stopped_outgoing_sync(
                store,
                repo,
                destination,
                actors,
                grant_id,
                caller_explicit_key.or(explicit_batch_key),
                time,
            )?;
            Ok(Err(Reply::error(
                EXIT_FAILED,
                ActionDenial::AutomationStopped.reason(),
            )))
        }
        Err(err) => {
            let reason = redact_secrets(&err.to_string());
            if !store.is_automation_stopped()? {
                store.record_mirror_stop(repo, time, &reason, Some(refs_behind))?;
            }
            Ok(Err(Reply::error(EXIT_FAILED, reason)))
        }
    }
}

fn replay_request_from_record(
    stored: &ActionRecord,
    repo: &str,
    remote: &str,
    actors: &ActionActors,
    grant_id: Option<&str>,
    expected_desired_digest: &str,
) -> Option<ActionRequest> {
    if stored.grant_id.as_deref() != grant_id {
        return None;
    }
    let payload: Value = serde_json::from_str(&stored.payload).ok()?;
    let expected_subject = format!("mirror:{}", redact_secrets(remote));
    if payload["kind"].as_str() != Some(ActionKind::PushMirror.as_str())
        || payload["class"].as_str() != Some(ActionKind::PushMirror.class().as_str())
        || payload["repository"].as_str() != Some(repo)
        || payload["subject"].as_str() != Some(expected_subject.as_str())
        || payload["account"].as_str() != Some(actors.account.as_str())
        || payload["actor_account"].as_str() != Some(actors.account.as_str())
        || payload["initiator"].as_str() != Some(actors.initiator.as_str())
        || payload["agent"].as_str() != actors.agent.as_deref()
        || payload["executor"].as_str() != Some(actors.executor.as_str())
        || !payload["approval"].is_null()
    {
        return None;
    }
    let expected_revision = payload["expected_revision"].as_str()?;
    let effect = payload["effect"].as_str()?;
    let cost = payload["cost"].as_str()?;
    if parse_effect_desired_digest(effect) != Some(expected_desired_digest) {
        return None;
    }
    let request = ActionRequest {
        id: stored.id.clone(),
        preview: ActionPreview {
            account: actors.account.clone(),
            target: ActionTarget {
                repository: repo.to_owned(),
                subject: expected_subject,
            },
            expected_revision: expected_revision.to_owned(),
            effect: effect.to_owned(),
            cost: cost.to_owned(),
            action_class: ActionKind::PushMirror.class(),
            action_kind: ActionKind::PushMirror,
            idempotency_key: stored.idempotency_key.clone(),
        },
        actors: actors.clone(),
        grant_id: grant_id.map(str::to_owned),
        approval: None,
    };
    request.matches_record(stored).then_some(request)
}

fn record_stopped_outgoing_sync(
    store: &mut SqliteStore,
    repo: &str,
    destination: &str,
    actors: &ActionActors,
    grant_id: Option<&str>,
    explicit_key: Option<&str>,
    time: i64,
) -> Result<(), StoreError> {
    let redacted_destination = redact_secrets(destination);
    let redacted_explicit_key = explicit_key.map(redact_secrets);
    let material = format!(
        "push-mirror-stopped\0{repo}\0{redacted_destination}\0{}\0{}\0{}\0{}",
        actors.account,
        actors.requesting_actor(),
        grant_id.unwrap_or(""),
        redacted_explicit_key.as_deref().unwrap_or("")
    );
    let idempotency_key = format!(
        "push-mirror-stopped:{}",
        forge_store::sha256_hex(material.as_bytes())
    );
    let action_id = MirrorActionTransport::action_id_for_key(&idempotency_key);
    let detail = match redacted_explicit_key.as_deref() {
        Some(key) => format!(
            "{} (requested idempotency_key: {key})",
            ActionDenial::AutomationStopped.reason()
        ),
        None => ActionDenial::AutomationStopped.reason().to_owned(),
    };
    let entry = NewActionLogEntry {
        action_id: action_id.clone(),
        idempotency_key: idempotency_key.clone(),
        event_kind: "automation_stopped".to_owned(),
        state: ActionState::Refused.as_str().to_owned(),
        initiator: actors.initiator.clone(),
        agent: actors.agent.clone(),
        executor: actors.executor.clone(),
        account: actors.account.clone(),
        grant_id: grant_id.map(str::to_owned),
        detail: detail.clone(),
        created_at_ms: time,
    };
    if store
        .get_action_by_idempotency_key(&idempotency_key)?
        .is_some()
    {
        store.append_action_log(&entry)
    } else {
        let payload = json!({
            "kind": ActionKind::PushMirror.as_str(),
            "class": ActionClass::A2.as_str(),
            "repository": repo,
            "subject": format!("mirror:{redacted_destination}"),
            "account": actors.account,
            "actor_account": actors.account,
            "initiator": actors.initiator,
            "agent": actors.agent,
            "executor": actors.executor,
        })
        .to_string();
        store.record_action_with_log(
            &NewAction {
                id: action_id,
                idempotency_key,
                action_class: ActionClass::A2.as_str().to_owned(),
                state: ActionState::Refused.as_str().to_owned(),
                actor: actors.requesting_actor().to_owned(),
                account: actors.account.clone(),
                grant_id: grant_id.map(str::to_owned),
                payload,
                outcome: Some(detail),
                created_at_ms: time,
                updated_at_ms: time,
            },
            &entry,
        )
    }
}

fn status_data(mirror: &RepositoryMirror) -> Value {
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
    json!({
        "repo_id": redact_secrets(&mirror.repo_id),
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
    })
}

fn status_text(mirror: &RepositoryMirror) -> String {
    let data = status_data(mirror);
    let reason = data["reason"]
        .as_str()
        .map_or_else(String::new, |reason| format!(" — {reason}"));
    let behind = data["refs_behind"]
        .as_u64()
        .map_or_else(|| "unknown".into(), |refs| refs.to_string());
    let lag = data["lag_secs"]
        .as_u64()
        .map_or_else(|| "unknown".into(), |seconds| format!("{seconds}s"));
    format!(
        "{} ({}, {} authority): {}; refs behind: {behind}; lag: {lag}{reason}",
        data["repo_id"].as_str().unwrap(),
        data["direction"].as_str().unwrap(),
        data["authority"].as_str().unwrap(),
        data["state"].as_str().unwrap()
    )
}
