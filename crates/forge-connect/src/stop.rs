//! Latch the local stop before doing any provider reads.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use forge_core::account::AccountId;
use forge_core::action::{ActionKind, ActionPreview, ActionState, ActionTarget};
use forge_store::profile::Profile;
use forge_store::{
    ActionRecord, PersistedQueuePause, QueuePauseUpdate, SqliteStore, StopStoreSummary, StoreError,
};
use serde_json::Value;

use crate::TransportError;
use crate::action::{ActionTransport, GhCliActionTransport};
use crate::github::GhCliTransport;
use crate::mergify::{HostPause, read_configured_queue_pause};
use crate::queue_control::valid_repository;

#[derive(Debug)]
pub struct StopReport {
    pub revocations: Option<StopStoreSummary>,
    pub actions: Vec<StoppedAction>,
    pub paused_queues: Vec<PersistedQueuePause>,
    pub warnings: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct StoppedAction {
    pub id: String,
    pub outcome: StopActionOutcome,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum StopActionOutcome {
    Confirmed,
    NotSent,
    Unknown,
}

impl StopActionOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::NotSent => "not_sent",
            Self::Unknown => "unknown",
        }
    }
}

/// Maximum concurrent provider read-back workers during an emergency stop so
/// stop bursts stay bounded within shared GitHub rate limits.
const MAX_STOP_READ_BACK_WORKERS: usize = 3;

pub fn stop_all_automation(
    path: &Path,
    now_ms: i64,
    reason: &str,
) -> Result<StopReport, StoreError> {
    let profile = Profile::from_database(path);
    let transports: Arc<Mutex<HashMap<AccountId, Arc<GhCliActionTransport>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    stop_with_reader(path, now_ms, reason, move |preview| {
        read_configured_effect(preview, profile.as_ref(), &transports)
    })
}

struct ReadBack {
    applied: bool,
    owned_pause_at: Option<String>,
}

impl From<bool> for ReadBack {
    fn from(applied: bool) -> Self {
        Self {
            applied,
            owned_pause_at: None,
        }
    }
}

fn unknown() -> TransportError {
    TransportError::Failed("provider outcome unconfirmed".to_owned())
}

fn observed_effect(applied: bool) -> Result<ReadBack, TransportError> {
    // A snapshot without the effect cannot rule out a write still being
    // processed by the provider, even after the sending process exits.
    if applied {
        Ok(ReadBack::from(true))
    } else {
        Err(unknown())
    }
}

fn read_configured_effect(
    preview: &ActionPreview,
    profile: Option<&Profile>,
    transports: &Mutex<HashMap<AccountId, Arc<GhCliActionTransport>>>,
) -> Result<ReadBack, TransportError> {
    match preview.action_kind {
        ActionKind::AddLabel => {
            let account = AccountId::parse(&preview.account).ok_or_else(unknown)?;
            let profile = profile.ok_or_else(unknown)?.clone();
            let transport = {
                let mut map = transports
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(existing) = map.get(&account) {
                    existing.clone()
                } else {
                    let created = Arc::new(GhCliActionTransport::new(GhCliTransport::new(
                        profile,
                        account.clone(),
                    )?));
                    map.insert(account, created.clone());
                    created
                }
            };
            transport
                .read_effect_applied(preview)
                .and_then(observed_effect)
        }
        ActionKind::PauseQueue | ActionKind::ResumeQueue
            if valid_repository(&preview.target.repository) =>
        {
            let pause = read_configured_queue_pause(&preview.target.repository)?;
            read_queue_effect(preview.action_kind, &preview.effect, pause)
        }
        _ => Err(unknown()),
    }
}

fn read_queue_effect(
    kind: ActionKind,
    owned_reason: &str,
    pause: HostPause,
) -> Result<ReadBack, TransportError> {
    match pause {
        HostPause::Open => observed_effect(kind == ActionKind::ResumeQueue),
        HostPause::Paused {
            reason: Some(reason),
            paused_at: Some(at),
        } if reason == owned_reason && kind == ActionKind::PauseQueue => Ok(ReadBack {
            applied: true,
            owned_pause_at: Some(at),
        }),
        _ => Err(unknown()),
    }
}

/// The supplied reader must return `Ok(false)` only for definitive absence,
/// not merely because an eventual-consistency read does not yet show the effect.
pub fn stop_with_read_back(
    path: &Path,
    now_ms: i64,
    reason: &str,
    read_effect: impl Fn(&ActionPreview) -> Result<bool, TransportError> + Send + Sync + 'static,
) -> Result<StopReport, StoreError> {
    stop_with_reader(path, now_ms, reason, move |preview| {
        read_effect(preview).map(ReadBack::from)
    })
}

fn stop_with_reader(
    path: &Path,
    now_ms: i64,
    reason: &str,
    read_effect: impl Fn(&ActionPreview) -> Result<ReadBack, TransportError> + Send + Sync + 'static,
) -> Result<StopReport, StoreError> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let revocations = SqliteStore::stop_at_path(path, now_ms, "local operator", reason)?;
    let mut report = StopReport {
        revocations: None,
        actions: Vec::new(),
        paused_queues: Vec::new(),
        warnings: Vec::new(),
    };
    match revocations {
        Ok(summary) => report.revocations = Some(summary),
        Err(error) => report
            .warnings
            .push(format!("Revocation cleanup is pending: {error}")),
    }
    let mut store = match path.try_exists().map_err(StoreError::from) {
        Ok(false) => return Ok(report),
        Ok(true) => SqliteStore::open_stop_report(path),
        Err(error) => Err(error),
    };
    let store = match &mut store {
        Ok(store) => store,
        Err(error) => {
            report
                .warnings
                .push(format!("Action and queue history unavailable: {error}"));
            return Ok(report);
        }
    };
    match store.list_queue_pauses() {
        Ok(pauses) => report.paused_queues = pauses,
        Err(error) => report
            .warnings
            .push(format!("Queue pause history unavailable: {error}")),
    }
    let actions = match store.list_actions() {
        Ok(actions) => actions,
        Err(error) => {
            report
                .warnings
                .push(format!("Action history unavailable: {error}"));
            return Ok(report);
        }
    };
    let mut pending = Vec::new();
    for action in actions {
        let outcome = match ActionState::parse(&action.state) {
            Some(ActionState::Confirmed) => StopActionOutcome::Confirmed,
            Some(ActionState::NotSent) => StopActionOutcome::NotSent,
            Some(ActionState::Sending | ActionState::Unconfirmed) => {
                if let Some(preview) = preview(&action) {
                    pending.push((report.actions.len(), preview, action.clone()));
                }
                StopActionOutcome::Unknown
            }
            _ => continue,
        };
        report.actions.push(StoppedAction {
            id: action.id,
            outcome,
        });
    }
    let worker_count = pending.len().min(MAX_STOP_READ_BACK_WORKERS);
    let pending = Arc::new(Mutex::new(pending.into_iter()));
    let read_effect = Arc::new(read_effect);
    let (send, receive) = mpsc::channel();
    for _ in 0..worker_count {
        let (pending, read_effect, send) = (pending.clone(), read_effect.clone(), send.clone());
        let _ = std::thread::Builder::new().spawn(move || {
            while Instant::now() < deadline {
                let Some((index, preview, action)) =
                    pending.lock().expect("stop work queue").next()
                else {
                    break;
                };
                let result = read_effect(&preview);
                if send.send((index, action, preview, result)).is_err() {
                    break;
                }
            }
        });
    }
    drop(send);
    while let Ok((index, action, preview, result)) =
        receive.recv_timeout(deadline.saturating_duration_since(Instant::now()))
    {
        // A live service may still be waiting for a request it handed off.
        // The effect being absent at this instant is not proof it won't land.
        let (state, outcome) = match &result {
            Ok(ReadBack { applied: true, .. }) => {
                (ActionState::Confirmed, StopActionOutcome::Confirmed)
            }
            Ok(ReadBack { applied: false, .. })
                if action.state == "unconfirmed" || matches!(store.writer_is_open(), Ok(false)) =>
            {
                (ActionState::NotSent, StopActionOutcome::NotSent)
            }
            _ => continue,
        };
        let repository = preview.target.repository.as_str();
        let reason = preview.effect.as_str();
        let owned_at = result.ok().and_then(|read| read.owned_pause_at);
        let queue = match (preview.action_kind, state, owned_at.as_deref()) {
            (ActionKind::PauseQueue, ActionState::Confirmed, Some(at)) => {
                Some(QueuePauseUpdate::Confirm {
                    repository,
                    reason,
                    at,
                })
            }
            (ActionKind::PauseQueue, ActionState::NotSent, _) => {
                Some(QueuePauseUpdate::DiscardPending { repository, reason })
            }
            (ActionKind::ResumeQueue, ActionState::Confirmed, _) => {
                Some(QueuePauseUpdate::Clear { repository, reason })
            }
            _ => None,
        };
        let queues_updated = queue.is_some();
        report.actions[index].outcome = outcome;
        if let Err(error) = store.record_stop_read_back(&action, state.as_str(), now_ms, queue) {
            report
                .warnings
                .push(format!("Read-back result could not be saved: {error}"));
        } else if queues_updated {
            match store.list_queue_pauses() {
                Ok(pauses) => report.paused_queues = pauses,
                Err(error) => report
                    .warnings
                    .push(format!("Queue pause history unavailable: {error}")),
            }
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    Ok(report)
}

fn preview(action: &ActionRecord) -> Option<ActionPreview> {
    let payload: Value = serde_json::from_str(&action.payload).ok()?;
    let kind = ActionKind::parse(payload["kind"].as_str()?)?;
    Some(ActionPreview {
        action_kind: kind,
        action_class: kind.class(),
        target: ActionTarget {
            repository: payload["repository"].as_str()?.to_owned(),
            subject: payload["subject"].as_str()?.to_owned(),
        },
        expected_revision: payload["expected_revision"].as_str()?.to_owned(),
        effect: payload["effect"].as_str()?.to_owned(),
        cost: payload["cost"].as_str()?.to_owned(),
        account: action.account.clone(),
        idempotency_key: action.idempotency_key.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_snapshot_without_a_label_does_not_settle_an_in_flight_write() {
        assert!(observed_effect(false).is_err());
        assert!(observed_effect(true).unwrap().applied);
    }

    #[test]
    fn queue_read_back_only_attributes_the_same_pause() {
        let owned = || HostPause::Paused {
            reason: Some("ours".to_owned()),
            paused_at: Some("now".to_owned()),
        };
        let paused = read_queue_effect(ActionKind::PauseQueue, "ours", owned()).unwrap();
        assert!(paused.applied);
        assert_eq!(paused.owned_pause_at.as_deref(), Some("now"));
        assert!(read_queue_effect(ActionKind::ResumeQueue, "ours", owned()).is_err());
        assert!(
            read_queue_effect(ActionKind::ResumeQueue, "ours", HostPause::Open)
                .unwrap()
                .applied
        );
        assert!(read_queue_effect(ActionKind::PauseQueue, "ours", HostPause::Open).is_err());
        assert!(read_queue_effect(ActionKind::PauseQueue, "someone else's", owned()).is_err());
    }

    fn insert_sending_label_action(store: &mut SqliteStore, i: usize) {
        use forge_store::{NewAction, NewActionLogEntry};

        let id = format!("act-{i}");
        let idem = format!("idem-{i}");
        let payload = serde_json::json!({
            "kind": "add_label",
            "repository": "org/repo",
            "subject": format!("pull/{i}"),
            "expected_revision": "sha",
            "effect": "ready",
            "cost": "no monetary cost"
        })
        .to_string();
        store
            .record_action_with_log(
                &NewAction {
                    id: id.clone(),
                    idempotency_key: idem.clone(),
                    action_class: "A1".to_owned(),
                    state: "sending".to_owned(),
                    actor: "operator".to_owned(),
                    account: "github:github.com:1".to_owned(),
                    grant_id: None,
                    payload: payload.clone(),
                    outcome: None,
                    created_at_ms: 100,
                    updated_at_ms: 100,
                },
                &NewActionLogEntry {
                    action_id: id,
                    idempotency_key: idem,
                    event_kind: "sending".to_owned(),
                    state: "sending".to_owned(),
                    initiator: "operator".to_owned(),
                    agent: None,
                    executor: "supremal".to_owned(),
                    account: "github:github.com:1".to_owned(),
                    grant_id: None,
                    detail: payload,
                    created_at_ms: 100,
                },
            )
            .unwrap();
    }

    #[test]
    fn stop_read_back_bounds_concurrent_workers() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let root = std::env::temp_dir().join(format!("sup-stop-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("store.db");
        let mut store = SqliteStore::open(&path).unwrap();
        for i in 1..=8 {
            insert_sending_label_action(&mut store, i);
        }
        drop(store);

        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let active_c = active.clone();
        let max_seen_c = max_seen.clone();

        let report = stop_with_read_back(&path, 200, "cap test", move |_| {
            let current = active_c.fetch_add(1, Ordering::SeqCst) + 1;
            max_seen_c.fetch_max(current, Ordering::SeqCst);
            std::thread::park_timeout(Duration::from_millis(25));
            active_c.fetch_sub(1, Ordering::SeqCst);
            Ok(true)
        })
        .unwrap();

        assert_eq!(report.actions.len(), 8);
        assert!(
            max_seen.load(Ordering::SeqCst) <= MAX_STOP_READ_BACK_WORKERS,
            "expected at most {} concurrent workers, saw {}",
            MAX_STOP_READ_BACK_WORKERS,
            max_seen.load(Ordering::SeqCst)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn stop_shared_transport_stops_on_429_and_persists_rate_budget() {
        use std::collections::BTreeMap;
        use std::os::unix::fs::PermissionsExt;

        use crate::credentials::CredentialStore;

        #[derive(Default)]
        struct MemCreds(Mutex<BTreeMap<String, String>>);
        impl CredentialStore for MemCreds {
            fn get(&self, key: &str) -> Result<String, TransportError> {
                self.0
                    .lock()
                    .unwrap()
                    .get(key)
                    .cloned()
                    .ok_or_else(|| TransportError::Failed("missing test cred".into()))
            }
            fn set(&self, key: &str, token: &str) -> Result<(), TransportError> {
                self.0.lock().unwrap().insert(key.into(), token.into());
                Ok(())
            }
            fn delete(&self, key: &str) -> Result<(), TransportError> {
                self.0.lock().unwrap().remove(key);
                Ok(())
            }
        }

        let root = std::env::temp_dir().join(format!("sup-stop-429-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let profile = Profile::new(&root, "work").unwrap();
        let account = AccountId::new("github", "github.com", "1").unwrap();
        let mut store = SqliteStore::open(profile.database()).unwrap();
        let key = store.prepare_account_credential(&account).unwrap();
        store.activate_account(&account).unwrap();
        store.bind_repository("org/repo", &account).unwrap();
        for i in 1..=5 {
            insert_sending_label_action(&mut store, i);
        }
        drop(store);

        let log_file = root.join("gh.log");
        let executable = root.join("fake-gh");
        std::fs::write(
            &executable,
            format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> '{}'
case "$4" in
  user)
    printf '{{"id":1,"login":"octo"}}'
    exit 0
    ;;
  repos/org/repo/issues/*/labels*)
    printf 'HTTP/2.0 429 Too Many Requests\r\nRetry-After: 120\r\n\r\n{{"message":"rate limit"}}'
    printf 'gh: Too Many Requests (HTTP 429)\n' >&2
    exit 1
    ;;
  *) exit 1 ;;
esac
"#,
                log_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();

        let credentials = Arc::new(MemCreds::default());
        let tok = format!("fixture-stop-{}", std::process::id());
        credentials.set(&key, &tok).unwrap();

        let shared = Arc::new(GhCliActionTransport::new(
            GhCliTransport::new(profile.clone(), account.clone())
                .unwrap()
                .with_test_backend(executable, credentials),
        ));
        let shared_c = shared.clone();

        let report = stop_with_read_back(&profile.database(), 200, "429 test", move |preview| {
            shared_c.read_effect_applied(preview)
        })
        .unwrap();

        assert_eq!(report.actions.len(), 5);
        assert!(
            report
                .actions
                .iter()
                .all(|a| a.outcome == StopActionOutcome::Unknown)
        );
        let persisted = SqliteStore::open_readonly(profile.database())
            .unwrap()
            .load_rate_budget("github", "github.com", "1")
            .unwrap()
            .expect("stop persisted rate budget");
        assert_eq!(persisted.last_remaining, Some(0));

        std::fs::remove_dir_all(root).unwrap();
    }
}
