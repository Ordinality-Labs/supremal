//! Latch the local stop before doing any provider reads.

use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use forge_core::account::AccountId;
use forge_core::action::{ActionKind, ActionPreview, ActionState, ActionTarget};
use forge_core::mirror::MirrorConfig;
use forge_store::profile::Profile;
use forge_store::{
    ActionRecord, PersistedQueuePause, QueuePauseUpdate, SqliteStore, StopStoreSummary, StoreError,
};
use serde_json::Value;

use crate::TransportError;
use crate::action::{
    ActionTransport, GhCliActionTransport, parse_effect_desired_digest, refs_digest,
    resolve_mirror_remote_auth,
};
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

pub fn stop_all_automation(
    path: &Path,
    now_ms: i64,
    reason: &str,
) -> Result<StopReport, StoreError> {
    let profile = Profile::from_database(path);
    let db_path = path.to_path_buf();
    stop_with_reader(path, now_ms, reason, move |preview| {
        read_configured_effect(preview, profile.as_ref(), &db_path)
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
    db_path: &Path,
) -> Result<ReadBack, TransportError> {
    match preview.action_kind {
        ActionKind::AddLabel => {
            let account = AccountId::parse(&preview.account).ok_or_else(unknown)?;
            let profile = profile.ok_or_else(unknown)?.clone();
            GhCliActionTransport::new(GhCliTransport::new(profile, account)?)
                .read_effect_applied(preview)
                .and_then(observed_effect)
        }
        ActionKind::PauseQueue | ActionKind::ResumeQueue
            if valid_repository(&preview.target.repository) =>
        {
            let pause = read_configured_queue_pause(&preview.target.repository)?;
            read_queue_effect(preview.action_kind, &preview.effect, pause)
        }
        ActionKind::PushMirror => read_mirror_effect(preview, profile, db_path),
        _ => Err(unknown()),
    }
}

fn read_mirror_effect(
    preview: &ActionPreview,
    profile: Option<&Profile>,
    db_path: &Path,
) -> Result<ReadBack, TransportError> {
    let desired_digest = parse_effect_desired_digest(&preview.effect).ok_or_else(unknown)?;
    let store = SqliteStore::open_stop_report(db_path).map_err(|_| unknown())?;
    let mirror = store
        .get_mirror(&preview.target.repository)
        .map_err(|_| unknown())?
        .ok_or_else(unknown)?;
    let MirrorConfig::Outgoing { destination } = &mirror.config else {
        return Err(unknown());
    };
    let auth = if forge_git::mirror::is_local_remote(destination) {
        if let Some(bound) = &mirror.account_id {
            let preview_account = AccountId::parse(&preview.account).ok_or_else(unknown)?;
            if preview_account != *bound
                || !store.is_account_active(bound).map_err(|_| unknown())?
            {
                return Err(unknown());
            }
        }
        forge_git::RemoteAuth::Anonymous
    } else {
        let bound = mirror.account_id.as_ref().ok_or_else(unknown)?;
        let preview_account = AccountId::parse(&preview.account).ok_or_else(unknown)?;
        if preview_account != *bound || !store.is_account_active(bound).map_err(|_| unknown())? {
            return Err(unknown());
        }
        resolve_mirror_remote_auth(destination, profile, Some(bound)).map_err(|_| unknown())?
    };
    let actual = forge_git::mirror::read_outgoing_remote_refs(
        Path::new(&mirror.local_path),
        destination,
        &auth,
    )
    .map_err(|_| unknown())?;
    let actual_digest = refs_digest(&actual);
    if actual_digest == desired_digest {
        Ok(ReadBack::from(true))
    } else if actual_digest == preview.expected_revision {
        Ok(ReadBack::from(false))
    } else {
        Err(unknown())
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
    let worker_count = pending.len().min(10);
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
}
