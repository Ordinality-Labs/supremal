//! Drive a repository's queue from fresh host state and a trusted incident observation.

use forge_core::action::{
    ActionActors, ActionClass, ActionKind, ActionPreview, ActionState, ActionTarget,
    validate_grant_create,
};
use forge_core::queue_control::{
    OperatorAttention, PauseOwner, QueueAction, QueueActionGrant, QueueActionKind, QueueDecision,
    QueueInput, QueuePolicy, RecognizedRepair, TRUNK_FIX_LABEL, TrunkIncident,
};
use forge_store::{
    ActionRecord, GrantRecord, NewActionLogEntry, PersistedQueuePause, QueuePauseUpdate,
    SqliteStore, StoreError,
};
use serde_json::Value;

use crate::action::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, AddLabelAction,
    GitHubActionTransport, GitHubSubject, MERGIFY_QUEUE_ACCOUNT, MergifyQueueActionTransport,
    host_pause_revision, parse_grant,
};
use crate::mergify::{
    HostPause, MergifyHttpTransport, MergifyQueuePauseTransport, QUEUE_PAUSE_API_VERSION,
    parse_queue_pause,
};
use crate::model::TransportError;

pub struct QueueController<R, W, G> {
    pub read: R,
    pub write: W,
    pub github: G,
    pub policy: QueuePolicy,
}

#[derive(Debug, Clone, Copy)]
pub struct QueueObservation<'a> {
    pub repository: &'a str,
    pub actor: &'a str,
    pub now_ms: i64,
    pub incident: TrunkIncident<'a>,
    pub repair: Option<RecognizedRepair>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueOutcome<'a> {
    Recommended(QueueAction<'a>),
    Applied(QueueAction<'a>),
    AskOperator(OperatorAttention),
}

#[derive(Debug)]
pub enum QueueControlError {
    InvalidObservation,
    Store(StoreError),
    Host(TransportError),
    Action(ActionError),
}

impl From<StoreError> for QueueControlError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<TransportError> for QueueControlError {
    fn from(err: TransportError) -> Self {
        Self::Host(err)
    }
}

impl From<ActionError> for QueueControlError {
    fn from(err: ActionError) -> Self {
        match err {
            ActionError::Store(error) => Self::Store(error),
            ActionError::Transport(error) => Self::Host(error),
            other => Self::Action(other),
        }
    }
}

struct ParsedPolicyGrant {
    id: String,
    repository: String,
    actor: String,
    kinds: Vec<QueueActionKind>,
    expires_at_ms: i64,
}

impl ParsedPolicyGrant {
    fn as_queue_grant(&self, automation_generation: i64) -> QueueActionGrant<'_> {
        QueueActionGrant {
            automation_generation,
            repository: &self.repository,
            actor: &self.actor,
            kinds: &self.kinds,
            expires_at_ms: self.expires_at_ms,
        }
    }
}

impl<R, W, G> QueueController<R, W, G>
where
    R: MergifyHttpTransport,
    W: MergifyQueuePauseTransport,
    G: GitHubActionTransport,
{
    pub fn reconcile<'a>(
        &mut self,
        store: &mut SqliteStore,
        observation: QueueObservation<'a>,
        grant_id: Option<&str>,
    ) -> Result<Vec<QueueOutcome<'a>>, QueueControlError> {
        let QueueObservation {
            repository,
            actor,
            now_ms,
            incident,
            repair,
        } = observation;
        if !valid_repository(repository) || repair.is_some_and(|repair| repair.pull_request == 0) {
            return Err(QueueControlError::InvalidObservation);
        }
        let generation = store.automation_generation()?;
        if store.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped.into());
        }
        let persisted_grant = grant_id
            .map(|id| store.get_grant(id))
            .transpose()?
            .flatten()
            .and_then(parse_policy_grant);
        let policy_grant = persisted_grant
            .as_ref()
            .map(|grant| grant.as_queue_grant(generation));
        let url = format!("https://api.mergify.com/v1/repos/{repository}/merge-queue/pause");
        let persisted = store.queue_pause(repository)?;
        let remote = self.read_pause(&url)?;
        let local = persisted.as_ref();
        // An open queue read-back settles a lost resume response or a confirmed
        // pause that an operator lifted. Leave unconfirmed pending pauses for
        // ActionPipeline or emergency-stop read-back to settle atomically.
        if local.is_some_and(|p| p.host_paused_at.is_some()) && remote == HostPause::Open {
            store.clear_queue_pause(repository)?;
        }
        let ownership = local.and_then(|local| matching_pause(&remote, local));
        let pause = match (&remote, ownership) {
            (HostPause::Open, _) => None,
            (_, Some(pause)) => Some(pause),
            _ => Some(PauseOwner::Human),
        };
        let decisions = self.policy.decide(
            QueueInput {
                repository,
                actor,
                now_ms,
                incident,
                repair,
                pause,
            },
            policy_grant,
        );
        let mut outcomes = Vec::new();
        if local.is_some_and(|p| p.host_paused_at.is_none()) && pause == Some(PauseOwner::Human) {
            outcomes.push(QueueOutcome::AskOperator(
                OperatorAttention::PauseStateUnconfirmed,
            ));
        }
        let active_grant_id = persisted_grant.as_ref().map(|grant| grant.id.clone());
        for decision in decisions {
            match decision {
                QueueDecision::Recommended(action) => {
                    outcomes.push(QueueOutcome::Recommended(action))
                }
                QueueDecision::AskOperator(attention) => {
                    outcomes.push(QueueOutcome::AskOperator(attention))
                }
                QueueDecision::Granted(action) => {
                    let record = match action {
                        QueueAction::Pause {
                            reason,
                            deadline_ms,
                        } => self.execute_pause(
                            store,
                            observation,
                            &remote,
                            reason,
                            deadline_ms,
                            active_grant_id.clone(),
                        )?,
                        QueueAction::Resume => {
                            let owned_reason =
                                &local.expect("a Supremal pause has local ownership").reason;
                            self.execute_resume(
                                store,
                                observation,
                                &remote,
                                owned_reason,
                                active_grant_id.clone(),
                            )?
                        }
                        QueueAction::LabelTrunkFix { pull_request } => self.execute_label(
                            store,
                            observation,
                            pull_request,
                            active_grant_id.clone(),
                        )?,
                    };
                    match ActionState::parse(&record.state) {
                        Some(ActionState::Confirmed) => {
                            outcomes.push(QueueOutcome::Applied(action));
                        }
                        Some(ActionState::Refused) => {
                            outcomes.push(QueueOutcome::Recommended(action));
                            break;
                        }
                        Some(ActionState::Superseded) => {
                            match action {
                                QueueAction::Pause { .. } | QueueAction::Resume => {
                                    outcomes.push(QueueOutcome::AskOperator(
                                        OperatorAttention::PauseStateUnconfirmed,
                                    ));
                                }
                                QueueAction::LabelTrunkFix { .. } => {
                                    outcomes.push(QueueOutcome::Recommended(action));
                                }
                            }
                            break;
                        }
                        Some(ActionState::Unconfirmed | ActionState::NotSent) => {
                            let detail = record
                                .outcome
                                .unwrap_or_else(|| "queue action outcome unconfirmed".to_owned());
                            return Err(QueueControlError::Host(TransportError::Failed(detail)));
                        }
                        _ => {
                            return Err(QueueControlError::Store(StoreError::AutomationStopped));
                        }
                    }
                }
            }
        }
        Ok(outcomes)
    }

    fn execute_pause(
        &mut self,
        store: &mut SqliteStore,
        observation: QueueObservation<'_>,
        remote: &HostPause,
        incident_reason: &str,
        deadline_ms: i64,
        grant_id: Option<String>,
    ) -> Result<ActionRecord, QueueControlError> {
        let idempotency_key = format!(
            "queue-pause:{}:{deadline_ms}:{incident_reason}",
            observation.repository
        );
        let (action_id, expected_revision, owned_reason, created_pending) = if let Some(existing) =
            store.get_action_by_idempotency_key(&idempotency_key)?
        {
            let (expected_revision, effect) = existing_revision_and_effect(&existing)?;
            (existing.id, expected_revision, effect, false)
        } else {
            let owned_reason =
                store.record_queue_pause(observation.repository, incident_reason, deadline_ms)?;
            (
                idempotency_key.clone(),
                host_pause_revision(remote),
                owned_reason,
                true,
            )
        };
        let preview = ActionPreview {
            account: MERGIFY_QUEUE_ACCOUNT.to_owned(),
            target: ActionTarget {
                repository: observation.repository.to_owned(),
                subject: "queue".to_owned(),
            },
            expected_revision,
            effect: owned_reason.clone(),
            cost: "pauses repository merge queue".to_owned(),
            action_class: ActionKind::PauseQueue.class(),
            action_kind: ActionKind::PauseQueue,
            idempotency_key,
        };
        let request = ActionRequest {
            id: action_id,
            preview,
            actors: action_actors(observation.actor, MERGIFY_QUEUE_ACCOUNT.to_owned()),
            grant_id,
            approval: None,
        };
        let result = self.execute_mergify_action(store, &request, observation.now_ms);
        if created_pending {
            let should_discard_pending = match &result {
                Err(_) => store
                    .get_action(&request.id)?
                    .is_none_or(|record| is_pre_sending_state(&record.state)),
                Ok(record) => is_pre_sending_state(&record.state),
            };
            if should_discard_pending
                && store
                    .queue_pause(observation.repository)?
                    .is_some_and(|pause| {
                        pause.reason == owned_reason && pause.host_paused_at.is_none()
                    })
            {
                store.clear_queue_pause(observation.repository)?;
            }
        }
        result
    }

    fn execute_resume(
        &mut self,
        store: &mut SqliteStore,
        observation: QueueObservation<'_>,
        remote: &HostPause,
        owned_reason: &str,
        grant_id: Option<String>,
    ) -> Result<ActionRecord, QueueControlError> {
        let idempotency_key = format!("queue-resume:{}:{owned_reason}", observation.repository);
        let (action_id, expected_revision) =
            if let Some(existing) = store.get_action_by_idempotency_key(&idempotency_key)? {
                let (expected_revision, _) = existing_revision_and_effect(&existing)?;
                (existing.id, expected_revision)
            } else {
                (idempotency_key.clone(), host_pause_revision(remote))
            };
        let preview = ActionPreview {
            account: MERGIFY_QUEUE_ACCOUNT.to_owned(),
            target: ActionTarget {
                repository: observation.repository.to_owned(),
                subject: "queue".to_owned(),
            },
            expected_revision,
            effect: owned_reason.to_owned(),
            cost: "resumes repository merge queue".to_owned(),
            action_class: ActionKind::ResumeQueue.class(),
            action_kind: ActionKind::ResumeQueue,
            idempotency_key,
        };
        let request = ActionRequest {
            id: action_id,
            preview,
            actors: action_actors(observation.actor, MERGIFY_QUEUE_ACCOUNT.to_owned()),
            grant_id,
            approval: None,
        };
        self.execute_mergify_action(store, &request, observation.now_ms)
    }

    fn execute_mergify_action(
        &mut self,
        store: &mut SqliteStore,
        request: &ActionRequest,
        now_ms: i64,
    ) -> Result<ActionRecord, QueueControlError> {
        let transport = MergifyQueueActionTransport::new(&mut self.read, &mut self.write);
        let record = ActionPipeline::new(store, &transport).execute_with_hook(
            request,
            |_| {
                Ok(ActionConditions {
                    now_ms,
                    permission_allowed: true,
                    policy_allowed: true,
                })
            },
            |store: &mut SqliteStore,
             request: &ActionRequest,
             previous: ActionState,
             next: ActionState,
             outcome: Option<&str>,
             entry: &NewActionLogEntry|
             -> Result<bool, StoreError> {
                let repository = request.preview.target.repository.as_str();
                let reason = request.preview.effect.as_str();
                match (request.preview.action_kind, next) {
                    (ActionKind::PauseQueue, ActionState::Confirmed) => {
                        let at = transport.observed_paused_at().ok_or_else(|| {
                            StoreError::InvalidInput("missing confirmed pause timestamp".to_owned())
                        })?;
                        store.update_action_state_and_queue_pause(
                            previous.as_str(),
                            outcome,
                            entry,
                            QueuePauseUpdate::Confirm {
                                repository,
                                reason,
                                at: &at,
                            },
                        )?;
                        Ok(true)
                    }
                    (
                        ActionKind::PauseQueue,
                        ActionState::Refused | ActionState::Superseded | ActionState::NotSent,
                    ) => {
                        store.update_action_state_and_queue_pause(
                            previous.as_str(),
                            outcome,
                            entry,
                            QueuePauseUpdate::DiscardPending { repository, reason },
                        )?;
                        Ok(true)
                    }
                    (ActionKind::ResumeQueue, ActionState::Confirmed) => {
                        store.update_action_state_and_queue_pause(
                            previous.as_str(),
                            outcome,
                            entry,
                            QueuePauseUpdate::Clear { repository, reason },
                        )?;
                        Ok(true)
                    }
                    _ => Ok(false),
                }
            },
        )?;
        Ok(record)
    }

    fn execute_label(
        &mut self,
        store: &mut SqliteStore,
        observation: QueueObservation<'_>,
        pull_request: u64,
        grant_id: Option<String>,
    ) -> Result<ActionRecord, QueueControlError> {
        self.github
            .authorize_for_store(store, observation.repository)?;
        let idempotency_key = format!(
            "queue-label:{}:pull/{pull_request}:{TRUNK_FIX_LABEL}",
            observation.repository
        );
        let (action_id, expected_revision) =
            if let Some(existing) = store.get_action_by_idempotency_key(&idempotency_key)? {
                let (expected_revision, _) = existing_revision_and_effect(&existing)?;
                (existing.id, expected_revision)
            } else {
                let revision = self
                    .github
                    .read_revision(observation.repository, &format!("pull/{pull_request}"))?;
                (idempotency_key.clone(), revision)
            };
        let account = self.github.account().to_owned();
        let preview = AddLabelAction {
            repository: observation.repository.to_owned(),
            subject: GitHubSubject::PullRequest(pull_request),
            label: TRUNK_FIX_LABEL.to_owned(),
        }
        .preview(&account, &expected_revision, &idempotency_key);
        let request = ActionRequest {
            id: action_id,
            preview,
            actors: action_actors(observation.actor, account),
            grant_id,
            approval: None,
        };
        let record = ActionPipeline::new(store, &self.github).execute(&request, |_| {
            Ok(ActionConditions {
                now_ms: observation.now_ms,
                permission_allowed: true,
                policy_allowed: true,
            })
        })?;
        Ok(record)
    }

    fn read_pause(&mut self, url: &str) -> Result<HostPause, TransportError> {
        parse_queue_pause(&self.read.get(url, QUEUE_PAUSE_API_VERSION)?)
    }
}

fn action_actors(actor: &str, account: String) -> ActionActors {
    ActionActors {
        initiator: actor.to_owned(),
        agent: None,
        executor: actor.to_owned(),
        account,
    }
}

fn parse_policy_grant(record: GrantRecord) -> Option<ParsedPolicyGrant> {
    let grant = parse_grant(record).ok()?;
    validate_grant_create(&grant).ok()?;
    if grant.max_class < ActionClass::A1 {
        return None;
    }
    let kinds = grant
        .kinds
        .iter()
        .filter_map(|kind| match kind {
            ActionKind::PauseQueue => Some(QueueActionKind::Pause),
            ActionKind::ResumeQueue => Some(QueueActionKind::Resume),
            ActionKind::AddLabel => Some(QueueActionKind::LabelTrunkFix),
            _ => None,
        })
        .collect();
    Some(ParsedPolicyGrant {
        id: grant.id,
        repository: grant.repository,
        actor: grant.actor,
        kinds,
        expires_at_ms: grant.expires_at_ms,
    })
}

fn existing_revision_and_effect(
    record: &ActionRecord,
) -> Result<(String, String), QueueControlError> {
    let payload: Value = serde_json::from_str(&record.payload)
        .map_err(|_| ActionError::Invalid("invalid stored action payload"))?;
    let expected_revision = payload["expected_revision"]
        .as_str()
        .ok_or(ActionError::Invalid("missing stored expected_revision"))?
        .to_owned();
    let effect = payload["effect"]
        .as_str()
        .ok_or(ActionError::Invalid("missing stored effect"))?
        .to_owned();
    Ok((expected_revision, effect))
}

fn is_pre_sending_state(state: &str) -> bool {
    matches!(
        ActionState::parse(state),
        Some(ActionState::Drafted | ActionState::Previewed | ActionState::Approved)
    )
}

fn matching_pause(host: &HostPause, local: &PersistedQueuePause) -> Option<PauseOwner> {
    let HostPause::Paused {
        reason: Some(reason),
        paused_at: Some(at),
    } = host
    else {
        return None;
    };
    (reason == &local.reason
        && local
            .host_paused_at
            .as_ref()
            .is_none_or(|expected| expected == at))
    .then_some(PauseOwner::Supremal {
        deadline_ms: local.deadline_ms,
    })
}

pub(crate) fn valid_repository(repository: &str) -> bool {
    let Some((owner, name)) = repository.split_once('/') else {
        return false;
    };
    (1..=40).contains(&owner.len())
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && (1..=100).contains(&name.len())
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(all(test, unix))]
mod tests {
    use std::cell::RefCell;
    use std::os::unix::fs::PermissionsExt;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use forge_core::account::AccountId;
    use forge_core::action::{ActionClass, ActorRole, Grant};
    use forge_core::queue_control::QueueRepairStrategy;
    use forge_store::profile::Profile;

    use super::*;
    use crate::action::{Dispatch, GhCliActionTransport};
    use crate::github::GhCliTransport;

    static NEXT_TEST_ID: AtomicUsize = AtomicUsize::new(0);

    #[derive(Default)]
    struct FakeMergifyState {
        pause: Option<(String, &'static str)>,
        writes: Vec<&'static str>,
    }

    #[derive(Clone)]
    struct FakeMergify(Rc<RefCell<FakeMergifyState>>);

    impl MergifyHttpTransport for FakeMergify {
        fn get(&mut self, _url: &str, _version: &str) -> Result<String, TransportError> {
            let state = self.0.borrow();
            let json = match &state.pause {
                Some((reason, at)) => {
                    serde_json::json!({"paused": true, "reason": reason, "paused_at": at})
                }
                None => serde_json::json!({"paused": false, "reason": null, "paused_at": null}),
            };
            Ok(json.to_string())
        }
    }

    impl MergifyQueuePauseTransport for FakeMergify {
        fn put_pause(
            &mut self,
            _url: &str,
            _version: &str,
            body: &Value,
            dispatch: Dispatch<'_>,
        ) -> Result<String, TransportError> {
            dispatch.start(|| {
                let mut state = self.0.borrow_mut();
                let reason = body["reason"].as_str().unwrap().to_owned();
                state.writes.push("PUT");
                state.pause = Some((reason.clone(), "2026-12-30T00:00:01Z"));
                Ok(serde_json::json!({
                    "paused": true,
                    "reason": reason,
                    "paused_at": "2026-12-30T00:00:01Z"
                })
                .to_string())
            })
        }

        fn delete_pause(
            &mut self,
            _url: &str,
            _version: &str,
            dispatch: Dispatch<'_>,
        ) -> Result<(), TransportError> {
            dispatch.start(|| {
                let mut state = self.0.borrow_mut();
                state.writes.push("DELETE");
                state.pause = None;
                Ok(())
            })
        }
    }

    #[test]
    fn gh_cli_action_transport_verifies_label_in_github_json_response() {
        const REPO: &str = "example/test-repository";

        fn run_case(label_response_json: &str) -> (bool, Vec<&'static str>, bool) {
            let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("sup-queue-gh-unit-{}-{id}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let gh_script = dir.join("fake-gh");
            let script = format!(
                r#"#!/bin/sh
args="$*"
case "$args" in
  *"user"*)
    printf '{{"id":1,"login":"bot"}}\n'
    ;;
  *"/pulls/6"*)
    printf '{{"head":{{"sha":"sha-pr-6"}}}}\n'
    ;;
  *"--method POST"*"/issues/6/labels"*)
    printf '%s\n' '{label_response_json}'
    ;;
  *"--method GET"*"/issues/6/labels"*)
    printf '[[]]\n'
    ;;
  *"repos/{REPO}"*)
    printf '{{"permissions":{{"push":true}}}}\n'
    ;;
  *)
    exit 1
    ;;
esac
"#
            );
            std::fs::write(&gh_script, script).unwrap();
            let mut perms = std::fs::metadata(&gh_script).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&gh_script, perms).unwrap();

            let profile = Profile::new(&dir, "test").unwrap();
            let account = AccountId::new("github", "github.com", "1").unwrap();
            let mut store = SqliteStore::open(profile.database()).unwrap();
            store.prepare_account_credential(&account).unwrap();
            store.activate_account(&account).unwrap();
            store.bind_repository(REPO, &account).unwrap();
            let gh = GhCliTransport::for_test(
                profile,
                account,
                gh_script,
                "test-token-value".to_owned(),
            )
            .unwrap();
            let github = GhCliActionTransport::new(gh);
            let grant = Grant {
                id: "grant-gh".to_owned(),
                actor: "forge".to_owned(),
                repository: REPO.to_owned(),
                max_class: ActionClass::A1,
                kinds: vec![
                    ActionKind::PauseQueue,
                    ActionKind::ResumeQueue,
                    ActionKind::AddLabel,
                ],
                expires_at_ms: 100,
                rate_limit_count: 10,
                rate_limit_window_ms: 1_000,
                issued_by: "operator".to_owned(),
                issued_by_role: ActorRole::Human,
            };
            ActionPipeline::new(&mut store, &github)
                .create_grant(&grant, 1)
                .unwrap();

            let state = Rc::new(RefCell::new(FakeMergifyState::default()));
            let mergify = FakeMergify(state.clone());
            let mut controller = QueueController {
                read: mergify.clone(),
                write: mergify,
                github,
                policy: QueuePolicy {
                    strategy: QueueRepairStrategy::PauseThenPriority,
                    max_pause_duration_ms: 20,
                },
            };
            let incident = QueueObservation {
                repository: REPO,
                actor: "forge",
                now_ms: 10,
                incident: TrunkIncident::Confirmed {
                    reason: "trunk-check incident 321",
                },
                repair: None,
            };
            let ready = QueueObservation {
                repair: Some(RecognizedRepair {
                    pull_request: 6,
                    has_priority_label: false,
                }),
                ..incident
            };
            controller
                .reconcile(&mut store, incident, Some("grant-gh"))
                .unwrap();
            let result = controller.reconcile(&mut store, ready, Some("grant-gh"));
            let (pause, writes) = {
                let borrow = state.borrow();
                (borrow.pause.is_some(), borrow.writes.clone())
            };
            drop(store);
            let _ = std::fs::remove_dir_all(&dir);
            (result.is_ok(), writes, pause)
        }

        // Valid GitHub JSON response containing trunk-fix confirms label and resumes queue.
        let (ok, writes, paused) = run_case(r#"[{"name":"trunk-fix"}]"#);
        assert!(ok);
        assert_eq!(writes, ["PUT", "DELETE"]);
        assert!(!paused);

        // GitHub JSON response missing trunk-fix fails GhCliActionTransport::send and keeps queue paused.
        let (ok, writes, paused) = run_case(r#"[{"name":"unrelated-label"}]"#);
        assert!(!ok);
        assert_eq!(writes, ["PUT"]);
        assert!(paused);
    }
}
