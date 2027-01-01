//! Local ActionTransport adapter and orchestration for `ActionKind::Spend` budget approvals.

use std::path::{Path, PathBuf};

use forge_core::action::{
    ActionActors, ActionClass, ActionKind, ActionPreview, ActionState, ActionTarget, ActorRole,
    HumanApproval,
};
use forge_core::budget::Limits;
use forge_store::budget::{BudgetApproval, Job, JobState};
use forge_store::{ActionRecord, SqliteStore, StoreError};

use crate::TransportError;
use crate::action::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, ActionTransport, Dispatch,
};

/// Request to approve a pending budget job through [`ActionPipeline`] as `ActionKind::Spend` (`A3`).
#[derive(Debug, Clone)]
pub struct SpendApprovalRequest {
    /// Optional explicit action ID (used for deterministic crash-recovery replay).
    pub action_id: Option<String>,
    pub job_id: String,
    pub ceilings: Limits,
    pub approver: String,
    pub approver_role: ActorRole,
    pub grant_id: String,
    pub now_ms: i64,
}

/// Outcome of a confirmed `ActionKind::Spend` budget approval.
#[derive(Debug)]
pub struct SpendApprovalOutcome {
    pub action: ActionRecord,
    pub job: Job,
}

/// Local [`ActionTransport`] adapter that mutates `spending_jobs` inside [`Dispatch::start_with_store`]
/// and verifies state on read-back via `read_effect_applied`.
pub struct SpendActionTransport {
    db_path: PathBuf,
    job_id: String,
    action_id: String,
    ceilings: Limits,
    approver: String,
    approver_role: ActorRole,
    approved_at_ms: i64,
    now_ms: i64,
}

impl SpendActionTransport {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db_path: impl AsRef<Path>,
        job_id: impl Into<String>,
        action_id: impl Into<String>,
        ceilings: Limits,
        approver: impl Into<String>,
        approver_role: ActorRole,
        approved_at_ms: i64,
        now_ms: i64,
    ) -> Self {
        Self {
            db_path: db_path.as_ref().to_path_buf(),
            job_id: job_id.into(),
            action_id: action_id.into(),
            ceilings,
            approver: approver.into(),
            approver_role,
            approved_at_ms,
            now_ms,
        }
    }

    pub fn expected_revision(job_id: &str) -> String {
        format!("budget-job:{job_id}:{}", JobState::PendingApproval.as_str())
    }
}

impl ActionTransport for SpendActionTransport {
    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError> {
        let store = SqliteStore::open_readonly(&self.db_path)
            .map_err(|err| TransportError::Failed(err.to_string()))?;
        let job = store
            .budget_job(&self.job_id)
            .map_err(|err| TransportError::Failed(err.to_string()))?
            .ok_or_else(|| TransportError::Failed("unknown job ID".to_owned()))?;
        if job.repository != repository || job.id != target {
            return Err(TransportError::Failed(
                "budget job target does not match action preview".to_owned(),
            ));
        }
        Ok(format!("budget-job:{}:{}", job.id, job.state.as_str()))
    }

    fn read_effect_applied(&self, _preview: &ActionPreview) -> Result<bool, TransportError> {
        let store = SqliteStore::open_readonly(&self.db_path)
            .map_err(|err| TransportError::Failed(err.to_string()))?;
        let job = store
            .budget_job(&self.job_id)
            .map_err(|err| TransportError::Failed(err.to_string()))?
            .ok_or_else(|| TransportError::Failed("unknown job ID".to_owned()))?;
        Ok(job.action_id.as_deref() == Some(self.action_id.as_str())
            && matches!(
                job.state,
                JobState::Reserved | JobState::Settled | JobState::Canceled
            ))
    }

    fn send(
        &self,
        preview: &ActionPreview,
        mut dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        if preview.action_kind != ActionKind::Spend || preview.action_class != ActionClass::A3 {
            return Err(TransportError::Failed(
                "SpendActionTransport only executes ActionKind::Spend (A3)".to_owned(),
            ));
        }
        dispatch.start_with_store(|store| {
            let approval = BudgetApproval {
                action_id: &self.action_id,
                approver: &self.approver,
                approver_role: self.approver_role,
                approved_at_ms: self.approved_at_ms,
            };
            let job = store
                .approve_budget_job(&self.job_id, self.ceilings, &approval, || Ok(self.now_ms))
                .map_err(|err| TransportError::Failed(err.to_string()))?;
            Ok(format!(
                "approved budget job {} with spend action {}",
                job.id, self.action_id
            ))
        })
    }
}

/// Approve a pending budget job through [`ActionPipeline`] as `ActionKind::Spend` (`ActionClass::A3`).
pub fn approve_budget_job_via_pipeline(
    store: &mut SqliteStore,
    request: &SpendApprovalRequest,
) -> Result<SpendApprovalOutcome, ActionError> {
    if store.is_automation_stopped()? {
        return Err(StoreError::AutomationStopped.into());
    }
    let job = store
        .budget_job(&request.job_id)?
        .ok_or_else(|| StoreError::InvalidInput("unknown job ID".into()))?;

    let existing_action = request
        .action_id
        .as_deref()
        .map(|id| store.get_action(id))
        .transpose()?
        .flatten();

    if existing_action.is_none() && job.state != JobState::PendingApproval {
        return Err(StoreError::InvalidInput(format!(
            "job is {}; expected {}",
            job.state.as_str(),
            JobState::PendingApproval.as_str()
        ))
        .into());
    }

    let approved_money = request
        .ceilings
        .money
        .or(job.estimate.list_money)
        .ok_or_else(|| {
            StoreError::InvalidInput(
                "approval needs a money ceiling because the estimate is unknown".into(),
            )
        })?;
    if job
        .estimate
        .list_money
        .is_some_and(|estimate| approved_money < estimate)
    {
        return Err(StoreError::InvalidInput(
            "approved money ceiling is below the estimate".into(),
        )
        .into());
    }

    let approved_minutes = request
        .ceilings
        .minutes
        .or(job.estimate.minutes)
        .ok_or_else(|| {
            StoreError::InvalidInput(
                "approval needs a minutes ceiling because the estimate is unknown".into(),
            )
        })?;
    if job
        .estimate
        .minutes
        .is_some_and(|estimate| approved_minutes < estimate)
    {
        return Err(StoreError::InvalidInput(
            "approved minutes ceiling is below the estimate".into(),
        )
        .into());
    }

    let action_id = match &request.action_id {
        Some(id) => id.clone(),
        None => store.new_action_id()?,
    };
    let idempotency_key = format!("budget-spend:{}:{}:{action_id}", job.repository, job.id);
    let preview = ActionPreview {
        account: job.account.clone(),
        target: ActionTarget {
            repository: job.repository.clone(),
            subject: job.id.clone(),
        },
        expected_revision: SpendActionTransport::expected_revision(&job.id),
        effect: format!("approve budget spend for job {}", job.id),
        cost: format!("{approved_money} USD microdollars, {approved_minutes} minutes"),
        action_class: ActionKind::Spend.class(),
        action_kind: ActionKind::Spend,
        idempotency_key,
    };
    let actors = ActionActors {
        initiator: request.approver.clone(),
        agent: (request.approver_role == ActorRole::Agent).then(|| request.approver.clone()),
        executor: request.approver.clone(),
        account: job.account.clone(),
    };
    let approval = HumanApproval {
        approver: request.approver.clone(),
        approver_role: request.approver_role,
        approved_at_ms: request.now_ms,
        preview: preview.clone(),
    };
    let action_request = ActionRequest {
        id: action_id.clone(),
        preview,
        actors,
        grant_id: (!request.grant_id.trim().is_empty()).then(|| request.grant_id.clone()),
        approval: Some(approval),
    };
    let transport = SpendActionTransport::new(
        store.path(),
        &job.id,
        &action_id,
        request.ceilings,
        &request.approver,
        request.approver_role,
        request.now_ms,
        request.now_ms,
    );

    let now_ms = request.now_ms;
    let action = ActionPipeline::new(store, &transport).execute(&action_request, |_| {
        Ok(ActionConditions {
            now_ms,
            permission_allowed: true,
            policy_allowed: true,
        })
    })?;

    if ActionState::parse(&action.state) != Some(ActionState::Confirmed) {
        if store.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped.into());
        }
        let reason = action
            .outcome
            .as_deref()
            .unwrap_or("spend approval was not confirmed");
        return Err(StoreError::InvalidInput(format!(
            "budget spend approval {} ({}): {reason}",
            action.id, action.state
        ))
        .into());
    }

    let updated_job = store
        .budget_job(&request.job_id)?
        .ok_or_else(|| StoreError::InvalidInput("unknown job ID".into()))?;
    Ok(SpendApprovalOutcome {
        action,
        job: updated_job,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use forge_core::action::{ActionClass, ActionKind, ActionState, ActorRole, Grant};
    use forge_core::budget::{DAY_MS, Limits, Period, Scope};
    use forge_store::budget::{BudgetApproval, JobRequest, JobState};
    use forge_store::{GrantRecord, NewAction, NewActionLogEntry, SqliteStore, StoreError};

    use super::*;

    const NOW: i64 = DAY_MS + 5_000;
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_db(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "supremal-spend-pipeline-{label}-{}-{n}.sqlite",
            std::process::id()
        ))
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        let _ = std::fs::remove_file(format!("{}.stopped", path.display()));
        let _ = std::fs::remove_file(format!("{}.dispatch.lock", path.display()));
        let _ = std::fs::remove_file(path.with_file_name(format!(
            "{}.writer.lock",
            path.file_name().unwrap().to_string_lossy()
        )));
    }

    fn save_spend_grant(store: &mut SqliteStore, id: &str, actor: &str, kinds: &[ActionKind]) {
        let grant = Grant {
            id: id.into(),
            actor: actor.into(),
            repository: "org/repo".into(),
            max_class: ActionClass::A3,
            kinds: kinds.to_vec(),
            expires_at_ms: NOW + 60_000,
            rate_limit_count: 10,
            rate_limit_window_ms: 60_000,
            issued_by: "human:admin".into(),
            issued_by_role: ActorRole::Human,
        };
        store
            .save_grant(&GrantRecord {
                id: grant.id,
                actor: grant.actor,
                repository: grant.repository,
                max_class: grant.max_class.as_str().into(),
                kinds: grant
                    .kinds
                    .iter()
                    .map(|k| k.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
                expires_at_ms: grant.expires_at_ms,
                rate_limit_count: grant.rate_limit_count,
                rate_limit_window_ms: grant.rate_limit_window_ms,
                issued_by: grant.issued_by,
                created_at_ms: NOW,
            })
            .unwrap();
    }

    fn reserve_over_budget_job(store: &mut SqliteStore, id: &str) {
        store
            .set_budget(
                Scope {
                    period: Period::Daily,
                    repository: Some("org/repo"),
                    provider: None,
                    agent: None,
                },
                Limits {
                    money: Some(5),
                    minutes: Some(10),
                },
            )
            .unwrap();
        let job = store
            .reserve_budget_job(
                JobRequest {
                    id,
                    repository: "org/repo",
                    provider: "github_actions",
                    agent: "agent:router",
                    account: "github:github.com:42",
                    list_money: Some(25),
                    minutes: Some(4),
                    quota_minutes: Some(100),
                },
                || Ok(NOW),
            )
            .unwrap();
        assert_eq!(job.state, JobState::PendingApproval);
    }

    #[test]
    fn human_spend_approval_runs_through_action_pipeline_and_links_action_id() {
        let db = temp_db("happy");
        let mut store = SqliteStore::open(&db).unwrap();
        save_spend_grant(
            &mut store,
            "grant-spend",
            "human:alice",
            &[ActionKind::Spend],
        );
        reserve_over_budget_job(&mut store, "job-1");

        let outcome = approve_budget_job_via_pipeline(
            &mut store,
            &SpendApprovalRequest {
                action_id: Some("spend-action-1".into()),
                job_id: "job-1".into(),
                ceilings: Limits::default(),
                approver: "human:alice".into(),
                approver_role: ActorRole::Human,
                grant_id: "grant-spend".into(),
                now_ms: NOW,
            },
        )
        .unwrap();

        assert_eq!(outcome.action.id, "spend-action-1");
        assert_eq!(outcome.action.action_class, ActionClass::A3.as_str());
        assert_eq!(outcome.action.state, ActionState::Confirmed.as_str());
        assert_eq!(outcome.job.state, JobState::Reserved);
        assert_eq!(outcome.job.action_id.as_deref(), Some("spend-action-1"));
        assert_eq!(outcome.job.approver.as_deref(), Some("human:alice"));
        assert_eq!(outcome.job.approver_role, Some(ActorRole::Human));
        assert_eq!(outcome.job.approved_at_ms, Some(NOW));

        let log = store.list_action_log("spend-action-1").unwrap();
        assert!(log.iter().any(|e| e.entry.state == "sending"));
        assert!(log.iter().any(|e| e.entry.state == "confirmed"));
        assert!(log.iter().all(|e| e.entry.initiator == "human:alice"));

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn rejects_non_human_missing_grant_and_stopped_automation() {
        let db = temp_db("rejects");
        let mut store = SqliteStore::open(&db).unwrap();
        save_spend_grant(
            &mut store,
            "grant-spend",
            "human:alice",
            &[ActionKind::Spend],
        );
        save_spend_grant(&mut store, "grant-agent", "agent:bot", &[ActionKind::Spend]);
        save_spend_grant(
            &mut store,
            "grant-dispatch-only",
            "human:alice",
            &[ActionKind::DispatchJob],
        );
        reserve_over_budget_job(&mut store, "job-2");

        // Agent cannot self-approve A3 spend.
        let err = approve_budget_job_via_pipeline(
            &mut store,
            &SpendApprovalRequest {
                action_id: None,
                job_id: "job-2".into(),
                ceilings: Limits::default(),
                approver: "agent:bot".into(),
                approver_role: ActorRole::Agent,
                grant_id: "grant-agent".into(),
                now_ms: NOW,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("person's approval"), "{err}");
        assert_eq!(
            store.budget_job("job-2").unwrap().unwrap().state,
            JobState::PendingApproval
        );

        // Grant without ActionKind::Spend is refused.
        let err = approve_budget_job_via_pipeline(
            &mut store,
            &SpendApprovalRequest {
                action_id: None,
                job_id: "job-2".into(),
                ceilings: Limits::default(),
                approver: "human:alice".into(),
                approver_role: ActorRole::Human,
                grant_id: "grant-dispatch-only".into(),
                now_ms: NOW,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("grant"), "{err}");
        assert_eq!(
            store.budget_job("job-2").unwrap().unwrap().state,
            JobState::PendingApproval
        );

        // Emergency stop returns StoreError::AutomationStopped and leaves job pending.
        let _ = SqliteStore::stop_at_path(&db, NOW, "human:ops", "halt").unwrap();
        let err = approve_budget_job_via_pipeline(
            &mut store,
            &SpendApprovalRequest {
                action_id: None,
                job_id: "job-2".into(),
                ceilings: Limits::default(),
                approver: "human:alice".into(),
                approver_role: ActorRole::Human,
                grant_id: "grant-spend".into(),
                now_ms: NOW,
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ActionError::Store(StoreError::AutomationStopped)
        ));
        assert_eq!(
            store.budget_job("job-2").unwrap().unwrap().state,
            JobState::PendingApproval
        );

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn crash_recovery_replays_interrupted_spend_action_via_read_effect_applied() {
        let db = temp_db("crash-recovery");
        let mut store = SqliteStore::open(&db).unwrap();
        save_spend_grant(
            &mut store,
            "grant-spend",
            "human:alice",
            &[ActionKind::Spend],
        );
        reserve_over_budget_job(&mut store, "job-crash");

        let action_id = "spend-crash-1";
        let idempotency_key = format!("budget-spend:org/repo:job-crash:{action_id}");
        let preview = ActionPreview {
            account: "github:github.com:42".into(),
            target: ActionTarget {
                repository: "org/repo".into(),
                subject: "job-crash".into(),
            },
            expected_revision: SpendActionTransport::expected_revision("job-crash"),
            effect: "approve budget spend for job job-crash".into(),
            cost: "25 USD microdollars, 4 minutes".into(),
            action_class: ActionClass::A3,
            action_kind: ActionKind::Spend,
            idempotency_key: idempotency_key.clone(),
        };
        let payload = serde_json::json!({
            "kind": preview.action_kind.as_str(),
            "class": preview.action_class.as_str(),
            "repository": preview.target.repository,
            "subject": preview.target.subject,
            "expected_revision": preview.expected_revision,
            "effect": preview.effect,
            "cost": preview.cost,
            "account": preview.account,
            "actor_account": "github:github.com:42",
            "initiator": "human:alice",
            "agent": Option::<String>::None,
            "executor": "human:alice",
            "approval": {
                "approver": "human:alice",
                "at_ms": NOW,
                "human": true,
                "same_preview": true,
            },
        })
        .to_string();

        // Simulate a crash right after `send()` updated `spending_jobs` while the action
        // remained in `sending` state (before ActionPipeline could write `confirmed`).
        store
            .record_action_with_log(
                &NewAction {
                    id: action_id.into(),
                    idempotency_key: idempotency_key.clone(),
                    action_class: ActionClass::A3.as_str().into(),
                    state: ActionState::Sending.as_str().into(),
                    actor: "human:alice".into(),
                    account: "github:github.com:42".into(),
                    grant_id: Some("grant-spend".into()),
                    payload,
                    outcome: None,
                    created_at_ms: NOW,
                    updated_at_ms: NOW,
                },
                &NewActionLogEntry {
                    action_id: action_id.into(),
                    idempotency_key,
                    event_kind: "sending".into(),
                    state: ActionState::Sending.as_str().into(),
                    initiator: "human:alice".into(),
                    agent: None,
                    executor: "human:alice".into(),
                    account: "github:github.com:42".into(),
                    grant_id: Some("grant-spend".into()),
                    detail: "send started".into(),
                    created_at_ms: NOW,
                },
            )
            .unwrap();
        store
            .approve_budget_job(
                "job-crash",
                Limits::default(),
                &BudgetApproval {
                    action_id,
                    approver: "human:alice",
                    approver_role: ActorRole::Human,
                    approved_at_ms: NOW,
                },
                || Ok(NOW),
            )
            .unwrap();

        // Replay the interrupted action: ActionPipeline must detect `sending` -> `unconfirmed`
        // -> `read_effect_applied` == true -> `confirmed` without re-sending.
        let outcome = approve_budget_job_via_pipeline(
            &mut store,
            &SpendApprovalRequest {
                action_id: Some(action_id.into()),
                job_id: "job-crash".into(),
                ceilings: Limits::default(),
                approver: "human:alice".into(),
                approver_role: ActorRole::Human,
                grant_id: "grant-spend".into(),
                now_ms: NOW,
            },
        )
        .unwrap();

        assert_eq!(outcome.action.state, ActionState::Confirmed.as_str());
        assert_eq!(
            outcome.action.outcome.as_deref(),
            Some("effect confirmed by read-back")
        );
        assert_eq!(outcome.job.state, JobState::Reserved);
        assert_eq!(outcome.job.action_id.as_deref(), Some(action_id));

        let log = store.list_action_log(action_id).unwrap();
        let sending_count = log.iter().filter(|e| e.entry.state == "sending").count();
        assert_eq!(sending_count, 1, "replay must not send a second time");
        assert!(log.iter().any(|e| e.entry.state == "unconfirmed"));
        assert!(log.iter().any(|e| e.entry.state == "confirmed"));

        drop(store);
        cleanup(&db);
    }
}
