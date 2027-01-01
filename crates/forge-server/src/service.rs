//! Local background service state, deduplicated notifications, and perf guard (Design §19, §22).
//!
//! Opens no network ports. Coordinates polling catch-up after sleep/restart,
//! fires at most one notification per incident/blocker/decision, and enforces
//! the 3-consecutive-run 20% performance regression rule.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use forge_core::account::AccountId;
use forge_store::profile::Profile;
use forge_store::{Observation, SqliteStore, StoreError};
use serde_json::Value;

use crate::claims;
use crate::desktop_notify::DesktopNotifier;
use crate::views;

/// Design §19 idle memory budget: 150 MB.
pub const IDLE_MEMORY_BUDGET_BYTES: u64 = 150 * 1024 * 1024;
/// Design §19 host-change-to-visible budget: 90 seconds p95.
pub const HOST_SYNC_BUDGET_MS: u64 = 90_000;
/// Maximum allowed consecutive runs slower than 120% of baseline before failing CI.
pub const MAX_CONSECUTIVE_SLOW_RUNS: usize = 3;

const NOTIFICATION_CHECKPOINT_NAME: &str = "notifications";
const EVAL_BATCH_LIMIT: u32 = 100;

/// Events eligible to notify the user. Everything else stays quiet.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum NotifyKind {
    NewIncident,
    ChangedBlocker,
    NewDecision,
}

impl NotifyKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::NewIncident => "new_incident",
            Self::ChangedBlocker => "changed_blocker",
            Self::NewDecision => "new_decision",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "new_incident" => Some(Self::NewIncident),
            "changed_blocker" => Some(Self::ChangedBlocker),
            "new_decision" => Some(Self::NewDecision),
            _ => None,
        }
    }
}

/// A user-facing notification emitted by the local service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub kind: NotifyKind,
    pub key: String,
    pub summary: String,
}

/// Deduplicates notifications so one incident produces exactly one notification,
/// however many queue batches fail against it.
///
/// Can operate purely in memory (`NotificationGate::new()`) or backed by
/// SQLite persistence (`NotificationGate::with_store(db, account)`).
#[derive(Debug, Default)]
pub struct NotificationGate {
    sent: BTreeSet<(NotifyKind, String)>,
    store_backing: Option<(PathBuf, String)>,
}

impl NotificationGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a SQLite-backed notification gate whose deduplication state and
    /// emitted notification ledger survive process restarts.
    pub fn with_store(db: impl Into<PathBuf>, account: impl Into<String>) -> Self {
        Self {
            sent: BTreeSet::new(),
            store_backing: Some((db.into(), account.into())),
        }
    }

    /// Returns `Some(Notification)` the first time `(kind, key)` is seen, and
    /// `None` for repeats until cleared.
    pub fn consider(&mut self, kind: NotifyKind, key: &str, summary: &str) -> Option<Notification> {
        let redacted = views::redact_secrets(summary);
        if let Some((db, account)) = &self.store_backing {
            let mut store = SqliteStore::open_notifications(db).ok()?;
            let record = store
                .record_notification_if_new(
                    account,
                    kind.as_str(),
                    key,
                    &redacted,
                    claims::now_ms(),
                )
                .ok()??;
            return Some(Notification {
                kind,
                key: record.dedup_key,
                summary: record.summary,
            });
        }
        let entry = (kind.clone(), key.to_owned());
        if self.sent.insert(entry) {
            Some(Notification {
                kind,
                key: key.to_owned(),
                summary: redacted,
            })
        } else {
            None
        }
    }

    /// Clear a resolved incident key so a future recurrence can notify again.
    pub fn clear(&mut self, kind: NotifyKind, key: &str) {
        if let Some((db, account)) = &self.store_backing {
            if let Ok(mut store) = SqliteStore::open_notifications(db) {
                let _ = store.clear_notification_dedup(account, kind.as_str(), key);
            }
            return;
        }
        self.sent.remove(&(kind, key.to_owned()));
    }

    pub fn sent_count(&self) -> usize {
        if let Some((db, account)) = &self.store_backing {
            return SqliteStore::open_readonly(db)
                .and_then(|store| store.active_notification_dedup_count(account))
                .unwrap_or(0);
        }
        self.sent.len()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct AccountNotification {
    pub account: AccountId,
    pub notification: Notification,
}

/// Profile-isolated, SQLite-backed notification manager.
///
/// All deduplication keys and notification ledger rows live inside the profile's
/// own SQLite database so restarting `sup serve` never repeats already-sent
/// notifications and profiles never leak across boundaries (R5.3, R15.3, R20.2).
pub struct ProfileNotifications {
    db: PathBuf,
    gates: BTreeMap<AccountId, NotificationGate>,
}

impl ProfileNotifications {
    pub fn new(profile: Profile) -> Self {
        Self::from_database(profile.database().to_path_buf())
    }

    pub fn from_database(db: PathBuf) -> Self {
        Self {
            db,
            gates: BTreeMap::new(),
        }
    }

    pub fn database(&self) -> &std::path::Path {
        &self.db
    }

    pub fn consider(
        &mut self,
        account: &AccountId,
        kind: NotifyKind,
        key: &str,
        summary: &str,
    ) -> Result<Option<AccountNotification>, StoreError> {
        let mut store = SqliteStore::open_notifications(&self.db)?;
        if !store.is_account_active(account)? {
            self.gates.remove(account);
            return Ok(None);
        }
        let redacted = views::redact_secrets(summary);
        let record = store.record_notification_if_new(
            &account.to_string(),
            kind.as_str(),
            key,
            &redacted,
            claims::now_ms(),
        )?;
        Ok(record.map(|record| AccountNotification {
            account: account.clone(),
            notification: Notification {
                kind,
                key: record.dedup_key,
                summary: record.summary,
            },
        }))
    }

    /// Clear a resolved deduplication key in SQLite so a later recurrence can
    /// emit a fresh notification.
    pub fn clear(
        &mut self,
        account: &AccountId,
        kind: NotifyKind,
        key: &str,
    ) -> Result<bool, StoreError> {
        let mut store = SqliteStore::open_notifications(&self.db)?;
        store.clear_notification_dedup(&account.to_string(), kind.as_str(), key)
    }
}

/// Evaluates newly committed observations strictly after `ServiceCheckpoint`
/// and emits persisted, deduplicated notifications plus optional OS desktop alerts.
pub struct NotificationEvaluator {
    db: PathBuf,
    notifications: ProfileNotifications,
    checkpoint: ServiceCheckpoint,
}

impl NotificationEvaluator {
    /// Open or resume the notification evaluator from the persisted SQLite checkpoint.
    pub fn open(db: PathBuf) -> Result<Self, StoreError> {
        let checkpoint = match SqliteStore::open_readonly(&db)
            .and_then(|store| store.load_service_checkpoint(NOTIFICATION_CHECKPOINT_NAME))?
        {
            Some((last_poll_ms, last_observation_seq)) => {
                ServiceCheckpoint::new(last_poll_ms, last_observation_seq)
            }
            None => ServiceCheckpoint::new(0, 0),
        };
        let notifications = ProfileNotifications::from_database(db.clone());
        Ok(Self {
            db,
            notifications,
            checkpoint,
        })
    }

    pub fn checkpoint(&self) -> &ServiceCheckpoint {
        &self.checkpoint
    }

    /// Process all committed observations after the persisted checkpoint,
    /// returning newly emitted notifications and delivering them to `desktop`.
    pub fn poll_once(
        &mut self,
        now_ms: u64,
        desktop: Option<&DesktopNotifier>,
    ) -> Result<Vec<Notification>, StoreError> {
        let mut emitted = Vec::new();
        loop {
            let batch = {
                let store = SqliteStore::open_readonly(&self.db)?;
                store.observations_after(self.checkpoint.last_observation_seq, EVAL_BATCH_LIMIT)?
            };
            if batch.is_empty() {
                break;
            }
            let mut max_seq = self.checkpoint.last_observation_seq;
            for obs in &batch {
                max_seq = max_seq.max(obs.seq);
                if let Some(transition) = parse_observation_transition(obs) {
                    let newly_emitted = self.apply_transition(obs, transition)?;
                    for notification in newly_emitted {
                        if let Some(notifier) = desktop {
                            notifier.send(&notification);
                        }
                        emitted.push(notification);
                    }
                }
            }
            self.checkpoint.advance(now_ms, max_seq);
            let mut store = SqliteStore::open_notifications(&self.db)?;
            store.save_service_checkpoint(
                NOTIFICATION_CHECKPOINT_NAME,
                self.checkpoint.last_poll_ms,
                self.checkpoint.last_observation_seq,
            )?;
            if batch.len() < EVAL_BATCH_LIMIT as usize {
                break;
            }
        }
        Ok(emitted)
    }

    fn apply_transition(
        &mut self,
        obs: &Observation,
        transition: StateTransition,
    ) -> Result<Vec<Notification>, StoreError> {
        let target_accounts = resolve_target_accounts(&self.db, obs)?;
        let mut emitted = Vec::new();
        for target in target_accounts {
            match &transition {
                StateTransition::Notify { kind, key, summary } => match target {
                    TargetAccount::Profile(account) => {
                        if let Some(sent) =
                            self.notifications
                                .consider(&account, kind.clone(), key, summary)?
                        {
                            emitted.push(sent.notification);
                        }
                    }
                    TargetAccount::Standalone(account_str) => {
                        let redacted = views::redact_secrets(summary);
                        let mut store = SqliteStore::open_notifications(&self.db)?;
                        if let Some(record) = store.record_notification_if_new(
                            &account_str,
                            kind.as_str(),
                            key,
                            &redacted,
                            claims::now_ms(),
                        )? {
                            emitted.push(Notification {
                                kind: kind.clone(),
                                key: record.dedup_key,
                                summary: record.summary,
                            });
                        }
                    }
                },
                StateTransition::Clear { kind, key } => match target {
                    TargetAccount::Profile(account) => {
                        let _ = self.notifications.clear(&account, kind.clone(), key)?;
                    }
                    TargetAccount::Standalone(account_str) => {
                        let mut store = SqliteStore::open_notifications(&self.db)?;
                        let _ = store.clear_notification_dedup(&account_str, kind.as_str(), key)?;
                    }
                },
            }
        }
        Ok(emitted)
    }
}

enum TargetAccount {
    Profile(AccountId),
    Standalone(String),
}

fn resolve_target_accounts(
    db: &std::path::Path,
    obs: &Observation,
) -> Result<Vec<TargetAccount>, StoreError> {
    let store = SqliteStore::open_readonly(db)?;
    let active = store.active_accounts()?;
    if let Some(obs_account) = AccountId::new(&obs.provider, &obs.instance, &obs.account) {
        if store.is_account_active(&obs_account)? {
            return Ok(vec![TargetAccount::Profile(obs_account)]);
        }
        // If this database has profile accounts configured, respect profile_accounts
        // activation strictly so disconnected accounts stay muted.
        if !active.is_empty() || has_any_profile_account(&store)? {
            return Ok(Vec::new());
        }
    }
    if !active.is_empty() {
        let parsed = active
            .into_iter()
            .filter_map(|id| AccountId::parse(&id).map(TargetAccount::Profile))
            .collect();
        return Ok(parsed);
    }
    if has_any_profile_account(&store)? {
        return Ok(Vec::new());
    }
    Ok(vec![TargetAccount::Standalone(format!(
        "{}:{}:{}",
        obs.provider, obs.instance, obs.account
    ))])
}

fn has_any_profile_account(store: &SqliteStore) -> Result<bool, StoreError> {
    store.has_any_profile_account()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StateTransition {
    Notify {
        kind: NotifyKind,
        key: String,
        summary: String,
    },
    Clear {
        kind: NotifyKind,
        key: String,
    },
}

fn parse_observation_transition(obs: &Observation) -> Option<StateTransition> {
    let payload: Value = serde_json::from_str(&obs.payload).ok()?;
    let event = payload
        .get("event")
        .or_else(|| payload.get("kind"))
        .or_else(|| payload.get("type"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let status = payload
        .get("status")
        .or_else(|| payload.get("state"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let key = payload
        .get("dedup_key")
        .or_else(|| payload.get("incident_id"))
        .or_else(|| payload.get("key"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&obs.native_id)
        .to_owned();
    let summary = payload
        .get("summary")
        .or_else(|| payload.get("message"))
        .or_else(|| payload.get("reason"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);

    match event {
        "new_incident" | "incident" | "confirmed_failure" => {
            if matches!(status, "resolved" | "cleared" | "passing") {
                Some(StateTransition::Clear {
                    kind: NotifyKind::NewIncident,
                    key,
                })
            } else {
                Some(StateTransition::Notify {
                    kind: NotifyKind::NewIncident,
                    summary: summary.unwrap_or_else(|| format!("Confirmed incident {key}")),
                    key,
                })
            }
        }
        "incident_cleared" | "incident_resolved" | "trunk_passing" => {
            Some(StateTransition::Clear {
                kind: NotifyKind::NewIncident,
                key,
            })
        }
        "changed_blocker" | "blocker_changed" => {
            if matches!(status, "resolved" | "cleared") {
                Some(StateTransition::Clear {
                    kind: NotifyKind::ChangedBlocker,
                    key,
                })
            } else {
                Some(StateTransition::Notify {
                    kind: NotifyKind::ChangedBlocker,
                    summary: summary.unwrap_or_else(|| format!("Blocker changed for {key}")),
                    key,
                })
            }
        }
        "blocker_cleared" => Some(StateTransition::Clear {
            kind: NotifyKind::ChangedBlocker,
            key,
        }),
        "new_decision" | "decision" => {
            if matches!(status, "resolved" | "cleared") {
                Some(StateTransition::Clear {
                    kind: NotifyKind::NewDecision,
                    key,
                })
            } else {
                Some(StateTransition::Notify {
                    kind: NotifyKind::NewDecision,
                    summary: summary.unwrap_or_else(|| format!("New decision required for {key}")),
                    key,
                })
            }
        }
        "decision_cleared" => Some(StateTransition::Clear {
            kind: NotifyKind::NewDecision,
            key,
        }),
        _ => None,
    }
}

/// Plan returned when resuming after sleep, network loss, restart, or kill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatchUpPlan {
    pub gap_ms: u64,
    pub needs_catch_up: bool,
    pub resume_after_seq: i64,
}

/// Persistent checkpoint state for `sup serve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCheckpoint {
    pub last_poll_ms: u64,
    pub last_observation_seq: i64,
}

impl ServiceCheckpoint {
    pub const fn new(last_poll_ms: u64, last_observation_seq: i64) -> Self {
        Self {
            last_poll_ms,
            last_observation_seq,
        }
    }

    /// Compute whether the service slept or stalled and where to resume without
    /// missing or repeating any record.
    pub fn plan_catch_up(&self, now_ms: u64, poll_interval_ms: u64) -> CatchUpPlan {
        let gap_ms = now_ms.saturating_sub(self.last_poll_ms);
        CatchUpPlan {
            gap_ms,
            needs_catch_up: gap_ms > poll_interval_ms.saturating_mul(2),
            resume_after_seq: self.last_observation_seq,
        }
    }

    /// Advance checkpoint monotonically after committing a batch of observations.
    pub fn advance(&mut self, now_ms: u64, committed_seq: i64) {
        self.last_poll_ms = self.last_poll_ms.max(now_ms);
        self.last_observation_seq = self.last_observation_seq.max(committed_seq);
    }
}

/// Outcome of the Design §19 / R19.3 performance regression check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegressionVerdict {
    Ok,
    Failed { consecutive_slow: usize },
}

/// Fails only when three runs in a row are more than 20% slower than `baseline_ms`.
/// Uses integer math (`run * 100 > baseline * 120`) to avoid floating-point drift.
pub fn check_perf_regression(baseline_ms: u64, recent_runs_ms: &[u64]) -> RegressionVerdict {
    let mut consecutive = 0_usize;
    let limit_scaled = baseline_ms.saturating_mul(120);
    for &run in recent_runs_ms {
        if run.saturating_mul(100) > limit_scaled {
            consecutive += 1;
            if consecutive >= MAX_CONSECUTIVE_SLOW_RUNS {
                return RegressionVerdict::Failed {
                    consecutive_slow: consecutive,
                };
            }
        } else {
            consecutive = 0;
        }
    }
    RegressionVerdict::Ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notifications_are_isolated_and_disconnect_mutes_only_the_selected_profile() {
        let root = std::env::temp_dir().join(format!("sup-profile-notify-{}", std::process::id()));
        let work = Profile::new(&root, "work").unwrap();
        let personal = Profile::new(&root, "personal").unwrap();
        let account = AccountId::new("github", "github.com", "42").unwrap();
        let mut work_store = SqliteStore::open(work.database()).unwrap();
        work_store.activate_account(&account).unwrap();
        let mut personal_store = SqliteStore::open(personal.database()).unwrap();
        let mut work = ProfileNotifications::new(work);
        let mut personal = ProfileNotifications::new(personal);
        let notice = |gate: &mut ProfileNotifications, key, summary| {
            gate.consider(&account, NotifyKind::NewIncident, key, summary)
                .unwrap()
        };
        assert_eq!(
            notice(&mut work, "key", "private work").unwrap().account,
            account
        );
        assert!(notice(&mut personal, "key", "private work").is_none());
        personal_store.activate_account(&account).unwrap();
        assert_eq!(
            notice(&mut personal, "key", "personal")
                .unwrap()
                .notification
                .summary,
            "personal"
        );
        assert!(notice(&mut work, "key", "private work").is_none());
        work_store.disconnect_account(&account).unwrap();
        assert!(notice(&mut work, "next", "private work").is_none());
        assert!(notice(&mut personal, "next", "personal").is_some());
        drop(work_store);
        drop(personal_store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn one_incident_gives_one_notification_across_many_failed_batches() {
        let mut gate = NotificationGate::new();
        let first = gate.consider(
            NotifyKind::NewIncident,
            "ratchet:4568",
            "Main broken by #4568",
        );
        assert!(first.is_some());

        for _ in 0..200 {
            assert!(
                gate.consider(
                    NotifyKind::NewIncident,
                    "ratchet:4568",
                    "Main broken by #4568",
                )
                .is_none()
            );
        }
        assert_eq!(gate.sent_count(), 1);

        // Once cleared on a passing trunk verdict, a later recurrence notifies again.
        gate.clear(NotifyKind::NewIncident, "ratchet:4568");
        assert!(
            gate.consider(
                NotifyKind::NewIncident,
                "ratchet:4884",
                "Main broken by #4884",
            )
            .is_some()
        );
    }

    #[test]
    fn persisted_evaluator_deduplicates_200_batches_across_restart_and_clears_on_resolution() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use crate::desktop_notify::{DeliveryOutcome, DesktopBackend, DesktopNotifier};
        use forge_store::ObservationInput;

        struct CountingDesktop(AtomicUsize);
        impl DesktopBackend for CountingDesktop {
            fn deliver(&self, _title: &str, _body: &str, _timeout: Duration) -> DeliveryOutcome {
                self.0.fetch_add(1, Ordering::AcqRel);
                DeliveryOutcome::Delivered
            }
        }

        let root = std::env::temp_dir().join(format!("sup-eval-restart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let profile = Profile::new(&root, "work").unwrap();
        let account = AccountId::new("github", "github.com", "42").unwrap();
        let mut store = SqliteStore::open(profile.database()).unwrap();
        store.activate_account(&account).unwrap();

        let secret = concat!("ghp_", "1234567890abcdefghijklmnop1234567890");
        for batch in 0..100 {
            store
                .append_observation(&ObservationInput {
                    provider: "github".into(),
                    instance: "github.com".into(),
                    account: "42".into(),
                    native_id: format!("batch-{batch}"),
                    observed_at_ms: batch,
                    occurred_at_ms: batch,
                    payload_digest: format!("digest-{batch}"),
                    payload: serde_json::json!({
                        "event": "new_incident",
                        "dedup_key": "ratchet:4568",
                        "summary": format!("Main broken by #4568 with token {secret}")
                    })
                    .to_string(),
                })
                .unwrap();
        }
        drop(store);

        let desktop_count = Arc::new(CountingDesktop(AtomicUsize::new(0)));
        let desktop = DesktopNotifier::with_backend(
            Arc::clone(&desktop_count) as Arc<dyn DesktopBackend>,
            Duration::from_millis(500),
        );
        let mut evaluator = NotificationEvaluator::open(profile.database().to_path_buf()).unwrap();
        let first_run = evaluator.poll_once(1_000, Some(&desktop)).unwrap();
        assert_eq!(first_run.len(), 1);
        assert!(!first_run[0].summary.contains("ghp_123456"));
        drop(evaluator);

        // Simulate `sup serve` restart and 100 more failing batches for the same incident.
        let mut store = SqliteStore::open(profile.database()).unwrap();
        for batch in 100..200 {
            store
                .append_observation(&ObservationInput {
                    provider: "github".into(),
                    instance: "github.com".into(),
                    account: "42".into(),
                    native_id: format!("batch-{batch}"),
                    observed_at_ms: batch,
                    occurred_at_ms: batch,
                    payload_digest: format!("digest-{batch}"),
                    payload: serde_json::json!({
                        "event": "new_incident",
                        "dedup_key": "ratchet:4568",
                        "summary": "Main broken by #4568"
                    })
                    .to_string(),
                })
                .unwrap();
        }
        drop(store);

        let mut restarted = NotificationEvaluator::open(profile.database().to_path_buf()).unwrap();
        assert_eq!(restarted.checkpoint().last_observation_seq, 100);
        let second_run = restarted.poll_once(2_000, Some(&desktop)).unwrap();
        assert!(second_run.is_empty());
        assert_eq!(restarted.checkpoint().last_observation_seq, 200);

        desktop.shutdown();
        assert_eq!(desktop_count.0.load(Ordering::Acquire), 1);

        let ro = SqliteStore::open_readonly(profile.database()).unwrap();
        assert_eq!(ro.list_notifications(false).unwrap().len(), 1);
        let notif_events: Vec<_> = ro
            .api_events_after(0, 500)
            .unwrap()
            .into_iter()
            .filter(|e| e.kind == "notification")
            .collect();
        assert_eq!(notif_events.len(), 1);
        drop(ro);

        // Clear the resolved incident and verify recurrence emits a second notification.
        let mut store = SqliteStore::open(profile.database()).unwrap();
        store
            .append_observation(&ObservationInput {
                provider: "github".into(),
                instance: "github.com".into(),
                account: "42".into(),
                native_id: "clear-4568".into(),
                observed_at_ms: 3_000,
                occurred_at_ms: 3_000,
                payload_digest: "clear-digest".into(),
                payload: serde_json::json!({
                    "event": "incident_cleared",
                    "dedup_key": "ratchet:4568"
                })
                .to_string(),
            })
            .unwrap();
        store
            .append_observation(&ObservationInput {
                provider: "github".into(),
                instance: "github.com".into(),
                account: "42".into(),
                native_id: "recur-4568".into(),
                observed_at_ms: 4_000,
                occurred_at_ms: 4_000,
                payload_digest: "recur-digest".into(),
                payload: serde_json::json!({
                    "event": "new_incident",
                    "dedup_key": "ratchet:4568",
                    "summary": "Main broken again"
                })
                .to_string(),
            })
            .unwrap();
        drop(store);

        let recurrence = restarted.poll_once(5_000, None).unwrap();
        assert_eq!(recurrence.len(), 1);
        assert_eq!(recurrence[0].summary, "Main broken again");

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn resumes_cleanly_after_one_hour_asleep_without_repeating_records() {
        let mut cp = ServiceCheckpoint::new(10_000, 42);
        let one_hour_later = 10_000 + 3_600_000;
        let plan = cp.plan_catch_up(one_hour_later, 30_000);
        assert!(plan.needs_catch_up);
        assert_eq!(plan.gap_ms, 3_600_000);
        assert_eq!(plan.resume_after_seq, 42);

        // Monotonic advance ignores stale/older sequence numbers.
        cp.advance(one_hour_later, 10);
        assert_eq!(cp.last_observation_seq, 42);
        cp.advance(one_hour_later + 1_000, 105);
        assert_eq!(cp.last_observation_seq, 105);
    }

    #[test]
    fn three_consecutive_runs_over_20_percent_slower_fail_the_build() {
        assert_eq!(
            check_perf_regression(100, &[125, 130, 120]),
            RegressionVerdict::Ok
        );
        assert_eq!(
            check_perf_regression(100, &[121, 119, 121, 121]),
            RegressionVerdict::Ok
        );
        assert_eq!(
            check_perf_regression(100, &[121, 125, 130]),
            RegressionVerdict::Failed {
                consecutive_slow: 3
            }
        );
    }
}
