//! Local background service state, deduplicated notifications, and perf guard (Design §19, §22).
//!
//! Opens no network ports. Coordinates polling catch-up after sleep/restart,
//! fires at most one notification per incident/blocker/decision, and enforces
//! the 3-consecutive-run 20% performance regression rule.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use forge_core::account::AccountId;
use forge_store::profile::Profile;
use forge_store::{ServiceCheckpointRecord, SqliteStore, StoreError};

/// Design §19 idle memory budget: 150 MB.
pub const IDLE_MEMORY_BUDGET_BYTES: u64 = 150 * 1024 * 1024;
/// Design §19 host-change-to-visible budget: 90 seconds p95.
pub const HOST_SYNC_BUDGET_MS: u64 = 90_000;
/// Maximum allowed consecutive runs slower than 120% of baseline before failing CI.
pub const MAX_CONSECUTIVE_SLOW_RUNS: usize = 3;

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
#[derive(Debug, Default)]
pub struct NotificationGate {
    sent: BTreeSet<(NotifyKind, String)>,
}

impl NotificationGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `Some(Notification)` the first time `(kind, key)` is seen, and
    /// `None` for repeats until cleared.
    pub fn consider(&mut self, kind: NotifyKind, key: &str, summary: &str) -> Option<Notification> {
        let entry = (kind.clone(), key.to_owned());
        if self.sent.insert(entry) {
            Some(Notification {
                kind,
                key: key.to_owned(),
                summary: summary.to_owned(),
            })
        } else {
            None
        }
    }

    /// Clear a resolved incident key so a future recurrence can notify again.
    pub fn clear(&mut self, kind: NotifyKind, key: &str) {
        self.sent.remove(&(kind, key.to_owned()));
    }

    /// Seed an already-sent key loaded from persistent storage.
    pub fn seed(&mut self, kind: NotifyKind, key: impl Into<String>) {
        self.sent.insert((kind, key.into()));
    }

    pub fn sent_count(&self) -> usize {
        self.sent.len()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct AccountNotification {
    pub account: AccountId,
    pub notification: Notification,
}

pub struct ProfileNotifications {
    profile: Profile,
    gates: BTreeMap<AccountId, NotificationGate>,
}

impl ProfileNotifications {
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            gates: BTreeMap::new(),
        }
    }

    pub fn consider(
        &mut self,
        account: &AccountId,
        kind: NotifyKind,
        key: &str,
        summary: &str,
    ) -> Result<Option<AccountNotification>, StoreError> {
        if !SqliteStore::open_readonly(self.profile.database())?.is_account_active(account)? {
            self.gates.remove(account);
            return Ok(None);
        }
        let inserted = SqliteStore::record_notification_gate_transactional(
            self.profile.database(),
            &account.to_string(),
            kind.as_str(),
            key,
            crate::claims::now_ms(),
        )?;
        let gate = self.gates.entry(account.clone()).or_default();
        if !inserted {
            gate.seed(kind, key);
            return Ok(None);
        }
        gate.seed(kind.clone(), key);
        Ok(Some(AccountNotification {
            account: account.clone(),
            notification: Notification {
                kind,
                key: key.to_owned(),
                summary: summary.to_owned(),
            },
        }))
    }

    /// Clear a resolved notification key for `account` in memory and SQLite so
    /// a future recurrence can notify again.
    pub fn clear(
        &mut self,
        account: &AccountId,
        kind: NotifyKind,
        key: &str,
    ) -> Result<bool, StoreError> {
        if let Some(gate) = self.gates.get_mut(account) {
            gate.clear(kind.clone(), key);
        }
        SqliteStore::clear_notification_gate_transactional(
            self.profile.database(),
            &account.to_string(),
            kind.as_str(),
            key,
        )
    }

    /// Hydrate the in-memory gate for `account` from persisted SQLite rows.
    pub fn load_account(&mut self, account: &AccountId) -> Result<usize, StoreError> {
        let rows = SqliteStore::open_readonly(self.profile.database())?
            .load_notification_gates(&account.to_string())?;
        let gate = self.gates.entry(account.clone()).or_default();
        let mut loaded = 0;
        for row in rows {
            if let Some(kind) = NotifyKind::parse(&row.kind) {
                gate.seed(kind, row.notification_key);
                loaded += 1;
            }
        }
        Ok(loaded)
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

    pub fn from_record(record: &ServiceCheckpointRecord) -> Self {
        Self {
            last_poll_ms: record.last_poll_ms,
            last_observation_seq: record.last_observation_seq,
        }
    }

    pub fn to_record(&self) -> ServiceCheckpointRecord {
        ServiceCheckpointRecord {
            last_poll_ms: self.last_poll_ms,
            last_observation_seq: self.last_observation_seq,
            last_catch_up_ms: None,
            last_catch_up_gap_ms: None,
            last_catch_up_status: None,
        }
    }

    /// Load the persisted checkpoint from an open store.
    pub fn load(store: &SqliteStore) -> Result<Option<Self>, StoreError> {
        Ok(store
            .load_service_checkpoint()?
            .as_ref()
            .map(Self::from_record))
    }

    /// Load the persisted checkpoint read-only from `db`.
    pub fn load_from_path(db: &Path) -> Result<Option<Self>, StoreError> {
        Self::load(&SqliteStore::open_readonly(db)?)
    }

    /// Save this checkpoint monotonically to an open store.
    pub fn save(&self, store: &mut SqliteStore) -> Result<Self, StoreError> {
        let saved = store.save_service_checkpoint(&self.to_record())?;
        Ok(Self::from_record(&saved))
    }

    /// Save this checkpoint monotonically via a short transactional write.
    pub fn save_transactional(&self, db: &Path) -> Result<Self, StoreError> {
        let saved = SqliteStore::save_service_checkpoint_transactional(db, &self.to_record())?;
        Ok(Self::from_record(&saved))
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

    #[test]
    fn checkpoint_survives_restart_and_detects_one_hour_sleep_gap() {
        let root =
            std::env::temp_dir().join(format!("sup-checkpoint-restart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let db = root.join("sup.db");

        // Initial run persists checkpoint at t=10_000, seq=42.
        {
            let mut store = SqliteStore::open(&db).unwrap();
            let cp = ServiceCheckpoint::new(10_000, 42);
            let saved = cp.save(&mut store).unwrap();
            assert_eq!(saved, cp);
            // Attempting to regress must keep monotonic max.
            let regressed = ServiceCheckpoint::new(5_000, 12).save(&mut store).unwrap();
            assert_eq!(regressed, ServiceCheckpoint::new(10_000, 42));
        }

        // Simulated restart loads checkpoint from SQLite and detects 1-hour sleep gap.
        let mut reloaded = ServiceCheckpoint::load_from_path(&db).unwrap().unwrap();
        assert_eq!(reloaded, ServiceCheckpoint::new(10_000, 42));
        let one_hour_later = 10_000 + 3_600_000;
        let plan = reloaded.plan_catch_up(one_hour_later, forge_connect::TRUNK_POLL_INTERVAL_MS);
        assert!(plan.needs_catch_up);
        assert_eq!(plan.gap_ms, 3_600_000);
        assert_eq!(plan.resume_after_seq, 42);

        reloaded.advance(one_hour_later, 99);
        let persisted = reloaded.save_transactional(&db).unwrap();
        assert_eq!(persisted, ServiceCheckpoint::new(one_hour_later, 99));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn profile_notifications_deduplicate_across_restarts_and_reemit_after_clear() {
        let root = std::env::temp_dir().join(format!("sup-notify-restart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let profile = Profile::new(&root, "work").unwrap();
        let account = AccountId::new("github", "github.com", "77").unwrap();
        {
            let mut store = SqliteStore::open(profile.database()).unwrap();
            store.activate_account(&account).unwrap();
        }

        // First process emits once and suppresses repeats.
        {
            let mut notifier = ProfileNotifications::new(profile.clone());
            let first = notifier
                .consider(&account, NotifyKind::NewIncident, "trunk:123", "Main red")
                .unwrap();
            assert!(first.is_some());
            assert!(
                notifier
                    .consider(&account, NotifyKind::NewIncident, "trunk:123", "Main red")
                    .unwrap()
                    .is_none()
            );
        }

        // Recreated ProfileNotifications (simulated restart) emits zero duplicates.
        {
            let mut notifier = ProfileNotifications::new(profile.clone());
            assert_eq!(notifier.load_account(&account).unwrap(), 1);
            assert!(
                notifier
                    .consider(&account, NotifyKind::NewIncident, "trunk:123", "Main red")
                    .unwrap()
                    .is_none()
            );
            // Clearing the resolved incident key allows a future recurrence to notify again.
            assert!(
                notifier
                    .clear(&account, NotifyKind::NewIncident, "trunk:123")
                    .unwrap()
            );
        }

        // Another restart after clearing sees the key is gone and emits once.
        {
            let mut notifier = ProfileNotifications::new(profile);
            let recurring = notifier
                .consider(
                    &account,
                    NotifyKind::NewIncident,
                    "trunk:123",
                    "Main red again",
                )
                .unwrap();
            assert_eq!(recurring.unwrap().notification.summary, "Main red again");
        }

        std::fs::remove_dir_all(root).unwrap();
    }
}
