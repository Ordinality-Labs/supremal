//! Embedded background sync runtime for `sup serve`.
//!
//! Polls enabled connectors through [`ConnectorRegistry::list_changed`],
//! honors per-account [`RateBudget`] caps, appends redacted changed payloads
//! to the SQLite observation log, drives incremental view projection (with
//! atomic rebuild fallback), persists [`ServiceCheckpoint`], and emits
//! deduplicated notifications.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use forge_connect::fixture::clean_fixture_value;
use forge_connect::{
    ConnectorRecord, ConnectorRegistry, ConnectorScope, DEFAULT_HOURLY_BUDGET, FetchOutcome,
    ListChangedRequest, OPEN_CHANGES_POLL_INTERVAL_MS, RateBudget, RateBudgetKey, RateBudgetState,
    RateLimitSnapshot, TRUNK_POLL_INTERVAL_MS, parse_rfc3339_ms,
};
use forge_core::account::AccountId;
use forge_core::next_step::NextStep;
use forge_store::profile::Profile;
use forge_store::{
    ObservationInput, RateBudgetRecord, RecordKind, SqliteStore, StoreError, sha256_hex,
};
use serde_json::Value;

use crate::projector;
use crate::service::{
    Notification, NotificationGate, NotifyKind, ProfileNotifications, ServiceCheckpoint,
};
use crate::views;

const MAX_PAGES_PER_POLL: usize = 20;
const WRITER_LOCK_RETRY_TIMEOUT: Duration = Duration::from_secs(5);
const WRITER_LOCK_RETRY_STEP: Duration = Duration::from_millis(10);

/// Factory creating a [`SyncRuntime`] on the dedicated sync background thread.
pub type SyncFactory = Box<dyn FnOnce() -> SyncRuntime + Send>;

/// Polling cadence class for a configured connector target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollKind {
    Trunk,
    OpenChanges,
}

/// A configured connector scope to poll in the background sync loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncTarget {
    pub connector_id: String,
    pub scope: ConnectorScope,
    pub kind: PollKind,
    pub interval_ms_override: Option<u64>,
    pub hourly_budget: u32,
}

impl SyncTarget {
    pub fn new(connector_id: impl Into<String>, scope: ConnectorScope, kind: PollKind) -> Self {
        Self {
            connector_id: connector_id.into(),
            scope,
            kind,
            interval_ms_override: None,
            hourly_budget: DEFAULT_HOURLY_BUDGET,
        }
    }

    pub fn with_interval_ms(mut self, interval_ms: u64) -> Self {
        self.interval_ms_override = Some(interval_ms);
        self
    }

    pub fn with_hourly_budget(mut self, hourly_budget: u32) -> Self {
        self.hourly_budget = hourly_budget;
        self
    }
}

/// Summary of one [`SyncRuntime::sync_once`] cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub targets_polled: usize,
    pub observations_appended: usize,
    pub committed_seq: i64,
    pub caught_up: bool,
    pub notifications: Vec<Notification>,
}

enum GateMode {
    Standalone(NotificationGate),
    Profile(ProfileNotifications),
}

/// Stateful sync loop runner owned by `sup serve` or driven directly in tests.
pub struct SyncRuntime {
    registry: ConnectorRegistry,
    targets: Vec<SyncTarget>,
    trunk_interval_ms: u64,
    open_changes_interval_ms: u64,
    projector_version: u32,
    checkpoint: Option<ServiceCheckpoint>,
    target_last_poll_ms: Vec<Option<u64>>,
    target_cursors: Vec<Option<String>>,
    rate_budgets: HashMap<RateBudgetKey, RateBudget>,
    gate: Option<GateMode>,
    last_blocker_by_change: BTreeMap<String, String>,
    notification_sink: Option<Arc<Mutex<Vec<Notification>>>>,
}

impl SyncRuntime {
    pub fn new(registry: ConnectorRegistry, targets: Vec<SyncTarget>) -> Self {
        let len = targets.len();
        Self {
            registry,
            targets,
            trunk_interval_ms: TRUNK_POLL_INTERVAL_MS,
            open_changes_interval_ms: OPEN_CHANGES_POLL_INTERVAL_MS,
            projector_version: projector::VIEW_VERSION,
            checkpoint: None,
            target_last_poll_ms: vec![None; len],
            target_cursors: vec![None; len],
            rate_budgets: HashMap::new(),
            gate: None,
            last_blocker_by_change: BTreeMap::new(),
            notification_sink: None,
        }
    }

    pub fn with_intervals(mut self, trunk_interval_ms: u64, open_changes_interval_ms: u64) -> Self {
        self.trunk_interval_ms = trunk_interval_ms;
        self.open_changes_interval_ms = open_changes_interval_ms;
        self
    }

    pub fn with_projector_version(mut self, view_version: u32) -> Self {
        self.projector_version = view_version;
        self
    }

    pub fn with_notification_sink(mut self, sink: Arc<Mutex<Vec<Notification>>>) -> Self {
        self.notification_sink = Some(sink);
        self
    }

    pub fn checkpoint(&self) -> Option<&ServiceCheckpoint> {
        self.checkpoint.as_ref()
    }

    pub fn registry_mut(&mut self) -> &mut ConnectorRegistry {
        &mut self.registry
    }

    /// Execute one sync cycle at `now_ms`.
    ///
    /// Connector network/fixture polling happens outside `writer_lock`; only
    /// SQLite observation appends, incremental view projection, rate-budget
    /// persistence, and checkpoint advancement acquire `writer_lock`.
    pub fn sync_once(
        &mut self,
        db: &Path,
        writer_lock: &Mutex<()>,
        now_ms: i64,
    ) -> Result<SyncReport, StoreError> {
        let now_u64 = u64::try_from(now_ms).unwrap_or(0);
        self.ensure_initialized(db)?;

        let min_interval = self
            .trunk_interval_ms
            .min(self.open_changes_interval_ms)
            .max(1);
        let plan = self
            .checkpoint
            .as_ref()
            .expect("checkpoint initialized")
            .plan_catch_up(now_u64, min_interval);
        let caught_up =
            plan.needs_catch_up && self.checkpoint.as_ref().is_some_and(|c| c.last_poll_ms > 0);
        if caught_up {
            self.target_cursors.fill(None);
        }

        // Hydrate any missing per-account rate budgets read-only before polling.
        if let Ok(readonly) = SqliteStore::open_readonly(db) {
            for target in &self.targets {
                let key = budget_key(target);
                if let std::collections::hash_map::Entry::Vacant(entry) =
                    self.rate_budgets.entry(key)
                {
                    let budget = match readonly.load_rate_budget(
                        &entry.key().provider,
                        &entry.key().instance,
                        &entry.key().account,
                    )? {
                        Some(rec) => RateBudget::from_state(record_to_budget_state(rec)),
                        None => RateBudget::new(target.hourly_budget, now_ms),
                    };
                    entry.insert(budget);
                }
            }
        }

        let mut pending_observations: Vec<ObservationInput> = Vec::new();
        let mut dirty_budgets: Vec<RateBudgetKey> = Vec::new();
        let mut targets_polled = 0usize;

        for idx in 0..self.targets.len() {
            let target = self.targets[idx].clone();
            if !self.registry.is_enabled(&target.connector_id) {
                continue;
            }
            let interval_ms = target.interval_ms_override.unwrap_or(match target.kind {
                PollKind::Trunk => self.trunk_interval_ms,
                PollKind::OpenChanges => self.open_changes_interval_ms,
            });
            let due = caught_up
                || self.target_last_poll_ms[idx]
                    .is_none_or(|last| now_u64.saturating_sub(last) >= interval_ms);
            if !due {
                continue;
            }

            let key = budget_key(&target);
            let budget = self
                .rate_budgets
                .entry(key.clone())
                .or_insert_with(|| RateBudget::new(target.hourly_budget, now_ms));

            if !budget.can_spend(1, now_ms) {
                continue;
            }

            targets_polled += 1;
            self.target_last_poll_ms[idx] = Some(now_u64);

            let mut cursor = self.target_cursors[idx].clone();
            let mut pages = 0usize;
            while pages < MAX_PAGES_PER_POLL {
                let budget = self
                    .rate_budgets
                    .get_mut(&key)
                    .expect("budget inserted above");
                if !budget.can_spend(1, now_ms) {
                    break;
                }
                let request = ListChangedRequest {
                    cursor: cursor.clone(),
                };
                let outcome = match self.registry.list_changed(
                    &target.connector_id,
                    &target.scope,
                    &request,
                    now_ms,
                ) {
                    Ok(outcome) => outcome,
                    Err(_) => break,
                };
                pages += 1;

                match outcome {
                    FetchOutcome::Complete {
                        value: page,
                        fetched_at_ms,
                    }
                    | FetchOutcome::Partial {
                        value: page,
                        fetched_at_ms,
                        ..
                    } => {
                        budget.record(
                            &RateLimitSnapshot {
                                cost: 1,
                                remaining: budget
                                    .last_remaining()
                                    .unwrap_or(budget.hourly_limit())
                                    .saturating_sub(1),
                                limit: budget.remote_limit().unwrap_or(budget.hourly_limit()),
                                reset_at: budget.reset_at_raw().map(ToOwned::to_owned),
                            },
                            now_ms,
                        );
                        dirty_budgets.push(key.clone());

                        for record in page.records {
                            pending_observations.push(record_to_observation(
                                &target,
                                &record,
                                fetched_at_ms,
                            ));
                        }
                        if let Some(next_cursor) = page.next_cursor {
                            cursor = Some(next_cursor);
                        } else {
                            self.target_cursors[idx] = None;
                            break;
                        }
                    }
                    FetchOutcome::RateLimited {
                        remaining,
                        reset_at,
                        ..
                    } => {
                        budget.record(
                            &RateLimitSnapshot {
                                cost: 0,
                                remaining,
                                limit: budget.remote_limit().unwrap_or(budget.hourly_limit()),
                                reset_at,
                            },
                            now_ms,
                        );
                        dirty_budgets.push(key.clone());
                        break;
                    }
                    FetchOutcome::Empty { .. }
                    | FetchOutcome::Denied { .. }
                    | FetchOutcome::Deleted { .. }
                    | FetchOutcome::Stale { .. } => {
                        break;
                    }
                }
            }
        }

        // Acquire single-writer coordination lock for SQLite commits + view projection.
        let (observations_appended, committed_seq, notifications) =
            with_writer_retry(db, writer_lock, |store| {
                let mut appended = 0usize;
                let mut max_seq = self
                    .checkpoint
                    .as_ref()
                    .map_or(0, |cp| cp.last_observation_seq);

                for obs in &pending_observations {
                    if let Some(seq) = store.append_observation(obs)? {
                        appended += 1;
                        max_seq = max_seq.max(seq);
                    }
                }

                let meta = projector::sync_views(store, self.projector_version)?;
                max_seq = max_seq.max(meta.last_observation_seq);

                for key in &dirty_budgets {
                    if let Some(budget) = self.rate_budgets.get(key) {
                        let state = budget.to_state();
                        store.upsert_rate_budget(&RateBudgetRecord {
                            provider: key.provider.clone(),
                            instance: key.instance.clone(),
                            account: key.account.clone(),
                            hourly_limit: state.hourly_limit,
                            window_start_ms: state.window_start_ms,
                            spent: state.spent,
                            last_remaining: state.last_remaining,
                            remote_limit: state.remote_limit,
                            reset_at_ms: state.reset_at_ms,
                            reset_at_raw: state.reset_at_raw,
                            updated_at_ms: now_ms,
                        })?;
                    }
                }

                let notifications = self.evaluate_notifications(store)?;
                Ok((appended, max_seq, notifications))
            })?;

        if let Some(cp) = &mut self.checkpoint {
            cp.advance(now_u64, committed_seq);
            let _ = cp.save(db);
        }

        if !notifications.is_empty()
            && let Some(sink) = &self.notification_sink
            && let Ok(mut guard) = sink.lock()
        {
            guard.extend(notifications.clone());
        }

        Ok(SyncReport {
            targets_polled,
            observations_appended,
            committed_seq,
            caught_up,
            notifications,
        })
    }

    fn ensure_initialized(&mut self, db: &Path) -> Result<(), StoreError> {
        if self.checkpoint.is_none() {
            let loaded = ServiceCheckpoint::load(db).ok().flatten();
            let cp = match loaded {
                Some(cp) => cp,
                None => {
                    let seq = SqliteStore::open_readonly(db)
                        .ok()
                        .and_then(|store| store.view_meta().ok().flatten())
                        .map_or(0, |meta| meta.last_observation_seq);
                    ServiceCheckpoint::new(0, seq)
                }
            };
            self.checkpoint = Some(cp);
        }
        if self.gate.is_none() {
            self.gate = Some(match Profile::from_database(db) {
                Some(profile) => GateMode::Profile(ProfileNotifications::new(profile)),
                None => GateMode::Standalone(NotificationGate::new()),
            });
        }
        Ok(())
    }

    fn evaluate_notifications(
        &mut self,
        store: &SqliteStore,
    ) -> Result<Vec<Notification>, StoreError> {
        let mut emitted = Vec::new();
        let incidents = store.list_view_records(RecordKind::Incident)?;
        for rec in &incidents {
            let Ok(val) = serde_json::from_str::<Value>(&rec.payload) else {
                continue;
            };
            let state = val.get("state").and_then(Value::as_str).unwrap_or("open");
            let account = val.get("account").and_then(Value::as_str);
            let cause = val.get("cause").and_then(Value::as_str).unwrap_or("trunk");
            let repo = val
                .get("repository")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            if state == "resolved" {
                self.clear_notification(account, NotifyKind::NewIncident, &rec.id);
            } else {
                let summary = format!("Trunk incident on {repo}: {cause}");
                if let Some(n) =
                    self.consider_notification(account, NotifyKind::NewIncident, &rec.id, &summary)?
                {
                    emitted.push(n);
                }
            }
        }

        let next_items = views::evaluate_next_items(store);
        for item in &next_items {
            let account = item.account.as_deref();
            if item.decision_step == NextStep::Decide {
                let key = format!("{}:{}", item.change_id, item.reason_code);
                let summary = format!(
                    "Decision needed for {}: {}",
                    item.change_id, item.reason_code
                );
                if let Some(n) =
                    self.consider_notification(account, NotifyKind::NewDecision, &key, &summary)?
                {
                    emitted.push(n);
                }
            }
            if matches!(
                item.reason_code,
                "own_check_failed" | "conflicts_with_trunk" | "open_incident"
            ) {
                let blocker = item.reason_code.to_owned();
                let changed = self
                    .last_blocker_by_change
                    .get(&item.change_id)
                    .is_none_or(|prev| prev != &blocker);
                if changed {
                    self.last_blocker_by_change
                        .insert(item.change_id.clone(), blocker.clone());
                    let key = format!("{}:{blocker}", item.change_id);
                    let summary = format!("Blocker changed for {}: {blocker}", item.change_id);
                    if let Some(n) = self.consider_notification(
                        account,
                        NotifyKind::ChangedBlocker,
                        &key,
                        &summary,
                    )? {
                        emitted.push(n);
                    }
                }
            }
        }

        Ok(emitted)
    }

    fn consider_notification(
        &mut self,
        account: Option<&str>,
        kind: NotifyKind,
        key: &str,
        summary: &str,
    ) -> Result<Option<Notification>, StoreError> {
        match self.gate.as_mut() {
            Some(GateMode::Standalone(gate)) => Ok(gate.consider(kind, key, summary)),
            Some(GateMode::Profile(profile_gate)) => {
                let Some(account_id) = account.and_then(AccountId::parse) else {
                    return Ok(None);
                };
                Ok(profile_gate
                    .consider(&account_id, kind, key, summary)?
                    .map(|acct| acct.notification))
            }
            None => Ok(None),
        }
    }

    fn clear_notification(&mut self, account: Option<&str>, kind: NotifyKind, key: &str) {
        match self.gate.as_mut() {
            Some(GateMode::Standalone(gate)) => gate.clear(kind, key),
            Some(GateMode::Profile(profile_gate)) => {
                if let Some(account_id) = account.and_then(AccountId::parse) {
                    profile_gate.clear(&account_id, kind, key);
                }
            }
            None => {}
        }
    }
}

/// Acquire the in-process writer mutex and open [`SqliteStore`] with bounded
/// retry on transient external `WriterLocked` contention.
pub(crate) fn with_writer_retry<T>(
    db: &Path,
    writer_lock: &Mutex<()>,
    f: impl FnOnce(&mut SqliteStore) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    let _guard = writer_lock
        .lock()
        .map_err(|_| StoreError::InvalidInput("writer lock poisoned".to_owned()))?;
    let started = Instant::now();
    loop {
        match SqliteStore::open(db) {
            Ok(mut store) => return f(&mut store),
            Err(StoreError::WriterLocked { .. })
                if started.elapsed() < WRITER_LOCK_RETRY_TIMEOUT =>
            {
                std::thread::park_timeout(WRITER_LOCK_RETRY_STEP);
            }
            Err(err) => return Err(err),
        }
    }
}

fn budget_key(target: &SyncTarget) -> RateBudgetKey {
    RateBudgetKey {
        provider: target.connector_id.clone(),
        instance: target.scope.host.clone(),
        account: target
            .scope
            .account
            .clone()
            .unwrap_or_else(|| "default".to_owned()),
    }
}

fn record_to_budget_state(rec: RateBudgetRecord) -> RateBudgetState {
    RateBudgetState {
        hourly_limit: rec.hourly_limit,
        window_start_ms: rec.window_start_ms,
        spent: rec.spent,
        last_remaining: rec.last_remaining,
        remote_limit: rec.remote_limit,
        reset_at_ms: rec.reset_at_ms,
        reset_at_raw: rec.reset_at_raw,
    }
}

fn record_to_observation(
    target: &SyncTarget,
    record: &ConnectorRecord,
    observed_at_ms: i64,
) -> ObservationInput {
    let mut export = record.to_export_json();
    if record.repository.is_none()
        && let Some(repo) = &target.scope.repository
        && let Some(summary) = export.get_mut("summary").and_then(Value::as_object_mut)
        && summary.get("repository").is_none_or(Value::is_null)
    {
        summary.insert("repository".to_owned(), Value::String(repo.clone()));
    }
    clean_fixture_value(&mut export);
    let payload = export.to_string();
    let payload_digest = sha256_hex(payload.as_bytes());
    let occurred_at_ms = record
        .updated_at
        .as_deref()
        .and_then(parse_rfc3339_ms)
        .unwrap_or(observed_at_ms);

    ObservationInput {
        provider: target.connector_id.clone(),
        instance: target.scope.host.clone(),
        account: target
            .scope
            .account
            .clone()
            .unwrap_or_else(|| "default".to_owned()),
        native_id: format!("{}:{}", record.kind, record.provider_id),
        observed_at_ms,
        occurred_at_ms,
        payload_digest,
        payload,
    }
}
