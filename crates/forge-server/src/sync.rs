//! Background connector sync pipeline, view projection, checkpointing, and alerts.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use forge_connect::{
    ConnectorRecord, ConnectorRegistry, ConnectorScope, FetchOutcome, GhCliTransport,
    GitHubConnector, ListChangedRequest, RateBudget, parse_rfc3339_ms,
};
use forge_core::account::AccountId;
use forge_store::profile::Profile;
use forge_store::{
    DerivedRecord, Observation, ObservationInput, RecordKind, SqliteStore, sha256_hex,
};
use serde_json::{Value, json};

use crate::service::{
    CatchUpPlan, HOST_SYNC_BUDGET_MS, Notification, NotificationGate, NotifyKind,
    ProfileNotifications, RegressionVerdict, ServiceCheckpoint, check_perf_regression,
};

/// Current derived view schema version for [`project_observation`].
pub const VIEW_VERSION: u32 = 1;

/// Default background poll interval in milliseconds (30s).
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 30_000;

const MAX_NORMAL_PAGES: usize = 3;
const MAX_CATCH_UP_PAGES: usize = 20;

/// Configuration for the background connector sync worker.
#[derive(Debug, Clone)]
pub struct SyncConfig {
    pub db: PathBuf,
    pub scope: ConnectorScope,
    pub poll_interval_ms: u64,
    pub profile: Option<Profile>,
    pub account: Option<AccountId>,
}

/// Summary returned from a single sync tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub plan: CatchUpPlan,
    pub appended_observations: usize,
    pub last_observation_seq: i64,
    pub notifications: Vec<Notification>,
    pub perf_verdict: RegressionVerdict,
}

/// Background sync worker coordinating [`ConnectorRegistry`], [`ServiceCheckpoint`],
/// [`SqliteStore`], and deduplicated notifications via [`ProfileNotifications`] / [`NotificationGate`].
pub struct SyncWorker {
    registry: ConnectorRegistry,
    connector_id: String,
    config: SyncConfig,
    checkpoint: ServiceCheckpoint,
    profile_notifications: Option<ProfileNotifications>,
    fallback_gate: NotificationGate,
    active_incident_keys: BTreeSet<String>,
    recent_poll_durations_ms: Vec<u64>,
}

impl SyncWorker {
    /// Resolve and validate the GitHub profile and account before spawning the sync thread.
    pub fn resolve_github_config(mut config: SyncConfig) -> Result<SyncConfig, String> {
        let profile = config
            .profile
            .clone()
            .or_else(|| Profile::from_database(&config.db))
            .ok_or_else(|| "GitHub sync requires a profile database".to_owned())?;
        let account = match config.account.clone() {
            Some(account) => account,
            None => {
                let repo = config
                    .scope
                    .repository
                    .as_deref()
                    .ok_or_else(|| "GitHub sync requires a configured repository".to_owned())?;
                let host = AccountId::new("github", &config.scope.host, "0")
                    .ok_or_else(|| "invalid GitHub host".to_owned())?;
                SqliteStore::open_readonly(&config.db)
                    .map_err(|err| err.to_string())?
                    .resolve_repository_account(&host, repo)
                    .map_err(|err| err.to_string())?
            }
        };
        // Validate transport construction eagerly so misconfigured profiles fail fast.
        let _ =
            GhCliTransport::new(profile.clone(), account.clone()).map_err(|err| err.to_string())?;
        config.scope.host = account.instance().to_owned();
        config.scope.account = Some(account.user_id().to_owned());
        config.profile = Some(profile);
        config.account = Some(account);
        Ok(config)
    }

    /// Construct a GitHub sync worker backed by `ConnectorRegistry` + `GitHubConnector<GhCliTransport>`.
    pub fn github_cli(config: SyncConfig) -> Result<Self, String> {
        let config = Self::resolve_github_config(config)?;
        let profile = config.profile.clone().expect("resolved profile");
        let account = config.account.clone().expect("resolved account");
        let transport = GhCliTransport::new(profile, account).map_err(|err| err.to_string())?;
        let connector = GitHubConnector::new(transport, RateBudget::default_at(0));
        let mut registry = ConnectorRegistry::default();
        registry
            .register(connector)
            .map_err(|err| err.to_string())?;
        Ok(Self::with_registry(registry, "github", config))
    }

    /// Construct a sync worker with a caller-supplied [`ConnectorRegistry`] (useful for tests).
    pub fn with_registry(
        registry: ConnectorRegistry,
        connector_id: impl Into<String>,
        config: SyncConfig,
    ) -> Self {
        let checkpoint =
            load_checkpoint(&config.db).unwrap_or_else(|| ServiceCheckpoint::new(0, 0));
        let profile_notifications = config.profile.clone().map(ProfileNotifications::new);
        Self {
            registry,
            connector_id: connector_id.into(),
            config,
            checkpoint,
            profile_notifications,
            fallback_gate: NotificationGate::new(),
            active_incident_keys: BTreeSet::new(),
            recent_poll_durations_ms: Vec::new(),
        }
    }

    pub fn checkpoint(&self) -> &ServiceCheckpoint {
        &self.checkpoint
    }

    pub fn poll_interval_ms(&self) -> u64 {
        self.config.poll_interval_ms
    }

    /// Execute one poll cycle: plan catch-up, fetch changed pages, append observations,
    /// rebuild derived views, advance/persist checkpoint, and emit deduplicated notifications.
    pub fn poll_once(&mut self, now_ms: u64) -> Result<SyncReport, String> {
        let started = Instant::now();
        let plan = self
            .checkpoint
            .plan_catch_up(now_ms, self.config.poll_interval_ms);
        let max_pages = if plan.needs_catch_up {
            MAX_CATCH_UP_PAGES
        } else {
            MAX_NORMAL_PAGES
        };

        let mut records = Vec::new();
        let mut cursor = None;
        for _ in 0..max_pages {
            let request = ListChangedRequest {
                cursor: cursor.clone(),
            };
            let outcome = self
                .registry
                .list_changed(
                    &self.connector_id,
                    &self.config.scope,
                    &request,
                    now_ms as i64,
                )
                .map_err(|err| err.to_string())?;
            match outcome {
                FetchOutcome::Complete { value: page, .. }
                | FetchOutcome::Partial { value: page, .. }
                | FetchOutcome::Stale { value: page, .. } => {
                    records.extend(page.records);
                    cursor = page.next_cursor;
                    if page.complete || cursor.is_none() {
                        break;
                    }
                }
                FetchOutcome::Empty { .. } => break,
                FetchOutcome::Denied { message, .. }
                | FetchOutcome::Deleted { message, .. }
                | FetchOutcome::RateLimited { message, .. } => {
                    return Err(message);
                }
            }
        }

        let mut store = SqliteStore::open(&self.config.db).map_err(|err| err.to_string())?;
        let mut appended = 0_usize;
        let mut committed_seq = self.checkpoint.last_observation_seq;
        for record in &records {
            let obs = record_to_observation(&self.connector_id, &self.config.scope, record, now_ms);
            if let Some(seq) = store
                .append_observation(&obs)
                .map_err(|err| err.to_string())?
            {
                appended += 1;
                committed_seq = committed_seq.max(seq);
            }
        }

        if appended > 0 || store.view_meta().map_err(|err| err.to_string())?.is_none() {
            let meta = store
                .rebuild_views(VIEW_VERSION, project_observation)
                .map_err(|err| err.to_string())?;
            committed_seq = committed_seq.max(meta.last_observation_seq);
        }

        // Release writer lock before read-only notification checks.
        drop(store);

        self.checkpoint.advance(now_ms, committed_seq);
        let _ = save_checkpoint(&self.config.db, &self.checkpoint);

        let notifications = self.evaluate_notifications()?;

        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.recent_poll_durations_ms.push(elapsed_ms);
        if self.recent_poll_durations_ms.len() > 16 {
            self.recent_poll_durations_ms.remove(0);
        }
        let perf_verdict =
            check_perf_regression(HOST_SYNC_BUDGET_MS, &self.recent_poll_durations_ms);

        Ok(SyncReport {
            plan,
            appended_observations: appended,
            last_observation_seq: self.checkpoint.last_observation_seq,
            notifications,
            perf_verdict,
        })
    }

    fn evaluate_notifications(&mut self) -> Result<Vec<Notification>, String> {
        let store = SqliteStore::open_readonly(&self.config.db).map_err(|err| err.to_string())?;
        let incidents = store
            .list_view_records(RecordKind::Incident)
            .map_err(|err| err.to_string())?;
        let changes = store
            .list_view_records(RecordKind::Change)
            .map_err(|err| err.to_string())?;
        drop(store);

        let mut emitted = Vec::new();
        let mut current_open_incidents = BTreeSet::new();

        for record in &incidents {
            let Ok(payload) = serde_json::from_str::<Value>(&record.payload) else {
                continue;
            };
            if payload["status"].as_str().unwrap_or("open") != "open" {
                continue;
            }
            let key = payload["id"].as_str().unwrap_or(&record.id).to_owned();
            let summary = payload["summary"]
                .as_str()
                .or_else(|| payload["subject"].as_str())
                .unwrap_or("Open trunk incident")
                .to_owned();
            current_open_incidents.insert(key.clone());
            if let Some(notification) =
                self.consider_notification(NotifyKind::NewIncident, &key, &summary)?
            {
                emitted.push(notification);
            }
        }

        // Clear resolved incident keys on the fallback gate so recurrences notify again.
        for resolved in self
            .active_incident_keys
            .difference(&current_open_incidents)
            .cloned()
            .collect::<Vec<_>>()
        {
            self.fallback_gate.clear(NotifyKind::NewIncident, &resolved);
        }
        self.active_incident_keys = current_open_incidents;

        for record in &changes {
            let Ok(payload) = serde_json::from_str::<Value>(&record.payload) else {
                continue;
            };
            if !payload["state"]
                .as_str()
                .unwrap_or("OPEN")
                .eq_ignore_ascii_case("OPEN")
            {
                continue;
            }
            let change = payload["change"].as_str().unwrap_or(&record.id);
            if payload["own_check_failed"].as_bool().unwrap_or(false)
                || payload["conflicts_with_trunk"].as_bool().unwrap_or(false)
            {
                let reason = if payload["own_check_failed"].as_bool().unwrap_or(false) {
                    "own_check_failed"
                } else {
                    "conflicts_with_trunk"
                };
                let key = format!("{change}:{reason}");
                let summary = format!("Change {change} blocked ({reason})");
                if let Some(notification) =
                    self.consider_notification(NotifyKind::ChangedBlocker, &key, &summary)?
                {
                    emitted.push(notification);
                }
            } else if payload["needs_decision"].as_bool().unwrap_or(false) {
                let key = format!("{change}:needs_decision");
                let summary = format!("Change {change} needs a decision");
                if let Some(notification) =
                    self.consider_notification(NotifyKind::NewDecision, &key, &summary)?
                {
                    emitted.push(notification);
                }
            }
        }

        Ok(emitted)
    }

    fn consider_notification(
        &mut self,
        kind: NotifyKind,
        key: &str,
        summary: &str,
    ) -> Result<Option<Notification>, String> {
        if let (Some(profile_gate), Some(account)) = (
            self.profile_notifications.as_mut(),
            self.config.account.as_ref(),
        ) {
            return profile_gate
                .consider(account, kind, key, summary)
                .map(|opt| opt.map(|n| n.notification))
                .map_err(|err| err.to_string());
        }
        Ok(self.fallback_gate.consider(kind, key, summary))
    }
}

/// Convert a provider-neutral [`ConnectorRecord`] into a durable [`ObservationInput`].
pub fn record_to_observation(
    provider: &str,
    scope: &ConnectorScope,
    record: &ConnectorRecord,
    now_ms: u64,
) -> ObservationInput {
    let payload = record.to_export_json().to_string();
    let payload_digest = sha256_hex(payload.as_bytes());
    let observed_at_ms = i64::try_from(now_ms).unwrap_or(i64::MAX);
    let occurred_at_ms = record
        .updated_at
        .as_deref()
        .and_then(parse_rfc3339_ms)
        .unwrap_or(observed_at_ms);
    ObservationInput {
        provider: provider.to_owned(),
        instance: scope.host.clone(),
        account: scope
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

/// Project one raw observation from `SqliteStore` into zero or more derived view records.
pub fn project_observation(obs: &Observation) -> Vec<DerivedRecord> {
    let Ok(root) = serde_json::from_str::<Value>(&obs.payload) else {
        return Vec::new();
    };
    let summary = root.get("summary");
    let raw = root.get("raw_provider").unwrap_or(&root);
    let kind = summary
        .and_then(|s| s["kind"].as_str())
        .or_else(|| root["kind"].as_str())
        .unwrap_or("");

    match kind {
        "pull_request" | "change" => project_change(obs, summary, raw),
        "trunk" | "trunk_tip" | "verdict" => project_trunk(obs, summary, raw),
        "check" => project_check(obs, raw),
        "incident" => project_incident(obs, raw),
        "landing" => project_landing(obs, raw),
        _ => Vec::new(),
    }
}

fn project_change(obs: &Observation, summary: Option<&Value>, raw: &Value) -> Vec<DerivedRecord> {
    let number = summary
        .and_then(|s| s["number"].as_u64())
        .or_else(|| raw["number"].as_u64());
    let repository = summary
        .and_then(|s| s["repository"].as_str())
        .or_else(|| raw["repository"]["nameWithOwner"].as_str())
        .or_else(|| raw["repository"].as_str());
    let change_id = match (repository, number) {
        (Some(repo), Some(num)) => format!("{repo}#{num}"),
        (None, Some(num)) => format!("#{num}"),
        _ => summary
            .and_then(|s| s["provider_id"].as_str())
            .or_else(|| raw["change"].as_str())
            .unwrap_or(&obs.native_id)
            .to_owned(),
    };
    let state = summary
        .and_then(|s| s["state"].as_str())
        .or_else(|| raw["state"].as_str())
        .unwrap_or("OPEN");
    let title = summary
        .and_then(|s| s["title"].as_str())
        .or_else(|| raw["title"].as_str());
    let commit = raw["headRefOid"]
        .as_str()
        .or_else(|| raw["commit"].as_str());
    let conflicts_with_trunk = raw["conflicts_with_trunk"].as_bool().unwrap_or(false)
        || raw["mergeable"].as_str() == Some("CONFLICTING");
    let needs_decision = raw["needs_decision"].as_bool().unwrap_or(false)
        || matches!(
            raw["reviewDecision"].as_str(),
            Some("REVIEW_REQUIRED" | "CHANGES_REQUESTED")
        );
    let failing_job = raw["failing_job"].as_str();
    let own_check_failed =
        raw["own_check_failed"].as_bool().unwrap_or(false) || failing_job.is_some();

    let change_payload = json!({
        "change": change_id,
        "number": number,
        "title": title,
        "state": state,
        "repository": repository,
        "commit": commit,
        "own_check_failed": own_check_failed,
        "failing_job": failing_job,
        "failing_summary": raw["failing_summary"].as_str(),
        "repro_command": raw["repro_command"].as_str(),
        "conflicts_with_trunk": conflicts_with_trunk,
        "repairs_open_incident": raw["repairs_open_incident"].as_bool().unwrap_or(false),
        "needs_decision": needs_decision,
        "decision_owner": raw["decision_owner"].as_str(),
        "queued": raw["queued"].as_bool().unwrap_or(false),
        "queue_position": raw["queue_position"].as_u64(),
        "normal_duration_ms": raw["normal_duration_ms"].as_u64(),
        "evidence_age_ms": raw["evidence_age_ms"].as_u64().unwrap_or(0),
        "observed_at_ms": obs.observed_at_ms,
    });

    let mut out = vec![DerivedRecord {
        kind: RecordKind::Change,
        id: change_id.clone(),
        source_seq: obs.seq,
        payload: change_payload.to_string(),
    }];

    // Also project a landing metrics record for merged, open, or closed changes.
    let landing_status = if state.eq_ignore_ascii_case("MERGED") {
        "merged"
    } else if state.eq_ignore_ascii_case("CLOSED") {
        "abandoned"
    } else {
        "open"
    };
    let created_ms = raw["createdAt"]
        .as_str()
        .or_else(|| raw["created_at"].as_str())
        .and_then(parse_rfc3339_ms);
    let end_ms = raw["mergedAt"]
        .as_str()
        .or_else(|| raw["closedAt"].as_str())
        .or_else(|| raw["updatedAt"].as_str())
        .and_then(parse_rfc3339_ms)
        .unwrap_or(obs.observed_at_ms);
    let duration_secs = raw["duration_secs"].as_u64().unwrap_or_else(|| {
        let start = created_ms.unwrap_or(obs.occurred_at_ms);
        u64::try_from(end_ms.saturating_sub(start).max(0)).unwrap_or(0) / 1000
    });
    let landing_payload = json!({
        "change": change_id,
        "status": landing_status,
        "duration_secs": duration_secs,
        "broken_trunk_secs": raw["broken_trunk_secs"].as_u64().unwrap_or(0),
        "queue_secs": raw["queue_secs"].as_u64().unwrap_or(0),
        "ci_secs": raw["ci_secs"].as_u64().unwrap_or(0),
        "repair_secs": raw["repair_secs"].as_u64().unwrap_or(0),
        "review_secs": raw["review_secs"].as_u64().unwrap_or(0),
    });
    out.push(DerivedRecord {
        kind: RecordKind::Landing,
        id: format!("landing:{change_id}"),
        source_seq: obs.seq,
        payload: landing_payload.to_string(),
    });

    out
}

fn project_trunk(obs: &Observation, summary: Option<&Value>, raw: &Value) -> Vec<DerivedRecord> {
    let commit = raw["commit"]
        .as_str()
        .or_else(|| raw["oid"].as_str())
        .or_else(|| summary.and_then(|s| s["provider_id"].as_str()))
        .unwrap_or(&obs.native_id);
    let verdict = raw["verdict"]
        .as_str()
        .or_else(|| raw["health"].as_str())
        .or_else(|| summary.and_then(|s| s["state"].as_str()))
        .unwrap_or("unknown");
    let check_name = raw["check"].as_str().unwrap_or("trunk");
    let host_gate = raw["host_gate"].as_str();

    let mut out = vec![DerivedRecord {
        kind: RecordKind::Verdict,
        id: format!("verdict:{}:{commit}", obs.seq),
        source_seq: obs.seq,
        payload: json!({
            "commit": commit,
            "check": check_name,
            "verdict": verdict,
            "host_gate": host_gate,
            "index": raw["index"].as_i64().unwrap_or(obs.seq),
            "observed_at_ms": obs.observed_at_ms,
        })
        .to_string(),
    }];

    if let Some(checks) = raw["checks"].as_array() {
        for check in checks {
            let Some(name) = check["name"].as_str() else {
                continue;
            };
            let conclusion = check["conclusion"]
                .as_str()
                .or_else(|| check["verdict"].as_str())
                .unwrap_or("other");
            out.push(DerivedRecord {
                kind: RecordKind::Check,
                id: format!("check:{name}"),
                source_seq: obs.seq,
                payload: json!({
                    "name": name,
                    "conclusion": conclusion,
                    "commit": commit,
                    "trusted_reporter": check["trusted_reporter"].as_bool().unwrap_or(true),
                })
                .to_string(),
            });
            if conclusion.eq_ignore_ascii_case("FAILURE") || conclusion.eq_ignore_ascii_case("FAIL")
            {
                out.push(DerivedRecord {
                    kind: RecordKind::Incident,
                    id: format!("incident:{name}"),
                    source_seq: obs.seq,
                    payload: json!({
                        "id": format!("incident:{name}"),
                        "check": name,
                        "commit": commit,
                        "status": "open",
                        "summary": format!("Trunk check {name} failed on {commit}"),
                    })
                    .to_string(),
                });
            }
        }
    } else if verdict.eq_ignore_ascii_case("fail") || verdict.eq_ignore_ascii_case("broken") {
        out.push(DerivedRecord {
            kind: RecordKind::Incident,
            id: format!("incident:{check_name}"),
            source_seq: obs.seq,
            payload: json!({
                "id": format!("incident:{check_name}"),
                "check": check_name,
                "commit": commit,
                "status": "open",
                "summary": raw["summary"]
                    .as_str()
                    .unwrap_or("Trunk check failed"),
            })
            .to_string(),
        });
    }

    out
}

fn project_check(obs: &Observation, raw: &Value) -> Vec<DerivedRecord> {
    let name = raw["name"].as_str().unwrap_or(&obs.native_id);
    vec![DerivedRecord {
        kind: RecordKind::Check,
        id: format!("check:{name}"),
        source_seq: obs.seq,
        payload: raw.to_string(),
    }]
}

fn project_incident(obs: &Observation, raw: &Value) -> Vec<DerivedRecord> {
    let id = raw["id"].as_str().unwrap_or(&obs.native_id);
    vec![DerivedRecord {
        kind: RecordKind::Incident,
        id: id.to_owned(),
        source_seq: obs.seq,
        payload: raw.to_string(),
    }]
}

fn project_landing(obs: &Observation, raw: &Value) -> Vec<DerivedRecord> {
    let id = raw["change"].as_str().unwrap_or(&obs.native_id);
    vec![DerivedRecord {
        kind: RecordKind::Landing,
        id: format!("landing:{id}"),
        source_seq: obs.seq,
        payload: raw.to_string(),
    }]
}

/// Path of the persisted [`ServiceCheckpoint`] sidecar for a database file.
pub fn checkpoint_path(db: &Path) -> PathBuf {
    let file_name = db
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("supremal.db");
    db.with_file_name(format!("{file_name}.checkpoint.json"))
}

pub fn load_checkpoint(db: &Path) -> Option<ServiceCheckpoint> {
    let raw = fs::read_to_string(checkpoint_path(db)).ok()?;
    let value: Value = serde_json::from_str(&raw).ok()?;
    let last_poll_ms = value["last_poll_ms"].as_u64()?;
    let last_observation_seq = value["last_observation_seq"].as_i64()?;
    Some(ServiceCheckpoint::new(last_poll_ms, last_observation_seq))
}

pub fn save_checkpoint(db: &Path, checkpoint: &ServiceCheckpoint) -> Result<(), String> {
    let path = checkpoint_path(db);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    let tmp = path.with_extension("json.tmp");
    let body = json!({
        "last_poll_ms": checkpoint.last_poll_ms,
        "last_observation_seq": checkpoint.last_observation_seq,
    })
    .to_string();
    fs::write(&tmp, body).map_err(|err| err.to_string())?;
    fs::rename(&tmp, &path).map_err(|err| err.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_connect::{
        ActionResult, CapabilityReport, ChangedPage, Connector, ConnectorAction, ConnectorIdentity,
        RecordRef,
    };

    struct MockConnector {
        pages: Vec<ChangedPage>,
    }

    impl Connector for MockConnector {
        fn id(&self) -> &str {
            "github"
        }

        fn identify(
            &mut self,
            _scope: &ConnectorScope,
            now_ms: i64,
        ) -> FetchOutcome<ConnectorIdentity> {
            FetchOutcome::Complete {
                value: ConnectorIdentity {
                    provider_id: "42".to_owned(),
                    name: Some("octocat".to_owned()),
                    raw_provider: json!({"id": "42"}),
                },
                fetched_at_ms: now_ms,
            }
        }

        fn list_changed(
            &mut self,
            _scope: &ConnectorScope,
            request: &ListChangedRequest,
            now_ms: i64,
        ) -> FetchOutcome<ChangedPage> {
            let idx = request
                .cursor
                .as_deref()
                .and_then(|c| c.parse::<usize>().ok())
                .unwrap_or(0);
            let page = self.pages.get(idx).cloned().unwrap_or(ChangedPage {
                records: Vec::new(),
                complete: true,
                next_cursor: None,
            });
            FetchOutcome::Complete {
                value: page,
                fetched_at_ms: now_ms,
            }
        }

        fn read_one(
            &mut self,
            _scope: &ConnectorScope,
            _target: &RecordRef,
            now_ms: i64,
        ) -> FetchOutcome<ConnectorRecord> {
            FetchOutcome::Empty {
                fetched_at_ms: now_ms,
            }
        }

        fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport {
            CapabilityReport {
                scope: scope.clone(),
                entries: Vec::new(),
            }
        }

        fn act(&mut self, _scope: &ConnectorScope, _action: &ConnectorAction) -> ActionResult {
            ActionResult::Unconfirmed {
                reason: "read-only test".to_owned(),
            }
        }
    }

    #[test]
    fn sync_worker_populates_store_updates_checkpoint_and_deduplicates_alerts() {
        let root = std::env::temp_dir().join(format!("sup-sync-worker-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let profile = Profile::new(&root, "work").unwrap();
        let account = AccountId::new("github", "github.com", "42").unwrap();
        let mut store = SqliteStore::open(profile.database()).unwrap();
        store.activate_account(&account).unwrap();
        drop(store);

        let page = ChangedPage {
            records: vec![
                ConnectorRecord {
                    provider_id: "commit-good".to_owned(),
                    kind: "trunk".to_owned(),
                    number: None,
                    title: None,
                    state: Some("pass".to_owned()),
                    url: None,
                    updated_at: Some("2027-01-01T00:00:00Z".to_owned()),
                    repository: Some("org/repo".to_owned()),
                    renamed_from: None,
                    transferred_from: None,
                    raw_provider: json!({
                        "commit": "aaa111",
                        "check": "ci",
                        "verdict": "pass",
                        "index": 1
                    }),
                },
                ConnectorRecord {
                    provider_id: "commit-bad".to_owned(),
                    kind: "trunk".to_owned(),
                    number: None,
                    title: None,
                    state: Some("fail".to_owned()),
                    url: None,
                    updated_at: Some("2027-01-01T00:05:00Z".to_owned()),
                    repository: Some("org/repo".to_owned()),
                    renamed_from: None,
                    transferred_from: None,
                    raw_provider: json!({
                        "commit": "bbb222",
                        "check": "ci",
                        "verdict": "fail",
                        "index": 2,
                        "checks": [{"name": "ci", "conclusion": "FAILURE"}]
                    }),
                },
                ConnectorRecord {
                    provider_id: "PR_101".to_owned(),
                    kind: "pull_request".to_owned(),
                    number: Some(101),
                    title: Some("Fix parser".to_owned()),
                    state: Some("OPEN".to_owned()),
                    url: Some("https://github.com/org/repo/pull/101".to_owned()),
                    updated_at: Some("2027-01-01T00:10:00Z".to_owned()),
                    repository: Some("org/repo".to_owned()),
                    renamed_from: None,
                    transferred_from: None,
                    raw_provider: json!({
                        "headRefOid": "ccc333",
                        "own_check_failed": true,
                        "failing_job": "unit-tests",
                        "duration_secs": 1200,
                        "ci_secs": 600
                    }),
                },
                ConnectorRecord {
                    provider_id: "PR_100".to_owned(),
                    kind: "pull_request".to_owned(),
                    number: Some(100),
                    title: Some("Merged change".to_owned()),
                    state: Some("MERGED".to_owned()),
                    url: Some("https://github.com/org/repo/pull/100".to_owned()),
                    updated_at: Some("2027-01-01T00:02:00Z".to_owned()),
                    repository: Some("org/repo".to_owned()),
                    renamed_from: None,
                    transferred_from: None,
                    raw_provider: json!({
                        "headRefOid": "ddd444",
                        "duration_secs": 1800,
                        "broken_trunk_secs": 900,
                        "queue_secs": 300
                    }),
                },
            ],
            complete: true,
            next_cursor: None,
        };

        let mut registry = ConnectorRegistry::default();
        registry
            .register(MockConnector { pages: vec![page] })
            .unwrap();
        let config = SyncConfig {
            db: profile.database(),
            scope: ConnectorScope {
                host: "github.com".to_owned(),
                account: Some("42".to_owned()),
                repository: Some("org/repo".to_owned()),
            },
            poll_interval_ms: DEFAULT_POLL_INTERVAL_MS,
            profile: Some(profile.clone()),
            account: Some(account),
        };
        let mut worker = SyncWorker::with_registry(registry, "github", config);

        let first = worker.poll_once(100_000).unwrap();
        assert_eq!(first.appended_observations, 4);
        assert!(first.last_observation_seq >= 4);
        assert_eq!(first.notifications.len(), 2); // 1 NewIncident + 1 ChangedBlocker
        assert_eq!(
            load_checkpoint(&profile.database()).unwrap().last_poll_ms,
            100_000
        );

        // Second poll with identical records appends 0 and emits 0 duplicate notifications.
        let second = worker.poll_once(130_000).unwrap();
        assert_eq!(second.appended_observations, 0);
        assert!(second.notifications.is_empty());
        assert!(!second.plan.needs_catch_up);

        // Views reflect live store state.
        let trunk = crate::views::trunk_at(Some(&profile.database()));
        assert_eq!(trunk["data"]["health"], "broken");

        let next = crate::views::next_at(Some(&profile.database()), None);
        assert_eq!(next["data"]["total"], 1);
        assert_eq!(next["data"]["items"][0]["change"], "org/repo#101");
        assert_eq!(next["data"]["items"][0]["step"], "repair");

        let why = crate::views::why_at(Some(&profile.database()), "101");
        assert_eq!(why["data"]["reason_code"], "own_check_failed");

        let incidents = crate::views::incidents_at(Some(&profile.database()));
        assert_eq!(
            incidents["data"]["open_incidents"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            incidents["data"]["open_incidents"][0]["culprit_commit"],
            "bbb222"
        );

        let report = crate::views::landing_report_at(Some(&profile.database()));
        assert_eq!(report["data"]["merged"]["count"], 1);
        assert_eq!(report["data"]["merged"]["median_minutes"], 30.0);
        assert_eq!(report["data"]["open"]["count"], 1);
        assert_eq!(report["data"]["largest_cause"], "broken_trunk");

        fs::remove_dir_all(root).unwrap();
    }
}
