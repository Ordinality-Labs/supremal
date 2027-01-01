//! Supervised background ingestion worker for `sup serve`.
//!
//! Polls configured `forge-connect` connectors on an adaptive interval,
//! respects provider rate budgets, writes deduplicated observations via
//! `SqliteStore::append_observation`, materializes derived views via
//! `SqliteStore::rebuild_views`, and persists `ServiceCheckpoint`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use forge_connect::model::{
    DEFAULT_HOURLY_BUDGET, FetchOutcome, OPEN_CHANGES_POLL_INTERVAL_MS, RateBudget,
    RateBudgetState, RequestPriority, TRUNK_POLL_INTERVAL_MS,
};
use forge_connect::{GhCliAccountConfig, GhCliConfigTransport, GitHubConnector};
use forge_core::packet::redact_secrets;
use forge_store::profile::Profile;
use forge_store::{
    ObservationInput, RateBudgetRecord, ServiceCheckpointRecord, SqliteStore, StoreError,
};

use crate::claims;
use crate::materialize::{materialize_views, proposal_observation, trunk_tip_observation};
use crate::service::{CatchUpPlan, ServiceCheckpoint};

const STOP_CHECK_STEP: Duration = Duration::from_millis(50);
const WRITER_LOCK_RETRY_BUDGET: Duration = Duration::from_secs(2);
const WRITER_LOCK_BACKOFF: Duration = Duration::from_millis(20);
const IDLE_POLL_INTERVAL_MS: u64 = TRUNK_POLL_INTERVAL_MS;

/// Health classification of an ingestion poll cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestionStatus {
    Idle,
    Healthy,
    Partial(String),
    RateLimited(String),
    Offline(String),
}

impl IngestionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Healthy => "healthy",
            Self::Partial(_) => "partial",
            Self::RateLimited(_) => "rate_limited",
            Self::Offline(_) => "offline",
        }
    }

    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Idle | Self::Healthy => None,
            Self::Partial(msg) | Self::RateLimited(msg) | Self::Offline(msg) => Some(msg.as_str()),
        }
    }
}

/// Output produced by one poll cycle of an [`IngestionSource`].
#[derive(Debug, Clone)]
pub struct PollBatch {
    pub observations: Vec<ObservationInput>,
    pub rate_budgets: Vec<RateBudgetRecord>,
    pub endpoints_contacted: Vec<String>,
    pub status: IngestionStatus,
    pub next_poll_ms: u64,
}

impl PollBatch {
    pub fn idle(next_poll_ms: u64) -> Self {
        Self {
            observations: Vec::new(),
            rate_budgets: Vec::new(),
            endpoints_contacted: Vec::new(),
            status: IngestionStatus::Idle,
            next_poll_ms,
        }
    }
}

/// Source of live repository observations polled by the `sup serve` worker.
pub trait IngestionSource: Send + 'static {
    fn poll(&mut self, plan: &CatchUpPlan, now_ms: i64) -> PollBatch;
}

/// Outcome of executing a single ingestion cycle against SQLite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycleSummary {
    pub appended: usize,
    pub deduplicated: usize,
    pub highest_seq: i64,
    pub status: IngestionStatus,
    pub next_poll_ms: u64,
    pub catch_up_triggered: bool,
}

/// Production ingestion source that discovers active repository bindings from
/// the local SQLite store and polls configured `forge-connect` connectors.
pub struct LiveConnectorSource {
    db: PathBuf,
    last_open_changes_poll_ms: Option<i64>,
}

impl LiveConnectorSource {
    pub fn new(db: PathBuf) -> Self {
        Self {
            db,
            last_open_changes_poll_ms: None,
        }
    }
}

impl IngestionSource for LiveConnectorSource {
    fn poll(&mut self, plan: &CatchUpPlan, now_ms: i64) -> PollBatch {
        let Ok(store) = SqliteStore::open_readonly(&self.db) else {
            return PollBatch::idle(IDLE_POLL_INTERVAL_MS);
        };
        let Ok(bindings) = store.list_bound_repositories() else {
            return PollBatch::idle(IDLE_POLL_INTERVAL_MS);
        };
        if bindings.is_empty() {
            return PollBatch::idle(IDLE_POLL_INTERVAL_MS);
        }

        let Some(profile) = Profile::from_database(&self.db) else {
            return PollBatch::idle(IDLE_POLL_INTERVAL_MS);
        };

        let should_poll_changes = plan.needs_catch_up
            || self.last_open_changes_poll_ms.is_none_or(|last| {
                now_ms.saturating_sub(last) >= OPEN_CHANGES_POLL_INTERVAL_MS as i64
            });

        let mut observations = Vec::new();
        let mut rate_budgets = Vec::new();
        let mut endpoints = BTreeSet::new();
        let mut next_poll_ms = TRUNK_POLL_INTERVAL_MS;
        let mut status = IngestionStatus::Healthy;

        for binding in bindings {
            if binding.provider != "github" {
                continue;
            }
            let Some((owner, repo_name)) = binding.repository.split_once('/') else {
                continue;
            };
            let account_str = binding.account.to_string();
            let config_dir = profile.gh_config(&binding.account);
            if !config_dir.exists() {
                status = IngestionStatus::Partial(format!(
                    "missing gh config directory for {}",
                    binding.repository
                ));
                continue;
            }

            let endpoint = github_graphql_endpoint(&binding.instance);
            endpoints.insert(endpoint);

            let budget = load_rate_budget_for(
                &store,
                &binding.provider,
                &binding.instance,
                &account_str,
                now_ms,
            );
            let transport =
                GhCliConfigTransport::new(GhCliAccountConfig::new(&binding.instance, config_dir));
            let mut connector = GitHubConnector::new(transport, budget);

            match connector.fetch_trunk_tip_with_priority(
                owner,
                repo_name,
                "main",
                RequestPriority::Background,
                now_ms,
            ) {
                FetchOutcome::Complete {
                    value: tip,
                    fetched_at_ms,
                }
                | FetchOutcome::Partial {
                    value: tip,
                    fetched_at_ms,
                    ..
                } => {
                    observations.push(trunk_tip_observation(
                        &binding.provider,
                        &binding.instance,
                        &account_str,
                        &binding.repository,
                        &tip,
                        fetched_at_ms,
                    ));
                }
                FetchOutcome::RateLimited { message, .. } => {
                    status = IngestionStatus::RateLimited(redact_secrets(&message));
                }
                FetchOutcome::Denied { message, .. } => {
                    status = IngestionStatus::Offline(redact_secrets(&message));
                }
                FetchOutcome::Deleted { message, .. } => {
                    status = IngestionStatus::Partial(redact_secrets(&message));
                }
                FetchOutcome::Empty { .. } | FetchOutcome::Stale { .. } => {}
            }

            if should_poll_changes {
                match connector.fetch_open_changes_with_priority(
                    owner,
                    repo_name,
                    RequestPriority::Background,
                    now_ms,
                ) {
                    FetchOutcome::Complete {
                        value: proposals,
                        fetched_at_ms,
                    }
                    | FetchOutcome::Partial {
                        value: proposals,
                        fetched_at_ms,
                        ..
                    } => {
                        for proposal in &proposals {
                            observations.push(proposal_observation(
                                &binding.provider,
                                &binding.instance,
                                &account_str,
                                &binding.repository,
                                proposal,
                                fetched_at_ms,
                            ));
                        }
                    }
                    FetchOutcome::RateLimited { message, .. } => {
                        status = IngestionStatus::RateLimited(redact_secrets(&message));
                    }
                    FetchOutcome::Denied { message, .. } => {
                        status = IngestionStatus::Offline(redact_secrets(&message));
                    }
                    FetchOutcome::Deleted { message, .. } => {
                        status = IngestionStatus::Partial(redact_secrets(&message));
                    }
                    FetchOutcome::Empty { .. } | FetchOutcome::Stale { .. } => {}
                }
            }

            let budget_poll = connector.budget.next_trunk_poll_ms();
            next_poll_ms = next_poll_ms.max(budget_poll);
            rate_budgets.push(budget_to_record(
                &binding.provider,
                &binding.instance,
                &account_str,
                &connector.budget,
                now_ms,
            ));
        }

        if should_poll_changes {
            self.last_open_changes_poll_ms = Some(now_ms);
        }

        PollBatch {
            observations,
            rate_budgets,
            endpoints_contacted: endpoints.into_iter().collect(),
            status,
            next_poll_ms,
        }
    }
}

fn github_graphql_endpoint(instance: &str) -> String {
    if instance.eq_ignore_ascii_case("github.com") {
        "https://api.github.com/graphql".to_owned()
    } else {
        format!("https://{instance}/api/graphql")
    }
}

fn load_rate_budget_for(
    store: &SqliteStore,
    provider: &str,
    instance: &str,
    account: &str,
    now_ms: i64,
) -> RateBudget {
    if let Ok(Some(record)) = store.load_rate_budget(provider, instance, account) {
        return RateBudget::from_state(RateBudgetState {
            hourly_limit: record.hourly_limit,
            window_start_ms: record.window_start_ms,
            spent: record.spent,
            last_remaining: record.last_remaining,
            remote_limit: record.remote_limit,
            reset_at_ms: record.reset_at_ms,
            reset_at_raw: record.reset_at_raw,
        });
    }
    RateBudget::new(DEFAULT_HOURLY_BUDGET, now_ms)
}

fn budget_to_record(
    provider: &str,
    instance: &str,
    account: &str,
    budget: &RateBudget,
    now_ms: i64,
) -> RateBudgetRecord {
    let state = budget.to_state();
    RateBudgetRecord {
        provider: provider.to_owned(),
        instance: instance.to_owned(),
        account: account.to_owned(),
        hourly_limit: state.hourly_limit,
        window_start_ms: state.window_start_ms,
        spent: state.spent,
        last_remaining: state.last_remaining,
        remote_limit: state.remote_limit,
        reset_at_ms: state.reset_at_ms,
        reset_at_raw: state.reset_at_raw,
        updated_at_ms: now_ms,
    }
}

/// Run one ingestion, materialization, and checkpoint persistence cycle.
pub fn run_ingestion_cycle(
    db: &Path,
    source: &mut dyn IngestionSource,
    checkpoint: &mut ServiceCheckpoint,
    poll_interval_ms: u64,
    now_ms: i64,
) -> Result<CycleSummary, StoreError> {
    let now_u64 = now_ms.max(0).cast_unsigned();
    let plan = checkpoint.plan_catch_up(now_u64, poll_interval_ms);
    let batch = source.poll(&plan, now_ms);

    let mut appended = 0usize;
    let mut deduplicated = 0usize;
    let mut highest_seq = checkpoint.last_observation_seq;

    let has_work = !batch.observations.is_empty()
        || !batch.rate_budgets.is_empty()
        || !batch.endpoints_contacted.is_empty()
        || !matches!(batch.status, IngestionStatus::Idle);

    if has_work {
        let mut store = open_writer_with_retry(db)?;
        for obs in &batch.observations {
            match store.append_observation(obs)? {
                Some(seq) => {
                    appended += 1;
                    highest_seq = highest_seq.max(seq);
                }
                None => {
                    deduplicated += 1;
                }
            }
        }
        for budget in &batch.rate_budgets {
            store.upsert_rate_budget(budget)?;
        }

        let needs_rebuild = appended > 0
            || store
                .view_meta()?
                .is_none_or(|meta| meta.last_observation_seq < highest_seq);
        if needs_rebuild && store.observation_count()? > 0 {
            let meta = materialize_views(&mut store)?;
            highest_seq = highest_seq.max(meta.last_observation_seq);
        }

        checkpoint.advance(now_u64, highest_seq);

        let mut merged_endpoints: BTreeSet<String> = store
            .load_service_checkpoint()?
            .map(|cp| cp.endpoints_contacted.into_iter().collect())
            .unwrap_or_default();
        for endpoint in batch.endpoints_contacted {
            merged_endpoints.insert(redact_secrets(&endpoint));
        }

        let record = ServiceCheckpointRecord {
            last_poll_ms: i64::try_from(checkpoint.last_poll_ms).unwrap_or(i64::MAX),
            last_observation_seq: checkpoint.last_observation_seq,
            status: batch.status.as_str().to_owned(),
            last_error: batch.status.detail().map(redact_secrets),
            endpoints_contacted: merged_endpoints.into_iter().collect(),
            updated_at_ms: now_ms,
        };
        store.save_service_checkpoint(&record)?;
    }

    Ok(CycleSummary {
        appended,
        deduplicated,
        highest_seq,
        status: batch.status,
        next_poll_ms: batch.next_poll_ms.max(50),
        catch_up_triggered: plan.needs_catch_up,
    })
}

fn open_writer_with_retry(db: &Path) -> Result<SqliteStore, StoreError> {
    let started = Instant::now();
    loop {
        match SqliteStore::open(db) {
            Ok(store) => return Ok(store),
            Err(StoreError::WriterLocked { .. })
                if started.elapsed() < WRITER_LOCK_RETRY_BUDGET =>
            {
                thread::park_timeout(WRITER_LOCK_BACKOFF);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Spawn the supervised background ingestion thread for `sup serve`.
pub fn spawn_ingestion_worker(
    db: PathBuf,
    stop: Arc<AtomicBool>,
    mut source: Box<dyn IngestionSource>,
    default_poll_interval_ms: u64,
) -> std::io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("sup-ingest".into())
        .spawn(move || {
            let mut checkpoint = load_initial_checkpoint(&db);
            let mut current_interval_ms = default_poll_interval_ms.max(50);

            while !stop.load(Ordering::Relaxed) {
                let now_ms = claims::now_ms();
                if let Ok(summary) = run_ingestion_cycle(
                    &db,
                    source.as_mut(),
                    &mut checkpoint,
                    current_interval_ms,
                    now_ms,
                ) {
                    current_interval_ms = summary.next_poll_ms;
                }

                let wait = Duration::from_millis(current_interval_ms);
                let started = Instant::now();
                while !stop.load(Ordering::Relaxed) && started.elapsed() < wait {
                    let remaining = wait.saturating_sub(started.elapsed());
                    thread::park_timeout(remaining.min(STOP_CHECK_STEP));
                }
            }
        })
}

fn load_initial_checkpoint(db: &Path) -> ServiceCheckpoint {
    let Ok(store) = SqliteStore::open_readonly(db) else {
        return ServiceCheckpoint::new(0, 0);
    };
    match store.load_service_checkpoint() {
        Ok(Some(record)) => ServiceCheckpoint::new(
            record.last_poll_ms.max(0).cast_unsigned(),
            record.last_observation_seq,
        ),
        _ => ServiceCheckpoint::new(0, 0),
    }
}
