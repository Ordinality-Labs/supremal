//! Background GitHub host sync worker for `sup serve`.
//!
//! Runs on a dedicated `std::thread` when the profile database has an active
//! GitHub account and at least one bound repository. Coordinates trunk tip and
//! open pull request polling using persisted [`ServiceCheckpoint`], per-account
//! [`RateBudget`], and per-repository `updatedAt` watermarks.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use forge_connect::{
    FetchOutcome, GhCliTransport, GitHubConnector, GraphQlTransport, OPEN_CHANGES_POLL_INTERVAL_MS,
    ProposalRecord, RateBudget, RateBudgetKey, RequestPriority, TRUNK_POLL_INTERVAL_MS,
    TransportError, TrunkTip, parse_rfc3339_ms,
};
use forge_core::account::AccountId;
use forge_store::profile::Profile;
use forge_store::{ObservationInput, ServiceCheckpointRecord, SqliteStore, StoreError, sha256_hex};
use serde_json::json;

use crate::claims;
use crate::service::ServiceCheckpoint;

const WRITER_LOCK_RETRY_BUDGET: Duration = Duration::from_secs(2);
const WRITER_LOCK_RETRY_STEP: Duration = Duration::from_millis(20);
const MIN_WAIT_MS: u64 = 100;

/// Summary of one host sync worker tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncStepSummary {
    pub catch_up_triggered: bool,
    pub gap_ms: u64,
    pub trunk_polls: usize,
    pub open_changes_polls: usize,
    pub observations_appended: usize,
    pub next_wait_ms: u64,
}

/// Synchronous background host sync coordinator.
pub struct HostSyncWorker<T: GraphQlTransport, F> {
    db: PathBuf,
    default_branch: String,
    checkpoint: ServiceCheckpoint,
    last_trunk_poll_ms: BTreeMap<(AccountId, String), i64>,
    last_changes_poll_ms: BTreeMap<(AccountId, String), i64>,
    connectors: BTreeMap<AccountId, GitHubConnector<T>>,
    transport_factory: F,
}

impl<T, F> HostSyncWorker<T, F>
where
    T: GraphQlTransport,
    F: FnMut(&AccountId) -> Result<T, TransportError>,
{
    pub fn new(db: PathBuf, transport_factory: F) -> Result<Self, StoreError> {
        let checkpoint = SqliteStore::open_readonly(&db)
            .ok()
            .and_then(|store| store.load_service_checkpoint().ok().flatten())
            .map_or_else(
                || ServiceCheckpoint::new(0, 0),
                |record| ServiceCheckpoint::new(record.last_poll_ms, record.last_observation_seq),
            );
        Ok(Self {
            db,
            default_branch: "main".to_owned(),
            checkpoint,
            last_trunk_poll_ms: BTreeMap::new(),
            last_changes_poll_ms: BTreeMap::new(),
            connectors: BTreeMap::new(),
            transport_factory,
        })
    }

    pub fn with_default_branch(mut self, branch: impl Into<String>) -> Self {
        self.default_branch = branch.into();
        self
    }

    pub fn checkpoint(&self) -> &ServiceCheckpoint {
        &self.checkpoint
    }

    /// Execute one poll/catch-up cycle at timestamp `now_ms`.
    pub fn tick(&mut self, now_ms: i64, stop: &AtomicBool) -> Result<SyncStepSummary, StoreError> {
        if stop.load(Ordering::Acquire) {
            return Ok(SyncStepSummary {
                catch_up_triggered: false,
                gap_ms: 0,
                trunk_polls: 0,
                open_changes_polls: 0,
                observations_appended: 0,
                next_wait_ms: 0,
            });
        }

        let now_u64 = u64::try_from(now_ms).unwrap_or(0);
        let plan = self
            .checkpoint
            .plan_catch_up(now_u64, TRUNK_POLL_INTERVAL_MS);

        let active_repos = {
            let store = SqliteStore::open_readonly(&self.db)?;
            store.list_active_bound_repositories("github")?
        };

        // Immediately drop connectors for accounts that are no longer active.
        self.connectors.retain(|account, _| {
            active_repos
                .iter()
                .any(|(active_account, _)| active_account == account)
        });

        if active_repos.is_empty() {
            self.checkpoint
                .advance(now_u64, self.checkpoint.last_observation_seq);
            let record = ServiceCheckpointRecord {
                last_poll_ms: self.checkpoint.last_poll_ms,
                last_observation_seq: self.checkpoint.last_observation_seq,
            };
            let _ = with_writer_store(&self.db, |store| store.save_service_checkpoint(&record));
            return Ok(SyncStepSummary {
                catch_up_triggered: plan.needs_catch_up,
                gap_ms: plan.gap_ms,
                trunk_polls: 0,
                open_changes_polls: 0,
                observations_appended: 0,
                next_wait_ms: TRUNK_POLL_INTERVAL_MS,
            });
        }

        let mut trunk_polls = 0_usize;
        let mut open_changes_polls = 0_usize;
        let mut observations_appended = 0_usize;
        let mut latest_seq = self.checkpoint.last_observation_seq;
        let mut min_next_wait_ms = OPEN_CHANGES_POLL_INTERVAL_MS;

        for (account, repo) in &active_repos {
            if stop.load(Ordering::Acquire) {
                break;
            }
            let Some((owner, name)) = repo.split_once('/') else {
                continue;
            };

            // Verify account is still active before polling.
            let still_active = SqliteStore::open_readonly(&self.db)
                .and_then(|store| store.is_account_active(account))
                .unwrap_or(false);
            if !still_active {
                self.connectors.remove(account);
                continue;
            }

            let budget_key = RateBudgetKey::for_account(account);
            if !self.connectors.contains_key(account) {
                let budget = SqliteStore::open_readonly(&self.db)
                    .ok()
                    .and_then(|store| RateBudget::load_or_default(&store, &budget_key, now_ms).ok())
                    .unwrap_or_else(|| RateBudget::default_at(now_ms));
                let Ok(transport) = (self.transport_factory)(account) else {
                    continue;
                };
                self.connectors
                    .insert(account.clone(), GitHubConnector::new(transport, budget));
            }
            let Some(connector) = self.connectors.get_mut(account) else {
                continue;
            };

            let pair_key = (account.clone(), repo.clone());
            let trunk_interval_ms = connector.budget.next_trunk_poll_ms();
            let changes_interval_ms = connector.budget.next_open_changes_poll_ms();

            let trunk_due = plan.needs_catch_up
                || self.last_trunk_poll_ms.get(&pair_key).is_none_or(|&last| {
                    now_ms.saturating_sub(last)
                        >= i64::try_from(trunk_interval_ms).unwrap_or(i64::MAX)
                });
            let changes_due = plan.needs_catch_up
                || self
                    .last_changes_poll_ms
                    .get(&pair_key)
                    .is_none_or(|&last| {
                        now_ms.saturating_sub(last)
                            >= i64::try_from(changes_interval_ms).unwrap_or(i64::MAX)
                    });

            if trunk_due && !stop.load(Ordering::Acquire) {
                let outcome = connector.fetch_trunk_tip(owner, name, &self.default_branch, now_ms);
                trunk_polls += 1;
                self.last_trunk_poll_ms.insert(pair_key.clone(), now_ms);
                match outcome {
                    FetchOutcome::Complete {
                        value: tip,
                        fetched_at_ms,
                    } => {
                        if let Some(seq) = persist_trunk_observation(
                            &self.db,
                            account,
                            repo,
                            &tip,
                            fetched_at_ms,
                            false,
                        )? {
                            observations_appended += 1;
                            latest_seq = latest_seq.max(seq);
                        }
                    }
                    FetchOutcome::Partial {
                        value: tip,
                        fetched_at_ms,
                        ..
                    } => {
                        if let Some(seq) = persist_trunk_observation(
                            &self.db,
                            account,
                            repo,
                            &tip,
                            fetched_at_ms,
                            true,
                        )? {
                            observations_appended += 1;
                            latest_seq = latest_seq.max(seq);
                        }
                    }
                    FetchOutcome::Empty { .. }
                    | FetchOutcome::Denied { .. }
                    | FetchOutcome::Deleted { .. }
                    | FetchOutcome::RateLimited { .. }
                    | FetchOutcome::Stale { .. } => {}
                }
            }

            if changes_due && !stop.load(Ordering::Acquire) {
                let watermark = SqliteStore::open_readonly(&self.db).ok().and_then(|store| {
                    store
                        .load_repo_watermark(
                            account.provider(),
                            account.instance(),
                            account.user_id(),
                            repo,
                        )
                        .ok()
                        .flatten()
                });
                let outcome = connector.fetch_open_changes_since(
                    owner,
                    name,
                    watermark.as_deref(),
                    RequestPriority::Background,
                    now_ms,
                );
                open_changes_polls += 1;
                self.last_changes_poll_ms.insert(pair_key.clone(), now_ms);
                match outcome {
                    FetchOutcome::Complete {
                        value: prs,
                        fetched_at_ms,
                    } => {
                        let mut newest_updated_at: Option<(i64, String)> = None;
                        for pr in &prs {
                            if let Some(seq) = persist_proposal_observation(
                                &self.db,
                                account,
                                repo,
                                pr,
                                fetched_at_ms,
                                false,
                            )? {
                                observations_appended += 1;
                                latest_seq = latest_seq.max(seq);
                            }
                            if let Some(ts) = parse_rfc3339_ms(&pr.updated_at)
                                && newest_updated_at
                                    .as_ref()
                                    .is_none_or(|(best, _)| ts > *best)
                            {
                                newest_updated_at = Some((ts, pr.updated_at.clone()));
                            }
                        }
                        if let Some((_, new_watermark)) = newest_updated_at {
                            with_writer_store(&self.db, |store| {
                                store.upsert_repo_watermark(
                                    account.provider(),
                                    account.instance(),
                                    account.user_id(),
                                    repo,
                                    &new_watermark,
                                    fetched_at_ms,
                                )
                            })?;
                        }
                    }
                    FetchOutcome::Partial {
                        value: prs,
                        fetched_at_ms,
                        ..
                    } => {
                        for pr in &prs {
                            if let Some(seq) = persist_proposal_observation(
                                &self.db,
                                account,
                                repo,
                                pr,
                                fetched_at_ms,
                                true,
                            )? {
                                observations_appended += 1;
                                latest_seq = latest_seq.max(seq);
                            }
                        }
                    }
                    FetchOutcome::Empty { .. }
                    | FetchOutcome::Denied { .. }
                    | FetchOutcome::Deleted { .. }
                    | FetchOutcome::RateLimited { .. }
                    | FetchOutcome::Stale { .. } => {}
                }
            }

            // Persist per-account rate budget after polling so restarts preserve spend and backoff.
            let budget_snapshot = connector.budget.clone();
            with_writer_store(&self.db, |store| {
                budget_snapshot.persist(store, &budget_key, now_ms)
            })?;

            let next_trunk = connector.budget.next_trunk_poll_ms();
            let next_changes = connector.budget.next_open_changes_poll_ms();
            let remaining_trunk = remaining_until_due(
                self.last_trunk_poll_ms.get(&pair_key).copied(),
                now_ms,
                next_trunk,
            );
            let remaining_changes = remaining_until_due(
                self.last_changes_poll_ms.get(&pair_key).copied(),
                now_ms,
                next_changes,
            );
            min_next_wait_ms = min_next_wait_ms
                .min(remaining_trunk)
                .min(remaining_changes)
                .max(MIN_WAIT_MS);
        }

        self.checkpoint.advance(now_u64, latest_seq);
        let checkpoint_record = ServiceCheckpointRecord {
            last_poll_ms: self.checkpoint.last_poll_ms,
            last_observation_seq: self.checkpoint.last_observation_seq,
        };
        with_writer_store(&self.db, |store| {
            store.save_service_checkpoint(&checkpoint_record)
        })?;

        Ok(SyncStepSummary {
            catch_up_triggered: plan.needs_catch_up,
            gap_ms: plan.gap_ms,
            trunk_polls,
            open_changes_polls,
            observations_appended,
            next_wait_ms: min_next_wait_ms,
        })
    }
}

/// Spawn the background GitHub host sync worker thread if `db` is a profile database
/// with at least one active GitHub account and bound repository.
pub(crate) fn spawn_host_sync_if_configured(
    db: &Path,
    stop: Arc<AtomicBool>,
    sync_active: Arc<AtomicBool>,
) -> io::Result<Option<JoinHandle<()>>> {
    let Some(profile) = Profile::from_database(db) else {
        return Ok(None);
    };
    let active_repos = SqliteStore::open_readonly(db)
        .and_then(|store| store.list_active_bound_repositories("github"))
        .map_err(io::Error::other)?;
    if active_repos.is_empty() {
        return Ok(None);
    }

    let db = db.to_owned();
    let handle = thread::Builder::new()
        .name("sup-host-sync".into())
        .spawn(move || {
            let Ok(mut worker) = HostSyncWorker::new(db, move |account| {
                Ok(GhCliTransport::new(profile.clone(), account.clone())?
                    .with_active_flag(Arc::clone(&sync_active)))
            }) else {
                return;
            };
            while !stop.load(Ordering::Acquire) {
                let wait_ms = match worker.tick(claims::now_ms(), &stop) {
                    Ok(summary) => summary.next_wait_ms.max(MIN_WAIT_MS),
                    Err(_) => TRUNK_POLL_INTERVAL_MS,
                };
                if stop.load(Ordering::Acquire) {
                    break;
                }
                thread::park_timeout(Duration::from_millis(wait_ms));
            }
        })?;
    Ok(Some(handle))
}

fn remaining_until_due(last_ms: Option<i64>, now_ms: i64, interval_ms: u64) -> u64 {
    let Some(last) = last_ms else {
        return MIN_WAIT_MS;
    };
    let elapsed = u64::try_from(now_ms.saturating_sub(last)).unwrap_or(0);
    interval_ms.saturating_sub(elapsed).max(MIN_WAIT_MS)
}

fn with_writer_store<T>(
    db: &Path,
    mut op: impl FnMut(&mut SqliteStore) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    let started = Instant::now();
    loop {
        match SqliteStore::open(db) {
            Ok(mut store) => return op(&mut store),
            Err(StoreError::WriterLocked { .. })
                if started.elapsed() < WRITER_LOCK_RETRY_BUDGET =>
            {
                thread::park_timeout(WRITER_LOCK_RETRY_STEP);
            }
            Err(err) => return Err(err),
        }
    }
}

fn persist_trunk_observation(
    db: &Path,
    account: &AccountId,
    repo: &str,
    tip: &TrunkTip,
    fetched_at_ms: i64,
    partial: bool,
) -> Result<Option<i64>, StoreError> {
    let checks: Vec<_> = tip
        .checks
        .iter()
        .map(|check| {
            json!({
                "name": check.name,
                "title": check.title,
                "status": check.status,
                "conclusion": check.conclusion,
                "started_at": check.started_at,
                "completed_at": check.completed_at,
            })
        })
        .collect();
    let payload = json!({
        "kind": "trunk_tip",
        "repository": repo,
        "branch": tip.branch,
        "oid": tip.oid,
        "committed_at": tip.committed_at,
        "checks": checks,
        "checks_complete": tip.checks_complete,
        "partial": partial,
    })
    .to_string();
    let occurred_at_ms = tip
        .committed_at
        .as_deref()
        .and_then(parse_rfc3339_ms)
        .unwrap_or(fetched_at_ms);
    let obs = ObservationInput {
        provider: account.provider().to_owned(),
        instance: account.instance().to_owned(),
        account: account.to_string(),
        native_id: format!("trunk/{repo}/{}", tip.branch),
        observed_at_ms: fetched_at_ms,
        occurred_at_ms,
        payload_digest: sha256_hex(payload.as_bytes()),
        payload,
    };
    with_writer_store(db, |store| store.append_observation(&obs))
}

fn persist_proposal_observation(
    db: &Path,
    account: &AccountId,
    repo: &str,
    pr: &ProposalRecord,
    fetched_at_ms: i64,
    partial: bool,
) -> Result<Option<i64>, StoreError> {
    let checks: Vec<_> = pr
        .checks
        .iter()
        .map(|check| {
            json!({
                "name": check.name,
                "title": check.title,
                "status": check.status,
                "conclusion": check.conclusion,
                "started_at": check.started_at,
                "completed_at": check.completed_at,
            })
        })
        .collect();
    let payload = json!({
        "kind": "pull_request",
        "repository": repo,
        "provider_id": pr.provider_id,
        "number": pr.number,
        "title": pr.title,
        "state": pr.state,
        "url": pr.url,
        "head_oid": pr.head_oid,
        "base_ref": pr.base_ref,
        "updated_at": pr.updated_at,
        "checks": checks,
        "checks_complete": pr.checks_complete,
        "partial": partial,
    })
    .to_string();
    let occurred_at_ms = parse_rfc3339_ms(&pr.updated_at).unwrap_or(fetched_at_ms);
    let obs = ObservationInput {
        provider: account.provider().to_owned(),
        instance: account.instance().to_owned(),
        account: account.to_string(),
        native_id: format!("pull/{repo}/{}", pr.number),
        observed_at_ms: fetched_at_ms,
        occurred_at_ms,
        payload_digest: sha256_hex(payload.as_bytes()),
        payload,
    };
    with_writer_store(db, |store| store.append_observation(&obs))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use super::*;
    use crate::api::Server;

    struct QueuedTransport {
        account: AccountId,
        responses: Arc<Mutex<VecDeque<Result<String, TransportError>>>>,
        queries: Arc<Mutex<Vec<String>>>,
    }

    impl GraphQlTransport for QueuedTransport {
        fn account_id(&self) -> Option<&AccountId> {
            Some(&self.account)
        }

        fn execute(&mut self, query: &str) -> Result<String, TransportError> {
            self.queries.lock().unwrap().push(query.to_owned());
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err(TransportError::Failed("no queued response".into())))
        }
    }

    fn trunk_response(oid: &str, cost: u32, remaining: u32) -> String {
        json!({
            "data": {
                "rateLimit": {
                    "cost": cost,
                    "remaining": remaining,
                    "limit": 5000,
                    "resetAt": "2027-01-01T19:00:00Z"
                },
                "repository": {
                    "ref": {
                        "target": {
                            "oid": oid,
                            "committedDate": "2027-01-01T12:00:00Z",
                            "statusCheckRollup": {
                                "contexts": {
                                    "pageInfo": {"hasNextPage": false, "endCursor": null},
                                    "nodes": [{"name": "ci", "status": "COMPLETED", "conclusion": "SUCCESS"}]
                                }
                            }
                        }
                    }
                }
            }
        })
        .to_string()
    }

    fn prs_response(prs: Vec<(u64, &str, &str)>, cost: u32, remaining: u32) -> String {
        let nodes: Vec<_> = prs
            .into_iter()
            .map(|(num, title, updated_at)| {
                json!({
                    "id": format!("PR_{num}"),
                    "number": num,
                    "title": title,
                    "state": "OPEN",
                    "url": format!("https://github.com/org/repo/pull/{num}"),
                    "baseRefName": "main",
                    "updatedAt": updated_at,
                    "commits": {"nodes": []}
                })
            })
            .collect();
        json!({
            "data": {
                "rateLimit": {
                    "cost": cost,
                    "remaining": remaining,
                    "limit": 5000,
                    "resetAt": "2027-01-01T19:00:00Z"
                },
                "repository": {
                    "pullRequests": {
                        "pageInfo": {"hasNextPage": false, "endCursor": null},
                        "nodes": nodes
                    }
                }
            }
        })
        .to_string()
    }

    #[test]
    fn host_sync_worker_persists_observations_watermarks_checkpoints_and_catches_up_after_sleep() {
        let root = std::env::temp_dir().join(format!("sup-sync-worker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let profile = Profile::new(&root, "work").unwrap();
        let account = AccountId::new("github", "github.com", "42").unwrap();
        {
            let mut store = SqliteStore::open(profile.database()).unwrap();
            store.activate_account(&account).unwrap();
            store.bind_repository("org/repo", &account).unwrap();
        }

        let responses = Arc::new(Mutex::new(VecDeque::from([
            // Tick 1: trunk + open PRs
            Ok(trunk_response("aaa111", 1, 4999)),
            Ok(prs_response(
                vec![(10, "Initial PR", "2027-01-01T12:00:00Z")],
                1,
                4998,
            )),
            // Tick 2 (+30s): trunk only (open PRs not due yet at 60s)
            Ok(trunk_response("bbb222", 1, 4997)),
            // Tick 3 (+120s simulated sleep gap > 2 * 30s): catch-up polls BOTH trunk and open PRs
            Ok(trunk_response("ccc333", 1, 4996)),
            Ok(prs_response(
                vec![
                    (11, "New PR after sleep", "2027-01-01T12:05:00Z"),
                    (10, "Initial PR", "2027-01-01T12:00:00Z"),
                ],
                1,
                4995,
            )),
        ])));
        let queries = Arc::new(Mutex::new(Vec::new()));
        let stop = AtomicBool::new(false);

        let mut worker = HostSyncWorker::new(profile.database(), {
            let responses = Arc::clone(&responses);
            let queries = Arc::clone(&queries);
            move |acct| {
                Ok(QueuedTransport {
                    account: acct.clone(),
                    responses: Arc::clone(&responses),
                    queries: Arc::clone(&queries),
                })
            }
        })
        .unwrap();

        // Tick 1 at t = 100_000ms (initial startup).
        let t1 = worker.tick(100_000, &stop).unwrap();
        assert_eq!(t1.trunk_polls, 1);
        assert_eq!(t1.open_changes_polls, 1);
        assert_eq!(t1.observations_appended, 2);

        // Tick 2 at t = 130_000ms (+30s): trunk due, open PRs not due, no catch-up.
        let t2 = worker.tick(130_000, &stop).unwrap();
        assert!(!t2.catch_up_triggered);
        assert_eq!(t2.trunk_polls, 1);
        assert_eq!(t2.open_changes_polls, 0);
        assert_eq!(t2.observations_appended, 1);

        // Tick 3 at t = 250_000ms (+120s sleep gap > 2 * TRUNK_POLL_INTERVAL_MS): catch-up!
        let t3 = worker.tick(250_000, &stop).unwrap();
        assert!(t3.catch_up_triggered);
        assert_eq!(t3.gap_ms, 120_000);
        assert_eq!(t3.trunk_polls, 1);
        assert_eq!(t3.open_changes_polls, 1);
        // PR #10 was skipped via watermark, only trunk ccc333 + PR #11 appended!
        assert_eq!(t3.observations_appended, 2);

        // Verify persisted checkpoint, watermark, and rate budget in SQLite.
        let store = SqliteStore::open_readonly(profile.database()).unwrap();
        let cp = store.load_service_checkpoint().unwrap().unwrap();
        assert_eq!(cp.last_poll_ms, 250_000);
        assert!(cp.last_observation_seq >= 5);
        assert_eq!(
            store
                .load_repo_watermark("github", "github.com", "42", "org/repo")
                .unwrap()
                .as_deref(),
            Some("2027-01-01T12:05:00Z")
        );
        let budget = store
            .load_rate_budget("github", "github.com", "42")
            .unwrap()
            .unwrap();
        assert_eq!(budget.spent, 5);
        drop(store);

        // Disconnecting the account stops polling immediately on the next tick.
        {
            let mut store = SqliteStore::open(profile.database()).unwrap();
            store.disconnect_account(&account).unwrap();
        }
        let t4 = worker.tick(400_000, &stop).unwrap();
        assert_eq!(t4.trunk_polls, 0);
        assert_eq!(t4.open_changes_polls, 0);

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn server_starts_host_sync_worker_for_active_github_account_and_shuts_down_cleanly() {
        let root =
            std::env::temp_dir().join(format!("sup-server-sync-lifecycle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let profile = Profile::new(&root, "work").unwrap();
        let account = AccountId::new("github", "github.com", "42").unwrap();
        {
            let mut store = SqliteStore::open(profile.database()).unwrap();
            store.activate_account(&account).unwrap();
            store.bind_repository("org/repo", &account).unwrap();
        }

        let server = Server::bind("127.0.0.1:0".parse().unwrap(), profile.database()).unwrap();
        server.shutdown().unwrap();

        // Also verify Drop cleans up cleanly.
        let server_drop = Server::bind("127.0.0.1:0".parse().unwrap(), profile.database()).unwrap();
        drop(server_drop);

        std::fs::remove_dir_all(root).unwrap();
    }
}
