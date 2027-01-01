//! Per-account cooperative background job tracking and soft-disconnect
//! coordinator (Requirement R5.6, Design §11).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use forge_connect::{AccountCredentialStore, AccountHandle, CancellationToken, CredentialError};
use forge_store::{
    AccountKey, AccountState, AuthMode, DerivedRecord, Observation, SqliteStore, StoreError,
};

/// Default bounded timeout when waiting for cooperative background jobs to
/// finish during an account disconnect.
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Errors returned by account lifecycle operations in `forge-server`.
#[derive(Debug)]
pub enum DisconnectError {
    Store(StoreError),
    Credential(CredentialError),
    JobSpawnRejected { account: AccountKey, reason: String },
}

impl fmt::Display for DisconnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(err) => write!(f, "{err}"),
            Self::Credential(err) => write!(f, "{err}"),
            Self::JobSpawnRejected { account, reason } => write!(
                f,
                "cannot start job for account {}: {reason}",
                account.canonical_id()
            ),
        }
    }
}

impl std::error::Error for DisconnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(err) => Some(err),
            Self::Credential(err) => Some(err),
            Self::JobSpawnRejected { .. } => None,
        }
    }
}

impl From<StoreError> for DisconnectError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<CredentialError> for DisconnectError {
    fn from(err: CredentialError) -> Self {
        Self::Credential(err)
    }
}

/// Result of cancelling and draining active background jobs for one account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobShutdownReport {
    pub stopped_jobs: usize,
    pub timed_out_jobs: usize,
    pub job_ids: Vec<String>,
}

struct TrackedJob {
    id: String,
    done_rx: Receiver<()>,
    join: Option<JoinHandle<()>>,
}

impl TrackedJob {
    fn is_finished(&self) -> bool {
        matches!(
            self.done_rx.try_recv(),
            Ok(()) | Err(TryRecvError::Disconnected)
        )
    }
}

struct AccountSlot {
    token: CancellationToken,
    handles: Vec<AccountHandle>,
    jobs: Vec<TrackedJob>,
}

impl Default for AccountSlot {
    fn default() -> Self {
        Self {
            token: CancellationToken::new(),
            handles: Vec::new(),
            jobs: Vec::new(),
        }
    }
}

/// Tracks cooperative cancellation tokens, connector handles, and active
/// background jobs per account so disconnecting one account stops only its own
/// work while leaving all other accounts unaffected.
#[derive(Default)]
pub struct AccountJobRegistry {
    slots: BTreeMap<AccountKey, AccountSlot>,
}

impl AccountJobRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Return (creating if absent) the cooperative cancellation token for `key`.
    pub fn token_for(&mut self, key: &AccountKey) -> CancellationToken {
        self.slots.entry(key.clone()).or_default().token.clone()
    }

    /// Bind an [`AccountHandle`] to `key` so disconnecting `key` detaches the
    /// handle automatically.
    pub fn register_handle(&mut self, key: AccountKey, handle: AccountHandle) -> CancellationToken {
        let slot = self.slots.entry(key).or_default();
        if slot.token.is_cancelled() {
            handle.detach();
        }
        slot.handles.push(handle);
        slot.token.clone()
    }

    /// Reset an account's cancellation token after reconnection so new jobs
    /// can be scheduled for that account.
    pub fn reset_account(&mut self, key: &AccountKey) -> CancellationToken {
        let slot = self.slots.entry(key.clone()).or_default();
        slot.token = CancellationToken::new();
        slot.handles.retain(|h| !h.is_detached());
        slot.token.clone()
    }

    /// Spawn a tracked cooperative background job for `key`.
    ///
    /// Fails with [`DisconnectError::JobSpawnRejected`] if `key` has already
    /// been cancelled/disconnected.
    pub fn spawn_job<F>(
        &mut self,
        key: &AccountKey,
        job_id: impl Into<String>,
        work: F,
    ) -> Result<String, DisconnectError>
    where
        F: FnOnce(CancellationToken) + Send + 'static,
    {
        let slot = self.slots.entry(key.clone()).or_default();
        if slot.token.is_cancelled() {
            return Err(DisconnectError::JobSpawnRejected {
                account: key.clone(),
                reason: "account is disconnected or cancelled".to_owned(),
            });
        }

        let id = job_id.into();
        let token = slot.token.clone();
        let (done_tx, done_rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            work(token);
            let _ = done_tx.send(());
        });

        slot.jobs.push(TrackedJob {
            id: id.clone(),
            done_rx,
            join: Some(handle),
        });
        Ok(id)
    }

    /// Number of currently running jobs tracked for `key`.
    pub fn active_job_count(&self, key: &AccountKey) -> usize {
        self.slots.get(key).map_or(0, |slot| {
            slot.jobs.iter().filter(|j| !j.is_finished()).count()
        })
    }

    /// Cancel `key`'s token, detach all registered handles for `key`, and wait
    /// up to `timeout` for in-flight jobs to stop cleanly.
    pub fn cancel_and_drain(&mut self, key: &AccountKey, timeout: Duration) -> JobShutdownReport {
        let slot = self.slots.entry(key.clone()).or_default();
        slot.token.cancel();
        for handle in &slot.handles {
            handle.detach();
        }

        let jobs = std::mem::take(&mut slot.jobs);
        let deadline = Instant::now() + timeout;
        let mut stopped_jobs = 0_usize;
        let mut timed_out_jobs = 0_usize;
        let mut job_ids = Vec::with_capacity(jobs.len());

        for mut job in jobs {
            job_ids.push(job.id.clone());
            let remaining = deadline.saturating_duration_since(Instant::now());
            match job.done_rx.recv_timeout(remaining) {
                Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                    if let Some(handle) = job.join.take() {
                        let _ = handle.join();
                    }
                    stopped_jobs += 1;
                }
                Err(RecvTimeoutError::Timeout) => {
                    timed_out_jobs += 1;
                }
            }
        }

        JobShutdownReport {
            stopped_jobs,
            timed_out_jobs,
            job_ids,
        }
    }
}

/// Structured summary returned by [`disconnect_account`] and
/// [`disconnect_account_with_projector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisconnectSummary {
    pub account: AccountKey,
    pub state: AccountState,
    pub disconnected_at_ms: i64,
    pub stopped_jobs: usize,
    pub timed_out_jobs: usize,
    pub revoked_grants: usize,
    pub removed_credentials: usize,
    pub cli_login_detached: bool,
    pub hidden_private_cache_records: usize,
}

/// Soft-disconnect an account: marks it disconnected in SQLite first (so a
/// crash mid-disconnect still enforces hidden views and write rejection),
/// cancels and drains in-flight jobs, revokes active grants, deletes direct
/// credentials or detaches reused CLI login references, and purges its private
/// derived views while keeping `observations`, `actions`, and other accounts
/// intact.
pub fn disconnect_account(
    store: &mut SqliteStore,
    jobs: &mut AccountJobRegistry,
    credentials: &dyn AccountCredentialStore,
    selector: &str,
    now_ms: i64,
    shutdown_timeout: Duration,
) -> Result<DisconnectSummary, DisconnectError> {
    let (account_before, shutdown, revoked_grants, removed_credentials, cli_login_detached) =
        disconnect_steps_before_views(
            store,
            jobs,
            credentials,
            selector,
            now_ms,
            shutdown_timeout,
        )?;

    let hidden_private_cache_records =
        store.purge_disconnected_private_views(&account_before.key)?;

    Ok(DisconnectSummary {
        account: account_before.key,
        state: AccountState::Disconnected,
        disconnected_at_ms: account_before.disconnected_at_ms.unwrap_or(now_ms),
        stopped_jobs: shutdown.stopped_jobs,
        timed_out_jobs: shutdown.timed_out_jobs,
        revoked_grants,
        removed_credentials,
        cli_login_detached,
        hidden_private_cache_records,
    })
}

/// Same as [`disconnect_account`], but refreshes derived views by replaying
/// the observation log through `projector` at `view_version` (excluding private
/// records for disconnected accounts).
#[allow(clippy::too_many_arguments)]
pub fn disconnect_account_with_projector<F>(
    store: &mut SqliteStore,
    jobs: &mut AccountJobRegistry,
    credentials: &dyn AccountCredentialStore,
    selector: &str,
    now_ms: i64,
    shutdown_timeout: Duration,
    view_version: u32,
    projector: F,
) -> Result<DisconnectSummary, DisconnectError>
where
    F: Fn(&Observation) -> Vec<DerivedRecord>,
{
    let (account_before, shutdown, revoked_grants, removed_credentials, cli_login_detached) =
        disconnect_steps_before_views(
            store,
            jobs,
            credentials,
            selector,
            now_ms,
            shutdown_timeout,
        )?;

    let hidden_private_cache_records =
        store.count_account_private_view_records(&account_before.key)?;
    store.rebuild_views(view_version, projector)?;

    Ok(DisconnectSummary {
        account: account_before.key,
        state: AccountState::Disconnected,
        disconnected_at_ms: account_before.disconnected_at_ms.unwrap_or(now_ms),
        stopped_jobs: shutdown.stopped_jobs,
        timed_out_jobs: shutdown.timed_out_jobs,
        revoked_grants,
        removed_credentials,
        cli_login_detached,
        hidden_private_cache_records,
    })
}

fn disconnect_steps_before_views(
    store: &mut SqliteStore,
    jobs: &mut AccountJobRegistry,
    credentials: &dyn AccountCredentialStore,
    selector: &str,
    now_ms: i64,
    shutdown_timeout: Duration,
) -> Result<
    (
        forge_store::AccountRecord,
        JobShutdownReport,
        usize,
        usize,
        bool,
    ),
    DisconnectError,
> {
    let resolved = store.resolve_account(selector)?;
    let key = resolved.key.clone();

    // Step 1: Mark disconnected atomically in SQLite first so any late write is
    // rejected and private views are hidden even if the process crashes next.
    let updated = store.mark_account_disconnected(&key, now_ms)?;

    // Step 2: Signal cancellation token, detach account handles, and wait up to
    // the bounded shutdown timeout for in-flight jobs to stop.
    let shutdown = jobs.cancel_and_drain(&key, shutdown_timeout);

    // Step 3: Revoke all active grants for this account.
    let revoked_grants = store.revoke_account_grants(&key, now_ms)?;

    // Step 4: Remove direct credentials from OS store or detach reused CLI ref.
    let mut removed_credentials = 0_usize;
    let mut cli_login_detached = false;
    match resolved.auth_mode {
        AuthMode::Direct => {
            if let Some(ref cred_ref) = resolved.credential_ref {
                if credentials.delete_token(cred_ref)? {
                    removed_credentials = 1;
                }
                store.clear_account_credential_ref(&key)?;
            }
        }
        AuthMode::ReusedCli => {
            if resolved.credential_ref.is_some() {
                store.clear_account_credential_ref(&key)?;
                cli_login_detached = true;
            }
        }
    }

    Ok((
        updated,
        shutdown,
        revoked_grants,
        removed_credentials,
        cli_login_detached,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};

    use forge_connect::{AuthBinding, InMemoryAccountCredentialStore};
    use forge_store::{NewAccount, NewAction, NewGrant, ObservationInput, RecordKind, sha256_hex};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_db(label: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "supremal-server-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("forge.db")
    }

    fn cleanup(db: &Path) {
        if let Some(parent) = db.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    fn obs(account: &str, native_id: &str, payload: &str, at_ms: i64) -> ObservationInput {
        ObservationInput {
            provider: "github".to_owned(),
            instance: "github.com".to_owned(),
            account: account.to_owned(),
            native_id: native_id.to_owned(),
            observed_at_ms: at_ms,
            occurred_at_ms: at_ms,
            payload_digest: sha256_hex(payload.as_bytes()),
            payload: payload.to_owned(),
        }
    }

    #[test]
    fn disconnect_stops_inflight_jobs_revokes_grants_deletes_credentials_and_hides_views() {
        let db = temp_db("full-disconnect");
        let mut store = SqliteStore::open(&db).unwrap();
        let mut jobs = AccountJobRegistry::new();
        let creds = InMemoryAccountCredentialStore::new();

        let work = AccountKey::new("github", "github.com", "work-u1");
        let personal = AccountKey::new("github", "github.com", "personal-u2");
        let work_cred_ref = "supremal:github:work-u1";
        let personal_cred_ref = "supremal:github:personal-u2";
        creds
            .set_token(work_cred_ref, &format!("{}-{}", "synth-tok-work", 1))
            .unwrap();
        creds
            .set_token(personal_cred_ref, &format!("{}-{}", "synth-tok-pers", 2))
            .unwrap();

        store
            .upsert_account(&NewAccount {
                key: work.clone(),
                profile_id: "work".to_owned(),
                auth_mode: AuthMode::Direct,
                credential_ref: Some(work_cred_ref.to_owned()),
            })
            .unwrap();
        store
            .upsert_account(&NewAccount {
                key: personal.clone(),
                profile_id: "personal".to_owned(),
                auth_mode: AuthMode::Direct,
                credential_ref: Some(personal_cred_ref.to_owned()),
            })
            .unwrap();

        store
            .record_grant(&NewGrant {
                id: "grant-w1".to_owned(),
                account: work.clone(),
                actor: "alice".to_owned(),
                action_class: "A1".to_owned(),
                repository: "corp/app".to_owned(),
                created_at_ms: 10,
            })
            .unwrap();
        store
            .record_grant(&NewGrant {
                id: "grant-p1".to_owned(),
                account: personal.clone(),
                actor: "alice".to_owned(),
                action_class: "A1".to_owned(),
                repository: "alice/notes".to_owned(),
                created_at_ms: 10,
            })
            .unwrap();

        store
            .append_observation(&obs("work-u1", "pr/w1", r#"{"title":"work"}"#, 10))
            .unwrap();
        store
            .append_observation(&obs("personal-u2", "pr/p1", r#"{"title":"personal"}"#, 20))
            .unwrap();
        store
            .record_action(&NewAction {
                id: "act-1".to_owned(),
                idempotency_key: "idem-1".to_owned(),
                action_class: "A1".to_owned(),
                state: "confirmed".to_owned(),
                actor: "alice".to_owned(),
                account: "work-u1".to_owned(),
                grant_id: Some("grant-w1".to_owned()),
                payload: "{}".to_owned(),
                outcome: Some("ok".to_owned()),
                created_at_ms: 21,
                updated_at_ms: 22,
            })
            .unwrap();

        let projector = |o: &Observation| {
            vec![DerivedRecord {
                kind: RecordKind::Proposal,
                id: o.native_id.clone(),
                source_seq: o.seq,
                payload: o.payload.clone(),
            }]
        };
        store.rebuild_views(1, projector).unwrap();

        let work_handle = AccountHandle::new(
            "github",
            "github.com",
            "work-u1",
            "work",
            AuthBinding::DirectCredential {
                credential_ref: work_cred_ref.to_owned(),
            },
        );
        let personal_handle = AccountHandle::new(
            "github",
            "github.com",
            "personal-u2",
            "personal",
            AuthBinding::DirectCredential {
                credential_ref: personal_cred_ref.to_owned(),
            },
        );
        jobs.register_handle(work.clone(), work_handle.clone());
        jobs.register_handle(personal.clone(), personal_handle.clone());

        // Start a cooperative in-flight job for work-u1 that waits until cancelled.
        let started = Arc::new(Barrier::new(2));
        let started_bg = Arc::clone(&started);
        jobs.spawn_job(&work, "poll-work", move |cancel| {
            started_bg.wait();
            while !cancel.is_cancelled() {
                std::thread::yield_now();
            }
        })
        .unwrap();
        started.wait();

        let summary = disconnect_account_with_projector(
            &mut store,
            &mut jobs,
            &creds,
            "work-u1",
            1_000,
            Duration::from_secs(2),
            2,
            projector,
        )
        .unwrap();

        assert_eq!(summary.account, work);
        assert_eq!(summary.state, AccountState::Disconnected);
        assert_eq!(summary.stopped_jobs, 1);
        assert_eq!(summary.timed_out_jobs, 0);
        assert_eq!(summary.revoked_grants, 1);
        assert_eq!(summary.removed_credentials, 1);
        assert!(!summary.cli_login_detached);
        assert_eq!(summary.hidden_private_cache_records, 1);

        // Work handle detached, credential deleted, grants revoked, new jobs rejected.
        assert!(work_handle.is_detached());
        assert_eq!(creds.get_token(work_cred_ref).unwrap(), None);
        assert!(store.list_active_grants(&work).unwrap().is_empty());
        assert!(jobs.spawn_job(&work, "late-job", |_| {}).is_err());

        // Late observation from work-u1 is rejected cleanly with no rows written.
        let late_err = store
            .append_observation(&obs("work-u1", "pr/late", r#"{"title":"late"}"#, 1_100))
            .unwrap_err();
        assert!(matches!(late_err, StoreError::AccountDisconnected { .. }));

        // Personal account is completely unaffected.
        assert!(!personal_handle.is_detached());
        assert!(creds.get_token(personal_cred_ref).unwrap().is_some());
        assert_eq!(store.list_active_grants(&personal).unwrap().len(), 1);
        let views = store.list_view_records(RecordKind::Proposal).unwrap();
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].id, "pr/p1");

        // Append-only observations and actions logs remain intact.
        assert_eq!(store.observation_count().unwrap(), 2);
        assert_eq!(store.list_actions().unwrap().len(), 1);

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn disconnect_reused_cli_detaches_without_touching_global_config_and_is_idempotent() {
        let db = temp_db("reused-cli");
        let gh_dir = db.parent().unwrap().join("gh-work");
        std::fs::create_dir_all(&gh_dir).unwrap();
        let hosts = gh_dir.join("hosts.yml");
        std::fs::write(&hosts, "github.com:\n  user: corp-bot\n").unwrap();

        let mut store = SqliteStore::open(&db).unwrap();
        let mut jobs = AccountJobRegistry::new();
        let creds = InMemoryAccountCredentialStore::new();

        let work = AccountKey::new("github", "github.com", "cli-user");
        store
            .upsert_account(&NewAccount {
                key: work.clone(),
                profile_id: "work".to_owned(),
                auth_mode: AuthMode::ReusedCli,
                credential_ref: Some(gh_dir.display().to_string()),
            })
            .unwrap();
        let handle = AccountHandle::new(
            "github",
            "github.com",
            "cli-user",
            "work",
            AuthBinding::ReusedCli {
                config_dir: gh_dir.clone(),
            },
        );
        jobs.register_handle(work.clone(), handle.clone());

        let first = disconnect_account(
            &mut store,
            &mut jobs,
            &creds,
            "github:github.com:cli-user",
            500,
            DEFAULT_SHUTDOWN_TIMEOUT,
        )
        .unwrap();
        assert!(first.cli_login_detached);
        assert_eq!(first.removed_credentials, 0);
        assert!(handle.is_detached());
        assert!(hosts.exists());
        assert_eq!(
            store.get_account(&work).unwrap().unwrap().credential_ref,
            None
        );

        // Calling disconnect again (e.g. after crash recovery) succeeds idempotently.
        let second = disconnect_account(
            &mut store,
            &mut jobs,
            &creds,
            "cli-user",
            600,
            DEFAULT_SHUTDOWN_TIMEOUT,
        )
        .unwrap();
        assert_eq!(second.state, AccountState::Disconnected);
        assert_eq!(second.disconnected_at_ms, 500);
        assert_eq!(second.revoked_grants, 0);

        drop(store);
        cleanup(&db);
    }
}
