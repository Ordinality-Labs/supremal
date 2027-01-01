//! Numbered SQLite migrations with pre-migration backups.

use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags};

use crate::error::StoreError;
use crate::records::{RecordKind, sha256_hex};

static NEXT_BACKUP_TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// Current schema version understood by this build.
pub const CURRENT_SCHEMA_VERSION: u32 = HOSTED_REPOS_SCHEMA_VERSION;

pub const HOSTED_REPOS_SCHEMA_VERSION: u32 = 23;
pub const MIRROR_SCHEMA_VERSION: u32 = 22;
const PUSH_SCHEMA_VERSION: u32 = 21;
pub(crate) const RATE_BUDGET_SCHEMA_VERSION: u32 = 20;
pub(crate) const RUNNER_REPORT_SCHEMA_VERSION: u32 = 19;
pub(crate) const RUNNER_SCHEMA_VERSION: u32 = 18;
const BUDGET_SCHEMA_VERSION: u32 = 17;
pub(crate) const DISPATCH_RUNS_SCHEMA_VERSION: u32 = 16;
pub(crate) const RESULT_APPLICABILITY_SCHEMA_VERSION: u32 = 15;
pub(crate) const CI_EVIDENCE_SCHEMA_VERSION: u32 = 14;
pub(crate) const REVIEW_SCHEMA_VERSION: u32 = 13;

/// Read `PRAGMA user_version` without modifying the database.
pub(crate) fn read_user_version(conn: &Connection) -> Result<u32, StoreError> {
    let version: u32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    Ok(version)
}

/// Return the backup file path created before upgrading from `from_version`.
pub fn backup_path_for(db_path: &Path, from_version: u32) -> PathBuf {
    let file_name = db_file_name(db_path);
    db_path.with_file_name(format!("{file_name}.bak-v{from_version}"))
}

fn db_file_name(db_path: &Path) -> &str {
    db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("supremal.db")
}

fn backup_candidate_path(db_path: &Path, from_version: u32, attempt: u64) -> PathBuf {
    if attempt == 0 {
        return backup_path_for(db_path, from_version);
    }
    let file_name = db_file_name(db_path);
    db_path.with_file_name(format!("{file_name}.bak-v{from_version}.{attempt}"))
}

struct StagedBackupGuard {
    path: PathBuf,
    active: bool,
}

impl StagedBackupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for StagedBackupGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::remove_file(&self.path);
            let mut journal = self.path.as_os_str().to_os_string();
            journal.push("-journal");
            let _ = std::fs::remove_file(PathBuf::from(journal));
        }
    }
}

fn map_backup_io_error(err: std::io::Error) -> StoreError {
    if err.kind() == ErrorKind::StorageFull {
        return StoreError::DiskFull {
            message: err.to_string(),
        };
    }
    StoreError::Io(err)
}

fn map_migration_error(version: u32, err: rusqlite::Error) -> StoreError {
    if let rusqlite::Error::SqliteFailure(inner, msg) = &err
        && inner.code == rusqlite::ErrorCode::DiskFull
    {
        return StoreError::DiskFull {
            message: msg.clone().unwrap_or_else(|| inner.to_string()),
        };
    }
    StoreError::Migration {
        version,
        message: err.to_string(),
    }
}

fn create_private_temp_file(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new().write(true).create_new(true).open(path)
    }
}

fn create_staged_backup_file(
    db_path: &Path,
    from_version: u32,
) -> Result<StagedBackupGuard, StoreError> {
    let file_name = db_file_name(db_path);
    let pid = std::process::id();
    loop {
        let seq = NEXT_BACKUP_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let staged_path =
            db_path.with_file_name(format!(".{file_name}.bak-v{from_version}.tmp-{pid}-{seq}"));
        match create_private_temp_file(&staged_path) {
            Ok(file) => {
                drop(file);
                return Ok(StagedBackupGuard::new(staged_path));
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(map_backup_io_error(err)),
        }
    }
}

fn publish_staged_backup(
    staged_path: &Path,
    db_path: &Path,
    from_version: u32,
) -> Result<PathBuf, StoreError> {
    for attempt in 0u64.. {
        let candidate = backup_candidate_path(db_path, from_version, attempt);
        match std::fs::hard_link(staged_path, &candidate) {
            Ok(()) => {
                std::fs::remove_file(staged_path).map_err(map_backup_io_error)?;
                return Ok(candidate);
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) if err.kind() == ErrorKind::Unsupported => {
                if candidate.exists() {
                    continue;
                }
                std::fs::rename(staged_path, &candidate).map_err(map_backup_io_error)?;
                return Ok(candidate);
            }
            Err(err) => return Err(map_backup_io_error(err)),
        }
    }
    unreachable!("u64 attempt counter cannot be exhausted")
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> Result<(), StoreError> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let dir = File::open(parent).map_err(map_backup_io_error)?;
    dir.sync_all().map_err(map_backup_io_error)?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

fn create_pre_upgrade_backup(
    conn: &Connection,
    db_path: &Path,
    from_version: u32,
) -> Result<PathBuf, StoreError> {
    let mut staged = create_staged_backup_file(db_path, from_version)?;
    let mut dst = Connection::open_with_flags(staged.path(), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    {
        let backup = Backup::new(conn, &mut dst)?;
        backup.run_to_completion(256, Duration::from_millis(10), None)?;
    }
    dst.close().map_err(|(_, err)| StoreError::from(err))?;

    let staged_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(staged.path())
        .map_err(map_backup_io_error)?;
    staged_file.sync_all().map_err(map_backup_io_error)?;
    drop(staged_file);

    let published = publish_staged_backup(staged.path(), db_path, from_version)?;
    staged.disarm();
    sync_parent_dir(&published)?;
    Ok(published)
}

/// Apply all pending numbered migrations, creating one pre-upgrade snapshot on
/// an existing database before upgrading.
pub(crate) fn migrate(conn: &mut Connection, db_path: &Path) -> Result<(), StoreError> {
    let current = read_user_version(conn)?;
    if current > CURRENT_SCHEMA_VERSION {
        return Err(StoreError::SchemaTooNew {
            found: current,
            supported: CURRENT_SCHEMA_VERSION,
        });
    }

    if current > 0 && current < CURRENT_SCHEMA_VERSION {
        create_pre_upgrade_backup(conn, db_path, current)?;
    }

    let mut version = current;
    while version < CURRENT_SCHEMA_VERSION {
        let next = version + 1;
        let result = if next == 10 {
            let canonical = std::fs::canonicalize(db_path)?;
            migrate_credential_keys(conn, &canonical)
        } else {
            apply_migration(conn, next)
        };
        result.map_err(|err| map_migration_error(next, err))?;
        version = next;
    }

    Ok(())
}

fn migrate_credential_keys(conn: &mut Connection, canonical: &Path) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    tx.execute_batch("ALTER TABLE profile_accounts ADD COLUMN credential_key TEXT;")?;
    let accounts = {
        let mut stmt = tx.prepare("SELECT id FROM profile_accounts WHERE credential_owned = 1")?;
        stmt.query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for account in accounts {
        let mut input = canonical.as_os_str().as_encoded_bytes().to_vec();
        input.push(0);
        input.extend_from_slice(account.as_bytes());
        tx.execute(
            "UPDATE profile_accounts SET credential_key = ?1 WHERE id = ?2",
            (sha256_hex(&input), account),
        )?;
    }
    tx.execute_batch(
        "ALTER TABLE profile_accounts DROP COLUMN credential_owned;
         INSERT INTO schema_migrations (version) VALUES (10);
         PRAGMA user_version = 10;",
    )?;
    tx.commit()
}

pub(crate) fn apply_migration(conn: &mut Connection, version: u32) -> Result<(), rusqlite::Error> {
    match version {
        1 => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY
                );

                CREATE TABLE IF NOT EXISTS observations (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider TEXT NOT NULL,
                    instance TEXT NOT NULL,
                    account TEXT NOT NULL,
                    native_id TEXT NOT NULL,
                    observed_at_ms INTEGER NOT NULL,
                    occurred_at_ms INTEGER NOT NULL,
                    payload_digest TEXT NOT NULL,
                    payload TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_observations_identity_seq
                    ON observations (provider, instance, account, native_id, seq DESC);

                CREATE TABLE IF NOT EXISTS view_meta (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    view_version INTEGER NOT NULL,
                    last_observation_seq INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS actions (
                    id TEXT PRIMARY KEY,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    action_class TEXT NOT NULL,
                    state TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    account TEXT NOT NULL,
                    grant_id TEXT,
                    payload TEXT NOT NULL,
                    outcome TEXT,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                "#,
            )?;

            for kind in RecordKind::ALL {
                let table = kind.table_name();
                let sql = format!(
                    "CREATE TABLE IF NOT EXISTS {table} (
                        id TEXT PRIMARY KEY,
                        source_seq INTEGER NOT NULL,
                        payload TEXT NOT NULL
                    );"
                );
                tx.execute_batch(&sql)?;
            }

            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations (version) VALUES (?1)",
                [version],
            )?;
            tx.execute_batch(&format!("PRAGMA user_version = {version};"))?;
            tx.commit()?;
            Ok(())
        }
        2 => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE rehearsal_cache (
                    kind TEXT NOT NULL CHECK (kind IN ('trunk', 'pair')),
                    left_commit TEXT NOT NULL,
                    right_commit TEXT NOT NULL,
                    clean INTEGER NOT NULL CHECK (clean IN (0, 1)),
                    tree_oid TEXT,
                    conflict_paths TEXT NOT NULL,
                    computed_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (kind, left_commit, right_commit)
                );
                INSERT INTO schema_migrations (version) VALUES (2);
                PRAGMA user_version = 2;",
            )?;
            tx.commit()
        }
        3 => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "DROP TABLE IF EXISTS rehearsal_cache;
                CREATE TABLE rehearsal_cache (
                    kind TEXT NOT NULL CHECK (kind IN ('trunk', 'pair')),
                    left_commit TEXT NOT NULL,
                    right_commit TEXT NOT NULL,
                    attributes TEXT NOT NULL,
                    clean INTEGER NOT NULL CHECK (clean IN (0, 1)),
                    tree_oid TEXT,
                    conflict_paths TEXT NOT NULL,
                    computed_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (kind, left_commit, right_commit, attributes)
                );
                INSERT INTO schema_migrations (version) VALUES (3);
                PRAGMA user_version = 3;",
            )?;
            tx.commit()
        }
        4 => {
            let tx = conn.transaction()?;
            create_action_ledger(&tx)?;
            tx.execute_batch(
                "INSERT INTO schema_migrations (version) VALUES (4);
                PRAGMA user_version = 4;",
            )?;
            tx.commit()
        }
        5 => {
            let tx = conn.transaction()?;
            create_action_ledger(&tx)?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS queue_pauses (
                    repository TEXT PRIMARY KEY COLLATE NOCASE,
                    deadline_ms INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    host_paused_at TEXT
                );
                INSERT INTO schema_migrations (version) VALUES (5);
                PRAGMA user_version = 5;",
            )?;
            tx.commit()
        }
        6 => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE delegations (
                    id TEXT PRIMARY KEY NOT NULL,
                    agent TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    repository TEXT NOT NULL,
                    target TEXT NOT NULL,
                    issued_by TEXT NOT NULL,
                    issued_at_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    max_attempts INTEGER NOT NULL,
                    attempts_used INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE claims (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scope TEXT NOT NULL,
                    repository TEXT NOT NULL,
                    target TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    owner_role TEXT NOT NULL,
                    delegation_id TEXT REFERENCES delegations(id),
                    expires_at_ms INTEGER NOT NULL,
                    heartbeat_at_ms INTEGER NOT NULL
                );
                CREATE INDEX idx_claims_work ON claims (scope, repository, target, expires_at_ms);
                CREATE TABLE incident_attempts (
                    repository TEXT NOT NULL,
                    target TEXT NOT NULL,
                    attempts INTEGER NOT NULL,
                    PRIMARY KEY (repository, target)
                );
                CREATE TABLE claim_takeovers (
                    seq INTEGER PRIMARY KEY,
                    claim_id INTEGER NOT NULL REFERENCES claims(id),
                    previous_owner TEXT NOT NULL,
                    previous_role TEXT NOT NULL,
                    human TEXT NOT NULL,
                    at_ms INTEGER NOT NULL
                );
                INSERT INTO schema_migrations (version) VALUES (6);
                PRAGMA user_version = 6;",
            )?;
            tx.commit()
        }
        7 => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE automation_state (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    stopped INTEGER NOT NULL CHECK (stopped IN (0, 1)),
                    stopped_at_ms INTEGER,
                    stopped_by TEXT,
                    reason TEXT,
                    generation INTEGER NOT NULL DEFAULT 0,
                    claim_seq INTEGER NOT NULL DEFAULT 0
                );
                INSERT INTO automation_state (singleton, stopped) VALUES (1, 0);
                INSERT INTO schema_migrations (version) VALUES (7);
                PRAGMA user_version = 7;",
            )?;
            tx.commit()
        }
        8 => {
            let tx = conn.transaction()?;
            create_api_events(&tx)?;
            tx.execute_batch(
                "INSERT INTO schema_migrations (version) VALUES (8);
                 PRAGMA user_version = 8;",
            )?;
            tx.commit()
        }
        9 => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS profile_accounts (
                    id TEXT PRIMARY KEY,
                    provider TEXT NOT NULL,
                    instance TEXT NOT NULL,
                    active INTEGER NOT NULL CHECK (active IN (0, 1))
                );
                CREATE INDEX IF NOT EXISTS profile_accounts_host ON profile_accounts (provider, instance, active);
                CREATE TABLE IF NOT EXISTS repository_bindings (
                    provider TEXT NOT NULL,
                    instance TEXT NOT NULL,
                    repository TEXT NOT NULL,
                    account TEXT NOT NULL REFERENCES profile_accounts(id),
                    PRIMARY KEY (provider, instance, repository)
                );
                CREATE TABLE IF NOT EXISTS repository_cache (
                    account TEXT NOT NULL REFERENCES profile_accounts(id),
                    repository TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    PRIMARY KEY (account, repository)
                );
                ALTER TABLE profile_accounts ADD COLUMN credential_owned INTEGER NOT NULL
                    DEFAULT 0 CHECK (credential_owned IN (0, 1));
                INSERT INTO schema_migrations (version) VALUES (9);
                PRAGMA user_version = 9;",
            )?;
            tx.commit()
        }
        11 => {
            let tx = conn.transaction()?;
            let has_api_events: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'api_events')",
                [],
                |row| row.get(0),
            )?;
            if !has_api_events {
                create_api_events(&tx)?;
            }
            tx.execute_batch(
                "INSERT INTO schema_migrations (version) VALUES (11);
                 PRAGMA user_version = 11;",
            )?;
            tx.commit()
        }
        12 => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS credential_refs (
                    id TEXT PRIMARY KEY NOT NULL,
                    provider TEXT NOT NULL,
                    instance TEXT NOT NULL,
                    provider_user_id TEXT NOT NULL,
                    login TEXT NOT NULL,
                    scopes TEXT NOT NULL,
                    store_backend TEXT NOT NULL,
                    status TEXT NOT NULL,
                    status_message TEXT,
                    expires_at_ms INTEGER,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    UNIQUE (provider, instance, provider_user_id)
                );
                INSERT INTO schema_migrations (version) VALUES (12);
                PRAGMA user_version = 12;",
            )?;
            tx.commit()
        }
        REVIEW_SCHEMA_VERSION => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE review_items (
                    provider TEXT NOT NULL,
                    instance TEXT NOT NULL,
                    account TEXT NOT NULL,
                    id TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    PRIMARY KEY (provider, instance, account, id)
                );
                CREATE TABLE review_drafts (
                    id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL
                );
                INSERT INTO schema_migrations (version) VALUES (13);
                PRAGMA user_version = 13;",
            )?;
            tx.commit()
        }
        CI_EVIDENCE_SCHEMA_VERSION => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE ci_results (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider TEXT NOT NULL,
                    instance TEXT NOT NULL,
                    repository TEXT NOT NULL,
                    tree_oid TEXT,
                    commit_oid TEXT,
                    base_oid TEXT,
                    check_name TEXT,
                    workflow_digest TEXT,
                    environment TEXT,
                    reporter TEXT,
                    reporter_trust TEXT NOT NULL CHECK (reporter_trust IN ('trusted', 'untrusted', 'unknown')),
                    attempt INTEGER CHECK (attempt > 0),
                    conclusion TEXT
                );
                CREATE INDEX ci_results_scope ON ci_results (provider, instance, repository, seq);
                INSERT INTO schema_migrations (version) VALUES (14);
                PRAGMA user_version = 14;",
            )?;
            tx.commit()
        }
        RESULT_APPLICABILITY_SCHEMA_VERSION => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS check_input_declarations (
                    check_name TEXT NOT NULL PRIMARY KEY,
                    declaration TEXT NOT NULL,
                    history TEXT NOT NULL,
                    reuse_enabled INTEGER NOT NULL DEFAULT 0 CHECK (reuse_enabled IN (0, 1))
                );
                CREATE TABLE IF NOT EXISTS result_reuse_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    check_name TEXT NOT NULL,
                    source_result_id TEXT NOT NULL,
                    source_tree TEXT NOT NULL,
                    target_tree TEXT NOT NULL,
                    matched_inputs TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_result_reuse_log_check ON result_reuse_log (check_name, seq);
                INSERT OR IGNORE INTO schema_migrations (version) VALUES (15);
                PRAGMA user_version = 15;",
            )?;
            tx.commit()
        }
        DISPATCH_RUNS_SCHEMA_VERSION => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS dispatched_runs (
                    id TEXT PRIMARY KEY,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    repository TEXT NOT NULL,
                    workflow TEXT NOT NULL,
                    target_ref TEXT NOT NULL,
                    head_sha TEXT NOT NULL,
                    runner_label TEXT NOT NULL,
                    destination_id TEXT NOT NULL,
                    github_run_id INTEGER,
                    status TEXT NOT NULL,
                    conclusion TEXT,
                    superseded_by TEXT,
                    duration_secs INTEGER NOT NULL DEFAULT 0,
                    minutes_used INTEGER NOT NULL DEFAULT 0,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS dispatched_runs_target ON dispatched_runs (repository, target_ref, status);
                CREATE INDEX IF NOT EXISTS dispatched_runs_github_id ON dispatched_runs (github_run_id);
                INSERT OR IGNORE INTO schema_migrations (version) VALUES (16);
                PRAGMA user_version = 16;",
            )?;
            tx.commit()
        }
        HOSTED_REPOS_SCHEMA_VERSION => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS hosted_repos (
                    id TEXT PRIMARY KEY NOT NULL,
                    owner TEXT NOT NULL,
                    owner_canonical TEXT NOT NULL,
                    name TEXT NOT NULL,
                    canonical_name TEXT NOT NULL,
                    visibility TEXT NOT NULL CHECK (visibility IN ('private', 'public')),
                    state TEXT NOT NULL CHECK (state IN ('creating', 'active', 'archived', 'deleting', 'deleted', 'purging')),
                    description TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    deleted_at_ms INTEGER,
                    purge_after_ms INTEGER,
                    restore_state TEXT NOT NULL DEFAULT 'active' CHECK (restore_state IN ('active', 'archived'))
                );
                CREATE UNIQUE INDEX IF NOT EXISTS hosted_repos_name ON hosted_repos (owner_canonical, canonical_name)
                    WHERE state IN ('creating', 'active', 'archived', 'deleting');
                CREATE TABLE IF NOT EXISTS hosted_repo_redirects (
                    owner_canonical TEXT NOT NULL,
                    canonical_name TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    repo_id TEXT NOT NULL REFERENCES hosted_repos(id) ON DELETE CASCADE,
                    created_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (owner_canonical, canonical_name)
                );
                CREATE INDEX IF NOT EXISTS hosted_repo_redirect_targets ON hosted_repo_redirects (repo_id);
                INSERT OR IGNORE INTO schema_migrations (version) VALUES (23);
                PRAGMA user_version = 23;",
            )?;
            tx.commit()
        }
        BUDGET_SCHEMA_VERSION => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE spending_budgets (
                    id INTEGER PRIMARY KEY,
                    period INTEGER NOT NULL,
                    repository TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    agent TEXT NOT NULL,
                    money INTEGER CHECK (money >= 0),
                    minutes INTEGER CHECK (minutes >= 0),
                    CHECK (money IS NOT NULL OR minutes IS NOT NULL),
                    UNIQUE (period, repository, provider, agent)
                );
                CREATE TABLE spending_credits (
                    provider TEXT NOT NULL,
                    account TEXT NOT NULL,
                    balance INTEGER NOT NULL CHECK (balance >= 0),
                    expires_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (provider, account)
                );
                CREATE TABLE spending_jobs (
                    id TEXT PRIMARY KEY NOT NULL,
                    day INTEGER NOT NULL,
                    repository TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    agent TEXT NOT NULL,
                    account TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (state IN ('pending_approval', 'reserved', 'denied', 'canceled', 'settled')),
                    estimate_money INTEGER,
                    estimate_minutes INTEGER,
                    estimate_net INTEGER,
                    credit_expiry INTEGER,
                    credit_billed INTEGER NOT NULL DEFAULT 0 CHECK (credit_billed IN (0, 1)),
                    reason TEXT,
                    reserved_money INTEGER,
                    reserved_minutes INTEGER,
                    actual_money INTEGER,
                    actual_minutes INTEGER,
                    actual_net INTEGER
                );
                CREATE INDEX spending_jobs_day ON spending_jobs (day)
                    WHERE state IN ('reserved', 'settled');
                CREATE INDEX spending_jobs_holds ON spending_jobs (provider, account)
                    WHERE state = 'reserved';
                INSERT INTO schema_migrations (version) VALUES (17);
                PRAGMA user_version = 17;",
            )?;
            tx.commit()
        }
        RUNNER_SCHEMA_VERSION => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE runners (
                    id TEXT PRIMARY KEY,
                    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'draining', 'revoked')),
                    trust_class TEXT NOT NULL,
                    capabilities TEXT NOT NULL
                );
                CREATE TABLE runner_jobs (
                    seq INTEGER PRIMARY KEY,
                    id TEXT NOT NULL UNIQUE,
                    repository TEXT NOT NULL,
                    policy TEXT NOT NULL,
                    publishes INTEGER NOT NULL,
                    protected_approved INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('queued', 'leased', 'completed', 'failed', 'uncertain')),
                    current_fence INTEGER NOT NULL DEFAULT 0,
                    runner_id TEXT REFERENCES runners(id),
                    leased_at_ms INTEGER,
                    expires_at_ms INTEGER,
                    result TEXT
                );
                CREATE INDEX runner_jobs_status ON runner_jobs (status, current_fence, seq);
                CREATE TABLE runner_job_logs (
                    seq INTEGER PRIMARY KEY,
                    job_id TEXT NOT NULL REFERENCES runner_jobs(id),
                    fence INTEGER NOT NULL,
                    stream TEXT NOT NULL CHECK (stream IN ('stdout', 'stderr')),
                    text TEXT NOT NULL
                );
                CREATE INDEX runner_job_logs_attempt ON runner_job_logs (job_id, fence, seq);
                INSERT INTO schema_migrations (version) VALUES (18);
                PRAGMA user_version = 18;",
            )?;
            tx.commit()
        }
        RUNNER_REPORT_SCHEMA_VERSION => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE runner_report_deliveries (
                    stream_id TEXT NOT NULL,
                    attempt INTEGER NOT NULL CHECK (attempt > 0),
                    payload_id TEXT NOT NULL,
                    tries INTEGER NOT NULL CHECK (tries > 0),
                    delivered INTEGER NOT NULL DEFAULT 0 CHECK (delivered IN (0, 1)),
                    last_error TEXT,
                    PRIMARY KEY (stream_id, attempt)
                );
                INSERT INTO schema_migrations (version) VALUES (19);
                PRAGMA user_version = 19;",
            )?;
            tx.commit()
        }
        RATE_BUDGET_SCHEMA_VERSION => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS rate_budgets (
                    provider TEXT NOT NULL,
                    instance TEXT NOT NULL,
                    account TEXT NOT NULL,
                    hourly_limit INTEGER NOT NULL,
                    window_start_ms INTEGER NOT NULL,
                    spent INTEGER NOT NULL,
                    last_remaining INTEGER,
                    remote_limit INTEGER,
                    reset_at_ms INTEGER,
                    reset_at_raw TEXT,
                    updated_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (provider, instance, account)
                );
                "#,
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations (version) VALUES (?1)",
                [version],
            )?;
            tx.execute_batch(&format!("PRAGMA user_version = {version};"))?;
            tx.commit()?;
            Ok(())
        }
        PUSH_SCHEMA_VERSION => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE repo_refs (
                    repository TEXT NOT NULL,
                    name TEXT NOT NULL,
                    oid TEXT NOT NULL,
                    PRIMARY KEY (repository, name)
                );
                CREATE TABLE push_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    repository TEXT NOT NULL,
                    actor TEXT,
                    accepted INTEGER NOT NULL CHECK (accepted IN (0, 1)),
                    git_pid INTEGER
                );
                CREATE UNIQUE INDEX pending_push ON push_records (repository) WHERE accepted = 0;
                CREATE TABLE push_record_refs (
                    push_id INTEGER NOT NULL REFERENCES push_records(id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    old_oid TEXT,
                    new_oid TEXT,
                    PRIMARY KEY (push_id, name)
                );
                CREATE TABLE push_outbox (
                    push_id INTEGER NOT NULL REFERENCES push_records(id),
                    kind TEXT NOT NULL CHECK (kind IN ('notify', 'index')),
                    PRIMARY KEY (push_id, kind)
                );
                INSERT INTO schema_migrations (version) VALUES (21);
                PRAGMA user_version = 21;",
            )?;
            tx.commit()
        }
        MIRROR_SCHEMA_VERSION => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE repository_mirrors (
                    repo_id TEXT PRIMARY KEY NOT NULL,
                    direction TEXT NOT NULL,
                    authority_kind TEXT NOT NULL,
                    remote_address TEXT NOT NULL CHECK (length(remote_address) > 0),
                    local_path TEXT NOT NULL UNIQUE,
                    retention_secs INTEGER NOT NULL CHECK (retention_secs >= 0),
                    state TEXT NOT NULL CHECK (state IN ('never_synced', 'active', 'stopped')),
                    stopped_reason TEXT,
                    last_attempt_at_ms INTEGER,
                    last_success_at_ms INTEGER,
                    last_source_commit_at_ms INTEGER,
                    refs_behind INTEGER CHECK (refs_behind >= 0),
                    lag_reason TEXT,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    CHECK ((direction = 'incoming' AND authority_kind = 'remote')
                        OR (direction = 'outgoing' AND authority_kind = 'local')),
                    CHECK ((state = 'stopped') = (stopped_reason IS NOT NULL))
                );
                CREATE TABLE mirror_retained_commits (
                    id INTEGER PRIMARY KEY,
                    repo_id TEXT NOT NULL REFERENCES repository_mirrors(repo_id),
                    ref_name TEXT NOT NULL,
                    old_oid TEXT NOT NULL,
                    change_kind TEXT NOT NULL,
                    retention_ref TEXT NOT NULL,
                    retained_at_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    UNIQUE (repo_id, retention_ref)
                );
                CREATE INDEX mirror_retained_expiry ON mirror_retained_commits (repo_id, expires_at_ms);
                CREATE TABLE mirror_remote_refs (
                    repo_id TEXT NOT NULL REFERENCES repository_mirrors(repo_id),
                    ref_name TEXT NOT NULL,
                    last_known_oid TEXT NOT NULL,
                    PRIMARY KEY (repo_id, ref_name)
                );
                INSERT INTO schema_migrations (version) VALUES (22);
                PRAGMA user_version = 22;",
            )?;
            tx.commit()
        }
        other => Err(rusqlite::Error::InvalidParameterName(format!(
            "unknown migration version {other}"
        ))),
    }
}

fn create_api_events(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE api_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            source_seq INTEGER NOT NULL
        );
        INSERT INTO api_events (kind, source_seq)
            SELECT 'observation', seq FROM observations ORDER BY seq;
        INSERT INTO api_events (kind, source_seq)
            SELECT 'action', seq FROM action_log ORDER BY seq;
        CREATE TRIGGER api_observation_event AFTER INSERT ON observations BEGIN
            INSERT INTO api_events (kind, source_seq) VALUES ('observation', NEW.seq);
        END;
        CREATE TRIGGER api_action_event AFTER INSERT ON action_log BEGIN
            INSERT INTO api_events (kind, source_seq) VALUES ('action', NEW.seq);
        END;",
    )
}

fn create_action_ledger(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS action_grants (
                    id TEXT PRIMARY KEY,
                    actor TEXT NOT NULL,
                    repository TEXT NOT NULL,
                    max_class TEXT NOT NULL,
                    kinds TEXT NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    rate_limit_count INTEGER NOT NULL,
                    rate_limit_window_ms INTEGER NOT NULL,
                    issued_by TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS action_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    action_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    event_kind TEXT NOT NULL,
                    state TEXT NOT NULL,
                    initiator TEXT NOT NULL,
                    agent TEXT,
                    executor TEXT NOT NULL,
                    account TEXT NOT NULL,
                    grant_id TEXT,
                    detail TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_action_log_action ON action_log (action_id, seq);
                CREATE INDEX IF NOT EXISTS idx_action_log_grant_sends ON action_log (grant_id, created_at_ms)
                    WHERE state = 'sending';",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_review_schema_reads_as_an_empty_inbox_without_migrating() {
        let db = crate::tests::temp_db("readonly-before-reviews");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=8 {
            apply_migration(&mut conn, version).unwrap();
        }
        drop(conn);

        let assert_empty = |version| {
            let store = crate::SqliteStore::open_readonly(&db).unwrap();
            assert!(store.list_review_items().unwrap().is_empty());
            assert!(store.list_review_drafts().unwrap().is_empty());
            assert!(store.get_review_draft("missing").unwrap().is_none());
            assert_eq!(store.schema_version().unwrap(), version);
        };
        assert_empty(8);

        let mut conn = Connection::open(&db).unwrap();
        apply_migration(&mut conn, 9).unwrap();
        migrate_credential_keys(&mut conn, &std::fs::canonicalize(&db).unwrap()).unwrap();
        apply_migration(&mut conn, 11).unwrap();
        apply_migration(&mut conn, 12).unwrap();
        drop(conn);
        assert_empty(12);

        let mut conn = Connection::open(&db).unwrap();
        apply_migration(&mut conn, REVIEW_SCHEMA_VERSION).unwrap();
        apply_migration(&mut conn, CI_EVIDENCE_SCHEMA_VERSION).unwrap();
        conn.execute(
            "INSERT INTO ci_results (provider, instance, repository, reporter_trust)
                VALUES ('github', 'github.com', 'owner/repo', 'unknown')",
            [],
        )
        .unwrap();
        drop(conn);
        let reader = crate::SqliteStore::open_readonly(&db).unwrap();
        assert!(reader.check_input_declaration("lint").unwrap().is_none());
        assert!(!reader.result_reuse_policy("lint").unwrap().enabled);
        assert!(reader.result_reuse_log(None).unwrap().is_empty());
        assert_eq!(reader.schema_version().unwrap(), CI_EVIDENCE_SCHEMA_VERSION);
        drop(reader);

        let store = crate::SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(
            store
                .conn
                .query_row("SELECT count(*) FROM ci_results", [], |row| row
                    .get::<_, u32>(0))
                .unwrap(),
            1
        );
        assert!(store.list_review_items().unwrap().is_empty());
        assert!(store.list_review_drafts().unwrap().is_empty());
        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn migration_ten_retains_the_original_credential_key() {
        let db = crate::tests::temp_db("migration-ten");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=9 {
            apply_migration(&mut conn, version).unwrap();
        }
        conn.execute_batch(
            "DROP TRIGGER api_observation_event;
             DROP TRIGGER api_action_event;
             DROP TABLE api_events;
             INSERT INTO observations VALUES (1, 'github', 'github.com', 'bot', 'pull/42', 1, 1, 'digest', '{}');",
        ).unwrap();
        let account = forge_core::account::AccountId::new("github", "github.com", "42").unwrap();
        conn.execute(
            "INSERT INTO profile_accounts VALUES (?1, 'github', 'github.com', 1, 1)",
            [account.to_string()],
        )
        .unwrap();
        drop(conn);
        let mut legacy = std::fs::canonicalize(&db)
            .unwrap()
            .into_os_string()
            .into_encoded_bytes();
        legacy.push(0);
        legacy.extend(account.to_string().bytes());
        let store = crate::SqliteStore::open(&db).unwrap();
        assert_eq!(
            store.account_credential_key(&account).unwrap(),
            Some(sha256_hex(&legacy))
        );
        let events = store.api_events_after(0, 10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].changed_id, "pull/42");
        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn migration_seven_preserves_v6_queue_metadata_and_starts_enabled() {
        let db = crate::tests::temp_db("migration-seven");
        let mut connection = Connection::open(&db).unwrap();
        for version in 1..=6 {
            apply_migration(&mut connection, version).unwrap();
        }
        connection
            .execute(
                "INSERT INTO queue_pauses VALUES ('owner/repo', 123, 'incident', 'host time')",
                [],
            )
            .unwrap();
        drop(connection);
        let store = crate::SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(backup_path_for(&db, 6).exists());
        assert!(!backup_path_for(&db, 7).exists());
        assert!(!store.is_automation_stopped().unwrap());
        assert_eq!(
            store.list_queue_pauses().unwrap()[0]
                .host_paused_at
                .as_deref(),
            Some("host time")
        );
        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn migration_twelve_adds_credential_refs_without_resetting_the_api_event_feed() {
        let db = crate::tests::temp_db("migration-twelve");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=9 {
            apply_migration(&mut conn, version).unwrap();
        }
        migrate_credential_keys(&mut conn, &std::fs::canonicalize(&db).unwrap()).unwrap();
        apply_migration(&mut conn, 11).unwrap();
        let account = forge_core::account::AccountId::new("github", "github.com", "42").unwrap();
        conn.execute(
            "INSERT INTO profile_accounts (id, provider, instance, active, credential_key)
             VALUES (?1, 'github', 'github.com', 1, 'profile-key')",
            [account.to_string()],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO observations VALUES (1, 'github', 'github.com', 'bot', 'pull/42', 1, 1, 'digest', '{}');",
        )
        .unwrap();
        drop(conn);

        let store = crate::SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(backup_path_for(&db, 11).exists());
        assert!(store.credential_refs().unwrap().is_empty());
        assert_eq!(
            store.account_credential_key(&account).unwrap().as_deref(),
            Some("profile-key")
        );
        let events = store.api_events_after(0, 10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "observation");
        assert_eq!(events[0].source_seq, 1);
        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn migration_eight_backfills_events_without_resetting_automation_state() {
        let db = crate::tests::temp_db("migration-eight");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=7 {
            apply_migration(&mut conn, version).unwrap();
        }
        conn.execute_batch(
            "UPDATE automation_state SET stopped = 1, generation = 3 WHERE singleton = 1;
             INSERT INTO observations VALUES (1, 'github', 'github.com', 'bot', 'pull/42', 1, 1, 'digest', '{}');
             INSERT INTO action_log VALUES (1, 'action-1', 'key', 'confirmed', 'confirmed',
                 'bot', NULL, 'sup', 'login', NULL, 'confirmed', 2);",
        )
        .unwrap();
        drop(conn);

        let store = crate::SqliteStore::open(&db).unwrap();
        assert!(store.is_automation_stopped().unwrap());
        assert_eq!(store.automation_generation().unwrap(), 3);
        assert!(backup_path_for(&db, 7).exists());
        let events = store.api_events_after(0, 10).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(
            (
                events[0].seq,
                events[0].kind.as_str(),
                events[0].changed_id.as_str()
            ),
            (1, "observation", "pull/42")
        );
        assert_eq!(
            (
                events[1].seq,
                events[1].kind.as_str(),
                events[1].changed_id.as_str()
            ),
            (2, "action", "action-1")
        );
        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn migration_six_preserves_action_grants_and_queue_pauses() {
        let db = crate::tests::temp_db("migration-six");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=5 {
            apply_migration(&mut conn, version).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO action_grants VALUES ('grant', 'bot', 'org/repo', 'A1', '[]', 9, 1, 1, 'human', 0);
             INSERT INTO queue_pauses VALUES ('org/repo', 123, 'incident', NULL);",
        ).unwrap();
        drop(conn);

        let claims = crate::SqliteStore::open_claims(&db).unwrap();
        assert!(claims.list_claims(0).unwrap().is_empty());
        let store = crate::SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(store.list_grants().unwrap().len(), 1);
        assert_eq!(
            store.queue_pause("org/repo").unwrap().unwrap().deadline_ms,
            123
        );
        let backup = Connection::open(backup_path_for(&db, 5)).unwrap();
        assert_eq!(read_user_version(&backup).unwrap(), 5);
        drop((claims, store, backup));
        crate::tests::cleanup(&db);
    }

    #[test]
    fn migrating_the_preview_queue_schema_preserves_an_active_pause() {
        for version in [2, 4] {
            assert_queue_preview_upgrade(version);
        }
    }

    fn assert_queue_preview_upgrade(version: u32) {
        let db = crate::tests::temp_db("queue-preview-migration");
        let mut connection = Connection::open(&db).unwrap();
        apply_migration(&mut connection, 1).unwrap();
        if version == 4 {
            for version in 2..=3 {
                apply_migration(&mut connection, version).unwrap();
            }
        }
        connection
            .execute_batch(&format!(
                "CREATE TABLE queue_pauses (
                repository TEXT PRIMARY KEY COLLATE NOCASE,
                deadline_ms INTEGER NOT NULL,
                reason TEXT NOT NULL,
                host_paused_at TEXT
            );
            INSERT INTO queue_pauses VALUES ('owner/repo', 123, 'incident', 'host timestamp');
            INSERT INTO schema_migrations (version) VALUES ({version});
            PRAGMA user_version = {version};"
            ))
            .unwrap();
        drop(connection);

        let reader = crate::SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(reader.queue_pause_warnings().unwrap().len(), 1);
        drop(reader);

        let store = crate::SqliteStore::open(&db).unwrap();
        let pause = store.queue_pause("owner/repo").unwrap().unwrap();
        assert_eq!(pause.host_paused_at.as_deref(), Some("host timestamp"));
        assert_eq!(pause.deadline_ms, 123);
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(store.list_grants().unwrap().is_empty());
        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn migration_four_preserves_rehearsal_cache_on_main() {
        let db = crate::tests::temp_db("migration-four-main");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=3 {
            apply_migration(&mut conn, version).unwrap();
        }
        conn.execute_batch("INSERT INTO rehearsal_cache VALUES ('pair', 'left', 'right', 'attrs', 1, 'tree', '[]', 0);").unwrap();
        drop(conn);

        let store = crate::SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(store.list_grants().unwrap().is_empty());
        let backup = Connection::open(backup_path_for(&db, 3)).unwrap();
        assert_eq!(read_user_version(&backup).unwrap(), 3);
        for conn in [&store.conn, &backup] {
            let tree: String = conn
                .query_row(
                    "SELECT tree_oid FROM rehearsal_cache WHERE attributes = 'attrs'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(tree, "tree");
        }
        drop((store, backup));
        crate::tests::cleanup(&db);
    }

    #[test]
    fn migration_eighteen_preserves_prior_evidence_and_backs_up_v17() {
        let db = crate::tests::temp_db("migration-runner");
        let store = crate::SqliteStore::open(&db).unwrap();
        store
            .conn
            .execute_batch(
                "DROP TABLE IF EXISTS mirror_remote_refs;
             DROP TABLE IF EXISTS mirror_retained_commits;
             DROP TABLE IF EXISTS repository_mirrors;
             DROP TABLE IF EXISTS push_outbox;
             DROP TABLE IF EXISTS push_record_refs;
             DROP TABLE IF EXISTS push_records;
             DROP TABLE IF EXISTS repo_refs;
             DROP TABLE IF EXISTS rate_budgets;
             DROP TABLE runner_report_deliveries;
             DROP TABLE runner_job_logs;
             DROP TABLE runner_jobs;
             DROP TABLE runners;
             DELETE FROM schema_migrations WHERE version > 17;
             PRAGMA user_version = 17;
             INSERT INTO ci_results (provider, instance, repository, reporter_trust)
             VALUES ('github', 'github.com', 'owner/repo', 'trusted');
             INSERT INTO result_reuse_log (check_name, source_result_id, source_tree, target_tree, matched_inputs)
             VALUES ('build', 'result-1', 'source', 'target', '[]');
             INSERT INTO dispatched_runs (id, idempotency_key, repository, workflow, target_ref, head_sha,
                 runner_label, destination_id, status, created_at_ms, updated_at_ms)
             VALUES ('dispatch-1', 'key', 'owner/repo', 'check.yml', 'refs/heads/main', 'head',
                 'linux', 'destination', 'queued', 1, 1);
             INSERT INTO spending_credits (provider, account, balance, expires_at_ms)
             VALUES ('github', 'owner', 10, 100);",
            )
            .unwrap();
        drop(store);

        let store = crate::SqliteStore::open(&db).unwrap();
        let backup = Connection::open(backup_path_for(&db, BUDGET_SCHEMA_VERSION)).unwrap();
        assert_eq!(read_user_version(&backup).unwrap(), BUDGET_SCHEMA_VERSION);
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(
            store
                .conn
                .query_row("SELECT repository FROM ci_results", [], |r| r
                    .get::<_, String>(0))
                .unwrap(),
            "owner/repo"
        );
        assert!(store.list_runners().unwrap().is_empty());
        assert!(store.list_runner_jobs().unwrap().is_empty());
        assert_eq!(
            store
                .conn
                .query_row("SELECT source_result_id FROM result_reuse_log", [], |r| {
                    r.get::<_, String>(0)
                })
                .unwrap(),
            "result-1"
        );
        assert_eq!(
            store
                .conn
                .query_row("SELECT id FROM dispatched_runs", [], |r| r
                    .get::<_, String>(0))
                .unwrap(),
            "dispatch-1"
        );
        assert_eq!(
            store
                .conn
                .query_row("SELECT balance FROM spending_credits", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            10
        );
        drop((store, backup));
        crate::tests::cleanup(&db);
    }

    #[test]
    fn migration_four_preserves_data_from_the_action_branch_schema() {
        let db = crate::tests::temp_db("migration-four-actions");
        let mut conn = Connection::open(&db).unwrap();
        apply_migration(&mut conn, 1).unwrap();
        apply_migration(&mut conn, 4).unwrap();
        conn.execute_batch(
            "UPDATE schema_migrations SET version = 2 WHERE version = 4;
             PRAGMA user_version = 2;
             INSERT INTO action_grants VALUES ('grant', 'agent', 'org/repo', 'A1', 'add_label', 30, 1, 1, 'person', 0);",
        ).unwrap();
        drop(conn);

        let store = crate::SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(store.get_grant("grant").unwrap().unwrap().actor, "agent");
        assert!(
            store
                .conn
                .prepare("SELECT attributes FROM rehearsal_cache")
                .is_ok()
        );
        let backup = Connection::open(backup_path_for(&db, 2)).unwrap();
        assert_eq!(read_user_version(&backup).unwrap(), 2);
        drop((store, backup));
        crate::tests::cleanup(&db);
    }

    #[test]
    fn migration_two_preserves_v1_data_and_backup() {
        let db = crate::tests::temp_db("migration-two");
        let mut connection = Connection::open(&db).unwrap();
        apply_migration(&mut connection, 1).unwrap();
        connection
            .execute_batch("INSERT INTO view_meta VALUES (1, 7, 0);")
            .unwrap();
        drop(connection);
        let store = crate::SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let backup = Connection::open(backup_path_for(&db, 1)).unwrap();
        assert_eq!(read_user_version(&backup).unwrap(), 1);
        for conn in [&backup, &store.conn] {
            assert_eq!(
                conn.query_row("SELECT view_version FROM view_meta", [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                7
            );
        }
        drop((store, backup));
        crate::tests::cleanup(&db);
    }

    fn list_dir_file_names(db: &Path) -> Vec<String> {
        let mut names = std::fs::read_dir(db.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    fn assert_no_temp_backup_files(db: &Path) {
        let temp_files: Vec<String> = list_dir_file_names(db)
            .into_iter()
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(
            temp_files.is_empty(),
            "expected no staged temp backup files, found {temp_files:?}"
        );
    }

    #[cfg(unix)]
    fn assert_mode_0600(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o600,
            "expected 0o600 permissions on {}, got {mode:#o}",
            path.display()
        );
    }

    #[test]
    fn online_backup_captures_committed_wal_rows_while_readonly_reader_is_active() {
        let db = crate::tests::temp_db("wal-active-reader");
        let mut writer = Connection::open(&db).unwrap();
        writer
            .execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;")
            .unwrap();
        apply_migration(&mut writer, 1).unwrap();
        writer
            .execute_batch(
                "INSERT INTO observations (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
                 VALUES ('github', 'github.com', 'acct-1', 'pr/initial', 10, 10, 'd1', '{\"step\":1}');",
            )
            .unwrap();

        // Hold an active WAL read transaction via open_readonly so a WAL
        // truncate checkpoint cannot advance past this read mark.
        let reader = crate::SqliteStore::open_readonly(&db).unwrap();
        reader.conn.execute_batch("BEGIN;").unwrap();
        let initial_count: i64 = reader
            .conn
            .query_row("SELECT count(*) FROM observations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(initial_count, 1);

        // Commit additional rows into the WAL while the reader holds its read mark.
        writer
            .execute_batch(
                "INSERT INTO observations (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
                 VALUES ('github', 'github.com', 'acct-1', 'pr/wal-only', 20, 20, 'd2', '{\"step\":2}');",
            )
            .unwrap();
        drop(writer);

        // Upgrade while the read-only connection still holds its active read transaction.
        let store = crate::SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(store.observation_count().unwrap(), 2);

        let backup_path = backup_path_for(&db, 1);
        assert!(backup_path.exists());
        #[cfg(unix)]
        assert_mode_0600(&backup_path);
        assert_no_temp_backup_files(&db);

        let backup_conn =
            Connection::open_with_flags(&backup_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert_eq!(read_user_version(&backup_conn).unwrap(), 1);
        let integrity: String = backup_conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
        let backup_ids: Vec<String> = {
            let mut stmt = backup_conn
                .prepare("SELECT native_id FROM observations ORDER BY seq")
                .unwrap();
            stmt.query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        assert_eq!(backup_ids, vec!["pr/initial", "pr/wal-only"]);

        reader.conn.execute_batch("COMMIT;").unwrap();
        drop((backup_conn, reader, store));
        crate::tests::cleanup(&db);
    }

    #[test]
    fn multi_version_upgrade_creates_single_starting_backup_only() {
        let db = crate::tests::temp_db("single-backup-multi-step");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=6 {
            apply_migration(&mut conn, version).unwrap();
        }
        drop(conn);

        let store = crate::SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);

        let backups: Vec<String> = list_dir_file_names(&db)
            .into_iter()
            .filter(|name| name.contains(".bak-v"))
            .collect();
        assert_eq!(backups, vec!["forge.db.bak-v6"]);
        #[cfg(unix)]
        assert_mode_0600(&backup_path_for(&db, 6));
        assert_no_temp_backup_files(&db);

        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn pre_existing_backup_is_preserved_and_collision_writes_sibling() {
        let db = crate::tests::temp_db("backup-collision");
        let mut conn = Connection::open(&db).unwrap();
        apply_migration(&mut conn, 1).unwrap();
        conn.execute_batch("INSERT INTO view_meta VALUES (1, 42, 0);")
            .unwrap();
        drop(conn);

        let existing_backup = backup_path_for(&db, 1);
        let sentinel = b"existing-operator-backup-sentinel";
        std::fs::write(&existing_backup, sentinel).unwrap();

        let store = crate::SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);

        // Original backup bytes must remain untouched.
        assert_eq!(std::fs::read(&existing_backup).unwrap(), sentinel);

        // A distinct .bak-v1 sibling must exist with the valid pre-upgrade snapshot.
        let sibling = backup_candidate_path(&db, 1, 1);
        assert!(sibling.exists(), "expected sibling backup at {sibling:?}");
        #[cfg(unix)]
        assert_mode_0600(&sibling);
        assert_no_temp_backup_files(&db);

        let backup_conn =
            Connection::open_with_flags(&sibling, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert_eq!(read_user_version(&backup_conn).unwrap(), 1);
        assert_eq!(
            backup_conn
                .query_row("SELECT view_version FROM view_meta", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            42
        );

        drop((backup_conn, store));
        crate::tests::cleanup(&db);
    }

    #[test]
    fn sqlite_full_during_migration_returns_disk_full() {
        let db = crate::tests::temp_db("migration-disk-full");
        let mut conn = Connection::open(&db).unwrap();
        apply_migration(&mut conn, 1).unwrap();

        let current_pages: i64 = conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap();
        conn.pragma_update(None, "max_page_count", current_pages)
            .unwrap();

        let err = migrate(&mut conn, &db).unwrap_err();
        assert!(
            matches!(err, StoreError::DiskFull { .. }),
            "expected StoreError::DiskFull, got {err:?}"
        );
        assert!(backup_path_for(&db, 1).exists());
        assert_no_temp_backup_files(&db);

        let storage_full = map_backup_io_error(std::io::Error::from(ErrorKind::StorageFull));
        assert!(matches!(storage_full, StoreError::DiskFull { .. }));

        drop(conn);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn failed_staged_backup_guard_removes_temp_file() {
        let db = crate::tests::temp_db("staged-guard-cleanup");
        let staged_path = {
            let guard = create_staged_backup_file(&db, 1).unwrap();
            let path = guard.path().to_path_buf();
            assert!(path.exists());
            #[cfg(unix)]
            assert_mode_0600(&path);
            path
        };
        assert!(!staged_path.exists());
        assert_no_temp_backup_files(&db);
        crate::tests::cleanup(&db);
    }
}
