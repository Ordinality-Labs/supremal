//! Numbered SQLite migrations with pre-migration backups.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, params};

use crate::error::StoreError;
use crate::records::{RecordKind, sha256_hex};

/// Current schema version understood by this build.
pub const CURRENT_SCHEMA_VERSION: u32 = CLAIM_RELEASE_AND_REPO_NORMALIZATION_SCHEMA_VERSION;

pub(crate) const CLAIM_RELEASE_AND_REPO_NORMALIZATION_SCHEMA_VERSION: u32 = 25;
pub(crate) const CLAIM_TARGET_NORMALIZATION_SCHEMA_VERSION: u32 = 24;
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
    let file_name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("supremal.db");
    db_path.with_file_name(format!("{file_name}.bak-v{from_version}"))
}

/// Apply all pending numbered migrations, creating a backup before each step on
/// an existing database.
pub(crate) fn migrate(conn: &mut Connection, db_path: &Path) -> Result<(), StoreError> {
    let current = read_user_version(conn)?;
    if current > CURRENT_SCHEMA_VERSION {
        return Err(StoreError::SchemaTooNew {
            found: current,
            supported: CURRENT_SCHEMA_VERSION,
        });
    }

    let mut version = current;
    while version < CURRENT_SCHEMA_VERSION {
        let next = version + 1;
        if current > 0 {
            let backup = backup_path_for(db_path, version);
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            std::fs::copy(db_path, &backup)?;
        }
        let result = if next == 10 {
            let canonical = std::fs::canonicalize(db_path)?;
            migrate_credential_keys(conn, &canonical)
        } else {
            apply_migration(conn, next)
        };
        result.map_err(|err| StoreError::Migration {
            version: next,
            message: err.to_string(),
        })?;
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
        CLAIM_TARGET_NORMALIZATION_SCHEMA_VERSION => migrate_claim_targets(conn),
        CLAIM_RELEASE_AND_REPO_NORMALIZATION_SCHEMA_VERSION => {
            migrate_claim_release_and_repositories(conn)
        }
        other => Err(rusqlite::Error::InvalidParameterName(format!(
            "unknown migration version {other}"
        ))),
    }
}

fn migrate_claim_targets(conn: &mut Connection) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;

    let delegations = {
        let mut stmt = tx.prepare("SELECT id, target FROM delegations")?;
        stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?
    };
    for (id, target) in delegations {
        let normalized = target.trim().to_ascii_lowercase();
        if normalized != target {
            tx.execute(
                "UPDATE delegations SET target = ?1 WHERE id = ?2",
                params![normalized, id],
            )?;
        }
    }

    let claims = {
        let mut stmt = tx.prepare("SELECT id, target FROM claims")?;
        stmt.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?
    };
    for (id, target) in claims {
        let normalized = target.trim().to_ascii_lowercase();
        if normalized != target {
            tx.execute(
                "UPDATE claims SET target = ?1 WHERE id = ?2",
                params![normalized, id],
            )?;
        }
    }

    let attempts = {
        let mut stmt = tx.prepare("SELECT repository, target, attempts FROM incident_attempts")?;
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?
    };
    let mut merged: BTreeMap<(String, String), i64> = BTreeMap::new();
    let mut attempts_changed = false;
    for (repository, target, count) in attempts {
        let normalized = target.trim().to_ascii_lowercase();
        if normalized != target {
            attempts_changed = true;
        }
        let key = (repository, normalized);
        if let Some(existing) = merged.get_mut(&key) {
            *existing = existing.saturating_add(count);
            attempts_changed = true;
        } else {
            merged.insert(key, count);
        }
    }
    if attempts_changed {
        tx.execute("DELETE FROM incident_attempts", [])?;
        for ((repository, target), count) in merged {
            tx.execute(
                "INSERT INTO incident_attempts (repository, target, attempts) VALUES (?1, ?2, ?3)",
                params![repository, target, count],
            )?;
        }
    }

    tx.execute_batch(
        "INSERT OR IGNORE INTO schema_migrations (version) VALUES (24);
         PRAGMA user_version = 24;",
    )?;
    tx.commit()
}

fn migrate_claim_release_and_repositories(conn: &mut Connection) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;

    let has_released_at = {
        let mut stmt = tx.prepare("PRAGMA table_info(claims)")?;
        let cols = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        cols.iter().any(|col| col == "released_at_ms")
    };
    if !has_released_at {
        tx.execute_batch("ALTER TABLE claims ADD COLUMN released_at_ms INTEGER;")?;
    }

    let delegations = {
        let mut stmt = tx.prepare("SELECT id, repository, target FROM delegations")?;
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?
    };
    for (id, repository, target) in delegations {
        let norm_repo = repository.trim().to_ascii_lowercase();
        let norm_target = target.trim().to_ascii_lowercase();
        if norm_repo != repository || norm_target != target {
            tx.execute(
                "UPDATE delegations SET repository = ?1, target = ?2 WHERE id = ?3",
                params![norm_repo, norm_target, id],
            )?;
        }
    }

    let claims = {
        let mut stmt = tx.prepare("SELECT id, repository, target FROM claims")?;
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?
    };
    for (id, repository, target) in claims {
        let norm_repo = repository.trim().to_ascii_lowercase();
        let norm_target = target.trim().to_ascii_lowercase();
        if norm_repo != repository || norm_target != target {
            tx.execute(
                "UPDATE claims SET repository = ?1, target = ?2 WHERE id = ?3",
                params![norm_repo, norm_target, id],
            )?;
        }
    }

    let attempts = {
        let mut stmt = tx.prepare("SELECT repository, target, attempts FROM incident_attempts")?;
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?
    };
    let mut merged: BTreeMap<(String, String), i64> = BTreeMap::new();
    let mut attempts_changed = false;
    for (repository, target, count) in attempts {
        let norm_repo = repository.trim().to_ascii_lowercase();
        let norm_target = target.trim().to_ascii_lowercase();
        if norm_repo != repository || norm_target != target {
            attempts_changed = true;
        }
        let key = (norm_repo, norm_target);
        if let Some(existing) = merged.get_mut(&key) {
            *existing = existing.saturating_add(count);
            attempts_changed = true;
        } else {
            merged.insert(key, count);
        }
    }
    if attempts_changed {
        tx.execute("DELETE FROM incident_attempts", [])?;
        for ((repository, target), count) in merged {
            tx.execute(
                "INSERT INTO incident_attempts (repository, target, attempts) VALUES (?1, ?2, ?3)",
                params![repository, target, count],
            )?;
        }
    }

    // Deterministically deduplicate active claims that collapsed onto the same
    // normalized work key without deleting rows (preserving claim_takeovers FKs).
    let active_claims = {
        let mut stmt = tx.prepare(
            "SELECT id, scope, repository, target, owner, owner_role, expires_at_ms, heartbeat_at_ms
             FROM claims WHERE released_at_ms IS NULL",
        )?;
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?
    };
    type ClaimGroupKey = (String, String, String, Option<String>);
    type ClaimLeaseRank = (i64, i64, i64);
    let mut groups: BTreeMap<ClaimGroupKey, Vec<ClaimLeaseRank>> = BTreeMap::new();
    for (id, scope, repository, target, owner, owner_role, expires_at_ms, heartbeat_at_ms) in
        active_claims
    {
        let owner_key = if scope == "incident" {
            None
        } else if owner_role == "agent" {
            Some(owner)
        } else {
            continue;
        };
        groups
            .entry((scope, repository, target, owner_key))
            .or_default()
            .push((expires_at_ms, heartbeat_at_ms, id));
    }
    for mut rows in groups.into_values() {
        if rows.len() <= 1 {
            continue;
        }
        // Keep the single freshest claim (highest expires_at_ms, heartbeat_at_ms, id).
        rows.sort_unstable_by(|a, b| b.cmp(a));
        for &(_expires_at_ms, heartbeat_at_ms, id) in &rows[1..] {
            tx.execute(
                "UPDATE claims SET released_at_ms = ?1, expires_at_ms = MIN(expires_at_ms, ?1)
                 WHERE id = ?2",
                params![heartbeat_at_ms, id],
            )?;
        }
    }

    tx.execute_batch(
        "INSERT OR IGNORE INTO schema_migrations (version) VALUES (25);
         PRAGMA user_version = 25;",
    )?;
    tx.commit()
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

        let store = crate::SqliteStore::open_for_test(&db).unwrap();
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
        let store = crate::SqliteStore::open_for_test(&db).unwrap();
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
        let store = crate::SqliteStore::open_for_test(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(backup_path_for(&db, 7).exists());
        assert!(backup_path_for(&db, 6).exists());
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

        let store = crate::SqliteStore::open_for_test(&db).unwrap();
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

        let store = crate::SqliteStore::open_for_test(&db).unwrap();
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

        let store = crate::SqliteStore::open_for_test(&db).unwrap();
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

        let store = crate::SqliteStore::open_for_test(&db).unwrap();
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
        let store = crate::SqliteStore::open_for_test(&db).unwrap();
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

        let store = crate::SqliteStore::open_for_test(&db).unwrap();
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

        let store = crate::SqliteStore::open_for_test(&db).unwrap();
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
        let store = crate::SqliteStore::open_for_test(&db).unwrap();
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

    #[test]
    fn migration_twenty_four_normalizes_claim_targets_and_merges_incident_attempts() {
        let db = crate::tests::temp_db("migration-claim-targets");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=9 {
            apply_migration(&mut conn, version).unwrap();
        }
        migrate_credential_keys(&mut conn, &std::fs::canonicalize(&db).unwrap()).unwrap();
        for version in 11..=HOSTED_REPOS_SCHEMA_VERSION {
            apply_migration(&mut conn, version).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO delegations
                (id, agent, scope, repository, target, issued_by, issued_at_ms, expires_at_ms, max_attempts, attempts_used)
             VALUES
                ('d-legacy', 'agent-a', 'incident', 'org/repo', ' INC-42 ', 'oncall', 0, 100, 3, 1);
             INSERT INTO claims
                (scope, repository, target, owner, owner_role, delegation_id, expires_at_ms, heartbeat_at_ms)
             VALUES
                ('incident', 'org/repo', ' INC-42 ', 'agent-a', 'agent', 'd-legacy', 50, 1);
             INSERT INTO incident_attempts (repository, target, attempts)
             VALUES
                ('org/repo', 'INC-42', 1),
                ('org/repo', ' inc-42 ', 1),
                ('org/repo', '\tInc-99\n', 1);",
        )
        .unwrap();
        drop(conn);

        let store = crate::SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(backup_path_for(&db, HOSTED_REPOS_SCHEMA_VERSION).exists());
        let delegation_target: String = store
            .conn
            .query_row(
                "SELECT target FROM delegations WHERE id = 'd-legacy'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(delegation_target, "inc-42");
        let claim_target: String = store
            .conn
            .query_row(
                "SELECT target FROM claims WHERE delegation_id = 'd-legacy'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(claim_target, "inc-42");
        let mut stmt = store
            .conn
            .prepare("SELECT target, attempts FROM incident_attempts ORDER BY target")
            .unwrap();
        let rows: Vec<(String, i64)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows, vec![("inc-42".into(), 2), ("inc-99".into(), 1)]);
        drop(stmt);
        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn migration_twenty_five_normalizes_repositories_merges_attempts_and_deduplicates_claims() {
        let db = crate::tests::temp_db("migration-claim-release-repo");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=9 {
            apply_migration(&mut conn, version).unwrap();
        }
        migrate_credential_keys(&mut conn, &std::fs::canonicalize(&db).unwrap()).unwrap();
        for version in 11..=CLAIM_TARGET_NORMALIZATION_SCHEMA_VERSION {
            apply_migration(&mut conn, version).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO delegations
                (id, agent, scope, repository, target, issued_by, issued_at_ms, expires_at_ms, max_attempts, attempts_used)
             VALUES
                ('d-a', 'agent-a', 'incident', ' Org/Repo ', 'inc-42', 'oncall', 0, 500, 3, 1),
                ('d-b', 'agent-b', 'incident', 'org/repo', 'inc-42', 'oncall', 0, 500, 3, 1);
             INSERT INTO claims
                (id, scope, repository, target, owner, owner_role, delegation_id, expires_at_ms, heartbeat_at_ms)
             VALUES
                (1, 'incident', ' Org/Repo ', 'inc-42', 'agent-a', 'agent', 'd-a', 100, 10),
                (2, 'incident', 'ORG/REPO', 'inc-42', 'agent-b', 'agent', 'd-b', 200, 20);
             INSERT INTO claim_takeovers
                (seq, claim_id, previous_owner, previous_role, human, at_ms)
             VALUES
                (1, 1, 'agent-a', 'agent', 'oncall', 15);
             INSERT INTO incident_attempts (repository, target, attempts)
             VALUES
                (' Org/Repo ', 'inc-42', 1),
                ('ORG/REPO', 'inc-42', 1),
                ('Other/Repo', 'inc-7', 1);",
        )
        .unwrap();
        drop(conn);

        let store = crate::SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(backup_path_for(&db, CLAIM_TARGET_NORMALIZATION_SCHEMA_VERSION).exists());

        // Delegations normalized.
        let mut stmt = store
            .conn
            .prepare("SELECT id, repository FROM delegations ORDER BY id")
            .unwrap();
        let delegations: Vec<(String, String)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            delegations,
            vec![
                ("d-a".into(), "org/repo".into()),
                ("d-b".into(), "org/repo".into()),
            ]
        );
        drop(stmt);

        // Incident attempts normalized and summed.
        let mut stmt = store
            .conn
            .prepare("SELECT repository, target, attempts FROM incident_attempts ORDER BY repository, target")
            .unwrap();
        let attempts: Vec<(String, String, i64)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            attempts,
            vec![
                ("org/repo".into(), "inc-42".into(), 2),
                ("other/repo".into(), "inc-7".into(), 1),
            ]
        );
        drop(stmt);

        // Claims normalized, older duplicate marked released, FK in claim_takeovers preserved.
        let mut stmt = store
            .conn
            .prepare("SELECT id, repository, released_at_ms FROM claims ORDER BY id")
            .unwrap();
        let claims: Vec<(i64, String, Option<i64>)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            claims,
            vec![
                (1, "org/repo".into(), Some(10)),
                (2, "org/repo".into(), None),
            ]
        );
        drop(stmt);

        let takeover_count: i64 = store
            .conn
            .query_row(
                "SELECT count(*) FROM claim_takeovers WHERE claim_id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(takeover_count, 1);
        assert!(store.integrity_check().unwrap());
        drop(store);
        crate::tests::cleanup(&db);
    }
}
