use std::fs;
#[cfg(target_os = "linux")]
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(target_os = "linux")]
use forge_store::CURRENT_SCHEMA_VERSION;
use forge_store::{ObservationInput, SqliteStore, StoreError, sha256_hex};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("sup-fault-{label}-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn obs(native_id: &str, payload: &str, at_ms: i64) -> ObservationInput {
    ObservationInput {
        provider: "github".to_owned(),
        instance: "github.com".to_owned(),
        account: "acct-1".to_owned(),
        native_id: native_id.to_owned(),
        observed_at_ms: at_ms,
        occurred_at_ms: at_ms,
        payload_digest: sha256_hex(payload.as_bytes()),
        payload: payload.to_owned(),
    }
}

fn sidecar_path(db: &Path, suffix: &str) -> PathBuf {
    let mut os = db.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn writer_lock_path(db: &Path) -> PathBuf {
    let file_name = db
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("supremal.db");
    db.with_file_name(format!("{file_name}.writer.lock"))
}

fn burst_payload(i: i64) -> String {
    let pad = "a".repeat(2048);
    format!(r#"{{"seq":{i},"pad":"{pad}"}}"#)
}

#[test]
fn sigkill_wal_writer_worker() {
    let Some(db) = std::env::var_os("SUP_SIGKILL_WAL_DB") else {
        return;
    };
    let mut store = SqliteStore::open(PathBuf::from(db)).unwrap();
    let mut stdout = std::io::stdout().lock();
    for i in 0..500_i64 {
        let payload = burst_payload(i);
        store
            .append_observation(&obs(&format!("pr/{i}"), &payload, 1_000 + i))
            .unwrap();
        writeln!(stdout, "COMMITTED {}", i + 1).unwrap();
        stdout.flush().unwrap();
        if i >= 29 {
            std::thread::park_timeout(Duration::from_millis(5));
        }
    }
    // Never drop `store` cleanly; hold the writer lock until killed.
    std::mem::forget(store);
    loop {
        std::thread::park_timeout(Duration::from_millis(50));
    }
}

#[test]
fn sigkill_mid_burst_recovers_uncheckpointed_wal_without_loss() {
    let temp = TempDir::new("sigkill-wal");
    let db = temp.path().join("wal.db");
    let wal = sidecar_path(&db, "-wal");
    let lock = writer_lock_path(&db);

    let mut child = ChildGuard(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "sigkill_wal_writer_worker", "--nocapture"])
            .env("SUP_SIGKILL_WAL_DB", &db)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );

    let stdout = child.0.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut committed = 0_i64;
    let mut line = String::new();
    while committed < 30 {
        line.clear();
        let read = reader.read_line(&mut line).unwrap();
        assert!(read > 0, "worker exited before committing 30 records");
        if let Some(rest) = line.trim().strip_prefix("COMMITTED ") {
            committed = rest.parse().unwrap();
        }
    }

    assert!(
        fs::metadata(&wal).map(|m| m.len()).unwrap_or(0) > 0,
        "expected uncheckpointed WAL file before kill"
    );

    // On Unix this sends SIGKILL; on Windows it calls TerminateProcess.
    child.0.kill().unwrap();
    let status = child.0.wait().unwrap();
    assert!(
        !status.success(),
        "killed worker unexpectedly exited cleanly: {status}"
    );

    assert!(
        lock.exists(),
        "stale writer lock file should remain on disk"
    );
    assert!(
        fs::metadata(&wal).map(|m| m.len()).unwrap_or(0) > 0,
        "uncheckpointed WAL should still be present prior to recovery"
    );

    let mut recovered = SqliteStore::open(&db).unwrap();
    assert!(recovered.integrity_check().unwrap());

    let total = recovered.observation_count().unwrap();
    assert!(
        total >= committed,
        "lost committed records: expected >= {committed}, got {total}"
    );
    assert!(
        total <= committed + 5,
        "unexpected record inflation: committed={committed}, recovered={total}"
    );

    let rows = recovered.list_observations().unwrap();
    assert_eq!(rows.len() as i64, total);
    for (idx, row) in rows.iter().take(committed as usize).enumerate() {
        let i = idx as i64;
        let expected_payload = burst_payload(i);
        assert_eq!(row.native_id, format!("pr/{i}"));
        assert_eq!(row.payload, expected_payload);
        assert_eq!(row.payload_digest, sha256_hex(expected_payload.as_bytes()));
    }

    // Subsequent writes work cleanly after WAL recovery.
    let appended = recovered
        .append_observation(&obs("pr/after-recovery", r#"{"ok":true}"#, 9_999))
        .unwrap();
    assert!(appended.is_some());
    assert_eq!(recovered.observation_count().unwrap(), total + 1);
    assert!(recovered.integrity_check().unwrap());
}

#[cfg(unix)]
#[test]
fn rlimit_fsize_worker() {
    let Some(db) = std::env::var_os("SUP_RLIMIT_FSIZE_DB") else {
        return;
    };
    let db = PathBuf::from(db);
    let mut store = SqliteStore::open(&db).unwrap();
    store
        .append_observation(&obs("pr/seed", r#"{"seed":true}"#, 1))
        .unwrap();

    // Ignore SIGXFSZ so write() returns EFBIG instead of terminating the process.
    // Cap RLIMIT_FSIZE just above the current main DB size so a large WAL write fails.
    let db_len = fs::metadata(&db).map(|m| m.len()).unwrap_or(64 * 1024);
    let cap = db_len.saturating_add(16 * 1024);
    // SAFETY: `signal` with `SIG_IGN` and `setrlimit(RLIMIT_FSIZE, ...)` are standard POSIX calls.
    unsafe {
        libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        let limit = libc::rlimit {
            rlim_cur: cap,
            rlim_max: cap,
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &raw const limit), 0);
    }

    let big_payload = "x".repeat(256 * 1024);
    let err = store
        .append_observation(&obs("pr/too-big", &big_payload, 2))
        .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::DiskFull { .. } | StoreError::Backend { .. } | StoreError::Io(_)
        ),
        "expected DiskFull/IO/Backend error under RLIMIT_FSIZE, got {err:?}"
    );
}

#[test]
fn rlimit_fsize_or_page_cap_stops_writes_cleanly_and_preserves_readonly() {
    let temp = TempDir::new("fsize-fallback");
    let db = temp.path().join("fsize.db");

    #[cfg(unix)]
    {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "rlimit_fsize_worker", "--nocapture"])
            .env("SUP_RLIMIT_FSIZE_DB", &db)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "rlimit_fsize_worker failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(not(unix))]
    {
        let mut store = SqliteStore::open(&db).unwrap();
        store
            .append_observation(&obs("pr/seed", r#"{"seed":true}"#, 1))
            .unwrap();
        drop(store);

        let conn = rusqlite::Connection::open(&db).unwrap();
        let pages: i64 = conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap();
        conn.execute_batch(&format!("PRAGMA max_page_count = {pages};"))
            .unwrap();
        let big_payload = "x".repeat(256 * 1024);
        let err = conn
            .execute(
                "INSERT INTO observations
                 (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
                 VALUES ('github', 'github.com', 'acct-1', 'pr/too-big', 2, 2, 'deadbeef', ?1)",
                [big_payload],
            )
            .unwrap_err();
        let store_err = StoreError::from(err);
        assert!(
            matches!(store_err, StoreError::DiskFull { .. }),
            "expected DiskFull, got {store_err:?}"
        );
    }

    let reader = SqliteStore::open_readonly(&db).unwrap();
    assert_eq!(reader.observation_count().unwrap(), 1);
    assert!(reader.integrity_check().unwrap());
}

#[cfg(target_os = "linux")]
fn fill_disk(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let mut created = Vec::new();
    for idx in 0..8 {
        let path = dir.join(format!("{prefix}-{idx}.fill"));
        let Ok(mut file) = File::create(&path) else {
            break;
        };
        created.push(path);
        for chunk_size in [64 * 1024_usize, 4096, 256, 16, 1] {
            let buf = vec![0x5a_u8; chunk_size];
            loop {
                match file.write(&buf) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
        let _ = file.flush();
    }
    created
}

#[cfg(target_os = "linux")]
fn build_v1_database(path: &Path) {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        r#"
        PRAGMA journal_mode = WAL;
        CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY);
        INSERT INTO schema_migrations (version) VALUES (1);
        CREATE TABLE observations (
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
        CREATE INDEX idx_observations_identity_seq
            ON observations (provider, instance, account, native_id, seq DESC);
        CREATE TABLE view_meta (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            view_version INTEGER NOT NULL,
            last_observation_seq INTEGER NOT NULL
        );
        CREATE TABLE actions (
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
    )
    .unwrap();
    for table in [
        "view_repositories",
        "view_changes",
        "view_revisions",
        "view_proposals",
        "view_candidates",
        "view_checks",
        "view_verdicts",
        "view_attempts",
        "view_incidents",
        "view_landings",
        "view_grants",
        "view_claims",
    ] {
        conn.execute_batch(&format!(
            "CREATE TABLE {table} (id TEXT PRIMARY KEY, source_seq INTEGER NOT NULL, payload TEXT NOT NULL);"
        ))
        .unwrap();
    }
    conn.execute(
        "INSERT INTO actions
         (id, idempotency_key, action_class, state, actor, account, grant_id, payload, outcome, created_at_ms, updated_at_ms)
         VALUES ('act-v1', 'idem-v1', 'A1', 'confirmed', 'user', 'acct-1', NULL, '{}', 'preserved', 10, 11)",
        [],
    )
    .unwrap();
    conn.execute_batch("PRAGMA user_version = 1;").unwrap();
}

#[cfg(target_os = "linux")]
fn run_real_enospc_suite(mount_dir: &Path) {
    // 1. Write ENOSPC on append_observation.
    let db = mount_dir.join("enospc.db");
    let mut store = SqliteStore::open(&db).unwrap();
    store
        .append_observation(&obs("pr/seed", r#"{"seed":true}"#, 1))
        .unwrap();

    let mut fillers = fill_disk(mount_dir, "fill-a");
    let big_payload = "x".repeat(128 * 1024);
    let err = store
        .append_observation(&obs("pr/overflow", &big_payload, 2))
        .unwrap_err();
    assert!(
        matches!(err, StoreError::DiskFull { .. }),
        "expected StoreError::DiskFull on real ENOSPC write, got {err:?}"
    );
    drop(store);

    // 2. Free space briefly so the sole writer checkpoints and removes -wal and -shm on close,
    //    then re-fill the tmpfs to 0 free bytes and verify open_readonly succeeds without -shm.
    for filler in fillers.drain(..) {
        let _ = fs::remove_file(filler);
    }
    drop(SqliteStore::open(&db).unwrap());
    let shm = sidecar_path(&db, "-shm");
    assert!(
        !shm.exists(),
        "expected -shm to be absent after closing the sole writer cleanly"
    );
    fillers.extend(fill_disk(mount_dir, "fill-b"));

    let reader = SqliteStore::open_readonly(&db).unwrap();
    assert_eq!(reader.observation_count().unwrap(), 1);
    assert!(reader.integrity_check().unwrap());
    drop(reader);

    // Clean up fillers and write-test DB before testing migration ENOSPC.
    for filler in fillers.drain(..) {
        let _ = fs::remove_file(filler);
    }
    for suffix in ["", "-wal", "-shm", ".writer.lock"] {
        let _ = fs::remove_file(sidecar_path(&db, suffix));
    }

    // 3. Migration ENOSPC: create a v1 DB, exhaust the filesystem, verify SqliteStore::open
    //    returns StoreError::DiskFull without corrupting the v1 DB, then free space and migrate.
    let v1_db = mount_dir.join("migrate.db");
    build_v1_database(&v1_db);
    let mig_fillers = fill_disk(mount_dir, "fill-mig");

    let err = match SqliteStore::open(&v1_db) {
        Ok(_) => panic!("expected migration on full disk to fail with DiskFull"),
        Err(err) => err,
    };
    assert!(
        matches!(err, StoreError::DiskFull { .. }),
        "expected StoreError::DiskFull on real ENOSPC migration, got {err:?}"
    );

    for filler in mig_fillers {
        let _ = fs::remove_file(filler);
    }

    let migrated = SqliteStore::open(&v1_db).unwrap();
    assert_eq!(migrated.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert!(migrated.integrity_check().unwrap());
    assert_eq!(
        migrated
            .get_action("act-v1")
            .unwrap()
            .unwrap()
            .outcome
            .as_deref(),
        Some("preserved")
    );
    drop(migrated);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires bounded tmpfs mount via SUP_ENOSPC_DIR or unshare -r -m"]
fn real_enospc_writes_migrations_and_readonly_without_shm() {
    if let Some(dir) = std::env::var_os("SUP_ENOSPC_DIR") {
        let mount_dir = PathBuf::from(dir);
        assert!(
            mount_dir.is_dir(),
            "SUP_ENOSPC_DIR does not exist: {}",
            mount_dir.display()
        );
        run_real_enospc_suite(&mount_dir);
        return;
    }

    // Local developer convenience: mount a 512KB tmpfs inside a private mount namespace.
    let exe = std::env::current_exe().unwrap();
    let script = r#"
set -eu
d=$(mktemp -d)
trap 'umount "$d" 2>/dev/null || true; rmdir "$d" 2>/dev/null || true' EXIT
mount -t tmpfs -o size=8m tmpfs "$d"
SUP_ENOSPC_DIR="$d" "$1" --exact real_enospc_writes_migrations_and_readonly_without_shm --ignored --nocapture
"#;
    let output = Command::new("unshare")
        .args(["-r", "-m", "sh", "-c", script, "--"])
        .arg(&exe)
        .output()
        .expect("unshare -r -m is required when SUP_ENOSPC_DIR is not set");
    assert!(
        output.status.success(),
        "real_enospc_writes_migrations_and_readonly_without_shm failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
