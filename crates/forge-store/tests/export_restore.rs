use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use forge_core::auth::{CredentialRef, CredentialStatus, Provider};
use forge_store::backup::{
    BackupState, configure_backup_schedule, run_scheduled_backup, test_restore_backup,
};
use forge_store::export::{
    EXPORT_FORMAT_VERSION, ExportOptions, ExportSource, compute_inventory, export_bundle,
    restore_bundle, verify_bundle,
};
use forge_store::roles::{FileStore, GitDataStore, GitObjectKind, RecordsStore};
use forge_store::{
    BareGitDataStore, DerivedRecord, FilesystemFileStore, GrantRecord, NewAction,
    NewActionLogEntry, ObservationInput, RecordKind, SqliteStore, StorageConfig, sha256_hex,
};

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sup-export-test-{label}-{}-{id}",
        std::process::id(),
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn obs(native_id: &str, observed_at_ms: i64, payload: &str) -> ObservationInput {
    ObservationInput {
        provider: "github".into(),
        instance: "github.com".into(),
        account: "acct-1".into(),
        native_id: native_id.into(),
        observed_at_ms,
        occurred_at_ms: observed_at_ms,
        payload_digest: sha256_hex(payload.as_bytes()),
        payload: payload.into(),
    }
}

fn seed_reference_workload(root: &Path) -> (String, String) {
    let db_path = root.join("supremal.db");
    let mut store = SqliteStore::open(&db_path).unwrap();

    // 1. Observations & derived views (including a closed incident)
    let seq1 = store
        .append_observation(&obs(
            "obs-1",
            1_700_000_001_000,
            r#"{"kind":"pr","number":42}"#,
        ))
        .unwrap()
        .unwrap();

    store
        .upsert_view(&DerivedRecord {
            kind: RecordKind::Repository,
            id: "repo:ordinality/supremal".into(),
            source_seq: seq1,
            payload: r#"{"name":"ordinality/supremal","default_branch":"main"}"#.into(),
        })
        .unwrap();
    store
        .upsert_view(&DerivedRecord {
            kind: RecordKind::Incident,
            id: "inc-closed-1".into(),
            source_seq: seq1,
            payload: r#"{"id":"inc-closed-1","status":"closed","resolved_at_ms":1700000002000}"#
                .into(),
        })
        .unwrap();

    // 2. Recorded action + action log (must NOT be replayed on restore)
    store
        .record_action(&NewAction {
            id: "act-1".into(),
            idempotency_key: "idem-act-1".into(),
            action_class: "local_write".into(),
            state: "done".into(),
            actor: "human:daniel".into(),
            account: "acct-1".into(),
            grant_id: None,
            payload: r#"{"kind":"merge","pr":42}"#.into(),
            outcome: Some(r#"{"merged":true}"#.into()),
            created_at_ms: 1_700_000_001_000,
            updated_at_ms: 1_700_000_002_000,
        })
        .unwrap();
    store
        .append_action_log(&NewActionLogEntry {
            action_id: "act-1".into(),
            idempotency_key: "idem-act-1".into(),
            event_kind: "completed".into(),
            state: "done".into(),
            initiator: "human:daniel".into(),
            agent: None,
            executor: "local".into(),
            account: "acct-1".into(),
            grant_id: None,
            detail: "done".into(),
            created_at_ms: 1_700_000_002_000,
        })
        .unwrap();

    // 3. Grant issued, then revoked via stop_at_path (must NOT revive on restore)
    store
        .save_grant(&GrantRecord {
            id: "grant-revoked-1".into(),
            actor: "agent:coder".into(),
            repository: "ordinality/supremal".into(),
            max_class: "remote_safe".into(),
            kinds: r#"["comment"]"#.into(),
            expires_at_ms: 1_900_000_000_000,
            rate_limit_count: 10,
            rate_limit_window_ms: 60_000,
            issued_by: "human:daniel".into(),
            created_at_ms: 1_700_000_001_000,
        })
        .unwrap();

    // 4. Credential refs (active + revoked)
    store
        .save_credential_ref(&CredentialRef {
            id: "cred-active-1".into(),
            provider: Provider::GitHub,
            instance: "github.com".into(),
            provider_user_id: "uid-42".into(),
            login: "daniel".into(),
            scopes: "repo,read:org".into(),
            store_backend: "os-keyring".into(),
            status: CredentialStatus::Active,
            expires_at_ms: None,
            created_at_ms: 1_700_000_004_000,
            updated_at_ms: 1_700_000_004_000,
        })
        .unwrap();
    store
        .save_credential_ref(&CredentialRef {
            id: "cred-revoked-2".into(),
            provider: Provider::GitLab,
            instance: "gitlab.com".into(),
            provider_user_id: "uid-99".into(),
            login: "old-bot".into(),
            scopes: "api".into(),
            store_backend: "os-keyring".into(),
            status: CredentialStatus::Revoked,
            expires_at_ms: None,
            created_at_ms: 1_700_000_004_000,
            updated_at_ms: 1_700_000_004_000,
        })
        .unwrap();
    drop(store);

    // Seed a secret in profile_accounts.credential_key directly to verify R18.4 exclusion.
    let secret_token = "ghp_SUPER_SECRET_NEVER_EXPORT_987654321".to_owned();
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute(
        "INSERT INTO profile_accounts (id, provider, instance, credential_key, active) VALUES (?1, ?2, ?3, ?4, 1)",
        rusqlite::params!["acct-1", "github", "github.com", &secret_token],
    )
    .unwrap();
    drop(conn);

    // Stop automation (revokes grants & sets stopped = 1).
    let stop_res =
        SqliteStore::stop_at_path(&db_path, 1_700_000_003_000, "human:daniel", "maintenance")
            .unwrap();
    stop_res.unwrap();

    // 5. Content-addressed file store
    let file_store = FilesystemFileStore::open(root.join("files")).unwrap();
    let digest = file_store
        .put_once(b"build log artifact content\n")
        .unwrap();

    // 6. Bare Git repository with a real commit on refs/heads/main
    let git_store = BareGitDataStore::open(root.join("git")).unwrap();
    let blob_oid = git_store
        .write_object(GitObjectKind::Blob, b"hello supremal\n")
        .unwrap();
    let mut tree_bytes = b"100644 README.md\0".to_vec();
    for chunk in blob_oid.as_bytes().as_chunks::<2>().0 {
        let hex = std::str::from_utf8(chunk).unwrap();
        tree_bytes.push(u8::from_str_radix(hex, 16).unwrap());
    }
    let tree_oid = git_store
        .write_object(GitObjectKind::Tree, &tree_bytes)
        .unwrap();
    let commit_body = format!(
        "tree {tree_oid}\nauthor Test <test@example.com> 1700000000 +0000\ncommitter Test <test@example.com> 1700000000 +0000\n\ninitial commit\n"
    );
    let commit_oid = git_store
        .write_object(GitObjectKind::Commit, commit_body.as_bytes())
        .unwrap();
    git_store
        .update_ref_if_expected("refs/heads/main", None, &commit_oid)
        .unwrap();

    // 7. Storage config
    let cfg = StorageConfig::local_defaults();
    fs::write(
        root.join("storage.json"),
        serde_json::to_string_pretty(&cfg.to_json_value()).unwrap(),
    )
    .unwrap();

    (secret_token, digest.as_str().to_owned())
}

fn dir_contains_bytes(root: &Path, needle: &[u8]) -> bool {
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            if dir_contains_bytes(&path, needle) {
                return true;
            }
        } else if let Ok(bytes) = fs::read(&path)
            && bytes.windows(needle.len()).any(|w| w == needle)
        {
            return true;
        }
    }
    false
}

#[test]
fn full_export_and_offline_restore_preserves_inventory_and_invariants() {
    let src = temp_dir("roundtrip-src");
    let bundle = temp_dir("roundtrip-bundle");
    let dst = temp_dir("roundtrip-dst");

    let (secret_token, file_digest) = seed_reference_workload(&src);
    let source = ExportSource::from_data_root(&src);
    let live_inventory = compute_inventory(&source).unwrap();

    let manifest = export_bundle(
        &source,
        &bundle,
        ExportOptions {
            exported_at_ms: 1_700_000_010_000,
        },
    )
    .unwrap();

    assert_eq!(manifest.format_version, EXPORT_FORMAT_VERSION);
    assert_eq!(manifest.counts, live_inventory);
    assert_eq!(manifest.counts.files, 1);
    assert_eq!(manifest.counts.git_repositories, 1);
    assert_eq!(manifest.counts.git_refs, 1);

    // R18.4: seeded secret must NOT appear anywhere in the exported bundle.
    assert!(
        !dir_contains_bytes(&bundle, secret_token.as_bytes()),
        "secret leaked into export bundle!"
    );

    // Reconnect list includes active credential_ref and active profile account, not revoked cred.
    assert!(
        manifest
            .reconnect
            .iter()
            .any(|r| r.provider == "github" && r.login.as_deref() == Some("daniel"))
    );
    assert!(
        !manifest
            .reconnect
            .iter()
            .any(|r| r.login.as_deref() == Some("old-bot"))
    );

    // Restore offline into a clean target directory.
    let report = restore_bundle(&bundle, &dst).unwrap();
    assert!(report.inventory_matched);
    assert_eq!(report.inventory, live_inventory);

    // Verify invariants on the restored store:
    let restored_store = SqliteStore::open_readonly(dst.join("supremal.db")).unwrap();

    // 1. Actions are preserved as history, never replayed (exact same count & state).
    assert_eq!(restored_store.list_actions().unwrap().len(), 1);
    assert_eq!(restored_store.list_action_log("act-1").unwrap().len(), 1);

    // 2. Revoked grant was NOT revived, and automation remains stopped.
    assert!(restored_store.list_grants().unwrap().is_empty());
    let restored_conn = rusqlite::Connection::open(dst.join("supremal.db")).unwrap();
    let (stopped, stopped_by): (i64, Option<String>) = restored_conn
        .query_row(
            "SELECT stopped, stopped_by FROM automation_state WHERE singleton = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(stopped, 1);
    assert_eq!(stopped_by.as_deref(), Some("human:daniel"));

    // 3. Closed incident remains closed (never reopened).
    let inc = restored_store
        .get_derived(RecordKind::Incident, "inc-closed-1")
        .unwrap()
        .expect("closed incident present");
    assert!(inc.payload.contains(r#""status":"closed""#));

    // 4. Restored credential_ref is marked Missing, never Active.
    let creds = restored_store.credential_refs().unwrap();
    let active_cred = creds.iter().find(|c| c.id == "cred-active-1").unwrap();
    assert_eq!(active_cred.status, CredentialStatus::Missing);

    // 5. Restored content-addressed file matches bytes & checksum.
    let restored_files = FilesystemFileStore::open(dst.join("files")).unwrap();
    let digest = file_digest.parse().unwrap();
    assert!(restored_files.verify_checksum(&digest).unwrap());
    assert_eq!(
        restored_files.get(&digest).unwrap(),
        b"build log artifact content\n"
    );

    // 6. Restored Git repo has refs/heads/main and exact commit.
    let restored_git = BareGitDataStore::open(dst.join("git")).unwrap();
    assert!(restored_git.read_ref("refs/heads/main").unwrap().is_some());

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle);
    let _ = fs::remove_dir_all(&dst);
}

#[test]
fn git_data_can_be_recovered_with_git_alone() {
    let src = temp_dir("git-only-src");
    let bundle = temp_dir("git-only-bundle");
    let cloned = temp_dir("git-only-clone");
    let _ = fs::remove_dir_all(&cloned);

    let _ = seed_reference_workload(&src);
    let source = ExportSource::from_data_root(&src);
    export_bundle(
        &source,
        &bundle,
        ExportOptions {
            exported_at_ms: 1_700_000_010_000,
        },
    )
    .unwrap();

    // Recover using ONLY `git clone` directly on the bundle file (no Supremal involved).
    let bundle_file = bundle.join("git/default.bundle");
    let out = Command::new("git")
        .args(["-c", "core.autocrlf=false", "clone", "-b", "main"])
        .arg(&bundle_file)
        .arg(&cloned)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git clone from bundle failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(cloned.join("README.md")).unwrap(),
        "hello supremal\n"
    );

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle);
    let _ = fs::remove_dir_all(&cloned);
}

#[test]
fn damaged_or_incomplete_bundle_is_refused_naming_damaged_part() {
    let src = temp_dir("damaged-src");
    let bundle = temp_dir("damaged-bundle");
    let dst = temp_dir("damaged-dst");

    let (_, file_digest) = seed_reference_workload(&src);
    let source = ExportSource::from_data_root(&src);
    export_bundle(
        &source,
        &bundle,
        ExportOptions {
            exported_at_ms: 1_700_000_010_000,
        },
    )
    .unwrap();

    // Case 1: Tampered records/observations.jsonl
    let obs_path = bundle.join("records/observations.jsonl");
    let orig_obs = fs::read(&obs_path).unwrap();
    fs::write(&obs_path, b"{\"tampered\":true}\n").unwrap();
    let err = restore_bundle(&bundle, &dst).unwrap_err().to_string();
    assert!(
        err.contains("records/observations.jsonl"),
        "expected error to name records/observations.jsonl, got: {err}"
    );
    // Target directory must remain empty (untouched).
    assert!(fs::read_dir(&dst).unwrap().next().is_none());
    fs::write(&obs_path, orig_obs).unwrap();

    // Case 2: Missing content-addressed file
    let file_rel = format!("files/{file_digest}");
    let file_abs = bundle.join(&file_rel);
    let orig_file = fs::read(&file_abs).unwrap();
    fs::remove_file(&file_abs).unwrap();
    let err = verify_bundle(&bundle).unwrap_err().to_string();
    assert!(
        err.contains(&file_rel),
        "expected error to name {file_rel}, got: {err}"
    );
    fs::write(&file_abs, orig_file).unwrap();

    // Case 3: Corrupt git/default.bundle
    let git_abs = bundle.join("git/default.bundle");
    let orig_git = fs::read(&git_abs).unwrap();
    fs::write(&git_abs, b"not a valid git bundle").unwrap();
    let err = restore_bundle(&bundle, &dst).unwrap_err().to_string();
    assert!(
        err.contains("git/default.bundle"),
        "expected error to name git/default.bundle, got: {err}"
    );
    fs::write(&git_abs, orig_git).unwrap();

    // Case 4: Missing manifest.json
    fs::remove_file(bundle.join("manifest.json")).unwrap();
    let err = restore_bundle(&bundle, &dst).unwrap_err().to_string();
    assert!(
        err.contains("manifest.json"),
        "expected error to name manifest.json, got: {err}"
    );

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle);
    let _ = fs::remove_dir_all(&dst);
}

#[test]
fn export_captures_one_consistent_snapshot_while_writes_continue() {
    let src = temp_dir("concurrent-src");
    let bundle = temp_dir("concurrent-bundle");
    let dst = temp_dir("concurrent-dst");

    let db_path = src.join("supremal.db");
    let mut store = SqliteStore::open(&db_path).unwrap();
    store
        .append_observation(&obs("seed-0", 1_700_000_000_000, r#"{"n":0}"#))
        .unwrap();
    drop(store);

    let stop = Arc::new(AtomicBool::new(false));
    let stop_writer = Arc::clone(&stop);
    let db_writer = db_path.clone();

    let writer = thread::spawn(move || {
        let mut s = SqliteStore::open(&db_writer).unwrap();
        let mut n = 1i64;
        while !stop_writer.load(Ordering::Relaxed) && n <= 200 {
            let payload = format!(r#"{{"n":{n}}}"#);
            let _ = s.append_observation(&obs(
                &format!("concurrent-{n}"),
                1_700_000_000_000 + n,
                &payload,
            ));
            n += 1;
        }
        n
    });

    let source = ExportSource::from_data_root(&src);
    let manifest = export_bundle(
        &source,
        &bundle,
        ExportOptions {
            exported_at_ms: 1_700_000_020_000,
        },
    )
    .unwrap();

    stop.store(true, Ordering::Relaxed);
    let _written = writer.join().unwrap();

    // Consistency invariant: observations count in the snapshot must equal api_events count
    // (because every observation insert fires the observations_after_insert trigger into api_events).
    assert_eq!(
        manifest.counts.tables["observations"],
        manifest.counts.tables["api_events"]
    );
    assert!(manifest.counts.tables["observations"] >= 1);

    // Restoring the snapshot must verify cleanly and match the manifest inventory.
    let report = restore_bundle(&bundle, &dst).unwrap();
    assert!(report.inventory_matched);

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle);
    let _ = fs::remove_dir_all(&dst);
}

#[test]
fn scheduled_backups_retention_and_tested_restore_tracking() {
    let src = temp_dir("backup-src");
    let backups = temp_dir("backup-dest");
    let _ = seed_reference_workload(&src);
    let source = ExportSource::from_data_root(&src);

    // Schedule backups every 1h, retaining at most 2.
    let state =
        configure_backup_schedule(&src, 3600, &backups, Some(2), 1_700_000_000_000).unwrap();
    assert!(state.is_due(1_700_000_000_000));

    // First run executes immediately.
    let run1 = run_scheduled_backup(&source, 1_700_000_000_000, false, None).unwrap();
    assert!(run1.ran);
    assert_eq!(run1.pruned, 0);

    // 10 minutes later: not due yet.
    let skip = run_scheduled_backup(&source, 1_700_000_600_000, false, None).unwrap();
    assert!(!skip.ran);

    // 2 hours later: due, runs second backup.
    let run2 = run_scheduled_backup(&source, 1_700_007_200_000, false, None).unwrap();
    assert!(run2.ran);
    assert_eq!(run2.pruned, 0);

    // 4 hours later: due, runs third backup and prunes oldest to retain 2.
    let run3 = run_scheduled_backup(&source, 1_700_014_400_000, false, None).unwrap();
    assert!(run3.ran);
    assert_eq!(run3.pruned, 1);

    // Test restore on latest backup: passes and records timestamp.
    let test_ok = test_restore_backup(&src, None, 1_700_014_500_000).unwrap();
    assert!(test_ok.ok);
    assert_eq!(
        test_ok.state.last_tested_restore_at_ms,
        Some(1_700_014_500_000)
    );
    assert_eq!(test_ok.state.last_tested_restore_ok, Some(true));

    // Persisted backup.json reflects both last backup and last tested restore.
    let loaded = BackupState::load_optional(&src).unwrap().unwrap();
    assert_eq!(loaded.last_backup_at_ms, Some(1_700_014_400_000));
    assert_eq!(loaded.last_tested_restore_at_ms, Some(1_700_014_500_000));
    assert_eq!(loaded.last_tested_restore_ok, Some(true));

    // Corrupt latest backup and run test-restore: fails and records the failure.
    let latest = loaded.last_backup_path.unwrap();
    fs::write(latest.join("records/actions.jsonl"), b"corrupt").unwrap();
    let test_fail = test_restore_backup(&src, None, 1_700_014_600_000).unwrap();
    assert!(!test_fail.ok);
    assert!(
        test_fail
            .error
            .as_deref()
            .unwrap()
            .contains("records/actions.jsonl")
    );
    assert_eq!(test_fail.state.last_tested_restore_ok, Some(false));

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&backups);
}

fn seed_runner_workload(root: &Path) {
    use forge_core::routing::TrustClass;
    use forge_core::runner::{
        ChangeRequest, JobBudget, JobOutcome, JobResultSubmission, JobSpec, LogChunk, LogStream,
        RunnerConstraints, RunnerRecord, RunnerStatus, TrunkPolicy, resolve_job_policy,
    };

    let db_path = root.join("supremal.db");
    let mut store = SqliteStore::open(&db_path).unwrap();

    let constraints = RunnerConstraints {
        platform: "linux".into(),
        arch: "x86_64".into(),
        tools: vec!["cargo".into()],
    };
    let policy = TrunkPolicy {
        checks: vec!["test".into()],
        trust_class: TrustClass::Untrusted,
        runner: constraints.clone(),
        budget: JobBudget {
            max_duration_secs: 60,
            max_cost_micro_usd: 100,
        },
        secrets: Vec::new(),
    };

    // Register two runners: one approved, one pending.
    store
        .register_runner(RunnerRecord {
            id: "runner-alpha".into(),
            status: RunnerStatus::Pending,
            trust_class: TrustClass::Untrusted,
            capabilities: constraints.clone(),
        })
        .unwrap();
    store.approve_runner("runner-alpha").unwrap();
    store
        .register_runner(RunnerRecord {
            id: "runner-beta".into(),
            status: RunnerStatus::Pending,
            trust_class: TrustClass::Protected,
            capabilities: constraints,
        })
        .unwrap();

    // Enqueue two jobs, lease and complete the first with stdout + stderr logs.
    let job_spec = |id: &str| JobSpec {
        id: id.into(),
        repository: "ordinality/supremal".into(),
        publishes: false,
        protected_approved: false,
        policy: resolve_job_policy(&policy, &ChangeRequest::default(), false),
    };
    store.enqueue_runner_job(job_spec("job-1")).unwrap();
    store.enqueue_runner_job(job_spec("job-2")).unwrap();

    let lease = store
        .lease_runner_job("runner-alpha", 1_000, 30_000)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();
    store
        .append_runner_log(
            (&lease).into(),
            1_100,
            &LogChunk {
                stream: LogStream::Stdout,
                text: "running cargo test\n".into(),
            },
        )
        .unwrap();
    store
        .append_runner_log(
            (&lease).into(),
            1_200,
            &LogChunk {
                stream: LogStream::Stderr,
                text: "warning: minor lint\n".into(),
            },
        )
        .unwrap();
    store
        .submit_runner_result(
            (&lease).into(),
            1_300,
            JobResultSubmission {
                outcome: JobOutcome::Passed,
                artifacts: Vec::new(),
            },
        )
        .unwrap();

    // Record runner report deliveries (one delivered, one failed with last_error).
    store
        .start_runner_delivery("stream-1", 1, "payload-1")
        .unwrap();
    store.finish_runner_delivery("stream-1", 1, None).unwrap();
    store
        .start_runner_delivery("stream-2", 1, "payload-2")
        .unwrap();
    store
        .finish_runner_delivery("stream-2", 1, Some("timeout"))
        .unwrap();
}

#[test]
fn runner_tables_round_trip_through_export_restore_and_scheduled_backup() {
    use forge_core::runner::{JobOutcome, JobStatus, RunnerStatus};

    let src = temp_dir("runner-roundtrip-src");
    let bundle = temp_dir("runner-roundtrip-bundle");
    let dst = temp_dir("runner-roundtrip-dst");
    let backups = temp_dir("runner-roundtrip-backups");

    seed_runner_workload(&src);
    let source = ExportSource::from_data_root(&src);

    let live_inventory = compute_inventory(&source).unwrap();
    assert_eq!(live_inventory.tables["runners"], 2);
    assert_eq!(live_inventory.tables["runner_jobs"], 2);
    assert_eq!(live_inventory.tables["runner_job_logs"], 2);
    assert_eq!(live_inventory.tables["runner_report_deliveries"], 2);

    let manifest = export_bundle(
        &source,
        &bundle,
        ExportOptions {
            exported_at_ms: 1_700_000_050_000,
        },
    )
    .unwrap();
    assert_eq!(manifest.counts, live_inventory);
    for table in [
        "runners",
        "runner_jobs",
        "runner_job_logs",
        "runner_report_deliveries",
    ] {
        let rel = format!("records/{table}.jsonl");
        assert!(
            manifest.parts.iter().any(|p| p.path == rel),
            "expected manifest to include {rel}"
        );
    }

    let verified = verify_bundle(&bundle).unwrap();
    assert_eq!(verified.counts, live_inventory);

    let report = restore_bundle(&bundle, &dst).unwrap();
    assert!(report.inventory_matched);
    assert_eq!(report.inventory, live_inventory);

    // Verify every restored runner row, foreign key, primary key, and log chunk.
    let restored = SqliteStore::open_readonly(dst.join("supremal.db")).unwrap();
    let runners = restored.list_runners().unwrap();
    assert_eq!(runners.len(), 2);
    assert_eq!(runners[0].id, "runner-alpha");
    assert_eq!(runners[0].status, RunnerStatus::Approved);
    assert_eq!(runners[1].id, "runner-beta");
    assert_eq!(runners[1].status, RunnerStatus::Pending);

    let jobs = restored.list_runner_jobs().unwrap();
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0].spec.id, "job-1");
    assert_eq!(jobs[0].status, JobStatus::Completed);
    assert_eq!(jobs[0].current_fence, 1);
    assert_eq!(
        jobs[0].result.as_ref().map(|r| r.outcome),
        Some(JobOutcome::Passed)
    );
    assert_eq!(jobs[1].spec.id, "job-2");
    assert_eq!(jobs[1].status, JobStatus::Queued);

    let src_conn = rusqlite::Connection::open(src.join("supremal.db")).unwrap();
    let dst_conn = rusqlite::Connection::open(dst.join("supremal.db")).unwrap();

    let logs: Vec<(i64, String, i64, String, String)> = dst_conn
        .prepare("SELECT seq, job_id, fence, stream, text FROM runner_job_logs ORDER BY seq")
        .unwrap()
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[0].1, "job-1");
    assert_eq!(logs[0].2, 1);
    assert_eq!(logs[0].3, "stdout");
    assert_eq!(logs[0].4, "running cargo test\n");
    assert_eq!(logs[1].1, "job-1");
    assert_eq!(logs[1].2, 1);
    assert_eq!(logs[1].3, "stderr");
    assert_eq!(logs[1].4, "warning: minor lint\n");

    let d1 = restored
        .latest_runner_delivery("stream-1")
        .unwrap()
        .expect("stream-1 delivery present");
    assert!(d1.delivered);
    assert_eq!(d1.payload_id, "payload-1");
    assert_eq!(d1.last_error, None);

    let d2 = restored
        .latest_runner_delivery("stream-2")
        .unwrap()
        .expect("stream-2 delivery present");
    assert!(!d2.delivered);
    assert_eq!(d2.payload_id, "payload-2");
    assert_eq!(d2.last_error.as_deref(), Some("timeout"));

    // Verify exact primary key / seq preservation on runner_jobs and runner_job_logs.
    let src_job_seqs: Vec<(i64, String)> = src_conn
        .prepare("SELECT seq, id FROM runner_jobs ORDER BY seq")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let dst_job_seqs: Vec<(i64, String)> = dst_conn
        .prepare("SELECT seq, id FROM runner_jobs ORDER BY seq")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(src_job_seqs, dst_job_seqs);
    drop((restored, src_conn, dst_conn));

    // Scheduled backup and test_restore_backup must report exact counts for all 4 runner tables.
    configure_backup_schedule(&src, 3600, &backups, Some(2), 1_700_000_000_000).unwrap();
    let run = run_scheduled_backup(&source, 1_700_000_000_000, false, None).unwrap();
    assert!(run.ran);
    let backup_manifest = run.manifest.expect("backup manifest");
    assert_eq!(backup_manifest.counts.tables["runners"], 2);
    assert_eq!(backup_manifest.counts.tables["runner_jobs"], 2);
    assert_eq!(backup_manifest.counts.tables["runner_job_logs"], 2);
    assert_eq!(backup_manifest.counts.tables["runner_report_deliveries"], 2);

    let tested = test_restore_backup(&src, None, 1_700_000_100_000).unwrap();
    assert!(tested.ok, "test_restore_backup failed: {:?}", tested.error);
    let tested_inv = tested.inventory.expect("tested restore inventory");
    assert_eq!(tested_inv.tables["runners"], 2);
    assert_eq!(tested_inv.tables["runner_jobs"], 2);
    assert_eq!(tested_inv.tables["runner_job_logs"], 2);
    assert_eq!(tested_inv.tables["runner_report_deliveries"], 2);

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle);
    let _ = fs::remove_dir_all(&dst);
    let _ = fs::remove_dir_all(&backups);
}

#[test]
fn export_rejects_unmapped_synthetic_sqlite_table() {
    let src = temp_dir("unmapped-table-src");
    let bundle = temp_dir("unmapped-table-bundle");

    let db_path = src.join("supremal.db");
    let store = SqliteStore::open(&db_path).unwrap();
    drop(store);

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute_batch("CREATE TABLE future_unmapped_table (id TEXT PRIMARY KEY);")
        .unwrap();
    drop(conn);

    let source = ExportSource::from_data_root(&src);
    let err = export_bundle(
        &source,
        &bundle,
        ExportOptions {
            exported_at_ms: 1_700_000_000_000,
        },
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("future_unmapped_table"),
        "expected error to name future_unmapped_table, got: {err}"
    );

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle);
}

#[test]
fn pre_v18_and_pre_v19_bundles_verify_and_restore_cleanly() {
    let src = temp_dir("legacy-compat-src");
    let bundle_v17 = temp_dir("legacy-compat-v17");
    let dst_v17 = temp_dir("legacy-compat-dst-v17");
    let bundle_v18 = temp_dir("legacy-compat-v18");
    let dst_v18 = temp_dir("legacy-compat-dst-v18");

    let _ = seed_reference_workload(&src);
    let source = ExportSource::from_data_root(&src);

    // 1. Fixture bundle with schema_version = 17 (omitting v18..v23 tables).
    let mut manifest_v17 = export_bundle(
        &source,
        &bundle_v17,
        ExportOptions {
            exported_at_ms: 1_700_000_010_000,
        },
    )
    .unwrap();
    manifest_v17.schema_version = 17;
    for table in [
        "runners",
        "runner_jobs",
        "runner_job_logs",
        "runner_report_deliveries",
        "rate_budgets",
        "repo_refs",
        "push_records",
        "push_record_refs",
        "push_outbox",
        "repository_mirrors",
        "mirror_retained_commits",
        "mirror_remote_refs",
        "hosted_repos",
        "hosted_repo_redirects",
    ] {
        let rel = format!("records/{table}.jsonl");
        manifest_v17.parts.retain(|p| p.path != rel);
        manifest_v17.counts.tables.remove(table);
        fs::remove_file(bundle_v17.join(&rel)).unwrap();
    }
    fs::write(
        bundle_v17.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest_v17.to_json_value()).unwrap(),
    )
    .unwrap();

    let verified_v17 = verify_bundle(&bundle_v17).unwrap();
    assert_eq!(verified_v17.schema_version, 17);
    let report_v17 = restore_bundle(&bundle_v17, &dst_v17).unwrap();
    assert!(report_v17.inventory_matched);
    assert_eq!(report_v17.inventory.tables["runners"], 0);
    assert_eq!(report_v17.inventory.tables["runner_jobs"], 0);
    assert_eq!(report_v17.inventory.tables["runner_job_logs"], 0);
    assert_eq!(report_v17.inventory.tables["runner_report_deliveries"], 0);
    assert_eq!(report_v17.inventory.tables["observations"], 1);

    // 2. Fixture bundle with schema_version = 18 (has v18 runner tables, omits v19..v23 tables).
    let mut manifest_v18 = export_bundle(
        &source,
        &bundle_v18,
        ExportOptions {
            exported_at_ms: 1_700_000_010_000,
        },
    )
    .unwrap();
    manifest_v18.schema_version = 18;
    for table in [
        "runner_report_deliveries",
        "rate_budgets",
        "repo_refs",
        "push_records",
        "push_record_refs",
        "push_outbox",
        "repository_mirrors",
        "mirror_retained_commits",
        "mirror_remote_refs",
        "hosted_repos",
        "hosted_repo_redirects",
    ] {
        let rel = format!("records/{table}.jsonl");
        manifest_v18.parts.retain(|p| p.path != rel);
        manifest_v18.counts.tables.remove(table);
        fs::remove_file(bundle_v18.join(&rel)).unwrap();
    }
    fs::write(
        bundle_v18.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest_v18.to_json_value()).unwrap(),
    )
    .unwrap();

    let verified_v18 = verify_bundle(&bundle_v18).unwrap();
    assert_eq!(verified_v18.schema_version, 18);
    let report_v18 = restore_bundle(&bundle_v18, &dst_v18).unwrap();
    assert!(report_v18.inventory_matched);
    assert_eq!(report_v18.inventory.tables["runner_report_deliveries"], 0);

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle_v17);
    let _ = fs::remove_dir_all(&dst_v17);
    let _ = fs::remove_dir_all(&bundle_v18);
    let _ = fs::remove_dir_all(&dst_v18);
}
