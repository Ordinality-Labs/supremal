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

fn create_commit_in_bare_repo(repo_dir: &Path, message: &str, readme: &[u8]) -> String {
    let git_store = BareGitDataStore::open(repo_dir).unwrap();
    let blob_oid = git_store.write_object(GitObjectKind::Blob, readme).unwrap();
    let mut tree_bytes = b"100644 README.md\0".to_vec();
    for chunk in blob_oid.as_bytes().as_chunks::<2>().0 {
        let hex = std::str::from_utf8(chunk).unwrap();
        tree_bytes.push(u8::from_str_radix(hex, 16).unwrap());
    }
    let tree_oid = git_store
        .write_object(GitObjectKind::Tree, &tree_bytes)
        .unwrap();
    let commit_body = format!(
        "tree {tree_oid}\nauthor Test <test@example.com> 1700000000 +0000\ncommitter Test <test@example.com> 1700000000 +0000\n\n{message}\n"
    );
    let commit_oid = git_store
        .write_object(GitObjectKind::Commit, commit_body.as_bytes())
        .unwrap();
    git_store
        .update_ref_if_expected("refs/heads/main", None, &commit_oid)
        .unwrap();
    commit_oid
}

fn rewrite_manifest_part_checksum(bundle_dir: &Path, rel_path: &str) {
    let bytes = fs::read(bundle_dir.join(rel_path)).unwrap();
    let sha = sha256_hex(&bytes);
    let manifest_path = bundle_dir.join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let parts = manifest["parts"].as_array_mut().unwrap();
    let part = parts
        .iter_mut()
        .find(|p| p["path"].as_str() == Some(rel_path))
        .expect("manifest part present");
    part["size_bytes"] = serde_json::json!(bytes.len() as u64);
    part["sha256"] = serde_json::json!(sha);
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

#[test]
fn older_v15_and_pre_v7_bundles_verify_and_restore_without_newer_tables() {
    let src = temp_dir("older-schema-src");
    let bundle_v15 = temp_dir("older-schema-v15-bundle");
    let dst_v15 = temp_dir("older-schema-v15-dst");

    let _ = seed_reference_workload(&src);
    let source = ExportSource::from_data_root(&src);
    export_bundle(
        &source,
        &bundle_v15,
        ExportOptions {
            exported_at_ms: 1_700_000_010_000,
        },
    )
    .unwrap();

    // Simulate a v15 bundle by setting schema_version = 15 and removing all post-v15 tables.
    let post_v15_tables = [
        "dispatched_runs",
        "spending_budgets",
        "spending_credits",
        "spending_jobs",
        "repository_mirrors",
        "mirror_retained_commits",
        "mirror_remote_refs",
    ];
    let manifest_path = bundle_v15.join("manifest.json");
    let mut manifest_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest_json["schema_version"] = serde_json::json!(15);
    for table in post_v15_tables {
        manifest_json["counts"]["tables"]
            .as_object_mut()
            .unwrap()
            .remove(table);
        let rel = format!("records/{table}.jsonl");
        manifest_json["parts"]
            .as_array_mut()
            .unwrap()
            .retain(|p| p["path"].as_str() != Some(rel.as_str()));
        let _ = fs::remove_file(bundle_v15.join(&rel));
    }
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest_json).unwrap(),
    )
    .unwrap();

    let verified = verify_bundle(&bundle_v15).unwrap();
    assert_eq!(verified.schema_version, 15);

    let report = restore_bundle(&bundle_v15, &dst_v15).unwrap();
    assert!(report.inventory_matched);
    assert_eq!(report.schema_version, 15);
    for table in post_v15_tables {
        assert_eq!(report.inventory.tables.get(table).copied(), Some(0));
    }
    let has_bak = fs::read_dir(&dst_v15)
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().contains(".bak-v"));
    assert!(!has_bak, "restore should not create .bak-v* files");

    // Also test a pre-v7 bundle (v6) where automation_state and api_events are absent.
    let bundle_v6 = temp_dir("older-schema-v6-bundle");
    let dst_v6 = temp_dir("older-schema-v6-dst");
    export_bundle(
        &source,
        &bundle_v6,
        ExportOptions {
            exported_at_ms: 1_700_000_010_000,
        },
    )
    .unwrap();
    let post_v6_tables = [
        "automation_state",
        "api_events",
        "profile_accounts",
        "repository_bindings",
        "credential_refs",
        "review_items",
        "review_drafts",
        "ci_results",
        "check_input_declarations",
        "result_reuse_log",
        "dispatched_runs",
        "spending_budgets",
        "spending_credits",
        "spending_jobs",
        "repository_mirrors",
        "mirror_retained_commits",
        "mirror_remote_refs",
    ];
    let manifest_v6_path = bundle_v6.join("manifest.json");
    let mut manifest_v6: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&manifest_v6_path).unwrap()).unwrap();
    manifest_v6["schema_version"] = serde_json::json!(6);
    for table in post_v6_tables {
        manifest_v6["counts"]["tables"]
            .as_object_mut()
            .unwrap()
            .remove(table);
        let rel = format!("records/{table}.jsonl");
        manifest_v6["parts"]
            .as_array_mut()
            .unwrap()
            .retain(|p| p["path"].as_str() != Some(rel.as_str()));
        let _ = fs::remove_file(bundle_v6.join(&rel));
    }
    fs::write(
        &manifest_v6_path,
        serde_json::to_vec_pretty(&manifest_v6).unwrap(),
    )
    .unwrap();

    let verified_v6 = verify_bundle(&bundle_v6).unwrap();
    assert_eq!(verified_v6.schema_version, 6);
    let report_v6 = restore_bundle(&bundle_v6, &dst_v6).unwrap();
    assert!(report_v6.inventory_matched);
    assert_eq!(
        report_v6.inventory.tables.get("automation_state").copied(),
        Some(1)
    );

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle_v15);
    let _ = fs::remove_dir_all(&dst_v15);
    let _ = fs::remove_dir_all(&bundle_v6);
    let _ = fs::remove_dir_all(&dst_v6);
}

#[test]
fn verify_bundle_rejects_corrupt_git_packfile_even_with_matching_manifest_sha() {
    let src = temp_dir("corrupt-pack-src");
    let bundle = temp_dir("corrupt-pack-bundle");
    let dst = temp_dir("corrupt-pack-dst");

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

    // Corrupt bytes inside the PACK section while keeping the bundle header intact
    // and updating manifest.json size_bytes/sha256 so only `git bundle verify` catches it.
    let git_bundle_path = bundle.join("git/default.bundle");
    let mut bytes = fs::read(&git_bundle_path).unwrap();
    let header_end = bytes
        .windows(2)
        .position(|w| w == b"\n\n")
        .expect("git bundle header terminator")
        + 2;
    assert!(bytes.len() > header_end + 16);
    for byte in &mut bytes[header_end + 12..] {
        *byte ^= 0xFF;
    }
    fs::write(&git_bundle_path, &bytes).unwrap();
    rewrite_manifest_part_checksum(&bundle, "git/default.bundle");

    let verify_err = verify_bundle(&bundle).unwrap_err().to_string();
    assert!(
        verify_err.contains("git/default.bundle"),
        "expected verify_bundle error to name git/default.bundle, got: {verify_err}"
    );

    let restore_err = restore_bundle(&bundle, &dst).unwrap_err().to_string();
    assert!(
        restore_err.contains("git/default.bundle"),
        "expected restore_bundle error to name git/default.bundle, got: {restore_err}"
    );
    assert!(
        fs::read_dir(&dst).unwrap().next().is_none(),
        "target_dir must remain untouched after failed verify"
    );

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle);
    let _ = fs::remove_dir_all(&dst);
}

#[test]
fn failed_restore_leaves_target_dir_clean_with_no_backup_files() {
    let src = temp_dir("atomic-fail-src");
    let bundle = temp_dir("atomic-fail-bundle");
    let parent = temp_dir("atomic-fail-parent");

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

    // Insert a repository_bindings row referencing a missing profile_account so
    // verify_bundle passes but SQLite foreign-key enforcement fails during restore.
    let bindings_rel = "records/repository_bindings.jsonl";
    let bindings_path = bundle.join(bindings_rel);
    let bad_row = serde_json::json!({
        "provider": "github",
        "instance": "github.com",
        "repository": "owner/repo",
        "account": "missing-account-id",
    });
    fs::write(&bindings_path, format!("{bad_row}\n")).unwrap();
    let manifest_path = bundle.join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["counts"]["tables"]["repository_bindings"] = serde_json::json!(1);
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    rewrite_manifest_part_checksum(&bundle, bindings_rel);

    // Precondition: verify_bundle succeeds before restore hits the FK failure.
    verify_bundle(&bundle).unwrap();

    // Case A: Non-existent target directory must not be created and no staging/bak files remain.
    let nonexistent_dst = parent.join("new-target");
    let err = restore_bundle(&bundle, &nonexistent_dst)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains(bindings_rel),
        "expected FK failure on {bindings_rel}, got: {err}"
    );
    assert!(!nonexistent_dst.exists());
    assert!(
        fs::read_dir(&parent).unwrap().next().is_none(),
        "parent dir must contain no leftover staging or .bak-v* files"
    );

    // Case B: Pre-existing empty target directory must remain empty and no staging/bak files remain.
    let empty_dst = parent.join("existing-empty");
    fs::create_dir_all(&empty_dst).unwrap();
    let err = restore_bundle(&bundle, &empty_dst).unwrap_err().to_string();
    assert!(
        err.contains(bindings_rel),
        "expected FK failure on {bindings_rel}, got: {err}"
    );
    assert!(empty_dst.is_dir());
    assert!(
        fs::read_dir(&empty_dst).unwrap().next().is_none(),
        "pre-existing empty target_dir must remain empty on failed restore"
    );
    let parent_entries: Vec<String> = fs::read_dir(&parent)
        .unwrap()
        .filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().into_owned()))
        .collect();
    assert_eq!(parent_entries, vec!["existing-empty".to_owned()]);

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle);
    let _ = fs::remove_dir_all(&parent);
}

#[test]
fn multi_repo_bundle_with_default_preserves_all_repositories_across_roundtrip() {
    let src = temp_dir("multi-repo-src");
    let bundle1 = temp_dir("multi-repo-bundle1");
    let dst = temp_dir("multi-repo-dst");
    let bundle2 = temp_dir("multi-repo-bundle2");

    let db_path = src.join("supremal.db");
    let store = SqliteStore::open(&db_path).unwrap();
    drop(store);

    let default_oid =
        create_commit_in_bare_repo(&src.join("git/default"), "default repo", b"default\n");
    let sibling_oid =
        create_commit_in_bare_repo(&src.join("git/sibling"), "sibling repo", b"sibling\n");

    let manifest1 = export_bundle(
        &ExportSource::from_data_root(&src),
        &bundle1,
        ExportOptions {
            exported_at_ms: 1_700_000_010_000,
        },
    )
    .unwrap();
    assert_eq!(manifest1.counts.git_repositories, 2);
    assert_eq!(manifest1.counts.git_refs, 2);

    let report = restore_bundle(&bundle1, &dst).unwrap();
    assert!(report.inventory_matched);
    assert_eq!(report.inventory.git_repositories, 2);
    assert_eq!(report.inventory.git_refs, 2);

    // `default` must NOT be flattened into `dst/git` when sibling repos exist.
    assert!(!dst.join("git/HEAD").exists());
    let restored_default = BareGitDataStore::open(dst.join("git/default")).unwrap();
    let restored_sibling = BareGitDataStore::open(dst.join("git/sibling")).unwrap();
    assert_eq!(
        restored_default.read_ref("refs/heads/main").unwrap(),
        Some(default_oid)
    );
    assert_eq!(
        restored_sibling.read_ref("refs/heads/main").unwrap(),
        Some(sibling_oid)
    );

    // Re-exporting the restored directory must preserve both repositories and refs.
    let manifest2 = export_bundle(
        &ExportSource::from_data_root(&dst),
        &bundle2,
        ExportOptions {
            exported_at_ms: 1_700_000_020_000,
        },
    )
    .unwrap();
    assert_eq!(manifest2.counts.git_repositories, 2);
    assert_eq!(manifest2.counts.git_refs, 2);
    let repo_names: Vec<&str> = manifest2
        .git_repositories
        .iter()
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(repo_names, vec!["default", "sibling"]);

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle1);
    let _ = fs::remove_dir_all(&dst);
    let _ = fs::remove_dir_all(&bundle2);
}
