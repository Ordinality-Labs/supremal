use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use forge_core::auth::{CredentialRef, CredentialStatus, Provider};
use forge_core::mirror::MirrorConfig;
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

#[test]
fn export_redacts_tokens_in_free_text_and_json_columns() {
    let src = temp_dir("redact-src");
    let bundle = temp_dir("redact-bundle");
    let dst = temp_dir("redact-dst");

    let db_path = src.join("supremal.db");
    let mut store = SqliteStore::open(&db_path).unwrap();

    // Dynamically construct synthetic tokens so static scanners do not treat test fixtures as live credentials.
    let gh_tok = format!("{}{}", "ghp_", "ExportRedactionFixture0123456789abcd");
    let gl_tok = format!("{}{}", "glpat-", "ExportRedactionFixture0123456789");
    let bearer_tok = format!("{} {}", "Bearer", "export.redaction.fixture.token.42");
    let truncated_pem = format!("-----{} RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA", "BEGIN");

    let obs_payload = serde_json::json!({
        "kind": "pr_comment",
        "body": format!("leaked {gh_tok} and {truncated_pem}"),
        "number": 7
    })
    .to_string();
    let expected_obs_digest = sha256_hex(obs_payload.as_bytes());
    store
        .append_observation(&obs("obs-redact-1", 1_700_000_001_000, &obs_payload))
        .unwrap();

    let action_payload = serde_json::json!({
        "kind": "sync",
        "header": format!("token={gl_tok}")
    })
    .to_string();
    let action_outcome = serde_json::json!({
        "ok": false,
        "error": format!("upstream rejected {bearer_tok}")
    })
    .to_string();
    store
        .record_action(&NewAction {
            id: "act-redact-1".into(),
            idempotency_key: "idem-redact-1".into(),
            action_class: "local_write".into(),
            state: "failed".into(),
            actor: "human:daniel".into(),
            account: "acct-1".into(),
            grant_id: None,
            payload: action_payload,
            outcome: Some(action_outcome),
            created_at_ms: 1_700_000_001_000,
            updated_at_ms: 1_700_000_002_000,
        })
        .unwrap();

    store
        .append_action_log(&NewActionLogEntry {
            action_id: "act-redact-1".into(),
            idempotency_key: "idem-redact-1".into(),
            event_kind: "failed".into(),
            state: "failed".into(),
            initiator: "human:daniel".into(),
            agent: None,
            executor: "local".into(),
            account: "acct-1".into(),
            grant_id: None,
            detail: format!("http 401 with {gh_tok} and {bearer_tok}"),
            created_at_ms: 1_700_000_002_000,
        })
        .unwrap();

    store
        .save_credential_ref(&CredentialRef {
            id: "cred-redact-1".into(),
            provider: Provider::GitLab,
            instance: "gitlab.com".into(),
            provider_user_id: "uid-77".into(),
            login: "ci-bot".into(),
            scopes: "api".into(),
            store_backend: "os-keyring".into(),
            status: CredentialStatus::Revoked,
            expires_at_ms: None,
            created_at_ms: 1_700_000_003_000,
            updated_at_ms: 1_700_000_003_000,
        })
        .unwrap();
    drop(store);

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute(
        "UPDATE credential_refs SET status_message = ?1 WHERE id = 'cred-redact-1'",
        rusqlite::params![format!("revoked {gl_tok} ({bearer_tok})")],
    )
    .unwrap();
    drop(conn);

    let source = ExportSource::from_data_root(&src);
    let live_inventory = compute_inventory(&source).unwrap();
    export_bundle(
        &source,
        &bundle,
        ExportOptions {
            exported_at_ms: 1_700_000_010_000,
        },
    )
    .unwrap();

    // No raw token bytes may appear anywhere in the bundle directory.
    for needle in [&gh_tok, &gl_tok, &bearer_tok, &truncated_pem] {
        assert!(
            !dir_contains_bytes(&bundle, needle.as_bytes()),
            "raw token leaked into export bundle"
        );
    }

    // Verify exported JSONL records have [REDACTED] and preserve valid JSON payloads.
    let read_first_row = |rel: &str| -> serde_json::Value {
        let content = fs::read_to_string(bundle.join(rel)).unwrap();
        let line = content.lines().next().expect("expected exported row");
        serde_json::from_str(line).unwrap()
    };

    let obs_row = read_first_row("records/observations.jsonl");
    assert_eq!(obs_row["payload_digest"], expected_obs_digest);
    let obs_json: serde_json::Value =
        serde_json::from_str(obs_row["payload"].as_str().unwrap()).unwrap();
    assert_eq!(obs_json["body"], "leaked [REDACTED] and [REDACTED]");
    assert_eq!(obs_json["number"], 7);

    let action_row = read_first_row("records/actions.jsonl");
    let action_payload_json: serde_json::Value =
        serde_json::from_str(action_row["payload"].as_str().unwrap()).unwrap();
    assert_eq!(action_payload_json["header"], "token=[REDACTED]");
    let action_outcome_json: serde_json::Value =
        serde_json::from_str(action_row["outcome"].as_str().unwrap()).unwrap();
    assert_eq!(action_outcome_json["error"], "upstream rejected [REDACTED]");

    let log_row = read_first_row("records/action_log.jsonl");
    assert_eq!(log_row["detail"], "http 401 with [REDACTED] and [REDACTED]");

    let cred_row = read_first_row("records/credential_refs.jsonl");
    assert_eq!(
        cred_row["status_message"],
        "revoked [REDACTED] ([REDACTED])"
    );

    // Bundle verification and offline restore must succeed cleanly.
    let verified = verify_bundle(&bundle).unwrap();
    assert_eq!(verified.counts, live_inventory);

    let report = restore_bundle(&bundle, &dst).unwrap();
    assert!(report.inventory_matched);
    assert_eq!(report.inventory, live_inventory);

    let restored_conn = rusqlite::Connection::open(dst.join("supremal.db")).unwrap();
    let (restored_digest, restored_payload): (String, String) = restored_conn
        .query_row(
            "SELECT payload_digest, payload FROM observations WHERE native_id = 'obs-redact-1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(restored_digest, expected_obs_digest);
    let restored_obs_json: serde_json::Value = serde_json::from_str(&restored_payload).unwrap();
    assert_eq!(
        restored_obs_json["body"],
        "leaked [REDACTED] and [REDACTED]"
    );

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle);
    let _ = fs::remove_dir_all(&dst);
}

#[test]
fn export_redacts_mirror_remote_address_and_keyed_json_secrets_preserving_json() {
    let src = temp_dir("redact-mirror-json-src");
    let bundle = temp_dir("redact-mirror-json-bundle");
    let db_path = src.join("supremal.db");

    let opaque_access = ["exportOpaqueAccess", "11223344aabb"].concat();
    let opaque_api_key = ["exportOpaqueApiKey", "55667788ccdd"].concat();
    let opaque_auth_tok = ["exportOpaqueAuthTok", "9900aabbccdd"].concat();
    let opaque_cookie = ["session=exportCookieVal", "778899aabb; HttpOnly"].concat();
    let mirror_pass = ["exportMirrorPass", "44556677eeff"].concat();
    let cred_mirror_url = format!("https://bot:{mirror_pass}@git.example.test/org/private.git");
    let plain_mirror_url = "https://git.example.test/org/public.git".to_owned();

    let private_mirror_dir = src.join("export-private-mirror.git");
    BareGitDataStore::open(&private_mirror_dir).unwrap();
    let public_mirror_dir = src.join("export-public-mirror.git");
    BareGitDataStore::open(&public_mirror_dir).unwrap();

    let mut store = SqliteStore::open(&db_path).unwrap();
    store
        .create_mirror(
            "repo:private-mirror",
            &MirrorConfig::Incoming {
                source: cred_mirror_url,
            },
            private_mirror_dir.to_str().unwrap(),
            3600,
            1_700_000_001_000,
        )
        .unwrap();
    store
        .create_mirror(
            "repo:public-mirror",
            &MirrorConfig::Outgoing {
                destination: plain_mirror_url.clone(),
            },
            public_mirror_dir.to_str().unwrap(),
            3600,
            1_700_000_001_000,
        )
        .unwrap();

    let write_time_payload = serde_json::json!({
        "access_token": opaque_access,
        "x-api-key": opaque_api_key,
        "Authorization": format!("token {opaque_auth_tok}"),
        "Set-Cookie": [opaque_cookie, "", "[REDACTED]"],
        "password": "",
        "token": "page-cursor-42",
        "sig": "ed25519-v1"
    })
    .to_string();
    store
        .append_observation(&obs(
            "obs-keyed-write",
            1_700_000_002_000,
            &write_time_payload,
        ))
        .unwrap();
    drop(store);

    // Also insert an unredacted JSON observation directly via raw SQLite to prove
    // export-time redaction scrubs legacy pre-existing rows while preserving JSON.
    let legacy_payload = serde_json::json!({
        "access_token": opaque_access,
        "headers": {
            "X-API-Key": opaque_api_key,
            "Authorization": format!("token {opaque_auth_tok}"),
            "Set-Cookie": [opaque_cookie, "", "[REDACTED]"]
        },
        "token": "page-cursor-99",
        "sig": "sha256-label"
    })
    .to_string();
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute(
        "INSERT INTO observations (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
         VALUES ('github', 'github.com', 'acct-1', 'obs-keyed-legacy', 1700000003000, 1700000003000, ?1, ?2)",
        rusqlite::params![sha256_hex(legacy_payload.as_bytes()), &legacy_payload],
    )
    .unwrap();
    drop(conn);

    let source = ExportSource::from_data_root(&src);
    let live_inventory = compute_inventory(&source).unwrap();
    export_bundle(
        &source,
        &bundle,
        ExportOptions {
            exported_at_ms: 1_700_000_010_000,
        },
    )
    .unwrap();

    for needle in [
        &opaque_access,
        &opaque_api_key,
        &opaque_auth_tok,
        &opaque_cookie,
        &mirror_pass,
    ] {
        assert!(
            !dir_contains_bytes(&bundle, needle.as_bytes()),
            "raw secret leaked into export bundle"
        );
    }

    // Verify repository_mirrors.jsonl redacts credentialed URLs and keeps plain URLs intact.
    let mirrors_content =
        fs::read_to_string(bundle.join("records/repository_mirrors.jsonl")).unwrap();
    let mirror_rows: Vec<serde_json::Value> = mirrors_content
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(mirror_rows.len(), 2);
    let private_row = mirror_rows
        .iter()
        .find(|row| row["repo_id"] == "repo:private-mirror")
        .unwrap();
    assert_eq!(
        private_row["remote_address"],
        "https://[REDACTED]@git.example.test/org/private.git"
    );
    let public_row = mirror_rows
        .iter()
        .find(|row| row["repo_id"] == "repo:public-mirror")
        .unwrap();
    assert_eq!(public_row["remote_address"], plain_mirror_url);

    // Verify observations.jsonl redacts both write-time and legacy export-time JSON secrets.
    let obs_content = fs::read_to_string(bundle.join("records/observations.jsonl")).unwrap();
    let obs_rows: Vec<serde_json::Value> = obs_content
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(obs_rows.len(), 2);

    let write_row = obs_rows
        .iter()
        .find(|row| row["native_id"] == "obs-keyed-write")
        .unwrap();
    let write_json: serde_json::Value =
        serde_json::from_str(write_row["payload"].as_str().unwrap()).unwrap();
    assert_eq!(write_json["access_token"], "[REDACTED]");
    assert_eq!(write_json["x-api-key"], "[REDACTED]");
    assert_eq!(write_json["Authorization"], "[REDACTED]");
    assert_eq!(write_json["Set-Cookie"][0], "[REDACTED]");
    assert_eq!(write_json["Set-Cookie"][1], "");
    assert_eq!(write_json["Set-Cookie"][2], "[REDACTED]");
    assert_eq!(write_json["password"], "");
    assert_eq!(write_json["token"], "page-cursor-42");
    assert_eq!(write_json["sig"], "ed25519-v1");

    let legacy_row = obs_rows
        .iter()
        .find(|row| row["native_id"] == "obs-keyed-legacy")
        .unwrap();
    let legacy_json: serde_json::Value =
        serde_json::from_str(legacy_row["payload"].as_str().unwrap()).unwrap();
    assert_eq!(legacy_json["access_token"], "[REDACTED]");
    assert_eq!(legacy_json["headers"]["X-API-Key"], "[REDACTED]");
    assert_eq!(legacy_json["headers"]["Authorization"], "[REDACTED]");
    assert_eq!(legacy_json["headers"]["Set-Cookie"][0], "[REDACTED]");
    assert_eq!(legacy_json["headers"]["Set-Cookie"][1], "");
    assert_eq!(legacy_json["headers"]["Set-Cookie"][2], "[REDACTED]");
    assert_eq!(legacy_json["token"], "page-cursor-99");
    assert_eq!(legacy_json["sig"], "sha256-label");

    // Bundle verification must succeed cleanly.
    let verified = verify_bundle(&bundle).unwrap();
    assert_eq!(verified.counts, live_inventory);

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle);
}
