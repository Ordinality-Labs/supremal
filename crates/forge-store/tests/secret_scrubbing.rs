use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::account::AccountId;
use forge_core::action::ActionKind;
use forge_core::auth::{CredentialRef, CredentialStatus, Provider};
use forge_core::review::{
    AllowedNow, FourFacts, HostSays, ProofVerifies, ReviewAccount, ReviewDraft, ReviewInboxItem,
    ReviewItemKind, ReviewTarget, SupremalSaw,
};
use forge_core::routing::TrustClass;
use forge_core::runner::{
    ChangeRequest, HashedBlobRef, JobBudget, JobOutcome, JobResultSubmission, JobSpec, LogChunk,
    LogStream, RunnerConstraints, RunnerRecord, RunnerStatus, TrunkPolicy, resolve_job_policy,
};
use forge_store::backup::{BackupState, test_restore_backup};
use forge_store::export::{ExportOptions, ExportSource, export_bundle, restore_bundle};
use forge_store::profile::CachedRepository;
use forge_store::roles::{
    FileStore, GitDataStore, GitObjectKind, RecordsStore, SearchDocument, SearchStore,
};
use forge_store::runner::LeaseClaim;
use forge_store::{
    BareGitDataStore, DerivedRecord, FilesystemFileStore, NewAction, NewActionLogEntry,
    ObservationInput, QueuePauseUpdate, RecordKind, SqliteSearchStore, SqliteStore, sha256_hex,
};
use rusqlite::Connection;
use serde_json::{Value, json};

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sup-secret-scrub-{label}-{}-{id}",
        std::process::id(),
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Build synthetic secrets dynamically so static secret scanners do not mistake test inputs
/// for real credentials while still matching `forge_core::packet::redact_secrets`.
fn seeded_gh_token() -> String {
    format!("{}{}", "ghp_", "mocksecret12345")
}

fn seeded_bearer() -> String {
    format!("Bearer {}{}", "tok_", "mockbearer98765")
}

fn seeded_pem() -> String {
    format!(
        "{}\nmock-private-material\n{}",
        "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----"
    )
}

fn assert_db_contains_no_secret(db_path: &Path, secrets: &[&str]) {
    let conn = Connection::open(db_path).unwrap();
    let mut tables_stmt = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .unwrap();
    let tables: Vec<String> = tables_stmt
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();

    for table in tables {
        let mut stmt = conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
        let col_count = stmt.column_count();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            for i in 0..col_count {
                let raw = match row.get_ref(i).unwrap() {
                    rusqlite::types::ValueRef::Text(bytes) => {
                        String::from_utf8_lossy(bytes).into_owned()
                    }
                    rusqlite::types::ValueRef::Blob(bytes) => {
                        String::from_utf8_lossy(bytes).into_owned()
                    }
                    _ => continue,
                };
                for secret in secrets {
                    assert!(
                        !raw.contains(secret),
                        "raw secret leaked in table `{table}` column {i}: {raw}"
                    );
                }
            }
        }
    }
}

#[test]
fn scrubs_secrets_at_every_forge_store_write_boundary_and_preserves_json() {
    let root = temp_dir("write-boundaries");
    let db_path = root.join("supremal.db");
    let search_db_path = root.join("search.db");
    let gh = seeded_gh_token();
    let bearer = seeded_bearer();
    let pem = seeded_pem();
    let secrets = [
        gh.as_str(),
        bearer.as_str(),
        pem.as_str(),
        "mock-private-material",
    ];

    let mut store = SqliteStore::open(&db_path).unwrap();

    // 1. observations.payload (JSON with token + PEM private key with newlines) + payload_digest
    let obs_payload = json!({
        "title": format!("auth {gh}"),
        "nested": { "header": bearer, "pem": pem },
        "safe": "keep-me"
    })
    .to_string();
    let obs_input = ObservationInput {
        provider: "github".into(),
        instance: "github.com".into(),
        account: "acct-1".into(),
        native_id: "pr/99".into(),
        observed_at_ms: 1_700_000_000_000,
        occurred_at_ms: 1_700_000_000_000,
        payload_digest: sha256_hex(obs_payload.as_bytes()),
        payload: obs_payload,
    };
    let seq = store.append_observation(&obs_input).unwrap().unwrap();
    // Repeating the same raw observation deduplicates against the recomputed digest.
    assert_eq!(store.append_observation(&obs_input).unwrap(), None);

    let stored_obs = store.observations_after(0).unwrap();
    assert_eq!(stored_obs.len(), 1);
    assert_eq!(
        stored_obs[0].payload_digest,
        sha256_hex(stored_obs[0].payload.as_bytes()),
        "payload_digest must stay consistent with stored redacted payload"
    );
    let parsed_obs: Value = serde_json::from_str(&stored_obs[0].payload).unwrap();
    assert_eq!(parsed_obs["title"], "auth [REDACTED]");
    assert_eq!(parsed_obs["nested"]["header"], "[REDACTED]");
    assert_eq!(parsed_obs["nested"]["pem"], "[REDACTED]");
    assert_eq!(parsed_obs["safe"], "keep-me");

    // 2. actions.payload, actions.outcome, action_log.detail
    let action_payload = json!({ "cmd": format!("curl -H '{bearer}'"), "pem": pem }).to_string();
    let action_outcome = json!({ "stderr": format!("failed with {gh}") }).to_string();
    store
        .record_action_with_log(
            &NewAction {
                id: "act-secret-1".into(),
                idempotency_key: "idem-secret-1".into(),
                action_class: "local_write".into(),
                state: "sending".into(),
                actor: "agent:bot".into(),
                account: "acct-1".into(),
                grant_id: None,
                payload: action_payload,
                outcome: Some(action_outcome),
                created_at_ms: 100,
                updated_at_ms: 100,
            },
            &NewActionLogEntry {
                action_id: "act-secret-1".into(),
                idempotency_key: "idem-secret-1".into(),
                event_kind: "started".into(),
                state: "sending".into(),
                initiator: "agent:bot".into(),
                agent: Some("bot".into()),
                executor: "local".into(),
                account: "acct-1".into(),
                grant_id: None,
                detail: format!("init {gh}"),
                created_at_ms: 100,
            },
        )
        .unwrap();
    store
        .update_action_state(
            "sending",
            Some(&json!({ "error": format!("denied {bearer}") }).to_string()),
            &NewActionLogEntry {
                action_id: "act-secret-1".into(),
                idempotency_key: "idem-secret-1".into(),
                event_kind: "failed".into(),
                state: "failed".into(),
                initiator: "agent:bot".into(),
                agent: Some("bot".into()),
                executor: "local".into(),
                account: "acct-1".into(),
                grant_id: None,
                detail: format!("log detail {bearer}"),
                created_at_ms: 200,
            },
        )
        .unwrap();
    store
        .append_action_log(&NewActionLogEntry {
            action_id: "act-secret-1".into(),
            idempotency_key: "idem-secret-1".into(),
            event_kind: "note".into(),
            state: "failed".into(),
            initiator: "agent:bot".into(),
            agent: None,
            executor: "local".into(),
            account: "acct-1".into(),
            grant_id: None,
            detail: format!("followup {gh}"),
            created_at_ms: 300,
        })
        .unwrap();

    let act = store.get_action("act-secret-1").unwrap().unwrap();
    let parsed_act_payload: Value = serde_json::from_str(&act.payload).unwrap();
    assert_eq!(parsed_act_payload["pem"], "[REDACTED]");
    let parsed_act_outcome: Value = serde_json::from_str(act.outcome.as_deref().unwrap()).unwrap();
    assert_eq!(parsed_act_outcome["error"], "denied [REDACTED]");

    // 3. runner_job_logs.text, runner_jobs.result, runner_report_deliveries.last_error
    let constraints = RunnerConstraints {
        platform: "linux".into(),
        arch: "x86_64".into(),
        tools: vec!["cargo".into()],
    };
    store
        .register_runner(RunnerRecord {
            id: "runner-1".into(),
            status: RunnerStatus::Approved,
            trust_class: TrustClass::Untrusted,
            capabilities: constraints.clone(),
        })
        .unwrap();
    store.approve_runner("runner-1").unwrap();
    store
        .enqueue_runner_job(JobSpec {
            id: "job-secret-1".into(),
            repository: "owner/repo".into(),
            publishes: false,
            protected_approved: false,
            policy: resolve_job_policy(
                &TrunkPolicy {
                    checks: vec!["test".into()],
                    trust_class: TrustClass::Untrusted,
                    runner: constraints,
                    budget: JobBudget {
                        max_duration_secs: 60,
                        max_cost_micro_usd: 100,
                    },
                    secrets: vec![],
                },
                &ChangeRequest::default(),
                false,
            ),
        })
        .unwrap();
    let lease = store
        .lease_runner_job("runner-1", 1_000, 10)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();
    let claim = LeaseClaim {
        job_id: &lease.job_id,
        runner_id: &lease.runner_id,
        fence: lease.fence,
    };
    store
        .append_runner_log(
            claim,
            1_001,
            &LogChunk {
                stream: LogStream::Stdout,
                text: format!("stdout leaked {gh}\n"),
            },
        )
        .unwrap();
    store
        .append_runner_log(
            claim,
            1_002,
            &LogChunk {
                stream: LogStream::Stderr,
                text: format!("stderr leaked {bearer}\n"),
            },
        )
        .unwrap();
    let artifact_bytes = b"safe bytes";
    let artifact_ref = HashedBlobRef {
        name: format!("report-{gh}.txt"),
        sha256: sha256_hex(artifact_bytes),
        size_bytes: artifact_bytes.len() as u64,
    };
    let blobs = store.runner_blobs(claim, 1_003).unwrap();
    blobs.write_artifact(&artifact_ref, artifact_bytes).unwrap();
    let finished = store
        .submit_runner_result(
            claim,
            1_004,
            JobResultSubmission {
                outcome: JobOutcome::Passed,
                artifacts: vec![artifact_ref],
            },
        )
        .unwrap();
    let logs = store.list_finished_runner_logs("job-secret-1").unwrap();
    assert_eq!(logs[0].text, "stdout leaked [REDACTED]\n");
    assert_eq!(logs[1].text, "stderr leaked [REDACTED]\n");
    assert_eq!(
        finished.result.as_ref().unwrap().artifacts[0].name,
        "report-[REDACTED].txt"
    );

    store
        .start_runner_delivery("stream-1", 1, "payload-1")
        .unwrap();
    store
        .finish_runner_delivery("stream-1", 1, Some(&format!("delivery failed: {bearer}")))
        .unwrap();

    // 4. credential_refs.status_message (save & update)
    let mut cred = CredentialRef {
        id: "cred-secret-1".into(),
        provider: Provider::GitHub,
        instance: "github.com".into(),
        provider_user_id: "123".into(),
        login: "alice".into(),
        scopes: "read:user".into(),
        store_backend: "keychain".into(),
        status: CredentialStatus::Missing,
        expires_at_ms: None,
        created_at_ms: 100,
        updated_at_ms: 100,
    };
    store.save_credential_ref(&cred).unwrap();
    cred.status = CredentialStatus::Expired;
    cred.updated_at_ms = 200;
    store.update_credential_status(&cred).unwrap();
    let loaded_cred = store.credential_ref("cred-secret-1").unwrap().unwrap();
    assert_eq!(loaded_cred.status, CredentialStatus::Expired);

    // 5. view_* materialized views (upsert_view)
    for (idx, kind) in [
        RecordKind::Proposal,
        RecordKind::Change,
        RecordKind::Incident,
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("id-view-{idx}");
        store
            .upsert_view(&DerivedRecord {
                kind,
                id: id.clone(),
                source_seq: seq,
                payload: json!({ "note": format!("leaked {gh}"), "pem": pem }).to_string(),
            })
            .unwrap();
        let derived = store.get_derived(kind, &id).unwrap().unwrap();
        let parsed: Value = serde_json::from_str(&derived.payload).unwrap();
        assert_eq!(parsed["note"], "leaked [REDACTED]");
        assert_eq!(parsed["pem"], "[REDACTED]");
    }

    // 6. SqliteSearchStore::upsert_document (search_terms.body)
    let mut search = SqliteSearchStore::open(&search_db_path).unwrap();
    search
        .upsert_document(&SearchDocument {
            id: "doc-1".into(),
            text: format!("searchable summary with {gh} and {bearer}"),
            source_revision: 1,
        })
        .unwrap();
    let found = search.search_terms(&["summary"], 10).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].text,
        "searchable summary with [REDACTED] and [REDACTED]"
    );
    assert!(search.search_terms(&[&gh], 10).unwrap().is_empty());

    // 7. review_items & review_drafts
    let account = ReviewAccount {
        provider: "github".into(),
        instance: "github.com".into(),
        account: "alice".into(),
    };
    let target = ReviewTarget {
        source: account.clone(),
        repository: "owner/repo".into(),
        change: "42".into(),
    };
    store
        .replace_review_items(
            &account,
            &[ReviewInboxItem {
                id: "rev-1".into(),
                kind: ReviewItemKind::ReviewRequest,
                target: target.clone(),
                title: format!("Review PR with {gh}"),
                facts: FourFacts {
                    host_says: HostSays {
                        approval_state: Some("pending".into()),
                        approval_rules: None,
                    },
                    supremal_saw: SupremalSaw {
                        revision: "abc123".into(),
                        trunk: Some("main".into()),
                        rehearsal: Some(format!("note {bearer}")),
                        observed_at_ms: 100,
                    },
                    proof_verifies: ProofVerifies::NotRequired,
                    allowed_now: AllowedNow {
                        actions: vec![ActionKind::Comment],
                    },
                },
                approvals: vec![],
            }],
        )
        .unwrap();
    store
        .save_review_draft(&ReviewDraft {
            id: "draft-1".into(),
            target,
            revision: "abc123".into(),
            body: format!("LGTM, remove {gh} and {pem}"),
        })
        .unwrap();
    let items = store.list_review_items().unwrap();
    assert_eq!(items[0].title, "Review PR with [REDACTED]");
    let draft = store.get_review_draft("draft-1").unwrap().unwrap();
    assert_eq!(draft.body, "LGTM, remove [REDACTED] and [REDACTED]");

    // 8. repository_cache.payload (and positive control: profile_accounts.credential_key intact)
    let acct_id = AccountId::parse("github:github.com:123").unwrap();
    let cred_key = store.prepare_account_credential(&acct_id).unwrap();
    assert_eq!(cred_key.len(), 64);
    store.activate_account(&acct_id).unwrap();
    store
        .cache_repository(&CachedRepository {
            account: acct_id.clone(),
            repository: "owner/repo".into(),
            payload: json!({ "description": format!("cached {gh}") }).to_string(),
        })
        .unwrap();
    let cached = store
        .cached_repository(&acct_id, "owner/repo")
        .unwrap()
        .unwrap();
    let parsed_cached: Value = serde_json::from_str(&cached.payload).unwrap();
    assert_eq!(parsed_cached["description"], "cached [REDACTED]");
    assert_eq!(
        store.account_credential_key(&acct_id).unwrap().as_deref(),
        Some(cred_key.as_str())
    );

    // 9. queue_pauses.reason & update_action_state_and_queue_pause
    let pause_reason = store
        .record_queue_pause("owner/repo", &format!("incident {gh}"), 9_999)
        .unwrap();
    assert!(!pause_reason.contains(&gh));
    assert!(pause_reason.contains("[REDACTED]"));
    store
        .record_action_with_log(
            &NewAction {
                id: "act-pause".into(),
                idempotency_key: "idem-pause".into(),
                action_class: "remote_safe".into(),
                state: "sending".into(),
                actor: "operator".into(),
                account: "acct-1".into(),
                grant_id: None,
                payload: "{}".into(),
                outcome: None,
                created_at_ms: 400,
                updated_at_ms: 400,
            },
            &NewActionLogEntry {
                action_id: "act-pause".into(),
                idempotency_key: "idem-pause".into(),
                event_kind: "sending".into(),
                state: "sending".into(),
                initiator: "operator".into(),
                agent: None,
                executor: "local".into(),
                account: "acct-1".into(),
                grant_id: None,
                detail: "sending".into(),
                created_at_ms: 400,
            },
        )
        .unwrap();
    store
        .update_action_state_and_queue_pause(
            "sending",
            Some(&format!("confirmed {bearer}")),
            &NewActionLogEntry {
                action_id: "act-pause".into(),
                idempotency_key: "idem-pause".into(),
                event_kind: "confirmed".into(),
                state: "confirmed".into(),
                initiator: "operator".into(),
                agent: None,
                executor: "local".into(),
                account: "acct-1".into(),
                grant_id: None,
                detail: format!("confirmed {gh}"),
                created_at_ms: 500,
            },
            QueuePauseUpdate::Confirm {
                repository: "owner/repo",
                reason: &pause_reason,
                at: &format!("2027-01-01T00:00:00Z {gh}"),
            },
        )
        .unwrap();

    drop(store);
    drop(search);

    // Verify ZERO raw secrets anywhere in either SQLite database.
    assert_db_contains_no_secret(&db_path, &secrets);
    assert_db_contains_no_secret(&search_db_path, &secrets);

    // 10. BackupState persistence & JSON serialization
    let state = BackupState {
        last_tested_restore_at_ms: Some(1_700_000_000_000),
        last_tested_restore_ok: Some(false),
        last_tested_restore_error: Some(format!("restore failed with {gh} and {bearer}")),
        ..BackupState::default()
    };
    state.save(&root).unwrap();
    let raw_backup_json = fs::read_to_string(root.join("backup.json")).unwrap();
    assert!(!raw_backup_json.contains(&gh));
    assert!(!raw_backup_json.contains(&bearer));
    assert!(raw_backup_json.contains("[REDACTED]"));

    let json_val = state.to_json_value();
    assert_eq!(
        json_val["last_tested_restore_error"],
        "restore failed with [REDACTED] and [REDACTED]"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn export_bundle_scrubs_legacy_sql_rows_and_restores_cleanly() {
    let root = temp_dir("legacy-export");
    let db_path = root.join("supremal.db");
    let bundle_dir = root.join("bundle");
    let restore_dir = root.join("restored");
    let gh = seeded_gh_token();
    let bearer = seeded_bearer();
    let pem = seeded_pem();

    // Create schema via SqliteStore, then close and seed legacy unredacted rows via raw SQL.
    {
        let mut store = SqliteStore::open(&db_path).unwrap();
        let acct = AccountId::parse("github:github.com:456").unwrap();
        store.prepare_account_credential(&acct).unwrap();
        store.activate_account(&acct).unwrap();
    }

    {
        let conn = Connection::open(&db_path).unwrap();
        let legacy_obs_payload = json!({ "msg": format!("legacy {gh}"), "key": pem }).to_string();
        conn.execute(
            "INSERT INTO observations (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
             VALUES ('github', 'github.com', 'acct', 'pr/1', 100, 100, 'stale-digest', ?1)",
            [&legacy_obs_payload],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO actions (id, idempotency_key, action_class, state, actor, account, grant_id, payload, outcome, created_at_ms, updated_at_ms)
             VALUES ('a1', 'k1', 'local_write', 'done', 'bot', 'acct', NULL, ?1, ?2, 100, 100)",
            [
                json!({ "token": gh }).to_string(),
                format!("outcome {bearer}"),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO action_log (action_id, idempotency_key, event_kind, state, initiator, agent, executor, account, grant_id, detail, created_at_ms)
             VALUES ('a1', 'k1', 'done', 'done', 'bot', NULL, 'local', 'acct', NULL, ?1, 100)",
            [format!("detail {bearer}")],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO view_proposals (id, source_seq, payload) VALUES ('pr/1', 1, ?1)",
            [json!({ "body": format!("view {gh}") }).to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO queue_pauses (repository, deadline_ms, reason, host_paused_at)
             VALUES ('owner/repo', 999, ?1, NULL)",
            [format!("Supremal 1: paused {gh}")],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO credential_refs (id, provider, instance, provider_user_id, login, scopes, store_backend, status, status_message, expires_at_ms, created_at_ms, updated_at_ms)
             VALUES ('c1', 'github', 'github.com', '456', 'alice', 'read', 'keychain', 'error', ?1, NULL, 100, 100)",
            [format!("err {bearer}")],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO review_drafts (id, payload) VALUES ('d1', ?1)",
            [json!({ "body": format!("draft {gh}") }).to_string()],
        )
        .unwrap();
    }

    let source = ExportSource::from_data_root(&root);
    export_bundle(
        &source,
        &bundle_dir,
        ExportOptions {
            exported_at_ms: 1_700_000_000_000,
        },
    )
    .unwrap();

    // Verify ZERO raw secrets appear in any records/*.jsonl file or manifest.json,
    // and profile_accounts.credential_key is never exported.
    let records_dir = bundle_dir.join("records");
    for entry in fs::read_dir(&records_dir).unwrap() {
        let path = entry.unwrap().path();
        let content = fs::read_to_string(&path).unwrap();
        assert!(
            !content.contains(&gh)
                && !content.contains(&bearer)
                && !content.contains("mock-private-material"),
            "raw secret leaked into {}",
            path.display()
        );
        for line in content.lines() {
            let row: Value = serde_json::from_str(line).unwrap();
            if path.file_name().unwrap() == "profile_accounts.jsonl" {
                assert!(row.get("credential_key").is_none());
            }
            if path.file_name().unwrap() == "observations.jsonl" {
                let payload_str = row["payload"].as_str().unwrap();
                let parsed: Value = serde_json::from_str(payload_str).unwrap();
                assert_eq!(parsed["msg"], "legacy [REDACTED]");
                assert_eq!(parsed["key"], "[REDACTED]");
                assert_eq!(
                    row["payload_digest"].as_str().unwrap(),
                    sha256_hex(payload_str.as_bytes())
                );
            }
        }
    }
    let manifest_raw = fs::read_to_string(bundle_dir.join("manifest.json")).unwrap();
    assert!(!manifest_raw.contains(&gh) && !manifest_raw.contains(&bearer));

    // Verify the scrubbed bundle still restores cleanly.
    let report = restore_bundle(&bundle_dir, &restore_dir).unwrap();
    assert!(report.inventory_matched);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn export_bundle_rejects_utf8_file_with_secret_naming_digest_without_echoing_secret() {
    let root = temp_dir("file-gate");
    let db_path = root.join("supremal.db");
    let files_dir = root.join("files");
    let bundle_dir = root.join("bundle");
    let gh = seeded_gh_token();

    {
        let _store = SqliteStore::open(&db_path).unwrap();
    }
    let file_store = FilesystemFileStore::open(&files_dir).unwrap();
    // Binary non-UTF-8 blob should be allowed.
    let _bin_digest = file_store.put_once(&[0xff, 0xfe, 0x00, 0x01]).unwrap();
    // UTF-8 blob containing a secret must fail export.
    let secret_bytes = format!("config token = {gh}\n").into_bytes();
    let bad_digest = file_store.put_once(&secret_bytes).unwrap();

    let source = ExportSource::from_data_root(&root);
    let err = export_bundle(
        &source,
        &bundle_dir,
        ExportOptions {
            exported_at_ms: 1_700_000_000_000,
        },
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains(bad_digest.as_str()),
        "error should name offending digest {}: {msg}",
        bad_digest.as_str()
    );
    assert!(
        !msg.contains(&gh),
        "error must not echo the raw secret: {msg}"
    );
    assert!(
        !bundle_dir.join("files").join(bad_digest.as_str()).exists(),
        "offending file must not be copied into the bundle"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn export_bundle_rejects_git_ref_with_secret_without_echoing_secret() {
    let root = temp_dir("git-gate");
    let db_path = root.join("supremal.db");
    let git_dir = root.join("git");
    let bundle_dir = root.join("bundle");
    let gh = seeded_gh_token();

    {
        let _store = SqliteStore::open(&db_path).unwrap();
    }
    let git_store = BareGitDataStore::open(git_dir.join("demo.git")).unwrap();
    let blob_oid = git_store
        .write_object(GitObjectKind::Blob, b"hello\n")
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
    let bad_ref = format!("refs/heads/leak-{gh}");
    git_store
        .update_ref_if_expected(&bad_ref, None, &commit_oid)
        .unwrap();

    let source = ExportSource::from_data_root(&root);
    let err = export_bundle(
        &source,
        &bundle_dir,
        ExportOptions {
            exported_at_ms: 1_700_000_000_000,
        },
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("detected secret"),
        "expected secret diagnostic, got: {msg}"
    );
    assert!(
        !msg.contains(&gh),
        "error must not echo the raw secret: {msg}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_restore_backup_redacts_error_in_report_and_backup_json() {
    let root = temp_dir("test-restore-error");
    let gh = seeded_gh_token();
    // Create a damaged bundle whose manifest.json triggers an error echoing format_version.
    let bad_bundle = root.join("damaged-bundle");
    fs::create_dir_all(&bad_bundle).unwrap();
    fs::write(
        bad_bundle.join("manifest.json"),
        serde_json::to_vec(&json!({ "format_version": format!("bad-{gh}") })).unwrap(),
    )
    .unwrap();

    let report = test_restore_backup(&root, Some(&bad_bundle), 1_700_000_000_000).unwrap();
    assert!(!report.ok);
    let err_str = report.error.as_deref().unwrap();
    assert!(
        !err_str.contains(&gh),
        "report.error leaked secret: {err_str}"
    );
    assert!(err_str.contains("[REDACTED]"));

    let report_json = report.to_json_value();
    let serialized = report_json.to_string();
    assert!(
        !serialized.contains(&gh),
        "report JSON leaked secret: {serialized}"
    );

    let raw_backup_json = fs::read_to_string(root.join("backup.json")).unwrap();
    assert!(
        !raw_backup_json.contains(&gh),
        "backup.json leaked secret: {raw_backup_json}"
    );
    assert!(raw_backup_json.contains("[REDACTED]"));

    let _ = fs::remove_dir_all(&root);
}
