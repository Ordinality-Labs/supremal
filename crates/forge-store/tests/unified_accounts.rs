use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::account::AccountId;
use forge_core::auth::{CredentialRef, CredentialStatus, Provider};
use forge_store::export::{ExportOptions, ExportSource, export_bundle};
use forge_store::profile::{CachedRepository, Profile};
use forge_store::{CURRENT_SCHEMA_VERSION, SqliteStore};

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sup-unified-accounts-{label}-{}-{id}",
        std::process::id(),
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn oauth_ref(id: &str, provider: Provider, instance: &str, user_id: &str) -> CredentialRef {
    CredentialRef {
        id: id.into(),
        provider,
        instance: instance.into(),
        provider_user_id: user_id.into(),
        login: format!("user-{user_id}"),
        scopes: "read_user".into(),
        store_backend: "os-keyring".into(),
        status: CredentialStatus::Active,
        expires_at_ms: Some(2_000_000_000_000),
        created_at_ms: 1_700_000_000_000,
        updated_at_ms: 1_700_000_000_000,
    }
}

#[test]
fn direct_oauth_credential_ref_activates_profile_account_binds_and_disconnects_cleanly() {
    let root = temp_dir("lifecycle");
    let profile = Profile::new(&root, "work").unwrap();
    let mut store = SqliteStore::open(profile.database()).unwrap();

    let gitlab_ref = oauth_ref(
        "cred_1111111111111111111111111111111111111111111",
        Provider::GitLab,
        "https://gitlab.example.com",
        "42",
    );
    let forgejo_ref = oauth_ref(
        "cred_2222222222222222222222222222222222222222222",
        Provider::Forgejo,
        "https://codeberg.org",
        "99",
    );
    store.save_credential_ref(&gitlab_ref).unwrap();
    store.save_credential_ref(&forgejo_ref).unwrap();

    let gitlab_acct = AccountId::new("gitlab", "gitlab.example.com", "42").unwrap();
    let forgejo_acct = AccountId::new("forgejo", "codeberg.org", "99").unwrap();

    assert_eq!(
        store.credential_ref_for_account_id(&gitlab_acct).unwrap(),
        Some(gitlab_ref.clone())
    );
    assert_eq!(
        store.credential_ref_for_account_id(&forgejo_acct).unwrap(),
        Some(forgejo_ref.clone())
    );

    // Direct OAuth accounts are immediately bindable in repository_bindings.
    store
        .bind_repository("group/subgroup/service", &gitlab_acct)
        .unwrap();
    store.bind_repository("org/repo", &forgejo_acct).unwrap();

    assert_eq!(
        store
            .resolve_repository_account_by_instance("gitlab.example.com", "group/subgroup/service")
            .unwrap(),
        gitlab_acct
    );
    assert_eq!(
        store
            .resolve_repository_account_by_instance("codeberg.org", "org/repo")
            .unwrap(),
        forgejo_acct
    );

    // Cache a repository for each account.
    store
        .cache_repository(&CachedRepository {
            account: gitlab_acct.clone(),
            repository: "group/subgroup/service".into(),
            payload: r#"{"id":101}"#.into(),
        })
        .unwrap();
    store
        .cache_repository(&CachedRepository {
            account: forgejo_acct.clone(),
            repository: "org/repo".into(),
            payload: r#"{"id":202}"#.into(),
        })
        .unwrap();

    // Disconnect via profile lifecycle deletes linked credential_ref and repository_cache.
    store.disconnect_account(&gitlab_acct).unwrap();
    assert!(
        store
            .credential_ref_for_account_id(&gitlab_acct)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .cached_repository_by_instance("gitlab.example.com", "group/subgroup/service")
            .is_err()
    );
    assert!(
        store
            .resolve_repository_account_by_instance("gitlab.example.com", "group/subgroup/service")
            .is_err()
    );

    // Disconnect via auth logout lifecycle (delete_credential_ref) deactivates profile_accounts and clears cache.
    store.delete_credential_ref(&forgejo_ref.id).unwrap();
    assert!(
        store
            .cached_repository_by_instance("codeberg.org", "org/repo")
            .is_err()
    );
    assert!(
        store
            .resolve_repository_account_by_instance("codeberg.org", "org/repo")
            .is_err()
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn schema_12_migrates_to_unified_schema_preserving_bindings_and_backfilling_oauth() {
    let root = temp_dir("schema12-migrate");
    let profile = Profile::new(&root, "legacy").unwrap();
    let db_path = profile.database();

    // Open at current schema, seed a GitHub account + binding, then downgrade to schema 12
    // and insert an unlinked legacy credential_refs row.
    let gh_acct = AccountId::new("github", "github.com", "7").unwrap();
    {
        let mut store = SqliteStore::open(&db_path).unwrap();
        store.activate_account(&gh_acct).unwrap();
        store.bind_repository("org/app", &gh_acct).unwrap();
    }

    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "DROP TABLE IF EXISTS mirror_remote_refs;
             DROP TABLE IF EXISTS mirror_retained_commits;
             DROP TABLE IF EXISTS repository_mirrors;
             DROP TABLE IF EXISTS push_outbox;
             DROP TABLE IF EXISTS push_record_refs;
             DROP TABLE IF EXISTS push_records;
             DROP TABLE IF EXISTS repo_refs;
             DROP TABLE IF EXISTS runner_report_deliveries;
             DROP TABLE IF EXISTS runner_job_logs;
             DROP TABLE IF EXISTS runner_jobs;
             DROP TABLE IF EXISTS runners;
             DROP TABLE IF EXISTS spending_jobs;
             DROP TABLE IF EXISTS spending_credits;
             DROP TABLE IF EXISTS spending_budgets;
             DROP TABLE IF EXISTS dispatched_runs;
             DROP TABLE IF EXISTS result_reuse_log;
             DROP TABLE IF EXISTS check_input_declarations;
             DROP TABLE IF EXISTS ci_results;
             DROP TABLE IF EXISTS review_items;
             DROP TABLE IF EXISTS review_drafts;
             DROP INDEX IF EXISTS credential_refs_account;
             DROP TABLE credential_refs;
             CREATE TABLE credential_refs (
                 id TEXT PRIMARY KEY,
                 provider TEXT NOT NULL,
                 instance TEXT NOT NULL,
                 provider_user_id TEXT NOT NULL,
                 login TEXT NOT NULL,
                 scopes TEXT NOT NULL,
                 store_backend TEXT NOT NULL,
                 status TEXT NOT NULL,
                 expires_at_ms INTEGER,
                 created_at_ms INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE UNIQUE INDEX credential_refs_account
                 ON credential_refs (provider, instance, provider_user_id);
             INSERT INTO credential_refs (
                 id, provider, instance, provider_user_id, login, scopes, store_backend, status, expires_at_ms, created_at_ms, updated_at_ms
             ) VALUES (
                 'cred_3333333333333333333333333333333333333333333',
                 'gitlab',
                 'https://gitlab.example.com',
                 '55',
                 'alice',
                 'read_user',
                 'os-keyring',
                 'active',
                 2000000000000,
                 1700000000000,
                 1700000000000
             );
             DELETE FROM schema_migrations WHERE version > 12;
             PRAGMA user_version = 12;",
        )
        .unwrap();
    }

    let store = SqliteStore::open(&db_path).unwrap();
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);

    // Existing GitHub binding and account remain intact.
    assert_eq!(
        store
            .resolve_repository_account_by_instance("github.com", "org/app")
            .unwrap(),
        gh_acct
    );

    // Pre-existing schema 12 GitLab OAuth ref is backfilled into profile_accounts and linked.
    let gl_acct = AccountId::new("gitlab", "gitlab.example.com", "55").unwrap();
    assert_eq!(
        store
            .resolve_repository_account_by_instance("gitlab.example.com", "team/repo")
            .unwrap(),
        gl_acct
    );
    let linked = store
        .credential_ref_for_account_id(&gl_acct)
        .unwrap()
        .expect("backfilled credential ref");
    assert_eq!(
        linked.id,
        "cred_3333333333333333333333333333333333333333333"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn export_reconnect_manifest_deduplicates_unified_accounts() {
    let root = temp_dir("export-dedup");
    let profile = Profile::new(&root, "work").unwrap();
    let db_path = profile.database();

    let gh_acct = AccountId::new("github", "github.com", "10").unwrap();
    let az_acct = AccountId::new("azure-devops", "dev.azure.com", "30").unwrap();
    let gl_ref = oauth_ref(
        "cred_4444444444444444444444444444444444444444444",
        Provider::GitLab,
        "https://gitlab.example.com",
        "20",
    );

    {
        let mut store = SqliteStore::open(&db_path).unwrap();
        store.activate_account(&gh_acct).unwrap();
        store.save_credential_ref(&gl_ref).unwrap();
        store.activate_account(&az_acct).unwrap();
    }

    let bundle_dir = root.join("export-bundle");
    let manifest = export_bundle(
        &ExportSource {
            data_root: root.clone(),
            database: db_path,
            git_dir: None,
            files_dir: None,
        },
        &bundle_dir,
        ExportOptions {
            exported_at_ms: 1_700_000_005_000,
        },
    )
    .unwrap();

    // Exactly 3 reconnect items: github, gitlab (not duplicated!), azure-devops.
    assert_eq!(manifest.reconnect.len(), 3, "{:?}", manifest.reconnect);
    let providers: Vec<&str> = manifest
        .reconnect
        .iter()
        .map(|item| item.provider.as_str())
        .collect();
    assert!(providers.contains(&"github"));
    assert!(providers.contains(&"gitlab"));
    assert!(providers.contains(&"azure-devops"));
    assert!(
        manifest
            .excluded
            .iter()
            .any(|item| item.reason.contains("az/")),
        "expected az/ in excluded items: {:?}",
        manifest.excluded
    );

    let _ = fs::remove_dir_all(&root);
}
