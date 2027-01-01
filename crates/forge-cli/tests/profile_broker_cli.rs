use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::account::AccountId;
use forge_store::SqliteStore;
use forge_store::profile::{CachedRepository, Profile};
use serde_json::Value;

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sup-cli-broker-{label}-{}-{id}",
        std::process::id(),
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn auth_cli_supports_profile_flag_and_rejects_invalid_combinations() {
    let root = temp_dir("auth-profile");

    // `sup auth status --profile work` works cleanly on an empty profile.
    let status = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_DATA_DIR", &root)
        .args(["auth", "status", "--profile", "work"])
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    assert!(
        String::from_utf8_lossy(&status.stdout).contains("No direct sign-ins"),
        "stdout: {}",
        String::from_utf8_lossy(&status.stdout)
    );

    // Passing both --profile and --store is a usage error (exit 64).
    let both = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_DATA_DIR", &root)
        .args([
            "auth",
            "status",
            "--profile",
            "work",
            "--store",
            root.join("other.db").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(both.status.code(), Some(64));

    // Interactive OAuth login for azure-devops is rejected as out of scope (exit 64).
    let az_login = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_DATA_DIR", &root)
        .args([
            "auth",
            "login",
            "--provider",
            "azure-devops",
            "--client-id",
            "client-1",
            "--profile",
            "work",
        ])
        .output()
        .unwrap();
    assert_eq!(az_login.status.code(), Some(64));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn profile_cli_supports_multi_provider_open_az_config_and_ambiguity_rejection() {
    let root = temp_dir("multi-provider");
    let profile = Profile::new(&root, "work").unwrap();
    let gl_acct = AccountId::new("gitlab", "gitlab.example.com", "7").unwrap();
    let gl_acct_2 = AccountId::new("gitlab", "gitlab.example.com", "8").unwrap();
    let fj_acct = AccountId::new("forgejo", "codeberg.org", "9").unwrap();
    let az_acct = AccountId::new("azure-devops", "dev.azure.com", "11").unwrap();

    {
        let mut store = SqliteStore::open(profile.database()).unwrap();
        store.activate_account(&gl_acct).unwrap();
        store.activate_account(&fj_acct).unwrap();
        store.activate_account(&az_acct).unwrap();
        store
            .cache_repository(&CachedRepository {
                account: gl_acct.clone(),
                repository: "group/sub/repo".into(),
                payload: r#"{"id":701,"name":"repo"}"#.into(),
            })
            .unwrap();
        store
            .cache_repository(&CachedRepository {
                account: fj_acct.clone(),
                repository: "org/forgejo-repo".into(),
                payload: r#"{"provider_id":"901","full_name":"org/forgejo-repo"}"#.into(),
            })
            .unwrap();
        store
            .cache_repository(&CachedRepository {
                account: az_acct.clone(),
                repository: "myorg/myproj/myrepo".into(),
                payload: r#"{"id":"az-1","name":"myrepo"}"#.into(),
            })
            .unwrap();
    }

    // `sup profile work open` works for GitLab, Forgejo, and Azure DevOps without hardcoded "github".
    for (host, repo, expected_account) in [
        ("gitlab.example.com", "group/sub/repo", gl_acct.to_string()),
        ("codeberg.org", "org/forgejo-repo", fj_acct.to_string()),
        ("dev.azure.com", "myorg/myproj/myrepo", az_acct.to_string()),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_sup"))
            .env("SUP_DATA_DIR", &root)
            .args(["profile", "work", "open", host, repo, "--json"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "open {host} {repo} failed: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["ok"], Value::Bool(true));
        assert_eq!(parsed["data"]["account"], Value::String(expected_account));
    }

    // `az-config` prints the profile's isolated az/ directory and rejects non-Azure accounts.
    let az_cfg = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_DATA_DIR", &root)
        .args(["profile", "work", "az-config", &az_acct.to_string()])
        .output()
        .unwrap();
    assert!(az_cfg.status.success());
    assert_eq!(
        String::from_utf8_lossy(&az_cfg.stdout).trim(),
        profile.az_config(&az_acct).to_string_lossy()
    );

    let bad_gh_cfg = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_DATA_DIR", &root)
        .args(["profile", "work", "gh-config", &gl_acct.to_string()])
        .output()
        .unwrap();
    assert!(!bad_gh_cfg.status.success());

    // Activating a second GitLab account on the same host causes unbound fetch to fail as ambiguous.
    {
        let mut store = SqliteStore::open(profile.database()).unwrap();
        store.activate_account(&gl_acct_2).unwrap();
    }
    let ambiguous = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_DATA_DIR", &root)
        .args([
            "profile",
            "work",
            "fetch",
            "gitlab.example.com",
            "group/sub/other",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!ambiguous.status.success());

    // Explicit bind succeeds for nested GitLab repository paths.
    let bind = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_DATA_DIR", &root)
        .args([
            "profile",
            "work",
            "bind",
            "group/sub/repo",
            &gl_acct.to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        bind.status.success(),
        "bind failed: {}",
        String::from_utf8_lossy(&bind.stdout)
    );

    let _ = fs::remove_dir_all(&root);
}
