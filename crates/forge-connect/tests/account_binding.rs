use std::collections::VecDeque;
use std::path::PathBuf;

use forge_connect::{
    AccountCredentialStore, AccountHandle, AuthBinding, CancellationToken, FetchOutcome,
    GhCliTransport, GitHubConnector, GraphQlTransport, InMemoryAccountCredentialStore,
    MergifyConnector, MergifyHttpTransport, RateBudget, TransportError,
};

struct SequencedTransport {
    responses: VecDeque<Result<String, TransportError>>,
    calls: usize,
    cancel_after_first: Option<CancellationToken>,
}

impl GraphQlTransport for SequencedTransport {
    fn execute(&mut self, _query: &str) -> Result<String, TransportError> {
        self.calls += 1;
        if self.calls == 1
            && let Some(ref token) = self.cancel_after_first
        {
            token.cancel();
        }
        self.responses
            .pop_front()
            .unwrap_or_else(|| Err(TransportError::Failed("no response".to_owned())))
    }
}

struct CountingMergify {
    calls: usize,
}

impl MergifyHttpTransport for CountingMergify {
    fn get(&mut self, _url: &str, _mergify_version: &str) -> Result<String, TransportError> {
        self.calls += 1;
        Ok(r#"{"batches":[]}"#.to_owned())
    }
}

#[test]
fn gh_cli_transport_uses_isolated_config_dir_and_stops_when_detached() {
    let dir = std::env::temp_dir().join(format!("supremal-gh-isolation-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sentinel = dir.join("hosts.yml");
    std::fs::write(&sentinel, "github.com:\n  user: alice\n").unwrap();

    let handle = AccountHandle::new(
        "github",
        "github.com",
        "work-42",
        "work",
        AuthBinding::ReusedCli {
            config_dir: dir.clone(),
        },
    );
    let cancel = CancellationToken::new();

    assert_eq!(handle.resolve_gh_config_dir().unwrap(), dir.as_path());

    // Detached handle refuses transport resolution while leaving the user's GH_CONFIG_DIR untouched.
    handle.detach();
    let mut transport = GhCliTransport::for_account(handle.clone(), cancel.clone());
    let err = transport.execute("query { viewer { login } }").unwrap_err();
    assert!(matches!(err, TransportError::Disconnected(_)));
    assert!(sentinel.exists());
    assert_eq!(
        std::fs::read_to_string(&sentinel).unwrap(),
        "github.com:\n  user: alice\n"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn gh_cli_transport_passes_isolated_gh_config_dir_env_to_child() {
    use std::os::unix::fs::PermissionsExt;

    let base = std::env::temp_dir().join(format!("supremal-gh-env-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let config_dir = base.join("gh-account-work");
    std::fs::create_dir_all(&config_dir).unwrap();

    let fake_gh = base.join("fake-gh.sh");
    std::fs::write(
        &fake_gh,
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"gh_config_dir\":\"%s\"}' \"$GH_CONFIG_DIR\"\n",
    )
    .unwrap();
    let mut perms = std::fs::metadata(&fake_gh).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fake_gh, perms).unwrap();

    let handle = AccountHandle::new(
        "github",
        "github.com",
        "work-42",
        "work",
        AuthBinding::ReusedCli {
            config_dir: config_dir.clone(),
        },
    );
    let cancel = CancellationToken::new();
    let mut transport = GhCliTransport::with_binary(handle, cancel, &fake_gh);
    let raw = transport.execute("query { viewer { login } }").unwrap();
    assert_eq!(
        raw,
        format!(r#"{{"gh_config_dir":"{}"}}"#, config_dir.display())
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn github_connector_aborts_pagination_when_cancelled_mid_poll() {
    let cancel = CancellationToken::new();
    let handle = AccountHandle::new(
        "github",
        "github.com",
        "work-1",
        "work",
        AuthBinding::DirectCredential {
            credential_ref: "supremal:github:work-1".to_owned(),
        },
    );
    let page1 = serde_json::json!({
        "data": {
            "repository": {
                "pullRequests": {
                    "pageInfo": { "hasNextPage": true, "endCursor": "cursor-2" },
                    "nodes": [{
                        "id": "PR_1",
                        "number": 1,
                        "title": "First PR",
                        "state": "OPEN",
                        "url": "https://github.com/org/repo/pull/1",
                        "baseRefName": "main",
                        "updatedAt": "2026-12-30T00:00:00Z",
                        "commits": { "nodes": [{ "commit": { "oid": "abc", "committedDate": "2026-12-30T00:00:00Z", "statusCheckRollup": null } }] }
                    }]
                }
            }
        }
    })
    .to_string();

    let transport = SequencedTransport {
        responses: VecDeque::from([Ok(page1), Ok("{}".to_owned())]),
        calls: 0,
        cancel_after_first: Some(cancel.clone()),
    };

    let mut connector =
        GitHubConnector::with_account_handle(transport, RateBudget::default_at(0), handle, cancel);
    let outcome = connector.fetch_open_changes("org", "repo", 1_000);
    assert!(matches!(outcome, FetchOutcome::Denied { .. }));
    // Second page must never be fetched after cancellation fired.
    assert_eq!(connector.into_inner().calls, 1);
}

#[test]
fn mergify_connector_disconnect_drops_transport_and_blocks_future_calls() {
    let cancel = CancellationToken::new();
    let handle = AccountHandle::new(
        "mergify",
        "api.mergify.com",
        "work-mergify",
        "work",
        AuthBinding::DirectCredential {
            credential_ref: "supremal:mergify:work".to_owned(),
        },
    );
    let mut connector =
        MergifyConnector::with_account(CountingMergify { calls: 0 }, handle.clone(), cancel);

    let ok = connector.fetch_live_status("org", "repo", 10);
    assert!(ok.is_complete());

    connector.disconnect();
    assert!(handle.is_detached());
    assert!(connector.cancellation_token().is_cancelled());

    let denied = connector.fetch_live_status("org", "repo", 20);
    assert!(matches!(denied, FetchOutcome::Denied { .. }));
}

#[test]
fn in_memory_credential_store_deletes_only_target_account_credential() {
    let store = InMemoryAccountCredentialStore::new();
    let work_ref = "supremal:github:work-1";
    let personal_ref = "supremal:github:personal-1";
    let work_val = format!("{}-{}", "synthetic-work", 1001);
    let personal_val = format!("{}-{}", "synthetic-personal", 2002);

    store.set_token(work_ref, &work_val).unwrap();
    store.set_token(personal_ref, &personal_val).unwrap();

    assert!(store.delete_token(work_ref).unwrap());
    assert!(!store.delete_token(work_ref).unwrap());
    assert_eq!(store.get_token(work_ref).unwrap(), None);
    assert_eq!(
        store.get_token(personal_ref).unwrap().as_deref(),
        Some(personal_val.as_str())
    );

    let work_handle = AccountHandle::new(
        "github",
        "github.com",
        "work-1",
        "work",
        AuthBinding::DirectCredential {
            credential_ref: work_ref.to_owned(),
        },
    );
    let personal_handle = AccountHandle::new(
        "github",
        "github.com",
        "personal-1",
        "personal",
        AuthBinding::ReusedCli {
            config_dir: PathBuf::from("/tmp/personal-gh"),
        },
    );
    work_handle.detach();
    assert!(work_handle.resolve_credential_ref().is_err());
    assert!(personal_handle.resolve_gh_config_dir().is_ok());
}
