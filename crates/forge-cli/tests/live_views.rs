use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use forge_connect::model::{CheckEntry, ProposalRecord, TrunkTip};
use forge_server::materialize::{materialize_views, proposal_observation, trunk_tip_observation};
use forge_store::SqliteStore;
use serde_json::Value;

struct TempDb(PathBuf);

impl TempDb {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sup-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> PathBuf {
        self.0.join("supremal.db")
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sup_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sup")
}

fn run_sup(store_path: &Path, args: &[&str]) -> (i32, Value) {
    let output = Command::new(sup_bin())
        .args(args)
        .env("SUP_STORE_PATH", store_path)
        .output()
        .expect("run sup");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let value: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "invalid JSON from sup {args:?}: {err}\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (code, value)
}

#[test]
fn cli_commands_read_live_materialized_views_from_sqlite() {
    let dir = TempDb::new("live-views");
    let db = dir.path();
    let now_ms = 1_700_000_000_000_i64;

    let tip = TrunkTip {
        account: None,
        branch: "main".into(),
        oid: "deadbeef1234567890".into(),
        committed_at: Some("2023-11-14T22:13:15Z".into()),
        checks: vec![
            CheckEntry {
                name: "ci/build".into(),
                title: Some("Build passed".into()),
                status: Some("COMPLETED".into()),
                conclusion: Some("SUCCESS".into()),
                started_at: None,
                completed_at: Some("2023-11-14T22:13:18Z".into()),
            },
            CheckEntry {
                name: "ci/test".into(),
                title: Some("test_foo failed".into()),
                status: Some("COMPLETED".into()),
                conclusion: Some("FAILURE".into()),
                started_at: None,
                completed_at: Some("2023-11-14T22:13:19Z".into()),
            },
        ],
        checks_complete: true,
    };
    let proposal = ProposalRecord {
        account: None,
        provider_id: "PR_kwDO_42".into(),
        number: 42,
        title: "Fix queue pause race".into(),
        state: "OPEN".into(),
        url: "https://github.com/Ordinality-Labs/supremal/pull/42".into(),
        head_oid: Some("feedface9876543210".into()),
        base_ref: "main".into(),
        updated_at: "2023-11-14T22:13:18Z".into(),
        checks: vec![
            CheckEntry {
                name: "ci/build".into(),
                title: Some("Build passed".into()),
                status: Some("COMPLETED".into()),
                conclusion: Some("SUCCESS".into()),
                started_at: None,
                completed_at: Some("2023-11-14T22:13:18Z".into()),
            },
            CheckEntry {
                name: "ci/test".into(),
                title: Some("test_foo failed".into()),
                status: Some("COMPLETED".into()),
                conclusion: Some("FAILURE".into()),
                started_at: None,
                completed_at: Some("2023-11-14T22:13:19Z".into()),
            },
        ],
        checks_complete: true,
        revisions: Vec::new(),
    };

    let mut store = SqliteStore::open(&db).expect("open store");
    store
        .append_observation(&trunk_tip_observation(
            "github",
            "github.com",
            "octo",
            "Ordinality-Labs/supremal",
            &tip,
            now_ms,
        ))
        .expect("append trunk observation");
    store
        .append_observation(&proposal_observation(
            "github",
            "github.com",
            "octo",
            "Ordinality-Labs/supremal",
            &proposal,
            now_ms,
        ))
        .expect("append proposal observation");
    materialize_views(&mut store).expect("materialize views");
    drop(store);

    let (code, trunk) = run_sup(&db, &["trunk", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(trunk["data"]["health"], "broken");
    assert_eq!(trunk["data"]["host_gate"], "red");

    let (fail_code, _) = run_sup(&db, &["trunk", "--fail-on", "broken", "--json"]);
    assert_eq!(fail_code, 1);

    let (code, next) = run_sup(&db, &["next", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(next["data"]["total"], 1);
    assert_eq!(next["data"]["items"][0]["change"], "#42");

    let (code, why) = run_sup(&db, &["why", "42", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(why["data"]["change"], "42");
    assert_ne!(why["data"]["reason_code"], "data_missing_or_stale");

    let (code, incidents) = run_sup(&db, &["incident", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(
        incidents["data"]["open_incidents"].as_array().map(Vec::len),
        Some(1)
    );

    let (code, report) = run_sup(&db, &["report", "landing", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(report["command"], "report landing");

    let (code, doctor) = run_sup(&db, &["doctor", "--json"]);
    assert_eq!(code, 0);
    assert!(doctor["data"]["findings"].is_array());
}
