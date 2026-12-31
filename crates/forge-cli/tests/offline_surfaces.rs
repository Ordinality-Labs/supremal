use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use forge_query::clock::FixedClock;
use forge_query::model::{
    StoredAttempt, StoredChange, StoredCheck, StoredRepository, StoredReview, StoredRevision,
    StoredVerdict,
};
use forge_query::{OfflineQueryEngine, QueryConfig, project_observation_v1};
use forge_server::http::LoopbackServer;
use forge_store::{ObservationInput, SqliteStore, sha256_hex};
use serde_json::Value;

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("supremal-e2e-{label}-{}-{id}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn append_obs<T: serde::Serialize>(
    store: &mut SqliteStore,
    native_id: &str,
    at_ms: i64,
    value: &T,
) {
    let payload = serde_json::to_string(value).unwrap();
    store
        .append_observation(&ObservationInput {
            provider: "github".to_owned(),
            instance: "github.com".to_owned(),
            account: "offline-test".to_owned(),
            native_id: native_id.to_owned(),
            observed_at_ms: at_ms,
            occurred_at_ms: at_ms,
            payload_digest: sha256_hex(payload.as_bytes()),
            payload,
        })
        .unwrap();
}

fn seed_realistic_store(db: &Path, t0: i64) -> SqliteStore {
    let mut store = SqliteStore::open(db).unwrap();
    append_obs(
        &mut store,
        "repository:main",
        t0,
        &StoredRepository {
            name: "Ordinality-Labs/ordinality".to_owned(),
            trunk_branch: Some("main".to_owned()),
            trunk_commit: Some("f3debb4".to_owned()),
            host_gate: Some("green".to_owned()),
            observed_at_ms: Some(t0 as u64),
        },
    );
    append_obs(
        &mut store,
        "check:file-size-ratchet",
        t0,
        &StoredCheck {
            name: "file-size-ratchet".to_owned(),
            skippable_by_batch: true,
            can_fail_on_trunk: true,
            skip_paths: vec!["docs/**".to_owned()],
            declares_inputs: false,
            reproduce_command: Some("python scripts/check-file-size-ratchet.py".to_owned()),
        },
    );
    append_obs(
        &mut store,
        "verdict:ratchet-1",
        t0 - 180_000,
        &StoredVerdict {
            check: "file-size-ratchet".to_owned(),
            commit: Some("a094e5b".to_owned()),
            observed_conclusion: Some("success".to_owned()),
            trusted_reporter: true,
            commit_order: Some(1),
            observed_at_ms: Some((t0 - 180_000) as u64),
            ..StoredVerdict::default()
        },
    );
    append_obs(
        &mut store,
        "verdict:ratchet-2",
        t0,
        &StoredVerdict {
            check: "file-size-ratchet".to_owned(),
            commit: Some("f3debb4".to_owned()),
            observed_conclusion: Some("failure".to_owned()),
            trusted_reporter: true,
            commit_order: Some(2),
            landing_pr: Some(4568),
            batch_number: Some(901),
            check_ran_in_batch: Some(false),
            diagnostic: Some("ERROR: docs/prototypes/app.js: 1200 lines exceeds 1000".to_owned()),
            observed_at_ms: Some(t0 as u64),
            ..StoredVerdict::default()
        },
    );
    append_obs(
        &mut store,
        "change:pr-5092",
        t0,
        &StoredChange {
            id: "pr-5092".to_owned(),
            pr_number: Some(5092),
            title: "Tighten file-size ratchet baseline for app.js".to_owned(),
            state: Some("open".to_owned()),
            revision: Some("rev5092a".to_owned()),
            base: Some("f3debb4".to_owned()),
            touches_failing_file: true,
            repair_passes_check: true,
            queued: true,
            touched_paths: vec!["docs/prototypes/app.js".to_owned()],
            reviews: vec![StoredReview {
                reviewer: "alice".to_owned(),
                state: "approved".to_owned(),
                occurred_at_ms: Some((t0 - 60_000) as u64),
                body: Some("Looks good to restore trunk.".to_owned()),
            }],
            observed_at_ms: Some(t0 as u64),
            ..StoredChange::default()
        },
    );
    append_obs(
        &mut store,
        "revision:rev5092a",
        t0 - 90_000,
        &StoredRevision {
            change_id: "pr-5092".to_owned(),
            commit: "rev5092a".to_owned(),
            tree: Some("tree5092".to_owned()),
            summary: Some("Update baseline and trim helper".to_owned()),
            occurred_at_ms: Some((t0 - 90_000) as u64),
        },
    );
    append_obs(
        &mut store,
        "attempt:batch-902",
        t0 - 30_000,
        &StoredAttempt {
            id: "batch-902".to_owned(),
            change_ids: vec!["pr-5092".to_owned()],
            outcome: "queued".to_owned(),
            check: Some("file-size-ratchet".to_owned()),
            occurred_at_ms: Some((t0 - 30_000) as u64),
            ..StoredAttempt::default()
        },
    );
    store.rebuild_views(1, project_observation_v1).unwrap();
    store
}

#[test]
fn cli_mcp_and_http_return_matching_offline_data_while_writer_holds_lock() {
    let dir = temp_dir("parity");
    let db = dir.join("forge.db");
    let t0: i64 = 1_700_000_000_000;
    let now_ms: u64 = (t0 + 125_000) as u64; // 2m 5s later

    // Hold the exclusive SQLite writer lock for the entire test.
    let _writer = seed_realistic_store(&db, t0);

    let sup = env!("CARGO_BIN_EXE_sup");
    let run_cli = |extra: &[&str]| -> Value {
        let out = Command::new(sup)
            .args(extra)
            .args([
                "--store",
                db.to_str().unwrap(),
                "--now-ms",
                &now_ms.to_string(),
                "--json",
            ])
            .output()
            .expect("run sup");
        assert_eq!(
            out.status.code(),
            Some(0),
            "command {:?} failed: {}",
            extra,
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("valid json")
    };

    let cli_trunk = run_cli(&["trunk"]);
    let cli_next = run_cli(&["next"]);
    let cli_why = run_cli(&["why", "pr-5092"]);
    let cli_incident = run_cli(&["incident"]);
    let cli_doctor = run_cli(&["doctor"]);

    assert_eq!(cli_trunk["data"]["health"], "broken");
    assert_eq!(cli_trunk["data"]["data_age"]["age_label"], "2m 5s ago");
    assert_eq!(cli_next["data"]["total"], 1);
    assert_eq!(cli_next["data"]["items"][0]["step"], "decide");
    assert_eq!(cli_why["data"]["step"], "decide");
    assert_eq!(cli_why["data"]["timeline"].as_array().unwrap().len(), 3);
    assert_eq!(
        cli_incident["data"]["open_incidents"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(cli_doctor["data"]["telemetry"], false);

    // Verify `sup trunk --fail-on broken` exits 1 when trunk is broken.
    let broken_exit = Command::new(sup)
        .args([
            "trunk",
            "--fail-on",
            "broken",
            "--store",
            db.to_str().unwrap(),
            "--now-ms",
            &now_ms.to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(broken_exit.status.code(), Some(1));

    // Verify `sup mcp` returns identical JSON payloads for the same snapshot.
    let mut mcp_child = Command::new(sup)
        .args([
            "mcp",
            "--store",
            db.to_str().unwrap(),
            "--now-ms",
            &now_ms.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = mcp_child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"forge_trunk","arguments":{{}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"forge_next","arguments":{{}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"forge_why","arguments":{{"change":"pr-5092"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"forge_packet","arguments":{{"change":"pr-5092"}}}}}}"#
        )
        .unwrap();
    }
    let mcp_out = mcp_child.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let mcp_lines: Vec<Value> = String::from_utf8(mcp_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(mcp_lines.len(), 4);

    let mcp_trunk: Value = serde_json::from_str(
        mcp_lines[0]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let mcp_next: Value = serde_json::from_str(
        mcp_lines[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let mcp_why: Value = serde_json::from_str(
        mcp_lines[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let mcp_packet: Value = serde_json::from_str(
        mcp_lines[3]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    assert_eq!(mcp_trunk, cli_trunk);
    assert_eq!(mcp_next, cli_next);
    assert_eq!(mcp_why, cli_why);
    assert_eq!(mcp_packet["data"]["mode"], "read_only");
    assert_eq!(mcp_packet["data"]["data_age"]["age_label"], "2m 5s ago");

    // Verify loopback HTTP server returns identical JSON and serves embedded web UI.
    let engine = Arc::new(OfflineQueryEngine::new(
        QueryConfig {
            store_path: Some(db.clone()),
            ..QueryConfig::default()
        },
        Arc::new(FixedClock::new(now_ms)),
    ));
    let server = LoopbackServer::bind("127.0.0.1:0".parse().unwrap(), engine, None)
        .unwrap()
        .spawn();
    let addr = server.local_addr();
    let token = server.session_token().to_owned();

    let http_get = |path: &str, with_token: bool| -> String {
        let mut stream = TcpStream::connect(addr).unwrap();
        let tok_hdr = if with_token {
            format!("X-Supremal-Token: {token}\r\n")
        } else {
            String::new()
        };
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\n{tok_hdr}Connection: close\r\n\r\n"
        )
        .unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).unwrap();
        buf
    };

    let trunk_http = http_get("/api/v1/trunk", true);
    assert!(trunk_http.starts_with("HTTP/1.1 200 OK"));
    let (_, body) = trunk_http.split_once("\r\n\r\n").unwrap();
    let http_trunk_json: Value = serde_json::from_str(body).unwrap();
    assert_eq!(http_trunk_json, cli_trunk);

    let ui_http = http_get("/", false);
    assert!(ui_http.starts_with("HTTP/1.1 200 OK"));
    assert!(ui_http.contains(&token));
    assert!(ui_http.contains("/assets/app.js"));

    // Verify CLI refuses offline writes without mutating state.
    let refuse = Command::new(sup)
        .args([
            "enqueue",
            "--store",
            db.to_str().unwrap(),
            "--now-ms",
            &now_ms.to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(refuse.status.code(), Some(1));
    let refuse_json: Value = serde_json::from_slice(&refuse.stdout).unwrap();
    assert_eq!(refuse_json["ok"], false);
    assert_eq!(refuse_json["data"]["code"], "offline_write_refused");
    assert_eq!(refuse_json["data"]["queued"], false);

    drop(server);
    drop(_writer);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn next_json_completes_under_200ms_for_200_open_changes() {
    let dir = temp_dir("perf-200");
    let db = dir.join("forge.db");
    let t0: i64 = 1_700_000_000_000;
    let now_ms: u64 = (t0 + 30_000) as u64;

    {
        let mut store = SqliteStore::open(&db).unwrap();
        for idx in 0..200_u64 {
            append_obs(
                &mut store,
                &format!("change:pr-{idx:04}"),
                t0,
                &StoredChange {
                    id: format!("pr-{idx:04}"),
                    pr_number: Some(idx + 1),
                    title: format!("Change #{idx} implementing feature"),
                    state: Some("open".to_owned()),
                    revision: Some(format!("rev{idx:04}")),
                    own_check_failed_while_trunk_passes: idx % 10 == 0,
                    needs_decision: idx % 7 == 0,
                    queued: idx % 2 == 0,
                    observed_at_ms: Some(t0 as u64),
                    ..StoredChange::default()
                },
            );
        }
        store.rebuild_views(1, project_observation_v1).unwrap();
    }

    let start = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "next",
            "--store",
            db.to_str().unwrap(),
            "--now-ms",
            &now_ms.to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    let elapsed = start.elapsed();

    assert_eq!(out.status.code(), Some(0));
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["data"]["total"], 200);
    assert_eq!(body["data"]["shown"], 200);
    assert!(
        elapsed.as_millis() < 200,
        "sup next --json for 200 changes took {}ms (budget 200ms)",
        elapsed.as_millis()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rehearse_leaves_user_checkout_and_config_byte_identical() {
    let dir = temp_dir("rehearse-r75");
    let repo = dir.join("repo");
    let mirror_dir = dir.join("mirrors");
    std::fs::create_dir_all(&repo).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "user.email", "test@example.com"]);
    std::fs::write(repo.join("file.txt"), "base\n").unwrap();
    git(&["add", "file.txt"]);
    git(&["commit", "-m", "base"]);

    git(&["checkout", "-b", "feature"]);
    std::fs::write(repo.join("feature.txt"), "hello\n").unwrap();
    git(&["add", "feature.txt"]);
    git(&["commit", "-m", "feature"]);
    git(&["checkout", "main"]);

    let config_before = std::fs::read(repo.join(".git").join("config")).unwrap();
    let head_before = std::fs::read(repo.join(".git").join("HEAD")).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "rehearse",
            "--repo",
            repo.to_str().unwrap(),
            "--mirror-dir",
            mirror_dir.to_str().unwrap(),
            "--base",
            "main",
            "feature",
            "--now-ms",
            "1700000000000",
            "--json",
        ])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "rehearse failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["data"]["clean"], true);
    assert_eq!(body["data"]["covered"], 1);

    // R7.5: user checkout, HEAD, and Git config remain byte-identical.
    assert_eq!(
        std::fs::read(repo.join(".git").join("config")).unwrap(),
        config_before
    );
    assert_eq!(
        std::fs::read(repo.join(".git").join("HEAD")).unwrap(),
        head_before
    );

    let _ = std::fs::remove_dir_all(&dir);
}
