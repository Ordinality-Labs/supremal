use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
    let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()))
}

use forge_connect::github::GitHubConnector;
use forge_connect::model::{GraphQlTransport, RateBudget, TransportError};
use forge_core::trunk::{
    CheckVerdict, HostGateStatus, NotEvaluatedReason, TrunkHealth, VerdictBasis,
};
use forge_server::trunk::{
    GitHubTrunkSource, HostCheckObservation, TrunkMonitor, TrunkMonitorConfig,
    TrunkObservationPayload, read_latest_trunk_snapshot, record_trunk_observation,
};
use forge_store::{RecordKind, SqliteStore};
use serde_json::{Value, json};

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn python_bin() -> &'static str {
    if cfg!(windows) { "python" } else { "python3" }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_repo_with_fast_check(repo_dir: &Path, initial_status: &str) -> String {
    fs::create_dir_all(repo_dir.join("scripts")).unwrap();
    git(repo_dir, &["init", "-b", "main"]);
    git(repo_dir, &["config", "user.name", "Supremal Test"]);
    git(repo_dir, &["config", "user.email", "test@supremal.invalid"]);

    let script = r#"import os, sys
tree = sys.argv[1]
with open(os.path.join(tree, "status.txt"), "r", encoding="utf-8") as f:
    text = f.read().strip()
if text != "ok":
    sys.stderr.write("marker check failed: status=" + text + "\n")
    sys.exit(1)
"#;
    fs::write(repo_dir.join("scripts").join("check_marker.py"), script).unwrap();

    let config = json!({
        "trunk_checks": [
            {
                "name": "marker-check",
                "command": [python_bin(), "{tool}/scripts/check_marker.py", "{tree}"],
                "inputs": ["status.txt"],
                "timeout": "10s",
                "memory_limit": "128MiB"
            }
        ]
    });
    fs::write(
        repo_dir.join(".supremal.json"),
        serde_json::to_string_pretty(&config).unwrap(),
    )
    .unwrap();
    fs::write(repo_dir.join("status.txt"), format!("{initial_status}\n")).unwrap();

    git(repo_dir, &["add", "."]);
    git(repo_dir, &["commit", "-m", "initial trunk commit"]);
    git(repo_dir, &["rev-parse", "HEAD"])
}

fn http_get_json(addr: &str, token: &str, path: &str) -> (Value, Duration) {
    let started = Instant::now();
    let mut conn = TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write!(
        conn,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    conn.read_to_string(&mut raw).unwrap();
    let elapsed = started.elapsed();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    (serde_json::from_str(body).unwrap(), elapsed)
}

fn assert_matches_trunk_schema(payload: &Value) {
    assert_eq!(payload["schema"], "ordinality.forge.v1");
    assert_eq!(payload["command"], "trunk");
    assert_eq!(payload["ok"], true);
    let data = payload["data"].as_object().expect("data object");
    let health = data["health"].as_str().expect("health string");
    assert!(matches!(health, "working" | "broken" | "unknown"));
    let host_gate = data["host_gate"].as_str().expect("host_gate string");
    assert!(matches!(host_gate, "green" | "red" | "unknown"));
    assert!(data["checks"].is_array());
    assert!(data["reason"].is_string());
}

#[test]
fn offline_local_clone_evaluates_supremal_json_and_matches_cli_http_and_mcp() {
    let root = unique_temp_dir("sup-trunk-offline");
    let repo = root.join("repo");
    let db = root.join("store").join("supremal.db");

    let first_oid = init_repo_with_fast_check(&repo, "ok");

    // 1. Offline one-shot evaluation with no GitHub credentials.
    let once = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .args(["serve", "--repo"])
        .arg(&repo)
        .args(["--branch", "main", "--db"])
        .arg(&db)
        .args(["--once", "--json"])
        .output()
        .unwrap();
    assert!(
        once.status.success(),
        "sup serve --once failed: {}",
        String::from_utf8_lossy(&once.stderr)
    );
    let once_json: Value = serde_json::from_slice(&once.stdout).unwrap();
    assert_matches_trunk_schema(&once_json);
    assert_eq!(once_json["data"]["health"], "working");
    assert_eq!(once_json["data"]["host_gate"], "unknown");
    assert_eq!(once_json["data"]["commit"], first_oid);
    assert_eq!(once_json["data"]["checks"][0]["name"], "marker-check");
    assert_eq!(once_json["data"]["checks"][0]["verdict"], "pass");
    assert_eq!(once_json["data"]["checks"][0]["basis"], "evaluated");

    // --fail-on broken exits 0 when working.
    let cli_ok = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["trunk", "--db"])
        .arg(&db)
        .args(["--fail-on", "broken"])
        .output()
        .unwrap();
    assert_eq!(cli_ok.status.code(), Some(0));

    // 2. Land a breaking commit on main, then start background `sup serve`.
    fs::write(repo.join("status.txt"), "broken\n").unwrap();
    git(&repo, &["add", "status.txt"]);
    git(&repo, &["commit", "-m", "break trunk marker"]);
    let broken_oid = git(&repo, &["rev-parse", "HEAD"]);

    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .env_remove("GH_TOKEN")
            .env_remove("GITHUB_TOKEN")
            .args(["serve", "--bind", "127.0.0.1:0", "--repo"])
            .arg(&repo)
            .args(["--branch", "main", "--poll-interval-secs", "1", "--db"])
            .arg(&db)
            .arg("--json")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    let startup: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(startup["ok"], true);
    let addr = startup["data"]["address"].as_str().unwrap().to_owned();
    let token = startup["data"]["session_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Wait for background monitor to evaluate the new commit (well under 60s).
    let deadline = Instant::now() + Duration::from_secs(15);
    let http_json = loop {
        let (body, _) = http_get_json(&addr, &token, "/api/v1/trunk");
        if body["data"]["commit"] == broken_oid && body["data"]["health"] == "broken" {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "background monitor did not persist broken verdict in time; last={body}"
        );
        std::thread::park_timeout(Duration::from_millis(50));
    };
    assert_matches_trunk_schema(&http_json);

    // Non-blocking read latency while writer holds the single-writer lock.
    let (cached_http, elapsed) = http_get_json(&addr, &token, "/api/v1/trunk");
    assert_eq!(cached_http, http_json);
    assert!(
        elapsed < Duration::from_millis(250),
        "GET /api/v1/trunk took {elapsed:?} while writer held lock"
    );

    // 3. CLI `sup trunk --json` matches HTTP `GET /api/v1/trunk`.
    let cli_json_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["trunk", "--db"])
        .arg(&db)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(cli_json_out.status.code(), Some(0));
    let cli_json: Value = serde_json::from_slice(&cli_json_out.stdout).unwrap();
    assert_eq!(cli_json, http_json);

    // 4. CLI `sup trunk --fail-on broken` exits 1 and prints actual reason & check verdict.
    let cli_fail = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["trunk", "--db"])
        .arg(&db)
        .args(["--fail-on", "broken"])
        .output()
        .unwrap();
    assert_eq!(cli_fail.status.code(), Some(1));
    let cli_text = String::from_utf8(cli_fail.stdout).unwrap();
    assert!(
        cli_text
            .contains("Trunk: broken (host gate: unknown, reason: failing checks: marker-check)")
    );
    assert!(cli_text.contains("marker-check: fail (basis: evaluated)"));

    // 5. MCP `forge_trunk` returns the exact same persisted payload.
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["mcp", "--store"])
        .arg(&db)
        .args(["--actor", "agent-1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = mcp.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"forge_trunk","arguments":{{}}}}}}"#
        )
        .unwrap();
    }
    let mcp_out = mcp.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let mcp_resp: Value = serde_json::from_slice(&mcp_out.stdout).unwrap();
    assert_eq!(mcp_resp["result"]["isError"], false);
    let mcp_text = mcp_resp["result"]["content"][0]["text"].as_str().unwrap();
    let mcp_trunk: Value = serde_json::from_str(mcp_text).unwrap();
    assert_eq!(mcp_trunk, http_json);

    // 6. Verify SqliteStore persisted both Check and Verdict derived records.
    let ro = SqliteStore::open_readonly(&db).unwrap();
    assert!(!ro.list_view_records(RecordKind::Check).unwrap().is_empty());
    assert!(
        !ro.list_view_records(RecordKind::Verdict)
            .unwrap()
            .is_empty()
    );

    drop(child);
    let _ = fs::remove_dir_all(&root);
}

struct SequenceTransport {
    responses: VecDeque<String>,
}

impl GraphQlTransport for SequenceTransport {
    fn execute(&mut self, _query: &str) -> Result<String, TransportError> {
        self.responses
            .pop_front()
            .ok_or_else(|| TransportError::Failed("no more simulated responses".to_owned()))
    }
}

fn github_tip_response(oid: &str, checks: &[(&str, &str)]) -> String {
    let nodes: Vec<Value> = checks
        .iter()
        .map(|(name, conclusion)| {
            json!({
                "__typename": "CheckRun",
                "name": name,
                "status": "COMPLETED",
                "conclusion": conclusion,
            })
        })
        .collect();
    json!({
        "data": {
            "rateLimit": {
                "cost": 1,
                "remaining": 4990,
                "limit": 5000,
                "resetAt": "2027-01-01T12:00:00Z"
            },
            "repository": {
                "ref": {
                    "target": {
                        "oid": oid,
                        "committedDate": "2027-01-01T11:00:00Z",
                        "statusCheckRollup": {
                            "contexts": {
                                "pageInfo": { "hasNextPage": false, "endCursor": null },
                                "nodes": nodes
                            }
                        }
                    }
                }
            }
        }
    })
    .to_string()
}

#[test]
fn simulated_main_sequence_with_failing_fast_check_and_green_host_gate() {
    let root = unique_temp_dir("sup-trunk-sim");
    let repo = root.join("repo");
    let db = root.join("sup.db");
    let mirrors = root.join("mirrors");

    // Commit 1: passing trunk.
    let c1 = init_repo_with_fast_check(&repo, "ok");

    // Commit 2: breaks marker-check while host skips marker-check (host_gate = green).
    fs::write(repo.join("status.txt"), "broken\n").unwrap();
    git(&repo, &["add", "status.txt"]);
    git(&repo, &["commit", "-m", "land broken marker"]);
    let c2 = git(&repo, &["rev-parse", "HEAD"]);

    // Commit 3: repairs marker-check.
    fs::write(repo.join("status.txt"), "ok\n").unwrap();
    git(&repo, &["add", "status.txt"]);
    git(&repo, &["commit", "-m", "repair marker"]);
    let c3 = git(&repo, &["rev-parse", "HEAD"]);

    let transport = SequenceTransport {
        responses: VecDeque::from([
            github_tip_response(&c1, &[("ci/build", "SUCCESS"), ("marker-check", "SUCCESS")]),
            github_tip_response(&c2, &[("ci/build", "SUCCESS"), ("marker-check", "SKIPPED")]),
            github_tip_response(&c3, &[("ci/build", "SUCCESS"), ("marker-check", "SKIPPED")]),
        ]),
    };
    let connector = GitHubConnector::new(transport, RateBudget::default_at(10_000));
    let cfg = TrunkMonitorConfig {
        local_repo: Some(repo.clone()),
        mirror_data_dir: mirrors,
        repo_id: "ordinality".to_owned(),
        branch: "main".to_owned(),
        poll_interval: Duration::from_secs(30),
        sandbox: None,
        github: Some(GitHubTrunkSource {
            owner: "Ordinality-Labs".to_owned(),
            repo: "ordinality".to_owned(),
            host: "github.com".to_owned(),
            gh_config_dir: root.join("gh"),
        }),
    };

    let mut store = SqliteStore::open(&db).unwrap();
    let mut monitor = TrunkMonitor::with_connector(cfg, connector);

    let s1 = monitor.poll_once(&mut store, 10_000).unwrap().unwrap();
    assert_eq!(s1.status.health, TrunkHealth::Working);
    assert_eq!(s1.status.host_gate, HostGateStatus::Green);

    // Commit 2: host gate is green, but fast check catches failure -> Broken.
    let s2 = monitor.poll_once(&mut store, 20_000).unwrap().unwrap();
    assert_eq!(s2.status.health, TrunkHealth::Broken);
    assert_eq!(s2.status.host_gate, HostGateStatus::Green);
    let marker2 = s2.checks.iter().find(|c| c.name == "marker-check").unwrap();
    assert_eq!(marker2.decision.verdict, CheckVerdict::Fail);
    assert_eq!(marker2.decision.basis, VerdictBasis::Evaluated);

    // Verify non-blocking read while writer is still open.
    let started = Instant::now();
    let ro = SqliteStore::open_readonly(&db).unwrap();
    let read_s2 = read_latest_trunk_snapshot(&ro).unwrap().unwrap();
    assert!(started.elapsed() < Duration::from_millis(50));
    assert_eq!(read_s2.status.health, TrunkHealth::Broken);
    assert_eq!(read_s2.status.host_gate, HostGateStatus::Green);

    // Commit 3: fast check passes -> Working again.
    let s3 = monitor.poll_once(&mut store, 30_000).unwrap().unwrap();
    assert_eq!(s3.status.health, TrunkHealth::Working);
    assert_eq!(s3.status.host_gate, HostGateStatus::Green);

    // Also verify carried failure across neutral/cancelled/timed_out host conclusions.
    for conclusion in ["SKIPPED", "NEUTRAL", "CANCELLED", "TIMED_OUT"] {
        let obs_fail = TrunkObservationPayload {
            repo: "Ordinality-Labs/ordinality".to_owned(),
            branch: "main".to_owned(),
            commit: format!("fail-{conclusion}"),
            committed_at: None,
            observed_at_ms: 40_000,
            source: "github".to_owned(),
            host_gate: HostGateStatus::Red,
            required_checks: vec!["ratchet".to_owned()],
            host_checks: vec![HostCheckObservation {
                name: "ratchet".to_owned(),
                status: Some("COMPLETED".to_owned()),
                conclusion: Some("FAILURE".to_owned()),
                trusted_reporter: true,
            }],
            configured_checks: Vec::new(),
            evaluations: Vec::new(),
        };
        record_trunk_observation(&mut store, "github", "github.com", "acct", &obs_fail).unwrap();

        let obs_next = TrunkObservationPayload {
            repo: "Ordinality-Labs/ordinality".to_owned(),
            branch: "main".to_owned(),
            commit: format!("next-{conclusion}"),
            committed_at: None,
            observed_at_ms: 50_000,
            source: "github".to_owned(),
            host_gate: HostGateStatus::Green,
            required_checks: vec!["ratchet".to_owned()],
            host_checks: vec![HostCheckObservation {
                name: "ratchet".to_owned(),
                status: Some("COMPLETED".to_owned()),
                conclusion: Some(conclusion.to_owned()),
                trusted_reporter: true,
            }],
            configured_checks: Vec::new(),
            evaluations: Vec::new(),
        };
        let snap = record_trunk_observation(&mut store, "github", "github.com", "acct", &obs_next)
            .unwrap()
            .unwrap();
        assert_eq!(snap.status.health, TrunkHealth::Broken);
        assert_eq!(snap.status.host_gate, HostGateStatus::Green);
        assert_eq!(snap.checks[0].decision.basis, VerdictBasis::Carried);
    }

    drop(store);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn checker_modified_by_change_without_sandbox_stays_not_evaluated() {
    let root = unique_temp_dir("sup-trunk-trust");
    let repo = root.join("repo");
    let db = root.join("sup.db");
    let mirrors = root.join("mirrors");

    let _c1 = init_repo_with_fast_check(&repo, "ok");

    let cfg = TrunkMonitorConfig::local(repo.clone(), mirrors, "main");
    let mut store = SqliteStore::open(&db).unwrap();
    let mut monitor = TrunkMonitor::from_config(cfg);

    let s1 = monitor.poll_once(&mut store, 1_000).unwrap().unwrap();
    assert_eq!(s1.status.health, TrunkHealth::Working);

    // Edit the checker script itself on main without a container sandbox configured.
    fs::write(
        repo.join("scripts").join("check_marker.py"),
        "import sys\nsys.exit(0)\n",
    )
    .unwrap();
    git(&repo, &["add", "scripts/check_marker.py"]);
    git(&repo, &["commit", "-m", "edit checker script"]);

    let s2 = monitor.poll_once(&mut store, 2_000).unwrap().unwrap();
    assert_eq!(s2.status.health, TrunkHealth::Unknown);
    assert_eq!(s2.checks[0].decision.verdict, CheckVerdict::NotEvaluated);
    assert_eq!(
        s2.checks[0].decision.reason,
        Some(NotEvaluatedReason::CheckerModifiedByChange)
    );

    drop(store);
    let _ = fs::remove_dir_all(&root);
}
