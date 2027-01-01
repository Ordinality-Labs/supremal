use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use forge_connect::model::{CheckEntry, ProposalRecord, TrunkTip};
use forge_server::api::Server;
use forge_server::ingest::{IngestionSource, IngestionStatus, PollBatch, run_ingestion_cycle};
use forge_server::materialize::{proposal_observation, trunk_tip_observation};
use forge_server::mcp::dispatch_tool_with_store;
use forge_server::service::ServiceCheckpoint;
use forge_store::{RateBudgetRecord, SqliteStore};
use serde_json::{Value, json};
use tempfile::TempDir;

struct StaticSource {
    polls: Arc<AtomicUsize>,
    batch: PollBatch,
}

impl IngestionSource for StaticSource {
    fn poll(&mut self, _plan: &forge_server::service::CatchUpPlan, _now_ms: i64) -> PollBatch {
        self.polls.fetch_add(1, Ordering::SeqCst);
        self.batch.clone()
    }
}

fn sample_batch(now_ms: i64) -> PollBatch {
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
    let trunk_obs = trunk_tip_observation(
        "github",
        "github.com",
        "octo",
        "Ordinality-Labs/supremal",
        &tip,
        now_ms,
    );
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
    let pr_obs = proposal_observation(
        "github",
        "github.com",
        "octo",
        "Ordinality-Labs/supremal",
        &proposal,
        now_ms,
    );
    PollBatch {
        observations: vec![trunk_obs, pr_obs],
        rate_budgets: vec![RateBudgetRecord {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "octo".into(),
            hourly_limit: 5000,
            spent: 800,
            window_start_ms: now_ms - 300_000,
            remote_limit: Some(5000),
            last_remaining: Some(4200),
            reset_at_ms: Some(now_ms + 3_000_000),
            reset_at_raw: None,
            updated_at_ms: now_ms,
        }],
        endpoints_contacted: vec!["https://api.github.com".into()],
        status: IngestionStatus::Healthy,
        next_poll_ms: 50,
    }
}

fn raw_http(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect to loopback server");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set read timeout");
    stream
        .write_all(request.as_bytes())
        .expect("write HTTP request");
    let mut buf = String::new();
    let _ = stream.read_to_string(&mut buf);
    buf
}

fn split_http(response: &str) -> (u16, String, String) {
    let (head, body) = response
        .split_once("\r\n\r\n")
        .expect("valid HTTP response with header separator");
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("HTTP status code");
    (status, head.to_owned(), body.to_owned())
}

fn get_json(server: &Server, path: &str) -> Value {
    let addr = server.local_addr();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\n\r\n",
        server.session_token()
    );
    let (status, _, body) = split_http(&raw_http(addr, &req));
    assert_eq!(status, 200, "GET {path} failed with body: {body}");
    serde_json::from_str(&body).expect("valid JSON response")
}

#[test]
fn background_ingestion_populates_live_views_sse_doctor_and_mcp() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("supremal.db");
    let polls = Arc::new(AtomicUsize::new(0));
    let source = StaticSource {
        polls: Arc::clone(&polls),
        batch: sample_batch(1_700_000_000_000),
    };
    let server = Server::bind_with_ingestion(
        "127.0.0.1:0".parse().expect("loopback addr"),
        &db,
        Box::new(source),
        50,
    )
    .expect("bind server");

    // Wait for background worker to commit at least one cycle and materialize views.
    let deadline = Instant::now() + Duration::from_secs(5);
    let trunk = loop {
        let val = get_json(&server, "/api/v1/trunk");
        if val["data"]["health"] == "broken" {
            break val;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for background ingestion; last trunk={val}"
        );
        thread::park_timeout(Duration::from_millis(25));
    };
    assert!(polls.load(Ordering::SeqCst) >= 1);
    assert_eq!(trunk["data"]["host_gate"], "red");
    assert_eq!(trunk["data"]["checks"].as_array().map(Vec::len), Some(2));

    let next = get_json(&server, "/api/v1/next");
    assert_eq!(next["data"]["total"], 1);
    assert_eq!(next["data"]["items"][0]["change"], "#42");

    let why = get_json(&server, "/api/v1/why/42");
    assert_eq!(why["data"]["change"], "42");
    assert_ne!(why["data"]["reason_code"], "data_missing_or_stale");

    let incidents = get_json(&server, "/api/v1/incidents");
    let open = incidents["data"]["open_incidents"]
        .as_array()
        .expect("open_incidents array");
    assert_eq!(open.len(), 1);
    assert_eq!(open[0]["check"], "ci/test");

    let report = get_json(&server, "/api/v1/report/landing");
    assert_eq!(report["ok"], true);
    assert_eq!(report["command"], "report landing");

    let doctor = get_json(&server, "/api/v1/doctor");
    assert_eq!(
        doctor["data"]["endpoints_contacted"],
        json!(["https://api.github.com"])
    );
    let findings = doctor["data"]["findings"].as_array().expect("findings");
    assert!(findings.iter().any(|f| {
        f["check"] == "ingestion_health"
            && f["status"] == "ok"
            && f["value"]
                .as_str()
                .is_some_and(|v| v.contains("healthy") && v.contains("observations: 2"))
    }));
    assert!(findings.iter().any(|f| {
        f["check"] == "api_allowance_left"
            && f["value"].as_str().is_some_and(|v| v.contains("4200/5000"))
    }));

    // Verify SSE /api/v1/events?once=1 emits committed observation events.
    let addr = server.local_addr();
    let sse_raw = raw_http(
        addr,
        &format!(
            "GET /api/v1/events?once=1 HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\n\r\n",
            server.session_token()
        ),
    );
    let (status, headers, body) = split_http(&sse_raw);
    assert_eq!(status, 200);
    assert!(headers.contains("text/event-stream"));
    assert!(body.contains("event: observation"));

    // Verify MCP live tools return store-backed data without replay flags.
    let mcp_trunk: Value = serde_json::from_str(
        &dispatch_tool_with_store("forge_trunk", "{}", &db).expect("mcp forge_trunk"),
    )
    .expect("valid json");
    assert_eq!(mcp_trunk["data"]["health"], "broken");

    let mcp_next: Value = serde_json::from_str(
        &dispatch_tool_with_store("forge_next", r#"{"limit":10}"#, &db).expect("mcp forge_next"),
    )
    .expect("valid json");
    assert_eq!(mcp_next["data"]["total"], 1);

    let mcp_why: Value = serde_json::from_str(
        &dispatch_tool_with_store("forge_why", r#"{"change":"42"}"#, &db).expect("mcp forge_why"),
    )
    .expect("valid json");
    assert_eq!(mcp_why["data"]["change"], "42");
    assert_ne!(mcp_why["data"]["reason_code"], "data_missing_or_stale");

    server.shutdown().expect("shutdown server");
}

#[test]
fn checkpoint_catch_up_resumes_after_sleep_without_duplicates() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("supremal.db");
    drop(SqliteStore::open(&db).expect("init db"));

    let t0 = 1_700_000_000_000_i64;
    let polls = Arc::new(AtomicUsize::new(0));
    let mut source = StaticSource {
        polls: Arc::clone(&polls),
        batch: sample_batch(t0),
    };
    let mut checkpoint = ServiceCheckpoint::new(0, 0);

    let first =
        run_ingestion_cycle(&db, &mut source, &mut checkpoint, 30_000, t0).expect("first cycle");
    assert_eq!(first.appended, 2);
    assert_eq!(first.deduplicated, 0);
    assert_eq!(first.highest_seq, 2);

    // Simulate process restart + 5-minute sleep gap: reload checkpoint from SQLite.
    let store = SqliteStore::open_readonly(&db).expect("open readonly");
    let saved = store
        .load_service_checkpoint()
        .expect("load checkpoint")
        .expect("checkpoint persisted");
    assert_eq!(saved.last_observation_seq, 2);
    assert_eq!(saved.last_poll_ms, t0);
    drop(store);

    let mut resumed = ServiceCheckpoint::new(
        saved.last_poll_ms.cast_unsigned(),
        saved.last_observation_seq,
    );
    let t_after_sleep = t0 + 300_000;
    let second = run_ingestion_cycle(&db, &mut source, &mut resumed, 30_000, t_after_sleep)
        .expect("catch-up cycle");
    assert!(second.catch_up_triggered);
    assert_eq!(second.appended, 0);
    assert_eq!(second.deduplicated, 2);
    assert_eq!(second.highest_seq, 2);

    let store = SqliteStore::open_readonly(&db).expect("reopen readonly");
    assert_eq!(store.observation_count().expect("obs count"), 2);
    let saved_after = store
        .load_service_checkpoint()
        .expect("load checkpoint")
        .expect("checkpoint persisted");
    assert_eq!(saved_after.last_poll_ms, t_after_sleep);
    assert_eq!(saved_after.last_observation_seq, 2);
}

#[test]
fn serve_hosts_embedded_spa_with_session_cookie_and_origin_protection() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("supremal.db");
    let server = Server::bind("127.0.0.1:0".parse().expect("loopback"), &db).expect("bind");
    let addr = server.local_addr();

    // Unauthenticated GET / is rejected with 401.
    let (status, _, _) = split_http(&raw_http(
        addr,
        &format!("GET / HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
    ));
    assert_eq!(status, 401);

    // Bad query token is rejected with 401.
    let (status, _, _) = split_http(&raw_http(
        addr,
        &format!("GET /?token=wrong HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
    ));
    assert_eq!(status, 401);

    // Bad Host header is rejected with 403 (DNS rebinding protection).
    let (status, _, _) = split_http(&raw_http(
        addr,
        &format!(
            "GET /?token={} HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            server.session_token()
        ),
    ));
    assert_eq!(status, 403);

    // Valid /?token=<token> redirects to / and sets HttpOnly SameSite=Strict cookie.
    let (status, headers, _) = split_http(&raw_http(
        addr,
        &format!(
            "GET /?token={} HTTP/1.1\r\nHost: {addr}\r\n\r\n",
            server.session_token()
        ),
    ));
    assert_eq!(status, 303);
    assert!(headers.contains("Location: /"));
    let cookie_line = headers
        .lines()
        .find(|line| line.starts_with("Set-Cookie: "))
        .expect("Set-Cookie header");
    assert!(cookie_line.contains("HttpOnly"));
    assert!(cookie_line.contains("SameSite=Strict"));
    let cookie_pair = cookie_line
        .trim_start_matches("Set-Cookie: ")
        .split(';')
        .next()
        .expect("cookie pair");

    // Cookie authenticates embedded SPA assets and live API endpoints.
    for (path, expected_type) in [
        ("/", "text/html"),
        ("/tokens.css", "text/css"),
        ("/app.css", "text/css"),
        ("/messages.js", "application/javascript"),
        ("/app.js", "application/javascript"),
    ] {
        let (status, headers, body) = split_http(&raw_http(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie_pair}\r\n\r\n"),
        ));
        assert_eq!(status, 200, "asset {path} should return 200");
        assert!(headers.contains(expected_type));
        assert!(headers.contains("Content-Security-Policy:"));
        assert!(!body.is_empty());
    }

    let (status, _, body) = split_http(&raw_http(
        addr,
        &format!("GET /api/v1/trunk HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie_pair}\r\n\r\n"),
    ));
    assert_eq!(status, 200);
    let trunk: Value = serde_json::from_str(&body).expect("trunk json");
    assert_eq!(trunk["command"], "trunk");

    server.shutdown().expect("shutdown");
}
