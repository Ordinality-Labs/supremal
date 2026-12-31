use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use forge_server::{
    ForgeServer, HttpStopRequest, ServerConfig, read_descriptor, send_emergency_stop,
};
use forge_store::{NewClaim, NewGrant, SqliteStore};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_db(label: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "supremal-server-test-{label}-{}-{id}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("forge.db")
}

fn cleanup(db: &Path) {
    if let Some(parent) = db.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}

fn raw_http_request(addr: &str, request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect loopback");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    let (head, body) = resp.split_once("\r\n\r\n").expect("valid HTTP response");
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, body.to_owned())
}

fn spawn_unresponsive_child() -> Child {
    #[cfg(unix)]
    {
        Command::new("sh")
            .args(["-c", "trap '' TERM INT; sleep 60"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn unresponsive unix child")
    }
    #[cfg(windows)]
    {
        Command::new("cmd")
            .args(["/C", "ping -n 60 127.0.0.1 >NUL"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn unresponsive windows child")
    }
}

#[test]
fn rejects_missing_or_wrong_token_and_disallowed_host_or_origin() {
    let db = temp_db("security");
    let server = ForgeServer::start(ServerConfig::new(&db)).unwrap();
    let desc = read_descriptor(&db).unwrap().expect("descriptor exists");
    let addr = desc.addr.clone();

    // Missing token -> 401
    let (status, _) = raw_http_request(
        &addr,
        &format!(
            "POST /api/v1/emergency-stop HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\n\r\n"
        ),
    );
    assert_eq!(status, 401);

    // Wrong token -> 401
    let (status, _) = raw_http_request(
        &addr,
        &format!(
            "POST /api/v1/emergency-stop HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer wrong-token\r\nContent-Length: 0\r\n\r\n"
        ),
    );
    assert_eq!(status, 401);

    // Disallowed Host -> 403
    let (status, _) = raw_http_request(
        &addr,
        &format!(
            "POST /api/v1/emergency-stop HTTP/1.1\r\nHost: evil.example:80\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\n\r\n",
            desc.token
        ),
    );
    assert_eq!(status, 403);

    // Disallowed Origin -> 403
    let (status, _) = raw_http_request(
        &addr,
        &format!(
            "POST /api/v1/emergency-stop HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\n\r\n",
            desc.token
        ),
    );
    assert_eq!(status, 403);

    // Allowed loopback Origin + valid Host + valid token -> 200
    let (status, body) = raw_http_request(
        &addr,
        &format!(
            "POST /api/v1/emergency-stop HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nAuthorization: Bearer {}\r\nIdempotency-Key: sec-stop-1\r\nContent-Length: 2\r\n\r\n{{}}",
            desc.token
        ),
    );
    assert_eq!(status, 200, "body: {body}");
    assert!(body.contains(r#""stopped":true"#));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(server.descriptor_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "descriptor must be owner-only (0600)");
    }

    // Debug formatting must never leak the session token.
    let debug_str = format!("{desc:?}");
    assert!(!debug_str.contains(&desc.token));
    assert!(debug_str.contains("[REDACTED]"));

    let desc_path = server.descriptor_path().to_path_buf();
    server.shutdown();
    assert!(!desc_path.exists());
    cleanup(&db);
}

#[test]
fn emergency_stop_halts_cooperative_worker_kills_unresponsive_child_revokes_grants_and_emits_sse() {
    let db = temp_db("workers-sse");
    {
        let mut store = SqliteStore::open(&db).unwrap();
        store
            .create_grant(&NewGrant {
                id: "grant-1".to_owned(),
                actor: "agent-1".to_owned(),
                repository: "Ordinality-Labs/ordinality".to_owned(),
                action_class: "A1".to_owned(),
                created_at_ms: 100,
            })
            .unwrap();
        store
            .create_grant(&NewGrant {
                id: "grant-2".to_owned(),
                actor: "agent-2".to_owned(),
                repository: "Ordinality-Labs/supremal".to_owned(),
                action_class: "A2".to_owned(),
                created_at_ms: 101,
            })
            .unwrap();
        store
            .create_claim(&NewClaim {
                id: "claim-1".to_owned(),
                owner: "agent-1".to_owned(),
                scope: "incident-1".to_owned(),
                created_at_ms: 102,
            })
            .unwrap();
    }

    let mut cfg = ServerConfig::new(&db);
    cfg.grace_timeout = Duration::from_millis(150);
    let server = ForgeServer::start(cfg).unwrap();
    let desc = read_descriptor(&db).unwrap().expect("descriptor exists");

    // Register a cooperative worker thread that exits on cancellation.
    let worker_guard = server.supervisor().register_worker("sync-loop");
    let worker_token = worker_guard.token();
    let (worker_done_tx, worker_done_rx) = mpsc::channel();
    let worker_thread = thread::spawn(move || {
        worker_token.wait_cancelled();
        worker_guard.finish();
        let _ = worker_done_tx.send(true);
    });

    // Register a simulated unresponsive child process.
    let child = spawn_unresponsive_child();
    server.supervisor().register_child("hung-check", child);
    assert_eq!(server.supervisor().active_count(), 2);

    // Connect an SSE subscriber to /api/v1/events before triggering stop.
    let sse_addr = desc.addr.clone();
    let sse_token = desc.token.clone();
    let (sse_ready_tx, sse_ready_rx) = mpsc::channel();
    let (sse_event_tx, sse_event_rx) = mpsc::channel();
    let sse_thread = thread::spawn(move || {
        let mut stream = TcpStream::connect(&sse_addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let req = format!(
            "GET /api/v1/events HTTP/1.1\r\nHost: {sse_addr}\r\nAuthorization: Bearer {sse_token}\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        // Read response headers + `: connected` comment.
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if line.trim() == ": connected" {
                let _ = sse_ready_tx.send(());
                break;
            }
            line.clear();
        }
        let mut collected = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap_or(0);
            if n == 0 {
                break;
            }
            collected.push_str(&line);
            if collected.contains("event: emergency_stop") && line == "\n" {
                let _ = sse_event_tx.send(collected);
                break;
            }
        }
    });

    sse_ready_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("SSE connected");

    let req = HttpStopRequest {
        reason: "runaway automation".to_owned(),
        actor: "operator".to_owned(),
        idempotency_key: Some("idem-live-1".to_owned()),
    };
    let resp = send_emergency_stop(&desc, &req, Duration::from_secs(1), Duration::from_secs(5))
        .expect("first stop succeeds");

    assert!(resp.stopped);
    assert!(!resp.idempotent_replay);
    assert_eq!(resp.mode, "server");
    assert_eq!(resp.revoked_grants, 2);
    assert_eq!(resp.released_claims, 1);
    assert_eq!(resp.halted_workers, 2);
    assert_eq!(resp.forced_kills, 1);

    assert!(worker_done_rx.recv_timeout(Duration::from_secs(2)).unwrap());
    worker_thread.join().unwrap();

    // Verify SSE event arrived with emergency_stop payload.
    let sse_frame = sse_event_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("received emergency_stop SSE event");
    assert!(sse_frame.contains("event: emergency_stop"));
    assert!(sse_frame.contains("idem-live-1"));

    // Idempotent replay with the same key returns identical results.
    let replay = send_emergency_stop(&desc, &req, Duration::from_secs(1), Duration::from_secs(5))
        .expect("replay succeeds");
    assert!(replay.idempotent_replay);
    assert_eq!(replay.id, resp.id);
    assert_eq!(replay.revoked_grants, 2);
    assert_eq!(replay.released_claims, 1);
    assert_eq!(replay.halted_workers, 2);
    assert_eq!(replay.forced_kills, 1);

    server.shutdown();
    let _ = sse_thread.join();

    // Verify persisted state in forge-store after shutdown.
    let store = SqliteStore::open_readonly(&db).unwrap();
    assert!(store.is_emergency_stopped().unwrap());
    assert!(store.list_active_grants().unwrap().is_empty());
    assert!(store.list_active_claims().unwrap().is_empty());

    drop(store);
    cleanup(&db);
}
