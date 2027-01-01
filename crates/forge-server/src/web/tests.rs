use std::io::Read;
use std::time::Instant;

use super::*;

fn snapshot() -> Value {
    serde_json::from_str(include_str!("../../../../fixtures/ui-view.json")).unwrap()
}

#[test]
fn every_snapshot_route_redacts_credentials_before_serving_json() {
    let secret = concat!("ghp_", "seededUiSnapshotCredential0123456789");
    let mut input = snapshot();
    input["landing"]["groups"][0]["changes"][0]["reason"] = json!(secret);
    input["trunk"]["checks"][0]["history"][0]["commit"] = json!(secret);
    input["diff"] = json!({
        "base_rev": "base", "head_rev": "head",
        "files": [{"path": secret, "hunks": [{"lines": [{"text": secret}]}]}],
        "comments": [{"body": format!("Bearer {secret}")}],
        "metadata": {secret: "retained metadata"},
    });
    let views = Views::from_json(&input).unwrap();
    for value in [
        views.to_json(),
        views.landing.to_json(),
        views.trunk.to_json(),
    ] {
        let rendered = value.to_string();
        assert!(!rendered.contains(secret));
        assert!(rendered.contains("[REDACTED]"));
    }
    let server = WebServer::bind(0, &views).unwrap();
    let auth = format!("Authorization: Bearer {}\r\n", server.session_token());
    for path in [
        "/api/v1/views/landing",
        "/api/v1/views/trunk",
        "/api/v1/views/reviews",
        "/api/diff",
        "/api/views",
    ] {
        let response = request(&server, path, &auth);
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(!response.contains(secret), "{path}");
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        let value: Value = serde_json::from_str(body).unwrap();
        assert!(value.to_string().contains("[REDACTED]"), "{path}");
    }
    // Serialization must not destroy the operator's source snapshot.
    assert_eq!(
        input["landing"]["groups"][0]["changes"][0]["reason"],
        secret
    );
}

#[test]
fn embedded_assets_are_local() {
    for asset in [INDEX, TOKENS, CSS, MESSAGES, SCRIPT] {
        assert!(!asset.trim().is_empty());
        assert!(!asset.contains("http://"));
        assert!(!asset.contains("https://"));
    }
    for asset in ["/tokens.css", "/app.css", "/messages.js", "/app.js"] {
        assert!(INDEX.contains(asset));
    }
    assert!(INDEX.find("/messages.js").unwrap() < INDEX.find("/app.js").unwrap());
}

#[test]
fn loopback_serves_assets_and_views() {
    let views = Views::from_json(&snapshot()).unwrap();
    let server = WebServer::bind(0, &views).unwrap();
    let address = server.listener.local_addr().unwrap();
    assert_eq!(address.ip(), Ipv4Addr::LOCALHOST);
    let paths = [
        ("/", "text/html; charset=utf-8", INDEX),
        ("/index.html", "text/html; charset=utf-8", INDEX),
        ("/tokens.css", "text/css; charset=utf-8", TOKENS),
        ("/app.css", "text/css; charset=utf-8", CSS),
        ("/messages.js", "text/javascript; charset=utf-8", MESSAGES),
        ("/app.js", "text/javascript; charset=utf-8", SCRIPT),
        ("/api/v1/views/landing", "application/json", &server.landing),
        ("/api/v1/views/trunk", "application/json", &server.trunk),
        ("/api/v1/views/reviews", "application/json", "null"),
        ("/api/diff", "application/json", "null"),
        ("/api/views", "application/json", &server.views),
        ("/nonexistent", TEXT, "Not found."),
    ];
    for (path, content_type, body) in paths {
        let headers = format!("Authorization: Bearer {}\r\n", server.session_token());
        let response = request(&server, path, &headers);
        let (head, actual_body) = response.split_once("\r\n\r\n").unwrap();
        let status = if path == "/nonexistent" {
            "404 Not Found"
        } else {
            "200 OK"
        };
        assert!(head.starts_with(&format!("HTTP/1.1 {status}\r\n")));
        assert!(head.contains(&format!("\r\nContent-Type: {content_type}\r\n")));
        assert!(head.contains(&format!("\r\nContent-Length: {}\r\n", body.len())));
        assert!(head.contains(&format!("\r\nContent-Security-Policy: {CSP}\r\n")));
        assert_eq!(actual_body, body);
        assert!(request(&server, path, "").starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    }
}

#[test]
fn review_diff_round_trips_and_uses_the_same_authenticated_views_and_csp() {
    let mut view = snapshot();
    let diff = json!({
        "base_rev": "trunk",
        "head_rev": "head",
        "compared_against_rev": "reviewed",
        "trunk_changes_removed": true,
        "files": [{"path": "<svg onload=alert(1)>", "hunks": []}],
        "comments": [],
    });
    view["diff"] = diff.clone();
    let parsed = Views::from_json(&view).unwrap();
    assert_eq!(parsed.to_json(), view);
    let server = WebServer::bind(0, &parsed).unwrap();
    let headers = format!("Authorization: Bearer {}\r\n", server.session_token());
    for (path, expected) in [
        ("/api/views", &view),
        ("/api/diff", &diff),
        ("/api/v1/views/reviews", &diff),
    ] {
        assert!(request(&server, path, "").starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        let response = request(&server, path, &headers);
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(headers.contains(&format!("\r\nContent-Security-Policy: {CSP}\r\n")));
        assert_eq!(&serde_json::from_str::<Value>(body).unwrap(), expected);
    }
    view["diff"]["files"] = json!("not an array");
    assert_eq!(
        Views::from_json(&view).unwrap_err(),
        "expected a review diff with revisions and files"
    );
}

fn request(server: &WebServer, path: &str, headers: &str) -> String {
    web_request(server, "GET", path, headers, "")
}

fn web_request(server: &WebServer, method: &str, path: &str, headers: &str, body: &str) -> String {
    let address = server.listener.local_addr().unwrap();
    let mut stream = TcpStream::connect(address).unwrap();
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            server.handle(server.listener.accept().unwrap().0).unwrap();
        });
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n{headers}\r\n{body}"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        worker.join().unwrap();
        response
    })
}

#[test]
fn repository_routes_use_web_session_and_origin_checks() {
    let directory = std::env::temp_dir().join(format!("sup-web-repository-{}", std::process::id()));
    let database = directory.join("supremal.db");
    let server = WebServer::bind_with_repositories(0, &Views::default(), &database).unwrap();
    let auth = format!(
        "Cookie: {}={}\r\n",
        server.session_cookie_name,
        server.session_token()
    );
    let list = request(&server, "/api/repos", &auth);
    assert!(list.starts_with("HTTP/1.1 200 OK\r\n"));
    let (_, body) = list.split_once("\r\n\r\n").unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap()["data"]["items"],
        json!([])
    );
    assert!(!database.exists());
    let body = r#"{"name":"Test"}"#;
    let headers = format!(
        "{auth}Content-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    let bad_origin = format!("{headers}Origin: http://other.invalid\r\n");
    assert!(
        web_request(&server, "POST", "/api/repos", &bad_origin, "").starts_with("HTTP/1.1 403")
    );
    assert!(!database.exists());
    assert!(web_request(&server, "POST", "/api/repos", &headers, body).starts_with("HTTP/1.1 201"));
    assert!(request(&server, "/api/repos/local/Test", &auth).starts_with("HTTP/1.1 200"));
    assert!(request(&server, "/api/repos/local/Test", "").starts_with("HTTP/1.1 401"));
    let current = request(&server, "/api/repos/local/Test", &auth);
    let (_, data) = current.split_once("\r\n\r\n").unwrap();
    let original: Value = serde_json::from_str(data).unwrap();
    let original_id = original["data"]["repo"]["id"].as_str().unwrap();
    assert!(
        web_request(&server, "DELETE", "/api/repos/local/Test", &auth, "")
            .starts_with("HTTP/1.1 200")
    );
    assert!(web_request(&server, "POST", "/api/repos", &headers, body).starts_with("HTTP/1.1 201"));
    for (method, target) in [
        ("DELETE", "/api/repos/local/Test"),
        ("POST", "/api/repos/local/Test/archive"),
    ] {
        let path = format!("{target}?expected_id={original_id}");
        assert!(web_request(&server, method, &path, &auth, "").starts_with("HTTP/1.1 404"));
    }
    let replacement = request(&server, "/api/repos/local/Test", &auth);
    let (_, data) = replacement.split_once("\r\n\r\n").unwrap();
    let replacement: Value = serde_json::from_str(data).unwrap();
    assert_ne!(replacement["data"]["repo"]["id"], original_id);
    assert_eq!(replacement["data"]["repo"]["state"], "active");
    forge_store::SqliteStore::open(&database)
        .unwrap()
        .create_hosted_repo(
            "alice",
            forge_store::hosted_repo::NewHostedRepo {
                owner: "alice",
                name: "Test",
                visibility: Default::default(),
                description: "",
            },
            Default::default(),
            crate::claims::now_ms(),
        )
        .unwrap();
    let spoof = format!("{auth}X-Supremal-Actor: alice\r\n");
    let missing = request(&server, "/api/repos/alice/Missing", &auth);
    assert!(missing.starts_with("HTTP/1.1 404"));
    assert_eq!(
        request(&server, "/api/repos/alice/Test?actor=alice", &spoof),
        missing
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn session_url_bootstraps_a_private_cookie_for_one_launch() {
    let server = WebServer::bind(0, &Views::default()).unwrap();
    let other = WebServer::bind(0, &Views::default()).unwrap();
    let token = server.session_token();
    assert_eq!(token.len(), 64);
    assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(token != other.session_token());

    let url = server.url();
    let path = url.strip_prefix(&server.origin).unwrap();
    let redirect = request(&server, path, "");
    assert!(redirect.starts_with("HTTP/1.1 303 See Other\r\n"));
    assert!(redirect.contains("\r\nLocation: /\r\n"));
    assert!(redirect.contains("\r\nReferrer-Policy: no-referrer\r\n"));
    assert!(redirect.contains(&format!(
        "\r\nSet-Cookie: sup_session_{}={token}; HttpOnly; SameSite=Strict; Path=/\r\n",
        server.port
    )));
    let cookie = format!(
        "Cookie: unrelated=1; sup_session_{}={token}\r\n",
        server.port
    );
    for path in [
        "/",
        "/messages.js",
        "/app.js",
        "/api/v1/views/landing",
        "/api/v1/views/trunk",
    ] {
        assert!(request(&server, path, &cookie).starts_with("HTTP/1.1 200 OK\r\n"));
    }
    assert!(request(&other, "/", &cookie).starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    let shared_cookie_jar = format!(
        "Cookie: sup_session_{}={token}; sup_session_{}={}\r\n",
        server.port,
        other.port,
        other.session_token()
    );
    for instance in [&server, &other] {
        assert!(
            request(instance, "/api/v1/views/landing", &shared_cookie_jar)
                .starts_with("HTTP/1.1 200 OK\r\n")
        );
    }
    let wrong_name = format!("Cookie: sup_session_{}={token}\r\n", other.port);
    assert!(request(&server, "/", &wrong_name).starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    let bearer = format!("Authorization: Bearer {}\r\n", other.session_token());
    assert!(request(&server, "/", &bearer).starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    for path in ["/?token=wrong", "/api/v1/views/trunk?token=wrong"] {
        let response = request(&server, path, "");
        assert!(response.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        assert!(!response.contains("Set-Cookie:"));
    }
}

#[test]
fn rejects_other_hosts_and_origins_and_non_read_requests() {
    let server = WebServer::bind(0, &Views::default()).unwrap();
    let host = &server.host;
    let origin = &server.origin;
    let auth = format!("Authorization: Bearer {}", server.session_token());
    assert_eq!(
        server
            .route(&format!(
                "GET / HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n{auth}"
            ))
            .0,
        "200 OK"
    );
    for headers in [
        "Accept: */*".into(),
        "Host: another.invalid".into(),
        format!("Host: {host}\r\nOrigin: http://another.invalid"),
        format!("Host: {host}\r\nHost: {host}"),
        format!("Host: {host}\r\nSec-Fetch-Site: cross-site"),
    ] {
        assert_eq!(
            server.route(&format!("GET / HTTP/1.1\r\n{headers}\r\n{auth}")),
            FORBIDDEN,
            "{headers}"
        );
    }
    assert_eq!(
        server
            .route(&format!("POST / HTTP/1.1\r\nHost: {host}\r\n{auth}"))
            .0,
        "405 Method Not Allowed"
    );
    assert_eq!(server.route("MALFORMED"), BAD_REQUEST);
}

#[test]
fn port_80_accepts_default_port_forms_only_for_matching_loopback_hosts() {
    let mut server = WebServer::bind(0, &Views::default()).unwrap();
    server.port = 80;
    let auth = format!("Authorization: Bearer {}", server.session_token());
    let status = |host: &str, origin: &str| {
        server
            .route(&format!(
                "GET / HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n{auth}"
            ))
            .0
    };
    for (bare, explicit) in [
        ("127.0.0.1", "127.0.0.1:80"),
        ("localhost", "localhost:80"),
        ("[::1]", "[::1]:80"),
    ] {
        for host in [bare, explicit] {
            for authority in [bare, explicit] {
                assert_eq!(status(host, &format!("http://{authority}")), "200 OK");
            }
        }
    }
    for (host, origin) in [
        ("127.0.0.1:8080", "http://127.0.0.1"),
        ("127.0.0.1", "http://127.0.0.1:8080"),
        ("localhost", "http://127.0.0.1"),
        (
            "localhost.attacker.invalid",
            "http://localhost.attacker.invalid:80",
        ),
        ("[::1]", "https://[::1]"),
    ] {
        assert_eq!(status(host, origin), "403 Forbidden");
    }
}

#[test]
fn landing_prioritizes_groups_and_retains_required_row_data() {
    let mut fixture = snapshot();
    fixture["landing"]["groups"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let view = Views::from_json(&fixture).unwrap().landing.to_json();
    let groups = view["groups"].as_array().unwrap();
    let names: Vec<_> = groups
        .iter()
        .map(|group| group["bucket"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["decide", "repair", "wait", "unknown"]);
    for group in groups {
        assert_eq!(group["count"], 1);
        for field in ["change", "account", "repository", "reason", "age"] {
            assert!(group["changes"][0].get(field).is_some(), "{field}");
        }
    }
    assert_eq!(groups[0]["changes"][0]["account"], "工程 & QA");
    assert_eq!(view["trunk"]["verdict"], "broken");
    assert_eq!(view["open_incident"]["id"], "INC-42");
    assert_eq!(view["open_incident"]["batch_ran_check"], false);
}

#[test]
fn trunk_preserves_verdict_history_breakages_and_exposure() {
    let fixture = snapshot();
    let view = Views::from_json(&fixture).unwrap().trunk.to_json();
    assert_eq!(view, fixture["trunk"]);
    assert_eq!(view["checks"][0]["verdict"], "fail");
    assert_eq!(view["checks"][0]["history"][2]["verdict"], "not_evaluated");
    assert_eq!(view["breakages"][0]["repairing_change"], "PR #206");
    assert_eq!(view["exposure"][0]["skipped_paths"][0], "docs/**");
}

#[test]
fn distinguishes_empty_partial_offline_and_invalid_data() {
    let empty = Views::default().to_json();
    assert_eq!(empty["landing"]["data_status"], "empty");
    assert_eq!(empty["trunk"]["data_status"], "empty");
    assert_eq!(empty["landing"]["trunk"], Value::Null);
    assert_eq!(empty["landing"]["groups"][0]["count"], 0);
    assert_eq!(empty["trunk"]["checks"], json!([]));
    assert_eq!(Views::from_json(&empty).unwrap().to_json(), empty);
    let mut fixture = snapshot();
    fixture["landing"]["data_status"] = json!("partial");
    fixture["landing"]["missing_sources"] = json!(["queue"]);
    fixture["trunk"]["data_status"] = json!("offline");
    assert_eq!(Views::from_json(&fixture).unwrap().to_json(), fixture);
    fixture["trunk"]["data_status"] = json!("typo");
    assert_eq!(
        Views::from_json(&fixture).unwrap_err(),
        "invalid data status"
    );
}

#[test]
fn builds_and_serializes_200_rows_under_budget() {
    let mut fixture = snapshot();
    let groups = fixture["landing"]["groups"].as_array_mut().unwrap();
    for group in groups {
        let row = group["changes"][0].clone();
        group["changes"] = json!(vec![row; 50]);
    }
    let mut times = Vec::new();
    for _ in 0..20 {
        let start = Instant::now();
        let view = Views::from_json(&fixture).unwrap().landing.to_json();
        let body = view.to_string();
        times.push(start.elapsed());
        assert_eq!(body.matches("\"account\"").count(), 200);
    }
    times.sort_unstable();
    let p95 = times[18];
    assert!(
        p95 < Duration::from_secs(1),
        "200-row build and serialization p95: {p95:?}"
    );
}

fn read_http_response(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> (String, String) {
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
        let read = stream.read(&mut chunk).unwrap();
        assert!(read > 0, "unexpected EOF while reading response headers");
        buffer.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8(buffer[..head_end].to_vec()).unwrap();
    let content_length: usize = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap();
    let total_len = head_end + 4 + content_length;
    while buffer.len() < total_len {
        let read = stream.read(&mut chunk).unwrap();
        assert!(read > 0, "unexpected EOF while reading response body");
        buffer.extend_from_slice(&chunk[..read]);
    }
    let body = String::from_utf8(buffer[head_end + 4..total_len].to_vec()).unwrap();
    buffer.drain(..total_len);
    (head, body)
}

#[test]
fn idle_connection_does_not_block_concurrent_get() {
    let server = WebServer::bind(0, &Views::default()).unwrap();
    let address = server.listener.local_addr().unwrap();
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            server.serve_limit(Some(2)).unwrap();
        });
        let idle = TcpStream::connect(address).unwrap();
        let mut active = TcpStream::connect(address).unwrap();
        active
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let start = Instant::now();
        write!(
            active,
            "GET / HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            server.session_token()
        )
        .unwrap();
        let mut response = String::new();
        active.read_to_string(&mut response).unwrap();
        let elapsed = start.elapsed();
        drop(idle);
        worker.join().unwrap();

        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response.contains("\r\nConnection: close\r\n"));
        assert!(
            elapsed < Duration::from_secs(1),
            "concurrent GET / stalled behind idle socket: {elapsed:?}"
        );
    });
}

#[test]
fn keep_alive_reuses_single_socket_across_multiple_requests() {
    let server = WebServer::bind(0, &Views::default()).unwrap();
    let address = server.listener.local_addr().unwrap();
    let token = server.session_token();
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            server.serve_limit(Some(1)).unwrap();
        });
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buffer = Vec::new();

        // 1. Session bootstrap 303 should stay open on HTTP/1.1.
        write!(
            stream,
            "GET /?token={token} HTTP/1.1\r\nHost: {address}\r\n\r\n"
        )
        .unwrap();
        let (head1, body1) = read_http_response(&mut stream, &mut buffer);
        assert!(head1.starts_with("HTTP/1.1 303 See Other\r\n"));
        assert!(head1.lines().any(|line| line == "Connection: keep-alive"));
        assert!(body1.is_empty());

        let cookie = format!("sup_session_{}={token}", server.port);
        // 2 & 3. Pipelined requests on the same socket should preserve unread bytes in buffer.
        write!(
            stream,
            "GET / HTTP/1.1\r\nHost: {address}\r\nCookie: {cookie}\r\n\r\n\
             GET /app.js HTTP/1.1\r\nHost: {address}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let (head2, body2) = read_http_response(&mut stream, &mut buffer);
        assert!(head2.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head2.lines().any(|line| line == "Connection: keep-alive"));
        assert_eq!(body2, INDEX);

        let (head3, body3) = read_http_response(&mut stream, &mut buffer);
        assert!(head3.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head3.lines().any(|line| line == "Connection: close"));
        assert_eq!(body3, SCRIPT);

        let mut trailing = Vec::new();
        assert_eq!(stream.read_to_end(&mut trailing).unwrap(), 0);
        worker.join().unwrap();
    });
}

#[test]
fn keep_alive_closes_on_error_http10_nonzero_content_length_and_request_cap() {
    let server = WebServer::bind(0, &Views::default()).unwrap();
    let address = server.listener.local_addr().unwrap();
    let auth = format!("Authorization: Bearer {}", server.session_token());

    // HTTP/1.0 closes after one response.
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| server.serve_limit(Some(1)).unwrap());
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream,
            "GET / HTTP/1.0\r\nHost: {address}\r\n{auth}\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response.contains("\r\nConnection: close\r\n"));
        worker.join().unwrap();
    });

    // Error responses close even on HTTP/1.1 without Connection: close.
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| server.serve_limit(Some(1)).unwrap());
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream,
            "GET /missing HTTP/1.1\r\nHost: {address}\r\n{auth}\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(response.contains("\r\nConnection: close\r\n"));
        worker.join().unwrap();
    });

    // Content-Length: 0 stays open; non-zero Content-Length closes.
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| server.serve_limit(Some(1)).unwrap());
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buffer = Vec::new();
        write!(
            stream,
            "GET / HTTP/1.1\r\nHost: {address}\r\n{auth}\r\nContent-Length: 0\r\n\r\n"
        )
        .unwrap();
        let (head1, _) = read_http_response(&mut stream, &mut buffer);
        assert!(head1.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head1.lines().any(|line| line == "Connection: keep-alive"));

        write!(
            stream,
            "GET / HTTP/1.1\r\nHost: {address}\r\n{auth}\r\nContent-Length: 4\r\n\r\nbody"
        )
        .unwrap();
        let (head2, _) = read_http_response(&mut stream, &mut buffer);
        assert!(head2.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head2.lines().any(|line| line == "Connection: close"));
        let mut trailing = Vec::new();
        assert_eq!(stream.read_to_end(&mut trailing).unwrap(), 0);
        worker.join().unwrap();
    });

    // Per-connection request cap closes on the final allowed request.
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| server.serve_limit(Some(1)).unwrap());
        let mut stream = TcpStream::connect(address).unwrap();
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buffer = Vec::new();
        for index in 0..MAX_REQUESTS_PER_CONNECTION {
            write!(
                stream,
                "GET /api/v1/views/landing HTTP/1.1\r\nHost: {address}\r\n{auth}\r\n\r\n"
            )
            .unwrap();
            let (head, _) = read_http_response(&mut stream, &mut buffer);
            assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
            if index + 1 < MAX_REQUESTS_PER_CONNECTION {
                assert!(head.lines().any(|line| line == "Connection: keep-alive"));
            } else {
                assert!(head.lines().any(|line| line == "Connection: close"));
            }
        }
        let mut trailing = Vec::new();
        assert_eq!(stream.read_to_end(&mut trailing).unwrap(), 0);
        worker.join().unwrap();
    });
}
