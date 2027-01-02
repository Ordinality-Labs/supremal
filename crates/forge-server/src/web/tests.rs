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
        (
            "/api/v1/views/landing",
            "application/json",
            &server.state.landing,
        ),
        (
            "/api/v1/views/trunk",
            "application/json",
            &server.state.trunk,
        ),
        ("/api/v1/views/reviews", "application/json", "null"),
        ("/api/diff", "application/json", "null"),
        ("/api/views", "application/json", &server.state.views),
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
            "{method} {path} HTTP/1.1\r\nHost: {address}\r\n{headers}\r\n{body}"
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
        server.state.session_cookie_name,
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
    let path = url.strip_prefix(&server.state.origin).unwrap();
    let redirect = request(&server, path, "");
    assert!(redirect.starts_with("HTTP/1.1 303 See Other\r\n"));
    assert!(redirect.contains("\r\nLocation: /\r\n"));
    assert!(redirect.contains("\r\nReferrer-Policy: no-referrer\r\n"));
    assert!(redirect.contains(&format!(
        "\r\nSet-Cookie: sup_session_{}={token}; HttpOnly; SameSite=Strict; Path=/\r\n",
        server.state.port
    )));
    let cookie = format!(
        "Cookie: unrelated=1; sup_session_{}={token}\r\n",
        server.state.port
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
        server.state.port,
        other.state.port,
        other.session_token()
    );
    for instance in [&server, &other] {
        assert!(
            request(instance, "/api/v1/views/landing", &shared_cookie_jar)
                .starts_with("HTTP/1.1 200 OK\r\n")
        );
    }
    let wrong_name = format!("Cookie: sup_session_{}={token}\r\n", other.state.port);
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
    let host = &server.state.host;
    let origin = &server.state.origin;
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
fn enforces_sec_fetch_site_allowlist_and_request_framing_rules() {
    let server = WebServer::bind(0, &Views::default()).unwrap();
    let host = &server.state.host;
    let origin = &server.state.origin;
    let token = server.session_token();
    let auth = format!("Authorization: Bearer {token}");
    let cookie = format!("Cookie: {}={token}", server.state.session_cookie_name);

    for allowed in ["same-origin", "none"] {
        assert_eq!(
            server
                .route(&format!(
                    "GET / HTTP/1.1\r\nHost: {host}\r\nSec-Fetch-Site: {allowed}\r\n{auth}"
                ))
                .0,
            "200 OK",
            "{allowed}"
        );
    }
    for denied in [
        "same-site",
        "cross-site",
        "SAME-ORIGIN",
        "NONE",
        "CROSS-SITE",
        "unknown",
        "",
    ] {
        assert_eq!(
            server.route(&format!(
                "GET / HTTP/1.1\r\nHost: {host}\r\nSec-Fetch-Site: {denied}\r\n{auth}"
            )),
            FORBIDDEN,
            "{denied}"
        );
    }

    // Duplicate Host and Origin are forbidden origin violations.
    for headers in [
        format!("Host: {host}\r\nHost: {host}\r\n{auth}"),
        format!("Host: {host}\r\nOrigin: {origin}\r\nOrigin: {origin}\r\n{auth}"),
    ] {
        assert_eq!(
            server.route(&format!("GET / HTTP/1.1\r\n{headers}")),
            FORBIDDEN,
            "{headers}"
        );
    }

    // Duplicate security/auth headers and unsupported framing are rejected with 400 Bad Request.
    for headers in [
        format!("Host: {host}\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Site: none\r\n{auth}"),
        format!("Host: {host}\r\n{auth}\r\n{auth}"),
        format!("Host: {host}\r\n{cookie}\r\n{cookie}"),
        format!("Host: {host}\r\nTransfer-Encoding: chunked\r\n{auth}"),
        format!("Host: {host}\r\nExpect: 100-continue\r\n{auth}"),
    ] {
        assert_eq!(
            server.route(&format!("GET / HTTP/1.1\r\n{headers}")),
            BAD_REQUEST,
            "{headers}"
        );
    }

    // Non-origin-form targets and unsupported HTTP versions are rejected with 400 Bad Request.
    for request_line in [
        "GET http://127.0.0.1/ HTTP/1.1",
        "GET //evil.invalid/ HTTP/1.1",
        "GET /#fragment HTTP/1.1",
        "GET * HTTP/1.1",
        "GET / HTTP/2.0",
    ] {
        assert_eq!(
            server.route(&format!("{request_line}\r\nHost: {host}\r\n{auth}")),
            BAD_REQUEST,
            "{request_line}"
        );
    }
    assert_eq!(
        server
            .route(&format!("GET / HTTP/1.0\r\nHost: {host}\r\n{auth}"))
            .0,
        "200 OK"
    );
}

#[test]
fn rejects_options_preflight_before_auth_and_uses_constant_time_token_checks() {
    let server = WebServer::bind(0, &Views::default()).unwrap();
    let host = &server.state.host;
    let token = server.session_token();
    let auth = format!("Authorization: Bearer {token}");
    let cookie = format!("Cookie: {}={token}", server.state.session_cookie_name);

    for req in [
        format!("OPTIONS / HTTP/1.1\r\nHost: {host}"),
        format!("OPTIONS / HTTP/1.1\r\nHost: {host}\r\n{auth}"),
        format!("OPTIONS / HTTP/1.1\r\nHost: {host}\r\n{cookie}"),
        format!("OPTIONS /?token={token} HTTP/1.1\r\nHost: {host}"),
    ] {
        assert_eq!(server.route(&req), FORBIDDEN, "{req}");
    }

    // Also verify OPTIONS over the wire returns 403 without CORS or Set-Cookie headers.
    let wire_options = web_request(&server, "OPTIONS", "/", "", "");
    assert!(wire_options.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(
        !wire_options
            .to_ascii_lowercase()
            .contains("access-control-")
    );
    assert!(!wire_options.contains("Set-Cookie:"));

    // Synthetic/dynamic mismatched tokens (same length and different length) are rejected.
    let mut one_char_off = token.to_owned();
    let replacement = if one_char_off.ends_with('0') {
        "1"
    } else {
        "0"
    };
    one_char_off.replace_range(one_char_off.len() - 1.., replacement);
    let all_zeros = "0".repeat(token.len());
    let short_token = "short";

    for wrong in [one_char_off.as_str(), all_zeros.as_str(), short_token] {
        assert_eq!(
            server.route(&format!(
                "GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {wrong}"
            )),
            UNAUTHORIZED
        );
        assert_eq!(
            server.route(&format!(
                "GET / HTTP/1.1\r\nHost: {host}\r\nCookie: {}={wrong}",
                server.state.session_cookie_name
            )),
            UNAUTHORIZED
        );
        assert_eq!(
            server.route(&format!("GET /?token={wrong} HTTP/1.1\r\nHost: {host}")),
            UNAUTHORIZED
        );
    }
}

#[test]
fn serve_handles_concurrent_requests_under_stalled_connection() {
    let server = WebServer::bind(0, &Views::default()).unwrap();
    let address = server.listener.local_addr().unwrap();
    let token = server.session_token().to_owned();

    std::thread::scope(|scope| {
        let serve_thread = scope.spawn(|| server.serve().unwrap());

        // Open a stalled connection that sends only an incomplete HTTP request head.
        let mut stalled = TcpStream::connect(address).unwrap();
        stalled.write_all(b"GET / HTTP/1.1\r\n").unwrap();

        // While the first connection is stalled, a second authenticated request must complete
        // promptly without waiting for REQUEST_TIMEOUT (2s).
        let started = Instant::now();
        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            client,
            "GET /api/v1/views/landing HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {token}\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        let elapsed = started.elapsed();

        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(
            elapsed < REQUEST_TIMEOUT,
            "concurrent request waited for stalled peer: {elapsed:?}"
        );

        // Close the stalled peer before stopping the server so worker join finishes immediately.
        drop(stalled);
        server.stop();
        serve_thread.join().unwrap();
    });
}

#[test]
fn port_80_accepts_default_port_forms_only_for_matching_loopback_hosts() {
    let mut server = WebServer::bind(0, &Views::default()).unwrap();
    Arc::get_mut(&mut server.state).unwrap().port = 80;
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
fn wait_state_round_trips_accepts_legacy_snapshots_and_aligns_with_next_step_table() {
    let fixture = snapshot();
    let parsed = Views::from_json(&fixture).unwrap();
    let wait_row = parsed
        .landing
        .changes
        .iter()
        .find(|row| row.bucket == ChangeBucket::Wait)
        .unwrap();
    assert_eq!(wait_row.wait_state, Some(WaitState::Blocked));
    assert!(
        parsed
            .landing
            .changes
            .iter()
            .filter(|row| row.bucket != ChangeBucket::Wait)
            .all(|row| row.wait_state.is_none())
    );
    assert_eq!(parsed.to_json(), fixture);

    let mut with_in_progress = fixture.clone();
    with_in_progress["landing"]["groups"][2]["changes"][0]["wait_state"] = json!("in_progress");
    let parsed_in_progress = Views::from_json(&with_in_progress).unwrap();
    assert_eq!(
        parsed_in_progress
            .landing
            .changes
            .iter()
            .find(|row| row.bucket == ChangeBucket::Wait)
            .unwrap()
            .wait_state,
        Some(WaitState::InProgress)
    );
    assert_eq!(parsed_in_progress.to_json(), with_in_progress);

    let mut legacy = fixture.clone();
    legacy["landing"]["groups"][2]["changes"][0]
        .as_object_mut()
        .unwrap()
        .remove("wait_state");
    let parsed_legacy = Views::from_json(&legacy).unwrap();
    assert_eq!(
        parsed_legacy
            .landing
            .changes
            .iter()
            .find(|row| row.bucket == ChangeBucket::Wait)
            .unwrap()
            .wait_state,
        None
    );
    assert_eq!(parsed_legacy.to_json(), legacy);

    let mut invalid = fixture;
    invalid["landing"]["groups"][2]["changes"][0]["wait_state"] = json!("stalled");
    assert_eq!(
        Views::from_json(&invalid).unwrap_err(),
        "invalid wait state"
    );

    for rule in forge_core::next_step::NEXT_STEP_TABLE {
        let mapped = WaitState::from_reason_code(rule.reason_code);
        match (rule.step, rule.reason_code) {
            (
                forge_core::next_step::NextStep::Wait,
                "open_incident" | "queued_sibling_conflict",
            ) => assert_eq!(mapped, Some(WaitState::Blocked), "{}", rule.reason_code),
            (forge_core::next_step::NextStep::Wait, "queued_or_running") => {
                assert_eq!(mapped, Some(WaitState::InProgress), "{}", rule.reason_code)
            }
            (forge_core::next_step::NextStep::Wait, other) => {
                panic!("unexpected Wait rule in NEXT_STEP_TABLE: {other}")
            }
            _ => assert_eq!(mapped, None, "{}", rule.reason_code),
        }
    }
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
fn trunk_stale_sources_round_trip_with_backward_compat_and_redaction() {
    // Older snapshots without stale_sources still parse with an empty list and round-trip.
    let without_stale = snapshot();
    assert!(without_stale["trunk"].get("stale_sources").is_none());
    let parsed_without = Views::from_json(&without_stale).unwrap();
    assert!(parsed_without.trunk.stale_sources.is_empty());
    assert_eq!(parsed_without.to_json(), without_stale);

    // Explicit empty stale_sources array also parses cleanly.
    let mut empty_stale = snapshot();
    empty_stale["trunk"]["stale_sources"] = json!([]);
    let parsed_empty = Views::from_json(&empty_stale).unwrap();
    assert!(parsed_empty.trunk.stale_sources.is_empty());

    // Snapshots with stale_sources preserve source, age_ms, and reason across round-trips.
    let mut with_stale = snapshot();
    with_stale["trunk"]["data_status"] = json!("offline");
    with_stale["trunk"]["stale_sources"] = json!([
        {
            "source": "rulesets",
            "age_ms": 120_000,
            "reason": "cached rulesets served offline"
        },
        {
            "source": "historical_checks",
            "age_ms": 300_000,
            "reason": "cached check history after timeout"
        }
    ]);
    let parsed_with = Views::from_json(&with_stale).unwrap();
    assert_eq!(parsed_with.trunk.data_status, DataStatus::Offline);
    assert_eq!(
        parsed_with.trunk.stale_sources,
        vec![
            StaleSource {
                source: "rulesets".to_owned(),
                age_ms: 120_000,
                reason: "cached rulesets served offline".to_owned(),
            },
            StaleSource {
                source: "historical_checks".to_owned(),
                age_ms: 300_000,
                reason: "cached check history after timeout".to_owned(),
            },
        ]
    );
    assert_eq!(parsed_with.to_json(), with_stale);

    // Credentials inside stale_sources reason are redacted while schema keys remain intact.
    let token = concat!("ghp_", "staleSnapshotFixtureCredential012345");
    let mut with_secret = with_stale.clone();
    with_secret["trunk"]["stale_sources"][0]["reason"] =
        json!(format!("upstream error using {token}"));
    let rendered = Views::from_json(&with_secret).unwrap().trunk.to_json();
    assert!(!rendered.to_string().contains(token));
    assert_eq!(rendered["stale_sources"][0]["source"], "rulesets");
    assert_eq!(rendered["stale_sources"][0]["age_ms"], 120_000);
    assert!(
        rendered["stale_sources"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("[REDACTED]")
    );

    // Invalid stale_sources entries are rejected.
    let mut invalid = with_stale;
    invalid["trunk"]["stale_sources"][0]["age_ms"] = json!("not-an-integer");
    assert_eq!(
        Views::from_json(&invalid).unwrap_err(),
        "expected stale source age in milliseconds"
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
