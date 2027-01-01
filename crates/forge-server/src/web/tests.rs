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

#[test]
fn change_row_links_are_sanitized_and_optional_for_backward_compatibility() {
    let mut fixture = snapshot();
    let secret = concat!("ghp_", "seededUrlCredential0123456789abcdef");
    let safe_host = "https://github.com/Ordinality-Labs/ordinality/pull/223";
    let safe_job = "https://github.com/Ordinality-Labs/ordinality/actions/runs/42/job/99";
    let safe_batch = "https://github.com/Ordinality-Labs/ordinality/actions/runs/77";
    fixture["landing"]["groups"][0]["changes"][0]["change_id"] = json!("223");
    fixture["landing"]["groups"][0]["changes"][0]["host_url"] = json!(safe_host);
    fixture["landing"]["groups"][0]["changes"][0]["latest_job_url"] = json!(safe_job);
    fixture["landing"]["groups"][0]["changes"][0]["latest_batch_url"] = json!(safe_batch);
    fixture["landing"]["groups"][1]["changes"][0]["links"] = json!({
        "host_url": "javascript:alert(1)",
        "latest_job_url": "https://evil.example/job/1",
        "latest_batch_url": format!("https://github.com/Ordinality-Labs/ordinality/pull/{secret}"),
    });
    let views = Views::from_json(&fixture).unwrap();
    let landing = views.landing.to_json();
    let decide_row = &landing["groups"][0]["changes"][0];
    assert_eq!(decide_row["change_id"], "223");
    assert_eq!(decide_row["host_url"], safe_host);
    assert_eq!(decide_row["latest_job_url"], safe_job);
    assert_eq!(decide_row["latest_batch_url"], safe_batch);

    let repair_row = &landing["groups"][1]["changes"][0];
    assert!(repair_row.get("host_url").is_none());
    assert!(repair_row.get("latest_job_url").is_none());
    assert!(repair_row.get("latest_batch_url").is_none());
    assert!(!landing.to_string().contains(secret));
}

#[test]
fn change_detail_endpoint_serves_sanitized_redacted_explanations() {
    use forge_core::next_step::NextStep;
    use forge_core::why::{
        ChangeExplanation, ChangeLinks, RevisionStatus, RevisionSummary, StateDurations,
        TimelineEntry, TimelineKind,
    };

    let secret = concat!("ghp_", "changeDetailCredential0123456789abcd");
    let safe_host = "https://github.com/Ordinality-Labs/ordinality/pull/4451";
    let safe_job = "https://github.com/Ordinality-Labs/ordinality/actions/runs/100/job/200";
    let mut views = Views::from_json(&snapshot()).unwrap();
    views.insert_change_explanation(&ChangeExplanation {
        change_id: "PR #4451".into(),
        summary: format!("Own check failed ({secret})."),
        step: NextStep::Repair,
        reason_code: "own_check_failed",
        reason_text: "unit-tests failed while trunk passes".into(),
        do_not_push: true,
        evidence_age_ms: 14 * 60 * 1000,
        current_revision: Some("d4e9b12".into()),
        revisions: vec![
            RevisionSummary {
                oid: "a1c04f8".into(),
                timestamp_ms: 1798644000000,
                status: RevisionStatus::Replaced,
            },
            RevisionSummary {
                oid: "d4e9b12".into(),
                timestamp_ms: 1798646400000,
                status: RevisionStatus::Current,
            },
        ],
        state_durations: StateDurations {
            waiting_on_broken_trunk_secs: 0,
            queue_secs: 480,
            ci_secs: 720,
            repair_secs: 2700,
            review_secs: 0,
            unknown_secs: 0,
            total_secs: 3900,
        },
        links: ChangeLinks {
            host_url: Some(safe_host.into()),
            latest_job_url: Some("https://evil.example/untrusted-job".into()),
            latest_batch_url: Some("javascript:alert(1)".into()),
        },
        timeline: vec![
            TimelineEntry {
                timestamp_ms: 1798647300000,
                sequence: 2,
                kind: TimelineKind::Check,
                title: "Check failed: unit-tests".into(),
                detail: format!("secret {secret}"),
                revision_oid: Some("d4e9b12".into()),
                is_old_revision: false,
                url: Some(safe_job.into()),
            },
            TimelineEntry {
                timestamp_ms: 1798645000000,
                sequence: 1,
                kind: TimelineKind::Check,
                title: "Check passed: integration-tests".into(),
                detail: String::new(),
                revision_oid: Some("a1c04f8".into()),
                is_old_revision: true,
                url: Some("https://evil.example/old".into()),
            },
        ],
        first_green_ms: None,
        opened_ms: Some(1798644000000),
        landed_ms: None,
    });

    let server = WebServer::bind(0, &views).unwrap();
    let auth = format!("Authorization: Bearer {}\r\n", server.session_token());
    let path = "/api/v1/views/changes/PR%20%234451";

    assert!(request(&server, path, "").starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    let response = request(&server, path, &auth);
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(head.contains("\r\nContent-Type: application/json\r\n"));
    assert!(head.contains(&format!("\r\nContent-Security-Policy: {CSP}\r\n")));
    assert!(!body.contains(secret));

    let parsed: Value = serde_json::from_str(body).unwrap();
    assert_eq!(parsed["data"]["step"], "repair");
    assert_eq!(parsed["data"]["do_not_push"], true);
    assert_eq!(parsed["data"]["links"]["host_url"], safe_host);
    assert!(parsed["data"]["links"]["latest_job_url"].is_null());
    assert!(parsed["data"]["links"]["latest_batch_url"].is_null());
    assert_eq!(parsed["data"]["timeline"][0]["url"], safe_job);
    assert!(parsed["data"]["timeline"][1]["url"].is_null());
    assert_eq!(parsed["data"]["timeline"][1]["is_old_revision"], true);
    assert_eq!(parsed["data"]["state_durations"]["repair_secs"], 2700);

    assert!(
        request(&server, "/api/v1/views/changes/unknown-id", &auth)
            .starts_with("HTTP/1.1 404 Not Found\r\n")
    );
    assert!(
        request(&server, "/api/v1/views/changes/bad%2Fslash", &auth)
            .starts_with("HTTP/1.1 404 Not Found\r\n")
    );

    // Round-trip via snapshot JSON preserves sanitized change details.
    let round_trip = Views::from_json(&views.to_json()).unwrap();
    assert_eq!(round_trip.to_json(), views.to_json());
}
