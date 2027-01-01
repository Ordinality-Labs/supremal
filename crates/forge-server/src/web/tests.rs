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
        let raw = format!("{method} {path} HTTP/1.1\r\nHost: {address}\r\n{headers}\r\n{body}");
        stream.write_all(raw.as_bytes()).unwrap();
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
fn live_reviews_diff_and_actions_respect_session_auth_and_static_fallback() {
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use forge_connect::TransportError;
    use forge_connect::action::{ActionTransport, Dispatch};
    use forge_connect::review::{ReviewAction, ReviewTransport};
    use forge_core::action::{ActionClass, ActionKind, ActionPreview, ActorRole, Grant};
    use forge_core::diff::{CommentAnchor, CommentSide};
    use forge_core::review::{
        AllowedNow, FourFacts, HostSays, ProofVerifies, ReviewInboxItem, ReviewItemKind,
        SupremalSaw,
    };
    use forge_store::review::ReviewCheckpoint;

    struct DummyActionTransport;
    impl ActionTransport for DummyActionTransport {
        fn read_revision(&self, _: &str, _: &str) -> Result<String, TransportError> {
            Ok("head".into())
        }
        fn permission_allowed(&self, _: &ActionPreview) -> Result<bool, TransportError> {
            Ok(true)
        }
        fn read_effect_applied(&self, _: &ActionPreview) -> Result<bool, TransportError> {
            Ok(false)
        }
        fn send(&self, _: &ActionPreview, _: Dispatch<'_>) -> Result<String, TransportError> {
            Ok("ok".into())
        }
    }

    struct MockReviewTransport {
        account: ReviewAccount,
        expected_head: String,
        sends: Arc<AtomicUsize>,
    }
    impl ReviewTransport for MockReviewTransport {
        fn account(&self) -> &ReviewAccount {
            &self.account
        }
        fn read_revision(&self, _: &ReviewTarget) -> Result<String, TransportError> {
            Ok(self.expected_head.clone())
        }
        fn permission_allowed(
            &self,
            _: &ReviewTarget,
            _: &ReviewAction,
        ) -> Result<bool, TransportError> {
            Ok(true)
        }
        fn read_effect_applied(
            &self,
            _: &ReviewTarget,
            _: &ReviewAction,
            _: &ActionPreview,
        ) -> Result<bool, TransportError> {
            Ok(false)
        }
        fn send(
            &self,
            _: &ReviewTarget,
            _: &ReviewAction,
            _: &ActionPreview,
            _: Dispatch<'_>,
        ) -> Result<String, TransportError> {
            self.sends.fetch_add(1, Ordering::Relaxed);
            Ok("posted".into())
        }
    }

    let root = std::env::temp_dir().join(format!("sup-web-live-reviews-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    git(&["init", "-b", "main"]);
    std::fs::write(repo.join("lib.rs"), "a\nb\nc\nd\n").unwrap();
    git(&["add", "lib.rs"]);
    git(&["commit", "-m", "init"]);
    let base1 = git(&["rev-parse", "HEAD"]);

    git(&["checkout", "-b", "feat1"]);
    std::fs::write(repo.join("lib.rs"), "a\nb\nfeat_one\nc\nd\n").unwrap();
    git(&["commit", "-am", "feat1"]);
    let head1 = git(&["rev-parse", "HEAD"]);

    git(&["checkout", "main"]);
    std::fs::write(repo.join("lib.rs"), "trunk_top\na\nb\nc\nd\n").unwrap();
    git(&["commit", "-am", "trunk"]);
    let base2 = git(&["rev-parse", "HEAD"]);

    git(&["checkout", "-b", "feat2"]);
    std::fs::write(
        repo.join("lib.rs"),
        "trunk_top\na\nb\nfeat_one\nc\nfeat_two\nd\n",
    )
    .unwrap();
    git(&["commit", "-am", "feat2"]);
    let head2 = git(&["rev-parse", "HEAD"]);

    let db = root.join("sup.db");
    let account = ReviewAccount {
        provider: "github".into(),
        instance: "github.com".into(),
        account: "alice".into(),
    };
    let target = ReviewTarget {
        source: account.clone(),
        repository: "org/repo".into(),
        change: "42".into(),
    };
    let mut store = SqliteStore::open(&db).unwrap();
    store
        .replace_review_items(
            &account,
            &[ReviewInboxItem {
                id: "org/repo#42".into(),
                target: target.clone(),
                title: "Refactor review diff".into(),
                kind: ReviewItemKind::ReviewRequest,
                facts: FourFacts {
                    host_says: HostSays {
                        approval_state: Some("review_required".into()),
                        approval_rules: Some("github_branch_protection".into()),
                    },
                    supremal_saw: SupremalSaw {
                        revision: head2.clone(),
                        trunk: Some(base2.clone()),
                        rehearsal: None,
                        observed_at_ms: 1000,
                    },
                    proof_verifies: ProofVerifies::NotRequired,
                    allowed_now: AllowedNow {
                        actions: vec![ActionKind::Comment, ActionKind::ApproveReview],
                    },
                },
                approvals: vec![],
            }],
        )
        .unwrap();
    store
        .save_review_checkpoint(&ReviewCheckpoint {
            target: target.clone(),
            base_rev: base1.clone(),
            head_rev: head1.clone(),
            updated_at_ms: 500,
        })
        .unwrap();
    store
        .save_review_comment_anchor(
            &target,
            &CommentAnchor {
                id: "c1".into(),
                author: "bob".into(),
                revision: head1.clone(),
                path: "lib.rs".into(),
                side: CommentSide::New,
                line: 3,
                target_line: "feat_one".into(),
                context_before: vec!["b".into()],
                context_after: vec!["c".into()],
                body: "Nice work on feat_one".into(),
            },
        )
        .unwrap();
    forge_connect::action::ActionPipeline::new(&mut store, &DummyActionTransport)
        .create_grant(
            &Grant {
                id: "web-grant".into(),
                actor: "alice".into(),
                repository: json!(["github", "github.com", "org/repo"]).to_string(),
                max_class: ActionClass::A2,
                kinds: vec![ActionKind::Comment, ActionKind::ApproveReview],
                expires_at_ms: i64::MAX,
                rate_limit_count: 10,
                rate_limit_window_ms: 60_000,
                issued_by: "alice".into(),
                issued_by_role: ActorRole::Human,
            },
            crate::claims::now_ms(),
        )
        .unwrap();
    drop(store);

    let sends = Arc::new(AtomicUsize::new(0));
    let server = WebServer::bind_with_repositories(0, &Views::default(), &db)
        .unwrap()
        .with_actions(
            Actions::new(
                ActionIdentity {
                    actor: "alice".into(),
                    account: account.account.clone(),
                },
                Box::new(DummyActionTransport),
            )
            .with_review_transport(Box::new(MockReviewTransport {
                account: account.clone(),
                expected_head: head2.clone(),
                sends: Arc::clone(&sends),
            })),
        );
    let auth = format!(
        "Cookie: {}={}\r\n",
        server.session_cookie_name,
        server.session_token()
    );

    // Unauthenticated live reviews fails with 401
    assert!(request(&server, "/api/v1/views/reviews", "").starts_with("HTTP/1.1 401"));

    // Authenticated live reviews returns synced items and checkpoints with CSP
    let resp = request(&server, "/api/v1/views/reviews", &auth);
    let (headers, body) = resp.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(headers.contains(&format!("\r\nContent-Security-Policy: {CSP}\r\n")));
    let live: Value = serde_json::from_str(body).unwrap();
    assert_eq!(live["mode"], "live");
    assert_eq!(live["actions_enabled"], true);
    assert_eq!(live["items"].as_array().unwrap().len(), 1);
    assert_eq!(live["items"][0]["title"], "Refactor review diff");
    assert_eq!(live["checkpoints"].as_array().unwrap().len(), 1);

    // On-demand cross-rebase diff uses stored checkpoint and relocates anchor
    let diff_path = format!(
        "/api/v1/views/reviews/diff?provider=github&instance=github.com&account=alice&repository=org%2Frepo&change=42&base={base2}&head={head2}&repo_path={}",
        repo.to_str().unwrap().replace('/', "%2F")
    );
    let diff_resp = request(&server, &diff_path, &auth);
    let (diff_headers, diff_body) = diff_resp.split_once("\r\n\r\n").unwrap();
    assert!(
        diff_headers.starts_with("HTTP/1.1 200 OK\r\n"),
        "{diff_resp}"
    );
    let diff_json: Value = serde_json::from_str(diff_body).unwrap();
    assert_eq!(diff_json["compared_against_rev"], head1);
    assert_eq!(diff_json["trunk_changes_removed"], true);
    assert_eq!(diff_json["comments"][0]["id"], "c1");
    assert_eq!(diff_json["comments"][0]["placement"]["kind"], "current");
    assert_eq!(diff_json["comments"][0]["placement"]["line"], 4);

    // POST /api/v1/actions executes review comment and enforces Origin check
    let action_body = json!({
        "kind": "comment",
        "repository": "org/repo",
        "change": "42",
        "expected_revision": head2,
        "body": "Ship it!",
        "grant_id": "web-grant"
    })
    .to_string();
    let action_headers = format!(
        "{auth}Idempotency-Key: web-action-1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        action_body.len()
    );
    let bad_origin = format!("{action_headers}Origin: http://evil.example\r\n");
    assert!(
        web_request(
            &server,
            "POST",
            "/api/v1/actions",
            &bad_origin,
            &action_body
        )
        .starts_with("HTTP/1.1 403")
    );
    let ok_action = web_request(
        &server,
        "POST",
        "/api/v1/actions",
        &action_headers,
        &action_body,
    );
    assert!(ok_action.starts_with("HTTP/1.1 200 OK\r\n"), "{ok_action}");
    assert_eq!(sends.load(Ordering::Relaxed), 1);

    // Static snapshot mode still serves static diff even when a database is present
    let static_server =
        WebServer::bind_snapshot_with_repositories(0, &Views::default(), &db).unwrap();
    let static_auth = format!(
        "Authorization: Bearer {}\r\n",
        static_server.session_token()
    );
    let static_resp = request(&static_server, "/api/v1/views/reviews", &static_auth);
    let (_, static_body) = static_resp.split_once("\r\n\r\n").unwrap();
    assert_eq!(static_body, "null");

    std::fs::remove_dir_all(&root).unwrap();
}
