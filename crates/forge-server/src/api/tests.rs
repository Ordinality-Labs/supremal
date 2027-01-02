use std::io::{BufRead, BufReader, Read};
use std::net::Shutdown;
use std::sync::atomic::AtomicUsize;

use forge_connect::TransportError;
use forge_connect::action::{ActionTransport, Dispatch};
use forge_core::action::{ActionClass, ActionKind, ActionPreview, ActorRole, Grant};
use forge_core::claim::{Actor, Delegation, Scope, Work};
use forge_core::review::{
    AllowedNow, FourFacts, HostApproval, HostSays, ProofVerifies, ReviewAccount, ReviewInboxItem,
    ReviewItemKind, ReviewTarget, SupremalSaw,
};
use forge_store::ObservationInput;

use super::*;
use crate::SCHEMA;

struct Database(PathBuf);

impl Database {
    fn new() -> Self {
        static INDEX: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "sup-http-{}-{}",
            std::process::id(),
            INDEX.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path.join("api.db"))
    }

    fn bind(&self) -> Server {
        Server::bind("127.0.0.1:0".parse().unwrap(), &self.0).unwrap()
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        std::fs::remove_dir_all(self.0.parent().unwrap()).unwrap();
    }
}

fn connect(server: &Server, head: &str) -> TcpStream {
    let mut stream = TcpStream::connect(server.local_addr()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(head.as_bytes()).unwrap();
    stream
}

fn request(server: &Server, head: &str) -> (u16, String, String) {
    let mut response = String::new();
    connect(server, head).read_to_string(&mut response).unwrap();
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, headers.to_owned(), body.to_owned())
}

fn head(server: &Server, method: &str, path: &str) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\n",
        server.local_addr(),
        server.session_token()
    )
}

fn get(server: &Server, path: &str) -> Value {
    let (status, _, body) = request(server, &format!("{}\r\n", head(server, "GET", path)));
    assert_eq!(status, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

#[test]
fn github_actions_require_a_profile_and_permanent_account_id() {
    let db = Database::new();
    let profile = forge_store::profile::Profile::new(db.0.parent().unwrap(), "work").unwrap();
    let addr = "127.0.0.1:0".parse().unwrap();
    let identity = |account: &str| ActionIdentity {
        actor: "operator".into(),
        account: account.into(),
    };
    let wrong_store = Server::bind_with_actions(addr, &db.0, identity("github:github.com:42"));
    assert_eq!(
        wrong_store.err().unwrap().kind(),
        io::ErrorKind::InvalidInput
    );
    let login = Server::bind_with_actions(addr, profile.database(), identity("octocat"));
    assert_eq!(login.err().unwrap().kind(), io::ErrorKind::InvalidInput);
    let server =
        Server::bind_with_actions(addr, profile.database(), identity("GitHub:GitHub.com:42"))
            .unwrap();
    assert!(server.state.actions.is_some());
    server.shutdown().unwrap();
}

#[test]
fn hosted_repo_reads_allow_session_actor_names_with_spaces() {
    use forge_core::hosted_repo::{RepoLimits, RepoVisibility};
    use forge_store::hosted_repo::NewHostedRepo;

    let db = Database::new();
    let profile = forge_store::profile::Profile::new(db.0.parent().unwrap(), "work").unwrap();
    let server = Server::bind_with_actions(
        "127.0.0.1:0".parse().unwrap(),
        profile.database(),
        ActionIdentity {
            actor: "Alice Smith".into(),
            account: "GitHub:GitHub.com:42".into(),
        },
    )
    .unwrap();
    assert_eq!(get(&server, "/v1/repos")["data"]["items"], json!([]));

    let mut store = SqliteStore::open(profile.database()).unwrap();
    for (name, visibility) in [
        ("Public", RepoVisibility::Public),
        ("Private", RepoVisibility::Private),
    ] {
        store
            .create_hosted_repo(
                "alice",
                NewHostedRepo {
                    owner: "alice",
                    name,
                    visibility,
                    description: "",
                },
                RepoLimits::default(),
                claims::now_ms(),
            )
            .unwrap();
    }
    drop(store);

    let list = get(&server, "/v1/repos");
    assert_eq!(list["data"]["actor"], "Alice Smith");
    assert_eq!(list["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["data"]["items"][0]["name"], "Public");
    assert_eq!(
        get(&server, "/v1/repos/alice/Public")["data"]["repo"]["name"],
        "Public"
    );
    let (status, _, _) = request(
        &server,
        &format!("{}\r\n", head(&server, "GET", "/v1/repos/alice/Private")),
    );
    assert_eq!(status, 404);
}

#[test]
fn nonblocking_accepted_socket_waits_for_the_rest_of_a_request() {
    let db = Database::new();
    let server = db.bind();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let (accepted, _) = listener.accept().unwrap();
    accepted.set_nonblocking(true).unwrap();
    client
        .write_all(head(&server, "GET", "/api/v1/trunk").as_bytes())
        .unwrap();

    let started = Instant::now();
    serve(accepted, &server.state).unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 408 "));
    assert!(started.elapsed() >= IO_TIMEOUT / 2);
}

#[test]
fn rejects_non_loopback_and_rotates_tokens() {
    let db = Database::new();
    for addr in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0"] {
        let error = Server::bind(addr.parse().unwrap(), &db.0).err().unwrap();
        assert!(error.to_string().contains("must be loopback"));
    }
    let server = db.bind();
    let first = server.session_token().to_owned();
    assert_eq!(first.len(), 64);
    assert!(first.bytes().all(|b| b.is_ascii_hexdigit()));
    server.shutdown().unwrap();
    let v6 = Server::bind("[::1]:0".parse().unwrap(), &db.0).unwrap();
    assert_ne!(v6.session_token(), first);
    assert_eq!(get(&v6, "/api/v1/trunk"), views::trunk());
}

#[test]
fn enforces_token_host_and_browser_origin_without_cors() {
    let db = Database::new();
    let server = db.bind();
    let addr = server.local_addr();
    let token = server.session_token();
    let bearer = format!("Authorization: Bearer {token}\r\n");
    let host = format!("Host: {addr}\r\n");
    for (method, fields, status) in [
        ("GET", host.clone(), 401),
        (
            "GET",
            format!("{host}Authorization: Bearer {}\r\n", "0".repeat(64)),
            401,
        ),
        ("GET", bearer.clone(), 403),
        (
            "GET",
            format!("{bearer}Host: evil.example:{}\r\n", addr.port()),
            403,
        ),
        ("GET", format!("{bearer}Host: 127.0.0.1:0\r\n"), 403),
        ("GET", format!("{bearer}{host}Origin: null\r\n"), 403),
        (
            "GET",
            format!("{bearer}{host}Origin: https://{addr}\r\n"),
            403,
        ),
        (
            "GET",
            format!("{bearer}{host}Origin: http://127.0.0.1:0\r\n"),
            403,
        ),
        (
            "GET",
            format!("{bearer}{host}Sec-Fetch-Site: cross-site\r\n"),
            403,
        ),
        (
            "GET",
            format!("{bearer}{host}Sec-Fetch-Site: same-site\r\n"),
            403,
        ),
        ("OPTIONS", host.clone(), 403),
        (
            "GET",
            format!("{bearer}{host}Origin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\n"),
            200,
        ),
        (
            "GET",
            format!("{bearer}{host}Sec-Fetch-Site: none\r\n"),
            200,
        ),
    ] {
        let (actual, headers, body) = request(
            &server,
            &format!("{method} /api/v1/trunk HTTP/1.1\r\n{fields}\r\n"),
        );
        assert_eq!(actual, status, "{body}");
        assert!(!headers.to_ascii_lowercase().contains("access-control-"));
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["schema"], SCHEMA);
        if status != 200 {
            assert_eq!(body["ok"], false);
            assert_eq!(body["error"]["status"], status);
            assert_eq!(body["error"]["retryable"], false);
            assert!(body["error"]["message"].is_string());
            assert!(body["error"]["code"].is_string());
        }
    }
}

#[test]
fn openapi_matches_served_spec_and_every_dispatched_operation() {
    let db = Database::new();
    let server = db.bind();
    let spec: Value =
        serde_json::from_str(include_str!("../../../../docs/schemas/openapi.json")).unwrap();
    assert_eq!(spec["openapi"], "3.1.0");
    assert_eq!(get(&server, "/api/v1/openapi.json"), spec);
    for (path, path_item) in spec["paths"].as_object().unwrap() {
        for method in path_item.as_object().unwrap().keys() {
            let path = path
                .replace("{change}", "pr-42")
                .replace("{owner}", "local")
                .replace("{name}", "missing")
                .replace("{rule_name}", "protect-main")
                .replace("{id}", "00000000000000000000000000000000");
            let path = if path.ends_with("/events") {
                format!("{path}?once=1")
            } else {
                path
            };
            let (status, _, body) = request(
                &server,
                &format!("{}\r\n", head(&server, &method.to_ascii_uppercase(), &path)),
            );
            assert_eq!(
                status,
                match (method.as_str(), path.as_str()) {
                    ("post", "/api/v1/actions") | ("delete", "/api/v1/reviews/drafts") => 400,
                    ("post", "/api/v1/reviews/drafts") => 415,
                    (
                        "post",
                        "/v1/repos"
                        | "/v1/repos/local/missing/rename"
                        | "/v1/repos/local/missing/write-policy/rules",
                    ) => 415,
                    (
                        "put",
                        "/v1/repos/local/missing/write-policy"
                        | "/v1/repos/local/missing/write-policy/rules/protect-main",
                    ) => 415,
                    (_, path) if path.starts_with("/v1/repos/") => 404,
                    _ => 200,
                },
                "{method} {path}: {body}"
            );
            if method == "post" && path == "/api/v1/actions" {
                assert!(body.contains("Idempotency-Key"));
            }
        }
    }
    for (method, path, expected) in [
        ("POST", "/api/v1/trunk", 405),
        ("GET", "/api/v1/no-such-route", 404),
        ("GET", "/api/v1/why/%ff", 400),
        ("GET", "/api/v1/events?after=-1", 400),
    ] {
        assert_eq!(
            request(&server, &format!("{}\r\n", head(&server, method, path))).0,
            expected
        );
    }
}

#[test]
fn hosted_repository_lifecycle_and_private_lookup() {
    use forge_core::hosted_repo::{RepoLimits, RepoVisibility};
    use forge_store::hosted_repo::NewHostedRepo;

    let db = Database::new();
    let server = db.bind();
    let call = |method: &str, path: &str, actor: &str, data: Option<Value>| {
        let head = format!(
            "{}X-Supremal-Actor: {actor}\r\n",
            head(&server, method, path)
        );
        let message = if let Some(body) = data {
            let body = body.to_string();
            format!(
                "{head}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        } else {
            format!("{head}\r\n")
        };
        let (status, _, body) = request(&server, &message);
        (status, serde_json::from_str::<Value>(&body).unwrap())
    };
    assert_eq!(get(&server, "/v1/repos")["data"]["items"], json!([]));
    SqliteStore::open(&db.0)
        .unwrap()
        .create_hosted_repo(
            "alice",
            NewHostedRepo {
                owner: "alice",
                name: "Alpha",
                visibility: RepoVisibility::Private,
                description: "",
            },
            RepoLimits::default(),
            claims::now_ms(),
        )
        .unwrap();
    let missing = call("GET", "/v1/repos/alice/missing", "alice", None);
    assert_eq!(missing.0, 404);
    assert_eq!(call("GET", "/v1/repos/alice/Alpha", "alice", None), missing);
    assert_eq!(
        call("GET", "/v1/repos/alice/Alpha?actor=alice", "alice", None),
        missing
    );
    assert_eq!(
        call("POST", "/v1/repos/alice/Alpha/archive", "alice", None),
        missing
    );
    assert_eq!(
        call(
            "POST",
            "/v1/repos",
            "alice",
            Some(json!({"owner":"alice", "name":"Other"}))
        ),
        missing
    );
    let (status, created) = call("POST", "/v1/repos", "alice", Some(json!({"name":"Alpha"})));
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["data"]["owner"], "local");
    assert_eq!(created["data"]["visibility"], "private");
    assert_eq!(
        call(
            "POST",
            "/v1/repos/local/Alpha/rename",
            "alice",
            Some(json!({"new_name":"Beta"}))
        )
        .0,
        200
    );
    assert_eq!(call("GET", "/v1/repos/alice/Alpha", "bob", None), missing);
    let (_, alias) = call("GET", "/v1/repos/local/Alpha?actor=alice", "bob", None);
    assert_eq!(alias["data"]["redirected_from"], "Alpha");
    for (action, state) in [("archive", "archived"), ("unarchive", "active")] {
        let (code, value) = call(
            "POST",
            &format!("/api/v1/repos/local/Beta/{action}"),
            "alice",
            None,
        );
        assert_eq!(code, 200, "{value}");
        assert_eq!(value["data"]["state"], state);
    }
    let (_, deleted) = call("DELETE", "/v1/repos/local/Beta", "alice", None);
    assert_eq!(deleted["data"]["state"], "deleted");
    assert_eq!(
        call("GET", "/v1/repos?include_deleted=true", "bob", None).1["data"]["items"],
        json!([deleted["data"]])
    );
    assert_eq!(
        call("GET", "/v1/repos?include_deleted=true", "alice", None).1["data"]["items"],
        json!([deleted["data"]])
    );
    assert_eq!(
        call("POST", "/v1/repos/local/Beta/restore", "alice", None).0,
        200
    );
    assert_eq!(call("DELETE", "/v1/repos/local/Beta", "alice", None).0, 200);
    let path = format!(
        "/v1/repos/id/{}/restore",
        created["data"]["id"].as_str().unwrap()
    );
    let (status, restored) = call("POST", &path, "alice", Some(json!({"new_name": "Gamma"})));
    assert_eq!(status, 200, "{restored}");
    assert_eq!(restored["data"]["id"], created["data"]["id"]);
    assert_eq!(restored["data"]["name"], "Gamma");
    assert_eq!(
        call(
            "POST",
            "/v1/repos",
            "alice",
            Some(json!({"name": "CON.txt"}))
        )
        .0,
        400
    );
    assert_eq!(
        call(
            "POST",
            "/v1/repos",
            "alice",
            Some(json!({"name":"Public", "visibility":"public"}))
        )
        .0,
        201
    );
    assert_eq!(call("GET", "/v1/repos/local/Public", "bob", None).0, 200);
}

#[test]
fn hosted_repository_write_policy_and_audit_api() {
    use forge_core::hosted_repo::{RepoLimits, RepoVisibility};
    use forge_core::write_policy::{AuditOutcome, PolicyAuditEvent, WritePath};
    use forge_store::hosted_repo::NewHostedRepo;

    let db = Database::new();
    let server = db.bind();
    let call = |method: &str, path: &str, actor: &str, data: Option<Value>| {
        let head = format!(
            "{}X-Supremal-Actor: {actor}\r\n",
            head(&server, method, path)
        );
        let message = if let Some(body) = data {
            let body = body.to_string();
            format!(
                "{head}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        } else {
            format!("{head}\r\n")
        };
        let (status, _, body) = request(&server, &message);
        (status, serde_json::from_str::<Value>(&body).unwrap())
    };

    // Private repo owned by alice (not the local loopback owner) must look identical to missing.
    SqliteStore::open(&db.0)
        .unwrap()
        .create_hosted_repo(
            "alice",
            NewHostedRepo {
                owner: "alice",
                name: "Secret",
                visibility: RepoVisibility::Private,
                description: "",
            },
            RepoLimits::default(),
            claims::now_ms(),
        )
        .unwrap();
    let missing_policy = call("GET", "/v1/repos/alice/missing/write-policy", "alice", None);
    assert_eq!(missing_policy.0, 404);
    assert_eq!(
        call("GET", "/v1/repos/alice/Secret/write-policy", "alice", None),
        missing_policy
    );
    assert_eq!(
        call("GET", "/v1/repos/alice/Secret/policy-audit", "alice", None),
        missing_policy
    );

    // Public repo owned by alice is readable by local but mutations are owner-only (404 parity).
    SqliteStore::open(&db.0)
        .unwrap()
        .create_hosted_repo(
            "alice",
            NewHostedRepo {
                owner: "alice",
                name: "Shared",
                visibility: RepoVisibility::Public,
                description: "",
            },
            RepoLimits::default(),
            claims::now_ms(),
        )
        .unwrap();
    let (status, shared_policy) = call("GET", "/v1/repos/alice/Shared/write-policy", "bob", None);
    assert_eq!(status, 200, "{shared_policy}");
    assert_eq!(shared_policy["data"]["scan_secrets_globally"], true);
    assert_eq!(shared_policy["data"]["allow_owner_override"], false);
    assert_eq!(
        call(
            "PUT",
            "/v1/repos/alice/Shared/write-policy",
            "bob",
            Some(json!({"allow_owner_override": true}))
        ),
        missing_policy
    );

    // Create a local repo and test full policy + rule CRUD + expected_id guard.
    let (status, created) = call("POST", "/v1/repos", "local", Some(json!({"name": "Alpha"})));
    assert_eq!(status, 201, "{created}");
    let repo_id = created["data"]["id"].as_str().unwrap().to_string();

    let (status, initial) = call(
        "GET",
        "/api/v1/repos/local/Alpha/write-policy",
        "local",
        None,
    );
    assert_eq!(status, 200, "{initial}");
    assert_eq!(initial["data"]["repo_id"], repo_id);
    assert_eq!(initial["data"]["scan_secrets_globally"], true);
    assert_eq!(initial["data"]["allow_owner_override"], false);
    assert_eq!(initial["data"]["rules"], json!([]));

    // Stale expected_id on mutation returns 404.
    assert_eq!(
        call(
            "PUT",
            "/v1/repos/local/Alpha/write-policy?expected_id=00000000000000000000000000000000",
            "local",
            Some(json!({"allow_owner_override": true}))
        )
        .0,
        404
    );

    // Update policy defaults via /api/repos prefix as used by the web UI.
    let (status, updated) = call(
        "PUT",
        &format!("/api/repos/local/Alpha/write-policy?expected_id={repo_id}"),
        "local",
        Some(json!({
            "default_max_push_bytes": 1048576,
            "default_max_blob_bytes": 65536,
            "scan_secrets_globally": false,
            "allow_owner_override": true
        })),
    );
    assert_eq!(status, 200, "{updated}");
    assert_eq!(updated["data"]["default_max_push_bytes"], 1048576);
    assert_eq!(updated["data"]["default_max_blob_bytes"], 65536);
    assert_eq!(updated["data"]["scan_secrets_globally"], false);
    assert_eq!(updated["data"]["allow_owner_override"], true);

    // Invalid byte limit rejected with 400.
    assert_eq!(
        call(
            "PUT",
            "/v1/repos/local/Alpha/write-policy",
            "local",
            Some(json!({"default_max_push_bytes": -1}))
        )
        .0,
        400
    );

    // Add ref protection rule.
    let (status, added) = call(
        "POST",
        &format!("/v1/repos/local/Alpha/write-policy/rules?expected_id={repo_id}"),
        "local",
        Some(json!({
            "name": "protect-main",
            "pattern": "refs/heads/main",
            "allow_direct_push": false,
            "allow_force_push": false,
            "allow_delete": false,
            "require_signature": true,
            "max_push_bytes": 524288,
            "max_blob_bytes": 32768,
            "scan_secrets": true,
            "priority": 10
        })),
    );
    assert_eq!(status, 201, "{added}");
    assert_eq!(added["data"]["name"], "protect-main");
    assert_eq!(added["data"]["require_signature"], true);
    assert_eq!(added["data"]["max_push_bytes"], 524288);

    // Duplicate rule returns 409.
    assert_eq!(
        call(
            "POST",
            "/v1/repos/local/Alpha/write-policy/rules",
            "local",
            Some(json!({
                "name": "protect-main",
                "pattern": "refs/heads/main"
            }))
        )
        .0,
        409
    );

    // Invalid ref pattern (empty) returns 400.
    assert_eq!(
        call(
            "POST",
            "/v1/repos/local/Alpha/write-policy/rules",
            "local",
            Some(json!({
                "name": "bad-pattern",
                "pattern": ""
            }))
        )
        .0,
        400
    );

    // Update rule.
    let (status, modified) = call(
        "PUT",
        "/v1/repos/local/Alpha/write-policy/rules/protect-main",
        "local",
        Some(json!({
            "pattern": "refs/heads/release/*",
            "require_signature": false,
            "priority": 20
        })),
    );
    assert_eq!(status, 200, "{modified}");
    assert_eq!(modified["data"]["pattern"], "refs/heads/release/*");
    assert_eq!(modified["data"]["require_signature"], false);
    assert_eq!(modified["data"]["priority"], 20);

    // Delete rule.
    let (status, deleted) = call(
        "DELETE",
        "/v1/repos/local/Alpha/write-policy/rules/protect-main",
        "local",
        None,
    );
    assert_eq!(status, 200, "{deleted}");
    assert_eq!(deleted["data"]["deleted"], true);
    assert_eq!(deleted["data"]["name"], "protect-main");

    // Deleting again returns 404.
    assert_eq!(
        call(
            "DELETE",
            "/v1/repos/local/Alpha/write-policy/rules/protect-main",
            "local",
            None
        )
        .0,
        404
    );

    // Seed audit events including a raw secret in the detail to verify redaction and pagination.
    let store = SqliteStore::open(&db.0).unwrap();
    for (idx, (outcome, write_path, ref_name, detail)) in [
        (
            AuditOutcome::Allowed,
            WritePath::GitPush,
            "refs/heads/main",
            "fast-forward ok",
        ),
        (
            AuditOutcome::Refused,
            WritePath::GitPush,
            "refs/heads/main",
            concat!(
                "force push blocked with token ",
                "ghp_",
                "123456789012345678901234567890123456"
            ),
        ),
        (
            AuditOutcome::Overridden,
            WritePath::Api,
            "refs/heads/release/v1",
            "owner override",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        store
            .record_policy_audit_event(
                &repo_id,
                &PolicyAuditEvent {
                    write_path,
                    actor: "local",
                    ref_name,
                    outcome,
                    rule: "protect-main",
                    detail,
                },
                1_700_000_000_000 + (idx as i64) * 1_000,
            )
            .unwrap();
    }

    // Paginate all events with limit=2.
    let (status, page1) = call(
        "GET",
        "/v1/repos/local/Alpha/policy-audit?limit=2",
        "local",
        None,
    );
    assert_eq!(status, 200, "{page1}");
    assert_eq!(page1["data"]["items"].as_array().unwrap().len(), 2);
    assert_eq!(page1["data"]["items"][0]["outcome"], "allowed");
    assert_eq!(page1["data"]["items"][1]["outcome"], "refused");
    let refused_detail = page1["data"]["items"][1]["detail"].as_str().unwrap();
    assert!(!refused_detail.contains(concat!("ghp_", "123456789012345678901234567890123456")));
    let cursor = page1["data"]["next_cursor"].as_str().unwrap();

    let (status, page2) = call(
        "GET",
        &format!("/v1/repos/local/Alpha/policy-audit?limit=2&cursor={cursor}"),
        "local",
        None,
    );
    assert_eq!(status, 200, "{page2}");
    assert_eq!(page2["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(page2["data"]["items"][0]["outcome"], "overridden");
    assert!(page2["data"]["next_cursor"].is_null());

    // Filter by outcome, write_path, and ref_name.
    let (status, filtered) = call(
        "GET",
        "/v1/repos/local/Alpha/policy-audit?outcome=refused&write_path=git_push&ref_name=refs/heads/main",
        "local",
        None,
    );
    assert_eq!(status, 200, "{filtered}");
    assert_eq!(filtered["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["data"]["items"][0]["outcome"], "refused");

    // Invalid filter returns 400.
    assert_eq!(
        call(
            "GET",
            "/v1/repos/local/Alpha/policy-audit?outcome=bogus",
            "local",
            None
        )
        .0,
        400
    );
}

#[test]
fn reviews_keep_four_facts_and_foreign_approval_context_separate() {
    let db = Database::new();
    let mut store = SqliteStore::open(&db.0).unwrap();
    let source = ReviewAccount {
        provider: "git".into(),
        instance: "forge-b.example".into(),
        account: "reviewer".into(),
    };
    let repository = "owner/repo";
    let change = "42";
    store
        .replace_review_items(
            &source,
            &[ReviewInboxItem {
                id: "request-42".into(),
                kind: ReviewItemKind::ReviewRequest,
                target: ReviewTarget {
                    source: source.clone(),
                    repository: repository.into(),
                    change: change.into(),
                },
                title: "Review change".into(),
                facts: FourFacts {
                    host_says: HostSays {
                        approval_state: Some("review_required".into()),
                        approval_rules: None,
                    },
                    supremal_saw: SupremalSaw {
                        revision: "abc".into(),
                        trunk: None,
                        rehearsal: None,
                        observed_at_ms: 42,
                    },
                    proof_verifies: ProofVerifies::NotRequired,
                    allowed_now: AllowedNow {
                        actions: vec![ActionKind::Comment],
                    },
                },
                approvals: vec![HostApproval {
                    provider: source.provider.clone(),
                    instance: "forge-a.example".into(),
                    repository: repository.into(),
                    change: change.into(),
                    reviewer: "alice".into(),
                    decision: "approved".into(),
                }],
            }],
        )
        .unwrap();
    drop(store);
    let server = db.bind();
    let inbox = get(&server, "/api/v1/reviews");
    let item = &inbox["data"]["items"][0];
    assert_eq!(item["next_action"], "review");
    assert_eq!(item["host_says"]["approval_state"], "review_required");
    assert_eq!(item["host_says"]["approvals"], json!([]));
    assert_eq!(item["supremal_saw"]["revision"], "abc");
    assert_eq!(item["proof_verifies"], "not_required");
    assert_eq!(item["allowed_now"], json!(["comment"]));
    assert_eq!(item["context_only"][0]["instance"], "forge-a.example");
}

#[test]
fn review_drafts_are_saved_listed_and_deleted_locally() {
    let db = Database::new();
    let server = db.bind();
    let path = "/api/v1/reviews/drafts";
    assert_eq!(get(&server, path)["data"]["items"], json!([]));
    let post = |value: Value| {
        let data = value.to_string();
        request(
            &server,
            &format!(
                "{}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{data}",
                head(&server, "POST", path),
                data.len(),
            ),
        )
        .0
    };
    assert_eq!(post(json!({"id": "draft"})), 400);
    let draft = json!({
        "id": "draft", "provider": "github", "instance": "github.com", "account": "alice",
        "repository": "owner/repo", "change": "42", "revision": "abc", "body": "local note"
    });
    assert_eq!(post(draft.clone()), 200);
    assert_eq!(get(&server, path)["data"]["items"], json!([draft]));
    let delete = || {
        request(
            &server,
            &format!(
                "{}\r\n",
                head(&server, "DELETE", &format!("{path}?id=draft"))
            ),
        )
        .0
    };
    assert_eq!(delete(), 200);
    assert_eq!(delete(), 404);
    assert_eq!(get(&server, path)["data"]["items"], json!([]));
}

fn append(store: &mut SqliteStore, id: &str) {
    store
        .append_observation(&ObservationInput {
            provider: "test".into(),
            instance: "local".into(),
            account: "local".into(),
            native_id: id.into(),
            observed_at_ms: 0,
            occurred_at_ms: 0,
            payload_digest: "digest".into(),
            payload: "{}".into(),
        })
        .unwrap();
}

fn event_ids(body: &str) -> Vec<i64> {
    body.lines()
        .filter_map(|line| line.strip_prefix("id: "))
        .map(|id| id.parse().unwrap())
        .collect()
}

#[test]
fn events_catch_up_follow_disconnect_resume_and_shutdown() {
    let db = Database::new();
    let mut store = SqliteStore::open(&db.0).unwrap();
    append(&mut store, "one");
    append(&mut store, "two");
    drop(store);
    let server = db.bind();
    let once = |path, headers| {
        request(
            &server,
            &format!("{}{headers}\r\n", head(&server, "GET", path)),
        )
    };
    let (status, headers, body) = once("/api/v1/events?once=1", "");
    assert_eq!(status, 200);
    assert!(headers.contains("Content-Type: text/event-stream"));
    assert_eq!(event_ids(&body), [1, 2]);
    assert!(body.contains("event: observation\ndata: "));

    let mut live = BufReader::new(connect(
        &server,
        &format!(
            "{}Last-Event-ID: 2\r\n\r\n",
            head(&server, "GET", "/api/v1/events")
        ),
    ));
    let mut store = SqliteStore::open(&db.0).unwrap();
    append(&mut store, "three");
    let mut line = String::new();
    loop {
        line.clear();
        assert_ne!(live.read_line(&mut line).unwrap(), 0);
        if line.starts_with("id: ") {
            break;
        }
    }
    assert_eq!(line, "id: 3\n");
    live.get_ref().shutdown(Shutdown::Both).unwrap();
    drop(live);
    append(&mut store, "four");
    append(&mut store, "five");
    for (target, headers) in [
        ("/api/v1/events?once=1&after=3", ""),
        ("/api/v1/events?once=1&after=0", "Last-Event-ID: 3\r\n"),
    ] {
        assert_eq!(event_ids(&once(target, headers).2), [4, 5]);
    }
    assert!(once("/api/v1/events?once=1&after=5", "").2.is_empty());
    let mut stream = BufReader::new(connect(
        &server,
        &format!("{}\r\n", head(&server, "GET", "/api/v1/events?after=5")),
    ));
    loop {
        line.clear();
        assert_ne!(stream.read_line(&mut line).unwrap(), 0);
        if line == "\r\n" {
            break;
        }
    }
    server.shutdown().unwrap();
    assert_eq!(stream.read_line(&mut line).unwrap(), 0);
}

#[test]
fn claim_keyset_pages_preserve_order_and_validate_queries() {
    let db = Database::new();
    let server = db.bind();
    assert_eq!(get(&server, "/api/v1/claims")["data"]["items"], json!([]));
    let mut store = SqliteStore::open_claims(&db.0).unwrap();
    let human = Actor {
        name: "owner",
        role: ActorRole::Human,
    };
    let bot = Actor {
        name: "bot",
        role: ActorRole::Agent,
    };
    for i in 1..=12 {
        let work = Work {
            repository: "org/repo".into(),
            scope: Scope::Change,
            target: i.to_string(),
        };
        let delegation = Delegation {
            id: i.to_string(),
            agent: "bot".into(),
            work: work.clone(),
            expires_at_ms: i64::MAX,
            max_attempts: 1,
        };
        store
            .issue_delegation(human, &delegation, claims::now_ms)
            .unwrap();
        store
            .claim(bot, &work, &delegation.id, 30000, claims::now_ms)
            .unwrap();
    }
    let first = get(&server, "/api/v1/claims?limit=9");
    assert_eq!(first["data"]["has_more"], true);
    let cursor = first["data"]["next_cursor"].as_str().unwrap();
    let second = get(&server, &format!("/api/v1/claims?limit=9&cursor={cursor}"));
    let ids: Vec<_> = first["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .chain(second["data"]["items"].as_array().unwrap())
        .map(|item| item["claim_id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, (1..=12).collect::<Vec<_>>());
    assert_eq!(second["data"]["has_more"], false);
    assert!(second["data"]["next_cursor"].is_null());
    for path in [
        "/api/v1/claims?limit=0",
        "/api/v1/actions?cursor=xyz",
        "/api/v1/next?limit=1&limit=2",
        "/api/v1/incidents?limit=101",
    ] {
        assert_eq!(
            request(&server, &format!("{}\r\n", head(&server, "GET", path))).0,
            400
        );
    }
}

struct Mock(Arc<AtomicUsize>);

impl ActionTransport for Mock {
    fn read_revision(&self, _: &str, _: &str) -> std::result::Result<String, TransportError> {
        Ok("head".into())
    }
    fn read_effect_applied(
        &self,
        preview: &ActionPreview,
    ) -> std::result::Result<bool, TransportError> {
        Ok(preview.effect != "not sent" && self.0.load(Ordering::Relaxed) > 0)
    }
    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> std::result::Result<String, TransportError> {
        dispatch.start(|| {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })?;
        if preview.effect == "not sent" {
            Err(TransportError::Failed("test send failed".into()))
        } else {
            Ok("confirmed".into())
        }
    }
}

#[test]
fn actions_enforce_grants_replay_across_restart_conflict_and_emit_events() {
    let db = Database::new();
    let sends = Arc::new(AtomicUsize::new(0));
    let start = || {
        Server::start(
            "127.0.0.1:0".parse().unwrap(),
            &db.0,
            Some(actions::Actions::new(
                ActionIdentity {
                    actor: "bot".into(),
                    account: "login".into(),
                },
                Box::new(Mock(Arc::clone(&sends))),
            )),
        )
        .unwrap()
    };
    let server = start();
    assert_eq!(get(&server, "/api/v1/actions")["data"]["items"], json!([]));
    let post = |server: &Server, key: &str, body: &Value| {
        let body = body.to_string();
        request(
            server,
            &format!(
                "{}Idempotency-Key: {key}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                head(server, "POST", "/api/v1/actions"),
                body.len()
            ),
        )
    };
    let mut input = json!({"kind":"add_label","repository":"org/repo","subject":"pull/42","expected_revision":"head","label":"ready"});
    assert_eq!(post(&server, "no-grant", &input).0, 403);
    assert_eq!(sends.load(Ordering::Relaxed), 0);
    let mut store = SqliteStore::open(&db.0).unwrap();
    forge_connect::action::ActionPipeline::new(&mut store, &Mock(Arc::clone(&sends)))
        .create_grant(
            &Grant {
                id: "grant".into(),
                actor: "bot".into(),
                repository: "org/repo".into(),
                max_class: ActionClass::A1,
                kinds: vec![ActionKind::AddLabel],
                expires_at_ms: i64::MAX,
                rate_limit_count: 3,
                rate_limit_window_ms: 60000,
                issued_by: "alice".into(),
                issued_by_role: ActorRole::Human,
            },
            claims::now_ms(),
        )
        .unwrap();
    drop(store);
    input["grant_id"] = json!("grant");
    let first = post(&server, "with-grant", &input);
    assert_eq!(first.0, 200, "{}", first.2);
    assert_eq!(post(&server, "with-grant", &input), first);
    server.shutdown().unwrap();
    let server = start();
    assert_eq!(post(&server, "with-grant", &input), first);
    input["label"] = json!("different");
    assert_eq!(post(&server, "with-grant", &input).0, 409);
    assert_eq!(sends.load(Ordering::Relaxed), 1);
    let page = get(&server, "/api/v1/actions?limit=1");
    assert_eq!(page["data"]["has_more"], true);
    let cursor = page["data"]["next_cursor"].as_str().unwrap();
    let next = get(&server, &format!("/api/v1/actions?limit=1&cursor={cursor}"));
    assert_ne!(
        page["data"]["items"][0]["id"],
        next["data"]["items"][0]["id"]
    );
    assert_eq!(next["data"]["has_more"], false);
    let stream = request(
        &server,
        &format!("{}\r\n", head(&server, "GET", "/api/v1/events?once=1")),
    )
    .2;
    assert!(stream.contains("event: action"));
    assert!(stream.contains("\"state\":\"confirmed\""));
    let ids = event_ids(&stream);
    assert!(!ids.is_empty());
    assert!(ids.windows(2).all(|pair| pair[1] > pair[0]));

    input["label"] = json!("not sent");
    let exhausted = post(&server, "exhausted", &input);
    assert_eq!(exhausted.0, 503);
    let fault: Value = serde_json::from_str(&exhausted.2).unwrap();
    assert_eq!(fault["error"]["code"], "action_attempts_exhausted");
    assert_eq!(fault["error"]["retryable"], false);
    assert_eq!(sends.load(Ordering::Relaxed), 3);
    assert_eq!(post(&server, "exhausted", &input), exhausted);
    assert_eq!(sends.load(Ordering::Relaxed), 3);
}

#[test]
fn claims_endpoint_reads_readonly_and_writer_locked_databases() {
    let db = Database::new();
    let server = db.bind();
    let mut store = SqliteStore::open_claims(&db.0).unwrap();
    let human = Actor {
        name: "alice",
        role: ActorRole::Human,
    };
    let bot = Actor {
        name: "bot",
        role: ActorRole::Agent,
    };
    let work = Work {
        repository: "org/repo".into(),
        scope: Scope::Change,
        target: "1".into(),
    };
    let delegation = Delegation {
        id: "d1".into(),
        agent: "bot".into(),
        work: work.clone(),
        expires_at_ms: i64::MAX,
        max_attempts: 1,
    };
    store
        .issue_delegation(human, &delegation, claims::now_ms)
        .unwrap();
    let claim = store
        .claim(bot, &work, &delegation.id, 30000, claims::now_ms)
        .unwrap();
    drop(store);

    let writer = SqliteStore::open(&db.0).unwrap();
    let locked = get(&server, "/api/v1/claims");
    assert_eq!(locked["data"]["items"][0]["claim_id"], claim.id);
    drop(writer);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&db.0, std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let mut perms = std::fs::metadata(&db.0).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&db.0, perms).unwrap();
    }
    let readonly = get(&server, "/api/v1/claims");
    assert_eq!(readonly["data"]["items"][0]["claim_id"], claim.id);
    for suffix in ["", "-wal", "-shm"] {
        let mut candidate = db.0.as_os_str().to_os_string();
        candidate.push(suffix);
        let candidate = PathBuf::from(candidate);
        if candidate.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
            #[cfg(not(unix))]
            {
                let mut perms = std::fs::metadata(&candidate).unwrap().permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                std::fs::set_permissions(&candidate, perms).unwrap();
            }
        }
    }
}
