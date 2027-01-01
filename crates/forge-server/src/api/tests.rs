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

fn read_http_response(stream: &mut TcpStream) -> (u16, String, String) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk).unwrap();
        assert_ne!(n, 0, "unexpected EOF before response headers");
        buf.extend_from_slice(&chunk[..n]);
    };
    let headers = String::from_utf8(buf[..header_end - 4].to_vec()).unwrap();
    let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
    let content_length = headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().unwrap())
    });
    let mut body_bytes = buf.split_off(header_end);
    if let Some(len) = content_length {
        while body_bytes.len() < len {
            let n = stream.read(&mut chunk).unwrap();
            assert_ne!(n, 0, "unexpected EOF before Content-Length satisfied");
            body_bytes.extend_from_slice(&chunk[..n]);
        }
        body_bytes.truncate(len);
    } else {
        stream.read_to_end(&mut body_bytes).unwrap();
    }
    let body = String::from_utf8(body_bytes).unwrap();
    (status, headers, body)
}

fn request(server: &Server, head: &str) -> (u16, String, String) {
    let mut stream = connect(server, head);
    read_http_response(&mut stream)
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
                    ("post", "/v1/repos" | "/v1/repos/local/missing/rename") => 415,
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
fn http11_keep_alive_reuses_connection_honors_close_and_caps_requests() {
    let db = Database::new();
    let server = db.bind();

    // Reuse one persistent TCP connection across multiple sequential requests.
    let mut stream = TcpStream::connect(server.local_addr()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    for _ in 0..5 {
        let req = format!("{}\r\n", head(&server, "GET", "/api/v1/trunk"));
        stream.write_all(req.as_bytes()).unwrap();
        let (status, headers, body) = read_http_response(&mut stream);
        assert_eq!(status, 200, "{body}");
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("connection: keep-alive"),
            "expected keep-alive header, got:\n{headers}"
        );
    }

    // Explicit Connection: close closes the socket after replying.
    let close_req = format!(
        "{}Connection: close\r\n\r\n",
        head(&server, "GET", "/api/v1/trunk")
    );
    stream.write_all(close_req.as_bytes()).unwrap();
    let (status, headers, _) = read_http_response(&mut stream);
    assert_eq!(status, 200);
    assert!(
        headers.to_ascii_lowercase().contains("connection: close"),
        "expected close header, got:\n{headers}"
    );
    let mut eof = [0u8; 1];
    assert_eq!(stream.read(&mut eof).unwrap(), 0);

    // Per-connection request cap closes cleanly after MAX_KEEP_ALIVE_REQUESTS.
    let mut capped = TcpStream::connect(server.local_addr()).unwrap();
    capped
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!("{}\r\n", head(&server, "GET", "/api/v1/trunk"));
    for i in 1..=MAX_KEEP_ALIVE_REQUESTS {
        capped.write_all(req.as_bytes()).unwrap();
        let (status, headers, _) = read_http_response(&mut capped);
        assert_eq!(status, 200);
        if i < MAX_KEEP_ALIVE_REQUESTS {
            assert!(
                headers
                    .to_ascii_lowercase()
                    .contains("connection: keep-alive")
            );
        } else {
            assert!(headers.to_ascii_lowercase().contains("connection: close"));
        }
    }
    assert_eq!(capped.read(&mut eof).unwrap(), 0);
}

#[test]
fn twelve_concurrent_review_draft_writes_succeed_with_zero_503s() {
    let db = Database::new();
    let server = Arc::new(db.bind());
    let barrier = Arc::new(std::sync::Barrier::new(12));
    let mut handles = Vec::new();
    for i in 0..12 {
        let server = Arc::clone(&server);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let draft = json!({
                "id": format!("draft-{i:02}"),
                "provider": "github",
                "instance": "github.com",
                "account": "alice",
                "repository": "owner/repo",
                "change": format!("{i}"),
                "revision": "abc",
                "body": format!("concurrent note {i}"),
            })
            .to_string();
            let req = format!(
                "{}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{draft}",
                head(&server, "POST", "/api/v1/reviews/drafts"),
                draft.len()
            );
            barrier.wait();
            request(&server, &req)
        }));
    }
    let mut ok = 0usize;
    let mut service_unavailable = 0usize;
    for handle in handles {
        let (status, _, body) = handle.join().unwrap();
        if status == 200 {
            ok += 1;
        } else if status == 503 {
            service_unavailable += 1;
        } else {
            panic!("unexpected status {status}: {body}");
        }
    }
    assert_eq!(service_unavailable, 0);
    assert_eq!(ok, 12);

    // Verify all 12 drafts persisted and paginate cleanly in ID order.
    let page1 = get(&server, "/api/v1/reviews/drafts?limit=5");
    assert_eq!(page1["data"]["items"].as_array().unwrap().len(), 5);
    assert_eq!(page1["data"]["has_more"], true);
    let cursor1 = page1["data"]["next_cursor"].as_str().unwrap();
    let page2 = get(
        &server,
        &format!("/api/v1/reviews/drafts?limit=5&cursor={cursor1}"),
    );
    assert_eq!(page2["data"]["items"].as_array().unwrap().len(), 5);
    assert_eq!(page2["data"]["has_more"], true);
    let cursor2 = page2["data"]["next_cursor"].as_str().unwrap();
    let page3 = get(
        &server,
        &format!("/api/v1/reviews/drafts?limit=5&cursor={cursor2}"),
    );
    assert_eq!(page3["data"]["items"].as_array().unwrap().len(), 2);
    assert_eq!(page3["data"]["has_more"], false);
    let ids: Vec<_> = page1["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .chain(page2["data"]["items"].as_array().unwrap())
        .chain(page3["data"]["items"].as_array().unwrap())
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    let expected: Vec<String> = (0..12).map(|i| format!("draft-{i:02}")).collect();
    let expected_refs: Vec<&str> = expected.iter().map(String::as_str).collect();
    assert_eq!(ids, expected_refs);
}

#[test]
fn thirty_two_open_sse_streams_do_not_block_api_requests_and_receive_events() {
    let db = Database::new();
    let server = db.bind();
    let mut streams = Vec::with_capacity(32);
    for _ in 0..32 {
        let mut reader = BufReader::new(connect(
            &server,
            &format!("{}\r\n", head(&server, "GET", "/api/v1/events?after=0")),
        ));
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("HTTP/1.1 200 "), "got: {line}");
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
        }
        streams.push(reader);
    }

    // While all 32 SSE streams remain open, normal GET requests complete promptly.
    let started = Instant::now();
    for path in [
        "/api/v1/trunk",
        "/api/v1/actions?limit=10",
        "/api/v1/claims?limit=10",
    ] {
        let response = get(&server, path);
        assert_eq!(response["ok"], true, "{path}: {response}");
    }
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "33rd+ HTTP requests were delayed: {:?}",
        started.elapsed()
    );

    // A single event fans out to all 32 subscribers.
    let mut store = SqliteStore::open(&db.0).unwrap();
    append(&mut store, "fanout-1");
    drop(store);
    for reader in &mut streams {
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line.starts_with("id: ") {
                break;
            }
        }
        assert_eq!(line, "id: 1\n");
    }

    server.shutdown().unwrap();
    for reader in &mut streams {
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap() != 0 {
            line.clear();
        }
    }
}

#[test]
fn review_items_pagination_preserves_sort_order_and_cursors() {
    let db = Database::new();
    let mut store = SqliteStore::open(&db.0).unwrap();
    let source = ReviewAccount {
        provider: "github".into(),
        instance: "github.com".into(),
        account: "reviewer".into(),
    };
    let make_item = |id: &str, kind: ReviewItemKind| ReviewInboxItem {
        id: id.into(),
        kind,
        target: ReviewTarget {
            source: source.clone(),
            repository: "owner/repo".into(),
            change: id.into(),
        },
        title: format!("Title {id}"),
        facts: FourFacts {
            host_says: HostSays {
                approval_state: None,
                approval_rules: None,
            },
            supremal_saw: SupremalSaw {
                revision: "abc".into(),
                trunk: None,
                rehearsal: None,
                observed_at_ms: 1,
            },
            proof_verifies: ProofVerifies::NotRequired,
            allowed_now: AllowedNow {
                actions: vec![ActionKind::Comment],
            },
        },
        approvals: Vec::new(),
    };
    store
        .replace_review_items(
            &source,
            &[
                make_item("m-1", ReviewItemKind::Mention),
                make_item("r-2", ReviewItemKind::ReviewRequest),
                make_item("t-1", ReviewItemKind::OpenThread),
                make_item("r-1", ReviewItemKind::ReviewRequest),
                make_item("m-2", ReviewItemKind::Mention),
            ],
        )
        .unwrap();
    drop(store);

    let server = db.bind();
    let mut collected = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let path = match &cursor {
            Some(c) => format!("/api/v1/reviews?limit=2&cursor={c}"),
            None => "/api/v1/reviews?limit=2".into(),
        };
        let page = get(&server, &path);
        for item in page["data"]["items"].as_array().unwrap() {
            collected.push(item["id"].as_str().unwrap().to_owned());
        }
        if page["data"]["has_more"].as_bool().unwrap() {
            cursor = Some(page["data"]["next_cursor"].as_str().unwrap().to_owned());
        } else {
            break;
        }
    }
    assert_eq!(collected, ["r-1", "r-2", "t-1", "m-1", "m-2"]);
}

#[test]
#[ignore = "20k-observation performance benchmark"]
fn benchmark_20k_dataset_meets_latency_and_concurrency_targets() {
    let db = Database::new();
    let mut store = SqliteStore::open(&db.0).unwrap();
    for i in 0..20_000 {
        append(&mut store, &format!("obs-{i:05}"));
    }
    for i in 0..1_000 {
        store
            .record_action(&forge_store::NewAction {
                id: format!("act-{i:05}"),
                idempotency_key: format!("key-{i:05}"),
                action_class: "A1".into(),
                state: "confirmed".into(),
                actor: "bot".into(),
                account: "login".into(),
                grant_id: None,
                payload: "{}".into(),
                outcome: None,
                created_at_ms: i,
                updated_at_ms: i,
            })
            .unwrap();
    }
    drop(store);

    let mut claim_store = SqliteStore::open_claims(&db.0).unwrap();
    let human = Actor {
        name: "owner",
        role: ActorRole::Human,
    };
    let bot = Actor {
        name: "bot",
        role: ActorRole::Agent,
    };
    for i in 0..1_000 {
        let work = Work {
            repository: "org/repo".into(),
            scope: Scope::Change,
            target: format!("pr-{i}"),
        };
        let delegation = Delegation {
            id: format!("del-{i:05}"),
            agent: "bot".into(),
            work: work.clone(),
            expires_at_ms: i64::MAX,
            max_attempts: 1,
        };
        claim_store
            .issue_delegation(human, &delegation, claims::now_ms)
            .unwrap();
        claim_store
            .claim(bot, &work, &delegation.id, 60_000, claims::now_ms)
            .unwrap();
    }
    drop(claim_store);

    let server = Arc::new(db.bind());

    // 1. Sequential GET /api/v1/actions?limit=100 and GET /api/v1/claims?limit=100 over keep-alive.
    for path in ["/api/v1/actions?limit=100", "/api/v1/claims?limit=100"] {
        let mut stream = TcpStream::connect(server.local_addr()).unwrap();
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let req = format!("{}\r\n", head(&server, "GET", path));
        let mut latencies = Vec::with_capacity(50);
        for _ in 0..50 {
            let start = Instant::now();
            stream.write_all(req.as_bytes()).unwrap();
            let (status, _, body) = read_http_response(&mut stream);
            let elapsed = start.elapsed();
            assert_eq!(status, 200, "{path}: {body}");
            latencies.push(elapsed);
        }
        latencies.sort_unstable();
        let p50 = latencies[latencies.len() / 2];
        let p95 = latencies[(latencies.len() * 95) / 100];
        println!("{path}: p50={p50:?}, p95={p95:?}");
        assert!(
            p50 < Duration::from_millis(5),
            "{path} p50 {p50:?} exceeded 5ms target"
        );
    }

    // 2. 12-way concurrent POST /api/v1/reviews/drafts -> 12/12 HTTP 200, 0 HTTP 503.
    let barrier = Arc::new(std::sync::Barrier::new(12));
    let mut handles = Vec::new();
    for i in 0..12 {
        let server = Arc::clone(&server);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let draft = json!({
                "id": format!("bench-draft-{i:02}"),
                "provider": "github",
                "instance": "github.com",
                "account": "alice",
                "repository": "owner/repo",
                "change": format!("{i}"),
                "revision": "abc",
                "body": "bench note",
            })
            .to_string();
            let req = format!(
                "{}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{draft}",
                head(&server, "POST", "/api/v1/reviews/drafts"),
                draft.len()
            );
            barrier.wait();
            request(&server, &req).0
        }));
    }
    let statuses: Vec<u16> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    println!("12-way concurrent draft writes: {statuses:?}");
    assert!(statuses.iter().all(|&s| s == 200));

    // 3. 32 open SSE streams + 33rd GET completes without timeout.
    let mut sse_streams = Vec::with_capacity(32);
    for _ in 0..32 {
        let mut reader = BufReader::new(connect(
            &server,
            &format!("{}\r\n", head(&server, "GET", "/api/v1/events?after=20000")),
        ));
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("HTTP/1.1 200 "));
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
        }
        sse_streams.push(reader);
    }
    let start = Instant::now();
    let res = get(&server, "/api/v1/actions?limit=100");
    let sse_get_elapsed = start.elapsed();
    assert_eq!(res["ok"], true);
    println!("33rd GET with 32 open SSE streams: {sse_get_elapsed:?}");
    assert!(sse_get_elapsed < Duration::from_millis(50));
    drop(sse_streams);
}
