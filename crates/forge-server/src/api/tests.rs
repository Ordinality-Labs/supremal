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
            assert!(
                body["error"]["cause"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
            );
            assert_eq!(body["error"]["source"], "http_auth");
            assert!(body["error"]["observed_at_ms"].is_i64());
            assert!(
                body["error"]["next_step"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
            );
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
    let required_error_fields: Vec<&str> =
        spec["components"]["schemas"]["Error"]["properties"]["error"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|field| field.as_str().unwrap())
            .collect();
    for field in [
        "code",
        "message",
        "cause",
        "source",
        "observed_at_ms",
        "next_step",
        "status",
        "retryable",
    ] {
        assert!(
            required_error_fields.contains(&field),
            "missing required Error field {field}"
        );
    }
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
    let normalize_error = |(status, mut value): (u16, Value)| {
        assert!(value["error"]["observed_at_ms"].is_i64());
        value["error"]["observed_at_ms"] = json!(0);
        (status, value)
    };
    let missing = normalize_error(call("GET", "/v1/repos/alice/missing", "alice", None));
    assert_eq!(missing.0, 404);
    assert_eq!(
        normalize_error(call("GET", "/v1/repos/alice/Alpha", "alice", None)),
        missing
    );
    assert_eq!(
        normalize_error(call(
            "GET",
            "/v1/repos/alice/Alpha?actor=alice",
            "alice",
            None
        )),
        missing
    );
    assert_eq!(
        normalize_error(call("POST", "/v1/repos/alice/Alpha/archive", "alice", None)),
        missing
    );
    assert_eq!(
        normalize_error(call(
            "POST",
            "/v1/repos",
            "alice",
            Some(json!({"owner":"alice", "name":"Other"}))
        )),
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
    assert_eq!(
        normalize_error(call("GET", "/v1/repos/alice/Alpha", "bob", None)),
        missing
    );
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
    assert_eq!(fault["error"]["source"], "action_pipeline");
    assert!(
        fault["error"]["cause"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        fault["error"]["next_step"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(fault["error"]["observed_at_ms"].is_i64());
    assert_eq!(sends.load(Ordering::Relaxed), 3);
    assert_eq!(post(&server, "exhausted", &input), exhausted);
    assert_eq!(sends.load(Ordering::Relaxed), 3);
}

fn assert_enriched_fault(body: &Value, expected_status: u16, expected_code: &str, source: &str) {
    assert_eq!(body["schema"], SCHEMA);
    assert_eq!(body["ok"], false);
    let error = &body["error"];
    assert_eq!(error["status"], expected_status);
    assert_eq!(error["code"], expected_code);
    assert_eq!(error["source"], source);
    assert!(error["message"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(error["cause"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(error["next_step"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(error["observed_at_ms"].is_i64());
}

#[test]
fn store_errors_surface_schema_too_new_and_writer_locked_over_http() {
    use std::io::{Seek, SeekFrom};

    let db = Database::new();
    let server = db.bind();

    // WriterLocked: hold an open writer lock while POST /api/v1/reviews/drafts tries to write.
    let writer = SqliteStore::open(&db.0).unwrap();
    let draft = json!({
        "id": "draft-1", "provider": "github", "instance": "github.com", "account": "alice",
        "repository": "owner/repo", "change": "42", "revision": "abc", "body": "local note"
    })
    .to_string();
    let (status, _, body) = request(
        &server,
        &format!(
            "{}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{draft}",
            head(&server, "POST", "/api/v1/reviews/drafts"),
            draft.len(),
        ),
    );
    assert_eq!(status, 503, "{body}");
    let locked: Value = serde_json::from_str(&body).unwrap();
    assert_enriched_fault(&locked, 503, "writer_locked", "local_store");
    assert_eq!(locked["error"]["retryable"], true);
    assert!(
        locked["error"]["cause"]
            .as_str()
            .unwrap()
            .contains("only one writer")
    );
    drop(writer);

    // SchemaTooNew: bump SQLite header user_version (offset 60) to 99 and query GET /api/v1/actions.
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&db.0)
        .unwrap();
    file.seek(SeekFrom::Start(60)).unwrap();
    file.write_all(&99u32.to_be_bytes()).unwrap();
    file.sync_all().unwrap();
    drop(file);

    let (status, _, body) = request(
        &server,
        &format!("{}\r\n", head(&server, "GET", "/api/v1/actions")),
    );
    assert_eq!(status, 503, "{body}");
    let too_new: Value = serde_json::from_str(&body).unwrap();
    assert_enriched_fault(&too_new, 503, "schema_too_new", "local_store");
    assert_eq!(too_new["error"]["retryable"], false);
    let cause = too_new["error"]["cause"].as_str().unwrap();
    assert!(
        cause.contains("99"),
        "cause should name found version: {cause}"
    );
    assert!(
        cause.contains(&forge_store::CURRENT_SCHEMA_VERSION.to_string()),
        "cause should name supported version: {cause}"
    );
    assert!(
        too_new["error"]["next_step"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("upgrade supremal")
    );
}

#[test]
fn action_denials_outcomes_and_malformed_review_drafts_surface_diagnostics() {
    let db = Database::new();
    let sends = Arc::new(AtomicUsize::new(0));
    let server = Server::start(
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
    .unwrap();

    // Malformed POST /api/v1/reviews/drafts preserves parser error and review_draft source.
    let bad_draft = json!({"id": "draft-only"}).to_string();
    let (status, _, body) = request(
        &server,
        &format!(
            "{}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{bad_draft}",
            head(&server, "POST", "/api/v1/reviews/drafts"),
            bad_draft.len(),
        ),
    );
    assert_eq!(status, 400, "{body}");
    let draft_fault: Value = serde_json::from_str(&body).unwrap();
    assert_enriched_fault(&draft_fault, 400, "invalid_request", "review_draft");
    assert!(
        draft_fault["error"]["cause"]
            .as_str()
            .unwrap()
            .contains("invalid review record")
    );

    let post_action = |key: &str, body: &Value| {
        let body = body.to_string();
        request(
            &server,
            &format!(
                "{}Idempotency-Key: {key}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                head(&server, "POST", "/api/v1/actions"),
                body.len()
            ),
        )
    };

    // ActionDenial::Grant -> 403 action_refused with ActionRecord.updated_at_ms and grant next_step.
    let no_grant_input = json!({
        "kind": "add_label",
        "repository": "org/repo",
        "subject": "pull/42",
        "expected_revision": "head",
        "label": "ready"
    });
    let refused_resp = post_action("grant-denied", &no_grant_input);
    assert_eq!(refused_resp.0, 403, "{}", refused_resp.2);
    let refused: Value = serde_json::from_str(&refused_resp.2).unwrap();
    assert_enriched_fault(&refused, 403, "action_refused", "action_pipeline");
    assert_eq!(
        refused["error"]["cause"],
        forge_core::action::ActionDenial::Grant.reason()
    );
    assert!(
        refused["error"]["next_step"]
            .as_str()
            .unwrap()
            .contains("grant")
    );
    // Replay is byte-identical because observed_at_ms comes from ActionRecord.updated_at_ms.
    assert_eq!(post_action("grant-denied", &no_grant_input), refused_resp);

    // Issue a valid grant so we can test ActionDenial::Revision and Confirmed outcomes.
    let mut store = SqliteStore::open(&db.0).unwrap();
    forge_connect::action::ActionPipeline::new(&mut store, &Mock(Arc::clone(&sends)))
        .create_grant(
            &Grant {
                id: "grant-1".into(),
                actor: "bot".into(),
                repository: "org/repo".into(),
                max_class: ActionClass::A1,
                kinds: vec![ActionKind::AddLabel],
                expires_at_ms: i64::MAX,
                rate_limit_count: 10,
                rate_limit_window_ms: 60000,
                issued_by: "alice".into(),
                issued_by_role: ActorRole::Human,
            },
            claims::now_ms(),
        )
        .unwrap();
    drop(store);

    // ActionDenial::Revision -> 403 action_superseded with revision cause and refresh next_step.
    let stale_input = json!({
        "kind": "add_label",
        "repository": "org/repo",
        "subject": "pull/42",
        "expected_revision": "stale-sha",
        "label": "ready",
        "grant_id": "grant-1"
    });
    let superseded_resp = post_action("revision-stale", &stale_input);
    assert_eq!(superseded_resp.0, 403, "{}", superseded_resp.2);
    let superseded: Value = serde_json::from_str(&superseded_resp.2).unwrap();
    assert_enriched_fault(&superseded, 403, "action_superseded", "action_pipeline");
    assert_eq!(
        superseded["error"]["cause"],
        forge_core::action::ActionDenial::Revision.reason()
    );
    assert!(
        superseded["error"]["next_step"]
            .as_str()
            .unwrap()
            .contains("revision")
    );
    assert_eq!(post_action("revision-stale", &stale_input), superseded_resp);

    // Confirmed action -> 200 with outcome exposed in GET /api/v1/actions.
    let ok_input = json!({
        "kind": "add_label",
        "repository": "org/repo",
        "subject": "pull/42",
        "expected_revision": "head",
        "label": "ready",
        "grant_id": "grant-1"
    });
    let confirmed_resp = post_action("ok-action", &ok_input);
    assert_eq!(confirmed_resp.0, 200, "{}", confirmed_resp.2);

    // Verify GET /api/v1/actions exposes redacted outcome for confirmed, refused, and superseded actions.
    let listed = get(&server, "/api/v1/actions");
    let items = listed["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    let by_state = |state: &str| {
        items
            .iter()
            .find(|item| item["state"] == state)
            .unwrap_or_else(|| panic!("missing action in state {state}: {items:?}"))
    };
    assert_eq!(by_state("confirmed")["outcome"], "confirmed");
    assert_eq!(
        by_state("refused")["outcome"],
        forge_core::action::ActionDenial::Grant.reason()
    );
    assert_eq!(
        by_state("refused")["updated_at_ms"],
        refused["error"]["observed_at_ms"]
    );
    assert_eq!(
        by_state("superseded")["outcome"],
        forge_core::action::ActionDenial::Revision.reason()
    );
    assert_eq!(
        by_state("superseded")["updated_at_ms"],
        superseded["error"]["observed_at_ms"]
    );
}

#[test]
fn typed_error_mappers_cover_all_variants_and_redact_secrets() {
    use forge_connect::action::ActionError;
    use forge_core::action::{ActionDenial, GrantError};
    use forge_store::StoreError;
    use forge_store::roles::{Guarantee, StorageRole};

    let secret = concat!("ghp_", "faultTestCredential0123456789abcdef");

    // All 11 StoreError variants.
    let store_cases = [
        (
            StoreError::AutomationStopped,
            403,
            "automation_stopped",
            false,
        ),
        (StoreError::DispatchBusy, 503, "dispatch_busy", true),
        (
            StoreError::WriterLocked {
                path: PathBuf::from("/tmp/supremal.db.lock"),
            },
            503,
            "writer_locked",
            true,
        ),
        (
            StoreError::SchemaTooNew {
                found: 99,
                supported: 10,
            },
            503,
            "schema_too_new",
            false,
        ),
        (
            StoreError::DiskFull {
                message: format!("disk full near {secret}"),
            },
            503,
            "disk_full",
            false,
        ),
        (
            StoreError::Migration {
                version: 7,
                message: "bad column".into(),
            },
            503,
            "store_migration_failed",
            false,
        ),
        (
            StoreError::InvalidInput("bad field".into()),
            400,
            "invalid_request",
            false,
        ),
        (
            StoreError::Io(io::Error::other("disk offline")),
            503,
            "store_io_error",
            true,
        ),
        (
            StoreError::Backend {
                backend: "sqlite".into(),
                message: "corrupt page".into(),
            },
            503,
            "store_unavailable",
            true,
        ),
        (
            StoreError::MissingGuarantee {
                role: StorageRole::Records,
                backend: "memory".into(),
                guarantee: Guarantee::AtomicMultiRecordCommit,
            },
            503,
            "missing_storage_guarantee",
            false,
        ),
        (
            StoreError::UnknownBackend {
                role: StorageRole::Records,
                backend: "bogus".into(),
            },
            503,
            "unknown_storage_backend",
            false,
        ),
    ];
    for (err, status, code, retryable) in store_cases {
        let json = Fault::store(err).json();
        assert_enriched_fault(&json, status, code, "local_store");
        assert_eq!(json["error"]["retryable"], retryable);
        assert!(!json.to_string().contains(secret));
    }

    // All 4 ActionError variants (including both TransportError and GrantError sub-variants).
    let action_cases = [
        (
            ActionError::Store(StoreError::AutomationStopped),
            403,
            "automation_stopped",
            "local_store",
        ),
        (
            ActionError::Transport(TransportError::Offline(format!("dns fail {secret}"))),
            503,
            "action_transport_offline",
            "action_transport",
        ),
        (
            ActionError::Transport(TransportError::Failed(format!("http 500 {secret}"))),
            503,
            "action_unavailable",
            "action_transport",
        ),
        (
            ActionError::Grant(GrantError::HumanRequired),
            403,
            "grant_rejected",
            "action_pipeline",
        ),
        (
            ActionError::Grant(GrantError::InvalidGrant),
            403,
            "grant_rejected",
            "action_pipeline",
        ),
        (
            ActionError::Invalid("unknown stored action state"),
            400,
            "invalid_request",
            "action_pipeline",
        ),
    ];
    for (err, status, code, source) in action_cases {
        let json = actions::action_error(err).json();
        assert_enriched_fault(&json, status, code, source);
        assert!(!json.to_string().contains(secret));
    }

    // All 9 ActionDenial variants map to distinct non-empty next steps and round-trip from reason().
    let all_denials = [
        ActionDenial::AutomationStopped,
        ActionDenial::InvalidPreview,
        ActionDenial::Identity,
        ActionDenial::HumanApproval,
        ActionDenial::Grant,
        ActionDenial::RateLimit,
        ActionDenial::Permission,
        ActionDenial::Policy,
        ActionDenial::Revision,
    ];
    let mut next_steps = std::collections::BTreeSet::new();
    for denial in all_denials {
        assert_eq!(
            actions::denial_from_outcome(Some(denial.reason())),
            Some(denial)
        );
        let step = actions::denial_next_step(denial);
        assert!(!step.is_empty());
        assert!(
            next_steps.insert(step),
            "duplicate next_step for {denial:?}"
        );
    }

    // Redaction in action_json outcome and Unconfirmed result.
    let record = forge_store::ActionRecord {
        id: "act-1".into(),
        idempotency_key: "key-1".into(),
        action_class: "A1".into(),
        state: "unconfirmed".into(),
        actor: "bot".into(),
        account: "login".into(),
        grant_id: Some("grant-1".into()),
        payload: "{}".into(),
        outcome: Some(format!("failed with token {secret}")),
        created_at_ms: 1000,
        updated_at_ms: 2345,
    };
    let listed = actions::action_json(&record);
    assert!(!listed["outcome"].as_str().unwrap().contains(secret));
    let unconfirmed = actions::result(&record).unwrap_err().json();
    assert_enriched_fault(&unconfirmed, 503, "action_unconfirmed", "action_pipeline");
    assert_eq!(unconfirmed["error"]["retryable"], true);
    assert_eq!(unconfirmed["error"]["observed_at_ms"], 2345);
    assert!(!unconfirmed.to_string().contains(secret));
}
