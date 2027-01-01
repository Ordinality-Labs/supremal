//! Integration test exercising `api::Server::bind_with_action_transport` from outside `forge_server::api`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use forge_connect::TransportError;
use forge_connect::action::{ActionPipeline, ActionTransport, Dispatch};
use forge_core::action::{ActionClass, ActionKind, ActionPreview, ActorRole, Grant};
use forge_server::api::{ActionIdentity, Server};
use forge_server::claims;
use forge_store::SqliteStore;
use serde_json::{Value, json};
use tempfile::TempDir;

struct FakeActionTransport {
    dispatches: Arc<AtomicUsize>,
}

impl ActionTransport for FakeActionTransport {
    fn read_revision(&self, _repository: &str, _target: &str) -> Result<String, TransportError> {
        Ok("rev-abc123".into())
    }

    fn read_effect_applied(&self, _preview: &ActionPreview) -> Result<bool, TransportError> {
        Ok(self.dispatches.load(Ordering::SeqCst) > 0)
    }

    fn send(
        &self,
        _preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        let mut count = 0;
        dispatch.start(|| {
            count = self.dispatches.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(())
        })?;
        Ok(format!("fake-receipt-{count}"))
    }
}

fn send(
    server: &Server,
    method: &str,
    path: &str,
    extra_headers: &str,
    body: &str,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(server.local_addr()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\n{extra_headers}\r\n{body}",
        server.local_addr(),
        server.session_token(),
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (headers, body) = raw.split_once("\r\n\r\n").unwrap();
    let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(body).unwrap())
}

#[test]
fn external_caller_binds_server_with_injected_action_transport_end_to_end() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("actions.db");
    let dispatches = Arc::new(AtomicUsize::new(0));
    let transport = FakeActionTransport {
        dispatches: Arc::clone(&dispatches),
    };

    let server = Server::bind_with_action_transport(
        "127.0.0.1:0".parse().unwrap(),
        &db,
        ActionIdentity {
            actor: "ci-bot".into(),
            account: "forgejo:code.example:99".into(),
        },
        Box::new(transport),
    )
    .unwrap();

    // Seed an A1 grant for ci-bot on acme/widget.
    let mut store = SqliteStore::open(&db).unwrap();
    let grant_transport = FakeActionTransport {
        dispatches: Arc::clone(&dispatches),
    };
    ActionPipeline::new(&mut store, &grant_transport)
        .create_grant(
            &Grant {
                id: "grant-ext-1".into(),
                actor: "ci-bot".into(),
                repository: "acme/widget".into(),
                max_class: ActionClass::A1,
                kinds: vec![ActionKind::AddLabel],
                expires_at_ms: i64::MAX,
                rate_limit_count: 5,
                rate_limit_window_ms: 60_000,
                issued_by: "alice".into(),
                issued_by_role: ActorRole::Human,
            },
            claims::now_ms(),
        )
        .unwrap();
    drop(store);

    let payload = json!({
        "kind": "add_label",
        "repository": "acme/widget",
        "subject": "pull/17",
        "expected_revision": "rev-abc123",
        "label": "automerge",
        "grant_id": "grant-ext-1"
    })
    .to_string();
    let headers = format!(
        "Content-Type: application/json\r\nContent-Length: {}\r\nIdempotency-Key: idem-ext-1\r\n",
        payload.len()
    );

    // First submission dispatches and confirms through the injected transport.
    let (status, body) = send(&server, "POST", "/api/v1/actions", &headers, &payload);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["state"], "confirmed");
    assert_eq!(body["data"]["actor"], "ci-bot");
    assert_eq!(body["data"]["account"], "forgejo:code.example:99");
    assert_eq!(dispatches.load(Ordering::SeqCst), 1);

    // Replaying the exact same Idempotency-Key returns the confirmed record without re-dispatching.
    let (replay_status, replay_body) = send(&server, "POST", "/api/v1/actions", &headers, &payload);
    assert_eq!(replay_status, 200, "{replay_body}");
    assert_eq!(replay_body["data"]["id"], body["data"]["id"]);
    assert_eq!(dispatches.load(Ordering::SeqCst), 1);

    // Reusing the same Idempotency-Key with a different payload returns 409 Conflict.
    let conflicting = json!({
        "kind": "add_label",
        "repository": "acme/widget",
        "subject": "pull/17",
        "expected_revision": "rev-abc123",
        "label": "different-label",
        "grant_id": "grant-ext-1"
    })
    .to_string();
    let conflict_headers = format!(
        "Content-Type: application/json\r\nContent-Length: {}\r\nIdempotency-Key: idem-ext-1\r\n",
        conflicting.len()
    );
    let (conflict_status, conflict_body) = send(
        &server,
        "POST",
        "/api/v1/actions",
        &conflict_headers,
        &conflicting,
    );
    assert_eq!(conflict_status, 409, "{conflict_body}");
    assert_eq!(conflict_body["error"]["code"], "idempotency_conflict");

    // GET /api/v1/actions lists the recorded action.
    let (list_status, list_body) = send(&server, "GET", "/api/v1/actions", "", "");
    assert_eq!(list_status, 200, "{list_body}");
    assert_eq!(list_body["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(list_body["data"]["items"][0]["id"], body["data"]["id"]);

    server.shutdown().unwrap();
}
