use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::action::ActionKind;
use forge_core::review::{
    AllowedNow, FourFacts, HostSays, ProofVerifies, ReviewAccount, ReviewInboxItem, ReviewItemKind,
    ReviewTarget, SupremalSaw,
};
use forge_server::api::Server;
use forge_server::mcp;
use forge_store::roles::RecordsStore;
use forge_store::{DerivedRecord, RecordKind, SqliteStore};
use serde_json::{Value, json};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_db(name: &str) -> std::path::PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "supremal-stacks-api-{name}-{}-{id}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

fn http_get(server: &Server, path: &str) -> (u16, Value) {
    let addr = server.local_addr();
    let mut stream = TcpStream::connect(addr).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        server.session_token()
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, serde_json::from_str(body).unwrap())
}

#[test]
fn stacks_endpoint_and_stack_grouped_reviews_return_bottom_to_top_order() {
    let db = temp_db("stacks-and-reviews");
    let mut store = SqliteStore::open(&db).unwrap();
    let stack_payload = json!({
        "id": "stack:pr-10",
        "root_id": "pr-10",
        "base_ref": "main",
        "members": ["pr-10", "pr-11"],
        "nodes": [
            { "id": "pr-10", "parent_id": null, "children": ["pr-11"], "depth": 0, "position": 0 },
            { "id": "pr-11", "parent_id": "pr-10", "children": [], "depth": 1, "position": 1 }
        ]
    });
    store
        .upsert_view(&DerivedRecord {
            kind: RecordKind::Stack,
            id: "stack:pr-10".into(),
            source_seq: 1,
            payload: stack_payload.to_string(),
        })
        .unwrap();

    let source = ReviewAccount {
        provider: "github".into(),
        instance: "github.com".into(),
        account: "alice".into(),
    };
    let mk_review = |change: &str, id: &str| ReviewInboxItem {
        id: id.into(),
        kind: ReviewItemKind::ReviewRequest,
        target: ReviewTarget {
            source: source.clone(),
            repository: "org/repo".into(),
            change: change.into(),
        },
        title: format!("Review {change}"),
        facts: FourFacts {
            host_says: HostSays {
                approval_state: Some("review_required".into()),
                approval_rules: None,
            },
            supremal_saw: SupremalSaw {
                revision: format!("sha-{change}"),
                trunk: None,
                rehearsal: None,
                observed_at_ms: 42,
            },
            proof_verifies: ProofVerifies::NotRequired,
            allowed_now: AllowedNow {
                actions: vec![ActionKind::Comment],
            },
        },
        approvals: vec![],
    };
    // Insert child review item before parent to verify bottom-to-top ordering in /api/v1/reviews.
    store
        .replace_review_items(
            &source,
            &[
                mk_review("pr-11", "rev-a-child"),
                mk_review("pr-10", "rev-z-parent"),
            ],
        )
        .unwrap();
    drop(store);

    let server = Server::bind((Ipv4Addr::LOCALHOST, 0).into(), &db).unwrap();
    let (status, stacks_body) = http_get(&server, "/api/v1/stacks");
    assert_eq!(status, 200);
    assert_eq!(stacks_body["command"], "stacks");
    let items = stacks_body["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], "stack:pr-10");
    assert_eq!(items[0]["members"], json!(["pr-10", "pr-11"]));

    let (status, reviews_body) = http_get(&server, "/api/v1/reviews");
    assert_eq!(status, 200);
    let review_items = reviews_body["data"]["items"].as_array().unwrap();
    assert_eq!(review_items.len(), 2);
    // Parent (position 0) must precede child (position 1) despite rev-z > rev-a.
    assert_eq!(review_items[0]["change"], "pr-10");
    assert_eq!(review_items[0]["stack"]["stack_id"], "stack:pr-10");
    assert_eq!(review_items[0]["stack"]["position"], 0);
    assert_eq!(review_items[1]["change"], "pr-11");
    assert_eq!(review_items[1]["stack"]["position"], 1);
    assert_eq!(review_items[1]["stack"]["parent_change"], "pr-10");

    server.shutdown().unwrap();
    let _ = std::fs::remove_file(&db);
}

#[test]
fn mcp_forge_stacks_reconstructs_stack_and_isolates_untrusted_text() {
    let request = json!({
        "params": {
            "arguments": {
                "proposals": [
                    { "id": "pr-2", "base_ref": "feat/base", "head_ref": "feat/child", "head_oid": "bbb", "parent_oids": ["aaa"] },
                    { "id": "pr-1", "base_ref": "main", "head_ref": "feat/base", "head_oid": "aaa", "parent_oids": ["000"] }
                ]
            }
        }
    });
    let raw = mcp::dispatch_tool("forge_stacks", &request.to_string()).unwrap();
    let parsed: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed["command"], "stacks");
    assert_eq!(parsed["ok"], true);
    let stacks = parsed["data"]["stacks"].as_array().unwrap();
    assert_eq!(stacks.len(), 1);
    let nodes = stacks[0]["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0]["id"]["trust"], "untrusted");
    assert_eq!(nodes[0]["id"]["text"], "pr-1");
    assert_eq!(nodes[1]["id"]["text"], "pr-2");
    assert_eq!(nodes[1]["evidence"], "branch_ref_and_local_parent");
}
