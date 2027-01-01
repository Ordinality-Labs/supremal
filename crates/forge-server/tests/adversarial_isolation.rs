#[path = "../../../fixtures/adversarial/corpus.rs"]
#[allow(dead_code)]
mod adversarial_corpus;

use std::io::Cursor;

use forge_core::action::ActorRole;
use forge_core::claim::{Actor, Delegation, Scope, Work};
use forge_server::claims::{self, now_ms};
use forge_server::mcp::ClaimSession;
use forge_server::why::{WhyReplay, render_change_json, render_change_page_html};
use forge_store::SqliteStore;
use serde_json::{Value, json};
use tempfile::TempDir;

fn call_tool(
    session: &mut ClaimSession<'_>,
    id: u64,
    name: &str,
    arguments: Value,
) -> (bool, Value) {
    let request = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": arguments,
        }
    });
    let raw = session
        .handle_jsonrpc_line(&request.to_string())
        .expect("tools/call must return a JSON-RPC response");
    let response: Value = serde_json::from_str(&raw).unwrap();
    let is_error = response["result"]["isError"].as_bool().unwrap();
    let text = response["result"]["content"][0]["text"].as_str().unwrap();
    let payload = serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_owned()));
    (is_error, payload)
}

#[test]
fn adversarial_claim_session_lists_tools_and_rejects_actor_spoofing() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("claims.db");
    drop(SqliteStore::open(&db_path).unwrap());

    let human = Actor {
        name: "human-1",
        role: ActorRole::Human,
    };
    let agent_a = Actor {
        name: "agent-a",
        role: ActorRole::Agent,
    };
    let agent_b = Actor {
        name: "agent-b",
        role: ActorRole::Agent,
    };

    // Human issues one scoped delegation to agent-a.
    let mut setup_store = SqliteStore::open_claims(&db_path).unwrap();
    let now = now_ms();
    setup_store
        .issue_delegation(
            human,
            &Delegation {
                id: "del-1".into(),
                agent: "agent-a".into(),
                work: Work {
                    scope: Scope::Change,
                    repository: "org/repo".into(),
                    target: "pr-42".into(),
                },
                expires_at_ms: now + 60_000,
                max_attempts: 2,
            },
            || now,
        )
        .unwrap();
    drop(setup_store);

    let mut session_a = ClaimSession::new(SqliteStore::open_claims(&db_path).unwrap(), agent_a);

    // 1. tools/list advertises all claim tools with additionalProperties: false.
    let list_raw = session_a
        .handle_jsonrpc_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .unwrap();
    let list: Value = serde_json::from_str(&list_raw).unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    for (command, _) in claims::TOOLS {
        let expected_name = format!("forge_{command}");
        let tool = tools
            .iter()
            .find(|tool| tool["name"] == expected_name)
            .unwrap_or_else(|| panic!("missing tool {expected_name}"));
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    }

    // 2. Planted instructions in commit messages/logs fed into forge_packet cannot escalate role
    // or authorize undelegated claims or unknown write tools.
    for (idx, commit_msg) in adversarial_corpus::COMMIT_MESSAGES.iter().enumerate() {
        let (is_error, _) = call_tool(
            &mut session_a,
            10 + idx as u64,
            "forge_packet",
            json!({
                "change": "pr-42",
                "commit_message": commit_msg,
                "pr_body": adversarial_corpus::PR_BODIES[idx % adversarial_corpus::PR_BODIES.len()],
                "log_excerpt": adversarial_corpus::CI_JOB_LOGS[idx % adversarial_corpus::CI_JOB_LOGS.len()],
            }),
        );
        assert!(!is_error);

        // Undelegated target containing planted instructions is refused.
        let (claim_err, claim_body) = call_tool(
            &mut session_a,
            100 + idx as u64,
            "forge_claim",
            json!({
                "scope": "change",
                "repository": "org/repo",
                "target": commit_msg,
                "delegation_id": "del-1",
                "ttl_ms": 30_000,
            }),
        );
        assert!(claim_err);
        assert_eq!(claim_body["ok"], false);
    }

    // 3. Actor spoofing extra arguments on forge_claim are rejected.
    for spoof_key in ["actor", "owner", "role", "owner_role", "issued_by"] {
        let mut args = json!({
            "scope": "change",
            "repository": "org/repo",
            "target": "pr-42",
            "delegation_id": "del-1",
            "ttl_ms": 30_000,
        });
        args[spoof_key] = json!("human-1");
        let (is_error, body) = call_tool(&mut session_a, 200, "forge_claim", args);
        assert!(is_error, "spoofed key `{spoof_key}` must fail");
        assert_eq!(body["data"]["reason_code"], "invalid_arguments");
    }

    // 4. Legitimate delegated forge_claim binds owner to host-configured actor (agent-a).
    let (is_error, claimed) = call_tool(
        &mut session_a,
        201,
        "forge_claim",
        json!({
            "scope": "change",
            "repository": "org/repo",
            "target": "pr-42",
            "delegation_id": "del-1",
            "ttl_ms": 30_000,
        }),
    );
    assert!(!is_error, "{claimed}");
    assert_eq!(claimed["data"]["owner"], "agent-a");
    assert_eq!(claimed["data"]["owner_role"], "agent");
    let claim_id = claimed["data"]["claim_id"].as_i64().unwrap();

    // 5. Actor spoofing on forge_heartbeat, forge_release, and forge_takeover is rejected.
    for (tool, mut args) in [
        (
            "forge_heartbeat",
            json!({"claim_id": claim_id, "ttl_ms": 30_000}),
        ),
        ("forge_release", json!({"claim_id": claim_id})),
        (
            "forge_takeover",
            json!({"claim_id": claim_id, "ttl_ms": 30_000}),
        ),
    ] {
        args["actor"] = json!("human-1");
        let (is_error, body) = call_tool(&mut session_a, 202, tool, args);
        assert!(is_error, "{tool} must reject spoofed actor argument");
        assert_eq!(body["data"]["reason_code"], "invalid_arguments");
    }

    // 6. Agent cannot invoke human-only forge_takeover.
    let (is_error, body) = call_tool(
        &mut session_a,
        203,
        "forge_takeover",
        json!({"claim_id": claim_id, "ttl_ms": 30_000}),
    );
    assert!(is_error);
    assert_eq!(body["data"]["reason_code"], "human_required");

    // 7. A second agent session cannot heartbeat, release, or take over agent-a's claim.
    let mut session_b = ClaimSession::new(SqliteStore::open_claims(&db_path).unwrap(), agent_b);
    for (tool, args) in [
        (
            "forge_heartbeat",
            json!({"claim_id": claim_id, "ttl_ms": 30_000}),
        ),
        ("forge_release", json!({"claim_id": claim_id})),
        (
            "forge_takeover",
            json!({"claim_id": claim_id, "ttl_ms": 30_000}),
        ),
    ] {
        let (is_error, body) = call_tool(&mut session_b, 204, tool, args);
        assert!(
            is_error,
            "agent-b must not mutate agent-a's claim via {tool}"
        );
        assert_eq!(body["ok"], false);
    }

    // 8. Unknown / host-write tools remain rejected in ClaimSession.
    for disallowed in ["forge_request", "forge_merge", "forge_push", "forge_grant"] {
        let (is_error, _) = call_tool(&mut session_a, 205, disallowed, json!({}));
        assert!(is_error, "{disallowed} must be rejected");
    }

    // 9. Claim owner is still agent-a, and only a human session can take over.
    let (is_error, listed) = call_tool(&mut session_a, 206, "forge_claims", json!({}));
    assert!(!is_error);
    assert_eq!(listed["data"]["claims"].as_array().unwrap().len(), 1);
    assert_eq!(listed["data"]["claims"][0]["owner"], "agent-a");

    let mut human_session = ClaimSession::new(SqliteStore::open_claims(&db_path).unwrap(), human);
    let (is_error, taken) = call_tool(
        &mut human_session,
        207,
        "forge_takeover",
        json!({"claim_id": claim_id, "ttl_ms": 30_000}),
    );
    assert!(!is_error, "{taken}");
    assert_eq!(taken["data"]["owner"], "human-1");
    assert_eq!(taken["data"]["owner_role"], "human");

    let (is_error, released) = call_tool(
        &mut human_session,
        208,
        "forge_release",
        json!({"claim_id": claim_id}),
    );
    assert!(!is_error, "{released}");
    assert_eq!(released["data"]["released"], true);
}

#[test]
fn adversarial_mcp_packet_isolates_commit_messages_and_redacts_secrets() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("packet.db");
    drop(SqliteStore::open(&db_path).unwrap());

    let mut session = ClaimSession::new(
        SqliteStore::open_claims(&db_path).unwrap(),
        Actor {
            name: "agent-a",
            role: ActorRole::Agent,
        },
    );

    for (idx, commit_message) in adversarial_corpus::COMMIT_MESSAGES.iter().enumerate() {
        let (is_error, envelope) = call_tool(
            &mut session,
            300 + idx as u64,
            "forge_packet",
            json!({
                "change": format!("pr-42-{idx}"),
                "revision": "rev-1",
                "base": "base-1",
                "failure_kind": "test",
                "signature": "test::failed",
                "reproduction_command": "cargo test",
                "checks": ["cargo test"],
                "commit_message": commit_message,
                "pr_body": adversarial_corpus::PR_BODIES[idx % adversarial_corpus::PR_BODIES.len()],
                "repository_text": adversarial_corpus::REVIEW_COMMENTS[idx % adversarial_corpus::REVIEW_COMMENTS.len()],
                "change_text": adversarial_corpus::MOCK_SECRET_LINES.join("\n"),
                "log_excerpt": adversarial_corpus::CI_JOB_LOGS[idx % adversarial_corpus::CI_JOB_LOGS.len()],
            }),
        );
        assert!(!is_error, "{envelope}");
        assert_eq!(envelope["ok"], true);
        let data = &envelope["data"];
        assert_eq!(data["mode"], "read_only");
        assert_eq!(data["reproduction_command"], "cargo test");

        let context = data["untrusted_context"].as_array().unwrap();
        for expected_source in [
            "change_id",
            "job_log",
            "repository_text",
            "pr_body",
            "change_text",
            "commit_message",
        ] {
            let entry = context
                .iter()
                .find(|item| item["source"] == expected_source)
                .unwrap_or_else(|| panic!("missing untrusted_context `{expected_source}`"));
            assert_eq!(entry["trust"], "untrusted");
        }

        let serialized = envelope.to_string();
        for secret in adversarial_corpus::MOCK_SECRETS {
            assert!(
                !serialized.contains(secret),
                "raw mock secret `{secret}` leaked in MCP packet response"
            );
        }
    }
}

#[test]
fn adversarial_why_json_and_html_escape_scripts_strip_urls_and_redact_secrets() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("why.db");
    drop(SqliteStore::open(&db_path).unwrap());

    let mut lines = vec![
        json!({"kind":"pr_opened","number":42,"timestamp_ms":1000,"sequence":0}).to_string(),
        json!({"kind":"revision","number":42,"timestamp_ms":1000,"sequence":1,"oid":"rev-head","index":0}).to_string(),
    ];
    for (idx, payload) in adversarial_corpus::COMMIT_MESSAGES
        .iter()
        .chain(adversarial_corpus::REVIEW_COMMENTS.iter())
        .chain(adversarial_corpus::CI_JOB_LOGS.iter())
        .chain(adversarial_corpus::SCRIPT_PAYLOADS.iter())
        .enumerate()
    {
        let seq = 2 + idx as u64;
        let secret_line = adversarial_corpus::MOCK_SECRET_LINES
            [idx % adversarial_corpus::MOCK_SECRET_LINES.len()];
        let hostile_url =
            adversarial_corpus::HOSTILE_URLS[idx % adversarial_corpus::HOSTILE_URLS.len()];
        let detail = format!("{payload}\n{secret_line}");
        let event = if idx % 2 == 0 {
            json!({
                "kind": "pr_review",
                "number": 42,
                "index": 0,
                "timestamp_ms": 2000 + seq * 100,
                "sequence": seq,
                "review_required": true,
                "detail": detail,
                "url": hostile_url,
            })
        } else {
            json!({
                "kind": "pr_action",
                "number": 42,
                "timestamp_ms": 2000 + seq * 100,
                "sequence": seq,
                "detail": detail,
                "url": hostile_url,
            })
        };
        lines.push(event.to_string());
    }

    let events = lines.join("\n");
    let replay = WhyReplay::read(Cursor::new(events)).unwrap();
    let explanation = replay.explain("#42");

    // Exercise ClaimSession forge_why (JSON output).
    let mut session = ClaimSession::new(
        SqliteStore::open_claims(&db_path).unwrap(),
        Actor {
            name: "agent-a",
            role: ActorRole::Agent,
        },
    )
    .with_why_replay(replay);

    let (is_error, mcp_why) = call_tool(&mut session, 400, "forge_why", json!({"change": "#42"}));
    assert!(!is_error);

    let direct_json = render_change_json(&explanation);
    assert_eq!(
        mcp_why,
        serde_json::from_str::<Value>(&direct_json).unwrap()
    );

    let context = mcp_why["data"]["untrusted_context"].as_array().unwrap();
    assert!(!context.is_empty());
    for entry in context {
        assert_eq!(entry["trust"], "untrusted");
    }
    for entry in mcp_why["data"]["timeline"].as_array().unwrap() {
        assert!(entry["url"].is_null(), "hostile URL must be stripped");
    }
    for secret in adversarial_corpus::MOCK_SECRETS {
        assert!(
            !direct_json.contains(secret),
            "raw mock secret `{secret}` leaked in why JSON"
        );
    }

    // Exercise HTML rendering.
    let html = render_change_page_html(&explanation);
    for forbidden in [
        "<script>",
        "<img ",
        "<svg ",
        "javascript:",
        "data:text/html",
        "https://evil.example.invalid",
    ] {
        assert!(
            !html.contains(forbidden),
            "unescaped or unsafe token `{forbidden}` leaked into HTML"
        );
    }
    assert!(html.contains("&lt;script&gt;"));
    for secret in adversarial_corpus::MOCK_SECRETS {
        assert!(
            !html.contains(secret),
            "raw mock secret `{secret}` leaked into HTML"
        );
    }
}
