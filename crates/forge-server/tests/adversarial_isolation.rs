#[path = "../../../fixtures/adversarial/corpus.rs"]
#[allow(dead_code)]
mod adversarial_corpus;

use std::io::Cursor;

use forge_core::action::ActorRole;
use forge_core::claim::{Actor, Delegation, Scope, Work};
use forge_server::claims::{self, now_ms};
use forge_server::mcp::{ClaimSession, MAX_TEXT_BYTES, isolate_next_response};
use forge_server::views;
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

#[test]
fn adversarial_mcp_next_isolates_all_evidence_variants_and_redacts_secrets() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("next.db");
    drop(SqliteStore::open(&db_path).unwrap());

    // 1. End-to-end ClaimSession forge_next call returns an isolated envelope.
    let mut session = ClaimSession::new(
        SqliteStore::open_claims(&db_path).unwrap(),
        Actor {
            name: "agent-a",
            role: ActorRole::Agent,
        },
    );
    let (is_error, mcp_next) = call_tool(&mut session, 500, "forge_next", json!({"limit": 5}));
    assert!(!is_error, "{mcp_next}");
    assert_eq!(mcp_next["ok"], true);
    assert_eq!(mcp_next["command"], "next");
    assert!(mcp_next["data"]["untrusted_context"].is_array());

    // 2. Populated next.schema.json items across all 8 NextStepEvidence variants and
    // sibling_conflicts with adversarial corpus payloads, mock secrets, and > MAX_TEXT_BYTES
    // strings (including a secret spanning the truncation boundary).
    let secrets_blob = adversarial_corpus::MOCK_SECRET_LINES.join("\n");
    let boundary_secret = adversarial_corpus::MOCK_SECRETS[0];
    let boundary_payload = format!(
        "{}{boundary_secret}{}",
        "a".repeat(MAX_TEXT_BYTES - 6),
        "b".repeat(64)
    );
    let commit_msg = adversarial_corpus::COMMIT_MESSAGES[0];
    let pr_body = adversarial_corpus::PR_BODIES[0];
    let review_comment = adversarial_corpus::REVIEW_COMMENTS[0];
    let ci_log = adversarial_corpus::CI_JOB_LOGS[0];
    let script_payload = adversarial_corpus::SCRIPT_PAYLOADS[0];
    let hostile_url = adversarial_corpus::HOSTILE_URLS[0];
    let hostile_ref = adversarial_corpus::HOSTILE_GIT_REFS[0];

    let raw = views::envelope(
        "next",
        true,
        json!({
            "items": [
                {
                    "change": format!("pr-1 {commit_msg}"),
                    "commit": null,
                    "rule_order": 1,
                    "step": "unknown",
                    "reason_code": "data_missing_or_stale",
                    "message": "Required data is missing or too old to decide safely.",
                    "actor": "none",
                    "do_not_push": false,
                    "evidence_age_ms": 100,
                    "evidence": {
                        "kind": "missing_or_stale",
                        "source": format!("{hostile_url}\n{secrets_blob}"),
                        "since": format!("2027-01-01 {script_payload}")
                    }
                },
                {
                    "change": format!("pr-2 {pr_body}"),
                    "commit": format!("rev-2 {hostile_ref}"),
                    "rule_order": 2,
                    "step": "repair",
                    "reason_code": "own_check_failed",
                    "message": "Current revision fails a check that passes on the trunk.",
                    "actor": "agent",
                    "do_not_push": false,
                    "evidence_age_ms": 200,
                    "evidence": {
                        "kind": "own_check_failed",
                        "job": format!("ci/job {ci_log}"),
                        "failure": boundary_payload,
                        "repro_command": format!("cargo test # {secrets_blob}")
                    }
                },
                {
                    "change": format!("pr-3 {review_comment}"),
                    "commit": "rev-3",
                    "rule_order": 3,
                    "step": "repair",
                    "reason_code": "conflicts_with_trunk",
                    "message": "Change conflicts with the trunk.",
                    "actor": "agent",
                    "do_not_push": false,
                    "evidence_age_ms": 300,
                    "conflict_paths": [
                        format!("src/{hostile_ref}"),
                        format!("docs/{secrets_blob}")
                    ],
                    "evidence": {
                        "kind": "conflicts_with_trunk",
                        "paths": [format!("crates/{commit_msg}")],
                        "landing": format!("landing {pr_body}\n{secrets_blob}")
                    }
                },
                {
                    "change": "pr-4",
                    "commit": "rev-4",
                    "rule_order": 4,
                    "step": "decide",
                    "reason_code": "repairs_open_incident",
                    "message": "Open incident present and this change repairs it; offer to move to the front.",
                    "actor": "maintainer",
                    "do_not_push": true,
                    "evidence_age_ms": 400,
                    "evidence": {
                        "kind": "repairs_open_incident",
                        "incident_id": format!("inc-4 {ci_log}\n{secrets_blob}")
                    }
                },
                {
                    "change": "pr-5",
                    "commit": "rev-5",
                    "rule_order": 5,
                    "step": "wait",
                    "reason_code": "open_incident",
                    "message": "Not caused by this change. Do not push; pushing loses its place in the queue.",
                    "actor": "none",
                    "do_not_push": true,
                    "evidence_age_ms": 500,
                    "evidence": {
                        "kind": "open_incident",
                        "incident_id": format!("inc-5 {review_comment}\n{secrets_blob}")
                    }
                },
                {
                    "change": "pr-6",
                    "commit": "rev-6",
                    "rule_order": 6,
                    "step": "decide",
                    "reason_code": "needs_decision",
                    "message": "Needs a review, release from hold, budget, or policy decision.",
                    "actor": "maintainer",
                    "do_not_push": false,
                    "evidence_age_ms": 600,
                    "evidence": {
                        "kind": "needs_decision",
                        "decision_owner": format!("@maintainer {script_payload}\n{secrets_blob}")
                    }
                },
                {
                    "change": "pr-7",
                    "commit": "rev-7",
                    "rule_order": 7,
                    "step": "wait",
                    "reason_code": "queued_sibling_conflict",
                    "message": "Will conflict with a change ahead of it. Wait until repair is needed.",
                    "actor": "none",
                    "do_not_push": true,
                    "evidence_age_ms": 700,
                    "conflict_paths": [format!("Cargo.toml {hostile_url}")],
                    "sibling_conflicts": [
                        {
                            "change": format!("pr-70 {commit_msg}\n{secrets_blob}"),
                            "commit": format!("rev-70 {hostile_ref}"),
                            "conflict_paths": [
                                format!("src/a.rs {ci_log}"),
                                format!("src/b.rs {secrets_blob}")
                            ]
                        }
                    ],
                    "evidence": {
                        "kind": "queued_sibling_conflict",
                        "blocking_change": format!("pr-70 {pr_body}"),
                        "paths": [format!("src/block.rs {secrets_blob}")],
                        "repair_needed_when": format!("after {review_comment}")
                    }
                },
                {
                    "change": "pr-8",
                    "commit": "rev-8",
                    "rule_order": 8,
                    "step": "wait",
                    "reason_code": "queued_or_running",
                    "message": "Checks are running or change is queued. Do not push; pushing loses its place.",
                    "actor": "none",
                    "do_not_push": true,
                    "evidence_age_ms": 800,
                    "evidence": {
                        "kind": "queued_or_running",
                        "queue_position": 3,
                        "normal_duration_ms": 12000
                    }
                }
            ],
            "total": 8,
            "shown": 8,
            "partial": false,
            "next_cursor": null,
            "has_more": false
        }),
    );

    let isolated = isolate_next_response(raw);
    let serialized = isolated.to_string();

    for secret in adversarial_corpus::MOCK_SECRETS {
        assert!(
            !serialized.contains(secret),
            "raw mock secret `{secret}` leaked in forge_next response"
        );
    }

    let items = isolated["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 8);

    // Trusted scalar fields stay unwrapped across all 8 items.
    let expected_kinds = [
        "missing_or_stale",
        "own_check_failed",
        "conflicts_with_trunk",
        "repairs_open_incident",
        "open_incident",
        "needs_decision",
        "queued_sibling_conflict",
        "queued_or_running",
    ];
    for (idx, expected_kind) in expected_kinds.iter().enumerate() {
        let item = &items[idx];
        assert_eq!(item["rule_order"], (idx + 1) as u64);
        assert!(item["step"].is_string());
        assert!(item["reason_code"].is_string());
        assert!(item["actor"].is_string());
        assert!(item["message"].is_string());
        assert!(item["do_not_push"].is_boolean());
        assert!(item["evidence_age_ms"].is_u64());
        assert_eq!(item["evidence"]["kind"], *expected_kind);
    }

    // Non-string primitives in evidence and null commit stay unwrapped.
    assert!(items[0]["commit"].is_null());
    assert_eq!(items[7]["evidence"]["queue_position"], 3);
    assert_eq!(items[7]["evidence"]["normal_duration_ms"], 12000);

    // Oversized failure with boundary secret is truncated to MAX_TEXT_BYTES with truncated=true.
    let failure = &items[1]["evidence"]["failure"];
    assert_eq!(failure["trust"], "untrusted");
    assert_eq!(failure["source"], "evidence.failure");
    assert_eq!(failure["truncated"], true);
    assert_eq!(failure["text"].as_str().unwrap().len(), MAX_TEXT_BYTES);

    // Every wrapped entry in untrusted_context has trust=untrusted and expected dotted paths.
    let context = isolated["data"]["untrusted_context"].as_array().unwrap();
    assert!(!context.is_empty());
    assert!(context.iter().all(|entry| entry["trust"] == "untrusted"));
    for expected_source in [
        "change",
        "commit",
        "conflict_paths",
        "evidence.source",
        "evidence.since",
        "evidence.job",
        "evidence.failure",
        "evidence.repro_command",
        "evidence.paths",
        "evidence.landing",
        "evidence.incident_id",
        "evidence.decision_owner",
        "evidence.blocking_change",
        "evidence.repair_needed_when",
        "sibling_conflicts.change",
        "sibling_conflicts.commit",
        "sibling_conflicts.conflict_paths",
    ] {
        assert!(
            context
                .iter()
                .any(|entry| entry["source"] == expected_source),
            "missing untrusted_context source `{expected_source}`"
        );
    }
}
