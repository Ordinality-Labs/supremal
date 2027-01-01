use std::io::Cursor;

use forge_core::action::ActorRole;
use forge_core::claim::Actor;
use forge_server::mcp::{ClaimSession, MAX_TEXT_BYTES, dispatch_tool, handle_jsonrpc_line};
use forge_server::why::WhyReplay;
use forge_store::SqliteStore;
use serde_json::{Value, json};
use tempfile::tempdir;

struct CanaryToken {
    kind: &'static str,
    value: String,
    marker: String,
}

fn build_canary_tokens() -> Vec<CanaryToken> {
    let ghp_body = ["Canary9Pat012345", "6789AbCdEfGhIjKlMnOp"].concat();
    let ghr_body = ["Canary9Ref012345", "6789AbCdEfGhIjKlMnOp"].concat();
    let fg_part_a = ["11CANARY0123", "456789abcd"].concat();
    let fg_part_b = [
        "0123456789ABCDEFGHIJ",
        "KLMNOPQRSTUVWXYZabcd",
        "efghijklmnopqrstuvw",
    ]
    .concat();
    let gl_body = ["Canary9Git", "Lab0123456"].concat();
    let bearer_body = [
        "canaryHeaderVal_",
        "9a8b7c6d",
        "5e4f3a2b",
        "1c0d9e8f",
        "7a6b5c4d",
    ]
    .concat();
    let jwt_sig = ["Q2FuYXJ5", "U2lnbmF0dXJlMDEyMzQ1Njc4OUFiQ2RFZkdI"].concat();

    vec![
        CanaryToken {
            kind: "github_pat",
            value: format!("{}{}{}", "gh", "p_", ghp_body),
            marker: ghp_body,
        },
        CanaryToken {
            kind: "github_refresh",
            value: format!("{}{}{}", "gh", "r_", ghr_body),
            marker: ghr_body,
        },
        CanaryToken {
            kind: "github_fine_grained_pat",
            value: format!("{}{}{}_{}", "github_", "pat_", fg_part_a, fg_part_b),
            marker: fg_part_b,
        },
        CanaryToken {
            kind: "gitlab_pat",
            value: format!("{}{}{}", "gl", "pat-", gl_body),
            marker: gl_body,
        },
        CanaryToken {
            kind: "bearer_header",
            value: format!("{}{} {}", "Bea", "rer", bearer_body),
            marker: bearer_body,
        },
        CanaryToken {
            kind: "forgejo_jwt",
            value: format!(
                "{}.{}.{}",
                ["eyJ", "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"].concat(),
                ["eyJ", "zdWIiOiJjYW5hcnkiLCJpc3MiOiJmb3JnZWpvIn0"].concat(),
                jwt_sig
            ),
            marker: jwt_sig,
        },
    ]
}

fn assert_no_canary(surface: &str, text: &str, tokens: &[CanaryToken]) {
    for token in tokens {
        assert!(
            !text.contains(&token.value) && !text.contains(&token.marker),
            "canary token `{}` leaked on surface `{surface}`",
            token.kind
        );
    }
}

#[test]
fn mcp_packet_redacts_all_canary_types_before_and_after_truncation() {
    let tokens = build_canary_tokens();

    for token in &tokens {
        // 1. Untruncated forge_packet across untrusted fields and repair package.
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "forge_packet",
                "arguments": {
                    "change": format!("pr-42-{}", token.value),
                    "revision": "rev-1",
                    "base": "base-1",
                    "failure_kind": "conflict",
                    "signature": format!("sig Authorization: {}", token.value),
                    "log_excerpt": format!("log line with {}", token.value),
                    "reproduction_command": "cargo test",
                    "paths": ["src/lib.rs"],
                    "checks": ["unit"],
                    "other_change": format!("pr-43-{}", token.value),
                    "ord_repair_package": {
                        "schema": "pqvcs/repair-package/v1",
                        "parts": [{"note": format!("repair note {}", token.value)}]
                    },
                    "repository_text": format!("repo text {}", token.value),
                    "pr_body": format!("pr body {}", token.value),
                    "branch_name": format!("branch-{}", token.value),
                    "change_text": format!("change text {}", token.value)
                }
            }
        })
        .to_string();

        let direct = dispatch_tool("forge_packet", &req).unwrap();
        assert_no_canary("forge_packet:untruncated", &direct, &tokens);
        assert!(
            direct.contains("[REDACTED]"),
            "expected [REDACTED] for {} in untruncated forge_packet",
            token.kind
        );
        let parsed: Value = serde_json::from_str(&direct).unwrap();
        let untrusted = parsed["data"]["untrusted_context"].as_array().unwrap();
        assert!(
            untrusted.iter().all(|f| f["truncated"] == false),
            "expected untruncated fields before boundary for {}",
            token.kind
        );

        let rpc = handle_jsonrpc_line(&req).unwrap();
        assert_no_canary("forge_packet:jsonrpc", &rpc, &tokens);
        assert!(rpc.contains(r#""isError":false"#));

        // 2. Truncated forge_packet with canary straddling the byte boundary.
        let pad_len = MAX_TEXT_BYTES.saturating_sub(6);
        let padding = "x".repeat(pad_len);
        let truncated_req = json!({
            "change": format!("{padding}{}", token.value),
            "log_excerpt": format!("{padding}{} trailing-text", token.value),
            "max_log_bytes": MAX_TEXT_BYTES
        })
        .to_string();

        let truncated = dispatch_tool("forge_packet", &truncated_req).unwrap();
        assert_no_canary("forge_packet:truncated", &truncated, &tokens);
        let parsed_trunc: Value = serde_json::from_str(&truncated).unwrap();
        let trunc_fields = parsed_trunc["data"]["untrusted_context"]
            .as_array()
            .unwrap();
        assert!(
            trunc_fields.iter().any(|f| f["truncated"] == true),
            "expected truncated:true for {} after boundary",
            token.kind
        );

        // 3. Tight max_log_bytes cutting right through the redacted placeholder.
        let tight_req = json!({
            "change": "pr-tight",
            "log_excerpt": format!("prefix {} suffix", token.value),
            "max_log_bytes": 12
        })
        .to_string();
        let tight = dispatch_tool("forge_packet", &tight_req).unwrap();
        assert_no_canary("forge_packet:tight_truncation", &tight, &tokens);
        assert!(tight.contains(r#""truncated":true"#));

        // 4. Reproduction command containing canary is rejected without echoing token.
        let cmd_req = json!({
            "change": "pr-cmd",
            "reproduction_command": format!("curl -H 'Authorization: {}' https://example.invalid", token.value)
        })
        .to_string();
        let err = dispatch_tool("forge_packet", &cmd_req).unwrap_err();
        assert_no_canary("forge_packet:reproduction_command_error", &err, &tokens);
        assert!(err.contains("sensitive_reproduction_data"));
    }
}

#[test]
fn mcp_why_redacts_all_canary_types_before_and_after_truncation() {
    let tokens = build_canary_tokens();

    for token in &tokens {
        // 1. Untruncated forge_why dispatch.
        let req = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "forge_why",
                "arguments": {
                    "change": format!("change-{}", token.value)
                }
            }
        })
        .to_string();

        let direct = dispatch_tool("forge_why", &req).unwrap();
        assert_no_canary("forge_why:untruncated", &direct, &tokens);
        assert!(
            direct.contains("[REDACTED]"),
            "expected [REDACTED] for {} in untruncated forge_why",
            token.kind
        );
        let parsed: Value = serde_json::from_str(&direct).unwrap();
        assert_eq!(parsed["data"]["untrusted_context"][0]["truncated"], false);

        let rpc = handle_jsonrpc_line(&req).unwrap();
        assert_no_canary("forge_why:jsonrpc", &rpc, &tokens);

        // 2. Truncated forge_why with canary straddling MAX_TEXT_BYTES.
        let padding = "y".repeat(MAX_TEXT_BYTES.saturating_sub(6));
        let trunc_req = json!({
            "params": {
                "arguments": {
                    "change": format!("{padding}{} tail", token.value)
                }
            }
        })
        .to_string();
        let truncated = dispatch_tool("forge_why", &trunc_req).unwrap();
        assert_no_canary("forge_why:truncated", &truncated, &tokens);
        let parsed_trunc: Value = serde_json::from_str(&truncated).unwrap();
        assert_eq!(
            parsed_trunc["data"]["untrusted_context"][0]["truncated"],
            true
        );
    }

    // 3. Stateful ClaimSession with WhyReplay containing canary tokens in replay events.
    let combined: String = tokens
        .iter()
        .map(|t| t.value.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let padding = "z".repeat(MAX_TEXT_BYTES.saturating_sub(8));
    let events = [
        json!({
            "kind": "pr_opened",
            "number": 77,
            "timestamp_ms": 1_000,
            "sequence": 0,
            "oid": format!("oid-{}", tokens[0].value),
            "url": format!("https://github.com/Ordinality-Labs/ordinality/pull/77?token={}", tokens[1].value)
        })
        .to_string(),
        json!({
            "kind": "check_completed",
            "number": 77,
            "timestamp_ms": 2_000,
            "sequence": 1,
            "name": format!("check ({combined})"),
            "detail": format!("{padding}{combined}"),
            "conclusion": "FAILURE"
        })
        .to_string(),
    ]
    .join("\n");

    let replay = WhyReplay::read(Cursor::new(events)).unwrap();
    let dir = tempdir().unwrap();
    let store = SqliteStore::open_claims(dir.path().join("claims.db")).unwrap();
    let actor = Actor {
        name: "reviewer",
        role: ActorRole::Human,
    };
    let mut session = ClaimSession::new(store, actor).with_why_replay(replay);

    let req = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "forge_why",
            "arguments": {
                "change": "77"
            }
        }
    })
    .to_string();
    let resp = session.handle_jsonrpc_line(&req).unwrap();
    assert_no_canary("forge_why:replay_session", &resp, &tokens);
    assert!(resp.contains("[REDACTED]"));
}
