//! Read-only stdio MCP server backed by `forge-query` (Design §17, §20).
//!
//! Exposes `forge_trunk`, `forge_next`, `forge_why`, and `forge_packet` over
//! JSON-RPC 2.0 stdio, emitting `ordinality.forge.v1` JSON matching the `sup` CLI.
//! Write and claim tools are explicitly refused in Phase F1 offline mode.

use std::io::{BufRead, Write};

use forge_query::OfflineQueryEngine;
use forge_query::model::Envelope;
use forge_query::sanitize::{MAX_UNTRUSTED_BYTES, UntrustedText, truncate_utf8};
use serde_json::{Value, json};

pub const SCHEMA: &str = "ordinality.forge.v1";
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const MAX_TEXT_BYTES: usize = MAX_UNTRUSTED_BYTES;

/// Read-only MCP tools exposed in Phase F1.
pub const READ_ONLY_TOOLS: [&str; 4] = ["forge_trunk", "forge_next", "forge_why", "forge_packet"];

/// Bounded text wrapper for output cut to a maximum byte size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedText {
    pub text: String,
    pub truncated: bool,
}

/// Bound UTF-8 text to at most `max_bytes`, respecting character boundaries.
pub fn bound_text(input: &str, max_bytes: usize) -> BoundedText {
    let (text, truncated) = truncate_utf8(input, max_bytes);
    BoundedText { text, truncated }
}

/// Format untrusted external text as a separate JSON object so callers never
/// confuse repository, PR, branch, or log content with Supremal instructions.
pub fn untrusted_json(source: &str, raw_text: &str, max_bytes: usize) -> String {
    let wrapped = UntrustedText::new(source, raw_text, max_bytes);
    serde_json::to_string(&wrapped).unwrap_or_else(|_| "{}".to_owned())
}

/// Handle one JSON-RPC 2.0 request line against `engine`.
/// Returns `None` for notifications that expect no response.
pub fn handle_jsonrpc_line(engine: &OfflineQueryEngine, line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    let req: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(err) => {
            return Some(
                json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("parse error: {err}")
                    }
                })
                .to_string(),
            );
        }
    };

    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id = req.get("id").cloned();
    if method.starts_with("notifications/") || id.is_none() {
        return None;
    }
    let id = id.unwrap_or(Value::Null);

    let response = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "sup",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "forge_trunk",
                        "description": "Read-only offline query: report whether the trunk is working, broken, or unknown with data age.",
                        "inputSchema": { "type": "object", "properties": {} }
                    },
                    {
                        "name": "forge_next",
                        "description": "Read-only offline query: return the next step for open changes with data age.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "limit": { "type": "integer", "minimum": 1 }
                            }
                        }
                    },
                    {
                        "name": "forge_why",
                        "description": "Read-only offline query: explain why one change has not landed.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "change": { "type": "string" }
                            },
                            "required": ["change"]
                        }
                    },
                    {
                        "name": "forge_packet",
                        "description": "Read-only offline query: return a bounded repair packet with untrusted repository text isolated.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "change": { "type": "string" },
                                "log_excerpt": { "type": "string" }
                            },
                            "required": ["change"]
                        }
                    }
                ]
            }
        }),
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").unwrap_or(&Value::Null);
            match dispatch_tool(engine, name, args) {
                Ok(envelope_json) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": envelope_json }],
                        "isError": false
                    }
                }),
                Err(err_json) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": err_json }],
                        "isError": true
                    }
                }),
            }
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("method not found: {other}")
            }
        }),
    };

    Some(response.to_string())
}

/// Dispatch one read-only MCP tool call and return its `ordinality.forge.v1` JSON.
pub fn dispatch_tool(
    engine: &OfflineQueryEngine,
    name: &str,
    args: &Value,
) -> Result<String, String> {
    match name {
        "forge_trunk" => {
            let env = Envelope::ok("trunk", engine.query_trunk());
            serde_json::to_string(&env).map_err(|e| e.to_string())
        }
        "forge_next" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| *n > 0);
            let data = engine.query_next(limit);
            let ok = !data.partial;
            let env = if ok {
                Envelope::ok("next", data)
            } else {
                Envelope::err("next", data)
            };
            serde_json::to_string(&env).map_err(|e| e.to_string())
        }
        "forge_why" => {
            let change = args
                .get("change")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let env = Envelope::ok("why", engine.query_why(change));
            serde_json::to_string(&env).map_err(|e| e.to_string())
        }
        "forge_packet" => {
            let change = args
                .get("change")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let log_excerpt = args.get("log_excerpt").and_then(Value::as_str);
            let env = Envelope::ok("packet", engine.query_packet(change, log_excerpt));
            serde_json::to_string(&env).map_err(|e| e.to_string())
        }
        other => {
            let refusal = engine.refuse_offline_write(other);
            let env = Envelope::err("write", refusal);
            Err(serde_json::to_string(&env)
                .unwrap_or_else(|_| format!("unknown or disallowed tool: {other}")))
        }
    }
}

/// Run the stdio MCP JSON-RPC loop against `engine`.
pub fn serve_stdio<R: BufRead, W: Write>(
    engine: &OfflineQueryEngine,
    reader: R,
    mut writer: W,
) -> std::io::Result<()> {
    for line in reader.lines() {
        let line = line?;
        if let Some(resp) = handle_jsonrpc_line(engine, &line) {
            writeln!(writer, "{resp}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_query::QueryConfig;
    use forge_query::clock::FixedClock;
    use std::sync::Arc;

    fn empty_engine() -> OfflineQueryEngine {
        OfflineQueryEngine::new(
            QueryConfig::default(),
            Arc::new(FixedClock::new(1_700_000_000_000)),
        )
    }

    #[test]
    fn exposes_only_read_only_tools_and_refuses_writes() {
        let engine = empty_engine();
        let list =
            handle_jsonrpc_line(&engine, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
                .unwrap();
        for tool in READ_ONLY_TOOLS {
            assert!(list.contains(tool), "missing {tool}");
        }
        assert!(!list.contains("forge_claim"));
        assert!(!list.contains("forge_request"));

        let err = dispatch_tool(&engine, "forge_request", &json!({})).unwrap_err();
        assert!(err.contains("offline_write_refused"));
        assert!(err.contains(r#""queued":false"#));
    }

    #[test]
    fn isolates_untrusted_text_and_redacts_secrets_in_packet() {
        let engine = empty_engine();
        let prefixes = [
            "ghp_",
            "gho_",
            "ghs_",
            "ghu_",
            "ghr_",
            "github_pat_",
            "glpat-",
        ];
        for prefix in prefixes {
            let out = dispatch_tool(
                &engine,
                "forge_packet",
                &json!({
                    "change": "pr-1",
                    "log_excerpt": format!("start {prefix}mockCredential end")
                }),
            )
            .unwrap();
            assert!(out.contains(r#""mode":"read_only""#));
            assert!(out.contains(r#""trust":"untrusted""#));
            assert!(out.contains(r#""text":"start [REDACTED] end""#));
            assert!(!out.contains(prefix));
        }

        let bearer_out = dispatch_tool(
            &engine,
            "forge_packet",
            &json!({
                "change": "pr-1",
                "log_excerpt": "Authorization: BeArEr\tabc.X-Y+Z/=; end"
            }),
        )
        .unwrap();
        assert!(bearer_out.contains(r#""text":"Authorization: [REDACTED]; end""#));

        let padding = "a".repeat(MAX_TEXT_BYTES - 7);
        let token_body = "x".repeat(100);
        let boundary_out = dispatch_tool(
            &engine,
            "forge_packet",
            &json!({
                "change": "pr-1",
                "log_excerpt": format!("{padding}ghr_{token_body}!")
            }),
        )
        .unwrap();
        assert!(boundary_out.contains(r#""truncated":true"#));
        assert!(!boundary_out.contains("ghr_"));
    }

    #[test]
    fn bounds_large_text_and_sets_truncated_flag() {
        let big = "a".repeat(MAX_TEXT_BYTES + 200);
        let bounded = bound_text(&big, MAX_TEXT_BYTES);
        assert!(bounded.truncated);
        assert_eq!(bounded.text.len(), MAX_TEXT_BYTES);

        let wrapped = untrusted_json("job_log", &big, MAX_TEXT_BYTES);
        assert!(wrapped.contains(r#""truncated":true"#));
    }

    #[test]
    fn json_strings_decode_escapes_and_emit_valid_json() {
        let engine = empty_engine();
        let response = handle_jsonrpc_line(
            &engine,
            r#"{"jsonrpc":"2.0","id":"\u0041\uD83D\uDE00\b\f\u0000\/","method":"tools\u002flist"}"#,
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&response).unwrap();
        assert_eq!(parsed["id"], "A😀\u{0008}\u{000c}\u{0000}/");
        assert!(response.contains(r#""name":"forge_trunk""#));

        let escaped_req = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"forge_packet","arguments":{"change":"pr-1","log_excerpt":"\u0067hr_mockValue"}}}"#;
        let packet_resp = handle_jsonrpc_line(&engine, escaped_req).unwrap();
        assert!(packet_resp.contains("[REDACTED]"));
        assert!(!packet_resp.contains("ghr_mockValue"));
    }

    #[test]
    fn stdio_round_trip_emits_forge_v1_envelopes() {
        let engine = empty_engine();
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"forge_trunk","arguments":{}}}"#,
            "\n"
        );
        let mut out = Vec::new();
        serve_stdio(&engine, input.as_bytes(), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains(MCP_PROTOCOL_VERSION));
        assert!(lines[1].contains("ordinality.forge.v1"));
        assert!(lines[1].contains("trunk"));
        assert!(lines[1].contains("data_age"));
    }
}
