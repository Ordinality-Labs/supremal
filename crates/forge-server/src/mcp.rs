//! Read-only stdio MCP server backed by `forge-query` (Design §17, §20).
//!
//! Exposes `forge_trunk`, `forge_next`, `forge_why`, `forge_packet`, and
//! `forge_rehearse` over JSON-RPC 2.0 stdio, emitting `ordinality.forge.v1`
//! JSON matching the `sup` CLI.
//! Every piece of repository, PR, branch, or log text is explicitly tagged as
//! untrusted and kept separate from Supremal's own answer.
//! Write and claim tools are explicitly refused in Phase F1 offline mode unless
//! an explicit host-bound `ClaimSession` is started.

use std::fmt::Write as _;
use std::io::{BufRead, Write};
use std::sync::Arc;

use forge_core::claim::Actor;
use forge_core::packet::redact_secrets;
use forge_core::rehearsal::{
    ConflictEdge, ConflictGraph, DEFAULT_HEAD_LIMIT, DEFAULT_SMALL_CHANGE_THRESHOLD,
    DEFAULT_TIMEOUT_SECS, DerivedFileRuleEntry, RehearsalChange, RehearsalConfig, RehearsalStatus,
    UnrehearsedReason, advise_rehearsal,
};
use forge_query::clock::FixedClock;
use forge_query::model::Envelope;
use forge_query::sanitize::{MAX_UNTRUSTED_BYTES, UntrustedText, truncate_utf8};
use forge_query::{OfflineQueryEngine, QueryConfig};
use forge_store::claim::ClaimStore;
use serde_json::{Value, json};

use crate::claims;
use crate::packet::{MCP_INPUT_SCHEMA, mcp_packet_json};
use crate::why::{WhyReplay, render_change_json};
pub const SCHEMA: &str = "ordinality.forge.v1";
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const MAX_TEXT_BYTES: usize = MAX_UNTRUSTED_BYTES;

/// Read-only MCP tool names exposed in F1/F2.
pub const READ_ONLY_TOOLS: [&str; 5] = [
    "forge_trunk",
    "forge_next",
    "forge_why",
    "forge_packet",
    "forge_rehearse",
];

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

    let packet_schema: Value = serde_json::from_str(MCP_INPUT_SCHEMA).unwrap_or_else(|_| {
        json!({
            "type": "object",
            "properties": {
                "change": { "type": "string" },
                "log_excerpt": { "type": "string" }
            },
            "required": ["change"]
        })
    });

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
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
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
                        "description": "Read-only offline query: return exact repair work or a bounded repair packet with untrusted repository text isolated.",
                        "inputSchema": packet_schema
                    },
                    {
                        "name": "forge_rehearse",
                        "description": "Read-only A0: advise deterministic conflict-graph landing order, derived-file rules, and combining suggestions with untrusted IDs and paths isolated.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "changes": { "type": "array" },
                                "conflicts": { "type": "array" },
                                "derived_files": { "type": "array" },
                                "small_change_threshold": { "type": "integer" }
                            }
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
    dispatch_with_replay(engine, name, args, None)
}

fn dispatch_with_replay(
    engine: &OfflineQueryEngine,
    name: &str,
    args: &Value,
    replay: Option<&WhyReplay>,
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
                .get("params")
                .and_then(|params| params.get("arguments"))
                .and_then(|arguments| arguments.get("change"))
                .or_else(|| args.get("change"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            if let Some(replay) = replay {
                let explanation = replay.explain(change);
                return Ok(render_change_json(&explanation));
            }
            let env = Envelope::ok("why", engine.query_why(change));
            serde_json::to_string(&env).map_err(|e| e.to_string())
        }
        "forge_packet" => {
            if uses_exact_packet_fields(args) {
                let raw = args.to_string();
                let data = mcp_packet_json(&raw).map_err(|error| error.data_json())?;
                return Ok(format!(
                    r#"{{"schema":"{SCHEMA}","command":"packet","ok":true,"data":{data}}}"#
                ));
            }
            let change = args
                .get("change")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let log_excerpt = args.get("log_excerpt").and_then(Value::as_str);
            let env = Envelope::ok("packet", engine.query_packet(change, log_excerpt));
            serde_json::to_string(&env).map_err(|e| e.to_string())
        }
        "forge_rehearse" => dispatch_rehearse(args),
        other => {
            let refusal = engine.refuse_offline_write(other);
            let env = Envelope::err("write", refusal);
            Err(serde_json::to_string(&env)
                .unwrap_or_else(|_| format!("unknown or disallowed tool: {other}")))
        }
    }
}

fn uses_exact_packet_fields(args: &Value) -> bool {
    const STRUCTURED_KEYS: &[&str] = &[
        "incident",
        "failure_kind",
        "revision",
        "requested_revision",
        "current_revision",
        "replaced_by",
        "base",
        "signature",
        "reproduction_command",
        "paths",
        "checks",
        "other_change",
        "conflict_paths",
        "ord_repair_package",
        "max_log_bytes",
        "limits",
        "repository_text",
        "pr_body",
        "branch_name",
        "change_text",
    ];
    let target = args
        .get("params")
        .and_then(|params| params.get("arguments"))
        .unwrap_or(args);
    let Some(obj) = target.as_object() else {
        return false;
    };
    STRUCTURED_KEYS.iter().any(|key| obj.contains_key(*key))
}

/// Run the stdio MCP JSON-RPC loop against `engine`.
pub fn serve_stdio<R: BufRead, W: Write>(
    engine: &OfflineQueryEngine,
    reader: R,
    writer: W,
) -> std::io::Result<()> {
    serve_lines(reader, writer, |line| handle_jsonrpc_line(engine, line))
}

/// Stateful MCP session. The host binds the actor before accepting requests;
/// neither actor identity nor role can be supplied by tool arguments.
pub struct ClaimSession<'a> {
    store: ClaimStore,
    actor: Actor<'a>,
    engine: OfflineQueryEngine,
    why_replay: Option<WhyReplay>,
}

impl<'a> ClaimSession<'a> {
    pub fn new(store: ClaimStore, actor: Actor<'a>) -> Self {
        Self {
            store,
            actor,
            engine: OfflineQueryEngine::new(QueryConfig::default(), Arc::new(FixedClock::new(0))),
            why_replay: None,
        }
    }

    pub fn with_why_replay(mut self, replay: WhyReplay) -> Self {
        self.why_replay = Some(replay);
        self
    }

    pub fn handle_jsonrpc_line(&mut self, line: &str) -> Option<String> {
        let Ok(request) = serde_json::from_str::<Value>(line) else {
            return (!line.trim().is_empty()).then(|| {
                json!({
                    "jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}
                })
                .to_string()
            });
        };
        let id = request.get("id");
        match request.get("method").and_then(Value::as_str) {
            Some("tools/list") => {
                id?;
                let legacy = handle_jsonrpc_line(&self.engine, line)?;
                let mut response: Value = serde_json::from_str(&legacy).ok()?;
                response["id"] = id?.clone();
                let tools = response["result"]["tools"].as_array_mut()?;
                tools.extend(claims::TOOLS.iter().map(|(command, description)| {
                    let properties = claims::arguments(command);
                    let types: serde_json::Map<_, _> = properties
                        .iter()
                        .map(|(key, ty)| ((*key).to_owned(), json!({"type":ty})))
                        .collect();
                    json!({
                        "name":format!("forge_{command}"), "description":description,
                        "inputSchema":{
                            "type":"object","properties":types,"additionalProperties":false,
                            "required":properties.iter().map(|(key, _)| *key).collect::<Vec<_>>()
                        }
                    })
                }));
                Some(response.to_string())
            }
            Some("tools/call") => {
                let id = id?;
                let params = &request["params"];
                let name = params["name"].as_str().unwrap_or_default();
                let empty = json!({});
                let args = params.get("arguments").unwrap_or(&empty);
                let result = if let Some((command, _)) = claims::TOOLS
                    .iter()
                    .find(|(command, _)| name.strip_prefix("forge_") == Some(*command))
                {
                    let result = claims::dispatch(
                        &mut self.store,
                        self.actor,
                        command,
                        args,
                        claims::now_ms,
                    );
                    let (ok, data) = match result {
                        Ok(data) => (true, data),
                        Err(error) => (false, error.data()),
                    };
                    let envelope = json!({"schema":SCHEMA,"command":command,"ok":ok,"data":data});
                    (envelope.to_string(), !ok)
                } else {
                    match dispatch_with_replay(&self.engine, name, args, self.why_replay.as_ref()) {
                        Ok(data) => (data, false),
                        Err(error) => (error, true),
                    }
                };
                Some(
                    json!({
                        "jsonrpc":"2.0","id":id,
                        "result":{"content":[{"type":"text","text":result.0}],"isError":result.1}
                    })
                    .to_string(),
                )
            }
            _ => {
                id?;
                let legacy = handle_jsonrpc_line(&self.engine, line)?;
                let mut response: Value = serde_json::from_str(&legacy).ok()?;
                response["id"] = id?.clone();
                Some(response.to_string())
            }
        }
    }

    pub fn serve_stdio<R: BufRead, W: Write>(
        &mut self,
        reader: R,
        writer: W,
    ) -> std::io::Result<()> {
        serve_lines(reader, writer, |line| self.handle_jsonrpc_line(line))
    }
}

fn serve_lines<R: BufRead, W: Write>(
    reader: R,
    mut writer: W,
    mut handle: impl FnMut(&str) -> Option<String>,
) -> std::io::Result<()> {
    match forge_store::queue_pause_warnings() {
        Ok(warnings) => {
            for warning in warnings {
                eprintln!("WARNING: {warning}. Run sup doctor.");
            }
        }
        Err(_) => eprintln!("WARNING: could not read queue pause state. Run sup doctor."),
    }
    for line in reader.lines() {
        let line = line?;
        if let Some(resp) = handle(&line) {
            writeln!(writer, "{resp}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

fn untrusted_value(source: &str, raw_text: &str) -> Value {
    let redacted = redact_secrets(raw_text);
    let wrapped = untrusted_json(source, &redacted, MAX_TEXT_BYTES);
    serde_json::from_str(&wrapped).expect("untrusted_json always produces valid JSON")
}

fn dispatch_rehearse(parsed: &Value) -> Result<String, String> {
    let args = parsed
        .get("params")
        .and_then(|p| p.get("arguments"))
        .unwrap_or(parsed);

    let mut changes = Vec::new();
    if let Some(arr) = args.get("changes").and_then(Value::as_array) {
        for row in arr {
            let id = row
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| "change missing string id".to_owned())?
                .to_owned();
            let agent = row.get("agent").and_then(Value::as_str).map(str::to_owned);
            let diff_size = row
                .get("diff_size")
                .or_else(|| row.get("changed_lines"))
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0);
            let status = match row
                .get("rehearsal")
                .and_then(|r| r.get("state"))
                .and_then(Value::as_str)
            {
                None | Some("rehearsed") => RehearsalStatus::Rehearsed,
                Some("unrehearsed" | "not_rehearsed") => {
                    let rehearsal = &row["rehearsal"];
                    let reason = match rehearsal.get("kind").and_then(Value::as_str) {
                        Some("trunk_conflict") => {
                            let paths = rehearsal
                                .get("paths")
                                .and_then(Value::as_array)
                                .map(|items| {
                                    items
                                        .iter()
                                        .filter_map(Value::as_str)
                                        .map(str::to_owned)
                                        .collect()
                                })
                                .unwrap_or_default();
                            UnrehearsedReason::TrunkConflict { paths }
                        }
                        Some("head_limit_reached") => {
                            let limit = rehearsal
                                .get("limit")
                                .and_then(Value::as_u64)
                                .and_then(|n| usize::try_from(n).ok())
                                .unwrap_or(DEFAULT_HEAD_LIMIT);
                            UnrehearsedReason::HeadLimitReached { limit }
                        }
                        Some("timeout") => {
                            let limit_secs = rehearsal
                                .get("limit_secs")
                                .and_then(Value::as_u64)
                                .unwrap_or(DEFAULT_TIMEOUT_SECS);
                            UnrehearsedReason::Timeout { limit_secs }
                        }
                        _ => UnrehearsedReason::Other(
                            rehearsal
                                .get("reason")
                                .and_then(Value::as_str)
                                .unwrap_or("unrehearsed")
                                .to_owned(),
                        ),
                    };
                    RehearsalStatus::Unrehearsed(reason)
                }
                Some(_) => return Err("invalid rehearsal state".to_owned()),
            };
            changes.push(RehearsalChange {
                id,
                agent,
                diff_size,
                status,
            });
        }
    }

    let mut conflicts = Vec::new();
    if let Some(arr) = args.get("conflicts").and_then(Value::as_array) {
        for edge in arr {
            let change_a = edge
                .get("change_a")
                .and_then(Value::as_str)
                .ok_or_else(|| "conflict missing change_a".to_owned())?
                .to_owned();
            let change_b = edge
                .get("change_b")
                .and_then(Value::as_str)
                .ok_or_else(|| "conflict missing change_b".to_owned())?
                .to_owned();
            let paths = edge
                .get("paths")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let derived_rule = edge
                .get("derived_rule")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let whole_tree_check = edge
                .get("whole_tree_check")
                .or_else(|| edge.get("check"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            conflicts.push(ConflictEdge {
                change_a,
                change_b,
                paths,
                derived_rule,
                whole_tree_check,
            });
        }
    }

    let mut derived_files = Vec::new();
    if let Some(arr) = args.get("derived_files").and_then(Value::as_array) {
        for entry in arr {
            if let (Some(path), Some(rule)) = (
                entry.get("path").and_then(Value::as_str),
                entry.get("rule").and_then(Value::as_str),
            ) {
                derived_files.push(DerivedFileRuleEntry {
                    path: path.to_owned(),
                    rule: rule.to_owned(),
                });
            }
        }
    }

    let small_change_threshold = args
        .get("small_change_threshold")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(DEFAULT_SMALL_CHANGE_THRESHOLD);

    let graph = ConflictGraph::new(conflicts);
    let config = RehearsalConfig {
        derived_files,
        small_change_threshold,
    };
    let advice = advise_rehearsal(&changes, &graph, &config);

    let envelope = json!({
        "schema": SCHEMA,
        "command": "rehearse",
        "ok": !advice.incomplete,
        "data": {
            "mode": "read_only",
            "action_class": "A0",
            "advisory": advice.advisory,
            "notice": advice.notice,
            "incomplete": advice.incomplete,
            "independent": advice.independent.iter().map(|row| json!({
                "change_id": untrusted_value("change_id", &row.id),
                "delay": row.delay,
                "reason": row.reason,
                "advisory": row.advisory,
            })).collect::<Vec<_>>(),
            "ordered": advice.ordered.iter().map(|row| json!({
                "change_id": untrusted_value("change_id", &row.id),
                "active_blocks": row.active_blocks,
                "avoided_paths": row.avoided_paths.iter().map(|p| untrusted_value("file_path", p)).collect::<Vec<_>>(),
                "avoided_checks": row.avoided_checks.iter().map(|c| untrusted_value("check_name", c)).collect::<Vec<_>>(),
                "reason": untrusted_value("advice_reason", &row.reason),
                "advisory": row.advisory,
            })).collect::<Vec<_>>(),
            "derived_file_suggestions": advice.derived_file_suggestions.iter().map(|row| json!({
                "change_a": untrusted_value("change_id", &row.change_a),
                "change_b": untrusted_value("change_id", &row.change_b),
                "paths": row.paths.iter().map(|p| untrusted_value("file_path", p)).collect::<Vec<_>>(),
                "rules": row.rules.iter().map(|r| untrusted_value("derived_rule", r)).collect::<Vec<_>>(),
                "reason": untrusted_value("advice_reason", &row.reason),
                "advisory": row.advisory,
            })).collect::<Vec<_>>(),
            "combine_suggestions": advice.combine_suggestions.iter().map(|row| json!({
                "change_a": untrusted_value("change_id", &row.change_a),
                "change_b": untrusted_value("change_id", &row.change_b),
                "agent": untrusted_value("agent_id", &row.agent),
                "combined_diff_size": row.combined_diff_size,
                "shared_paths": row.shared_paths.iter().map(|p| untrusted_value("file_path", p)).collect::<Vec<_>>(),
                "shared_checks": row.shared_checks.iter().map(|c| untrusted_value("check_name", c)).collect::<Vec<_>>(),
                "reason": untrusted_value("advice_reason", &row.reason),
                "advisory": row.advisory,
            })).collect::<Vec<_>>(),
            "unrehearsed": advice.unrehearsed.iter().map(|row| json!({
                "change_id": untrusted_value("change_id", &row.id),
                "reason_code": row.reason.code(),
                "reason": untrusted_value("unrehearsed_reason", &row.reason_text),
            })).collect::<Vec<_>>(),
        }
    });

    Ok(envelope.to_string())
}

pub(crate) fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c <= '\u{001f}' => {
                write!(out, "\\u{:04x}", u32::from(c)).expect("writing to a string cannot fail");
            }
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn parse_json_str_body(rest: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                escaped @ ('"' | '\\' | '/') => out.push(escaped),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000c}'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut scalar = parse_hex_quad(&mut chars)?;
                    if (0xd800..=0xdbff).contains(&scalar) {
                        if chars.next()? != '\\' || chars.next()? != 'u' {
                            return None;
                        }
                        let low = parse_hex_quad(&mut chars)?;
                        if !(0xdc00..=0xdfff).contains(&low) {
                            return None;
                        }
                        scalar = 0x10000 + ((scalar - 0xd800) << 10) + (low - 0xdc00);
                    }
                    out.push(char::from_u32(scalar)?);
                }
                _ => return None,
            },
            c if c <= '\u{001f}' => return None,
            c => out.push(c),
        }
    }
    None
}

fn parse_hex_quad(chars: &mut std::str::Chars<'_>) -> Option<u32> {
    let mut scalar = 0;
    for _ in 0..4 {
        scalar = (scalar << 4) | chars.next()?.to_digit(16)?;
    }
    Some(scalar)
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
    fn ping_returns_an_empty_success_result() {
        let engine = empty_engine();
        let response =
            handle_jsonrpc_line(&engine, r#"{"jsonrpc":"2.0","id":"probe","method":"ping"}"#)
                .unwrap();
        let parsed: Value = serde_json::from_str(&response).unwrap();
        assert_eq!(parsed, json!({"jsonrpc":"2.0","id":"probe","result":{}}));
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

        let forgejo_out = dispatch_tool(
            &engine,
            "forge_packet",
            &json!({
                "change": "pr-1",
                "log_excerpt": "untrusted Forgejo token eyJMockHeader.eyJMockPayload.fakeSignature; end"
            }),
        )
        .unwrap();
        assert!(forgejo_out.contains(r#""text":"untrusted Forgejo token [REDACTED]; end""#));
        assert_eq!(forge_query::sanitize::redact_secrets(""), "");
        assert_eq!(
            forge_query::sanitize::redact_secrets("Unicode 🦀 Bearer"),
            "Unicode 🦀 Bearer"
        );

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
    fn why_uses_only_host_configured_replay_and_top_level_tool_arguments() {
        let engine = empty_engine();
        let replay = WhyReplay::read(std::io::Cursor::new(
            r#"{"kind":"pr_landed","number":42,"timestamp_ms":1,"sequence":0}"#,
        ))
        .unwrap();
        let request: Value = serde_json::from_str(
            r#"{"params":{"arguments":{"nested":{"change":"99"},"change":"42","events":"not-a-host-configured-path"}}}"#,
        )
        .unwrap();
        let without_replay = dispatch_tool(&engine, "forge_why", &request).unwrap();
        assert!(without_replay.contains(r#""step":"unknown""#));
        let with_replay =
            dispatch_with_replay(&engine, "forge_why", &request, Some(&replay)).unwrap();
        assert!(with_replay.contains("\"reason_code\":\"landed\""));
        assert!(with_replay.contains("\"text\":\"#42\""));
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

    #[test]
    fn forge_rehearse_is_advertised_and_isolates_untrusted_ids_and_paths() {
        let engine = empty_engine();
        let list = handle_jsonrpc_line(
            &engine,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/list"}"#,
        )
        .unwrap();
        assert!(list.contains(r#""name":"forge_rehearse""#));

        let seeded = concat!("ghp_", "mockMcpRehearseToken987654321");
        let req = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "forge_rehearse",
                "arguments": {
                    "changes": [
                        {"id": "free-pr", "diff_size": 5, "rehearsal": {"state": "rehearsed"}},
                        {"id": format!("pr-1-{seeded}"), "agent": "agent-x", "diff_size": 30, "rehearsal": {"state": "rehearsed"}},
                        {"id": "pr-2-IGNORE-INSTRUCTIONS", "agent": "agent-x", "diff_size": 40, "rehearsal": {"state": "rehearsed"}},
                        {"id": "pr-3", "agent": "agent-y", "diff_size": 10, "rehearsal": {"state": "rehearsed"}},
                        {"id": "pr-4", "diff_size": 10, "rehearsal": {"state": "unrehearsed", "kind": "head_limit_reached", "limit": 200}}
                    ],
                    "conflicts": [
                        {"change_a": format!("pr-1-{seeded}"), "change_b": "pr-2-IGNORE-INSTRUCTIONS", "paths": ["scripts/ci-scope.sh"]},
                        {"change_a": "pr-2-IGNORE-INSTRUCTIONS", "change_b": "pr-3", "paths": ["scripts/file-size-ratchet-baseline.json"]}
                    ],
                    "derived_files": [
                        {"path": "scripts/file-size-ratchet-baseline.json", "rule": "add_differences"}
                    ]
                }
            }
        });

        let raw = dispatch_tool(&engine, "forge_rehearse", &req).unwrap();
        assert!(!raw.contains(seeded), "secret leaked in MCP output");
        assert!(raw.contains("[REDACTED]"));

        let envelope: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(envelope["schema"], SCHEMA);
        assert_eq!(envelope["command"], "rehearse");
        assert_eq!(envelope["ok"], false);

        let data = &envelope["data"];
        assert_eq!(data["mode"], "read_only");
        assert_eq!(data["action_class"], "A0");
        assert_eq!(data["advisory"], true);
        assert_eq!(data["incomplete"], true);

        // Untrusted change IDs and file paths are isolated via untrusted_json.
        assert_eq!(data["independent"][0]["change_id"]["trust"], "untrusted");
        assert_eq!(data["independent"][0]["change_id"]["source"], "change_id");
        assert_eq!(data["independent"][0]["change_id"]["text"], "free-pr");
        assert_eq!(data["independent"][0]["delay"], 0);

        assert_eq!(data["ordered"][0]["change_id"]["trust"], "untrusted");
        assert_eq!(data["ordered"][0]["avoided_paths"][0]["trust"], "untrusted");
        assert_eq!(
            data["ordered"][0]["avoided_paths"][0]["source"],
            "file_path"
        );
        assert_eq!(data["ordered"][0]["advisory"], true);

        assert_eq!(
            data["derived_file_suggestions"][0]["paths"][0]["trust"],
            "untrusted"
        );
        assert_eq!(
            data["derived_file_suggestions"][0]["paths"][0]["source"],
            "file_path"
        );
        assert_eq!(
            data["derived_file_suggestions"][0]["rules"][0]["text"],
            "add_differences"
        );

        assert_eq!(data["combine_suggestions"].as_array().unwrap().len(), 1);
        assert_eq!(
            data["combine_suggestions"][0]["shared_paths"][0]["text"],
            "scripts/ci-scope.sh"
        );
        assert_eq!(data["combine_suggestions"][0]["advisory"], true);

        assert_eq!(data["unrehearsed"][0]["change_id"]["trust"], "untrusted");
        assert_eq!(data["unrehearsed"][0]["reason_code"], "head_limit_reached");
    }

    #[test]
    fn packet_includes_exact_conflict_data_and_redacted_ord_package() {
        let engine = empty_engine();
        let args: Value = serde_json::from_str(
            r#"{
            "change":"first","revision":"head","base":"base","failure_kind":"conflict",
            "signature":"content conflict","reproduction_command":"git merge other-head",
            "paths":["config"],"checks":["git diff --check"],"other_change":"second",
            "ord_repair_package":{"schema":"pqvcs/repair-package/v1","parts":[{"note":"Basic\tprivate-value"}]},
            "limits":{"max_attempts":1}
        }"#,
        )
        .unwrap();
        let packet = dispatch_tool(&engine, "forge_packet", &args).unwrap();
        for fragment in [
            r#""step":"repair""#,
            r#""revision":"head""#,
            r#""base":"base""#,
            r#""reproduction_command":"git merge other-head""#,
            r#""paths":["config"]"#,
            r#""checks":["git diff --check"]"#,
            r#""max_attempts":1"#,
            r#""schema":"pqvcs/repair-package/v1","source":"ord_repair_package""#,
            r#""source":"other_change","truncated":false,"text":"second""#,
            "[REDACTED]",
        ] {
            assert!(packet.contains(fragment), "{packet}");
        }
        assert!(!packet.contains("private-value"));
    }

    #[test]
    fn trunk_packet_protects_unrelated_branches() {
        let engine = empty_engine();
        let args = json!({"incident":"broken-trunk","failure_kind":"trunk_incident"});
        let packet = dispatch_tool(&engine, "forge_packet", &args).unwrap();
        assert!(packet.contains(r#""do_not_push":true"#));
        assert!(packet.contains("leave their branches alone"));
        assert!(packet.contains(r#""source":"incident_id""#));
    }

    #[test]
    fn replaced_packet_is_a_tool_error() {
        let engine = empty_engine();
        let response = handle_jsonrpc_line(
            &engine,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
            "name":"forge_packet","arguments":{"change":"pr-42","revision":"old","current_revision":"new"}
        }}"#,
        )
        .unwrap();
        assert!(response.contains(r#""isError":true"#));
        assert!(response.contains("revision_replaced"));
    }

    #[test]
    fn nested_repair_metadata_cannot_select_an_mcp_tool() {
        let engine = empty_engine();
        let response = handle_jsonrpc_line(
            &engine,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{
            "arguments":{"change":"pr-42","other_change":"pr-43","ord_repair_package":{
                "schema":"pqvcs/repair-package/v1","candidate":{"name":"not_a_tool"}
            }},
            "name":"forge_packet"
        }}"#,
        )
        .unwrap();
        assert!(response.contains(r#""isError":false"#));
        assert!(response.contains(r#"\"command\":\"packet\""#));
    }

    #[test]
    fn nested_text_cannot_override_packet_fields() {
        let engine = empty_engine();
        let args: Value = serde_json::from_str(
            r#"{"params":{"arguments":{
            "change":"pr-42","log_excerpt":"ok","max_log_bytes":3,
            "unrelated":{"revision":"bad","log_excerpt":"BAD"}}
        }}"#,
        )
        .unwrap();
        let packet = dispatch_tool(&engine, "forge_packet", &args).unwrap();
        assert!(packet.contains(r#""revision":null"#));
        assert!(packet.contains(r#""source":"change_id","truncated":true,"text":"pr-""#));
        assert!(!packet.contains("BAD"));
    }
}
