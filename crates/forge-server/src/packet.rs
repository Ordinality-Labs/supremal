//! Shared JSON adapter for CLI and MCP packets.

use forge_core::packet::{
    ConflictContext, DEFAULT_MAX_LOG_BYTES, FailureKind, PacketError, PacketInput, PacketTarget,
    REPAIR_PACKAGE_SCHEMA, WorkPacket, build_packet, redact_secrets,
};
use serde_json::{Map, Value, json};

use crate::mcp::json_escape;

const MAX_JSON_DEPTH: usize = 64;

pub(crate) fn mcp_input_schema() -> Value {
    json!({
        "type": "object",
        "oneOf": [{"required": ["change"]}, {"required": ["incident"]}],
        "properties": {
            "change": {"type": "string"},
            "incident": {"type": "string"},
            "revision": {"type": "string"},
            "requested_revision": {"type": "string"},
            "current_revision": {"type": "string"},
            "replaced_by": {"type": "string"},
            "base": {"type": "string"},
            "failure_kind": {"enum": ["ratchet", "test", "conflict", "trunk_incident", "other"]},
            "signature": {"type": "string"},
            "log_excerpt": {"type": "string"},
            "reproduction_command": {"type": "string"},
            "paths": {"type": "array", "items": {"type": "string"}},
            "checks": {"type": "array", "items": {"type": "string"}},
            "other_change": {"type": "string"},
            "conflict_paths": {"type": "array", "items": {"type": "string"}},
            "ord_repair_package": {"type": ["object", "string"]},
            "max_log_bytes": {"type": "integer", "minimum": 0},
            "limits": {
                "type": "object",
                "properties": {
                    "max_attempts": {"type": "integer", "minimum": 0},
                    "max_time_secs": {"type": "integer", "minimum": 0},
                    "max_concurrent_repairs": {"type": "integer", "minimum": 0}
                }
            },
            "repository_text": {"type": "string"},
            "pr_body": {"type": "string"},
            "branch_name": {"type": "string"},
            "change_text": {"type": "string"}
        }
    })
}

#[derive(Debug)]
pub enum InputError {
    Invalid,
    Packet(PacketError),
}

impl InputError {
    pub fn data_json(&self) -> String {
        match self {
            Self::Invalid => r#"{"reason_code":"invalid_packet_input"}"#.to_owned(),
            Self::Packet(PacketError::SensitiveReproductionData) => {
                r#"{"reason_code":"sensitive_reproduction_data"}"#.to_owned()
            }
            Self::Packet(PacketError::RevisionReplaced { requested, current }) => format!(
                r#"{{"reason_code":"revision_replaced","requested":{},"current":{}}}"#,
                optional(requested.as_deref()),
                optional(current.as_deref()),
            ),
        }
    }
}

pub fn packet_json(
    input: &str,
    target: Option<&str>,
    max_log_bytes: Option<usize>,
) -> Result<String, InputError> {
    let value: Value = serde_json::from_str(input).map_err(|_| InputError::Invalid)?;
    check_depth(&value, 0)?;
    build_json(object(&value)?, target, max_log_bytes)
}

fn packet_input(
    args: &Map<String, Value>,
    target: Option<&str>,
) -> Result<(PacketInput, Option<usize>), InputError> {
    let change = string(args, "change")?;
    let incident = string(args, "incident")?;
    let target = match (change, incident, target) {
        (Some(_), Some(_), _) => return Err(InputError::Invalid),
        (Some(id), None, target) if target.is_none_or(|target| target == id) => {
            PacketTarget::Change(id)
        }
        (None, Some(id), target)
            if target.is_none_or(|target| {
                target == id || target.strip_prefix("incident:") == Some(id.as_str())
            }) =>
        {
            PacketTarget::Incident(id)
        }
        (None, None, Some(id)) => match id.strip_prefix("incident:") {
            Some(id) if !id.is_empty() => PacketTarget::Incident(id.to_owned()),
            Some(_) => return Err(InputError::Invalid),
            None => PacketTarget::Change(id.to_owned()),
        },
        (None, None, None) => return Err(InputError::Invalid),
        _ => return Err(InputError::Invalid),
    };
    let mut input = PacketInput::new(target);
    let revision = string(args, "revision")?;
    let requested = string(args, "requested_revision")?;
    input.current_revision = if args.contains_key("current_revision") {
        string(args, "current_revision")?
    } else {
        revision.clone()
    };
    input.requested_revision = match (requested, revision) {
        (Some(requested), _) if Some(&requested) != input.current_revision.as_ref() => {
            Some(requested)
        }
        (_, Some(revision)) if Some(&revision) != input.current_revision.as_ref() => Some(revision),
        (requested, revision) => requested.or(revision),
    };
    input.replaced_by = string(args, "replaced_by")?;
    input.base = string(args, "base")?;
    input.failure_kind = match string(args, "failure_kind")?.as_deref() {
        Some("ratchet") => FailureKind::Ratchet,
        Some("test") => FailureKind::Test,
        Some("conflict") => FailureKind::Conflict,
        Some("trunk_incident") => FailureKind::TrunkIncident,
        Some("other") | None => FailureKind::Other,
        _ => return Err(InputError::Invalid),
    };
    input.signature = string(args, "signature")?;
    input.log_excerpt = string(args, "log_excerpt")?.unwrap_or_default();
    input.reproduction_command = string(args, "reproduction_command")?;
    input.paths = strings(args, "paths")?;
    input.checks = strings(args, "checks")?;
    input.repository_text = string(args, "repository_text")?;
    input.pr_body = string(args, "pr_body")?;
    input.branch_name = string(args, "branch_name")?;
    input.change_text = string(args, "change_text")?;
    let package = match args.get("ord_repair_package") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let package: Value = serde_json::from_str(text).map_err(|_| InputError::Invalid)?;
            Some(repair_package(&package)?)
        }
        Some(package) => Some(repair_package(package)?),
    };
    if let Some(other_change) = string(args, "other_change")? {
        let paths = if args.contains_key("conflict_paths") {
            strings(args, "conflict_paths")?
        } else {
            input.paths.clone()
        };
        input.conflict = Some(ConflictContext {
            other_change,
            paths,
            ord_repair_package: package,
        });
    } else if package.is_some() || args.contains_key("conflict_paths") {
        return Err(InputError::Invalid);
    }
    if let Some(limits) = args.get("limits") {
        let limits = object(limits)?;
        if let Some(value) = count(limits, "max_attempts")? {
            input.limits.max_attempts = value;
        }
        if let Some(value) = count(limits, "max_time_secs")? {
            input.limits.max_time_secs = value;
        }
        if let Some(value) = count(limits, "max_concurrent_repairs")? {
            input.limits.max_concurrent_repairs = value;
        }
    }
    Ok((input, count(args, "max_log_bytes")?))
}

fn repair_package(value: &Value) -> Result<String, InputError> {
    check_depth(value, 0)?;
    let fields = object(value)?;
    let value = if string(fields, "schema")?.as_deref() == Some("ordinality.cli.v1")
        && string(fields, "command")?.as_deref() == Some("rehearse package")
        && fields.get("ok") == Some(&Value::Bool(true))
    {
        fields.get("data").ok_or(InputError::Invalid)?
    } else {
        value
    };
    if string(object(value)?, "schema")?.as_deref() != Some(REPAIR_PACKAGE_SCHEMA) {
        return Err(InputError::Invalid);
    }
    Ok(redact_value(value).to_string())
}

fn redact_value(value: &Value) -> Value {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        Value::String(text) => Value::String(redact_secrets(text)),
        Value::Array(items) => Value::Array(items.iter().map(redact_value).collect()),
        Value::Object(entries) => Value::Object(
            entries
                .iter()
                .map(|(key, value)| (redact_secrets(key), redact_value(value)))
                .collect(),
        ),
    }
}

fn check_depth(value: &Value, depth: usize) -> Result<(), InputError> {
    if depth >= MAX_JSON_DEPTH {
        return Err(InputError::Invalid);
    }
    match value {
        Value::Array(items) => {
            for item in items {
                check_depth(item, depth + 1)?;
            }
        }
        Value::Object(entries) => {
            for item in entries.values() {
                check_depth(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn quote(text: &str) -> String {
    format!("\"{}\"", json_escape(text))
}

fn optional(text: Option<&str>) -> String {
    text.map_or_else(|| "null".to_owned(), quote)
}

fn array<'a>(items: impl IntoIterator<Item = &'a str>) -> String {
    format!(
        "[{}]",
        items.into_iter().map(quote).collect::<Vec<_>>().join(",")
    )
}

fn serialize(packet: &WorkPacket) -> String {
    let (step, reason) = if packet.is_complete() {
        ("repair", packet.failure_kind.as_str())
    } else {
        ("unknown", "data_missing_or_stale")
    };
    let context = packet
        .untrusted_context
        .iter()
        .map(|field| {
            format!(
                r#"{{"trust":"untrusted","source":{},"truncated":{},"text":{}}}"#,
                quote(field.source),
                field.truncated,
                quote(&field.text),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let conflict = packet.conflict.as_ref().map_or_else(
        || "null".to_owned(),
        |conflict| {
            let repair = conflict.ord_repair_package.map_or_else(
                || "null".to_owned(),
                |source| {
                    format!(
                        r#"{{"schema":"{REPAIR_PACKAGE_SCHEMA}","source":{}}}"#,
                        quote(source)
                    )
                },
            );
            format!(
                r#"{{"other_change":{},"paths":{},"ord_repair_package":{repair}}}"#,
                quote(conflict.other_change),
                array(conflict.paths.iter().map(String::as_str)),
            )
        },
    );
    format!(
        concat!(
            r#"{{"mode":"read_only","step":"{step}","reason_code":"{reason}","target_kind":{target},"#,
            r#""revision":{revision},"base":{base},"failure_kind":{kind},"signature":{sig},"#,
            r#""reproduction_command":{repro},"paths":{paths},"checks":{checks},"conflict":{conflict},"#,
            r#""limits":{{"max_attempts":{attempts},"max_time_secs":{time},"max_concurrent_repairs":{concurrent}}},"#,
            r#""do_not_push":{do_not_push},"do_not":{do_not},"untrusted_context":[{context}]}}"#,
        ),
        step = step,
        reason = reason,
        target = quote(packet.target_kind),
        revision = optional(packet.revision.as_deref()),
        base = optional(packet.base.as_deref()),
        kind = quote(packet.failure_kind.as_str()),
        sig = optional(packet.signature.as_deref()),
        repro = optional(packet.reproduction_command.as_deref()),
        paths = array(packet.paths.iter().map(String::as_str)),
        checks = array(packet.checks.iter().map(String::as_str)),
        conflict = conflict,
        attempts = packet.limits.max_attempts,
        time = packet.limits.max_time_secs,
        concurrent = packet.limits.max_concurrent_repairs,
        do_not_push = packet.do_not_push,
        do_not = array(packet.do_not.iter().copied()),
        context = context,
    )
}

fn object(value: &Value) -> Result<&Map<String, Value>, InputError> {
    value.as_object().ok_or(InputError::Invalid)
}

fn string(args: &Map<String, Value>, key: &str) -> Result<Option<String>, InputError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        _ => Err(InputError::Invalid),
    }
}

fn strings(args: &Map<String, Value>, key: &str) -> Result<Vec<String>, InputError> {
    match args.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| value.as_str().map(str::to_owned).ok_or(InputError::Invalid))
            .collect(),
        _ => Err(InputError::Invalid),
    }
}

fn count(args: &Map<String, Value>, key: &str) -> Result<Option<usize>, InputError> {
    match args.get(key) {
        None => Ok(None),
        Some(Value::Number(value)) => value
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .map(Some)
            .ok_or(InputError::Invalid),
        _ => Err(InputError::Invalid),
    }
}

pub(crate) fn mcp_packet_json(request: &Value) -> Result<String, InputError> {
    check_depth(request, 0)?;
    let root = object(request)?;
    let args = match root.get("params") {
        Some(params) => object(
            object(params)?
                .get("arguments")
                .ok_or(InputError::Invalid)?,
        )?,
        None => root,
    };
    build_json(args, None, None)
}

fn build_json(
    args: &Map<String, Value>,
    target: Option<&str>,
    max: Option<usize>,
) -> Result<String, InputError> {
    let (input, configured_max) = packet_input(args, target)?;
    let packet = build_packet(
        &input,
        max.or(configured_max).unwrap_or(DEFAULT_MAX_LOG_BYTES),
    )
    .map_err(InputError::Packet)?;
    Ok(serialize(&packet))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_stale_snapshot_even_when_the_requested_revision_is_current() {
        let stale = r#"{"change":"pr-42","revision":"old","requested_revision":"new","current_revision":"new"}"#;
        let error = packet_json(stale, None, None).unwrap_err();
        assert!(matches!(
            error,
            InputError::Packet(PacketError::RevisionReplaced {
                requested: Some(old),
                current: Some(new),
            }) if old == "old" && new == "new"
        ));

        let current = r#"{"change":"pr-42","revision":"new","requested_revision":"new","current_revision":"new"}"#;
        assert!(packet_json(current, None, None).is_ok());
    }

    #[test]
    fn reports_the_callers_requested_revision_when_both_revisions_are_stale() {
        let stale = r#"{"change":"pr-42","revision":"old-snapshot","requested_revision":"old-request","current_revision":"new"}"#;
        let error = packet_json(stale, None, None).unwrap_err();
        assert!(matches!(
            error,
            InputError::Packet(PacketError::RevisionReplaced {
                requested: Some(requested),
                current: Some(current),
            }) if requested == "old-request" && current == "new"
        ));
    }

    #[test]
    fn enforces_depth_limit_malformed_input_and_redacts_repair_package() {
        assert!(matches!(
            packet_json("{not valid", None, None),
            Err(InputError::Invalid)
        ));

        let mut deep = String::from(r#"{"change":"pr-1","nested":"#);
        for _ in 0..64 {
            deep.push('[');
        }
        for _ in 0..64 {
            deep.push(']');
        }
        deep.push('}');
        assert!(matches!(
            packet_json(&deep, None, None),
            Err(InputError::Invalid)
        ));

        let token = format!("{}{}", "ghp_", "mockPacketKeyValue123456");
        let pkg_str = json!({
            "schema": REPAIR_PACKAGE_SCHEMA,
            format!("key_{token}"): format!("val_{token}")
        })
        .to_string();
        let req = json!({
            "params": {
                "arguments": {
                    "change": "pr-42",
                    "other_change": "pr-43",
                    "ord_repair_package": pkg_str
                }
            }
        });
        let out = mcp_packet_json(&req).unwrap();
        assert!(!out.contains(&token));
        assert!(out.contains("[REDACTED]"));
    }

    #[test]
    fn requires_a_target_unless_supplied_by_cli() {
        let error = packet_json("{}", None, None).unwrap_err();
        assert!(matches!(error, InputError::Invalid));

        let cli_packet = packet_json("{}", Some("pr-42"), None).unwrap();
        assert!(cli_packet.contains(r#""target_kind":"change""#));
        assert!(cli_packet.contains(r#""source":"change_id""#));
        assert!(cli_packet.contains(r#""text":"pr-42""#));
    }
}
