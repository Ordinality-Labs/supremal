//! Shared JSON adapter for CLI and MCP packets.

use forge_core::packet::{
    ConflictContext, DEFAULT_MAX_LOG_BYTES, FailureKind, PacketError, PacketInput, PacketTarget,
    REPAIR_PACKAGE_SCHEMA, WorkPacket, build_packet, redact_secrets,
};
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use serde_json::{Map, Value, json};

pub(crate) const MCP_INPUT_SCHEMA: &str = concat!(
    r#"{"type":"object","oneOf":[{"required":["change"]},{"required":["incident"]}],"properties":{"#,
    r#""change":{"type":"string"},"incident":{"type":"string"},"revision":{"type":"string"},"requested_revision":{"type":"string"},"#,
    r#""current_revision":{"type":"string"},"replaced_by":{"type":"string"},"base":{"type":"string"},"#,
    r#""failure_kind":{"enum":["ratchet","test","conflict","trunk_incident","other"]},"signature":{"type":"string"},"#,
    r#""log_excerpt":{"type":"string"},"reproduction_command":{"type":"string"},"#,
    r#""paths":{"type":"array","items":{"type":"string"}},"checks":{"type":"array","items":{"type":"string"}},"#,
    r#""other_change":{"type":"string"},"conflict_paths":{"type":"array","items":{"type":"string"}},"#,
    r#""ord_repair_package":{"type":["object","string"]},"max_log_bytes":{"type":"integer","minimum":0},"#,
    r#""limits":{"type":"object","properties":{"max_attempts":{"type":"integer","minimum":0},"#,
    r#""max_time_secs":{"type":"integer","minimum":0},"max_concurrent_repairs":{"type":"integer","minimum":0}}},"#,
    r#""repository_text":{"type":"string"},"pr_body":{"type":"string"},"branch_name":{"type":"string"},"change_text":{"type":"string"}}}"#,
);

#[derive(Debug)]
pub enum InputError {
    Invalid,
    Packet(PacketError),
}

impl InputError {
    pub fn data_json(&self) -> String {
        match self {
            Self::Invalid => json!({"reason_code": "invalid_packet_input"}).to_string(),
            Self::Packet(PacketError::SensitiveReproductionData) => {
                json!({"reason_code": "sensitive_reproduction_data"}).to_string()
            }
            Self::Packet(PacketError::RevisionReplaced { requested, current }) => json!({
                "reason_code": "revision_replaced",
                "requested": requested,
                "current": current,
            })
            .to_string(),
        }
    }
}

pub fn packet_json(
    input: &str,
    target: Option<&str>,
    max_log_bytes: Option<usize>,
) -> Result<String, InputError> {
    let value: Value = serde_json::from_str(input).map_err(|_| InputError::Invalid)?;
    build_json(object(&value)?, target, max_log_bytes)
}

pub(crate) fn mcp_packet(request: &str) -> Result<WorkPacket, InputError> {
    let value: Value = serde_json::from_str(request).map_err(|_| InputError::Invalid)?;
    let root = object(&value)?;
    let args = match root.get("params") {
        Some(params) => object(
            object(params)?
                .get("arguments")
                .ok_or(InputError::Invalid)?,
        )?,
        None => root,
    };
    build(args, None, None)
}

fn object(value: &Value) -> Result<&Map<String, Value>, InputError> {
    value.as_object().ok_or(InputError::Invalid)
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
        (None, None, None) => PacketTarget::Change(String::new()),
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
    let fields = object(value)?;
    let value = if string(fields, "schema")?.as_deref() == Some("ordinality.cli.v1")
        && string(fields, "command")?.as_deref() == Some("rehearse package")
        && matches!(fields.get("ok"), Some(Value::Bool(true)))
    {
        fields.get("data").ok_or(InputError::Invalid)?
    } else {
        value
    };
    if string(object(value)?, "schema")?.as_deref() != Some(REPAIR_PACKAGE_SCHEMA) {
        return Err(InputError::Invalid);
    }
    Ok(redacted_value(value).to_string())
}

fn redacted_value(value: &Value) -> Value {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        Value::String(text) => Value::String(redact_secrets(text)),
        Value::Array(items) => Value::Array(items.iter().map(redacted_value).collect()),
        Value::Object(entries) => Value::Object(
            entries
                .iter()
                .map(|(key, val)| (redact_secrets(key), redacted_value(val)))
                .collect(),
        ),
    }
}

struct UntrustedEntry<'a> {
    source: &'a str,
    truncated: bool,
    text: &'a str,
}

impl Serialize for UntrustedEntry<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_struct("UntrustedEntry", 4)?;
        map.serialize_field("trust", "untrusted")?;
        map.serialize_field("source", self.source)?;
        map.serialize_field("truncated", &self.truncated)?;
        map.serialize_field("text", self.text)?;
        map.end()
    }
}

pub(crate) struct SerializedPacket<'a>(pub &'a WorkPacket);

impl Serialize for SerializedPacket<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let packet = self.0;
        let (step, reason) = if packet.is_complete() {
            ("repair", packet.failure_kind.as_str())
        } else {
            ("unknown", "data_missing_or_stale")
        };
        let context: Vec<UntrustedEntry<'_>> = packet
            .untrusted_context
            .iter()
            .map(|field| UntrustedEntry {
                source: field.source,
                truncated: field.truncated,
                text: &field.text,
            })
            .collect();
        let conflict = packet.conflict.as_ref().map(|conflict| {
            let repair = conflict.ord_repair_package.map(|source| {
                json!({
                    "schema": REPAIR_PACKAGE_SCHEMA,
                    "source": source,
                })
            });
            json!({
                "other_change": conflict.other_change,
                "paths": conflict.paths,
                "ord_repair_package": repair,
            })
        });
        let mut map = serializer.serialize_struct("WorkPacket", 16)?;
        map.serialize_field("mode", "read_only")?;
        map.serialize_field("step", step)?;
        map.serialize_field("reason_code", reason)?;
        map.serialize_field("target_kind", packet.target_kind)?;
        map.serialize_field("revision", &packet.revision)?;
        map.serialize_field("base", &packet.base)?;
        map.serialize_field("failure_kind", packet.failure_kind.as_str())?;
        map.serialize_field("signature", &packet.signature)?;
        map.serialize_field("reproduction_command", &packet.reproduction_command)?;
        map.serialize_field("paths", &packet.paths)?;
        map.serialize_field("checks", &packet.checks)?;
        map.serialize_field("conflict", &conflict)?;
        map.serialize_field(
            "limits",
            &json!({
                "max_attempts": packet.limits.max_attempts,
                "max_time_secs": packet.limits.max_time_secs,
                "max_concurrent_repairs": packet.limits.max_concurrent_repairs,
            }),
        )?;
        map.serialize_field("do_not_push", &packet.do_not_push)?;
        map.serialize_field("do_not", &packet.do_not)?;
        map.serialize_field("untrusted_context", &context)?;
        map.end()
    }
}

fn serialize(packet: &WorkPacket) -> String {
    serde_json::to_string(&SerializedPacket(packet)).expect("serializing WorkPacket cannot fail")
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

fn build(
    args: &Map<String, Value>,
    target: Option<&str>,
    max: Option<usize>,
) -> Result<WorkPacket, InputError> {
    let (input, configured_max) = packet_input(args, target)?;
    build_packet(
        &input,
        max.or(configured_max).unwrap_or(DEFAULT_MAX_LOG_BYTES),
    )
    .map_err(InputError::Packet)
}

fn build_json(
    args: &Map<String, Value>,
    target: Option<&str>,
    max: Option<usize>,
) -> Result<String, InputError> {
    Ok(serialize(&build(args, target, max)?))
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
    fn input_error_data_json_serializes_valid_json() {
        let invalid: Value = serde_json::from_str(&InputError::Invalid.data_json()).unwrap();
        assert_eq!(invalid["reason_code"], "invalid_packet_input");

        let sensitive: Value = serde_json::from_str(
            &InputError::Packet(PacketError::SensitiveReproductionData).data_json(),
        )
        .unwrap();
        assert_eq!(sensitive["reason_code"], "sensitive_reproduction_data");

        let replaced: Value = serde_json::from_str(
            &InputError::Packet(PacketError::RevisionReplaced {
                requested: Some("old\"rev".into()),
                current: None,
            })
            .data_json(),
        )
        .unwrap();
        assert_eq!(replaced["reason_code"], "revision_replaced");
        assert_eq!(replaced["requested"], "old\"rev");
        assert_eq!(replaced["current"], Value::Null);
    }

    #[test]
    fn unwraps_cli_envelope_ord_repair_package_and_redacts_keys_and_values() {
        let secret = concat!("ghp_", "mockPacketSecret0123456789");
        let pkg = json!({
            "schema": "ordinality.cli.v1",
            "command": "rehearse package",
            "ok": true,
            "data": {
                "schema": REPAIR_PACKAGE_SCHEMA,
                secret: format!("token {secret}")
            }
        })
        .to_string();
        let req = json!({
            "change": "pr-1",
            "other_change": "pr-2",
            "ord_repair_package": pkg,
            "limits": {"max_attempts": 2, "max_time_secs": 30, "max_concurrent_repairs": 1}
        })
        .to_string();
        let out = packet_json(&req, Some("pr-1"), None).unwrap();
        assert!(!out.contains(secret));
        assert!(out.contains("[REDACTED]"));
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["limits"]["max_attempts"], 2);
        assert_eq!(parsed["limits"]["max_time_secs"], 30);
        assert_eq!(parsed["limits"]["max_concurrent_repairs"], 1);
    }

    #[test]
    fn rejects_invalid_packet_inputs() {
        for bad in [
            "not json",
            "[]",
            r#"{"change":"a","incident":"b"}"#,
            r#"{"change":"a","failure_kind":"unknown_kind"}"#,
            r#"{"change":"a","paths":["ok",123]}"#,
            r#"{"change":"a","max_log_bytes":-5}"#,
            r#"{"change":"a","conflict_paths":["x"]}"#,
            r#"{"change":"a","other_change":"b","ord_repair_package":{"schema":"wrong"}}"#,
        ] {
            assert!(
                matches!(packet_json(bad, None, None), Err(InputError::Invalid)),
                "{bad}"
            );
        }
        assert!(matches!(
            packet_json("{}", Some("incident:"), None),
            Err(InputError::Invalid)
        ));
    }
}
