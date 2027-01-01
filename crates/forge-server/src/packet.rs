//! Shared JSON adapter for CLI and MCP packets.

use std::collections::BTreeMap;

use forge_core::packet::{
    ConflictContext, DEFAULT_MAX_LOG_BYTES, FailureKind, PacketError, PacketInput, PacketTarget,
    REPAIR_PACKAGE_SCHEMA, WorkPacket, build_packet, redact_secrets,
};

use crate::mcp::{json_escape, parse_json_str_body};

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
    r#""repository_text":{"type":"string"},"pr_body":{"type":"string"},"branch_name":{"type":"string"},"change_text":{"type":"string"},"#,
    r#""commit_message":{"type":"string"},"pr_title":{"type":"string"},"review_comments":{"type":"array","items":{"type":"string"}}}}"#,
);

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
    let value = parse(input).ok_or(InputError::Invalid)?;
    build_json(value.object()?, target, max_log_bytes)
}

fn packet_input(
    args: &Object<'_>,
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
    input.commit_message = string(args, "commit_message")?;
    input.pr_title = string(args, "pr_title")?;
    input.review_comments = strings(args, "review_comments")?;
    let package = match args.get("ord_repair_package") {
        None | Some(Json::Null) => None,
        Some(Json::String(text)) => {
            let package = parse(text).ok_or(InputError::Invalid)?;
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
        let limits = limits.object()?;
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

fn repair_package(value: &Json<'_>) -> Result<String, InputError> {
    let fields = value.object()?;
    let value = if string(fields, "schema")?.as_deref() == Some("ordinality.cli.v1")
        && string(fields, "command")?.as_deref() == Some("rehearse package")
        && matches!(fields.get("ok"), Some(Json::Literal("true")))
    {
        fields.get("data").ok_or(InputError::Invalid)?
    } else {
        value
    };
    if string(value.object()?, "schema")?.as_deref() != Some(REPAIR_PACKAGE_SCHEMA) {
        return Err(InputError::Invalid);
    }
    Ok(value.redacted_json())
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
                optional(conflict.paths),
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
        sig = optional(packet.signature),
        repro = optional(packet.reproduction_command),
        paths = optional(packet.paths),
        checks = optional(packet.checks),
        conflict = conflict,
        attempts = packet.limits.max_attempts,
        time = packet.limits.max_time_secs,
        concurrent = packet.limits.max_concurrent_repairs,
        do_not_push = packet.do_not_push,
        do_not = array(packet.do_not.iter().copied()),
        context = context,
    )
}

type Object<'a> = BTreeMap<String, Json<'a>>;

enum Json<'a> {
    Null,
    Literal(&'a str),
    String(String),
    Array(Vec<Json<'a>>),
    Object(Object<'a>),
}

impl<'a> Json<'a> {
    fn object(&self) -> Result<&Object<'a>, InputError> {
        match self {
            Self::Object(value) => Ok(value),
            _ => Err(InputError::Invalid),
        }
    }

    fn redacted_json(&self) -> String {
        match self {
            Self::Null => "null".to_owned(),
            Self::Literal(value) => (*value).to_owned(),
            Self::String(value) => quote(&redact_secrets(value)),
            Self::Array(items) => format!(
                "[{}]",
                items
                    .iter()
                    .map(Self::redacted_json)
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Self::Object(values) => format!(
                "{{{}}}",
                values
                    .iter()
                    .map(|(key, value)| {
                        format!("{}:{}", quote(&redact_secrets(key)), value.redacted_json())
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        }
    }
}

fn string(args: &Object<'_>, key: &str) -> Result<Option<String>, InputError> {
    match args.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(value)) => Ok(Some(value.clone())),
        _ => Err(InputError::Invalid),
    }
}

fn strings(args: &Object<'_>, key: &str) -> Result<Vec<String>, InputError> {
    match args.get(key) {
        None => Ok(Vec::new()),
        Some(Json::Array(values)) => values
            .iter()
            .map(|value| match value {
                Json::String(text) => Ok(text.clone()),
                _ => Err(InputError::Invalid),
            })
            .collect(),
        _ => Err(InputError::Invalid),
    }
}

fn count(args: &Object<'_>, key: &str) -> Result<Option<usize>, InputError> {
    match args.get(key) {
        None => Ok(None),
        Some(Json::Literal(value)) => value.parse().map(Some).map_err(|_| InputError::Invalid),
        _ => Err(InputError::Invalid),
    }
}

pub(crate) fn mcp_tool_name(request: &str) -> Option<String> {
    let value = parse(request)?;
    let params = value.object().ok()?.get("params")?.object().ok()?;
    string(params, "name").ok().flatten()
}

pub(crate) fn mcp_packet_json(request: &str) -> Result<String, InputError> {
    let value = parse(request).ok_or(InputError::Invalid)?;
    let root = value.object()?;
    let args = match root.get("params") {
        Some(params) => params
            .object()?
            .get("arguments")
            .ok_or(InputError::Invalid)?
            .object()?,
        None => root,
    };
    build_json(args, None, None)
}

fn build_json(
    args: &Object<'_>,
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

fn parse(input: &str) -> Option<Json<'_>> {
    let mut parser = Parser(input);
    let result = parser.value(0)?;
    parser.whitespace();
    parser.0.is_empty().then_some(result)
}

struct Parser<'a>(&'a str);

impl<'a> Parser<'a> {
    fn whitespace(&mut self) {
        self.0 = self.0.trim_start_matches([' ', '\t', '\r', '\n']);
    }

    fn take(&mut self, prefix: char) -> bool {
        self.whitespace();
        if let Some(rest) = self.0.strip_prefix(prefix) {
            self.0 = rest;
            true
        } else {
            false
        }
    }

    fn text(&mut self) -> Option<String> {
        let body = self.0.strip_prefix('"')?;
        let mut escaped = false;
        for (pos, ch) in body.char_indices() {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                self.0 = &body[pos + 1..];
                return parse_json_str_body(&body[..=pos]);
            }
        }
        None
    }

    fn value(&mut self, depth: usize) -> Option<Json<'a>> {
        if depth >= 64 {
            return None;
        }
        self.whitespace();
        match *self.0.as_bytes().first()? {
            b'"' => self.text().map(Json::String),
            b'{' => {
                self.0 = &self.0[1..];
                let mut fields = Object::new();
                if !self.take('}') {
                    loop {
                        self.whitespace();
                        let key = self.text()?;
                        if !self.take(':') || fields.insert(key, self.value(depth + 1)?).is_some() {
                            return None;
                        }
                        if self.take('}') {
                            break;
                        }
                        if !self.take(',') {
                            return None;
                        }
                    }
                }
                Some(Json::Object(fields))
            }
            b'[' => {
                self.0 = &self.0[1..];
                let mut items = Vec::new();
                if !self.take(']') {
                    loop {
                        items.push(self.value(depth + 1)?);
                        if self.take(']') {
                            break;
                        }
                        if !self.take(',') {
                            return None;
                        }
                    }
                }
                Some(Json::Array(items))
            }
            b'n' => {
                self.0 = self.0.strip_prefix("null")?;
                Some(Json::Null)
            }
            b't' => {
                self.0 = self.0.strip_prefix("true")?;
                Some(Json::Literal("true"))
            }
            b'f' => {
                self.0 = self.0.strip_prefix("false")?;
                Some(Json::Literal("false"))
            }
            b'-' | b'0'..=b'9' => self.number().map(Json::Literal),
            _ => None,
        }
    }

    fn number(&mut self) -> Option<&'a str> {
        let start = self.0;
        self.0 = self.0.strip_prefix('-').unwrap_or(self.0);
        if let Some(rest) = self.0.strip_prefix('0') {
            self.0 = rest;
        } else {
            self.digits()?;
        }
        if let Some(rest) = self.0.strip_prefix('.') {
            self.0 = rest;
            self.digits()?;
        }
        if let Some(rest) = self.0.strip_prefix(['e', 'E']) {
            self.0 = rest.strip_prefix(['+', '-']).unwrap_or(rest);
            self.digits()?;
        }
        Some(&start[..start.len() - self.0.len()])
    }

    fn digits(&mut self) -> Option<()> {
        let rest = self.0.trim_start_matches(|ch: char| ch.is_ascii_digit());
        (rest.len() != self.0.len()).then(|| self.0 = rest)
    }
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
    fn mcp_input_schema_is_valid_json_and_includes_commit_and_review_fields() {
        let parsed = parse(MCP_INPUT_SCHEMA).expect("MCP_INPUT_SCHEMA must be valid JSON");
        let props = parsed
            .object()
            .unwrap()
            .get("properties")
            .unwrap()
            .object()
            .unwrap();
        assert!(props.contains_key("commit_message"));
        assert!(props.contains_key("pr_title"));
        assert!(props.contains_key("review_comments"));
    }

    #[test]
    fn serializes_source_pointers_and_commit_review_context_with_redaction_and_bounds() {
        let seeded = format!("{}{}", "ghp_", "mockAdapterValue67890");
        let raw = format!(
            r#"{{"change":"pr-42","revision":"rev1","base":"base1","failure_kind":"test","signature":"test failed","reproduction_command":"cargo test","paths":["src/lib.rs"],"checks":["cargo test"],"commit_message":"fix {seeded} bug","pr_title":"Add commit context","review_comments":["","check {seeded}","looks good"]}}"#
        );
        let serialized = packet_json(&raw, None, Some(24)).unwrap();
        for fragment in [
            r#""signature":"signature""#,
            r#""reproduction_command":"reproduction_command""#,
            r#""paths":"path""#,
            r#""checks":"check""#,
            r#""trust":"untrusted","source":"signature","truncated":false,"text":"test failed""#,
            r#""trust":"untrusted","source":"reproduction_command","truncated":false,"text":"cargo test""#,
            r#""trust":"untrusted","source":"path","truncated":false,"text":"src/lib.rs""#,
            r#""trust":"untrusted","source":"check","truncated":false,"text":"cargo test""#,
            r#""trust":"untrusted","source":"commit_message","truncated":false,"text":"fix [REDACTED] bug""#,
            r#""trust":"untrusted","source":"pr_title","truncated":false,"text":"Add commit context""#,
            r#""trust":"untrusted","source":"review_comment","truncated":false,"text":"check [REDACTED]""#,
            r#""trust":"untrusted","source":"review_comment","truncated":false,"text":"looks good""#,
        ] {
            assert!(
                serialized.contains(fragment),
                "missing {fragment} in {serialized}"
            );
        }
        assert!(!serialized.contains(&seeded));
    }

    #[test]
    fn rejects_sensitive_reproduction_command_and_checks() {
        let seeded = format!("{}{}", "sk-", "adapterValue0123456789");
        let bad_repro = format!(r#"{{"change":"pr-42","reproduction_command":"run {seeded}"}}"#);
        assert!(matches!(
            packet_json(&bad_repro, None, Some(4)),
            Err(InputError::Packet(PacketError::SensitiveReproductionData))
        ));

        let bad_check = format!(r#"{{"change":"pr-42","checks":["cargo test {seeded}"]}}"#);
        assert!(matches!(
            packet_json(&bad_check, None, Some(4)),
            Err(InputError::Packet(PacketError::SensitiveReproductionData))
        ));
    }
}
