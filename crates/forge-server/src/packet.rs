//! Shared JSON adapter for CLI and MCP packets.

use std::collections::BTreeMap;

use forge_core::packet::{
    ConflictContext, DEFAULT_MAX_LOG_BYTES, FailureKind, PacketError, PacketInput, PacketTarget,
    REPAIR_PACKAGE_SCHEMA, WorkPacket, build_packet, redact_secrets,
};
use forge_store::ci_evidence::CiScope;
use forge_store::{DerivedRecord, RecordKind, RehearsalKind, SqliteStore};
use serde_json::Value;

use crate::mcp::{json_escape, parse_json_str_body};
use crate::why::WhyReplay;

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
    r#""repository_text":{"type":"string"},"pr_body":{"type":"string"},"branch_name":{"type":"string"},"change_text":{"type":"string"},"commit_message":{"type":"string"}}}"#,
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
    packet_json_with_sources(input, target, max_log_bytes, None, None)
}

pub fn packet_json_with_sources(
    input: &str,
    target: Option<&str>,
    max_log_bytes: Option<usize>,
    store: Option<&SqliteStore>,
    replay: Option<&WhyReplay>,
) -> Result<String, InputError> {
    let value = parse(input).ok_or(InputError::Invalid)?;
    build_json_with_sources(value.object()?, target, max_log_bytes, store, replay)
}

/// Return true when a JSON input string explicitly provides every field
/// required for [`WorkPacket::is_complete`].
pub fn input_supplies_all_required_fields(input: &str) -> bool {
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(input) else {
        return false;
    };
    let non_empty = |key: &str| {
        map.get(key)
            .and_then(Value::as_str)
            .is_some_and(|text| !text.trim().is_empty())
    };
    let has_revision = non_empty("current_revision") || non_empty("revision");
    let has_checks = map
        .get("checks")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items
                .iter()
                .any(|item| item.as_str().is_some_and(|s| !s.trim().is_empty()))
        });
    let conflict_ok = map.get("failure_kind").and_then(Value::as_str) != Some("conflict")
        || non_empty("other_change");
    has_revision
        && non_empty("base")
        && non_empty("signature")
        && non_empty("reproduction_command")
        && has_checks
        && conflict_ok
}

fn packet_input(
    args: &Object<'_>,
    target: Option<&str>,
    store: Option<&SqliteStore>,
    replay: Option<&WhyReplay>,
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
    let resolved = resolve_packet_input(&target, store, replay);
    let mut input = resolved.clone();

    let revision = string(args, "revision")?;
    let requested = string(args, "requested_revision")?;

    // Strict revision_replaced validation against resolved current_revision
    // before applying caller overrides.
    if let Some(resolved_current) = resolved.current_revision.as_deref() {
        if let Some(req) = requested.as_deref()
            && req != resolved_current
        {
            return Err(InputError::Packet(PacketError::RevisionReplaced {
                requested: Some(redact_secrets(req)),
                current: Some(redact_secrets(resolved_current)),
            }));
        }
        if let Some(rev) = revision.as_deref()
            && rev != resolved_current
        {
            return Err(InputError::Packet(PacketError::RevisionReplaced {
                requested: Some(redact_secrets(rev)),
                current: Some(redact_secrets(resolved_current)),
            }));
        }
    }

    input.current_revision = if args.contains_key("current_revision") {
        string(args, "current_revision")?
    } else {
        resolved.current_revision.or_else(|| revision.clone())
    };
    input.requested_revision = match (requested, revision) {
        (Some(requested), _) if Some(&requested) != input.current_revision.as_ref() => {
            Some(requested)
        }
        (_, Some(revision)) if Some(&revision) != input.current_revision.as_ref() => Some(revision),
        (requested, revision) => requested.or(revision),
    };
    if args.contains_key("replaced_by") {
        input.replaced_by = string(args, "replaced_by")?;
    }
    if args.contains_key("base") {
        input.base = string(args, "base")?;
    }
    if args.contains_key("failure_kind") {
        input.failure_kind = match string(args, "failure_kind")?.as_deref() {
            Some("ratchet") => FailureKind::Ratchet,
            Some("test") => FailureKind::Test,
            Some("conflict") => FailureKind::Conflict,
            Some("trunk_incident") => FailureKind::TrunkIncident,
            Some("other") | None => FailureKind::Other,
            _ => return Err(InputError::Invalid),
        };
    }
    if args.contains_key("signature") {
        input.signature = string(args, "signature")?;
    }
    if args.contains_key("log_excerpt") {
        input.log_excerpt = string(args, "log_excerpt")?.unwrap_or_default();
    }
    if args.contains_key("reproduction_command") {
        input.reproduction_command = string(args, "reproduction_command")?;
    }
    if args.contains_key("paths") {
        input.paths = strings(args, "paths")?;
    }
    if args.contains_key("checks") {
        input.checks = strings(args, "checks")?;
    }
    if args.contains_key("repository_text") {
        input.repository_text = string(args, "repository_text")?;
    }
    if args.contains_key("pr_body") {
        input.pr_body = string(args, "pr_body")?;
    }
    if args.contains_key("branch_name") {
        input.branch_name = string(args, "branch_name")?;
    }
    if args.contains_key("change_text") {
        input.change_text = string(args, "change_text")?;
    }
    if args.contains_key("commit_message") {
        input.commit_message = string(args, "commit_message")?;
    }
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
        if let Some(existing) = input.conflict.as_mut() {
            if args.contains_key("conflict_paths") {
                existing.paths = strings(args, "conflict_paths")?;
            }
            if package.is_some() {
                existing.ord_repair_package = package;
            }
        } else {
            return Err(InputError::Invalid);
        }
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

pub(crate) fn mcp_packet_json_with_sources(
    request: &str,
    store: Option<&SqliteStore>,
    replay: Option<&WhyReplay>,
) -> Result<String, InputError> {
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
    build_json_with_sources(args, None, None, store, replay)
}

fn build_json_with_sources(
    args: &Object<'_>,
    target: Option<&str>,
    max: Option<usize>,
    store: Option<&SqliteStore>,
    replay: Option<&WhyReplay>,
) -> Result<String, InputError> {
    let (input, configured_max) = packet_input(args, target, store, replay)?;
    let packet = build_packet(
        &input,
        max.or(configured_max).unwrap_or(DEFAULT_MAX_LOG_BYTES),
    )
    .map_err(InputError::Packet)?;
    Ok(serialize(&packet))
}

fn resolve_packet_input(
    target: &PacketTarget,
    store: Option<&SqliteStore>,
    replay: Option<&WhyReplay>,
) -> PacketInput {
    let mut base = match store {
        Some(store) => resolve_from_store(target, store),
        None => PacketInput::new(target.clone()),
    };
    if let Some(replay) = replay {
        let from_replay = replay.resolve_packet(target);
        merge_fallback(&mut base, from_replay);
    }
    base
}

fn merge_fallback(primary: &mut PacketInput, fallback: PacketInput) {
    if primary.current_revision.is_none() {
        primary.current_revision = fallback.current_revision;
    }
    if primary.replaced_by.is_none() {
        primary.replaced_by = fallback.replaced_by;
    }
    if primary.base.is_none() {
        primary.base = fallback.base;
    }
    if primary.failure_kind == FailureKind::Other && fallback.failure_kind != FailureKind::Other {
        primary.failure_kind = fallback.failure_kind;
    }
    if primary.signature.is_none() {
        primary.signature = fallback.signature;
    }
    if primary.log_excerpt.is_empty() && !fallback.log_excerpt.is_empty() {
        primary.log_excerpt = fallback.log_excerpt;
    }
    if primary.reproduction_command.is_none() {
        primary.reproduction_command = fallback.reproduction_command;
    }
    for path in fallback.paths {
        push_unique(&mut primary.paths, &path);
    }
    for check in fallback.checks {
        push_unique(&mut primary.checks, &check);
    }
    if primary.conflict.is_none() {
        primary.conflict = fallback.conflict;
    }
    if primary.repository_text.is_none() {
        primary.repository_text = fallback.repository_text;
    }
    if primary.pr_body.is_none() {
        primary.pr_body = fallback.pr_body;
    }
    if primary.branch_name.is_none() {
        primary.branch_name = fallback.branch_name;
    }
    if primary.change_text.is_none() {
        primary.change_text = fallback.change_text;
    }
    if primary.commit_message.is_none() {
        primary.commit_message = fallback.commit_message;
    }
}

fn resolve_from_store(target: &PacketTarget, store: &SqliteStore) -> PacketInput {
    match target {
        PacketTarget::Change(id) => resolve_change_from_store(id, store),
        PacketTarget::Incident(id) => resolve_incident_from_store(id, store),
    }
}

fn resolve_change_from_store(id: &str, store: &SqliteStore) -> PacketInput {
    let mut input = PacketInput::new(PacketTarget::Change(id.to_owned()));
    if id.trim().is_empty() {
        return input;
    }

    let changes = store
        .list_view_records(RecordKind::Change)
        .unwrap_or_default();
    let revisions = store
        .list_view_records(RecordKind::Revision)
        .unwrap_or_default();
    let checks = store
        .list_view_records(RecordKind::Check)
        .unwrap_or_default();

    let mut scope_fields: (Option<String>, Option<String>, Option<String>) = (None, None, None);

    if let Some((record, payload)) = find_matching_change(&changes, id) {
        apply_record_fields(&mut input, &payload, false);
        if scope_fields.0.is_none() {
            scope_fields.0 = json_str(&payload, &["provider"]);
        }
        if scope_fields.1.is_none() {
            scope_fields.1 = json_str(&payload, &["instance"]);
        }
        if scope_fields.2.is_none() {
            scope_fields.2 = json_str(&payload, &["repository", "repo"]);
        }
        let _ = record;
    }

    let mut matching_revisions: Vec<(&DerivedRecord, Value)> = revisions
        .iter()
        .filter_map(|rec| {
            let payload: Value = serde_json::from_str(&rec.payload).ok()?;
            let rev_oid = json_str(&payload, &["oid", "revision", "sha", "commit"])
                .unwrap_or_else(|| rec.id.clone());
            let matches_change = record_matches_change(rec, &payload, id);
            let matches_current = input
                .current_revision
                .as_deref()
                .is_some_and(|cur| cur == rev_oid || cur == rec.id);
            (matches_change || matches_current).then_some((rec, payload))
        })
        .collect();
    matching_revisions.sort_by_key(|(rec, payload)| {
        (
            json_u64(payload, &["index", "sequence"]).unwrap_or(0),
            json_u64(payload, &["timestamp_ms", "committed_at"]).unwrap_or(0),
            rec.source_seq,
        )
    });

    if input.current_revision.is_none()
        && let Some((latest_rec, latest_payload)) = matching_revisions.last()
    {
        input.current_revision = json_str(latest_payload, &["oid", "revision", "sha", "commit"])
            .or_else(|| Some(latest_rec.id.clone()));
    }

    if let Some(current_rev) = input.current_revision.clone()
        && let Some((_, rev_payload)) = matching_revisions.iter().rev().find(|(rec, payload)| {
            json_str(payload, &["oid", "revision", "sha", "commit"])
                .as_deref()
                .unwrap_or(rec.id.as_str())
                == current_rev
        })
    {
        apply_record_fields(&mut input, rev_payload, true);
    }

    enrich_from_checks_and_ci(&mut input, Some(id), &checks, store, &scope_fields);

    if let Some(current_rev) = input.current_revision.clone() {
        enrich_from_rehearsals(&mut input, &current_rev, &revisions, store);
    }

    input
}

fn resolve_incident_from_store(id: &str, store: &SqliteStore) -> PacketInput {
    let mut input = PacketInput::new(PacketTarget::Incident(id.to_owned()));
    if id.trim().is_empty() {
        return input;
    }

    let incidents = store
        .list_view_records(RecordKind::Incident)
        .unwrap_or_default();
    let checks = store
        .list_view_records(RecordKind::Check)
        .unwrap_or_default();

    let Some((_, payload)) = find_matching_incident(&incidents, id) else {
        return input;
    };

    apply_record_fields(&mut input, &payload, false);

    let status = json_str(&payload, &["status", "state"])
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let is_closed = matches!(status.as_str(), "closed" | "resolved");
    if input.failure_kind == FailureKind::Other && !is_closed {
        input.failure_kind = FailureKind::TrunkIncident;
    }
    if input.signature.is_none() && input.failure_kind == FailureKind::TrunkIncident {
        input.signature = Some("trunk incident".to_owned());
    }

    let scope_fields = (
        json_str(&payload, &["provider"]),
        json_str(&payload, &["instance"]),
        json_str(&payload, &["repository", "repo"]),
    );
    enrich_from_checks_and_ci(&mut input, None, &checks, store, &scope_fields);

    input
}

fn enrich_from_checks_and_ci(
    input: &mut PacketInput,
    change_id: Option<&str>,
    checks: &[DerivedRecord],
    store: &SqliteStore,
    scope_fields: &(Option<String>, Option<String>, Option<String>),
) {
    let current_rev = input.current_revision.clone();
    let mut matching_checks: Vec<(&DerivedRecord, Value)> = checks
        .iter()
        .filter_map(|rec| {
            let payload: Value = serde_json::from_str(&rec.payload).ok()?;
            let check_rev = json_str(
                &payload,
                &["revision", "oid", "head", "commit", "commit_oid"],
            );
            if let (Some(cur), Some(rev)) = (current_rev.as_deref(), check_rev.as_deref())
                && cur != rev
            {
                return None;
            }
            let matches_rev = current_rev
                .as_deref()
                .is_some_and(|cur| check_rev.as_deref() == Some(cur));
            let matches_change =
                change_id.is_some_and(|id| record_matches_change(rec, &payload, id));
            (matches_rev || matches_change).then_some((rec, payload))
        })
        .collect();
    matching_checks.sort_by_key(|(rec, payload)| {
        (
            json_u64(payload, &["completed_at", "timestamp_ms"]).unwrap_or(0),
            rec.source_seq,
        )
    });

    let mut failed_check_names = Vec::new();
    let mut all_check_names = Vec::new();
    for (_, payload) in &matching_checks {
        if let Some(name) = json_str(payload, &["name", "check", "check_name"]) {
            push_unique(&mut all_check_names, &name);
            if is_failing_check(payload) {
                push_unique(&mut failed_check_names, &name);
            }
        }
        if input.base.is_none() {
            input.base = json_str(payload, &["base", "base_oid", "base_sha"]);
        }
        if is_failing_check(payload) {
            if let Some(kind) = json_str(payload, &["failure_kind"])
                .as_deref()
                .and_then(parse_failure_kind)
            {
                if input.failure_kind == FailureKind::Other {
                    input.failure_kind = kind;
                }
            } else if input.failure_kind == FailureKind::Other {
                let name = json_str(payload, &["name", "check", "check_name"]);
                let sig = json_str(payload, &["signature", "detail", "summary"]);
                let is_ratchet = [name.as_deref(), sig.as_deref()]
                    .into_iter()
                    .flatten()
                    .any(|s| s.to_ascii_lowercase().contains("ratchet"));
                input.failure_kind = if is_ratchet {
                    FailureKind::Ratchet
                } else {
                    FailureKind::Test
                };
            }
            if input.signature.is_none() {
                input.signature =
                    json_str(payload, &["signature", "detail", "summary"]).or_else(|| {
                        json_str(payload, &["name", "check", "check_name"]).map(|name| {
                            let conclusion = json_str(payload, &["conclusion", "status", "state"])
                                .unwrap_or_else(|| "failure".to_owned());
                            format!("{name}: {conclusion}")
                        })
                    });
            }
            if input.reproduction_command.is_none() {
                input.reproduction_command = json_str(
                    payload,
                    &["reproduction_command", "repro_command", "command"],
                );
            }
            if input.log_excerpt.is_empty()
                && let Some(log) = json_str(payload, &["log_excerpt", "log", "output", "detail"])
            {
                input.log_excerpt = log;
            }
            for path in json_str_list(payload, &["paths"]) {
                push_unique(&mut input.paths, &path);
            }
        }
    }

    if let Some(cur_rev) = current_rev.as_deref() {
        let mut ci_results = match scope_fields {
            (Some(provider), Some(instance), Some(repository)) => store
                .list_ci_results(CiScope {
                    provider,
                    instance,
                    repository,
                })
                .unwrap_or_default()
                .into_iter()
                .filter(|r| r.binding.commit.as_deref() == Some(cur_rev))
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        };
        if ci_results.is_empty() {
            ci_results = store
                .list_ci_results_for_commit(cur_rev)
                .unwrap_or_default();
        }
        for result in &ci_results {
            if input.base.is_none()
                && let Some(base) = &result.binding.base
                && !base.trim().is_empty()
            {
                input.base = Some(base.clone());
            }
            let failed = result
                .conclusion
                .as_deref()
                .is_some_and(is_failing_conclusion);
            if let Some(check) = &result.binding.check {
                push_unique(&mut all_check_names, check);
                if failed {
                    push_unique(&mut failed_check_names, check);
                }
            }
            if failed {
                if input.failure_kind == FailureKind::Other {
                    let is_ratchet = result
                        .binding
                        .check
                        .as_deref()
                        .is_some_and(|c| c.to_ascii_lowercase().contains("ratchet"));
                    input.failure_kind = if is_ratchet {
                        FailureKind::Ratchet
                    } else {
                        FailureKind::Test
                    };
                }
                if input.signature.is_none()
                    && let Some(check) = &result.binding.check
                {
                    let conclusion = result.conclusion.as_deref().unwrap_or("failure");
                    input.signature = Some(format!("{check}: {conclusion}"));
                }
            }
        }
    }

    for check in failed_check_names {
        push_unique(&mut input.checks, &check);
    }
    for check in all_check_names {
        push_unique(&mut input.checks, &check);
    }
}

fn enrich_from_rehearsals(
    input: &mut PacketInput,
    current_rev: &str,
    revisions: &[DerivedRecord],
    store: &SqliteStore,
) {
    let rehearsals = store
        .list_rehearsals_for_commit(current_rev)
        .unwrap_or_default();
    let Some(conflict_rec) = rehearsals
        .iter()
        .find(|rec| !rec.merge.clean && !rec.merge.conflict_paths.is_empty())
    else {
        return;
    };
    for path in &conflict_rec.merge.conflict_paths {
        push_unique(&mut input.paths, path);
    }
    if input.base.is_none() && conflict_rec.kind == RehearsalKind::Trunk {
        let other = if conflict_rec.left_commit == current_rev {
            &conflict_rec.right_commit
        } else {
            &conflict_rec.left_commit
        };
        if !other.is_empty() {
            input.base = Some(other.clone());
        }
    }
    if input.conflict.is_none() {
        let other_change = match conflict_rec.kind {
            RehearsalKind::Trunk => "main".to_owned(),
            RehearsalKind::Pair => {
                let other_oid = if conflict_rec.left_commit == current_rev {
                    &conflict_rec.right_commit
                } else {
                    &conflict_rec.left_commit
                };
                find_change_for_revision(revisions, other_oid).unwrap_or_else(|| other_oid.clone())
            }
        };
        input.conflict = Some(ConflictContext {
            other_change,
            paths: conflict_rec.merge.conflict_paths.clone(),
            ord_repair_package: None,
        });
    }
    if input.failure_kind == FailureKind::Other {
        input.failure_kind = FailureKind::Conflict;
    }
    if input.signature.is_none() {
        input.signature = Some(
            match conflict_rec.kind {
                RehearsalKind::Trunk => "conflict with trunk",
                RehearsalKind::Pair => "merge conflict",
            }
            .to_owned(),
        );
    }
}

fn find_change_for_revision(revisions: &[DerivedRecord], oid: &str) -> Option<String> {
    revisions.iter().find_map(|rec| {
        let payload: Value = serde_json::from_str(&rec.payload).ok()?;
        let rev_oid = json_str(&payload, &["oid", "revision", "sha", "commit"])
            .unwrap_or_else(|| rec.id.clone());
        (rev_oid == oid)
            .then(|| json_str(&payload, &["change", "change_id", "pr", "number"]))
            .flatten()
    })
}

fn apply_record_fields(input: &mut PacketInput, payload: &Value, fill_only: bool) {
    let set_opt = |dst: &mut Option<String>, val: Option<String>| {
        if let Some(val) = val
            && (!fill_only || dst.is_none())
        {
            *dst = Some(val);
        }
    };
    set_opt(
        &mut input.current_revision,
        json_str(
            payload,
            &[
                "current_revision",
                "head_revision",
                "head_oid",
                "head_sha",
                "revision",
                "oid",
                "commit",
            ],
        ),
    );
    set_opt(&mut input.replaced_by, json_str(payload, &["replaced_by"]));
    set_opt(
        &mut input.base,
        json_str(
            payload,
            &[
                "base",
                "base_oid",
                "base_sha",
                "base_revision",
                "last_good_oid",
            ],
        ),
    );
    if let Some(kind) = json_str(payload, &["failure_kind"])
        .as_deref()
        .and_then(parse_failure_kind)
        && (!fill_only || input.failure_kind == FailureKind::Other)
    {
        input.failure_kind = kind;
    }
    set_opt(
        &mut input.signature,
        json_str(payload, &["signature", "detail"]),
    );
    if let Some(log) = json_str(payload, &["log_excerpt", "log"])
        && (!fill_only || input.log_excerpt.is_empty())
    {
        input.log_excerpt = log;
    }
    set_opt(
        &mut input.reproduction_command,
        json_str(payload, &["reproduction_command", "repro_command"]),
    );
    for path in json_str_list(payload, &["paths", "ratchet_files"]) {
        push_unique(&mut input.paths, &path);
    }
    for check in json_str_list(payload, &["checks"]) {
        push_unique(&mut input.checks, &check);
    }
    set_opt(
        &mut input.repository_text,
        json_str(payload, &["repository_text"]),
    );
    set_opt(&mut input.pr_body, json_str(payload, &["pr_body", "body"]));
    set_opt(
        &mut input.branch_name,
        json_str(payload, &["branch_name", "branch", "head_ref"]),
    );
    set_opt(
        &mut input.change_text,
        json_str(payload, &["change_text", "title", "summary"]),
    );
    if !fill_only || input.conflict.is_none() {
        if let Some(conflict_obj) = payload.get("conflict").and_then(Value::as_object) {
            let conflict_val = Value::Object(conflict_obj.clone());
            if let Some(other_change) = json_str(&conflict_val, &["other_change", "other"]) {
                let paths = json_str_list(&conflict_val, &["paths"]);
                let paths = if paths.is_empty() {
                    input.paths.clone()
                } else {
                    paths
                };
                let ord_repair_package = conflict_val
                    .get("ord_repair_package")
                    .and_then(value_to_repair_package);
                input.conflict = Some(ConflictContext {
                    other_change,
                    paths,
                    ord_repair_package,
                });
            }
        } else if let Some(other_change) = json_str(payload, &["other_change"]) {
            let paths = json_str_list(payload, &["conflict_paths"]);
            let paths = if paths.is_empty() {
                input.paths.clone()
            } else {
                paths
            };
            let ord_repair_package = payload
                .get("ord_repair_package")
                .and_then(value_to_repair_package);
            input.conflict = Some(ConflictContext {
                other_change,
                paths,
                ord_repair_package,
            });
        }
    }
}

fn value_to_repair_package(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(text) => parse(text)
            .and_then(|parsed| repair_package(&parsed).ok())
            .or_else(|| Some(text.clone())),
        other => {
            let raw = other.to_string();
            parse(&raw)
                .and_then(|parsed| repair_package(&parsed).ok())
                .or(Some(raw))
        }
    }
}

fn find_matching_change<'a>(
    records: &'a [DerivedRecord],
    target_id: &str,
) -> Option<(&'a DerivedRecord, Value)> {
    let parsed: Vec<(&DerivedRecord, Value)> = records
        .iter()
        .filter_map(|rec| Some((rec, serde_json::from_str::<Value>(&rec.payload).ok()?)))
        .collect();
    if let Some(exact) = parsed.iter().find(|(rec, _)| rec.id == target_id) {
        return Some((exact.0, exact.1.clone()));
    }
    parsed
        .into_iter()
        .find(|(rec, payload)| record_matches_change(rec, payload, target_id))
}

fn find_matching_incident<'a>(
    records: &'a [DerivedRecord],
    target_id: &str,
) -> Option<(&'a DerivedRecord, Value)> {
    let parsed: Vec<(&DerivedRecord, Value)> = records
        .iter()
        .filter_map(|rec| Some((rec, serde_json::from_str::<Value>(&rec.payload).ok()?)))
        .collect();
    if let Some(exact) = parsed.iter().find(|(rec, _)| rec.id == target_id) {
        return Some((exact.0, exact.1.clone()));
    }
    let needle = target_id.trim();
    if matches!(needle, "trunk" | "current" | "open") {
        return parsed.into_iter().rev().find(|(_, payload)| {
            let status = json_str(payload, &["status", "state"])
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            !matches!(status.as_str(), "closed" | "resolved")
        });
    }
    parsed.into_iter().find(|(rec, payload)| {
        let stripped = needle.strip_prefix("incident:").unwrap_or(needle);
        rec.id == stripped
            || json_str(payload, &["id", "incident", "incident_id"]).as_deref() == Some(stripped)
            || json_str(payload, &["oid", "revision", "commit"]).as_deref() == Some(stripped)
    })
}

fn record_matches_change(rec: &DerivedRecord, payload: &Value, target_id: &str) -> bool {
    let norm_target = normalize_change_id(target_id);
    if normalize_change_id(&rec.id) == norm_target {
        return true;
    }
    for key in ["change", "change_id", "id", "pr", "number"] {
        if let Some(val) = payload.get(key) {
            match val {
                Value::String(s) if normalize_change_id(s) == norm_target => return true,
                Value::Number(n) if n.to_string() == norm_target => return true,
                _ => {}
            }
        }
    }
    false
}

fn normalize_change_id(id: &str) -> &str {
    let trimmed = id.trim();
    trimmed
        .strip_prefix('#')
        .or_else(|| trimmed.strip_prefix("pr-"))
        .or_else(|| trimmed.strip_prefix("change:"))
        .unwrap_or(trimmed)
}

fn json_str(value: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        match value.get(*key) {
            Some(Value::String(s)) if !s.trim().is_empty() => return Some(s.clone()),
            Some(Value::Number(n)) => return Some(n.to_string()),
            _ => {}
        }
    }
    None
}

fn json_u64(value: &Value, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(Value::as_u64))
}

fn json_str_list(value: &Value, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for key in keys {
        if let Some(items) = value.get(*key).and_then(Value::as_array) {
            for item in items {
                if let Some(s) = item.as_str() {
                    push_unique(&mut out, s);
                }
            }
        }
    }
    out
}

fn is_failing_check(payload: &Value) -> bool {
    if payload.get("failed").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    json_str(payload, &["conclusion", "status", "state"])
        .as_deref()
        .is_some_and(is_failing_conclusion)
}

fn is_failing_conclusion(conclusion: &str) -> bool {
    matches!(
        conclusion.to_ascii_lowercase().as_str(),
        "failure" | "failed" | "timed_out" | "error" | "action_required"
    )
}

fn parse_failure_kind(value: &str) -> Option<FailureKind> {
    match value {
        "ratchet" => Some(FailureKind::Ratchet),
        "test" => Some(FailureKind::Test),
        "conflict" => Some(FailureKind::Conflict),
        "trunk_incident" => Some(FailureKind::TrunkIncident),
        "other" => Some(FailureKind::Other),
        _ => None,
    }
}

fn push_unique(items: &mut Vec<String>, value: &str) {
    if !value.trim().is_empty() && !items.iter().any(|existing| existing == value) {
        items.push(value.to_owned());
    }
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

    fn seed_store() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("supremal.db");
        let mut store = SqliteStore::open(&db).unwrap();
        let seq = store
            .append_observation(&forge_store::ObservationInput {
                provider: "github".into(),
                instance: "github.com".into(),
                account: "bot".into(),
                native_id: "pr:4791".into(),
                observed_at_ms: 1_700_000_000_000,
                occurred_at_ms: 1_700_000_000_000,
                payload_digest: "digest-4791".into(),
                payload: "{}".into(),
            })
            .unwrap()
            .unwrap();
        let rev_old = "a".repeat(40);
        let rev_new = "b".repeat(40);
        let base_oid = "c".repeat(40);
        let fake_token = concat!("ghp_", "mockStoreToken1234567890");
        store
            .rebuild_views(1, |_| {
                vec![
                    DerivedRecord {
                        kind: RecordKind::Change,
                        id: "4791".into(),
                        source_seq: seq,
                        payload: serde_json::json!({
                            "number": 4791,
                            "provider": "github",
                            "instance": "github.com",
                            "repository": "Ordinality-Labs/supremal",
                            "branch_name": "fix-packet-resolver",
                            "pr_body": format!("Do not leak {fake_token}"),
                        })
                        .to_string(),
                    },
                    DerivedRecord {
                        kind: RecordKind::Revision,
                        id: rev_old.clone(),
                        source_seq: seq,
                        payload: serde_json::json!({
                            "change": "4791",
                            "index": 0,
                            "oid": rev_old,
                            "base": base_oid,
                        })
                        .to_string(),
                    },
                    DerivedRecord {
                        kind: RecordKind::Revision,
                        id: rev_new.clone(),
                        source_seq: seq,
                        payload: serde_json::json!({
                            "change": "4791",
                            "index": 1,
                            "oid": rev_new,
                            "base": base_oid,
                        })
                        .to_string(),
                    },
                    DerivedRecord {
                        kind: RecordKind::Check,
                        id: "chk-4791-old".into(),
                        source_seq: seq,
                        payload: serde_json::json!({
                            "change": "4791",
                            "revision": rev_old,
                            "name": "stale-check",
                            "conclusion": "FAILURE",
                            "signature": "stale failure",
                            "reproduction_command": "cargo test stale",
                        })
                        .to_string(),
                    },
                    DerivedRecord {
                        kind: RecordKind::Check,
                        id: "chk-4791-new".into(),
                        source_seq: seq,
                        payload: serde_json::json!({
                            "change": "4791",
                            "revision": rev_new,
                            "name": "check (linux)",
                            "conclusion": "FAILURE",
                            "signature": "test_packet_resolution failed",
                            "reproduction_command": "cargo test --locked -p forge-server",
                            "log_excerpt": format!("failed with token {fake_token}"),
                            "paths": ["crates/forge-server/src/packet.rs"],
                        })
                        .to_string(),
                    },
                    DerivedRecord {
                        kind: RecordKind::Change,
                        id: "4792".into(),
                        source_seq: seq,
                        payload: serde_json::json!({
                            "number": 4792,
                            "current_revision": "d".repeat(40),
                        })
                        .to_string(),
                    },
                    DerivedRecord {
                        kind: RecordKind::Incident,
                        id: "inc-trunk-1".into(),
                        source_seq: seq,
                        payload: serde_json::json!({
                            "id": "inc-trunk-1",
                            "status": "open",
                            "revision": rev_new,
                            "base": base_oid,
                            "signature": "trunk ratchet broken",
                            "reproduction_command": "cargo test --locked --workspace",
                            "checks": ["check (linux)"],
                            "ratchet_files": ["scripts/ratchet.json"],
                        })
                        .to_string(),
                    },
                ]
            })
            .unwrap();
        store
            .append_ci_result(
                CiScope {
                    provider: "github",
                    instance: "github.com",
                    repository: "Ordinality-Labs/supremal",
                },
                &forge_core::ci_evidence::CiResult {
                    binding: forge_core::ci_evidence::CheckBinding {
                        tree: Some("e".repeat(40)),
                        commit: Some(rev_new.clone()),
                        base: Some(base_oid.clone()),
                        check: Some("clippy".into()),
                        workflow_digest: None,
                        environment: None,
                        reporter: Some("github-actions".into()),
                    },
                    reporter_trust: forge_core::ci_evidence::ReporterTrust::Trusted,
                    attempt: Some(1),
                    conclusion: Some("success".into()),
                },
            )
            .unwrap();
        store
            .put_rehearsal_batch([(
                forge_store::RehearsalKey {
                    kind: RehearsalKind::Trunk,
                    left_commit: &base_oid,
                    right_commit: &rev_new,
                    attributes: "",
                },
                &forge_store::CachedMerge {
                    clean: false,
                    tree_oid: None,
                    conflict_paths: vec!["crates/forge-server/src/mcp.rs".into()],
                    computed_at_ms: 1_700_000_001_000,
                },
            )])
            .unwrap();
        (dir, db)
    }

    #[test]
    fn resolves_complete_change_packet_from_store_tables_and_rehearsals() {
        let (_dir, db) = seed_store();
        let readonly = SqliteStore::open_readonly(&db).unwrap();
        let raw =
            packet_json_with_sources("{}", Some("4791"), None, Some(&readonly), None).unwrap();
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["step"], "repair");
        assert_eq!(parsed["target_kind"], "change");
        assert_eq!(parsed["revision"], "b".repeat(40));
        assert_eq!(parsed["base"], "c".repeat(40));
        assert_eq!(parsed["signature"], "test_packet_resolution failed");
        assert_eq!(
            parsed["reproduction_command"],
            "cargo test --locked -p forge-server"
        );
        let checks: Vec<&str> = parsed["checks"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(checks.contains(&"check (linux)"));
        assert!(checks.contains(&"clippy"));
        assert!(!checks.contains(&"stale-check"));
        let paths: Vec<&str> = parsed["paths"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(paths.contains(&"crates/forge-server/src/packet.rs"));
        assert!(paths.contains(&"crates/forge-server/src/mcp.rs"));
        assert_eq!(parsed["conflict"]["other_change"], "other_change");
        assert!(!raw.contains("mockStoreToken1234567890"));
        assert!(raw.contains("[REDACTED]"));
    }

    #[test]
    fn resolves_open_trunk_incident_from_store_with_branch_protection() {
        let (_dir, db) = seed_store();
        let readonly = SqliteStore::open_readonly(&db).unwrap();
        let raw = packet_json_with_sources(
            "{}",
            Some("incident:inc-trunk-1"),
            None,
            Some(&readonly),
            None,
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["step"], "repair");
        assert_eq!(parsed["target_kind"], "incident");
        assert_eq!(parsed["failure_kind"], "trunk_incident");
        assert_eq!(parsed["do_not_push"], true);
        assert!(
            parsed["do_not"]
                .to_string()
                .contains("leave their branches alone")
        );
    }

    #[test]
    fn resolves_change_and_incident_packets_from_why_replay() {
        let log = concat!(
            r#"{"timestamp_ms":1000,"sequence":1,"kind":"main","oid":"base0001","ratchet_broken":false}"#,
            "\n",
            r#"{"timestamp_ms":2000,"sequence":2,"kind":"revision","number":4791,"index":0,"oid":"rev0001"}"#,
            "\n",
            r#"{"timestamp_ms":3000,"sequence":3,"kind":"pr_check","number":4791,"index":0,"name":"check (linux)","conclusion":"FAILURE","signature":"unit test failed","reproduction_command":"cargo test --locked -p forge-server","paths":["crates/forge-server/src/packet.rs"]}"#,
            "\n",
            r#"{"timestamp_ms":4000,"sequence":4,"kind":"main","oid":"broken01","landing_pr":4568,"ratchet_broken":true,"ratchet_files":["scripts/ratchet.json"],"reproduction_command":"python3 scripts/check-ratchet.py","checks":["check (linux)"]}"#,
            "\n",
        );
        let replay = WhyReplay::read(std::io::Cursor::new(log)).unwrap();

        let change_raw =
            packet_json_with_sources("{}", Some("4791"), None, None, Some(&replay)).unwrap();
        let change: Value = serde_json::from_str(&change_raw).unwrap();
        assert_eq!(change["step"], "repair");
        assert_eq!(change["revision"], "rev0001");
        assert_eq!(change["base"], "base0001");
        assert_eq!(change["signature"], "unit test failed");
        assert_eq!(
            change["reproduction_command"],
            "cargo test --locked -p forge-server"
        );
        assert_eq!(change["checks"], serde_json::json!(["check (linux)"]));

        let inc_raw =
            packet_json_with_sources("{}", Some("incident:4568"), None, None, Some(&replay))
                .unwrap();
        let inc: Value = serde_json::from_str(&inc_raw).unwrap();
        assert_eq!(inc["step"], "repair");
        assert_eq!(inc["target_kind"], "incident");
        assert_eq!(inc["revision"], "broken01");
        assert_eq!(inc["base"], "base0001");
        assert_eq!(inc["do_not_push"], true);
        assert!(
            inc["do_not"]
                .to_string()
                .contains("leave their branches alone")
        );
    }

    #[test]
    fn overrides_resolved_fields_and_rejects_stale_requested_revision() {
        let (_dir, db) = seed_store();
        let readonly = SqliteStore::open_readonly(&db).unwrap();

        let overridden_raw = packet_json_with_sources(
            r#"{"signature":"caller override signature"}"#,
            Some("4791"),
            None,
            Some(&readonly),
            None,
        )
        .unwrap();
        let overridden: Value = serde_json::from_str(&overridden_raw).unwrap();
        assert_eq!(overridden["step"], "repair");
        assert_eq!(overridden["revision"], "b".repeat(40));
        assert_eq!(overridden["signature"], "caller override signature");

        let stale = packet_json_with_sources(
            &format!(r#"{{"requested_revision":"{}"}}"#, "a".repeat(40)),
            Some("4791"),
            None,
            Some(&readonly),
            None,
        )
        .unwrap_err();
        assert!(matches!(
            stale,
            InputError::Packet(PacketError::RevisionReplaced {
                requested: Some(req),
                current: Some(cur),
            }) if req == "a".repeat(40) && cur == "b".repeat(40)
        ));
    }

    #[test]
    fn returns_unknown_for_missing_or_incomplete_local_state() {
        let (_dir, db) = seed_store();
        let readonly = SqliteStore::open_readonly(&db).unwrap();

        for target in ["9999", "4792"] {
            let raw =
                packet_json_with_sources("{}", Some(target), None, Some(&readonly), None).unwrap();
            let parsed: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(parsed["step"], "unknown");
            assert_eq!(parsed["reason_code"], "data_missing_or_stale");
        }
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
