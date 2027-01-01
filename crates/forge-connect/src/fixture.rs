//! Clean provider responses before saving them as replay fixtures.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value, json};

use crate::github::{
    contract_list_query, execute_scoped_graphql, valid_github_host, viewer_matches_account,
};
use crate::mergify::{live_status_url, mergify_repository, record_live_status};
use crate::{
    ConnectorScope, DEFAULT_MERGIFY_API_VERSION, GraphQlTransport, ListChangedRequest,
    MergifyHttpResponse, MergifyHttpTransport,
};

/// Current schema version for recorded HTTP fixture envelopes.
pub const FIXTURE_ENVELOPE_VERSION: u32 = 1;

const REDACTED: &str = "[REDACTED]";
const SENSITIVE_HEADERS: [&str; 4] = ["authorization", "cookie", "set-cookie", "x-api-key"];

/// Versioned HTTP response envelope for recorded replay fixtures.
///
/// Stores HTTP status, selected non-secret headers, redacted JSON body, and
/// optional offline-cache metadata (`cached_at_ms`, `offline_reason`) for
/// deterministic `Stale` replay. Plain JSON payloads without
/// `fixture_envelope_version` are transparently accepted as HTTP 200 envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureEnvelope {
    pub version: u32,
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
    pub cached_at_ms: Option<i64>,
    pub offline_reason: Option<String>,
}

impl FixtureEnvelope {
    /// Construct a versioned fixture envelope from status, headers, and body.
    pub fn new(status: u16, headers: BTreeMap<String, String>, body: Value) -> Self {
        Self {
            version: FIXTURE_ENVELOPE_VERSION,
            status,
            headers,
            body,
            cached_at_ms: None,
            offline_reason: None,
        }
    }

    /// Parse either a versioned fixture envelope or a legacy plain JSON payload.
    pub fn parse_json(raw: &str) -> Result<Self, FixtureError> {
        let value = parse(raw)?;
        Self::from_value(&value)
    }

    /// Decode a versioned fixture envelope, or wrap a plain JSON payload as HTTP 200.
    pub fn from_value(value: &Value) -> Result<Self, FixtureError> {
        let Some(object) = value.as_object() else {
            return Ok(Self::new(200, BTreeMap::new(), value.clone()));
        };
        let Some(version_value) = object.get("fixture_envelope_version") else {
            return Ok(Self::new(200, BTreeMap::new(), value.clone()));
        };
        let version = version_value
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v == FIXTURE_ENVELOPE_VERSION)
            .ok_or(FixtureError::InvalidResponse)?;
        let status = object
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|s| u16::try_from(s).ok())
            .filter(|s| (100..600).contains(s))
            .ok_or(FixtureError::InvalidResponse)?;
        let mut headers = BTreeMap::new();
        if let Some(raw_headers) = object.get("headers") {
            let map = raw_headers
                .as_object()
                .ok_or(FixtureError::InvalidResponse)?;
            for (name, val) in map {
                let text = val.as_str().ok_or(FixtureError::InvalidResponse)?;
                if !sensitive_header(name) {
                    headers.insert(name.to_ascii_lowercase(), text.to_owned());
                }
            }
        }
        let body = object
            .get("body")
            .cloned()
            .ok_or(FixtureError::InvalidResponse)?;
        let cached_at_ms = match object.get("cached_at_ms") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_i64().ok_or(FixtureError::InvalidResponse)?),
        };
        let offline_reason = match object.get("offline_reason") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_str().ok_or(FixtureError::InvalidResponse)?.to_owned()),
        };
        Ok(Self {
            version,
            status,
            headers,
            body,
            cached_at_ms,
            offline_reason,
        })
    }

    /// Serialize this envelope as a JSON object.
    pub fn to_value(&self) -> Value {
        let mut headers = Map::new();
        for (name, value) in &self.headers {
            if !sensitive_header(name) {
                headers.insert(name.to_ascii_lowercase(), Value::String(value.clone()));
            }
        }
        let mut map = Map::new();
        map.insert("fixture_envelope_version".to_owned(), json!(self.version));
        map.insert("status".to_owned(), json!(self.status));
        map.insert("headers".to_owned(), Value::Object(headers));
        map.insert("body".to_owned(), self.body.clone());
        if let Some(cached_at_ms) = self.cached_at_ms {
            map.insert("cached_at_ms".to_owned(), json!(cached_at_ms));
        }
        if let Some(reason) = &self.offline_reason {
            map.insert("offline_reason".to_owned(), Value::String(reason.clone()));
        }
        Value::Object(map)
    }

    /// Render the inner JSON body as a string for GraphQL or REST replay.
    pub fn body_json(&self) -> String {
        self.body.to_string()
    }

    /// Convert this envelope into a [`MergifyHttpResponse`] for offline replay.
    pub fn to_mergify_response(&self) -> MergifyHttpResponse {
        let retry_after_seconds = self
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
            .and_then(|(_, v)| v.trim().parse::<u64>().ok());
        MergifyHttpResponse {
            status: self.status,
            body: self.body_json(),
            headers: self.headers.clone(),
            retry_after_seconds,
        }
    }
}

static PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
    )
    .expect("valid private key pattern")
});
static HEADER_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?im)(^[ \t]*(?:authorization|cookie|set-cookie|x-api-key)[ \t]*:[ \t]*)[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*",
    )
    .expect("valid header pattern")
});
static EXPOSED_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:gh[pousr]_|github_pat_|glpat-)[A-Za-z0-9_-]+",
        r"|(?i:\bbearer[ \t]+)[A-Za-z0-9._~+/=-]+",
        r"|[A-Za-z0-9.!#$%&'*+/=?^_{}|~\x60-]+@",
        r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
    ))
    .expect("valid exposed value pattern")
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixtureError {
    InvalidJson { line: usize, column: usize },
    InvalidScope(&'static str),
    Transport(&'static str),
    InvalidResponse,
}

impl fmt::Display for FixtureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson { line, column } => {
                write!(f, "invalid fixture JSON at line {line}, column {column}")
            }
            Self::InvalidScope(reason) => f.write_str(reason),
            Self::Transport(provider) => write!(f, "could not record a response from {provider}"),
            Self::InvalidResponse => f.write_str("provider did not return a replayable response"),
        }
    }
}

impl std::error::Error for FixtureError {}

/// Clean a JSON document without writing or logging the unredacted input.
pub fn clean_fixture_json(raw: &str) -> Result<Value, FixtureError> {
    let mut value = parse(raw)?;
    clean_fixture_value(&mut value);
    Ok(value)
}

/// Redact known secret patterns while retaining the document's provider shape.
/// Review cleaned fixtures before publishing; this is not a general PII filter.
pub fn clean_fixture_value(value: &mut Value) {
    clean(value, None, false);
}

fn parse(raw: &str) -> Result<Value, FixtureError> {
    serde_json::from_str(raw).map_err(|error| FixtureError::InvalidJson {
        line: error.line(),
        column: error.column(),
    })
}

fn sensitive_header(name: &str) -> bool {
    SENSITIVE_HEADERS
        .iter()
        .any(|key| name.trim().eq_ignore_ascii_case(key))
}

fn clean(value: &mut Value, credential: Option<&str>, in_headers: bool) {
    match value {
        Value::Object(fields) => {
            let header_entry = fields
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(sensitive_header);
            for (key, value) in fields {
                if sensitive_header(key) || (header_entry && key == "value") {
                    *value = Value::String(REDACTED.to_owned());
                } else {
                    let key = key.to_ascii_lowercase();
                    clean(
                        value,
                        credential,
                        key.contains("header") && !key.ends_with("names"),
                    );
                }
            }
        }
        Value::Array(items) => {
            if in_headers
                && let [Value::String(header), value] = items.as_mut_slice()
                && sensitive_header(header)
            {
                *value = Value::String(REDACTED.to_owned());
                return;
            }
            for item in items {
                clean(item, credential, in_headers);
            }
        }
        Value::String(text) => {
            if let Some(credential) = credential {
                *text = text.replace(credential, REDACTED);
            }
            let without_key = PRIVATE_KEY.replace_all(text, REDACTED);
            let without_header = HEADER_LINE.replace_all(&without_key, "$1[REDACTED]");
            if let std::borrow::Cow::Owned(cleaned) =
                EXPOSED_VALUE.replace_all(&without_header, REDACTED)
            {
                *text = cleaned;
            } else if let std::borrow::Cow::Owned(cleaned) = without_header {
                *text = cleaned;
            } else if let std::borrow::Cow::Owned(cleaned) = without_key {
                *text = cleaned;
            }
        }
        _ => {}
    }
}

/// Record a single GitHub GraphQL change page as an unchanged response envelope
/// apart from redaction. The cursor can be omitted to capture the first page.
pub fn record_github_fixture(
    transport: &mut impl GraphQlTransport,
    scope: &ConnectorScope,
    request: &ListChangedRequest,
) -> Result<Value, FixtureError> {
    if !valid_github_host(&scope.host) {
        return Err(FixtureError::InvalidScope("invalid GitHub host"));
    }
    let query = contract_list_query(scope, request).map_err(FixtureError::InvalidScope)?;
    let raw = execute_scoped_graphql(transport, scope, &query)
        .map_err(|_| FixtureError::Transport("GitHub"))?;
    let mut value = parse(&raw)?;
    if !value.is_object() {
        return Err(FixtureError::InvalidResponse);
    }
    if transport.account_id().is_none()
        && let Some(account) = &scope.account
        && !viewer_matches_account(&value["data"]["viewer"], account)
    {
        return Err(FixtureError::InvalidScope(
            "authenticated GitHub account does not match the selected account",
        ));
    }
    clean_fixture_value(&mut value);
    Ok(value)
}

/// Record a Mergify live queue snapshot (including HTTP 4xx/5xx JSON error
/// responses) as a cleaned versioned fixture envelope.
pub fn record_mergify_fixture(
    transport: &mut impl MergifyHttpTransport,
    scope: &ConnectorScope,
) -> Result<Value, FixtureError> {
    let (owner, repo) = fixture_mergify_repository(scope)?;
    let response = transport
        .get(&live_status_url(owner, repo), DEFAULT_MERGIFY_API_VERSION)
        .map_err(|_| FixtureError::Transport("Mergify"))?;
    clean_mergify_response(&response, None)
}

/// Record the same snapshot over HTTPS using a queue-read key. The credential
/// is not placed in the command line, fixture, or diagnostic output.
pub fn record_mergify_fixture_with_key(
    key: &str,
    scope: &ConnectorScope,
) -> Result<Value, FixtureError> {
    let (owner, repo) = fixture_mergify_repository(scope)?;
    let response =
        record_live_status(key, owner, repo).map_err(|_| FixtureError::Transport("Mergify"))?;
    clean_mergify_response(&response, Some(key))
}

fn fixture_mergify_repository(scope: &ConnectorScope) -> Result<(&str, &str), FixtureError> {
    mergify_repository(scope).ok_or(FixtureError::InvalidScope(
        "Mergify requires an api.mergify.com owner/repository scope",
    ))
}

fn clean_mergify_response(
    response: &MergifyHttpResponse,
    credential: Option<&str>,
) -> Result<Value, FixtureError> {
    if !(100..600).contains(&response.status) {
        return Err(FixtureError::InvalidResponse);
    }
    let body = parse(&response.body)?;
    if !body.is_object() {
        return Err(FixtureError::InvalidResponse);
    }
    let mut headers = BTreeMap::new();
    for (name, value) in &response.headers {
        let lower = name.trim().to_ascii_lowercase();
        if !sensitive_header(&lower) {
            headers.insert(lower, value.clone());
        }
    }
    if let Some(seconds) = response.retry_after_seconds {
        headers
            .entry("retry-after".to_owned())
            .or_insert_with(|| seconds.to_string());
    }
    let mut envelope = FixtureEnvelope::new(response.status, headers, body).to_value();
    clean(&mut envelope, credential, false);
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_header_objects_tuples_and_multiline_text() {
        let mut value = json!({
            "headers": {
                "aUtHoRiZaTiOn": "Basic example",
                "Cookie": "session=cookie-value",
                "SET-COOKIE": ["session=first", "other=second"],
                "X-API-Key": "opaque-id",
                "Content-Type": "application/json"
            },
            "capture": {"headers": [
                {"name":"Authorization", "value":"custom secret", "extra":false},
                ["X-API-Key", "another opaque secret"]
            ]},
            "text": "HTTP/1.1 200 OK\r\nSet-Cookie: session=abcd\r\n\tfolded value\r\nX-Response: ok"
        });
        clean_fixture_value(&mut value);
        assert_eq!(
            value,
            json!({
                "headers": {
                    "aUtHoRiZaTiOn": REDACTED, "Cookie": REDACTED, "SET-COOKIE": REDACTED,
                    "X-API-Key": REDACTED, "Content-Type": "application/json"
                },
                "capture": {"headers": [
                    {"name":"Authorization", "value":REDACTED, "extra":false},
                    ["X-API-Key", REDACTED]
                ]},
                "text": "HTTP/1.1 200 OK\r\nSet-Cookie: [REDACTED]\r\nX-Response: ok"
            })
        );
    }

    #[test]
    fn preserves_topic_lists_but_redacts_header_pairs() {
        let mut value = json!({
            "topics": ["cookie", "rust"],
            "headers": [["cookie", "session=abc"]],
        });
        clean_fixture_value(&mut value);
        assert_eq!(value["topics"], json!(["cookie", "rust"]));
        assert_eq!(value["headers"], json!([["cookie", REDACTED]]));
    }

    #[test]
    fn preserves_header_name_lists() {
        let names = json!({
            "request_header_names": ["Cookie", "Accept"],
            "header_names": ["Authorization", "Content-Type"],
            "responseHeaderNames": ["Set-Cookie", "Vary"],
        });
        let mut cleaned = names.clone();
        clean_fixture_value(&mut cleaned);
        assert_eq!(cleaned, names);
    }

    #[test]
    fn redacts_opaque_credentials_in_named_header_contexts() {
        for key in ["header_pairs", "Request_Headers", "response_headers"] {
            let mut value = json!({
                (key): [["x-api-key", "opaque-secret"], ["cookie", "session=xyz"], ["accept", "application/json"]],
            });
            clean_fixture_value(&mut value);
            assert_eq!(
                value[key],
                json!([
                    ["x-api-key", REDACTED],
                    ["cookie", REDACTED],
                    ["accept", "application/json"]
                ])
            );
        }
    }

    #[test]
    fn redacts_embedded_values_and_preserves_provider_metadata() {
        let raw = json!({
            "id":"PR_example123", "state":"FUTURE",
            "extra":{"flags":[null, 101, true, {"conclusion":"NEW"}]},
            "log":"ä ghp_dummy, gho_dummy, github_pat_dummy, bEaReR abc.def-ghi_12== and <a+b@example.test>",
            "keys":[
                concat!("before\n-----BEGIN OPENSSH ", "PRIVATE KEY-----\nkey material\n",
                        "-----END OPENSSH ", "PRIVATE KEY-----\nafter"),
                concat!("-----BEGIN RSA ", "PRIVATE KEY-----\nunclosed material")
            ],
        });
        let cleaned = clean_fixture_json(&raw.to_string()).unwrap();
        assert_eq!(cleaned["id"], raw["id"]);
        assert_eq!(cleaned["state"], raw["state"]);
        assert_eq!(cleaned["extra"], raw["extra"]);
        assert_eq!(
            cleaned["log"],
            "ä [REDACTED], [REDACTED], [REDACTED], [REDACTED] and <[REDACTED]>"
        );
        assert_eq!(
            cleaned["keys"],
            json!(["before\n[REDACTED]\nafter", REDACTED])
        );
        assert_eq!(clean_fixture_json(&cleaned.to_string()).unwrap(), cleaned);
        assert_eq!(clean_fixture_json("null").unwrap(), Value::Null);
    }

    #[test]
    fn malformed_input_never_leaks_source_text_in_errors() {
        let error = clean_fixture_json(r#"{"data":"ghp_not_a_real_secret""#).unwrap_err();
        assert!(matches!(error, FixtureError::InvalidJson { .. }));
        assert!(!error.to_string().contains("ghp_"));
    }

    #[test]
    fn scrubs_an_echoed_opaque_read_key() {
        let mut headers = BTreeMap::new();
        headers.insert(
            "Authorization".to_owned(),
            "Bearer opaque-read-key".to_owned(),
        );
        headers.insert("X-API-Key".to_owned(), "opaque-read-key".to_owned());
        headers.insert("Retry-After".to_owned(), "30".to_owned());
        headers.insert("x-echo".to_owned(), "opaque-read-key".to_owned());
        let response = MergifyHttpResponse {
            status: 429,
            body: r#"{"batches":[],"message":"known opaque-read-key in a response"}"#.to_owned(),
            headers,
            retry_after_seconds: Some(30),
        };
        let value = clean_mergify_response(&response, Some("opaque-read-key")).unwrap();
        assert_eq!(value["fixture_envelope_version"], FIXTURE_ENVELOPE_VERSION);
        assert_eq!(value["status"], 429);
        assert_eq!(value["headers"]["retry-after"], "30");
        assert_eq!(value["headers"]["x-echo"], "[REDACTED]");
        assert!(value["headers"].get("authorization").is_none());
        assert!(value["headers"].get("x-api-key").is_none());
        assert_eq!(value["body"]["message"], "known [REDACTED] in a response");
    }

    #[test]
    fn fixture_envelope_roundtrips_and_remains_backward_compatible_with_plain_json() {
        let plain = FixtureEnvelope::parse_json(r#"{"paused":false,"batches":[]}"#).unwrap();
        assert_eq!(plain.version, FIXTURE_ENVELOPE_VERSION);
        assert_eq!(plain.status, 200);
        assert!(plain.headers.is_empty());
        assert_eq!(plain.cached_at_ms, None);
        assert_eq!(plain.offline_reason, None);
        assert_eq!(plain.body["paused"], false);

        let mut env = FixtureEnvelope::new(
            200,
            BTreeMap::from([("content-type".to_owned(), "application/json".to_owned())]),
            json!({"paused": false, "batches": []}),
        );
        env.cached_at_ms = Some(10_000);
        env.offline_reason = Some("network is unreachable".to_owned());
        let serialized = env.to_value().to_string();
        let cleaned = clean_fixture_json(&serialized).unwrap();
        let decoded = FixtureEnvelope::from_value(&cleaned).unwrap();
        assert_eq!(decoded, env);
    }
}
