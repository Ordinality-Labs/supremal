//! Clean provider responses before saving them as replay fixtures.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

use crate::github::{
    contract_list_query, execute_scoped_graphql, valid_github_host, viewer_matches_account,
};
use crate::mergify::{
    CapturedHttpResponse, live_status_url, mergify_repository, record_live_status,
};
use crate::{
    ConnectorScope, DEFAULT_MERGIFY_API_VERSION, GraphQlTransport, ListChangedRequest,
    MergifyHttpTransport,
};

const REDACTED: &str = "[REDACTED]";
const SENSITIVE_HEADERS: [&str; 7] = [
    "authorization",
    "cookie",
    "private-token",
    "set-cookie",
    "x-access-token",
    "x-api-key",
    "x-auth-token",
];

static HEADER_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?im)(^[ \t]*(?:authorization|cookie|private-token|set-cookie|x-access-token|x-api-key|x-auth-token)[ \t]*:[ \t]*)[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*",
    )
    .expect("valid header pattern")
});
static EMAIL_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"[A-Za-z0-9.!#$%&'*+/=?^_{}|~\x60-]+@",
        r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
    ))
    .expect("valid email pattern")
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

/// Structured HTTP fixture envelope capturing HTTP status, redacted response
/// headers, and parsed JSON body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpFixtureEnvelope {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
}

impl HttpFixtureEnvelope {
    /// Convert this envelope into its canonical JSON object representation.
    pub fn to_value(&self) -> Value {
        let mut headers = Map::with_capacity(self.headers.len());
        for (name, value) in &self.headers {
            headers.insert(name.clone(), Value::String(value.clone()));
        }
        let mut root = Map::with_capacity(3);
        root.insert("status".to_owned(), Value::from(self.status));
        root.insert("headers".to_owned(), Value::Object(headers));
        root.insert("body".to_owned(), self.body.clone());
        Value::Object(root)
    }

    /// Parse a structured HTTP fixture envelope if `value` matches the schema
    /// (`{"status": <100..600>, "headers": {<string>: <string>}, "body": <json>}`).
    /// Returns `None` for raw JSON body fixtures so existing fixtures remain compatible.
    pub fn from_value(value: &Value) -> Option<Self> {
        let obj = value.as_object()?;
        if obj.len() != 3 {
            return None;
        }
        let status = u16::try_from(obj.get("status")?.as_u64()?)
            .ok()
            .filter(|code| (100..600).contains(code))?;
        let raw_headers = obj.get("headers")?.as_object()?;
        let mut headers = BTreeMap::new();
        for (name, val) in raw_headers {
            headers.insert(name.clone(), val.as_str()?.to_owned());
        }
        let body = obj.get("body")?.clone();
        Some(Self {
            status,
            headers,
            body,
        })
    }

    /// Look up a response header value by ASCII case-insensitive name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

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
            let without_header = HEADER_LINE.replace_all(text, "$1[REDACTED]");
            let redacted = forge_core::packet::redact_secrets(&without_header);
            *text = match EMAIL_VALUE.replace_all(&redacted, REDACTED) {
                std::borrow::Cow::Owned(cleaned) => cleaned,
                std::borrow::Cow::Borrowed(_) => redacted,
            };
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
    let is_null_data_error = value["data"].is_null()
        && value["errors"]
            .as_array()
            .is_some_and(|errors| !errors.is_empty());
    if !is_null_data_error
        && transport.account_id().is_none()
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

/// Record a Mergify live queue snapshot with a caller-provided read transport.
pub fn record_mergify_fixture(
    transport: &mut impl MergifyHttpTransport,
    scope: &ConnectorScope,
) -> Result<Value, FixtureError> {
    let (owner, repo) = fixture_mergify_repository(scope)?;
    let raw = transport
        .get(&live_status_url(owner, repo), DEFAULT_MERGIFY_API_VERSION)
        .map_err(|_| FixtureError::Transport("Mergify"))?;
    clean_mergify_response(&raw, None)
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
    clean_mergify_http_response(response, Some(key))
}

fn fixture_mergify_repository(scope: &ConnectorScope) -> Result<(&str, &str), FixtureError> {
    mergify_repository(scope).ok_or(FixtureError::InvalidScope(
        "Mergify requires an api.mergify.com owner/repository scope",
    ))
}

fn clean_mergify_response(raw: &str, credential: Option<&str>) -> Result<Value, FixtureError> {
    let mut value = parse(raw)?;
    if !value.is_object() {
        return Err(FixtureError::InvalidResponse);
    }
    clean(&mut value, credential, false);
    Ok(value)
}

pub(crate) fn clean_mergify_http_response(
    response: CapturedHttpResponse,
    credential: Option<&str>,
) -> Result<Value, FixtureError> {
    let body = if response.body.trim().is_empty() {
        Value::Null
    } else {
        parse(&response.body)?
    };
    let mut value = HttpFixtureEnvelope {
        status: response.status,
        headers: response.headers,
        body,
    }
    .to_value();
    clean(&mut value, credential, false);
    Ok(value)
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
        let value = clean_mergify_response(
            r#"{"batches":[],"message":"known opaque-secret-key in a response"}"#,
            Some("opaque-secret-key"),
        )
        .unwrap();
        assert_eq!(value["message"], "known [REDACTED] in a response");
    }

    #[test]
    fn redacts_expanded_headers_and_core_secret_patterns() {
        let akia = concat!("AKIA", "0123456789ABCDEF");
        let glrt = concat!("glrt-", "mockRunnerToken012345");
        let sk = concat!("sk-", "demo0123456789abcde");
        let pgp = concat!(
            "-----BEGIN PGP ",
            "PRIVATE KEY BLOCK-----\nmock\n-----END PGP ",
            "PRIVATE KEY BLOCK-----"
        );
        let mut value = json!({
            "headers": {
                "PRIVATE-TOKEN": "opaque-gl-token",
                "X-Auth-Token": "opaque-auth",
                "X-Access-Token": "opaque-access",
                "Accept": "application/json"
            },
            "capture": {"headers": [
                {"name": "Private-Token", "value": "secret-1"},
                ["X-Auth-Token", "secret-2"],
                ["X-Access-Token", "secret-3"]
            ]},
            "multiline": "PRIVATE-TOKEN: secret-line\r\n\tfolded\r\nX-Ok: yes",
            "auth": concat!("Authorization: token ", "forgejoSecret123"),
            "basic": concat!("Basic ", "dXNlcjpwYXNz"),
            "jwt": concat!("eyJMockHeader", ".eyJMockPayload", ".fakeSignature"),
            "jwe": concat!("eyJhbGciOiJSU0EtT0FFUCJ9", ".encKey.iv.cipher.tag"),
            "tokens": format!("{akia} {glrt} {sk}"),
            "url": "https://alice:secret@example.com/repo.git?token=sess123",
            "pgp": pgp,
            "safe": "ASIAN EURASIA locales/sk-SK.json https://example.com/repo.git",
        });
        clean_fixture_value(&mut value);
        assert_eq!(value["headers"]["PRIVATE-TOKEN"], REDACTED);
        assert_eq!(value["headers"]["X-Auth-Token"], REDACTED);
        assert_eq!(value["headers"]["X-Access-Token"], REDACTED);
        assert_eq!(value["headers"]["Accept"], "application/json");
        assert_eq!(
            value["capture"]["headers"],
            json!([
                {"name": "Private-Token", "value": REDACTED},
                ["X-Auth-Token", REDACTED],
                ["X-Access-Token", REDACTED]
            ])
        );
        assert_eq!(value["multiline"], "PRIVATE-TOKEN: [REDACTED]\r\nX-Ok: yes");
        assert_eq!(value["auth"], "Authorization: [REDACTED]");
        assert_eq!(value["basic"], REDACTED);
        assert_eq!(value["jwt"], REDACTED);
        assert_eq!(value["jwe"], REDACTED);
        assert_eq!(value["tokens"], "[REDACTED] [REDACTED] [REDACTED]");
        assert_eq!(
            value["url"],
            "https://[REDACTED]@example.com/repo.git?token=[REDACTED]"
        );
        assert_eq!(value["pgp"], REDACTED);
        assert_eq!(
            value["safe"],
            "ASIAN EURASIA locales/sk-SK.json https://example.com/repo.git"
        );
        let second = clean_fixture_json(&value.to_string()).unwrap();
        assert_eq!(second, value);
    }

    #[test]
    fn http_fixture_envelope_round_trips_and_ignores_raw_payloads() {
        let mut headers = BTreeMap::new();
        headers.insert("mergify-version".to_owned(), "2026-11-16".to_owned());
        headers.insert("retry-after".to_owned(), "60".to_owned());
        let envelope = HttpFixtureEnvelope {
            status: 429,
            headers,
            body: json!({"message": "API rate limit exceeded"}),
        };
        let value = envelope.to_value();
        let parsed = HttpFixtureEnvelope::from_value(&value).expect("valid envelope");
        assert_eq!(parsed, envelope);
        assert_eq!(parsed.header("Retry-After"), Some("60"));
        assert_eq!(parsed.header("Mergify-Version"), Some("2026-11-16"));

        let raw = json!({"paused": false, "batches": []});
        assert_eq!(HttpFixtureEnvelope::from_value(&raw), None);
    }

    #[test]
    fn clean_mergify_http_response_captures_error_statuses_and_redacts_secrets() {
        let secret = "opaque-mergify-read-key";
        for status in [401_u16, 403, 404, 410, 429] {
            let mut headers = BTreeMap::new();
            headers.insert("authorization".to_owned(), format!("Bearer {secret}"));
            headers.insert("cookie".to_owned(), "session=abc".to_owned());
            headers.insert("set-cookie".to_owned(), "sid=xyz".to_owned());
            headers.insert("x-api-key".to_owned(), "api-key-value".to_owned());
            headers.insert("mergify-version".to_owned(), "2026-11-16".to_owned());
            headers.insert("x-echo".to_owned(), format!("echoed {secret}"));
            if status == 429 {
                headers.insert("retry-after".to_owned(), "60".to_owned());
            }
            let response = CapturedHttpResponse {
                status,
                headers,
                body: json!({
                    "message": format!("status {status} with {secret} and user@example.test")
                })
                .to_string(),
            };
            let cleaned = clean_mergify_http_response(response, Some(secret)).unwrap();
            let envelope = HttpFixtureEnvelope::from_value(&cleaned).expect("envelope");
            assert_eq!(envelope.status, status);
            assert_eq!(envelope.header("authorization"), Some(REDACTED));
            assert_eq!(envelope.header("cookie"), Some(REDACTED));
            assert_eq!(envelope.header("set-cookie"), Some(REDACTED));
            assert_eq!(envelope.header("x-api-key"), Some(REDACTED));
            assert_eq!(envelope.header("x-echo"), Some("echoed [REDACTED]"));
            assert_eq!(envelope.header("mergify-version"), Some("2026-11-16"));
            if status == 429 {
                assert_eq!(envelope.header("retry-after"), Some("60"));
            }
            assert_eq!(
                envelope.body["message"],
                format!("status {status} with [REDACTED] and [REDACTED]")
            );
            assert_eq!(clean_fixture_json(&cleaned.to_string()).unwrap(), cleaned);
        }
    }

    #[test]
    fn record_github_fixture_allows_null_data_errors_but_rejects_mismatched_viewer() {
        struct StaticTransport(String);
        impl GraphQlTransport for StaticTransport {
            fn execute(&mut self, _query: &str) -> Result<String, crate::TransportError> {
                Ok(self.0.clone())
            }
        }

        let scope = ConnectorScope {
            host: "github.com".to_owned(),
            account: Some("42".to_owned()),
            repository: Some("Ordinality-Labs/ordinality".to_owned()),
        };
        let request = ListChangedRequest::default();

        let error_envelope = json!({
            "data": null,
            "errors": [{"type": "FORBIDDEN", "message": "Resource not accessible by token"}]
        });
        let mut transport = StaticTransport(error_envelope.to_string());
        let recorded = record_github_fixture(&mut transport, &scope, &request).unwrap();
        assert_eq!(recorded, error_envelope);

        let wrong_viewer = json!({
            "data": {
                "viewer": {"id": "WRONG", "databaseId": 99},
                "repository": {"id": "R1", "nameWithOwner": "Ordinality-Labs/ordinality", "pullRequests": {"pageInfo": {"hasNextPage": false, "endCursor": null}, "nodes": []}}
            }
        });
        let mut transport = StaticTransport(wrong_viewer.to_string());
        assert!(matches!(
            record_github_fixture(&mut transport, &scope, &request),
            Err(FixtureError::InvalidScope(_))
        ));
    }
}
