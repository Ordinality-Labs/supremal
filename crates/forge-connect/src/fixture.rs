//! Clean provider responses before saving them as replay fixtures.

use std::fmt;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::github::{
    contract_list_query, execute_scoped_graphql, valid_github_host, viewer_matches_account,
};
use crate::mergify::{live_status_url, mergify_repository, record_live_status};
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

/// Record a Mergify live queue snapshot with a caller-provided read transport.
pub fn record_mergify_fixture(
    transport: &mut impl MergifyHttpTransport,
    scope: &ConnectorScope,
) -> Result<Value, FixtureError> {
    let (owner, repo) = fixture_mergify_repository(scope)?;
    let response = transport
        .get(&live_status_url(owner, repo), DEFAULT_MERGIFY_API_VERSION)
        .map_err(|_| FixtureError::Transport("Mergify"))?;
    if !(200..300).contains(&response.status) {
        return Err(FixtureError::Transport("Mergify"));
    }
    clean_mergify_response(&response.body, None)
}

/// Record the same snapshot over HTTPS using a queue-read key. The credential
/// is not placed in the command line, fixture, or diagnostic output.
pub fn record_mergify_fixture_with_key(
    key: &str,
    scope: &ConnectorScope,
) -> Result<Value, FixtureError> {
    let (owner, repo) = fixture_mergify_repository(scope)?;
    let raw =
        record_live_status(key, owner, repo).map_err(|_| FixtureError::Transport("Mergify"))?;
    clean_mergify_response(&raw, Some(key))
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
}
