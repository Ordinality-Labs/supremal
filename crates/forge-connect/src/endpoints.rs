//! Endpoint sanitization and SQLite ledger recording for outbound transports.

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_core::packet::redact_secrets;
use forge_store::SqliteStore;

/// Sanitized destination metadata safe to persist in the local endpoint ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedEndpoint {
    pub scheme: String,
    pub host: String,
    pub path_prefix: String,
    pub purpose: String,
}

/// Sink that persists or captures sanitized outbound endpoints.
pub trait EndpointSink: Send + Sync {
    fn record(&self, endpoint: &SanitizedEndpoint, contacted_at_ms: i64);
}

#[derive(Clone)]
enum RecorderBackend {
    Env,
    Path(PathBuf),
    Noop,
    Custom(Arc<dyn EndpointSink>),
}

/// Shared recorder wired into outbound transports in `forge-connect`.
#[derive(Clone)]
pub struct EndpointRecorder {
    backend: RecorderBackend,
}

impl fmt::Debug for EndpointRecorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.backend {
            RecorderBackend::Env => f.write_str("EndpointRecorder::Env"),
            RecorderBackend::Path(path) => {
                f.debug_tuple("EndpointRecorder::Path").field(path).finish()
            }
            RecorderBackend::Noop => f.write_str("EndpointRecorder::Noop"),
            RecorderBackend::Custom(_) => f.write_str("EndpointRecorder::Custom(..)"),
        }
    }
}

impl Default for EndpointRecorder {
    fn default() -> Self {
        Self::from_env()
    }
}

impl EndpointRecorder {
    /// Record to the SQLite store configured via `SUP_STORE_PATH`, if any.
    pub fn from_env() -> Self {
        Self {
            backend: RecorderBackend::Env,
        }
    }

    /// Record to a specific SQLite database path via short transactional writes.
    pub fn for_path(path: impl Into<PathBuf>) -> Self {
        Self {
            backend: RecorderBackend::Path(path.into()),
        }
    }

    /// Disable endpoint recording (useful for isolated unit tests).
    pub fn noop() -> Self {
        Self {
            backend: RecorderBackend::Noop,
        }
    }

    /// Record into a custom sink (e.g., an in-memory collector for unit tests).
    pub fn custom(sink: Arc<dyn EndpointSink>) -> Self {
        Self {
            backend: RecorderBackend::Custom(sink),
        }
    }

    /// Create an in-memory recorder and its shared list of recorded endpoints.
    pub fn in_memory() -> (Self, Arc<Mutex<Vec<SanitizedEndpoint>>>) {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::new(MemorySink(Arc::clone(&recorded)));
        (Self::custom(sink), recorded)
    }

    /// Sanitize and record a full URL before launching an outbound request.
    pub fn record_url(&self, raw_url: &str, purpose: &str) {
        if let Some(endpoint) = sanitize_url(raw_url, purpose) {
            self.record_sanitized(&endpoint);
        }
    }

    /// Sanitize and record a GitHub REST/GraphQL API endpoint for `hostname`.
    pub fn record_github_api(&self, hostname: &str, endpoint: &str, purpose: &str) {
        if let Some(sanitized) = sanitize_github_api_endpoint(hostname, endpoint, purpose) {
            self.record_sanitized(&sanitized);
        }
    }

    /// Record an already-sanitized endpoint with the current UTC timestamp.
    pub fn record_sanitized(&self, endpoint: &SanitizedEndpoint) {
        let now_ms = current_utc_ms();
        match &self.backend {
            RecorderBackend::Env => {
                if let Some(path) = SqliteStore::configured_path() {
                    let _ = SqliteStore::record_contacted_endpoint_at(
                        path,
                        &endpoint.scheme,
                        &endpoint.host,
                        &endpoint.path_prefix,
                        &endpoint.purpose,
                        now_ms,
                    );
                }
            }
            RecorderBackend::Path(path) => {
                let _ = SqliteStore::record_contacted_endpoint_at(
                    path,
                    &endpoint.scheme,
                    &endpoint.host,
                    &endpoint.path_prefix,
                    &endpoint.purpose,
                    now_ms,
                );
            }
            RecorderBackend::Noop => {}
            RecorderBackend::Custom(sink) => sink.record(endpoint, now_ms),
        }
    }
}

struct MemorySink(Arc<Mutex<Vec<SanitizedEndpoint>>>);

impl EndpointSink for MemorySink {
    fn record(&self, endpoint: &SanitizedEndpoint, _contacted_at_ms: i64) {
        if let Ok(mut guard) = self.0.lock() {
            guard.push(endpoint.clone());
        }
    }
}

/// Current UTC epoch time in milliseconds.
#[allow(
    clippy::disallowed_methods,
    reason = "Real wall-clock UTC timestamp is persisted for endpoint audit records."
)]
pub fn current_utc_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Normalize a GitHub CLI `--hostname` and API path into a sanitized endpoint.
pub fn sanitize_github_api_endpoint(
    hostname: &str,
    endpoint: &str,
    purpose: &str,
) -> Option<SanitizedEndpoint> {
    let clean_host = hostname
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    if clean_host.is_empty() {
        return None;
    }
    let trimmed = endpoint.trim().trim_start_matches('/');
    let url = if clean_host.eq_ignore_ascii_case("github.com") {
        format!("https://api.github.com/{trimmed}")
    } else if trimmed == "graphql" || trimmed.starts_with("graphql?") {
        format!("https://{clean_host}/api/graphql")
    } else {
        format!("https://{clean_host}/api/v3/{trimmed}")
    };
    sanitize_url(&url, purpose)
}

/// Strip query strings, fragments, userinfo, and secret/token path segments from a URL.
pub fn sanitize_url(raw_url: &str, purpose: &str) -> Option<SanitizedEndpoint> {
    let purpose = purpose.trim();
    if purpose.is_empty()
        || purpose
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '?' | '#'))
    {
        return None;
    }

    let trimmed = raw_url.trim();
    let (raw_scheme, rest) = trimmed.split_once("://")?;
    let scheme = raw_scheme.to_ascii_lowercase();
    if scheme.is_empty()
        || !scheme.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.')
        })
    {
        return None;
    }

    // Strip fragment and query string immediately so secrets in query params or
    // fragments are never inspected beyond this point or persisted.
    let without_fragment = rest.split_once('#').map_or(rest, |(head, _)| head);
    let without_query = without_fragment
        .split_once('?')
        .map_or(without_fragment, |(head, _)| head);

    let (raw_authority, raw_path) = match without_query.find('/') {
        Some(idx) => (&without_query[..idx], &without_query[idx..]),
        None => (without_query, "/"),
    };

    // Strip any embedded userinfo (e.g., `user:token@host`).
    let host_part = raw_authority
        .rsplit_once('@')
        .map_or(raw_authority, |(_, host)| host);
    let host = host_part.trim().to_ascii_lowercase();
    if host.is_empty()
        || host
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '/' | '?' | '#' | '@'))
    {
        return None;
    }

    let path_prefix = sanitize_path_prefix(raw_path);
    Some(SanitizedEndpoint {
        scheme,
        host,
        path_prefix,
        purpose: purpose.to_owned(),
    })
}

fn sanitize_path_prefix(raw_path: &str) -> String {
    const MAX_SEGMENTS: usize = 8;
    const MAX_BYTES: usize = 256;

    let mut clean_segments = Vec::new();
    let mut total_len = 0usize;

    for segment in raw_path.split('/') {
        if segment.is_empty() {
            continue;
        }
        if segment
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            break;
        }
        if looks_sensitive_segment(segment) {
            break;
        }
        if clean_segments.len() >= MAX_SEGMENTS || total_len + 1 + segment.len() > MAX_BYTES {
            break;
        }
        total_len += 1 + segment.len();
        clean_segments.push(segment);
    }

    if clean_segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", clean_segments.join("/"))
    }
}

fn looks_sensitive_segment(segment: &str) -> bool {
    if redact_secrets(segment) != segment {
        return true;
    }
    let lower = segment.to_ascii_lowercase();
    const SENSITIVE_PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "glrt-",
        "gldt-",
        "pat_",
        "tok_",
        "secret_",
        "bearer",
    ];
    if SENSITIVE_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    if let Some((key, _)) = lower.split_once('=')
        && matches!(
            key,
            "token"
                | "access_token"
                | "refresh_token"
                | "api_key"
                | "apikey"
                | "key"
                | "secret"
                | "password"
                | "auth"
                | "sig"
                | "signature"
        )
    {
        return true;
    }
    // Truncate before long opaque hex/base64 token segments or commit SHAs (>= 32 chars).
    segment.len() >= 32
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'='))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_query_fragments_userinfo_and_secret_segments() {
        let ep = sanitize_url(
            "HTTPS://alice:supersecret@Api.GitHub.Com/repos/owner/repo/pulls?access_token=ghp_1234567890abcdef#section",
            "github_api",
        )
        .unwrap();
        assert_eq!(
            ep,
            SanitizedEndpoint {
                scheme: "https".to_owned(),
                host: "api.github.com".to_owned(),
                path_prefix: "/repos/owner/repo/pulls".to_owned(),
                purpose: "github_api".to_owned(),
            }
        );

        let token_in_path = sanitize_url(
            "https://api.example.com/v1/auth/ghp_abcdefghijklmnopqrstuvwxyz012345/verify",
            "oauth",
        )
        .unwrap();
        assert_eq!(token_in_path.path_prefix, "/v1/auth");
        assert!(!token_in_path.path_prefix.contains("ghp_"));

        let jwt_in_path = sanitize_url(
            "https://api.example.com/v1/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature/me",
            "oauth",
        )
        .unwrap();
        assert_eq!(jwt_in_path.path_prefix, "/v1");

        let kv_secret = sanitize_url(
            "https://api.example.com/v1/token=my-secret-value/status",
            "gitlab_api",
        )
        .unwrap();
        assert_eq!(kv_secret.path_prefix, "/v1");

        let sha_in_path = sanitize_url(
            "https://api.github.com/repos/owner/repo/commits/0123456789abcdef0123456789abcdef01234567/check-runs?filter=all",
            "runner_report",
        )
        .unwrap();
        assert_eq!(sha_in_path.path_prefix, "/repos/owner/repo/commits");
    }

    #[test]
    fn normalizes_github_com_and_enterprise_endpoints() {
        let dotcom = sanitize_github_api_endpoint(
            "github.com",
            "repos/owner/repo/actions/runs?per_page=100",
            "github_actions",
        )
        .unwrap();
        assert_eq!(dotcom.scheme, "https");
        assert_eq!(dotcom.host, "api.github.com");
        assert_eq!(dotcom.path_prefix, "/repos/owner/repo/actions/runs");
        assert_eq!(dotcom.purpose, "github_actions");

        let ghe_gql =
            sanitize_github_api_endpoint("ghe.corp.internal", "graphql", "github_graphql").unwrap();
        assert_eq!(ghe_gql.host, "ghe.corp.internal");
        assert_eq!(ghe_gql.path_prefix, "/api/graphql");

        let ghe_rest =
            sanitize_github_api_endpoint("ghe.corp.internal", "user", "github_auth_verify")
                .unwrap();
        assert_eq!(ghe_rest.host, "ghe.corp.internal");
        assert_eq!(ghe_rest.path_prefix, "/api/v3/user");
    }

    #[test]
    fn rejects_malformed_urls_and_purposes() {
        assert!(sanitize_url("not-a-url", "test").is_none());
        assert!(sanitize_url("https:///missing-host", "test").is_none());
        assert!(sanitize_url("https://example.com/ok", "").is_none());
        assert!(sanitize_url("https://example.com/ok", "bad?purpose").is_none());
    }
}
