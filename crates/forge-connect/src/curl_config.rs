use crate::model::TransportError;

/// Reject empty URLs, control characters (including newlines), quotes, and
/// backslashes before embedding a URL into a `curl -K -` stdin config.
pub(crate) fn validate_url(url: &str) -> Result<(), TransportError> {
    if url.is_empty()
        || url
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '"' | '\\'))
    {
        return Err(TransportError::Failed("invalid request URL".to_owned()));
    }
    Ok(())
}

/// Format a value as a quoted `curl` config string, matching `auth/http.rs`.
pub(crate) fn quoted(value: &str) -> String {
    format!(
        "\"{}\"",
        value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\r', "\\r")
            .replace('\n', "\\n")
    )
}

/// Default to `--proto =https`, permitting cleartext HTTP only for explicit
/// loopback URLs (`http://127.0.0.1`, `http://localhost`, `http://[::1]`).
pub(crate) fn proto_for_url(url: &str) -> &'static str {
    if is_loopback_http_url(url) {
        "=http,https"
    } else {
        "=https"
    }
}

pub(crate) fn is_loopback_http_url(url: &str) -> bool {
    let Some(rest) = url
        .get(..7)
        .and_then(|scheme| scheme.eq_ignore_ascii_case("http://").then(|| &url[7..]))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(after_v6) = authority.strip_prefix("[::1]") {
        return valid_optional_port(after_v6);
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let is_loopback_host = host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost");
    is_loopback_host && port.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn valid_optional_port(rest: &str) -> bool {
    match rest.strip_prefix(':') {
        None => rest.is_empty(),
        Some(port) => !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_urls_and_rejects_control_chars_newlines_and_quotes() {
        assert!(validate_url("https://gitlab.example.com/api/v4/projects?page=1").is_ok());
        assert!(validate_url("http://127.0.0.1:3000/api/v1/version").is_ok());
        for invalid in [
            "",
            "https://example.com/a\nb",
            "https://example.com/a\rb",
            "https://example.com/a\0b",
            "https://example.com/a\tb",
            "https://example.com/\"injected\"",
            "https://example.com/\\escaped",
        ] {
            assert!(
                validate_url(invalid).is_err(),
                "expected invalid URL to be rejected: {invalid:?}"
            );
        }
    }

    #[test]
    fn defaults_to_https_and_allows_http_only_for_strict_loopback() {
        assert_eq!(proto_for_url("https://gitlab.example.com/api/v4"), "=https");
        assert_eq!(proto_for_url("http://gitlab.example.com/api/v4"), "=https");
        assert_eq!(proto_for_url("http://localhost.evil.com/api"), "=https");
        assert_eq!(proto_for_url("http://127.0.0.1.evil.com/api"), "=https");
        assert_eq!(proto_for_url("http://127.0.0.1@evil.com/api"), "=https");
        assert_eq!(proto_for_url("http://localhost:80@evil.com/api"), "=https");
        assert_eq!(proto_for_url("http://[::1]@evil.com/api"), "=https");
        assert_eq!(proto_for_url("https://127.0.0.1:3000/api"), "=https");

        assert_eq!(
            proto_for_url("http://127.0.0.1:3000/api/v1/version"),
            "=http,https"
        );
        assert_eq!(proto_for_url("http://127.0.0.1/api"), "=http,https");
        assert_eq!(proto_for_url("http://localhost:8080/api"), "=http,https");
        assert_eq!(proto_for_url("http://[::1]:3000/api"), "=http,https");
    }
}
