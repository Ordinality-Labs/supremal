//! Shared RFC 3986 percent-encoding helpers for `forge-connect`.

use std::fmt::Write as _;

/// Percent-encode `value` leaving only RFC 3986 unreserved characters
/// (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) unescaped.
pub(crate) fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if is_unreserved(byte) {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

/// Percent-encode a single URL path segment using RFC 3986 unreserved characters,
/// additionally escaping dot segments (`"."` -> `"%2E"`, `".."` -> `"%2E%2E"`) so
/// callers cannot traverse out of the intended API path.
pub(crate) fn encode_path_segment(value: &str) -> String {
    let escape_dot = matches!(value, "." | "..");
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if is_unreserved(byte) && (!escape_dot || byte != b'.') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

/// Encode key/value pairs as `application/x-www-form-urlencoded` using RFC 3986
/// percent-encoding.
pub(crate) fn encode_form(form: &[(&str, &str)]) -> String {
    form.iter()
        .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_unreserved_bytes_and_encodes_reserved_and_utf8() {
        assert_eq!(percent_encode("abcXYZ019-._~"), "abcXYZ019-._~");
        assert_eq!(percent_encode("Project One"), "Project%20One");
        assert_eq!(percent_encode("group/sub/repo"), "group%2Fsub%2Frepo");
        assert_eq!(percent_encode("Résumé"), "R%C3%A9sum%C3%A9");
        assert_eq!(percent_encode("a?b=c&d#e"), "a%3Fb%3Dc%26d%23e");
    }

    #[test]
    fn path_segment_escapes_dot_segments_without_breaking_regular_dots() {
        assert_eq!(encode_path_segment("."), "%2E");
        assert_eq!(encode_path_segment(".."), "%2E%2E");
        assert_eq!(encode_path_segment("..."), "...");
        assert_eq!(encode_path_segment(".hidden"), ".hidden");
        assert_eq!(encode_path_segment("v1.2.3"), "v1.2.3");
        assert_eq!(encode_path_segment("a/b"), "a%2Fb");
    }

    #[test]
    fn form_encoding_joins_encoded_pairs() {
        assert_eq!(
            encode_form(&[("client_id", "app 1"), ("scope", "read:user+repo")]),
            "client_id=app%201&scope=read%3Auser%2Brepo"
        );
    }
}
