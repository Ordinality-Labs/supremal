//! Canonical secret detection rules and text redaction shared across `forge-core`.
//!
//! Both [`redact_secrets`] and [`crate::write_policy::scan_blob_for_secrets`] draw from the
//! single rule definitions in this module so prefix lists, AWS key boundary checks, `sk-` API
//! key checks, and generic PEM private key header matching cannot drift apart.

use alloc::string::String;

/// Static rule identifier for PEM private key headers.
pub const PEM_PRIVATE_KEY_RULE_ID: &str = "secret-private-key";
/// Static rule identifier for AWS IAM (`AKIA`) and STS (`ASIA`) access keys.
pub const AWS_ACCESS_KEY_RULE_ID: &str = "secret-aws-access-key";
/// Static rule identifier for `sk-` API keys.
pub const SK_KEY_RULE_ID: &str = "secret-api-key";

/// Canonical `sk-` API key prefix and minimum trailing token length.
pub const SK_KEY_PREFIX: &str = "sk-";
pub const SK_KEY_MIN_TAIL_LEN: usize = 16;

/// Canonical token prefix rule shared by text redaction and raw blob scanning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrefixRule {
    pub prefix: &'static str,
    pub rule_id: &'static str,
    pub case_sensitive: bool,
}

/// All canonical secret token prefixes (23 case-insensitive + 2 case-sensitive).
pub const PREFIX_RULES: &[PrefixRule] = &[
    // GitHub tokens (case-insensitive)
    PrefixRule {
        prefix: "ghp_",
        rule_id: "secret-github-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "gho_",
        rule_id: "secret-github-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "ghs_",
        rule_id: "secret-github-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "ghu_",
        rule_id: "secret-github-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "ghr_",
        rule_id: "secret-github-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "github_pat_",
        rule_id: "secret-github-token",
        case_sensitive: false,
    },
    // GitLab tokens (case-insensitive)
    PrefixRule {
        prefix: "glpat-",
        rule_id: "secret-gitlab-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "glrt-",
        rule_id: "secret-gitlab-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "gldt-",
        rule_id: "secret-gitlab-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "glimt-",
        rule_id: "secret-gitlab-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "gloas-",
        rule_id: "secret-gitlab-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "glcbt-",
        rule_id: "secret-gitlab-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "glft-",
        rule_id: "secret-gitlab-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "glsoat-",
        rule_id: "secret-gitlab-token",
        case_sensitive: false,
    },
    // Slack tokens (case-insensitive)
    PrefixRule {
        prefix: "xoxb-",
        rule_id: "secret-slack-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "xoxp-",
        rule_id: "secret-slack-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "xoxa-",
        rule_id: "secret-slack-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "xoxr-",
        rule_id: "secret-slack-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "xoxs-",
        rule_id: "secret-slack-token",
        case_sensitive: false,
    },
    // Registry, payment, and webhook tokens (case-insensitive)
    PrefixRule {
        prefix: "npm_",
        rule_id: "secret-npm-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "pypi-",
        rule_id: "secret-pypi-token",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "rk_live_",
        rule_id: "secret-stripe-key",
        case_sensitive: false,
    },
    PrefixRule {
        prefix: "whsec_",
        rule_id: "secret-webhook-secret",
        case_sensitive: false,
    },
    // Case-sensitive prefixes
    PrefixRule {
        prefix: "GR1348941",
        rule_id: "secret-gitlab-token",
        case_sensitive: true,
    },
    PrefixRule {
        prefix: "AIza",
        rule_id: "secret-google-api-key",
        case_sensitive: true,
    },
];

const PEM_BEGIN_PREFIX: &[u8] = b"-----begin ";
const PEM_HEADER_SUFFIX: &[u8] = b"-----";

#[inline]
pub(crate) const fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

#[inline]
pub(crate) const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

#[inline]
pub(crate) fn is_word_boundary_before(bytes: &[u8], pos: usize) -> bool {
    pos == 0 || !is_word_byte(bytes[pos - 1])
}

#[inline]
pub(crate) fn starts_with_prefix(bytes: &[u8], rule: &PrefixRule) -> bool {
    let prefix = rule.prefix.as_bytes();
    if bytes.len() < prefix.len() {
        return false;
    }
    if rule.case_sensitive {
        &bytes[..prefix.len()] == prefix
    } else {
        bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
    }
}

#[inline]
pub(crate) fn token_tail_len(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .take_while(|byte| is_token_byte(**byte))
        .count()
}

/// Match an AWS `AKIA` or `ASIA` access key at the start of `bytes` with trailing boundary check.
pub(crate) fn aws_access_key_len(bytes: &[u8]) -> Option<usize> {
    let rest = bytes
        .strip_prefix(b"AKIA")
        .or_else(|| bytes.strip_prefix(b"ASIA"))?;
    if rest.len() < 16
        || !rest[..16]
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
    {
        return None;
    }
    let trailing_boundary = rest.get(16).is_none_or(|byte| !is_word_byte(*byte));
    trailing_boundary.then_some(20)
}

/// Match a case-insensitive `sk-` key with at least [`SK_KEY_MIN_TAIL_LEN`] token bytes.
pub(crate) fn matches_sk_key(bytes: &[u8]) -> bool {
    if bytes.len() < SK_KEY_PREFIX.len() + SK_KEY_MIN_TAIL_LEN
        || !bytes[..SK_KEY_PREFIX.len()].eq_ignore_ascii_case(SK_KEY_PREFIX.as_bytes())
    {
        return false;
    }
    bytes[SK_KEY_PREFIX.len()..]
        .iter()
        .take_while(|byte| is_token_byte(**byte))
        .take(SK_KEY_MIN_TAIL_LEN)
        .count()
        == SK_KEY_MIN_TAIL_LEN
}

/// Match a generic PEM private key header at the start of `bytes` without allocating.
///
/// Returns `(marker_start, marker_end)` byte offsets within `bytes` when `bytes` begins with
/// `-----BEGIN <marker>-----` (ASCII case-insensitive) on a single line and `<marker>` ends
/// with `PRIVATE KEY` or `PRIVATE KEY BLOCK`.
pub(crate) fn pem_private_key_header_marker_range(bytes: &[u8]) -> Option<(usize, usize)> {
    if bytes.len() < PEM_BEGIN_PREFIX.len() + PEM_HEADER_SUFFIX.len()
        || !bytes[..PEM_BEGIN_PREFIX.len()].eq_ignore_ascii_case(PEM_BEGIN_PREFIX)
    {
        return None;
    }
    let after_start = &bytes[PEM_BEGIN_PREFIX.len()..];
    let line_end = after_start
        .iter()
        .position(|byte| matches!(byte, b'\n' | b'\r'))
        .unwrap_or(after_start.len());
    let line = &after_start[..line_end];
    let marker_len = line
        .windows(PEM_HEADER_SUFFIX.len())
        .position(|window| window == PEM_HEADER_SUFFIX)?;
    let marker = &line[..marker_len];
    let is_private_key = ends_with_ignore_ascii_case(marker, b"private key")
        || ends_with_ignore_ascii_case(marker, b"private key block");
    is_private_key.then_some((PEM_BEGIN_PREFIX.len(), PEM_BEGIN_PREFIX.len() + marker_len))
}

fn ends_with_ignore_ascii_case(bytes: &[u8], suffix: &[u8]) -> bool {
    bytes.len() >= suffix.len() && bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// Redact known secret tokens, credentials, headers, and private key blocks in `input`.
pub fn redact_secrets(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let orig_bytes = input.as_bytes();
    let mut out = String::new();
    let mut copied = 0;
    for (start, ch) in lower.char_indices() {
        if start < copied {
            continue;
        }
        let rest = &lower[start..];
        let orig = &input[start..];
        let orig_tail = &orig_bytes[start..];
        let boundary = is_word_boundary_before(orig_bytes, start);
        let header_boundary = boundary && !lower[..start].ends_with('-');
        let span = if ch == '-' && rest.starts_with("-----begin ") {
            pem_end(rest).map(|len| (start, start + len))
        } else if ch.is_ascii_alphabetic()
            && !lower[..start].ends_with(|ch: char| {
                ch.is_ascii_alphanumeric() || matches!(ch, '_' | '+' | '-' | '.')
            })
            && let Some((rel_start, rel_end)) = credentialed_url_span(orig)
        {
            Some((start + rel_start, start + rel_end))
        } else if header_boundary
            && let Some((rel_start, rel_end)) = sensitive_header_span(rest, orig)
        {
            Some((start + rel_start, start + rel_end))
        } else if boundary
            && let Some((rel_start, rel_end)) = secret_field_span(&lower[..start], rest, orig)
        {
            Some((start + rel_start, start + rel_end))
        } else if boundary && (ch == 'b' || ch == 't') {
            auth_scheme_end(&lower[..start], rest, input.len()).map(|end| (start, end))
        } else if boundary && orig.starts_with("eyJ") {
            jwt_len(orig).map(|len| (start, start + len))
        } else if boundary && let Some(len) = aws_access_key_len(orig_tail) {
            Some((start, start + len))
        } else if PREFIX_RULES
            .iter()
            .any(|rule| starts_with_prefix(orig_tail, rule))
            || (boundary && matches_sk_key(orig_tail))
        {
            let len = rest
                .find(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_' && ch != '-')
                .unwrap_or(rest.len());
            Some((start, start + len))
        } else {
            None
        };
        if let Some((redact_start, redact_end)) = span {
            out.push_str(&input[copied..redact_start]);
            out.push_str("[REDACTED]");
            copied = redact_end;
        }
    }
    out.push_str(&input[copied..]);
    out
}

fn auth_scheme_end(prefix: &str, rest: &str, input_len: usize) -> Option<usize> {
    let schemes: &[&str] = if preceded_by_authorization(prefix) {
        &["bearer", "basic", "token"]
    } else {
        &["bearer", "basic"]
    };
    schemes.iter().find_map(|scheme| {
        let after_scheme = rest.strip_prefix(scheme)?;
        if !after_scheme.starts_with([' ', '\t']) {
            return None;
        }
        let token = after_scheme.trim_start_matches([' ', '\t']);
        let len = token
            .find(|ch: char| !ch.is_ascii_alphanumeric() && !"-._~+/=".contains(ch))
            .unwrap_or(token.len());
        (len != 0).then_some(input_len - token.len() + len)
    })
}

fn preceded_by_authorization(prefix: &str) -> bool {
    let trimmed = prefix.trim_end_matches([' ', '\t']);
    let Some(before_colon) = trimmed.strip_suffix(':') else {
        return false;
    };
    let header = before_colon.trim_end_matches([' ', '\t']);
    let Some(before_auth) = header.strip_suffix("authorization") else {
        return false;
    };
    !before_auth.ends_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '_')
}

fn credentialed_url_span(orig: &str) -> Option<(usize, usize)> {
    let scheme_len = orig
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        .count();
    if scheme_len == 0 || scheme_len > 24 || !orig[scheme_len..].starts_with("://") {
        return None;
    }
    let authority_start = scheme_len + 3;
    let after_scheme = &orig[authority_start..];
    let authority_len = after_scheme
        .find(|ch: char| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    '/' | '?' | '#' | '"' | '\'' | '<' | '>' | '(' | ')' | ',' | ';' | '`' | '\\'
                )
        })
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_len];
    let at_pos = authority.rfind('@')?;
    let userinfo = &authority[..at_pos];
    let host = &authority[at_pos + 1..];
    if host.is_empty() {
        return None;
    }
    let colon_pos = userinfo.find(':')?;
    if colon_pos + 1 >= userinfo.len() {
        return None;
    }
    Some((authority_start, authority_start + at_pos))
}

fn sensitive_header_span(rest: &str, orig: &str) -> Option<(usize, usize)> {
    const HEADERS: &[&str] = &[
        "private-token",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "set-cookie",
        "cookie",
    ];
    let header_len = HEADERS
        .iter()
        .find_map(|header| rest.starts_with(header).then_some(header.len()))?;
    let after_header = &rest[header_len..];
    let ws_before_colon = after_header
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    let after_ws = &after_header[ws_before_colon..];
    let after_colon = after_ws.strip_prefix(':')?;
    let ws_after_colon = after_colon
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    let val_start = header_len + ws_before_colon + 1 + ws_after_colon;
    let val_rest = &orig[val_start..];
    let raw_end = val_rest
        .find(['\r', '\n', '"', '\''])
        .unwrap_or(val_rest.len());
    let trimmed = val_rest[..raw_end].trim_end_matches([' ', '\t']);
    if trimmed.is_empty() || trimmed == "[REDACTED]" {
        return None;
    }
    Some((val_start, val_start + trimmed.len()))
}

fn secret_field_span(prefix: &str, rest: &str, orig: &str) -> Option<(usize, usize)> {
    const NAMED_FIELDS: &[&str] = &[
        "aws_secret_access_key",
        "refresh_token",
        "client_secret",
        "access_token",
        "id_token",
        "password",
    ];
    const QUERY_FIELDS: &[&str] = &["token", "sig"];

    let (field_len, require_equals) = if let Some(len) = NAMED_FIELDS
        .iter()
        .find_map(|field| rest.starts_with(field).then_some(field.len()))
    {
        (len, false)
    } else {
        let len = QUERY_FIELDS
            .iter()
            .find_map(|field| rest.starts_with(field).then_some(field.len()))?;
        (len, true)
    };

    let mut pos = field_len;
    if !require_equals {
        if prefix.ends_with("\\\"") && rest[pos..].starts_with("\\\"") {
            pos += 2;
        } else if (prefix.ends_with('"') && rest[pos..].starts_with('"'))
            || (prefix.ends_with('\'') && rest[pos..].starts_with('\''))
        {
            pos += 1;
        }
    }

    pos += rest[pos..]
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();

    let delim = *rest.as_bytes().get(pos)?;
    if require_equals {
        if delim != b'=' {
            return None;
        }
    } else if delim != b'=' && delim != b':' {
        return None;
    }
    pos += 1;

    pos += rest[pos..]
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();

    let val_rest = &orig[pos..];
    if let Some(after_open) = val_rest.strip_prefix("\\\"") {
        let val_start = pos + 2;
        let val_len = escaped_quoted_value_len(after_open);
        let value = &after_open[..val_len];
        if value.is_empty() || value == "[REDACTED]" {
            return None;
        }
        return Some((val_start, val_start + val_len));
    }
    if let Some(quote) = val_rest
        .chars()
        .next()
        .filter(|ch| matches!(ch, '"' | '\''))
    {
        let val_start = pos + quote.len_utf8();
        let after_open = &orig[val_start..];
        let val_len = quoted_value_len(after_open, quote);
        let value = &after_open[..val_len];
        if value.is_empty() || value == "[REDACTED]" {
            return None;
        }
        return Some((val_start, val_start + val_len));
    }

    if val_rest.starts_with("[REDACTED]") {
        return None;
    }
    let val_len = val_rest
        .find(|ch: char| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    '&' | ';' | ',' | '"' | '\'' | '}' | ']' | ')' | '>' | '<' | '#'
                )
        })
        .unwrap_or(val_rest.len());
    let value = &val_rest[..val_len];
    if value.is_empty()
        || value.eq_ignore_ascii_case("null")
        || value.eq_ignore_ascii_case("true")
        || value.eq_ignore_ascii_case("false")
    {
        return None;
    }
    Some((pos, pos + val_len))
}

fn quoted_value_len(after_open: &str, quote: char) -> usize {
    let mut chars = after_open.char_indices();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            let _ = chars.next();
            continue;
        }
        if ch == quote || matches!(ch, '\r' | '\n') {
            return idx;
        }
    }
    after_open.len()
}

fn escaped_quoted_value_len(after_open: &str) -> usize {
    let mut chars = after_open.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            if let Some(&(_, next_ch)) = chars.peek() {
                if next_ch == '"' {
                    return idx;
                }
                if next_ch == '\\' {
                    let _ = chars.next();
                    continue;
                }
            }
        } else if matches!(ch, '\r' | '\n') {
            return idx;
        }
    }
    after_open.len()
}

fn jwt_len(input: &str) -> Option<usize> {
    let token = input
        .split(|ch: char| !ch.is_ascii_alphanumeric() && !"-_.".contains(ch))
        .next()?;
    let trimmed = token.trim_end_matches('.');
    let mut parts = trimmed.split('.');
    let p0 = parts.next()?;
    let p1 = parts.next()?;
    let p2 = parts.next()?;
    if p0.len() < 4 {
        return None;
    }
    if let (Some(p3), Some(p4), None) = (parts.next(), parts.next(), parts.next())
        && !p2.is_empty()
        && !p3.is_empty()
        && !p4.is_empty()
    {
        return Some(p0.len() + p1.len() + p2.len() + p3.len() + p4.len() + 4);
    }
    if p1.starts_with("eyJ") && p1.len() >= 4 && !p2.is_empty() {
        return Some(p0.len() + p1.len() + p2.len() + 2);
    }
    None
}

fn pem_end(rest: &str) -> Option<usize> {
    let (marker_start, marker_end) = pem_private_key_header_marker_range(rest.as_bytes())?;
    let marker = &rest[marker_start..marker_end];
    let end = alloc::format!("-----end {marker}-----");
    Some(rest.find(&end).map_or(rest.len(), |pos| pos + end.len()))
}
