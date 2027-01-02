//! Shared `no_std` secret detector for packet redaction and write-policy scanning.
//!
//! Operates directly on raw byte slices with zero external dependencies and zero
//! heap allocations so both [`crate::packet::redact_secrets`] and
//! [`crate::write_policy::scan_blob_for_secrets`] share one authoritative
//! credential catalog.

/// Controls which rule families are enabled during secret detection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecretScanOptions {
    /// Detect high-precision structured credentials (provider tokens, AWS keys,
    /// PEM private key headers, JWTs/JWEs, credentialed URLs, OpenAI keys).
    pub structured_credentials: bool,
    /// Detect higher-noise log/header/field patterns (`Authorization: Bearer/Basic/token`,
    /// sensitive HTTP headers such as `Cookie:` / `X-API-Key:`, and named fields such as
    /// `password=` / `token=`). Kept off by default for source-code blob scanning to avoid
    /// false positives.
    pub include_log_patterns: bool,
    /// Minimum number of token characters required after a static token prefix.
    /// Blob scanning uses `12` to ignore short placeholder examples like `ghp_short`,
    /// while log/packet redaction uses `0` so even short mock tokens are redacted.
    pub min_prefixed_token_tail: usize,
}

impl SecretScanOptions {
    /// Default options for scanning Git blobs and pushed objects before publication.
    pub const BLOB_DEFAULT: Self = Self {
        structured_credentials: true,
        include_log_patterns: false,
        min_prefixed_token_tail: 12,
    };

    /// Default options for redacting logs, packets, and untrusted text.
    pub const LOG_REDACTION: Self = Self {
        structured_credentials: true,
        include_log_patterns: true,
        min_prefixed_token_tail: 0,
    };
}

/// Byte span and rule identifier of a detected secret.
///
/// The matched secret bytes themselves are never copied or returned in error text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecretMatch {
    pub start: usize,
    pub end: usize,
    pub rule: &'static str,
}

const CASE_INSENSITIVE_PREFIXES: &[(&[u8], &str)] = &[
    (b"ghp_", "secret-github-token"),
    (b"gho_", "secret-github-token"),
    (b"ghs_", "secret-github-token"),
    (b"ghu_", "secret-github-token"),
    (b"ghr_", "secret-github-token"),
    (b"github_pat_", "secret-github-token"),
    (b"glpat-", "secret-gitlab-token"),
    (b"glrt-", "secret-gitlab-token"),
    (b"gldt-", "secret-gitlab-token"),
    (b"glimt-", "secret-gitlab-token"),
    (b"gloas-", "secret-gitlab-token"),
    (b"glcbt-", "secret-gitlab-token"),
    (b"glft-", "secret-gitlab-token"),
    (b"glsoat-", "secret-gitlab-token"),
    (b"xoxb-", "secret-slack-token"),
    (b"xoxp-", "secret-slack-token"),
    (b"xoxa-", "secret-slack-token"),
    (b"xoxr-", "secret-slack-token"),
    (b"xoxs-", "secret-slack-token"),
    (b"npm_", "secret-npm-token"),
    (b"pypi-", "secret-pypi-token"),
    (b"rk_live_", "secret-stripe-key"),
    (b"whsec_", "secret-stripe-key"),
];

const CASE_SENSITIVE_PREFIXES: &[(&[u8], &str)] = &[
    (b"GR1348941", "secret-gitlab-token"),
    (b"AIza", "secret-google-api-key"),
];

/// Find the first secret match in `bytes` using `options`.
pub fn find_first_secret(bytes: &[u8], options: SecretScanOptions) -> Option<SecretMatch> {
    find_next_secret(bytes, 0, options)
}

/// Find the next secret match in `bytes` starting at or after byte offset `start_at`.
///
/// All returned `start` and `end` offsets are guaranteed to fall on ASCII byte
/// boundaries (or `bytes.len()`), so slicing a UTF-8 `&str` at `start..end` is
/// always valid.
pub fn find_next_secret(
    bytes: &[u8],
    start_at: usize,
    options: SecretScanOptions,
) -> Option<SecretMatch> {
    if !options.structured_credentials && !options.include_log_patterns {
        return None;
    }
    let mut start = start_at;
    while start < bytes.len() {
        let byte = bytes[start];
        if !byte.is_ascii() {
            start += 1;
            continue;
        }
        let rest = &bytes[start..];
        let prev = &bytes[..start];
        let boundary = prev
            .last()
            .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_');
        let header_boundary = boundary && prev.last().is_none_or(|b| *b != b'-');

        if options.structured_credentials
            && byte == b'-'
            && starts_with_ignore_ascii_case(rest, b"-----begin ")
            && let Some(len) = pem_end(rest)
        {
            return Some(SecretMatch {
                start,
                end: start + len,
                rule: "secret-private-key",
            });
        }

        if options.structured_credentials
            && byte.is_ascii_alphabetic()
            && prev.last().is_none_or(|b| {
                !b.is_ascii_alphanumeric() && !matches!(b, b'_' | b'+' | b'-' | b'.')
            })
            && let Some((rel_start, rel_end)) = credentialed_url_span(rest)
        {
            return Some(SecretMatch {
                start: start + rel_start,
                end: start + rel_end,
                rule: "secret-credentialed-url",
            });
        }

        if options.include_log_patterns
            && header_boundary
            && let Some((rel_start, rel_end)) = sensitive_header_span(rest)
        {
            return Some(SecretMatch {
                start: start + rel_start,
                end: start + rel_end,
                rule: "secret-http-header",
            });
        }

        if options.include_log_patterns
            && boundary
            && let Some((rel_start, rel_end)) = secret_field_span(prev, rest)
        {
            return Some(SecretMatch {
                start: start + rel_start,
                end: start + rel_end,
                rule: "secret-named-field",
            });
        }

        if options.include_log_patterns
            && boundary
            && matches!(byte.to_ascii_lowercase(), b'b' | b't')
            && let Some(end) = auth_scheme_end(prev, rest, bytes.len())
        {
            return Some(SecretMatch {
                start,
                end,
                rule: "secret-auth-header",
            });
        }

        if options.structured_credentials
            && boundary
            && rest.starts_with(b"eyJ")
            && let Some(len) = jwt_len(rest)
        {
            return Some(SecretMatch {
                start,
                end: start + len,
                rule: "secret-jwt",
            });
        }

        if options.structured_credentials
            && boundary
            && let Some(len) = aws_access_key_len(rest)
        {
            return Some(SecretMatch {
                start,
                end: start + len,
                rule: "secret-aws-access-key",
            });
        }

        if options.structured_credentials
            && let Some((prefix_len, rule)) = match_prefixed_token(rest, boundary)
        {
            let tail = &rest[prefix_len..];
            let tail_len = tail
                .iter()
                .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_' || **b == b'-')
                .count();
            let required_tail = if rule == "secret-openai-key" {
                16
            } else {
                options.min_prefixed_token_tail
            };
            if tail_len >= required_tail {
                return Some(SecretMatch {
                    start,
                    end: start + prefix_len + tail_len,
                    rule,
                });
            }
        }

        start += 1;
    }
    None
}

fn match_prefixed_token(rest: &[u8], boundary: bool) -> Option<(usize, &'static str)> {
    for (prefix, rule) in CASE_INSENSITIVE_PREFIXES {
        if starts_with_ignore_ascii_case(rest, prefix) {
            return Some((prefix.len(), *rule));
        }
    }
    for (prefix, rule) in CASE_SENSITIVE_PREFIXES {
        if rest.starts_with(prefix) {
            return Some((prefix.len(), *rule));
        }
    }
    if boundary && starts_with_ignore_ascii_case(rest, b"sk-") {
        return Some((3, "secret-openai-key"));
    }
    None
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn auth_scheme_end(prefix: &[u8], rest: &[u8], input_len: usize) -> Option<usize> {
    let schemes: &[&[u8]] = if preceded_by_authorization(prefix) {
        &[b"bearer", b"basic", b"token"]
    } else {
        &[b"bearer", b"basic"]
    };
    schemes.iter().find_map(|scheme| {
        if !starts_with_ignore_ascii_case(rest, scheme) {
            return None;
        }
        let after_scheme = &rest[scheme.len()..];
        if !matches!(after_scheme.first(), Some(b' ' | b'\t')) {
            return None;
        }
        let ws = after_scheme
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        let token = &after_scheme[ws..];
        let len = token
            .iter()
            .take_while(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=')
            })
            .count();
        (len != 0).then_some(input_len - token.len() + len)
    })
}

fn preceded_by_authorization(prefix: &[u8]) -> bool {
    let trimmed = trim_end_spaces_tabs(prefix);
    let Some(before_colon) = trimmed.strip_suffix(b":") else {
        return false;
    };
    let header = trim_end_spaces_tabs(before_colon);
    let auth = b"authorization";
    if header.len() < auth.len() || !header[header.len() - auth.len()..].eq_ignore_ascii_case(auth)
    {
        return false;
    }
    let before_auth = &header[..header.len() - auth.len()];
    before_auth
        .last()
        .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_')
}

fn trim_end_spaces_tabs(mut bytes: &[u8]) -> &[u8] {
    while let Some(last) = bytes.last() {
        if matches!(last, b' ' | b'\t') {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fn aws_access_key_len(orig: &[u8]) -> Option<usize> {
    let rest = orig
        .strip_prefix(b"AKIA")
        .or_else(|| orig.strip_prefix(b"ASIA"))?;
    if rest.len() < 16
        || !rest[..16]
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
    {
        return None;
    }
    let trailing_boundary = rest
        .get(16)
        .is_none_or(|byte| !byte.is_ascii_alphanumeric() && *byte != b'_');
    trailing_boundary.then_some(20)
}

fn credentialed_url_span(orig: &[u8]) -> Option<(usize, usize)> {
    let scheme_len = orig
        .iter()
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        .count();
    if scheme_len == 0 || scheme_len > 24 || !orig[scheme_len..].starts_with(b"://") {
        return None;
    }
    let authority_start = scheme_len + 3;
    let after_scheme = &orig[authority_start..];
    let authority_len = after_scheme
        .iter()
        .position(|byte| {
            byte.is_ascii_whitespace()
                || matches!(
                    byte,
                    b'/' | b'?'
                        | b'#'
                        | b'"'
                        | b'\''
                        | b'<'
                        | b'>'
                        | b'('
                        | b')'
                        | b','
                        | b';'
                        | b'`'
                        | b'\\'
                )
        })
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_len];
    let at_pos = authority.iter().rposition(|b| *b == b'@')?;
    let userinfo = &authority[..at_pos];
    let host = &authority[at_pos + 1..];
    if host.is_empty() {
        return None;
    }
    let colon_pos = userinfo.iter().position(|b| *b == b':')?;
    if colon_pos + 1 >= userinfo.len() {
        return None;
    }
    Some((authority_start, authority_start + at_pos))
}

fn sensitive_header_span(rest: &[u8]) -> Option<(usize, usize)> {
    const HEADERS: &[&[u8]] = &[
        b"private-token",
        b"x-api-key",
        b"x-auth-token",
        b"x-access-token",
        b"set-cookie",
        b"cookie",
    ];
    let header_len = HEADERS
        .iter()
        .find_map(|header| starts_with_ignore_ascii_case(rest, header).then_some(header.len()))?;
    let after_header = &rest[header_len..];
    let ws_before_colon = after_header
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    let after_ws = &after_header[ws_before_colon..];
    let after_colon = after_ws.strip_prefix(b":")?;
    let ws_after_colon = after_colon
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    let val_start = header_len + ws_before_colon + 1 + ws_after_colon;
    let val_rest = &rest[val_start..];
    let raw_end = val_rest
        .iter()
        .position(|byte| matches!(byte, b'\r' | b'\n' | b'"' | b'\''))
        .unwrap_or(val_rest.len());
    let trimmed = trim_end_spaces_tabs(&val_rest[..raw_end]);
    if trimmed.is_empty() || trimmed == b"[REDACTED]" {
        return None;
    }
    Some((val_start, val_start + trimmed.len()))
}

fn secret_field_span(prefix: &[u8], rest: &[u8]) -> Option<(usize, usize)> {
    const NAMED_FIELDS: &[&[u8]] = &[
        b"aws_secret_access_key",
        b"refresh_token",
        b"client_secret",
        b"access_token",
        b"id_token",
        b"password",
    ];
    const QUERY_FIELDS: &[&[u8]] = &[b"token", b"sig"];

    let (field_len, require_equals) = if let Some(len) = NAMED_FIELDS
        .iter()
        .find_map(|field| starts_with_ignore_ascii_case(rest, field).then_some(field.len()))
    {
        (len, false)
    } else {
        let len = QUERY_FIELDS
            .iter()
            .find_map(|field| starts_with_ignore_ascii_case(rest, field).then_some(field.len()))?;
        (len, true)
    };

    let mut pos = field_len;
    if !require_equals {
        if prefix.ends_with(b"\\\"") && rest[pos..].starts_with(b"\\\"") {
            pos += 2;
        } else if (prefix.ends_with(b"\"") && rest[pos..].starts_with(b"\""))
            || (prefix.ends_with(b"'") && rest[pos..].starts_with(b"'"))
        {
            pos += 1;
        }
    }

    pos += rest[pos..]
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();

    let delim = *rest.get(pos)?;
    if require_equals {
        if delim != b'=' {
            return None;
        }
    } else if delim != b'=' && delim != b':' {
        return None;
    }
    pos += 1;

    pos += rest[pos..]
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();

    let val_rest = &rest[pos..];
    if let Some(after_open) = val_rest.strip_prefix(b"\\\"") {
        let val_start = pos + 2;
        let val_len = escaped_quoted_value_len(after_open);
        let value = &after_open[..val_len];
        if value.is_empty() || value == b"[REDACTED]" {
            return None;
        }
        return Some((val_start, val_start + val_len));
    }
    if let Some(&quote) = val_rest.first().filter(|b| matches!(b, b'"' | b'\'')) {
        let val_start = pos + 1;
        let after_open = &rest[val_start..];
        let val_len = quoted_value_len(after_open, quote);
        let value = &after_open[..val_len];
        if value.is_empty() || value == b"[REDACTED]" {
            return None;
        }
        return Some((val_start, val_start + val_len));
    }

    if val_rest.starts_with(b"[REDACTED]") {
        return None;
    }
    let val_len = val_rest
        .iter()
        .position(|byte| {
            byte.is_ascii_whitespace()
                || matches!(
                    byte,
                    b'&' | b';' | b',' | b'"' | b'\'' | b'}' | b']' | b')' | b'>' | b'<' | b'#'
                )
        })
        .unwrap_or(val_rest.len());
    let value = &val_rest[..val_len];
    if value.is_empty()
        || value.eq_ignore_ascii_case(b"null")
        || value.eq_ignore_ascii_case(b"true")
        || value.eq_ignore_ascii_case(b"false")
    {
        return None;
    }
    Some((pos, pos + val_len))
}

fn quoted_value_len(after_open: &[u8], quote: u8) -> usize {
    let mut idx = 0;
    while idx < after_open.len() {
        let byte = after_open[idx];
        if byte == b'\\' {
            idx = (idx + 2).min(after_open.len());
            continue;
        }
        if byte == quote || matches!(byte, b'\r' | b'\n') {
            return idx;
        }
        idx += 1;
    }
    after_open.len()
}

fn escaped_quoted_value_len(after_open: &[u8]) -> usize {
    let mut idx = 0;
    while idx < after_open.len() {
        let byte = after_open[idx];
        if byte == b'\\' {
            if let Some(&next) = after_open.get(idx + 1) {
                if next == b'"' {
                    return idx;
                }
                if next == b'\\' {
                    idx += 2;
                    continue;
                }
            }
        } else if matches!(byte, b'\r' | b'\n') {
            return idx;
        }
        idx += 1;
    }
    after_open.len()
}

fn jwt_len(input: &[u8]) -> Option<usize> {
    let token_len = input
        .iter()
        .position(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'-' | b'_' | b'.'))
        .unwrap_or(input.len());
    let mut trimmed = &input[..token_len];
    while let Some(stripped) = trimmed.strip_suffix(b".") {
        trimmed = stripped;
    }
    let mut parts = trimmed.split(|b| *b == b'.');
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
    if p1.starts_with(b"eyJ") && p1.len() >= 4 && !p2.is_empty() {
        return Some(p0.len() + p1.len() + p2.len() + 2);
    }
    None
}

fn pem_end(rest: &[u8]) -> Option<usize> {
    const BEGIN: &[u8] = b"-----begin ";
    const END_PREFIX: &[u8] = b"-----end ";
    const DASHES: &[u8] = b"-----";

    if !starts_with_ignore_ascii_case(rest, BEGIN) {
        return None;
    }
    let after_start = &rest[BEGIN.len()..];
    let marker_len = find_bytes(after_start, DASHES)?;
    let marker = &after_start[..marker_len];
    if marker.contains(&b'\n') || marker.contains(&b'\r') {
        return None;
    }
    let is_private_key = ends_with_ignore_ascii_case(marker, b"private key")
        || ends_with_ignore_ascii_case(marker, b"private key block");
    if !is_private_key {
        return None;
    }

    let end_total = END_PREFIX.len() + marker.len() + DASHES.len();
    let search_start = BEGIN.len() + marker_len + DASHES.len();
    let mut pos = search_start;
    while pos + end_total <= rest.len() {
        if rest[pos] == b'-'
            && starts_with_ignore_ascii_case(&rest[pos..], END_PREFIX)
            && rest[pos + END_PREFIX.len()..pos + END_PREFIX.len() + marker.len()]
                .eq_ignore_ascii_case(marker)
            && rest[pos + END_PREFIX.len() + marker.len()..pos + end_total] == *DASHES
        {
            return Some(pos + end_total);
        }
        pos += 1;
    }
    Some(rest.len())
}

fn ends_with_ignore_ascii_case(haystack: &[u8], suffix: &[u8]) -> bool {
    haystack.len() >= suffix.len()
        && haystack[haystack.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
