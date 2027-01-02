//! Canonical secret detection rules and text redaction shared across `forge-core`.
//!
//! Both [`redact_secrets`] and [`crate::write_policy::scan_blob_for_secrets`] draw from the
//! single rule definitions in this module so prefix lists, AWS key boundary checks, `sk-` API
//! key checks, and generic PEM private key header matching cannot drift apart.

use alloc::borrow::Cow;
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

const HAS_COLON: u8 = 1 << 0;
const HAS_EQ: u8 = 1 << 1;
const HAS_AT: u8 = 1 << 2;
const HAS_DASH: u8 = 1 << 3;
const HAS_UNDERSCORE: u8 = 1 << 4;
const HAS_DOT: u8 = 1 << 5;
const HAS_UPPER_A_OR_G: u8 = 1 << 6;
const HAS_WS: u8 = 1 << 7;

const BYTE_CLASS: [u8; 256] = {
    let mut table = [0u8; 256];
    table[b':' as usize] = HAS_COLON;
    table[b'=' as usize] = HAS_EQ;
    table[b'@' as usize] = HAS_AT;
    table[b'-' as usize] = HAS_DASH;
    table[b'_' as usize] = HAS_UNDERSCORE;
    table[b'.' as usize] = HAS_DOT;
    table[b'A' as usize] = HAS_UPPER_A_OR_G;
    table[b'G' as usize] = HAS_UPPER_A_OR_G;
    table[b' ' as usize] = HAS_WS;
    table[b'\t' as usize] = HAS_WS;
    table
};

const RULE_PEM: u16 = 1 << 0;
const RULE_URL: u16 = 1 << 1;
const RULE_HEADER: u16 = 1 << 2;
const RULE_FIELD_NAMED: u16 = 1 << 3;
const RULE_FIELD_PASSWORD: u16 = 1 << 4;
const RULE_FIELD_QUERY: u16 = 1 << 5;
const RULE_AUTH_B: u16 = 1 << 6;
const RULE_AUTH_T: u16 = 1 << 7;
const RULE_JWT: u16 = 1 << 8;
const RULE_AWS: u16 = 1 << 9;
const RULE_PREFIX_UNDERSCORE: u16 = 1 << 10;
const RULE_PREFIX_DASH: u16 = 1 << 11;
const RULE_CASE_SENSITIVE: u16 = 1 << 12;

const fn set_ci(table: &mut [u16; 256], bytes: &[u8], bit: u16) {
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        table[ch as usize] |= bit;
        table[(ch - 32) as usize] |= bit;
        i += 1;
    }
}

const FIRST_BYTE_MASK: [u16; 256] = {
    let mut table = [0u16; 256];

    // All ASCII letters can start a credentialed URL scheme.
    let mut b = b'a';
    while b <= b'z' {
        table[b as usize] |= RULE_URL;
        table[(b - 32) as usize] |= RULE_URL;
        b += 1;
    }

    // PEM header: "-----begin "
    table[b'-' as usize] |= RULE_PEM;

    // Sensitive HTTP headers: private-token, x-api-key, x-auth-token, x-access-token, set-cookie, cookie
    set_ci(&mut table, b"pxsc", RULE_HEADER);

    // Secret named fields with underscore: aws_secret_access_key, refresh_token, client_secret, access_token, id_token
    set_ci(&mut table, b"arci", RULE_FIELD_NAMED);
    // Secret named field without underscore: password
    set_ci(&mut table, b"p", RULE_FIELD_PASSWORD);
    // Secret query fields: token, sig
    set_ci(&mut table, b"ts", RULE_FIELD_QUERY);

    // Auth schemes: bearer, basic, token
    set_ci(&mut table, b"b", RULE_AUTH_B);
    set_ci(&mut table, b"t", RULE_AUTH_T);

    // JWT / JWE: "eyJ" (case-sensitive)
    table[b'e' as usize] |= RULE_JWT;

    // AWS access key: "AKIA", "ASIA" (case-sensitive)
    table[b'A' as usize] |= RULE_AWS;

    // Underscore prefixes: ghp_, gho_, ghs_, ghu_, ghr_, github_pat_, npm_, rk_live_, whsec_
    set_ci(&mut table, b"gnrw", RULE_PREFIX_UNDERSCORE);

    // Dash prefixes: glpat-, glrt-, gldt-, glimt-, gloas-, glcbt-, glft-, glsoat-, xoxb-..xoxs-, pypi-, sk-
    set_ci(&mut table, b"gxps", RULE_PREFIX_DASH);

    // Case-sensitive prefixes: GR1348941, AIza
    table[b'G' as usize] |= RULE_CASE_SENSITIVE;
    table[b'A' as usize] |= RULE_CASE_SENSITIVE;

    table
};

#[inline]
fn starts_with_ignore_ascii_case(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    h.len() >= n.len() && h[..n.len()].eq_ignore_ascii_case(n)
}

#[inline]
fn strip_prefix_ignore_ascii_case<'a>(haystack: &'a str, needle_lower: &str) -> Option<&'a str> {
    starts_with_ignore_ascii_case(haystack, needle_lower).then(|| &haystack[needle_lower.len()..])
}

/// Redact known secret tokens, credentials, headers, and private key blocks in `input`.
pub fn redact_secrets(input: &str) -> String {
    redact_secrets_cow(input).into_owned()
}

/// Redact known secret tokens, credentials, headers, and private key blocks in `input`,
/// borrowing `input` without allocating when no secret matches.
pub fn redact_secrets_cow(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut present = 0u8;
    for &byte in bytes {
        present |= BYTE_CLASS[byte as usize];
    }
    if present == 0 {
        return Cow::Borrowed(input);
    }

    let mut active_rules = 0u16;
    if (present & (HAS_DASH | HAS_WS)) == (HAS_DASH | HAS_WS) {
        active_rules |= RULE_PEM;
    }
    if (present & (HAS_COLON | HAS_AT)) == (HAS_COLON | HAS_AT) && input.contains("://") {
        active_rules |= RULE_URL;
    }
    if (present & HAS_COLON) != 0 {
        active_rules |= RULE_HEADER;
    }
    if (present & (HAS_EQ | HAS_COLON)) != 0 {
        active_rules |= RULE_FIELD_PASSWORD;
        if (present & HAS_UNDERSCORE) != 0 {
            active_rules |= RULE_FIELD_NAMED;
        }
    }
    if (present & HAS_EQ) != 0 {
        active_rules |= RULE_FIELD_QUERY;
    }
    if (present & HAS_WS) != 0 {
        active_rules |= RULE_AUTH_B;
        if (present & HAS_COLON) != 0 {
            active_rules |= RULE_AUTH_T;
        }
    }
    if (present & HAS_DOT) != 0 {
        active_rules |= RULE_JWT;
    }
    if (present & HAS_UPPER_A_OR_G) != 0 {
        active_rules |= RULE_AWS | RULE_CASE_SENSITIVE;
    }
    if (present & HAS_UNDERSCORE) != 0 {
        active_rules |= RULE_PREFIX_UNDERSCORE;
    }
    if (present & HAS_DASH) != 0 {
        active_rules |= RULE_PREFIX_DASH;
    }

    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut i = 0;

    while i < bytes.len() {
        let byte = bytes[i];
        let mask = FIRST_BYTE_MASK[byte as usize] & active_rules;
        if mask == 0 {
            i += 1;
            continue;
        }

        let span = match_secret_at(input, bytes, i, mask);
        if let Some((redact_start, redact_end)) = span {
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            buf.push_str(&input[copied..redact_start]);
            buf.push_str("[REDACTED]");
            copied = redact_end;
            i = redact_end.max(i + 1);
        } else {
            i += 1;
        }
    }

    match out {
        None => Cow::Borrowed(input),
        Some(mut buf) => {
            buf.push_str(&input[copied..]);
            Cow::Owned(buf)
        }
    }
}

fn match_secret_at(input: &str, bytes: &[u8], start: usize, mask: u16) -> Option<(usize, usize)> {
    let byte = bytes[start];
    let orig = &input[start..];
    let orig_tail = &bytes[start..];

    if (mask & RULE_PEM) != 0
        && bytes.get(start + 1) == Some(&b'-')
        && starts_with_ignore_ascii_case(orig, "-----begin ")
    {
        return pem_end(orig).map(|len| (start, start + len));
    }

    if (mask & RULE_URL) != 0
        && (start == 0
            || !(bytes[start - 1].is_ascii_alphanumeric()
                || matches!(bytes[start - 1], b'_' | b'+' | b'-' | b'.')))
        && let Some((rel_start, rel_end)) = credentialed_url_span(orig)
    {
        return Some((start + rel_start, start + rel_end));
    }

    let boundary = is_word_boundary_before(bytes, start);

    if (mask & RULE_HEADER) != 0
        && boundary
        && (start == 0 || bytes[start - 1] != b'-')
        && let Some((rel_start, rel_end)) = sensitive_header_span(orig)
    {
        return Some((start + rel_start, start + rel_end));
    }

    if (mask & (RULE_FIELD_NAMED | RULE_FIELD_PASSWORD | RULE_FIELD_QUERY)) != 0
        && boundary
        && let Some((rel_start, rel_end)) = secret_field_span(&input[..start], orig)
    {
        return Some((start + rel_start, start + rel_end));
    }

    if (mask & (RULE_AUTH_B | RULE_AUTH_T)) != 0 && boundary {
        let next = bytes.get(start + 1).map(u8::to_ascii_lowercase);
        if matches!(
            (byte.to_ascii_lowercase(), next),
            (b'b', Some(b'e' | b'a')) | (b't', Some(b'o'))
        ) {
            return auth_scheme_end(&input[..start], orig, input.len()).map(|end| (start, end));
        }
    }

    if (mask & RULE_JWT) != 0 && boundary && orig.starts_with("eyJ") {
        return jwt_len(orig).map(|len| (start, start + len));
    }

    if (mask & RULE_AWS) != 0
        && boundary
        && matches!(bytes.get(start + 1), Some(b'K' | b'S'))
        && let Some(len) = aws_access_key_len(orig_tail)
    {
        return Some((start, start + len));
    }

    let lower_b = byte.to_ascii_lowercase();
    let next_lower = bytes.get(start + 1).map(u8::to_ascii_lowercase);
    let prefix_candidate = ((mask & RULE_PREFIX_UNDERSCORE) != 0
        && matches!(
            (lower_b, next_lower),
            (b'g', Some(b'h' | b'i'))
                | (b'n', Some(b'p'))
                | (b'r', Some(b'k'))
                | (b'w', Some(b'h'))
        ))
        || ((mask & RULE_PREFIX_DASH) != 0
            && matches!(
                (lower_b, next_lower),
                (b'g', Some(b'l')) | (b'x', Some(b'o')) | (b'p', Some(b'y'))
            ))
        || ((mask & RULE_CASE_SENSITIVE) != 0
            && matches!(
                (byte, bytes.get(start + 1)),
                (b'G', Some(b'R')) | (b'A', Some(b'I'))
            ));

    let matched_prefix = (prefix_candidate
        && PREFIX_RULES
            .iter()
            .any(|rule| starts_with_prefix(orig_tail, rule)))
        || ((mask & RULE_PREFIX_DASH) != 0
            && boundary
            && matches!((lower_b, next_lower), (b's', Some(b'k')))
            && matches_sk_key(orig_tail));

    if matched_prefix {
        let len = token_tail_len(orig_tail);
        return Some((start, start + len));
    }

    None
}

fn auth_scheme_end(prefix: &str, orig: &str, input_len: usize) -> Option<usize> {
    let schemes: &[&str] = if preceded_by_authorization(prefix) {
        &["bearer", "basic", "token"]
    } else {
        &["bearer", "basic"]
    };
    schemes.iter().find_map(|scheme| {
        let after_scheme = strip_prefix_ignore_ascii_case(orig, scheme)?;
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
    let auth = "authorization";
    if header.len() < auth.len()
        || !header.as_bytes()[header.len() - auth.len()..].eq_ignore_ascii_case(auth.as_bytes())
    {
        return false;
    }
    let before_auth = &header[..header.len() - auth.len()];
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

fn sensitive_header_span(orig: &str) -> Option<(usize, usize)> {
    let bytes = orig.as_bytes();
    let header_len = match (
        bytes.first()?.to_ascii_lowercase(),
        bytes.get(1)?.to_ascii_lowercase(),
    ) {
        (b'p', b'r') if starts_with_ignore_ascii_case(orig, "private-token") => 13,
        (b'x', b'-') => {
            if starts_with_ignore_ascii_case(orig, "x-api-key") {
                9
            } else if starts_with_ignore_ascii_case(orig, "x-auth-token") {
                12
            } else if starts_with_ignore_ascii_case(orig, "x-access-token") {
                14
            } else {
                return None;
            }
        }
        (b's', b'e') if starts_with_ignore_ascii_case(orig, "set-cookie") => 10,
        (b'c', b'o') if starts_with_ignore_ascii_case(orig, "cookie") => 6,
        _ => return None,
    };
    let after_header = &orig[header_len..];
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

fn secret_field_span(prefix: &str, orig: &str) -> Option<(usize, usize)> {
    let bytes = orig.as_bytes();
    let (field_len, require_equals) = match (
        bytes.first()?.to_ascii_lowercase(),
        bytes.get(1)?.to_ascii_lowercase(),
    ) {
        (b'a', b'w') if starts_with_ignore_ascii_case(orig, "aws_secret_access_key") => (21, false),
        (b'a', b'c') if starts_with_ignore_ascii_case(orig, "access_token") => (12, false),
        (b'r', b'e') if starts_with_ignore_ascii_case(orig, "refresh_token") => (13, false),
        (b'c', b'l') if starts_with_ignore_ascii_case(orig, "client_secret") => (13, false),
        (b'i', b'd') if starts_with_ignore_ascii_case(orig, "id_token") => (8, false),
        (b'p', b'a') if starts_with_ignore_ascii_case(orig, "password") => (8, false),
        (b't', b'o') if starts_with_ignore_ascii_case(orig, "token") => (5, true),
        (b's', b'i') if starts_with_ignore_ascii_case(orig, "sig") => (3, true),
        _ => return None,
    };

    let mut pos = field_len;
    if !require_equals {
        if prefix.ends_with("\\\"") && orig[pos..].starts_with("\\\"") {
            pos += 2;
        } else if (prefix.ends_with('"') && orig[pos..].starts_with('"'))
            || (prefix.ends_with('\'') && orig[pos..].starts_with('\''))
        {
            pos += 1;
        }
    }

    pos += orig[pos..]
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();

    let delim = *bytes.get(pos)?;
    if require_equals {
        if delim != b'=' {
            return None;
        }
    } else if delim != b'=' && delim != b':' {
        return None;
    }
    pos += 1;

    pos += orig[pos..]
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

fn pem_end(orig: &str) -> Option<usize> {
    let (marker_start, marker_end) = pem_private_key_header_marker_range(orig.as_bytes())?;
    let marker_lower = orig[marker_start..marker_end].to_ascii_lowercase();
    let end = alloc::format!("-----end {marker_lower}-----");
    let orig_lower = orig.to_ascii_lowercase();
    Some(
        orig_lower
            .find(&end)
            .map_or(orig.len(), |pos| pos + end.len()),
    )
}
