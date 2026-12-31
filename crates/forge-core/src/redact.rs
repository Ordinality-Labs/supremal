//! Pure, `#![no_std]` (`alloc`) secret redaction guards (R5.5, R18.4).
//!
//! Replaces known credential patterns with `[REDACTED]` while preserving normal
//! Git commit SHAs, branch names, JSON structure, and offline error messages.

use alloc::string::String;

/// Replacement placeholder emitted for redacted secret values.
pub const REDACTED: &str = "[REDACTED]";

const GITHUB_PREFIXES: &[&str] = &["github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"];
const GITLAB_PREFIX: &str = "glpat-";
const MIN_TOKEN_BODY_LEN: usize = 6;

/// Secret key names matched case-insensitively in key-value pairs (longest first).
const SECRET_KEYS: &[&str] = &[
    "mergify_api_key",
    "authorization",
    "client_secret",
    "refresh_token",
    "access_token",
    "bearer_token",
    "github_token",
    "gitlab_token",
    "private_key",
    "signing_key",
    "api_secret",
    "auth_token",
    "glab_token",
    "passphrase",
    "secret_key",
    "x-api-key",
    "gh_token",
    "id_token",
    "password",
    "api_key",
    "api-key",
    "apikey",
    "passwd",
    "secret",
    "token",
    "pwd",
];

/// Redact known tokens, bearer headers, basic-auth URL credentials, and
/// key-value secrets from `input`, replacing secret values with `[REDACTED]`.
pub fn redact_secrets(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        // 1. Basic-auth URLs: `scheme://userinfo@host` -> `scheme://[REDACTED]@host`.
        if bytes[i] == b':'
            && bytes.get(i..i + 3) == Some(b"://")
            && has_url_scheme_before(bytes, i)
            && let Some(at_pos) = find_basic_auth_at(bytes, i + 3)
        {
            out.push_str("://");
            out.push_str(REDACTED);
            i = at_pos;
            continue;
        }

        // 2. Known provider token prefixes (GitHub, GitLab).
        if let Some(end) = match_prefixed_token(input, i) {
            out.push_str(REDACTED);
            i = end;
            continue;
        }

        // 3. Bearer headers: `Bearer <token>` -> `Bearer [REDACTED]`.
        if let Some((prefix_end, token_end)) = match_bearer_header(input, i) {
            out.push_str(&input[i..prefix_end]);
            out.push_str(REDACTED);
            i = token_end;
            continue;
        }

        // 4. Key-value secrets (`key=value`, `key: value`, JSON `"key": "value"`).
        if let Some(kv) = match_kv_secret(input, i) {
            out.push_str(&input[i..kv.val_start]);
            out.push_str(REDACTED);
            out.push_str(&input[kv.val_end..kv.next_pos]);
            i = kv.next_pos;
            continue;
        }

        // Copy the next UTF-8 character verbatim.
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn has_url_scheme_before(bytes: &[u8], colon_pos: usize) -> bool {
    if colon_pos == 0 {
        return false;
    }
    let mut j = colon_pos;
    while j > 0 {
        let b = bytes[j - 1];
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'.' || b == b'-' {
            j -= 1;
        } else {
            break;
        }
    }
    j < colon_pos && bytes[j].is_ascii_alphabetic()
}

fn find_basic_auth_at(bytes: &[u8], authority_start: usize) -> Option<usize> {
    let mut j = authority_start;
    let mut last_at = None;
    while j < bytes.len() {
        let b = bytes[j];
        if b == b'@' {
            last_at = Some(j);
        } else if b == b'/'
            || b == b'?'
            || b == b'#'
            || b.is_ascii_whitespace()
            || b == b'"'
            || b == b'\''
            || b == b')'
            || b == b']'
            || b == b'}'
            || b == b'>'
        {
            break;
        }
        j += 1;
    }
    last_at.filter(|&at| at > authority_start)
}

fn match_prefixed_token(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    if start > 0 {
        let prev = bytes[start - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' {
            return None;
        }
    }
    let rest = &input[start..];

    for &prefix in GITHUB_PREFIXES {
        if rest.starts_with(prefix) {
            let body_start = start + prefix.len();
            let mut end = body_start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if end - body_start >= MIN_TOKEN_BODY_LEN {
                return Some(end);
            }
        }
    }

    if rest.starts_with(GITLAB_PREFIX) {
        if start > 0 && bytes[start - 1] == b'-' {
            return None;
        }
        let body_start = start + GITLAB_PREFIX.len();
        let mut end = body_start;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
        {
            end += 1;
        }
        if end - body_start >= MIN_TOKEN_BODY_LEN {
            return Some(end);
        }
    }

    None
}

fn match_bearer_header(input: &str, start: usize) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    if start > 0 {
        let prev = bytes[start - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' {
            return None;
        }
    }
    let head = input.get(start..start + 6)?;
    if !head.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let mut j = start + 6;
    let ws_start = j;
    while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
        j += 1;
    }
    if j == ws_start || j >= bytes.len() {
        return None;
    }
    let token_start = j;
    let token_end = scan_unquoted_token(bytes, token_start);
    if token_end == token_start {
        return None;
    }
    Some((token_start, token_end))
}

struct KvMatch {
    val_start: usize,
    val_end: usize,
    next_pos: usize,
}

fn match_kv_secret(input: &str, start: usize) -> Option<KvMatch> {
    let bytes = input.as_bytes();
    let open_quote = if start > 0 {
        let prev = bytes[start - 1];
        if prev == b'"' || prev == b'\'' {
            Some(prev)
        } else if is_kv_key_boundary(prev) {
            None
        } else {
            return None;
        }
    } else {
        None
    };

    let matched_key = SECRET_KEYS.iter().copied().find(|&key| {
        input
            .get(start..start + key.len())
            .is_some_and(|slice| slice.eq_ignore_ascii_case(key))
    })?;

    let mut j = start + matched_key.len();
    if let Some(q) = open_quote
        && j < bytes.len()
        && bytes[j] == q
    {
        j += 1;
    }

    // Must be followed by optional spaces/tabs and then `=` or `:`.
    while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
        j += 1;
    }
    if j >= bytes.len() || (bytes[j] != b'=' && bytes[j] != b':') {
        return None;
    }
    j += 1;
    while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
        j += 1;
    }
    if j >= bytes.len() {
        return None;
    }

    // Quoted value (e.g. JSON `"token": "value"` or shell `TOKEN='value'`).
    if bytes[j] == b'"' || bytes[j] == b'\'' {
        let quote = bytes[j];
        let val_start = j + 1;
        let mut k = val_start;
        while k < bytes.len() {
            if bytes[k] == b'\\' && k + 1 < bytes.len() {
                k += 2;
                continue;
            }
            if bytes[k] == quote {
                if k == val_start {
                    return None;
                }
                return Some(KvMatch {
                    val_start,
                    val_end: k,
                    next_pos: k + 1,
                });
            }
            if bytes[k] == b'\n' || bytes[k] == b'\r' {
                return None;
            }
            k += 1;
        }
        return None;
    }

    // Special case: `Authorization: Bearer <tok>` / `Basic <tok>` / `Token <tok>`.
    if matched_key.eq_ignore_ascii_case("authorization") {
        for scheme in ["bearer", "basic", "token"] {
            if input
                .get(j..j + scheme.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(scheme))
            {
                let mut k = j + scheme.len();
                let ws_start = k;
                while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
                    k += 1;
                }
                if k > ws_start {
                    let val_end = scan_unquoted_token(bytes, k);
                    if val_end > k {
                        return Some(KvMatch {
                            val_start: k,
                            val_end,
                            next_pos: val_end,
                        });
                    }
                }
            }
        }
    }

    // Unquoted value.
    let val_start = j;
    let val_end = scan_unquoted_token(bytes, val_start);
    if val_end == val_start {
        return None;
    }
    let val = &input[val_start..val_end];
    if val.eq_ignore_ascii_case("null")
        || val.eq_ignore_ascii_case("true")
        || val.eq_ignore_ascii_case("false")
    {
        return None;
    }

    Some(KvMatch {
        val_start,
        val_end,
        next_pos: val_end,
    })
}

fn is_kv_key_boundary(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'{' | b',' | b';' | b'&' | b'?' | b'(' | b'[' | b'"' | b'\''
        )
}

fn scan_unquoted_token(bytes: &[u8], start: usize) -> usize {
    let mut j = start;
    while j < bytes.len() {
        let b = bytes[j];
        if b.is_ascii_whitespace()
            || matches!(
                b,
                b',' | b';' | b'&' | b'}' | b']' | b')' | b'"' | b'\'' | b'<' | b'>'
            )
        {
            break;
        }
        j += 1;
    }
    j
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;

    use super::{REDACTED, redact_secrets};

    fn synth_token(prefix: &str, body_len: usize) -> String {
        let alphabet = "0123456789abcdef";
        let mut out = String::from(prefix);
        for idx in 0..body_len {
            let ch = alphabet.as_bytes()[idx % alphabet.len()] as char;
            out.push(ch);
        }
        out
    }

    #[test]
    fn redacts_github_and_gitlab_tokens() {
        for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"] {
            let tok = synth_token(prefix, 24);
            let msg = format!("auth error with {tok} on api.github.com");
            let redacted = redact_secrets(&msg);
            assert!(!redacted.contains(&tok), "leaked token for prefix {prefix}");
            assert_eq!(
                redacted,
                format!("auth error with {REDACTED} on api.github.com")
            );
        }

        let gl = synth_token("glpat-", 20);
        let msg = format!("gitlab rejected {gl} for project");
        let redacted = redact_secrets(&msg);
        assert!(!redacted.contains(&gl));
        assert_eq!(redacted, format!("gitlab rejected {REDACTED} for project"));
    }

    #[test]
    fn redacts_bearer_headers_and_basic_auth_urls() {
        let bearer_val = synth_token("tok_", 18);
        let header = format!("Authorization: Bearer {bearer_val}");
        let redacted_header = redact_secrets(&header);
        assert!(!redacted_header.contains(&bearer_val));
        assert_eq!(redacted_header, format!("Authorization: Bearer {REDACTED}"));

        let basic_pass = synth_token("pw_", 16);
        let url = format!(
            "fatal: could not read https://x-access-token:{basic_pass}@github.com/org/repo.git"
        );
        let redacted_url = redact_secrets(&url);
        assert!(!redacted_url.contains(&basic_pass));
        assert_eq!(
            redacted_url,
            format!("fatal: could not read https://{REDACTED}@github.com/org/repo.git")
        );
    }

    #[test]
    fn redacts_key_value_and_json_secrets() {
        let api_val = synth_token("key_", 16);
        let env_line = format!("MERGIFY_API_KEY={api_val} failed");
        let redacted_env = redact_secrets(&env_line);
        assert!(!redacted_env.contains(&api_val));
        assert_eq!(redacted_env, format!("MERGIFY_API_KEY={REDACTED} failed"));

        let json = format!(r#"{{"token":"{api_val}","branch":"main"}}"#);
        let redacted_json = redact_secrets(&json);
        assert!(!redacted_json.contains(&api_val));
        assert_eq!(
            redacted_json,
            format!(r#"{{"token":"{REDACTED}","branch":"main"}}"#)
        );

        let query = format!("https://example.invalid/v1?access_token={api_val}&page=2");
        let redacted_query = redact_secrets(&query);
        assert!(!redacted_query.contains(&api_val));
        assert_eq!(
            redacted_query,
            format!("https://example.invalid/v1?access_token={REDACTED}&page=2")
        );
    }

    #[test]
    fn preserves_commit_shas_branch_names_json_and_offline_keywords() {
        let sha = "a094e5b61f33149785b0679fbcbfdfb1a0e8d694";
        let payload = format!(
            r#"{{"oid":"{sha}","branch":"main","author":"dev@example.invalid","url":"https://github.com/org/repo"}}"#
        );
        assert_eq!(redact_secrets(&payload), payload);

        let tok = synth_token("ghp_", 24);
        let offline =
            format!("error connecting to api.github.com (no such host) while sending Bearer {tok}");
        let redacted = redact_secrets(&offline);
        assert!(!redacted.contains(&tok));
        assert!(redacted.contains("error connecting to api.github.com"));
        assert!(redacted.contains("no such host"));
        assert!(redacted.contains(REDACTED));
    }
}
