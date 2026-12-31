//! Untrusted repository text isolation and secret redaction (Design §17, §20).

use serde::{Deserialize, Serialize};

/// Default byte cap for untrusted repository text or log excerpts.
pub const MAX_UNTRUSTED_BYTES: usize = 4_096;

/// Untrusted external text (PR titles, descriptions, branch names, log excerpts)
/// explicitly labeled so neither people nor coding agents mistake it for commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntrustedText {
    pub trust: String,
    pub source: String,
    pub text: String,
    pub truncated: bool,
}

impl UntrustedText {
    pub fn new(source: impl Into<String>, raw: &str, max_bytes: usize) -> Self {
        let redacted = redact_secrets(raw);
        let (text, truncated) = truncate_utf8(&redacted, max_bytes);
        Self {
            trust: "untrusted".to_owned(),
            source: source.into(),
            text,
            truncated,
        }
    }
}

/// Scrub common token/secret prefixes so seeded or accidental secrets never leak.
pub fn redact_secrets(input: &str) -> String {
    const PREFIXES: [&str; 9] = [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "sup_tok_",
        "Bearer ",
    ];
    let mut out = input.to_owned();
    for prefix in PREFIXES {
        let mut cursor = 0;
        while let Some(rel) = out[cursor..].find(prefix) {
            let start = cursor + rel;
            let token_start = if prefix == "Bearer " {
                start + prefix.len()
            } else {
                start
            };
            let end = out[token_start..]
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '.')
                .map_or(out.len(), |offset| token_start + offset);
            if prefix == "Bearer " {
                out.replace_range(token_start..end, "[REDACTED]");
                cursor = token_start + "[REDACTED]".len();
            } else {
                out.replace_range(start..end, "[REDACTED]");
                cursor = start + "[REDACTED]".len();
            }
        }
    }
    out
}

/// Truncate `input` to at most `max_bytes` on a valid UTF-8 char boundary.
pub fn truncate_utf8(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (input[..end].to_owned(), true)
}
