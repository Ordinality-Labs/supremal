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
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "sup_tok_",
    ];
    let lowercase = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut copied = 0;
    for (start, ch) in lowercase.char_indices() {
        if start < copied {
            continue;
        }
        let rest = &lowercase[start..];
        let end = if ch == 'b'
            && let Some(after_scheme) = rest.strip_prefix("bearer")
            && after_scheme.starts_with([' ', '\t'])
            && !lowercase[..start].ends_with(|c: char| c.is_alphanumeric() || c == '_')
        {
            let token = after_scheme.trim_start_matches([' ', '\t']);
            let len = token
                .find(|c: char| !c.is_ascii_alphanumeric() && !"-._~+/=".contains(c))
                .unwrap_or(token.len());
            (len != 0).then_some(input.len() - token.len() + len)
        } else if (ch == 'g' || ch == 's') && PREFIXES.iter().any(|prefix| rest.starts_with(prefix))
        {
            Some(
                start
                    + rest
                        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                        .unwrap_or(rest.len()),
            )
        } else {
            None
        };
        if let Some(end) = end {
            out.push_str(&input[copied..start]);
            out.push_str("[REDACTED]");
            copied = end;
        }
    }
    out.push_str(&input[copied..]);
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
