//! Shared JSON serializer and transitional parser for untrusted external text.

use forge_core::packet::{MAX_TEXT_BYTES, sanitize_untrusted_text};
use serde_json::{Value, json};

/// Serialize untrusted external text into the MCP/F1 untrusted object envelope:
/// `{"trust":"untrusted","source":...,"truncated":...,"text":...}`.
pub fn untrusted_value(source: &str, raw: &str) -> Value {
    untrusted_value_with_limit(source, raw, MAX_TEXT_BYTES)
}

/// Serialize untrusted external text with an explicit maximum byte limit.
pub fn untrusted_value_with_limit(source: &str, raw: &str, max_bytes: usize) -> Value {
    let sanitized = sanitize_untrusted_text(raw, max_bytes, false);
    json!({
        "trust": "untrusted",
        "source": source,
        "truncated": sanitized.truncated,
        "text": sanitized.text,
    })
}

/// Serialize an optional untrusted string as either `null` or a marked untrusted object.
pub fn untrusted_opt(source: &str, raw: Option<&str>) -> Value {
    match raw {
        Some(text) => untrusted_value(source, text),
        None => Value::Null,
    }
}

/// Extract text from either a legacy plain JSON string or a marked untrusted object.
pub fn extract_untrusted_str(value: &Value) -> Option<&str> {
    if let Some(text) = value.as_str() {
        return Some(text);
    }
    let obj = value.as_object()?;
    if obj.get("trust").and_then(Value::as_str) == Some("untrusted") {
        obj.get("text").and_then(Value::as_str)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_untrusted_value_with_redaction_bidi_stripping_and_truncation() {
        let secret = concat!("ghp_", "mockUntrustedSerializerToken123456");
        let raw = format!("hello \u{202E}world\x07 {secret}");
        let value = untrusted_value("job_log", &raw);
        assert_eq!(value["trust"], "untrusted");
        assert_eq!(value["source"], "job_log");
        assert_eq!(value["truncated"], false);
        assert_eq!(value["text"], "hello world [REDACTED]");
        assert_eq!(
            extract_untrusted_str(&value),
            Some("hello world [REDACTED]")
        );
        assert_eq!(extract_untrusted_str(&json!("legacy")), Some("legacy"));
        assert_eq!(
            extract_untrusted_str(&json!({"trust": "trusted", "text": "x"})),
            None
        );
    }
}
