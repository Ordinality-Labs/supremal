//! Shared secret-scrubbing helpers for `forge-store` write boundaries and export gates.
//!
//! Delegates detection and `[REDACTED]` replacement to [`forge_core::packet::redact_secrets`]
//! while preserving valid JSON syntax for JSON-encoded payloads.

use forge_core::packet::redact_secrets;
use serde_json::{Map, Value};

/// Redact secrets from a plain-text string.
pub(crate) fn redact_text(input: &str) -> String {
    redact_secrets(input)
}

/// Recursively redact secrets from all string values (and object keys, if needed)
/// inside a JSON [`Value`], returning `true` if any value changed.
pub(crate) fn redact_json_value(value: &mut Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
        Value::String(s) => {
            let trimmed = s.trim_start();
            let scrubbed = if trimmed.starts_with('{') || trimmed.starts_with('[') {
                redact_json_or_text(s)
            } else {
                redact_text(s)
            };
            if scrubbed != *s {
                *s = scrubbed;
                true
            } else {
                false
            }
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                if redact_json_value(item) {
                    changed = true;
                }
            }
            changed
        }
        Value::Object(map) => {
            let keys_need_redaction = map.keys().any(|k| redact_text(k) != *k);
            if keys_need_redaction {
                let mut rebuilt = Map::with_capacity(map.len());
                for (k, mut v) in std::mem::take(map) {
                    let scrubbed_key = redact_text(&k);
                    redact_json_value(&mut v);
                    rebuilt.insert(scrubbed_key, v);
                }
                *map = rebuilt;
                true
            } else {
                let mut changed = false;
                for v in map.values_mut() {
                    if redact_json_value(v) {
                        changed = true;
                    }
                }
                changed
            }
        }
    }
}

/// Redact secrets from a string that may contain either JSON or plain text.
///
/// When `input` parses as valid JSON, string values are scrubbed recursively so the
/// output remains valid JSON (even for multiline PEM keys or escaped characters).
/// If no secret was found in a JSON input, the original string is returned unchanged
/// to preserve formatting and key ordering.
pub(crate) fn redact_json_or_text(input: &str) -> String {
    if let Ok(mut value) = serde_json::from_str::<Value>(input) {
        if redact_json_value(&mut value) {
            serde_json::to_string(&value).unwrap_or_else(|_| redact_text(input))
        } else {
            input.to_owned()
        }
    } else {
        redact_text(input)
    }
}

/// Return `true` if `input` (plain text or JSON) contains any secret recognized by
/// [`forge_core::packet::redact_secrets`].
pub(crate) fn contains_secret(input: &str) -> bool {
    if let Ok(mut value) = serde_json::from_str::<Value>(input) {
        redact_json_value(&mut value)
    } else {
        redact_text(input) != input
    }
}
