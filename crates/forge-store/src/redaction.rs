//! Collision-safe recursive JSON and text-or-JSON secret redaction.
//!
//! Shared across storage writes, bundle exports, web API views, and CLI output so
//! secrets inside both JSON object keys and JSON string values are redacted consistently.

use forge_core::secrets::redact_secrets;
use serde_json::{Map, Value};

/// Recursively redact secrets in all JSON string values and object keys.
///
/// Ordinary (unchanged) object keys are reserved first. When multiple sensitive keys
/// collapse to the same redacted spelling, numeric suffixes (`#1`, `#2`, ...) are
/// appended so no values or non-string JSON types are lost.
///
/// This operation is idempotent: calling it on an already redacted [`Value`] returns
/// an identical [`Value`].
pub fn redact_json_value(value: Value) -> Value {
    redact_value_tracked(value).0
}

/// Recursively redact secrets in `value` in place, returning `true` if any key or
/// string value changed.
pub fn redact_json_value_in_place(value: &mut Value) -> bool {
    let taken = std::mem::replace(value, Value::Null);
    let (redacted, changed) = redact_value_tracked(taken);
    *value = redacted;
    changed
}

/// Redact secrets in `text`, preserving valid JSON structure when `text` parses as JSON.
///
/// - If `text` parses as JSON and no key or string value changes, returns `text` unchanged.
/// - If `text` parses as JSON and at least one key or string value changes, serializes the
///   redacted JSON value (falling back to plain-text `redact_secrets` only if serialization fails).
/// - If `text` does not parse as JSON, falls back to [`redact_secrets`].
pub fn redact_text_or_json(text: &str) -> String {
    if let Ok(parsed) = serde_json::from_str::<Value>(text) {
        let (redacted, changed) = redact_value_tracked(parsed);
        if changed {
            return serde_json::to_string(&redacted).unwrap_or_else(|_| redact_secrets(text));
        }
        return text.to_owned();
    }
    redact_secrets(text)
}

fn redact_value_tracked(value: Value) -> (Value, bool) {
    match value {
        Value::String(text) => {
            let scrubbed = redact_secrets(&text);
            let changed = scrubbed != text;
            (Value::String(scrubbed), changed)
        }
        Value::Array(items) => {
            let mut changed = false;
            let mut output = Vec::with_capacity(items.len());
            for item in items {
                let (redacted, item_changed) = redact_value_tracked(item);
                changed |= item_changed;
                output.push(redacted);
            }
            (Value::Array(output), changed)
        }
        Value::Object(items) => {
            let mut changed = false;
            let mut output = Map::new();
            // Preserve all values even when different sensitive keys collapse
            // to the same redacted spelling. Reserve ordinary keys first.
            let mut sensitive = Vec::new();
            for (key, value) in items {
                let safe = redact_secrets(&key);
                let (redacted_val, val_changed) = redact_value_tracked(value);
                changed |= val_changed;
                if safe == key {
                    output.insert(key, redacted_val);
                } else {
                    changed = true;
                    sensitive.push((safe, redacted_val));
                }
            }
            for (key, value) in sensitive {
                let mut unique = key.clone();
                let mut suffix = 1;
                while output.contains_key(&unique) {
                    unique = format!("{key}#{suffix}");
                    suffix += 1;
                }
                output.insert(unique, value);
            }
            (Value::Object(output), changed)
        }
        other => (other, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_keys_and_values_with_collision_safety_and_idempotency() {
        let first = format!("{}{}", "ghp_", "firstFixtureCredential0123456789");
        let second = format!("{}{}", "ghp_", "secondFixtureCredential0123456789");
        let value = json!({
            "[REDACTED]": {"count": 2, "ready": true, "unknown": null},
            first.clone(): [format!("Bearer {second}"), "ordinary \"quoted\" text\n行"],
            second.clone(): 17,
        });

        let safe = redact_json_value(value);
        let serialized = safe.to_string();
        assert!(!serialized.contains(&first));
        assert!(!serialized.contains(&second));
        assert_eq!(safe["[REDACTED]"]["count"], 2);
        assert_eq!(safe["[REDACTED]"]["ready"], true);
        assert!(safe["[REDACTED]"]["unknown"].is_null());
        assert_eq!(safe["[REDACTED]#1"][0], "[REDACTED]");
        assert_eq!(safe["[REDACTED]#1"][1], "ordinary \"quoted\" text\n行");
        assert_eq!(safe["[REDACTED]#2"], 17);

        // Idempotency
        assert_eq!(redact_json_value(safe.clone()), safe);

        // In-place helper reports no change on already redacted value
        let mut copy = safe.clone();
        assert!(!redact_json_value_in_place(&mut copy));
        assert_eq!(copy, safe);
    }

    #[test]
    fn redact_text_or_json_preserves_clean_json_and_handles_plain_text() {
        let clean_json = "{\n  \"b\": 1,\n  \"a\": [true, null, \"hello\"]\n}";
        assert_eq!(redact_text_or_json(clean_json), clean_json);

        let token = format!("{}{}", "glpat-", "CanaryKeyToken0123456789");
        let key_json = format!(r#"{{"{token}":"value","plain":42}}"#);
        let scrubbed_json = redact_text_or_json(&key_json);
        assert!(!scrubbed_json.contains(&token));
        let parsed: Value = serde_json::from_str(&scrubbed_json).unwrap();
        assert_eq!(parsed["[REDACTED]"], "value");
        assert_eq!(parsed["plain"], 42);

        let plain = format!("non-json log line with {token}");
        assert_eq!(
            redact_text_or_json(&plain),
            "non-json log line with [REDACTED]"
        );
    }
}
