//! Collision-safe recursive JSON and text-or-JSON secret redaction.
//!
//! Shared across storage writes, bundle exports, web API views, and CLI output so
//! secrets inside both JSON object keys and JSON string values are redacted consistently.

use std::borrow::Cow;

use forge_core::secrets::{redact_secrets, redact_secrets_cow};
use serde_json::{Map, Value};

/// Optional schema-aware optimizations for JSON redaction.
#[derive(Clone, Copy)]
pub struct JsonRedactionOptions {
    /// Predicate identifying known-safe static schema keys that never contain secrets.
    pub is_known_safe_key: fn(&str) -> bool,
    /// When true, preserve valid base64 `data_base64` payloads inside raster image objects
    /// (`image/png`, `image/jpeg`, `image/gif`, `image/webp`, `image/bmp`, `image/avif`).
    pub preserve_raster_image_base64: bool,
}

impl Default for JsonRedactionOptions {
    fn default() -> Self {
        Self {
            is_known_safe_key: |_| false,
            preserve_raster_image_base64: false,
        }
    }
}

/// Recursively redact secrets in all JSON string values and object keys.
///
/// Ordinary (unchanged) object keys are reserved first. When multiple sensitive keys
/// collapse to the same redacted spelling, numeric suffixes (`#1`, `#2`, ...) are
/// appended so no values or non-string JSON types are lost.
///
/// This operation is idempotent: calling it on an already redacted [`Value`] returns
/// an identical [`Value`].
pub fn redact_json_value(mut value: Value) -> Value {
    redact_json_value_in_place(&mut value);
    value
}

/// Recursively redact secrets in all JSON string values and object keys using `options`.
pub fn redact_json_value_with_options(mut value: Value, options: JsonRedactionOptions) -> Value {
    redact_json_value_in_place_with_options(&mut value, options);
    value
}

/// Recursively redact secrets in `value` in place, returning `true` if any key or
/// string value changed.
pub fn redact_json_value_in_place(value: &mut Value) -> bool {
    redact_json_value_in_place_with_options(value, JsonRedactionOptions::default())
}

/// Recursively redact secrets in `value` in place using `options`, returning `true` if any
/// key or string value changed.
pub fn redact_json_value_in_place_with_options(
    value: &mut Value,
    options: JsonRedactionOptions,
) -> bool {
    match value {
        Value::String(text) => {
            if let Cow::Owned(safe) = redact_secrets_cow(text) {
                *text = safe;
                true
            } else {
                false
            }
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                changed |= redact_json_value_in_place_with_options(item, options);
            }
            changed
        }
        Value::Object(map) => redact_object_in_place(map, options),
        _ => false,
    }
}

/// Redact secrets in `text`, preserving valid JSON structure when `text` parses as JSON.
///
/// - If `text` parses as JSON and no key or string value changes, returns `text` unchanged.
/// - If `text` parses as JSON and at least one key or string value changes, serializes the
///   redacted JSON value (falling back to plain-text `redact_secrets` only if serialization fails).
/// - If `text` does not parse as JSON, falls back to [`redact_secrets`].
pub fn redact_text_or_json(text: &str) -> String {
    if let Ok(mut parsed) = serde_json::from_str::<Value>(text) {
        if redact_json_value_in_place(&mut parsed) {
            return serde_json::to_string(&parsed).unwrap_or_else(|_| redact_secrets(text));
        }
        return text.to_owned();
    }
    redact_secrets(text)
}

/// Returns `true` if `s` is a non-empty, standard padded base64 string.
pub fn is_valid_base64(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return false;
    }
    let body = match bytes {
        [rest @ .., b'=', b'='] => rest,
        [rest @ .., b'='] => rest,
        all => all,
    };
    body.iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
}

fn is_raster_image_object(map: &Map<String, Value>) -> bool {
    map.get("mime").and_then(Value::as_str).is_some_and(|mime| {
        matches!(
            mime,
            "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/bmp" | "image/avif"
        )
    })
}

fn is_valid_base64_value(value: &Value) -> bool {
    value.as_str().is_some_and(is_valid_base64)
}

fn redact_object_in_place(map: &mut Map<String, Value>, options: JsonRedactionOptions) -> bool {
    let is_raster_image = options.preserve_raster_image_base64 && is_raster_image_object(map);
    let has_sensitive_key = map.keys().any(|key| {
        !(options.is_known_safe_key)(key) && matches!(redact_secrets_cow(key), Cow::Owned(_))
    });

    if !has_sensitive_key {
        let mut changed = false;
        for (key, val) in map.iter_mut() {
            if is_raster_image && key == "data_base64" && is_valid_base64_value(val) {
                continue;
            }
            changed |= redact_json_value_in_place_with_options(val, options);
        }
        return changed;
    }

    // Preserve all values even when different sensitive keys collapse
    // to the same redacted spelling. Reserve ordinary keys first.
    let items = std::mem::take(map);
    let mut sensitive = Vec::new();
    for (key, mut value) in items {
        if !(is_raster_image && key == "data_base64" && is_valid_base64_value(&value)) {
            redact_json_value_in_place_with_options(&mut value, options);
        }
        if (options.is_known_safe_key)(&key) {
            map.insert(key, value);
        } else {
            match redact_secrets_cow(&key) {
                Cow::Borrowed(_) => {
                    map.insert(key, value);
                }
                Cow::Owned(safe) => {
                    sensitive.push((safe, value));
                }
            }
        }
    }
    for (key, value) in sensitive {
        let mut unique = key.clone();
        let mut suffix = 1;
        while map.contains_key(&unique) {
            unique = format!("{key}#{suffix}");
            suffix += 1;
        }
        map.insert(unique, value);
    }
    true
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
