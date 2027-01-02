use forge_core::packet::redact_secrets;
use serde_json::{Map, Value};

pub(crate) fn redacted(value: Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact_secrets(&text)),
        Value::Array(items) => Value::Array(items.into_iter().map(redacted).collect()),
        Value::Object(items) => {
            let mut output = Map::new();
            // Preserve all values even when different sensitive keys collapse
            // to the same redacted spelling. Reserve ordinary keys first.
            let mut sensitive = Vec::new();
            for (key, value) in items {
                let safe = redact_secrets(&key);
                if safe == key {
                    output.insert(key, redacted(value));
                } else {
                    sensitive.push((safe, redacted(value)));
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
            Value::Object(output)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_decoded_text_and_keys_without_losing_values_or_types() {
        let first = concat!("ghp_", "firstFixtureCredential0123456789");
        let second = concat!("ghp_", "secondFixtureCredential0123456789");
        let value = json!({
            "[REDACTED]": {"count": 2, "ready": true, "unknown": null},
            first: [format!("Bearer {second}"), "ordinary \"quoted\" text\n行"],
            second: 17,
        });
        let safe = redacted(value);
        let text = safe.to_string();
        assert!(!text.contains(first) && !text.contains(second));
        assert_eq!(safe["[REDACTED]"]["count"], 2);
        assert_eq!(safe["[REDACTED]"]["ready"], true);
        assert!(safe["[REDACTED]"]["unknown"].is_null());
        assert_eq!(safe["[REDACTED]#1"][1], "ordinary \"quoted\" text\n行");
        assert_eq!(safe["[REDACTED]#2"], 17);
        assert_eq!(redacted(safe.clone()), safe);
    }
}
