use forge_core::packet::redact_secrets;
use serde_json::{Map, Value};

pub(super) fn redacted(value: Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact_secrets(&text)),
        Value::Array(items) => Value::Array(items.into_iter().map(redacted).collect()),
        Value::Object(items) => Value::Object(redacted_object(items)),
        other => other,
    }
}

pub(super) fn redacted_ref(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact_secrets(text)),
        Value::Array(items) => Value::Array(items.iter().map(redacted_ref).collect()),
        Value::Object(items) => Value::Object(redacted_object_ref(items)),
        other => other.clone(),
    }
}

fn redacted_object(items: Map<String, Value>) -> Map<String, Value> {
    let mut output = Map::with_capacity(items.len());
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
    insert_sensitive(&mut output, sensitive);
    output
}

pub(super) fn redacted_object_ref(items: &Map<String, Value>) -> Map<String, Value> {
    let mut output = Map::with_capacity(items.len());
    let mut sensitive = Vec::new();
    for (key, value) in items {
        let safe = redact_secrets(key);
        if safe == *key {
            output.insert(key.clone(), redacted_ref(value));
        } else {
            sensitive.push((safe, redacted_ref(value)));
        }
    }
    insert_sensitive(&mut output, sensitive);
    output
}

fn insert_sensitive(output: &mut Map<String, Value>, sensitive: Vec<(String, Value)>) {
    for (key, value) in sensitive {
        let mut unique = key.clone();
        let mut suffix = 1;
        while output.contains_key(&unique) {
            unique = format!("{key}#{suffix}");
            suffix += 1;
        }
        output.insert(unique, value);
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
