use serde_json::Value;

pub(super) fn redacted(value: Value) -> Value {
    forge_store::redaction::redact_json_value(value)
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
