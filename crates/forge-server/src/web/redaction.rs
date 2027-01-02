use std::borrow::Cow;

use forge_core::packet::redact_secrets_cow;
use serde_json::{Map, Value};

pub(super) fn redacted(mut value: Value) -> Value {
    redact_in_place(&mut value);
    value
}

pub(super) fn redact_in_place(value: &mut Value) {
    match value {
        Value::String(text) => {
            if let Cow::Owned(safe) = redact_secrets_cow(text) {
                *text = safe;
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_in_place(item);
            }
        }
        Value::Object(map) => redact_object_in_place(map),
        _ => {}
    }
}

fn redact_object_in_place(map: &mut Map<String, Value>) {
    let is_raster_image = is_raster_image_object(map);
    let has_sensitive_key = map.keys().any(|key| {
        !is_known_safe_schema_key(key) && matches!(redact_secrets_cow(key), Cow::Owned(_))
    });

    if !has_sensitive_key {
        for (key, val) in map.iter_mut() {
            if is_raster_image && key == "data_base64" && is_valid_base64_value(val) {
                continue;
            }
            redact_in_place(val);
        }
        return;
    }

    // Preserve all values even when different sensitive keys collapse
    // to the same redacted spelling. Reserve ordinary keys first.
    let items = std::mem::take(map);
    let mut sensitive = Vec::new();
    for (key, mut value) in items {
        if !(is_raster_image && key == "data_base64" && is_valid_base64_value(&value)) {
            redact_in_place(&mut value);
        }
        if is_known_safe_schema_key(&key) {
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
}

fn is_known_safe_schema_key(key: &str) -> bool {
    matches!(
        key,
        // Views / LandingView / TrunkView keys
        "landing"
            | "trunk"
            | "diff"
            | "data_status"
            | "missing_sources"
            | "stale_sources"
            | "source"
            | "age_ms"
            | "verdict"
            | "branch"
            | "commit"
            | "passed"
            | "failed"
            | "not_evaluated"
            | "age"
            | "open_incident"
            | "id"
            | "check"
            | "culprit_landing"
            | "batch"
            | "batch_ran_check"
            | "affected_count"
            | "groups"
            | "bucket"
            | "count"
            | "changes"
            | "change"
            | "account"
            | "repository"
            | "reason"
            | "checks"
            | "name"
            | "history"
            | "breakages"
            | "repairing_change"
            | "status"
            | "exposure"
            | "skipped_paths"
            // ReviewDiff / FileDiff / DiffHunk / DiffLine / SplitRow / ImageBlob keys
            | "mode"
            | "base_rev"
            | "head_rev"
            | "compared_against_rev"
            | "trunk_changes_removed"
            | "total_files"
            | "total_additions"
            | "total_deletions"
            | "files"
            | "comments"
            | "path"
            | "old_path"
            | "change_kind"
            | "similarity"
            | "file_kind"
            | "mime"
            | "derived_rule"
            | "collapsed_by_default"
            | "additions"
            | "deletions"
            | "hunks"
            | "truncated"
            | "truncation_reason"
            | "image_old"
            | "image_new"
            | "byte_size"
            | "old_start"
            | "old_count"
            | "new_start"
            | "new_count"
            | "header"
            | "lines"
            | "rows"
            | "left"
            | "right"
            | "kind"
            | "group_id"
            | "old_line"
            | "new_line"
            | "text"
            | "no_newline_at_eof"
            | "data_base64"
            | "author"
            | "body"
    )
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

fn is_valid_base64(s: &str) -> bool {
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

    #[test]
    fn preserves_valid_raster_base64_containing_aiza_and_redacts_spoofed_secrets() {
        // Valid base64 payload (length divisible by 4, valid alphabet + padding) containing "AIza".
        let valid_b64_with_aiza = concat!(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwC",
            "AIza",
            "SyMockRasterBytes0123456789A+/=="
        );
        assert!(is_valid_base64(valid_b64_with_aiza));

        let spoofed_ghp = concat!("ghp_", "spoofedSecretInImageField0123456");
        let spoofed_bearer = concat!("Bearer ", "spoofedBearerToken1234567");
        let spoofed_password = "password=secret1"; // length 16, '=' in middle -> not valid base64
        let aiza_outside_raster = concat!("AIza", "SyMockGoogleApiKey0123456789");

        let value = json!({
            "image_new": {
                "mime": "image/png",
                "byte_size": 68,
                "data_base64": valid_b64_with_aiza,
                "truncated": false
            },
            "spoofed_ghp": {
                "mime": "image/png",
                "data_base64": spoofed_ghp
            },
            "spoofed_bearer": {
                "mime": "image/jpeg",
                "data_base64": spoofed_bearer
            },
            "spoofed_password": {
                "mime": "image/webp",
                "data_base64": spoofed_password
            },
            "non_raster_svg": {
                "mime": "image/svg+xml",
                "data_base64": valid_b64_with_aiza
            },
            "missing_mime": {
                "data_base64": aiza_outside_raster
            }
        });

        let safe = redacted(value);
        assert_eq!(safe["image_new"]["data_base64"], valid_b64_with_aiza);
        assert_eq!(safe["spoofed_ghp"]["data_base64"], "[REDACTED]");
        assert_eq!(safe["spoofed_bearer"]["data_base64"], "[REDACTED]");
        assert_eq!(
            safe["spoofed_password"]["data_base64"],
            "password=[REDACTED]"
        );
        assert_ne!(safe["non_raster_svg"]["data_base64"], valid_b64_with_aiza);
        assert!(
            safe["non_raster_svg"]["data_base64"]
                .as_str()
                .unwrap()
                .contains("[REDACTED]")
        );
        assert_eq!(safe["missing_mime"]["data_base64"], "[REDACTED]");
        assert_eq!(redacted(safe.clone()), safe);
    }
}
