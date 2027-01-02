use forge_store::redaction::{
    JsonRedactionOptions, redact_json_value_in_place_with_options, redact_json_value_with_options,
};
use serde_json::Value;

const WEB_REDACTION_OPTIONS: JsonRedactionOptions = JsonRedactionOptions {
    is_known_safe_key: is_known_safe_schema_key,
    preserve_raster_image_base64: true,
};

pub(super) fn redacted(value: Value) -> Value {
    redact_json_value_with_options(value, WEB_REDACTION_OPTIONS)
}

#[allow(dead_code)]
pub(super) fn redact_in_place(value: &mut Value) {
    redact_json_value_in_place_with_options(value, WEB_REDACTION_OPTIONS);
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

#[cfg(test)]
mod tests {
    use super::*;
    use forge_store::redaction::is_valid_base64;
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
