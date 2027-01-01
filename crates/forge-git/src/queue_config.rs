//! Trusted-trunk `.supremal.json` parser for queue partitions, priority tiers, and freeze windows.

use std::collections::BTreeSet;
use std::path::Path;

use forge_core::queue_config::{
    FreezeWindow, MINUTES_PER_DAY, PriorityTier, QueueConfig, QueuePartitionRule, WeekdayUtc,
    validate_glob,
};
use serde_json::Value;

use crate::{GitError, ManagedMirror, safe_git_command, validate_safe_rev};

/// Path of the trusted-trunk configuration file.
pub const QUEUE_CONFIG_PATH: &str = ".supremal.json";

/// Parse and validate the optional `"queue"` section of a trusted-trunk `.supremal.json`.
///
/// If `"queue"` is omitted, returns [`QueueConfig::default()`].
pub fn parse_queue_config(bytes: &[u8]) -> Result<QueueConfig, String> {
    let root: Value = serde_json::from_slice(bytes).map_err(|err| err.to_string())?;
    let root = root
        .as_object()
        .ok_or_else(|| "expected a configuration object".to_owned())?;
    let Some(queue) = root.get("queue") else {
        return Ok(QueueConfig::default());
    };
    let queue = queue
        .as_object()
        .ok_or_else(|| "queue must be an object".to_owned())?;
    for field in queue.keys() {
        if ![
            "default_partition",
            "partitions",
            "priority_tiers",
            "freeze_windows",
        ]
        .contains(&field.as_str())
        {
            return Err(format!("unknown queue field: {field}"));
        }
    }

    let mut result = QueueConfig::default();

    if let Some(default_partition) = queue.get("default_partition") {
        let name = default_partition
            .as_str()
            .ok_or_else(|| "default_partition must be a string".to_owned())?;
        validate_identifier(name, "default_partition")?;
        result.default_partition = name.to_owned();
    }

    if let Some(partitions) = queue.get("partitions") {
        let items = partitions
            .as_array()
            .ok_or_else(|| "queue.partitions must be an array".to_owned())?;
        let mut seen_names = BTreeSet::new();
        for item in items {
            let obj = item
                .as_object()
                .ok_or_else(|| "each partition entry must be an object".to_owned())?;
            for field in obj.keys() {
                if !["name", "paths", "queue_rule", "batch_size"].contains(&field.as_str()) {
                    return Err(format!("unknown partition field: {field}"));
                }
            }
            let name = obj
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| "partition missing name".to_owned())?;
            validate_identifier(name, "partition name")?;
            if !seen_names.insert(name.to_ascii_lowercase()) {
                return Err(format!("duplicate partition name: {name}"));
            }
            let paths_val = obj
                .get("paths")
                .and_then(Value::as_array)
                .ok_or_else(|| format!("partition {name} missing paths array"))?;
            if paths_val.is_empty() {
                return Err(format!(
                    "partition {name} must declare at least one path glob"
                ));
            }
            let mut paths = Vec::with_capacity(paths_val.len());
            for path_val in paths_val {
                let glob = path_val
                    .as_str()
                    .ok_or_else(|| format!("partition {name} path glob must be a string"))?;
                validate_glob(glob)
                    .map_err(|err| format!("invalid glob in partition {name} ({glob}): {err}"))?;
                paths.push(glob.to_owned());
            }
            let queue_rule = match obj.get("queue_rule") {
                None | Some(Value::Null) => None,
                Some(val) => {
                    let rule = val
                        .as_str()
                        .ok_or_else(|| format!("partition {name} queue_rule must be a string"))?;
                    validate_identifier(rule, "queue_rule")?;
                    Some(rule.to_owned())
                }
            };
            let batch_size = match obj.get("batch_size") {
                None | Some(Value::Null) => None,
                Some(val) => {
                    let size = val
                        .as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .filter(|&n| n > 0)
                        .ok_or_else(|| {
                            format!("partition {name} batch_size must be a positive integer")
                        })?;
                    Some(size)
                }
            };
            result.partitions.push(QueuePartitionRule {
                name: name.to_owned(),
                paths,
                queue_rule,
                batch_size,
            });
        }
    }

    let mut tier_names = BTreeSet::new();
    if let Some(tiers) = queue.get("priority_tiers") {
        let items = tiers
            .as_array()
            .ok_or_else(|| "queue.priority_tiers must be an array".to_owned())?;
        let mut seen_labels = BTreeSet::new();
        let mut repair_count = 0_usize;
        for item in items {
            let obj = item
                .as_object()
                .ok_or_else(|| "each priority tier must be an object".to_owned())?;
            for field in obj.keys() {
                if !["name", "label", "rank", "repair"].contains(&field.as_str()) {
                    return Err(format!("unknown priority tier field: {field}"));
                }
            }
            let name = obj
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| "priority tier missing name".to_owned())?;
            validate_identifier(name, "priority tier name")?;
            if !tier_names.insert(name.to_ascii_lowercase()) {
                return Err(format!("duplicate priority tier name: {name}"));
            }
            let label = obj
                .get("label")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("priority tier {name} missing label"))?;
            validate_label(label)?;
            if !seen_labels.insert(label.to_ascii_lowercase()) {
                return Err(format!("duplicate priority tier label: {label}"));
            }
            let rank = obj
                .get("rank")
                .and_then(Value::as_i64)
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(|| format!("priority tier {name} rank must be a 32-bit integer"))?;
            let is_repair_tier = match obj.get("repair") {
                None => false,
                Some(val) => val
                    .as_bool()
                    .ok_or_else(|| format!("priority tier {name} repair must be a boolean"))?,
            };
            if is_repair_tier {
                repair_count += 1;
                if repair_count > 1 {
                    return Err("at most one priority tier may be marked as repair".to_owned());
                }
            }
            result.priority_tiers.push(PriorityTier {
                name: name.to_owned(),
                label: label.to_owned(),
                rank,
                is_repair_tier,
            });
        }
    }

    if let Some(windows) = queue.get("freeze_windows") {
        let items = windows
            .as_array()
            .ok_or_else(|| "queue.freeze_windows must be an array".to_owned())?;
        let mut seen_ids = BTreeSet::new();
        for item in items {
            let obj = item
                .as_object()
                .ok_or_else(|| "each freeze window must be an object".to_owned())?;
            for field in obj.keys() {
                if ![
                    "id",
                    "reason",
                    "days_utc",
                    "start_utc",
                    "end_utc",
                    "exempt_tiers",
                ]
                .contains(&field.as_str())
                {
                    return Err(format!("unknown freeze window field: {field}"));
                }
            }
            let id = obj
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| "freeze window missing id".to_owned())?;
            validate_identifier(id, "freeze window id")?;
            if !seen_ids.insert(id.to_ascii_lowercase()) {
                return Err(format!("duplicate freeze window id: {id}"));
            }
            let reason = obj
                .get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|r| !r.is_empty() && !r.chars().any(char::is_control))
                .ok_or_else(|| format!("freeze window {id} must have a non-empty reason"))?;
            let days_val = obj
                .get("days_utc")
                .and_then(Value::as_array)
                .ok_or_else(|| format!("freeze window {id} missing days_utc array"))?;
            if days_val.is_empty() {
                return Err(format!("freeze window {id} days_utc must not be empty"));
            }
            let mut days_utc = Vec::with_capacity(days_val.len());
            let mut seen_days = BTreeSet::new();
            for day_val in days_val {
                let raw_day = day_val
                    .as_str()
                    .ok_or_else(|| format!("freeze window {id} weekday must be a string"))?;
                let day = WeekdayUtc::parse(raw_day)
                    .ok_or_else(|| format!("freeze window {id} invalid UTC weekday: {raw_day}"))?;
                if !seen_days.insert(day) {
                    return Err(format!(
                        "freeze window {id} duplicate UTC weekday: {raw_day}"
                    ));
                }
                days_utc.push(day);
            }
            let start_str = obj
                .get("start_utc")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("freeze window {id} missing start_utc"))?;
            let end_str = obj
                .get("end_utc")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("freeze window {id} missing end_utc"))?;
            let start_minute_utc = parse_hh_mm(start_str, false)
                .ok_or_else(|| format!("freeze window {id} invalid start_utc: {start_str}"))?;
            let end_minute_utc = parse_hh_mm(end_str, true)
                .ok_or_else(|| format!("freeze window {id} invalid end_utc: {end_str}"))?;
            if start_minute_utc == end_minute_utc {
                return Err(format!(
                    "freeze window {id} start_utc and end_utc must differ"
                ));
            }
            let mut exempt_tiers = Vec::new();
            if let Some(exempt_val) = obj.get("exempt_tiers") {
                let exempt_arr = exempt_val
                    .as_array()
                    .ok_or_else(|| format!("freeze window {id} exempt_tiers must be an array"))?;
                let mut seen_exempt = BTreeSet::new();
                for tier_val in exempt_arr {
                    let tier_name = tier_val.as_str().ok_or_else(|| {
                        format!("freeze window {id} exempt tier must be a string")
                    })?;
                    validate_identifier(tier_name, "exempt tier")?;
                    let key = tier_name.to_ascii_lowercase();
                    if !seen_exempt.insert(key.clone()) {
                        return Err(format!(
                            "freeze window {id} duplicate exempt tier: {tier_name}"
                        ));
                    }
                    if !tier_names.is_empty() && !tier_names.contains(&key) {
                        return Err(format!(
                            "freeze window {id} exempt tier {tier_name} is not defined in priority_tiers"
                        ));
                    }
                    exempt_tiers.push(tier_name.to_owned());
                }
            }
            result.freeze_windows.push(FreezeWindow {
                id: id.to_owned(),
                reason: reason.to_owned(),
                days_utc,
                start_minute_utc,
                end_minute_utc,
                exempt_tiers,
            });
        }
    }

    Ok(result)
}

/// Read and parse `.supremal.json` exclusively from `trusted_trunk` in `repo`.
///
/// Returns `Ok(QueueConfig::default())` when `.supremal.json` does not exist on `trusted_trunk`.
pub fn load_trusted_queue_config(
    repo: &Path,
    trusted_trunk: &str,
) -> Result<QueueConfig, GitError> {
    validate_safe_rev("trusted_trunk", trusted_trunk)?;
    let spec = format!("{trusted_trunk}:{QUEUE_CONFIG_PATH}");
    let output = safe_git_command(Some(repo), &["cat-file", "-e", &spec], None, false).output()?;
    if !output.status.success() {
        return Ok(QueueConfig::default());
    }
    let blob = safe_git_command(Some(repo), &["show", &spec], None, false).output()?;
    if !blob.status.success() {
        return Err(GitError::CommandFailed {
            args: vec!["show".to_owned(), spec],
            stderr: String::from_utf8_lossy(&blob.stderr).into_owned(),
        });
    }
    parse_queue_config(&blob.stdout).map_err(GitError::InvalidArg)
}

impl ManagedMirror {
    /// Load and validate queue configuration exclusively from `trusted_trunk`.
    pub fn load_trusted_queue_config(&self, trusted_trunk: &str) -> Result<QueueConfig, GitError> {
        load_trusted_queue_config(&self.mirror_dir, trusted_trunk)
    }
}

fn validate_identifier(value: &str, field: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > 64
        || matches!(value, "." | "..")
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid {field}: {value}"));
    }
    Ok(())
}

fn validate_label(label: &str) -> Result<(), String> {
    if label.trim().is_empty()
        || label.len() > 100
        || label.chars().any(char::is_control)
        || label.contains(['\0', '\r', '\n'])
    {
        return Err(format!("invalid priority label: {label}"));
    }
    Ok(())
}

fn parse_hh_mm(raw: &str, allow_24_00: bool) -> Option<u16> {
    let (h, m) = raw.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let hours: u16 = h.parse().ok()?;
    let minutes: u16 = m.parse().ok()?;
    if allow_24_00 && hours == 24 && minutes == 0 {
        return Some(MINUTES_PER_DAY);
    }
    if hours < 24 && minutes < 60 {
        Some(hours * 60 + minutes)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn parses_valid_partitions_priority_tiers_and_freeze_windows() {
        let json = br#"{
            "queue": {
                "default_partition": "default",
                "partitions": [
                    {
                        "name": "core-solo",
                        "paths": ["crates/kernel/**", "crates/keystore/**"],
                        "queue_rule": "core-solo",
                        "batch_size": 1
                    },
                    {
                        "name": "default",
                        "paths": ["**"],
                        "batch_size": 6
                    }
                ],
                "priority_tiers": [
                    { "name": "urgent", "label": "trunk-fix", "rank": 3000, "repair": true },
                    { "name": "high", "label": "priority:high", "rank": 2000 },
                    { "name": "normal", "label": "priority:normal", "rank": 1000 }
                ],
                "freeze_windows": [
                    {
                        "id": "weekend-freeze",
                        "reason": "Weekend merge freeze",
                        "days_utc": ["sat", "sun"],
                        "start_utc": "00:00",
                        "end_utc": "24:00",
                        "exempt_tiers": ["urgent"]
                    }
                ]
            }
        }"#;
        let config = parse_queue_config(json).unwrap();
        assert_eq!(config.partitions.len(), 2);
        assert_eq!(config.partitions[0].batch_size, Some(1));
        assert_eq!(config.priority_tiers.len(), 3);
        assert_eq!(config.repair_label(), "trunk-fix");
        assert_eq!(config.freeze_windows.len(), 1);
        assert_eq!(config.freeze_windows[0].end_minute_utc, 1_440);
        assert!(config.freeze_windows[0].is_tier_exempt("urgent"));
    }

    #[test]
    fn rejects_duplicates_invalid_globs_untrusted_paths_and_unknown_exempt_tiers() {
        for bad in [
            br#"{"queue":{"partitions":[{"name":"a","paths":["src/**"]},{"name":"A","paths":["docs/**"]}]}}"#.as_slice(),
            br#"{"queue":{"partitions":[{"name":"a","paths":["../escape/**"]}]}}"#.as_slice(),
            br#"{"queue":{"partitions":[{"name":"a","paths":[".git/config"]}]}}"#.as_slice(),
            br#"{"queue":{"partitions":[{"name":"a","paths":[".supremal.json"]}]}}"#.as_slice(),
            br#"{"queue":{"partitions":[{"name":"a","paths":["crates/***/*.rs"]}]}}"#.as_slice(),
            br#"{"queue":{"priority_tiers":[{"name":"high","label":"p:1","rank":1},{"name":"low","label":"P:1","rank":0}]}}"#.as_slice(),
            br#"{"queue":{"priority_tiers":[{"name":"high","label":"p:1","rank":1}],"freeze_windows":[{"id":"w1","reason":"r","days_utc":["sat"],"start_utc":"00:00","end_utc":"24:00","exempt_tiers":["missing"]}]}}"#.as_slice(),
        ] {
            assert!(
                parse_queue_config(bad).is_err(),
                "expected config rejection for {}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn loads_queue_config_only_from_trusted_trunk_ignoring_branch_edits() {
        let dir = std::env::temp_dir().join(format!(
            "sup-queue-cfg-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&dir)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        git(&["init", "-b", "main"]);
        fs::write(
            dir.join(".supremal.json"),
            r#"{"queue":{"partitions":[{"name":"core-solo","paths":["crates/kernel/**"]}]}}"#,
        )
        .unwrap();
        git(&["add", ".supremal.json"]);
        git(&["commit", "-m", "trusted trunk config"]);
        git(&["checkout", "-b", "untrusted-pr"]);
        fs::write(
            dir.join(".supremal.json"),
            r#"{"queue":{"partitions":[{"name":"malicious","paths":["**"]}]}}"#,
        )
        .unwrap();
        git(&["add", ".supremal.json"]);
        git(&["commit", "-m", "untrusted branch edit"]);

        let loaded = load_trusted_queue_config(&dir, "main").unwrap();
        assert_eq!(loaded.partitions.len(), 1);
        assert_eq!(loaded.partitions[0].name, "core-solo");
        let _ = fs::remove_dir_all(&dir);
    }
}
