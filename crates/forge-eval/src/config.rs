//! Parser for `[[trunk_check]]` definitions loaded exclusively from the last
//! trusted trunk commit (Design §4).

use std::time::Duration;

use forge_core::check_class::CheckClass;
use forge_git::ManagedMirror;

use crate::EvalError;

/// Default wall-clock timeout when `timeout` is omitted in `[[trunk_check]]`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default repository-relative config paths searched in the trusted trunk commit.
pub const DEFAULT_CONFIG_PATHS: [&str; 2] = ["supremal.toml", ".supremal.toml"];

/// A single `[[trunk_check]]` definition from a repository's trusted trunk commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrunkCheckConfig {
    pub name: String,
    /// Executable and arguments (`run[0]` is program, `run[1..]` are args).
    pub run: Vec<String>,
    /// Subject argument template (commonly `"{tree}"`).
    pub subject: String,
    /// Check dependency class (defaults to `CheckClass::WholeTree`).
    pub class: CheckClass,
    /// Hard wall-clock timeout for each check invocation.
    pub timeout: Duration,
    /// Optional explicit checker paths in addition to those inferred from `{tool}/...`.
    pub checker_paths: Vec<String>,
    /// Optional per-check memory ceiling in bytes (overrides policy default if set).
    pub memory_limit_bytes: Option<u64>,
}

impl TrunkCheckConfig {
    /// Returns true when this check cleanly separates `{tool}` (from trusted
    /// trunk) from `{tree}` (the candidate tree treated as data).
    ///
    /// A check cannot separate `{tool}` from `{tree}` if:
    /// - `run` is empty,
    /// - the program (`run[0]`) references `{tree}`,
    /// - no token in `run` references `{tool}`, or
    /// - neither `run` nor `subject` references `{tree}`.
    pub fn can_separate_tool_and_tree(&self) -> bool {
        let Some(program) = self.run.first() else {
            return false;
        };
        if program.contains("{tree}") {
            return false;
        }
        let has_tool = self.run.iter().any(|tok| tok.contains("{tool}"));
        let has_tree =
            self.run.iter().any(|tok| tok.contains("{tree}")) || self.subject.contains("{tree}");
        has_tool && has_tree
    }

    /// Return all normalized repository-relative paths belonging to the checker
    /// itself: explicit `checker_paths` plus paths inferred from `{tool}/<path>`
    /// tokens in `run`.
    pub fn all_checker_paths(&self) -> Vec<String> {
        let mut paths = Vec::new();
        for p in &self.checker_paths {
            let norm = normalize_repo_path(p);
            if !norm.is_empty() && !paths.contains(&norm) {
                paths.push(norm);
            }
        }
        for tok in &self.run {
            if let Some(rest) = tok.strip_prefix("{tool}/") {
                let norm = normalize_repo_path(rest);
                if !norm.is_empty() && !paths.contains(&norm) {
                    paths.push(norm);
                }
            }
        }
        paths
    }

    /// Returns true if any changed repository path modifies this check's tool/checker.
    pub fn edits_checker(&self, changed_paths: &[String]) -> bool {
        let checker_paths = self.all_checker_paths();
        if checker_paths.is_empty() {
            return false;
        }
        changed_paths.iter().any(|changed| {
            let norm_changed = normalize_repo_path(changed);
            checker_paths.iter().any(|pattern| {
                if let Some(dir) = pattern.strip_suffix('/') {
                    norm_changed == dir || norm_changed.starts_with(pattern)
                } else {
                    norm_changed == *pattern
                }
            })
        })
    }
}

/// Load `[[trunk_check]]` definitions exclusively from `trusted_trunk_commit`
/// inside `mirror`. Never reads from any candidate branch or working tree.
pub fn load_trunk_checks_from_commit(
    mirror: &ManagedMirror,
    trusted_trunk_commit: &str,
    config_path: Option<&str>,
) -> Result<Vec<TrunkCheckConfig>, EvalError> {
    let bytes = match config_path {
        Some(path) => mirror.read_blob(trusted_trunk_commit, path)?,
        None => {
            let mut found = None;
            for candidate in DEFAULT_CONFIG_PATHS {
                if let Some(data) = mirror.read_blob(trusted_trunk_commit, candidate)? {
                    found = Some(data);
                    break;
                }
            }
            found
        }
    };

    let Some(bytes) = bytes else {
        return Ok(Vec::new());
    };
    let text = String::from_utf8(bytes)
        .map_err(|err| EvalError::Config(format!("config file is not valid UTF-8: {err}")))?;
    parse_trunk_checks_toml(&text)
}

/// Parse `[[trunk_check]]` table array entries from TOML text.
///
/// Unrelated TOML sections are ignored so repository-wide Supremal configs can
/// coexist in the same file.
pub fn parse_trunk_checks_toml(input: &str) -> Result<Vec<TrunkCheckConfig>, EvalError> {
    #[derive(Default)]
    struct Builder {
        name: Option<String>,
        run: Option<Vec<String>>,
        subject: Option<String>,
        class: Option<CheckClass>,
        timeout: Option<Duration>,
        checker_paths: Vec<String>,
        memory_limit_bytes: Option<u64>,
    }

    impl Builder {
        fn build(self) -> Result<TrunkCheckConfig, EvalError> {
            let name = self
                .name
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| EvalError::Config(String::from("trunk_check missing `name`")))?;
            let run = self
                .run
                .filter(|v| !v.is_empty() && !v[0].trim().is_empty())
                .ok_or_else(|| {
                    EvalError::Config(format!(
                        "trunk_check `{name}` missing non-empty `run` array"
                    ))
                })?;
            Ok(TrunkCheckConfig {
                name,
                run,
                subject: self.subject.unwrap_or_default(),
                class: self.class.unwrap_or(CheckClass::WholeTree),
                timeout: self.timeout.unwrap_or(DEFAULT_TIMEOUT),
                checker_paths: self.checker_paths,
                memory_limit_bytes: self.memory_limit_bytes,
            })
        }
    }

    let mut checks = Vec::new();
    let mut current: Option<Builder> = None;
    let mut in_trunk_check = false;

    let lines: Vec<&str> = input.lines().collect();
    let mut idx = 0_usize;
    while idx < lines.len() {
        let raw_line = strip_toml_comment(lines[idx]).trim();
        idx += 1;
        if raw_line.is_empty() {
            continue;
        }

        if raw_line.starts_with("[[") && raw_line.ends_with("]]") {
            let section = raw_line[2..raw_line.len() - 2].trim();
            if let Some(builder) = current.take() {
                checks.push(builder.build()?);
            }
            if section == "trunk_check" {
                in_trunk_check = true;
                current = Some(Builder::default());
            } else {
                in_trunk_check = false;
            }
            continue;
        }

        if raw_line.starts_with('[') && raw_line.ends_with(']') {
            if let Some(builder) = current.take() {
                checks.push(builder.build()?);
            }
            in_trunk_check = false;
            continue;
        }

        if !in_trunk_check {
            continue;
        }

        let Some((key_raw, val_raw)) = raw_line.split_once('=') else {
            return Err(EvalError::Config(format!(
                "expected key = value on line {idx}: `{raw_line}`"
            )));
        };
        let key = key_raw.trim();
        let mut value = val_raw.trim().to_owned();

        // Support multiline arrays `[ ... \n ... ]`.
        if value.starts_with('[') && !array_is_balanced(&value) {
            while idx < lines.len() {
                let next_part = strip_toml_comment(lines[idx]).trim();
                idx += 1;
                if !next_part.is_empty() {
                    value.push(' ');
                    value.push_str(next_part);
                }
                if array_is_balanced(&value) {
                    break;
                }
            }
        }

        let builder = current.as_mut().expect("in_trunk_check implies builder");
        match key {
            "name" => {
                builder.name = Some(parse_toml_string(&value)?);
            }
            "run" => {
                builder.run = Some(parse_toml_string_array(&value)?);
            }
            "subject" => {
                builder.subject = Some(parse_toml_string(&value)?);
            }
            "class" => {
                let raw_class = parse_toml_string(&value)?;
                let parsed = CheckClass::parse(&raw_class).ok_or_else(|| {
                    EvalError::Config(format!("unknown check class `{raw_class}`"))
                })?;
                builder.class = Some(parsed);
            }
            "timeout" => {
                let raw_timeout = parse_toml_string(&value)?;
                builder.timeout = Some(parse_duration(&raw_timeout)?);
            }
            "checker_paths" => {
                builder.checker_paths = parse_toml_string_array(&value)?;
            }
            "memory_limit_mb" => {
                let mb: u64 = value
                    .replace('_', "")
                    .parse()
                    .map_err(|_| EvalError::Config(format!("invalid memory_limit_mb `{value}`")))?;
                if mb == 0 {
                    return Err(EvalError::Config(String::from(
                        "memory_limit_mb must be greater than zero",
                    )));
                }
                builder.memory_limit_bytes = Some(mb.saturating_mul(1024 * 1024));
            }
            other => {
                return Err(EvalError::Config(format!(
                    "unsupported field `{other}` in [[trunk_check]]"
                )));
            }
        }
    }

    if let Some(builder) = current.take() {
        checks.push(builder.build()?);
    }

    Ok(checks)
}

/// Parse a human duration string such as `"30s"`, `"500ms"`, or `"2m"`.
pub fn parse_duration(raw: &str) -> Result<Duration, EvalError> {
    let trimmed = raw.trim();
    let (num_str, multiplier_ms) = if let Some(s) = trimmed.strip_suffix("ms") {
        (s, 1_u64)
    } else if let Some(s) = trimmed.strip_suffix('s') {
        (s, 1_000_u64)
    } else if let Some(s) = trimmed.strip_suffix('m') {
        (s, 60_000_u64)
    } else {
        return Err(EvalError::Config(format!(
            "invalid duration `{raw}` (expected suffix ms, s, or m)"
        )));
    };
    let value: u64 = num_str
        .trim()
        .parse()
        .map_err(|_| EvalError::Config(format!("invalid duration number in `{raw}`")))?;
    if value == 0 {
        return Err(EvalError::Config(format!(
            "duration must be greater than zero: `{raw}`"
        )));
    }
    Ok(Duration::from_millis(value.saturating_mul(multiplier_ms)))
}

pub(crate) fn normalize_repo_path(path: &str) -> String {
    let normalized = path.trim().replace('\\', "/");
    normalized
        .strip_prefix("./")
        .unwrap_or(&normalized)
        .to_owned()
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..i],
                _ => {}
            }
        }
    }
    line
}

fn array_is_balanced(s: &str) -> bool {
    let mut depth = 0_i32;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in s.chars() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '[' => depth += 1,
                ']' => depth -= 1,
                _ => {}
            }
        }
    }
    depth == 0
}

fn parse_toml_string(raw: &str) -> Result<String, EvalError> {
    let s = raw.trim();
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        return Ok(s[1..s.len() - 1].to_owned());
    }
    if !(s.starts_with('"') && s.ends_with('"') && s.len() >= 2) {
        return Err(EvalError::Config(format!(
            "expected quoted string: `{raw}`"
        )));
    }
    let mut out = String::with_capacity(s.len() - 2);
    let mut chars = s[1..s.len() - 1].chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let Some(esc) = chars.next() else {
                return Err(EvalError::Config(format!(
                    "unterminated escape in string: `{raw}`"
                )));
            };
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => {
                    return Err(EvalError::Config(format!(
                        "unsupported escape `\\{other}` in `{raw}`"
                    )));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_toml_string_array(raw: &str) -> Result<Vec<String>, EvalError> {
    let s = raw.trim();
    if !(s.starts_with('[') && s.ends_with(']')) {
        return Err(EvalError::Config(format!(
            "expected string array `[...]`: `{raw}`"
        )));
    }
    let inner = s[1..s.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut start = 0_usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, ch) in inner.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                ',' => {
                    let elem = inner[start..i].trim();
                    if !elem.is_empty() {
                        items.push(parse_toml_string(elem)?);
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(parse_toml_string(tail)?);
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_design_doc_trunk_check_toml() {
        let toml = r#"
# Repository Supremal configuration
[other_section]
ignored = "value"

[[trunk_check]]
name = "file-size-ratchet"
run = ["python", "{tool}/scripts/check-file-size-ratchet.py", "--check-slack"]
subject = "{tree}"
class = "whole-tree"
timeout = "30s"
"#;
        let checks = parse_trunk_checks_toml(toml).unwrap();
        assert_eq!(checks.len(), 1);
        let c = &checks[0];
        assert_eq!(c.name, "file-size-ratchet");
        assert_eq!(
            c.run,
            vec![
                "python",
                "{tool}/scripts/check-file-size-ratchet.py",
                "--check-slack"
            ]
        );
        assert_eq!(c.subject, "{tree}");
        assert_eq!(c.class, CheckClass::WholeTree);
        assert_eq!(c.timeout, Duration::from_secs(30));
        assert!(c.can_separate_tool_and_tree());
        assert_eq!(
            c.all_checker_paths(),
            vec!["scripts/check-file-size-ratchet.py"]
        );
    }

    #[test]
    fn detects_non_separable_checks() {
        let toml = r#"
[[trunk_check]]
name = "in-tree-test"
run = ["cargo", "test"]
class = "whole-tree"
timeout = "60s"
"#;
        let checks = parse_trunk_checks_toml(toml).unwrap();
        assert!(!checks[0].can_separate_tool_and_tree());
    }

    #[test]
    fn rejects_invalid_class_and_duration() {
        let bad_class = r#"
[[trunk_check]]
name = "x"
run = ["python", "{tool}/x.py"]
class = "invalid"
"#;
        assert!(parse_trunk_checks_toml(bad_class).is_err());

        let bad_timeout = r#"
[[trunk_check]]
name = "x"
run = ["python", "{tool}/x.py"]
timeout = "0s"
"#;
        assert!(parse_trunk_checks_toml(bad_timeout).is_err());
    }
}
