use std::collections::{BTreeMap, BTreeSet};

use forge_core::derived::{DerivedFileConfig, DerivedFileRule, DerivedRuleKind};
use serde_json::Value;

use super::format::Format;

pub(super) const CONFIG_PATH: &str = ".supremal.json";

/// A fast trunk check declared under `"trunk_checks"` in `.supremal.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrunkCheckConfig {
    pub name: String,
    pub run: Vec<String>,
    pub subject: Option<String>,
    pub class: String,
    pub timeout: Option<String>,
}

/// Parsed repository-level `.supremal.json` configuration.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RepositoryConfig {
    pub derived_files: DerivedFileConfig,
    pub trunk_checks: Vec<TrunkCheckConfig>,
}

#[derive(Default)]
pub(super) struct Config {
    pub(super) files: DerivedFileConfig,
    pub(super) tools: BTreeMap<String, RuleTools>,
    pub(super) trunk_checks: Vec<TrunkCheckConfig>,
}

pub(super) struct RuleTools {
    pub(super) format: Format,
    pub(super) check: Vec<String>,
    pub(super) generator: Option<Vec<String>>,
}

impl Config {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, String> {
        let config: Value = serde_json::from_slice(bytes).map_err(|err| err.to_string())?;
        let config = config
            .as_object()
            .ok_or("expected a configuration object")?;
        let mut result = Self::default();
        if let Some(files) = config.get("derived_files") {
            for file in files.as_array().ok_or("derived_files must be an array")? {
                let file = file.as_object().ok_or("expected a derived file object")?;
                let path = file
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or("missing path")?;
                if !is_config_path(path) || path == CONFIG_PATH {
                    return Err(format!("invalid derived file path: {path}"));
                }
                if result.files.rule_for(path).is_some() {
                    return Err(format!("duplicate derived file rule: {path}"));
                }
                for field in file.keys() {
                    if !["path", "rule", "format", "check", "generate"].contains(&field.as_str()) {
                        return Err(format!("unknown derived file field: {field}"));
                    }
                }
                let kind = match file.get("rule").and_then(Value::as_str) {
                    Some("regenerate") => DerivedRuleKind::Regenerate,
                    Some("add_differences") => DerivedRuleKind::AddDifferences,
                    _ => return Err(format!("unknown derived rule for {path}")),
                };
                let format = match file.get("format") {
                    None => Format::Table,
                    Some(value) if value.as_str() == Some("file_size_ratchet") => {
                        Format::FileSizeRatchet
                    }
                    _ => return Err(format!("unknown derived file format for {path}")),
                };
                let check = command(file.get("check"), "check")?;
                let generator = match (kind, file.get("generate")) {
                    (DerivedRuleKind::Regenerate, generate) => Some(command(generate, "generate")?),
                    (DerivedRuleKind::AddDifferences, None) => None,
                    (DerivedRuleKind::AddDifferences, Some(_)) => {
                        return Err("add_differences must not specify a generator".to_owned());
                    }
                };
                result.files.files.push(DerivedFileRule {
                    path: path.to_owned(),
                    kind,
                });
                result.tools.insert(
                    path.to_owned(),
                    RuleTools {
                        format,
                        check,
                        generator,
                    },
                );
            }
        }
        if let Some(checks) = config.get("trunk_checks") {
            let mut seen_names = BTreeSet::new();
            for check in checks.as_array().ok_or("trunk_checks must be an array")? {
                let check = check.as_object().ok_or("expected a trunk check object")?;
                for field in check.keys() {
                    if !["name", "run", "subject", "class", "timeout"].contains(&field.as_str()) {
                        return Err(format!("unknown trunk check field: {field}"));
                    }
                }
                let name = check
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|name| !name.trim().is_empty())
                    .ok_or("missing trunk check name")?;
                if !seen_names.insert(name.to_owned()) {
                    return Err(format!("duplicate trunk check name: {name}"));
                }
                let run = command(check.get("run"), "run")?;
                let subject = match check.get("subject") {
                    None => None,
                    Some(value) => {
                        let s = value
                            .as_str()
                            .filter(|s| !s.is_empty() && !s.contains('\0'))
                            .ok_or_else(|| format!("invalid trunk check subject for {name}"))?;
                        Some(s.to_owned())
                    }
                };
                let class = match check.get("class") {
                    None => "whole-tree",
                    Some(value) => match value.as_str() {
                        Some(c @ ("local" | "composable" | "whole-tree" | "external")) => c,
                        _ => return Err(format!("unknown trunk check class for {name}")),
                    },
                };
                let timeout = match check.get("timeout") {
                    None => None,
                    Some(value) => {
                        let raw = value
                            .as_str()
                            .filter(|raw| is_valid_timeout(raw))
                            .ok_or_else(|| format!("invalid trunk check timeout for {name}"))?;
                        Some(raw.to_owned())
                    }
                };
                result.trunk_checks.push(TrunkCheckConfig {
                    name: name.to_owned(),
                    run,
                    subject,
                    class: class.to_owned(),
                    timeout,
                });
            }
        }
        Ok(result)
    }

    pub(super) fn into_repository_config(self) -> RepositoryConfig {
        RepositoryConfig {
            derived_files: self.files,
            trunk_checks: self.trunk_checks,
        }
    }
}

fn is_valid_timeout(raw: &str) -> bool {
    let digits = if let Some(d) = raw.strip_suffix("ms") {
        d
    } else if let Some(d) = raw.strip_suffix(['s', 'm', 'h']) {
        d
    } else {
        return false;
    };
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<u64>().is_ok_and(|n| n > 0)
}

fn command(value: Option<&Value>, field: &str) -> Result<Vec<String>, String> {
    let args = value
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{field} must be a nonempty array of arguments"))?;
    let args: Vec<String> = args
        .iter()
        .map(|arg| {
            arg.as_str()
                .filter(|arg| !arg.contains('\0'))
                .map(str::to_owned)
        })
        .collect::<Option<_>>()
        .ok_or_else(|| format!("invalid argument in {field}"))?;
    let program = args
        .first()
        .ok_or_else(|| format!("{field} must not be empty"))?;
    if let Some(path) = program.strip_prefix("{tool}/") {
        if !is_config_path(path) {
            return Err(format!("invalid trusted tool path: {path}"));
        }
    } else if program.is_empty()
        || !program
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        || matches!(program.as_str(), "." | "..")
    {
        return Err(format!(
            "{field} executable must be a tool path or program name"
        ));
    } else if !args
        .get(1)
        .and_then(|arg| arg.strip_prefix("{tool}/"))
        .is_some_and(is_config_path)
    {
        return Err(format!("{field} must name a script from trusted trunk"));
    }
    Ok(args)
}

pub(super) fn is_config_path(path: &str) -> bool {
    !path.contains(['\\', ':', '\0', '\r', '\n'])
        && path.split('/').all(|part| {
            !part.is_empty() && !part.ends_with(['.', ' ']) && !part.eq_ignore_ascii_case(".git")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_derived_files_and_trunk_checks_together() {
        let raw = br#"{
            "derived_files": [
                {
                    "path": "scripts/file-size-ratchet-baseline.json",
                    "rule": "add_differences",
                    "format": "file_size_ratchet",
                    "check": ["python", "{tool}/scripts/check-file-size-ratchet.py", "--root", "{tree}", "--check-slack"]
                }
            ],
            "trunk_checks": [
                {
                    "name": "file-size-ratchet",
                    "run": ["python", "{tool}/scripts/check-file-size-ratchet.py", "--check-slack"],
                    "subject": "{tree}",
                    "class": "whole-tree",
                    "timeout": "30s"
                }
            ]
        }"#;
        let parsed = Config::parse(raw)
            .expect("valid config")
            .into_repository_config();
        assert_eq!(parsed.derived_files.files.len(), 1);
        assert_eq!(parsed.trunk_checks.len(), 1);
        assert_eq!(parsed.trunk_checks[0].name, "file-size-ratchet");
        assert_eq!(parsed.trunk_checks[0].class, "whole-tree");
        assert_eq!(parsed.trunk_checks[0].subject.as_deref(), Some("{tree}"));
        assert_eq!(parsed.trunk_checks[0].timeout.as_deref(), Some("30s"));
    }

    #[test]
    fn parses_empty_starter_config_and_rejects_invalid_trunk_check() {
        let starter = Config::parse(br#"{"derived_files":[],"trunk_checks":[]}"#)
            .expect("starter config")
            .into_repository_config();
        assert!(starter.derived_files.files.is_empty());
        assert!(starter.trunk_checks.is_empty());

        let bad_class = Config::parse(
            br#"{"trunk_checks":[{"name":"x","run":["{tool}/check"],"class":"invalid"}]}"#,
        );
        assert!(bad_class.is_err());

        let bad_timeout = Config::parse(
            br#"{"trunk_checks":[{"name":"x","run":["{tool}/check"],"timeout":"0s"}]}"#,
        );
        assert!(bad_timeout.is_err());
    }
}
