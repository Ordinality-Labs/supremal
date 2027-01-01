use std::collections::{BTreeMap, BTreeSet};

use forge_core::derived::{DerivedFileConfig, DerivedFileRule, DerivedRuleKind, is_safe_repo_path};
use serde_json::Value;

use super::format::Format;

pub(super) const CONFIG_PATH: &str = ".supremal.json";

#[derive(Default)]
pub(super) struct Config {
    pub(super) files: DerivedFileConfig,
    pub(super) tools: BTreeMap<String, RuleTools>,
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
        let Some(files) = config.get("derived_files") else {
            return Ok(Self::default());
        };
        let mut result = Self::default();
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
        Ok(result)
    }

    pub(super) fn protected_paths(&self) -> BTreeSet<&str> {
        let mut paths = BTreeSet::new();
        for rule in &self.files.files {
            paths.insert(rule.path.as_str());
        }
        for tools in self.tools.values() {
            for arg in tools.check.iter().chain(tools.generator.iter().flatten()) {
                if let Some(relative) = arg.strip_prefix("{tool}/") {
                    paths.insert(relative);
                }
            }
        }
        paths
    }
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
    is_safe_repo_path(path)
}
