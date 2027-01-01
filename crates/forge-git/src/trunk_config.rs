//! Parser for `.supremal.json` `trunk_checks` loaded from a pinned trusted trunk commit.

use std::collections::BTreeSet;
use std::time::Duration;

use forge_core::batch_rehearsal::CandidateCheckSpec;
use forge_core::check_class::CheckClass;
use serde_json::Value;

use crate::sandbox::{SandboxConfig, SandboxLimits};
use crate::{GitError, ManagedMirror, TrunkCheckCommand, run_git, validate_safe_rev};

/// Path to the Supremal repository configuration file on trusted trunk.
pub const TRUNK_CONFIG_PATH: &str = ".supremal.json";

/// Default wall-clock timeout for a configured fast trunk check (30 seconds).
pub const DEFAULT_CHECK_TIMEOUT: Duration = Duration::from_secs(30);
/// Default memory limit for a sandboxed trunk check (256 MiB).
pub const DEFAULT_CHECK_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
/// Default ephemeral disk scratch limit for a sandboxed trunk check (64 MiB).
pub const DEFAULT_CHECK_DISK_BYTES: u64 = 64 * 1024 * 1024;
/// Default process limit for a sandboxed trunk check.
pub const DEFAULT_CHECK_PROCESSES: u32 = 64;

/// Parsed trunk check configuration from `.supremal.json` on trusted trunk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrunkConfig {
    pub trunk_checks: Vec<TrunkCheckConfig>,
    pub required_checks: Vec<String>,
}

/// One configured fast trunk check entry in `.supremal.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrunkCheckConfig {
    pub name: String,
    pub command: Vec<String>,
    pub class: CheckClass,
    pub inputs: Vec<String>,
    pub checker_paths: Vec<String>,
    pub timeout: Duration,
    pub memory_limit: u64,
    pub disk_limit: u64,
    pub processes: u32,
    pub requires_sandbox: bool,
}

impl TrunkCheckConfig {
    /// Convert this config entry into a [`TrunkCheckCommand`] ready for execution.
    pub fn to_trunk_check_command(&self, sandbox: Option<SandboxConfig>) -> TrunkCheckCommand {
        let program = self.command.first().cloned().unwrap_or_default();
        let args = self
            .command
            .get(1..)
            .map(<[String]>::to_vec)
            .unwrap_or_default();
        let sandbox = sandbox.map(|mut cfg| {
            cfg.limits = SandboxLimits {
                memory_bytes: self.memory_limit,
                disk_bytes: self.disk_limit,
                processes: self.processes,
            };
            cfg
        });
        TrunkCheckCommand {
            spec: CandidateCheckSpec {
                name: self.name.clone(),
                class: self.class,
                fast: true,
                requires_sandbox: self.requires_sandbox,
            },
            program,
            args,
            checker_paths: self.checker_paths.clone(),
            timeout: self.timeout,
            sandbox,
        }
    }
}

impl TrunkConfig {
    /// Parse `.supremal.json` bytes and extract `trunk_checks` and optional `required_checks`.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let root: Value = serde_json::from_slice(bytes).map_err(|err| err.to_string())?;
        let obj = root
            .as_object()
            .ok_or_else(|| "expected a configuration object".to_owned())?;

        let mut required_checks = Vec::new();
        if let Some(req_val) = obj.get("required_checks") {
            let arr = req_val
                .as_array()
                .ok_or_else(|| "required_checks must be an array of strings".to_owned())?;
            let mut seen = BTreeSet::new();
            for entry in arr {
                let name = entry
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.contains('\0'))
                    .ok_or_else(|| "invalid check name in required_checks".to_owned())?;
                if seen.insert(name.to_owned()) {
                    required_checks.push(name.to_owned());
                }
            }
        }

        let Some(checks_val) = obj.get("trunk_checks") else {
            return Ok(Self {
                trunk_checks: Vec::new(),
                required_checks,
            });
        };

        let checks_arr = checks_val
            .as_array()
            .ok_or_else(|| "trunk_checks must be an array".to_owned())?;

        let mut seen_names = BTreeSet::new();
        let mut trunk_checks = Vec::with_capacity(checks_arr.len());

        for entry in checks_arr {
            let entry = entry
                .as_object()
                .ok_or_else(|| "expected a trunk check object".to_owned())?;

            for field in entry.keys() {
                if ![
                    "name",
                    "command",
                    "class",
                    "inputs",
                    "checker_paths",
                    "timeout",
                    "memory_limit",
                    "disk_limit",
                    "processes",
                    "requires_sandbox",
                ]
                .contains(&field.as_str())
                {
                    return Err(format!("unknown trunk check field: {field}"));
                }
            }

            let name = entry
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.contains('\0'))
                .ok_or_else(|| "trunk check missing valid name".to_owned())?
                .to_owned();

            if !seen_names.insert(name.clone()) {
                return Err(format!("duplicate trunk check name: {name}"));
            }

            let requires_sandbox = match entry.get("requires_sandbox") {
                None => false,
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| format!("requires_sandbox for {name} must be a boolean"))?,
            };

            let command = parse_command(entry.get("command"), &name, requires_sandbox)?;

            let class = match entry.get("class") {
                None => CheckClass::WholeTree,
                Some(v) => v
                    .as_str()
                    .and_then(CheckClass::parse)
                    .ok_or_else(|| format!("unknown check class for {name}"))?,
            };

            let inputs = parse_path_list(entry.get("inputs"), "inputs", &name)?;
            let mut checker_paths =
                parse_path_list(entry.get("checker_paths"), "checker_paths", &name)?;
            for arg in &command {
                if let Some(rel) = arg.strip_prefix("{tool}/")
                    && is_safe_repo_path(rel)
                    && !checker_paths.iter().any(|p| p == rel)
                {
                    checker_paths.push(rel.to_owned());
                }
            }

            let timeout = match entry.get("timeout") {
                None => DEFAULT_CHECK_TIMEOUT,
                Some(v) => parse_duration(v, &name)?,
            };

            let memory_limit = match entry.get("memory_limit") {
                None => DEFAULT_CHECK_MEMORY_BYTES,
                Some(v) => parse_bytes(v, "memory_limit", &name)?,
            };

            let disk_limit = match entry.get("disk_limit") {
                None => DEFAULT_CHECK_DISK_BYTES,
                Some(v) => parse_bytes(v, "disk_limit", &name)?,
            };

            let processes = match entry.get("processes") {
                None => DEFAULT_CHECK_PROCESSES,
                Some(v) => v
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|&n| n > 0)
                    .ok_or_else(|| format!("invalid processes limit for {name}"))?,
            };

            trunk_checks.push(TrunkCheckConfig {
                name,
                command,
                class,
                inputs,
                checker_paths,
                timeout,
                memory_limit,
                disk_limit,
                processes,
                requires_sandbox,
            });
        }

        Ok(Self {
            trunk_checks,
            required_checks,
        })
    }
}

impl ManagedMirror {
    /// Load `.supremal.json` trunk check configuration from a pinned trusted trunk commit.
    ///
    /// Returns [`TrunkConfig::default()`] if `.supremal.json` does not exist on that commit.
    pub fn load_trunk_config(&self, trusted_trunk_commit: &str) -> Result<TrunkConfig, GitError> {
        validate_safe_rev("trusted_trunk_commit", trusted_trunk_commit)?;
        let oid = self.rev_parse(trusted_trunk_commit)?;
        let spec = format!("{oid}:{TRUNK_CONFIG_PATH}");

        // Check whether `.supremal.json` exists as a blob on the pinned commit.
        let type_out = run_git(
            Some(&self.mirror_dir),
            &["cat-file", "-t", "--", &spec],
            None,
            false,
        )?;
        if !type_out.status.success() {
            return Ok(TrunkConfig::default());
        }
        if String::from_utf8_lossy(&type_out.stdout).trim() != "blob" {
            return Err(GitError::InvalidArg(format!(
                "{TRUNK_CONFIG_PATH} at {oid} is not a regular file blob"
            )));
        }

        let blob_out = run_git(
            Some(&self.mirror_dir),
            &["cat-file", "blob", "--", &spec],
            None,
            false,
        )?;
        if !blob_out.status.success() {
            return Err(GitError::CommandFailed {
                args: vec!["cat-file".to_owned(), "blob".to_owned(), spec],
                stderr: String::from_utf8_lossy(&blob_out.stderr).into_owned(),
            });
        }

        TrunkConfig::parse(&blob_out.stdout).map_err(GitError::InvalidArg)
    }
}

fn parse_command(
    value: Option<&Value>,
    check_name: &str,
    requires_sandbox: bool,
) -> Result<Vec<String>, String> {
    let args = value
        .and_then(Value::as_array)
        .ok_or_else(|| format!("command for {check_name} must be a nonempty array of arguments"))?;
    let args: Vec<String> = args
        .iter()
        .map(|arg| {
            arg.as_str()
                .filter(|arg| !arg.contains('\0'))
                .map(str::to_owned)
        })
        .collect::<Option<_>>()
        .ok_or_else(|| format!("invalid argument in command for {check_name}"))?;
    let program = args
        .first()
        .ok_or_else(|| format!("command for {check_name} must not be empty"))?;

    if let Some(path) = program.strip_prefix("{tool}/") {
        if !is_safe_repo_path(path) {
            return Err(format!("invalid trusted tool path in {check_name}: {path}"));
        }
    } else if let Some(path) = program.strip_prefix("{tree}/") {
        if !requires_sandbox {
            return Err(format!(
                "command for {check_name} executes from {{tree}} without requires_sandbox=true"
            ));
        }
        if !is_safe_repo_path(path) {
            return Err(format!("invalid tree path in {check_name}: {path}"));
        }
    } else if program.is_empty()
        || !program
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        || matches!(program.as_str(), "." | "..")
    {
        return Err(format!(
            "command executable for {check_name} must be a {{tool}} path or program name"
        ));
    } else if !requires_sandbox
        && !args
            .iter()
            .skip(1)
            .filter_map(|arg| arg.strip_prefix("{tool}/"))
            .any(is_safe_repo_path)
    {
        return Err(format!(
            "command for {check_name} must reference a script from trusted trunk ({{tool}})"
        ));
    }

    Ok(args)
}

fn parse_path_list(
    value: Option<&Value>,
    field: &str,
    check_name: &str,
) -> Result<Vec<String>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let arr = value
        .as_array()
        .ok_or_else(|| format!("{field} for {check_name} must be an array of paths"))?;
    let mut paths = Vec::with_capacity(arr.len());
    for entry in arr {
        let raw = entry
            .as_str()
            .ok_or_else(|| format!("invalid path in {field} for {check_name}"))?;
        let trimmed = raw.strip_suffix('/').unwrap_or(raw);
        if !is_safe_repo_path(trimmed) {
            return Err(format!("invalid path in {field} for {check_name}: {raw}"));
        }
        paths.push(raw.to_owned());
    }
    Ok(paths)
}

fn parse_duration(value: &Value, check_name: &str) -> Result<Duration, String> {
    if let Some(secs) = value.as_u64() {
        if secs == 0 {
            return Err(format!("timeout for {check_name} must be positive"));
        }
        return Ok(Duration::from_secs(secs));
    }
    if let Some(raw) = value.as_str() {
        let s = raw.trim();
        let (num_str, multiplier_ms) = if let Some(n) = s.strip_suffix("ms") {
            (n, 1_u64)
        } else if let Some(n) = s.strip_suffix('s') {
            (n, 1_000_u64)
        } else if let Some(n) = s.strip_suffix('m') {
            (n, 60_000_u64)
        } else {
            return Err(format!("invalid timeout for {check_name}: {raw}"));
        };
        let n: u64 = num_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid timeout for {check_name}: {raw}"))?;
        let ms = n
            .checked_mul(multiplier_ms)
            .filter(|&ms| ms > 0)
            .ok_or_else(|| format!("invalid timeout for {check_name}: {raw}"))?;
        return Ok(Duration::from_millis(ms));
    }
    Err(format!(
        "timeout for {check_name} must be a positive integer (seconds) or duration string"
    ))
}

fn parse_bytes(value: &Value, field: &str, check_name: &str) -> Result<u64, String> {
    if let Some(bytes) = value.as_u64() {
        if bytes == 0 {
            return Err(format!("{field} for {check_name} must be positive"));
        }
        return Ok(bytes);
    }
    if let Some(raw) = value.as_str() {
        let s = raw.trim();
        let (num_str, factor) =
            if let Some(n) = s.strip_suffix("GiB").or_else(|| s.strip_suffix('G')) {
                (n, 1024_u64 * 1024 * 1024)
            } else if let Some(n) = s.strip_suffix("MiB").or_else(|| s.strip_suffix('M')) {
                (n, 1024_u64 * 1024)
            } else if let Some(n) = s.strip_suffix("KiB").or_else(|| s.strip_suffix('K')) {
                (n, 1024_u64)
            } else if let Some(n) = s.strip_suffix('B') {
                (n, 1_u64)
            } else {
                return Err(format!("invalid {field} for {check_name}: {raw}"));
            };
        let n: u64 = num_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid {field} for {check_name}: {raw}"))?;
        let bytes = n
            .checked_mul(factor)
            .filter(|&b| b > 0)
            .ok_or_else(|| format!("invalid {field} for {check_name}: {raw}"))?;
        return Ok(bytes);
    }
    Err(format!(
        "{field} for {check_name} must be a positive integer (bytes) or size string"
    ))
}

fn is_safe_repo_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains(['\\', ':', '\0', '\r', '\n'])
        && path.split('/').all(|part| {
            !part.is_empty() && !part.ends_with(['.', ' ']) && !part.eq_ignore_ascii_case(".git")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_trunk_checks_with_defaults_and_limits() {
        let raw = br#"{
            "required_checks": ["ci/build", "file-size-ratchet"],
            "trunk_checks": [
                {
                    "name": "file-size-ratchet",
                    "command": ["python3", "{tool}/scripts/check-ratchet.py", "--root", "{tree}"],
                    "inputs": ["src/", "scripts/baseline.json"],
                    "timeout": "45s",
                    "memory_limit": "512MiB"
                },
                {
                    "name": "lint",
                    "command": ["{tool}/scripts/lint.sh", "{tree}"],
                    "class": "composable",
                    "timeout": 15,
                    "memory_limit": 134217728
                }
            ]
        }"#;
        let cfg = TrunkConfig::parse(raw).unwrap();
        assert_eq!(cfg.required_checks, vec!["ci/build", "file-size-ratchet"]);
        assert_eq!(cfg.trunk_checks.len(), 2);

        let first = &cfg.trunk_checks[0];
        assert_eq!(first.name, "file-size-ratchet");
        assert_eq!(first.class, CheckClass::WholeTree);
        assert_eq!(first.inputs, vec!["src/", "scripts/baseline.json"]);
        assert_eq!(first.checker_paths, vec!["scripts/check-ratchet.py"]);
        assert_eq!(first.timeout, Duration::from_secs(45));
        assert_eq!(first.memory_limit, 512 * 1024 * 1024);

        let second = &cfg.trunk_checks[1];
        assert_eq!(second.name, "lint");
        assert_eq!(second.class, CheckClass::Composable);
        assert_eq!(second.checker_paths, vec!["scripts/lint.sh"]);
        assert_eq!(second.timeout, Duration::from_secs(15));
        assert_eq!(second.memory_limit, 134_217_728);
    }

    #[test]
    fn rejects_invalid_commands_paths_and_duplicate_names() {
        assert!(
            TrunkConfig::parse(br#"{"trunk_checks":[{"name":"a","command":["{tree}/evil.sh"]}]}"#)
                .is_err()
        );
        assert!(
            TrunkConfig::parse(
                br#"{"trunk_checks":[{"name":"a","command":["python3","../escape.py"]}]}"#
            )
            .is_err()
        );
        assert!(
            TrunkConfig::parse(
                br#"{"trunk_checks":[
                    {"name":"dup","command":["{tool}/a.sh"]},
                    {"name":"dup","command":["{tool}/b.sh"]}
                ]}"#
            )
            .is_err()
        );
        assert!(
            TrunkConfig::parse(
                br#"{"trunk_checks":[{"name":"a","command":["{tool}/a.sh"],"timeout":"0s"}]}"#
            )
            .is_err()
        );
        assert!(
            TrunkConfig::parse(
                br#"{"trunk_checks":[{"name":"a","command":["{tool}/a.sh"],"memory_limit":0}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn empty_config_without_trunk_checks_parses_cleanly() {
        let cfg = TrunkConfig::parse(br#"{"derived_files":[]}"#).unwrap();
        assert!(cfg.trunk_checks.is_empty());
        assert!(cfg.required_checks.is_empty());
    }
}
