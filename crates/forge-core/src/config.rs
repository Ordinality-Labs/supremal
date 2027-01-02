//! Pure, `#![no_std]` repository configuration model and validation invariants.
//!
//! Models `.supremal.json` with three bounded, declarative top-level sections:
//! `derived_files`, `trunk_checks`, and `policy`, plus optional `$schema` and
//! `schema_version` metadata fields.

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::check_class::CheckClass;
use crate::derived::{DerivedFileConfig, DerivedFileRule, DerivedRuleKind};

/// Canonical repository-relative path of the Supremal configuration file.
pub const CONFIG_PATH: &str = ".supremal.json";

/// Supported `schema_version` value for `.supremal.json`.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// Default wall-clock timeout in seconds for a configured trunk check.
pub const DEFAULT_CHECK_TIMEOUT_SECS: u64 = 30;

/// Shell executables forbidden as command programs to guarantee shell-free execution.
const FORBIDDEN_SHELLS: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "ash",
    "cmd",
    "powershell",
    "pwsh",
    "env",
];

/// Supported formats for derived files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DerivedFileFormat {
    #[default]
    Table,
    FileSizeRatchet,
    Opaque,
}

impl DerivedFileFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Table => "table",
            Self::FileSizeRatchet => "file_size_ratchet",
            Self::Opaque => "opaque",
        }
    }
}

/// How a `regenerate` command emits rebuilt bytes for a derived file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DerivedFileOutput {
    #[default]
    Stdout,
    InPlace,
}

impl DerivedFileOutput {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::InPlace => "in_place",
        }
    }
}

/// Declarative derived-file rule from `.supremal.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedFileEntry {
    pub path: String,
    pub rule: DerivedRuleKind,
    pub format: DerivedFileFormat,
    pub output: DerivedFileOutput,
    pub check: Vec<String>,
    pub generate: Option<Vec<String>>,
}

/// Declarative fast trunk check from `.supremal.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrunkCheckConfig {
    pub name: String,
    pub run: Vec<String>,
    pub subject: Option<String>,
    pub class: CheckClass,
    pub checker_paths: Vec<String>,
    pub timeout_secs: u64,
    pub fast: bool,
    pub inputs: Vec<String>,
}

/// Supported merge strategies for declarative landing policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeMethod {
    Merge,
    Squash,
    Rebase,
}

impl MergeMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Merge => "merge",
            Self::Squash => "squash",
            Self::Rebase => "rebase",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "merge" => Some(Self::Merge),
            "squash" => Some(Self::Squash),
            "rebase" => Some(Self::Rebase),
            _ => None,
        }
    }
}

/// Declarative landing policy settings from `.supremal.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LandingPolicy {
    pub trunk_branch: Option<String>,
    pub required_checks: Vec<String>,
    pub priority_labels: Vec<String>,
    pub batch_size_min: Option<u32>,
    pub batch_size_max: Option<u32>,
    pub solo_paths: Vec<String>,
    pub merge_method: Option<MergeMethod>,
}

impl LandingPolicy {
    /// Returns true when no policy fields are configured.
    pub fn is_empty(&self) -> bool {
        self.trunk_branch.is_none()
            && self.required_checks.is_empty()
            && self.priority_labels.is_empty()
            && self.batch_size_min.is_none()
            && self.batch_size_max.is_none()
            && self.solo_paths.is_empty()
            && self.merge_method.is_none()
    }
}

/// Unified repository configuration parsed from `.supremal.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepositoryConfig {
    pub schema: Option<String>,
    pub schema_version: Option<u32>,
    pub derived_files: Vec<DerivedFileEntry>,
    pub trunk_checks: Vec<TrunkCheckConfig>,
    pub policy: LandingPolicy,
}

impl RepositoryConfig {
    /// Project the derived-file entries into the core [`DerivedFileConfig`] view.
    pub fn derived_file_config(&self) -> DerivedFileConfig {
        DerivedFileConfig {
            files: self
                .derived_files
                .iter()
                .map(|entry| DerivedFileRule {
                    path: entry.path.clone(),
                    kind: entry.rule,
                })
                .collect(),
        }
    }
}

/// A structured configuration validation error pinpointing the offending field path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigValidationError {
    pub path: String,
    pub message: String,
}

impl ConfigValidationError {
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() || self.path == "$" {
            write!(f, "{}", self.message)
        } else {
            write!(f, "{}: {}", self.path, self.message)
        }
    }
}

/// Returns true when `path` is a safe repository-relative file path.
pub fn is_safe_repo_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains(['\\', ':', '\0', '\r', '\n'])
        && path.split('/').all(|part| {
            !part.is_empty() && !part.ends_with(['.', ' ']) && !part.eq_ignore_ascii_case(".git")
        })
}

/// Returns true when `path` is a safe repository-relative file path or
/// directory prefix ending with a single `/`.
pub fn is_safe_path_pattern(path: &str) -> bool {
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    is_safe_repo_path(trimmed)
}

/// Returns true when `branch` is a safe, non-empty Git branch name.
pub fn is_safe_branch_name(branch: &str) -> bool {
    !branch.is_empty()
        && !branch.starts_with('-')
        && !branch.starts_with('/')
        && !branch.ends_with('/')
        && !branch.ends_with('.')
        && !branch.contains("..")
        && !branch.contains("//")
        && !branch.contains("@{")
        && !branch.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b'\\' | b':' | b'~' | b'^' | b'?' | b'*' | b'[')
        })
        && branch
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

/// Returns true when `program` names a shell executable (case-insensitive,
/// ignoring an optional `.exe` suffix).
pub fn is_shell_program(program: &str) -> bool {
    let lower = program.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    FORBIDDEN_SHELLS.contains(&stem)
}

/// Extract the trusted repository-relative tool path (`<path>` from `{tool}/<path>`)
/// from a validated command argument vector, if present.
pub fn trusted_tool_path(args: &[String]) -> Option<&str> {
    if let Some(path) = args.first().and_then(|arg| arg.strip_prefix("{tool}/")) {
        return Some(path);
    }
    args.get(1).and_then(|arg| arg.strip_prefix("{tool}/"))
}

/// Validate a command argument vector for shell-free, trusted-trunk (`{tool}/`) execution.
pub fn validate_command(args: &[String], field_path: &str) -> Result<(), ConfigValidationError> {
    let Some(program) = args.first() else {
        return Err(ConfigValidationError::new(
            field_path,
            "command must be a nonempty array of arguments",
        ));
    };
    for arg in args {
        if arg.contains('\0') {
            return Err(ConfigValidationError::new(
                field_path,
                "command arguments must not contain NUL bytes",
            ));
        }
    }
    if program.contains("{tree}") {
        return Err(ConfigValidationError::new(
            field_path,
            "command executable must come from trusted trunk ({tool}/), not candidate tree ({tree})",
        ));
    }
    if let Some(path) = program.strip_prefix("{tool}/") {
        if !is_safe_repo_path(path) {
            return Err(ConfigValidationError::new(
                field_path,
                format!("invalid trusted tool path: {path}"),
            ));
        }
    } else if program.is_empty()
        || !program
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        || matches!(program.as_str(), "." | "..")
    {
        return Err(ConfigValidationError::new(
            field_path,
            "executable must be a {tool}/ path or bare program name without shell syntax",
        ));
    } else if is_shell_program(program) {
        return Err(ConfigValidationError::new(
            field_path,
            format!(
                "shell executable `{program}` is forbidden; commands must execute without a shell"
            ),
        ));
    } else {
        match args.get(1) {
            Some(script) if script.contains("{tree}") => {
                return Err(ConfigValidationError::new(
                    field_path,
                    "command must name a script from trusted trunk ({tool}/), not candidate tree ({tree})",
                ));
            }
            Some(script) => {
                let Some(path) = script.strip_prefix("{tool}/") else {
                    return Err(ConfigValidationError::new(
                        field_path,
                        "command must name a script from trusted trunk under {tool}/",
                    ));
                };
                if !is_safe_repo_path(path) {
                    return Err(ConfigValidationError::new(
                        field_path,
                        format!("invalid trusted tool script path: {path}"),
                    ));
                }
            }
            None => {
                return Err(ConfigValidationError::new(
                    field_path,
                    "command must name a script from trusted trunk under {tool}/",
                ));
            }
        }
    }

    // Verify any additional `{tool}/...` references in later arguments use safe paths.
    for (idx, arg) in args.iter().enumerate().skip(1) {
        if let Some(path) = arg.strip_prefix("{tool}/")
            && !is_safe_repo_path(path)
        {
            return Err(ConfigValidationError::new(
                format!("{field_path}[{idx}]"),
                format!("invalid trusted tool path: {path}"),
            ));
        }
    }

    Ok(())
}

/// Validate all domain invariants of a [`RepositoryConfig`].
pub fn validate_config(config: &RepositoryConfig) -> Vec<ConfigValidationError> {
    let mut errors = Vec::new();

    if let Some(version) = config.schema_version
        && version != SUPPORTED_SCHEMA_VERSION
    {
        errors.push(ConfigValidationError::new(
            "schema_version",
            format!("unsupported schema_version {version}; expected {SUPPORTED_SCHEMA_VERSION}"),
        ));
    }

    if let Some(schema) = &config.schema
        && schema.trim().is_empty()
    {
        errors.push(ConfigValidationError::new(
            "$schema",
            "$schema must not be empty",
        ));
    }

    // Validate derived_files
    let mut seen_derived_paths = BTreeSet::new();
    for (idx, entry) in config.derived_files.iter().enumerate() {
        let prefix = format!("derived_files[{idx}]");
        if !is_safe_repo_path(&entry.path) || entry.path == CONFIG_PATH {
            errors.push(ConfigValidationError::new(
                format!("{prefix}.path"),
                format!("invalid derived file path: {}", entry.path),
            ));
        } else if !seen_derived_paths.insert(entry.path.as_str()) {
            errors.push(ConfigValidationError::new(
                format!("{prefix}.path"),
                format!("duplicate derived file rule: {}", entry.path),
            ));
        }
        if let Err(err) = validate_command(&entry.check, &format!("{prefix}.check")) {
            errors.push(err);
        }
        match (entry.rule, &entry.generate) {
            (DerivedRuleKind::Regenerate, Some(generate)) => {
                if let Err(err) = validate_command(generate, &format!("{prefix}.generate")) {
                    errors.push(err);
                }
            }
            (DerivedRuleKind::Regenerate, None) => {
                errors.push(ConfigValidationError::new(
                    format!("{prefix}.generate"),
                    "regenerate rule requires a generate command",
                ));
            }
            (DerivedRuleKind::AddDifferences, None) => {}
            (DerivedRuleKind::AddDifferences, Some(_)) => {
                errors.push(ConfigValidationError::new(
                    format!("{prefix}.generate"),
                    "add_differences must not specify a generator",
                ));
            }
        }
        if entry.rule == DerivedRuleKind::AddDifferences
            && entry.format == DerivedFileFormat::Opaque
        {
            errors.push(ConfigValidationError::new(
                format!("{prefix}.format"),
                "opaque format requires rule `regenerate` and cannot be used with `add_differences`",
            ));
        }
        if entry.rule == DerivedRuleKind::AddDifferences
            && entry.output == DerivedFileOutput::InPlace
        {
            errors.push(ConfigValidationError::new(
                format!("{prefix}.output"),
                "output mode `in_place` requires rule `regenerate` and cannot be used with `add_differences`",
            ));
        }
    }

    // Validate trunk_checks
    let mut seen_check_names = BTreeSet::new();
    for (idx, check) in config.trunk_checks.iter().enumerate() {
        let prefix = format!("trunk_checks[{idx}]");
        if check.name.trim().is_empty()
            || check.name != check.name.trim()
            || check.name.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            errors.push(ConfigValidationError::new(
                format!("{prefix}.name"),
                "check name must be a non-empty string without surrounding whitespace or control characters",
            ));
        } else if !seen_check_names.insert(check.name.as_str()) {
            errors.push(ConfigValidationError::new(
                format!("{prefix}.name"),
                format!("duplicate trunk check name: {}", check.name),
            ));
        }

        if let Err(err) = validate_command(&check.run, &format!("{prefix}.run")) {
            errors.push(err);
        }

        if let Some(subject) = &check.subject {
            let valid_subject = subject == "{tree}"
                || subject
                    .strip_prefix("{tree}/")
                    .is_some_and(is_safe_path_pattern);
            if !valid_subject {
                errors.push(ConfigValidationError::new(
                    format!("{prefix}.subject"),
                    format!(
                        "subject must be `{{tree}}` or `{{tree}}/<safe-path>`, got `{subject}`"
                    ),
                ));
            }
            let has_explicit_placement = check
                .run
                .iter()
                .skip(1)
                .any(|arg| arg.contains("{subject}") || arg.contains("{tree}"));
            if !has_explicit_placement {
                errors.push(ConfigValidationError::new(
                    format!("{prefix}.run"),
                    "when `subject` is set, `run` must explicitly place `{subject}` or `{tree}`",
                ));
            }
        }

        for (path_idx, path) in check.checker_paths.iter().enumerate() {
            if !is_safe_path_pattern(path) {
                errors.push(ConfigValidationError::new(
                    format!("{prefix}.checker_paths[{path_idx}]"),
                    format!("invalid checker path: {path}"),
                ));
            }
        }

        if check.timeout_secs == 0 {
            errors.push(ConfigValidationError::new(
                format!("{prefix}.timeout_secs"),
                "timeout_secs must be at least 1",
            ));
        }

        for (input_idx, input) in check.inputs.iter().enumerate() {
            if !is_safe_path_pattern(input) {
                errors.push(ConfigValidationError::new(
                    format!("{prefix}.inputs[{input_idx}]"),
                    format!("invalid input path: {input}"),
                ));
            }
        }
    }

    // Validate policy
    if let Some(branch) = &config.policy.trunk_branch
        && !is_safe_branch_name(branch)
    {
        errors.push(ConfigValidationError::new(
            "policy.trunk_branch",
            format!("invalid trunk_branch name: {branch}"),
        ));
    }

    let mut seen_required = BTreeSet::new();
    for (idx, name) in config.policy.required_checks.iter().enumerate() {
        if name.trim().is_empty() || name != name.trim() {
            errors.push(ConfigValidationError::new(
                format!("policy.required_checks[{idx}]"),
                "required check name must be a non-empty trimmed string",
            ));
        } else if !seen_required.insert(name.as_str()) {
            errors.push(ConfigValidationError::new(
                format!("policy.required_checks[{idx}]"),
                format!("duplicate required check: {name}"),
            ));
        }
    }

    let mut seen_labels = BTreeSet::new();
    for (idx, label) in config.policy.priority_labels.iter().enumerate() {
        if label.trim().is_empty() || label != label.trim() {
            errors.push(ConfigValidationError::new(
                format!("policy.priority_labels[{idx}]"),
                "priority label must be a non-empty trimmed string",
            ));
        } else if !seen_labels.insert(label.as_str()) {
            errors.push(ConfigValidationError::new(
                format!("policy.priority_labels[{idx}]"),
                format!("duplicate priority label: {label}"),
            ));
        }
    }

    if let Some(min) = config.policy.batch_size_min
        && min == 0
    {
        errors.push(ConfigValidationError::new(
            "policy.batch_size_min",
            "batch_size_min must be at least 1",
        ));
    }
    if let Some(max) = config.policy.batch_size_max
        && max == 0
    {
        errors.push(ConfigValidationError::new(
            "policy.batch_size_max",
            "batch_size_max must be at least 1",
        ));
    }
    if let (Some(min), Some(max)) = (config.policy.batch_size_min, config.policy.batch_size_max)
        && min > max
    {
        errors.push(ConfigValidationError::new(
            "policy.batch_size_min",
            format!("batch_size_min ({min}) must not exceed batch_size_max ({max})"),
        ));
    }

    for (idx, path) in config.policy.solo_paths.iter().enumerate() {
        if !is_safe_path_pattern(path) {
            errors.push(ConfigValidationError::new(
                format!("policy.solo_paths[{idx}]"),
                format!("invalid solo path: {path}"),
            ));
        }
    }

    errors
}

/// Format a list of validation errors into a concise semicolon-separated summary.
pub fn format_validation_errors(errors: &[ConfigValidationError]) -> String {
    errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn valid_full_config_passes_validation() {
        let cfg = RepositoryConfig {
            schema: Some("docs/schemas/supremal-config.schema.json".into()),
            schema_version: Some(1),
            derived_files: vec![DerivedFileEntry {
                path: "scripts/file-size-ratchet-baseline.json".into(),
                rule: DerivedRuleKind::AddDifferences,
                format: DerivedFileFormat::FileSizeRatchet,
                output: DerivedFileOutput::Stdout,
                check: vec![
                    "python3".into(),
                    "{tool}/scripts/check-file-size-ratchet.py".into(),
                    "--root".into(),
                    "{tree}".into(),
                ],
                generate: None,
            }],
            trunk_checks: vec![TrunkCheckConfig {
                name: "file-size-ratchet".into(),
                run: vec![
                    "python3".into(),
                    "{tool}/scripts/check-file-size-ratchet.py".into(),
                    "--root".into(),
                    "{tree}".into(),
                    "--check-slack".into(),
                ],
                subject: Some("{tree}".into()),
                class: CheckClass::WholeTree,
                checker_paths: vec!["scripts/check-file-size-ratchet.py".into()],
                timeout_secs: 30,
                fast: true,
                inputs: vec!["crates/".into()],
            }],
            policy: LandingPolicy {
                trunk_branch: Some("main".into()),
                required_checks: vec!["file-size-ratchet".into()],
                priority_labels: vec!["trunk-fix".into(), "urgent".into()],
                batch_size_min: Some(1),
                batch_size_max: Some(4),
                solo_paths: vec!["crates/forge-core/".into()],
                merge_method: Some(MergeMethod::Squash),
            },
        };
        assert_eq!(validate_config(&cfg), Vec::new());
    }

    #[test]
    fn rejects_shells_and_candidate_controlled_scripts() {
        let shell = vec!["bash".into(), "{tool}/scripts/check.sh".into()];
        let err = validate_command(&shell, "trunk_checks[0].run").unwrap_err();
        assert_eq!(err.path, "trunk_checks[0].run");
        assert!(err.message.contains("shell executable"));

        let tree_prog = vec!["{tree}/scripts/evil.py".into()];
        let err = validate_command(&tree_prog, "trunk_checks[0].run").unwrap_err();
        assert!(err.message.contains("candidate tree"));

        let tree_script = vec!["python3".into(), "{tree}/scripts/evil.py".into()];
        let err = validate_command(&tree_script, "trunk_checks[0].run").unwrap_err();
        assert!(err.message.contains("candidate tree"));

        let bare_flag = vec!["python3".into(), "-c".into(), "print(1)".into()];
        let err = validate_command(&bare_flag, "derived_files[0].check").unwrap_err();
        assert!(err.message.contains("script from trusted trunk"));

        let traversal = vec!["{tool}/../outside.sh".into()];
        assert!(validate_command(&traversal, "trunk_checks[0].run").is_err());
    }

    #[test]
    fn rejects_invalid_policy_bounds_and_duplicate_names() {
        let cfg = RepositoryConfig {
            schema: None,
            schema_version: Some(99),
            derived_files: Vec::new(),
            trunk_checks: vec![
                TrunkCheckConfig {
                    name: "dup".into(),
                    run: vec!["{tool}/bin/check".into()],
                    subject: Some("not-tree".into()),
                    class: CheckClass::WholeTree,
                    checker_paths: vec!["../escape".into()],
                    timeout_secs: 0,
                    fast: true,
                    inputs: Vec::new(),
                },
                TrunkCheckConfig {
                    name: "dup".into(),
                    run: vec!["{tool}/bin/check".into()],
                    subject: None,
                    class: CheckClass::Local,
                    checker_paths: Vec::new(),
                    timeout_secs: 10,
                    fast: false,
                    inputs: Vec::new(),
                },
            ],
            policy: LandingPolicy {
                trunk_branch: Some("-bad".into()),
                required_checks: vec!["a".into(), "a".into()],
                priority_labels: vec!["p1".into(), "p1".into()],
                batch_size_min: Some(5),
                batch_size_max: Some(2),
                solo_paths: vec!["../secret".into()],
                merge_method: None,
            },
        };
        let errors = validate_config(&cfg);
        let paths: Vec<&str> = errors.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"schema_version"));
        assert!(paths.contains(&"trunk_checks[0].subject"));
        assert!(paths.contains(&"trunk_checks[0].checker_paths[0]"));
        assert!(paths.contains(&"trunk_checks[0].timeout_secs"));
        assert!(paths.contains(&"trunk_checks[1].name"));
        assert!(paths.contains(&"policy.trunk_branch"));
        assert!(paths.contains(&"policy.required_checks[1]"));
        assert!(paths.contains(&"policy.priority_labels[1]"));
        assert!(paths.contains(&"policy.batch_size_min"));
        assert!(paths.contains(&"policy.solo_paths[0]"));
    }

    #[test]
    fn rejects_opaque_or_in_place_on_add_differences_and_implicit_subject() {
        let cfg = RepositoryConfig {
            schema: None,
            schema_version: Some(1),
            derived_files: vec![
                DerivedFileEntry {
                    path: "Cargo.lock".into(),
                    rule: DerivedRuleKind::AddDifferences,
                    format: DerivedFileFormat::Opaque,
                    output: DerivedFileOutput::InPlace,
                    check: vec!["{tool}/scripts/check-lock".into(), "{tree}".into()],
                    generate: None,
                },
                DerivedFileEntry {
                    path: "site/try-fixtures.generated.json".into(),
                    rule: DerivedRuleKind::Regenerate,
                    format: DerivedFileFormat::Opaque,
                    output: DerivedFileOutput::InPlace,
                    check: vec!["{tool}/scripts/check-fixtures".into(), "{tree}".into()],
                    generate: Some(vec!["{tool}/scripts/gen-fixtures".into(), "{tree}".into()]),
                },
            ],
            trunk_checks: vec![
                TrunkCheckConfig {
                    name: "implicit-subject".into(),
                    run: vec![
                        "python3".into(),
                        "{tool}/scripts/check-file-size-ratchet.py".into(),
                        "--check-slack".into(),
                    ],
                    subject: Some("{tree}".into()),
                    class: CheckClass::WholeTree,
                    checker_paths: Vec::new(),
                    timeout_secs: 30,
                    fast: true,
                    inputs: Vec::new(),
                },
                TrunkCheckConfig {
                    name: "explicit-subject".into(),
                    run: vec![
                        "python3".into(),
                        "{tool}/scripts/check-file-size-ratchet.py".into(),
                        "--root".into(),
                        "{subject}".into(),
                        "--check-slack".into(),
                    ],
                    subject: Some("{tree}".into()),
                    class: CheckClass::WholeTree,
                    checker_paths: Vec::new(),
                    timeout_secs: 30,
                    fast: true,
                    inputs: Vec::new(),
                },
            ],
            policy: LandingPolicy::default(),
        };
        let errors = validate_config(&cfg);
        let paths: Vec<&str> = errors.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "derived_files[0].format",
                "derived_files[0].output",
                "trunk_checks[0].run",
            ]
        );
    }
}
