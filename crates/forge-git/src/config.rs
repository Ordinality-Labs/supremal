//! Strict JSON parser and trusted-trunk loader for `.supremal.json`.

use std::fmt;
use std::path::Path;
use std::time::Duration;

use forge_core::batch_rehearsal::CandidateCheckSpec;
use forge_core::check_class::CheckClass;
use forge_core::config::{
    ConfigValidationError, DEFAULT_CHECK_TIMEOUT_SECS, DerivedFileEntry, DerivedFileFormat,
    LandingPolicy, MergeMethod, RepositoryConfig, TrunkCheckConfig, format_validation_errors,
    trusted_tool_path, validate_config,
};
use forge_core::derived::DerivedRuleKind;
use serde_json::{Map, Value};

use crate::{GitError, TrunkCheckCommand, run_git, validate_safe_rev};

/// Canonical repository-relative path of the Supremal configuration file.
pub const CONFIG_PATH: &str = forge_core::config::CONFIG_PATH;

/// Maximum `.supremal.json` size accepted when loading from Git blobs or disk (1 MiB).
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

const ALLOWED_TOP_LEVEL_KEYS: &[&str] = &[
    "$schema",
    "schema_version",
    "derived_files",
    "trunk_checks",
    "policy",
];

const ALLOWED_DERIVED_FILE_KEYS: &[&str] = &["path", "rule", "format", "check", "generate"];

const ALLOWED_TRUNK_CHECK_KEYS: &[&str] = &[
    "name",
    "run",
    "subject",
    "class",
    "checker_paths",
    "timeout_secs",
    "fast",
    "inputs",
];

const ALLOWED_POLICY_KEYS: &[&str] = &[
    "trunk_branch",
    "required_checks",
    "priority_labels",
    "batch_size_min",
    "batch_size_max",
    "solo_paths",
    "merge_method",
];

/// Error loading or validating `.supremal.json` from a pinned trunk commit.
#[derive(Debug)]
pub enum TrunkConfigError {
    Git(GitError),
    InvalidConfig(Vec<ConfigValidationError>),
}

impl fmt::Display for TrunkConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Git(err) => err.fmt(f),
            Self::InvalidConfig(errors) => {
                write!(
                    f,
                    "invalid {CONFIG_PATH}: {}",
                    format_validation_errors(errors)
                )
            }
        }
    }
}

impl std::error::Error for TrunkConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Git(err) => Some(err),
            Self::InvalidConfig(_) => None,
        }
    }
}

impl From<GitError> for TrunkConfigError {
    fn from(err: GitError) -> Self {
        Self::Git(err)
    }
}

/// Strictly parse and validate `.supremal.json` bytes.
///
/// Rejects unknown top-level and nested keys, type mismatches, unsafe command
/// invocations, and invalid policy rules, reporting exact field paths.
pub fn parse_config(bytes: &[u8]) -> Result<RepositoryConfig, Vec<ConfigValidationError>> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(vec![ConfigValidationError::new(
            "$",
            format!("configuration exceeds maximum size of {MAX_CONFIG_BYTES} bytes"),
        )]);
    }
    let root: Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(err) => {
            return Err(vec![ConfigValidationError::new(
                "$",
                format!(
                    "invalid JSON at line {}, column {}: {err}",
                    err.line(),
                    err.column()
                ),
            )]);
        }
    };
    let Some(obj) = root.as_object() else {
        return Err(vec![ConfigValidationError::new(
            "$",
            "expected a JSON configuration object",
        )]);
    };

    let mut errors = Vec::new();
    for key in obj.keys() {
        if !ALLOWED_TOP_LEVEL_KEYS.contains(&key.as_str()) {
            errors.push(ConfigValidationError::new(
                key.as_str(),
                format!("unknown top-level key `{key}`"),
            ));
        }
    }

    let mut config = RepositoryConfig::default();

    if let Some(val) = obj.get("$schema") {
        match val.as_str() {
            Some(s) => config.schema = Some(s.to_owned()),
            None => errors.push(ConfigValidationError::new(
                "$schema",
                "$schema must be a string",
            )),
        }
    }

    if let Some(val) = obj.get("schema_version") {
        match val.as_u64().and_then(|v| u32::try_from(v).ok()) {
            Some(v) => config.schema_version = Some(v),
            None => errors.push(ConfigValidationError::new(
                "schema_version",
                "schema_version must be a positive integer",
            )),
        }
    }

    if let Some(val) = obj.get("derived_files") {
        parse_derived_files(val, &mut config.derived_files, &mut errors);
    }

    if let Some(val) = obj.get("trunk_checks") {
        parse_trunk_checks(val, &mut config.trunk_checks, &mut errors);
    }

    if let Some(val) = obj.get("policy") {
        parse_policy(val, &mut config.policy, &mut errors);
    }

    errors.extend(validate_config(&config));

    if errors.is_empty() {
        Ok(config)
    } else {
        Err(errors)
    }
}

fn parse_derived_files(
    value: &Value,
    out: &mut Vec<DerivedFileEntry>,
    errors: &mut Vec<ConfigValidationError>,
) {
    let Some(items) = value.as_array() else {
        errors.push(ConfigValidationError::new(
            "derived_files",
            "derived_files must be an array",
        ));
        return;
    };
    for (idx, item) in items.iter().enumerate() {
        let prefix = format!("derived_files[{idx}]");
        let Some(obj) = item.as_object() else {
            errors.push(ConfigValidationError::new(
                prefix,
                "expected a derived file object",
            ));
            continue;
        };
        check_unknown_keys(obj, ALLOWED_DERIVED_FILE_KEYS, &prefix, errors);

        let mut item_valid = true;

        let path = match obj.get("path").and_then(Value::as_str) {
            Some(s) => s.to_owned(),
            None => {
                errors.push(ConfigValidationError::new(
                    format!("{prefix}.path"),
                    "missing or non-string path",
                ));
                item_valid = false;
                String::new()
            }
        };

        let rule = match obj.get("rule").and_then(Value::as_str) {
            Some("regenerate") => DerivedRuleKind::Regenerate,
            Some("add_differences") => DerivedRuleKind::AddDifferences,
            Some(other) => {
                errors.push(ConfigValidationError::new(
                    format!("{prefix}.rule"),
                    format!(
                        "unknown derived rule `{other}`; expected `regenerate` or `add_differences`"
                    ),
                ));
                item_valid = false;
                DerivedRuleKind::AddDifferences
            }
            None => {
                errors.push(ConfigValidationError::new(
                    format!("{prefix}.rule"),
                    "missing or non-string rule; expected `regenerate` or `add_differences`",
                ));
                item_valid = false;
                DerivedRuleKind::AddDifferences
            }
        };

        let format = match obj.get("format") {
            None => DerivedFileFormat::Table,
            Some(val) if val.as_str() == Some("file_size_ratchet") => {
                DerivedFileFormat::FileSizeRatchet
            }
            Some(val) => {
                errors.push(ConfigValidationError::new(
                    format!("{prefix}.format"),
                    format!("unknown derived file format: {val}; expected `file_size_ratchet`"),
                ));
                item_valid = false;
                DerivedFileFormat::Table
            }
        };

        let check = match parse_string_array_opt(
            obj.get("check"),
            &format!("{prefix}.check"),
            true,
            errors,
        ) {
            Some(args) => args,
            None => {
                item_valid = false;
                Vec::new()
            }
        };

        let generate = match obj.get("generate") {
            None => None,
            Some(val) => {
                match parse_string_array_opt(Some(val), &format!("{prefix}.generate"), true, errors)
                {
                    Some(args) => Some(args),
                    None => {
                        item_valid = false;
                        None
                    }
                }
            }
        };

        if item_valid {
            out.push(DerivedFileEntry {
                path,
                rule,
                format,
                check,
                generate,
            });
        }
    }
}

fn parse_trunk_checks(
    value: &Value,
    out: &mut Vec<TrunkCheckConfig>,
    errors: &mut Vec<ConfigValidationError>,
) {
    let Some(items) = value.as_array() else {
        errors.push(ConfigValidationError::new(
            "trunk_checks",
            "trunk_checks must be an array",
        ));
        return;
    };
    for (idx, item) in items.iter().enumerate() {
        let prefix = format!("trunk_checks[{idx}]");
        let Some(obj) = item.as_object() else {
            errors.push(ConfigValidationError::new(
                prefix,
                "expected a trunk check object",
            ));
            continue;
        };
        check_unknown_keys(obj, ALLOWED_TRUNK_CHECK_KEYS, &prefix, errors);

        let mut item_valid = true;

        let name = match obj.get("name").and_then(Value::as_str) {
            Some(s) => s.to_owned(),
            None => {
                errors.push(ConfigValidationError::new(
                    format!("{prefix}.name"),
                    "missing or non-string check name",
                ));
                item_valid = false;
                String::new()
            }
        };

        let run =
            match parse_string_array_opt(obj.get("run"), &format!("{prefix}.run"), true, errors) {
                Some(args) => args,
                None => {
                    item_valid = false;
                    Vec::new()
                }
            };

        let subject = match obj.get("subject") {
            None => None,
            Some(val) => match val.as_str() {
                Some(s) => Some(s.to_owned()),
                None => {
                    errors.push(ConfigValidationError::new(
                        format!("{prefix}.subject"),
                        "subject must be a string",
                    ));
                    item_valid = false;
                    None
                }
            },
        };

        let class = match obj.get("class") {
            None => CheckClass::WholeTree,
            Some(val) => match val.as_str().and_then(CheckClass::parse) {
                Some(c) => c,
                None => {
                    errors.push(ConfigValidationError::new(
                        format!("{prefix}.class"),
                        "class must be one of `local`, `composable`, `whole-tree`, or `external`",
                    ));
                    item_valid = false;
                    CheckClass::WholeTree
                }
            },
        };

        let checker_paths = match obj.get("checker_paths") {
            None => Vec::new(),
            Some(val) => {
                parse_string_array_opt(Some(val), &format!("{prefix}.checker_paths"), false, errors)
                    .unwrap_or_else(|| {
                        item_valid = false;
                        Vec::new()
                    })
            }
        };

        let timeout_secs = match obj.get("timeout_secs") {
            None => DEFAULT_CHECK_TIMEOUT_SECS,
            Some(val) => match val.as_u64() {
                Some(secs) => secs,
                None => {
                    errors.push(ConfigValidationError::new(
                        format!("{prefix}.timeout_secs"),
                        "timeout_secs must be a positive integer",
                    ));
                    item_valid = false;
                    DEFAULT_CHECK_TIMEOUT_SECS
                }
            },
        };

        let fast = match obj.get("fast") {
            None => true,
            Some(val) => match val.as_bool() {
                Some(b) => b,
                None => {
                    errors.push(ConfigValidationError::new(
                        format!("{prefix}.fast"),
                        "fast must be a boolean",
                    ));
                    item_valid = false;
                    true
                }
            },
        };

        let inputs = match obj.get("inputs") {
            None => Vec::new(),
            Some(val) => {
                parse_string_array_opt(Some(val), &format!("{prefix}.inputs"), false, errors)
                    .unwrap_or_else(|| {
                        item_valid = false;
                        Vec::new()
                    })
            }
        };

        if item_valid {
            out.push(TrunkCheckConfig {
                name,
                run,
                subject,
                class,
                checker_paths,
                timeout_secs,
                fast,
                inputs,
            });
        }
    }
}

fn parse_policy(value: &Value, out: &mut LandingPolicy, errors: &mut Vec<ConfigValidationError>) {
    let Some(obj) = value.as_object() else {
        errors.push(ConfigValidationError::new(
            "policy",
            "policy must be an object",
        ));
        return;
    };
    check_unknown_keys(obj, ALLOWED_POLICY_KEYS, "policy", errors);

    if let Some(val) = obj.get("trunk_branch") {
        match val.as_str() {
            Some(s) => out.trunk_branch = Some(s.to_owned()),
            None => errors.push(ConfigValidationError::new(
                "policy.trunk_branch",
                "trunk_branch must be a string",
            )),
        }
    }

    if let Some(val) = obj.get("required_checks")
        && let Some(items) =
            parse_string_array_opt(Some(val), "policy.required_checks", false, errors)
    {
        out.required_checks = items;
    }

    if let Some(val) = obj.get("priority_labels")
        && let Some(items) =
            parse_string_array_opt(Some(val), "policy.priority_labels", false, errors)
    {
        out.priority_labels = items;
    }

    if let Some(val) = obj.get("batch_size_min") {
        match val.as_u64().and_then(|v| u32::try_from(v).ok()) {
            Some(v) => out.batch_size_min = Some(v),
            None => errors.push(ConfigValidationError::new(
                "policy.batch_size_min",
                "batch_size_min must be a positive integer",
            )),
        }
    }

    if let Some(val) = obj.get("batch_size_max") {
        match val.as_u64().and_then(|v| u32::try_from(v).ok()) {
            Some(v) => out.batch_size_max = Some(v),
            None => errors.push(ConfigValidationError::new(
                "policy.batch_size_max",
                "batch_size_max must be a positive integer",
            )),
        }
    }

    if let Some(val) = obj.get("solo_paths")
        && let Some(items) = parse_string_array_opt(Some(val), "policy.solo_paths", false, errors)
    {
        out.solo_paths = items;
    }

    if let Some(val) = obj.get("merge_method") {
        match val.as_str().and_then(MergeMethod::parse) {
            Some(method) => out.merge_method = Some(method),
            None => errors.push(ConfigValidationError::new(
                "policy.merge_method",
                "merge_method must be one of `merge`, `squash`, or `rebase`",
            )),
        }
    }
}

fn check_unknown_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    prefix: &str,
    errors: &mut Vec<ConfigValidationError>,
) {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            errors.push(ConfigValidationError::new(
                format!("{prefix}.{key}"),
                format!("unknown field `{key}`"),
            ));
        }
    }
}

fn parse_string_array_opt(
    value: Option<&Value>,
    field_path: &str,
    required_non_empty: bool,
    errors: &mut Vec<ConfigValidationError>,
) -> Option<Vec<String>> {
    let Some(val) = value else {
        errors.push(ConfigValidationError::new(
            field_path,
            format!("{field_path} must be a nonempty array of strings"),
        ));
        return None;
    };
    let Some(items) = val.as_array() else {
        errors.push(ConfigValidationError::new(
            field_path,
            format!("{field_path} must be an array of strings"),
        ));
        return None;
    };
    if required_non_empty && items.is_empty() {
        errors.push(ConfigValidationError::new(
            field_path,
            format!("{field_path} must not be empty"),
        ));
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    let mut ok = true;
    for (idx, item) in items.iter().enumerate() {
        match item.as_str() {
            Some(s) => out.push(s.to_owned()),
            None => {
                errors.push(ConfigValidationError::new(
                    format!("{field_path}[{idx}]"),
                    "expected a string",
                ));
                ok = false;
            }
        }
    }
    ok.then_some(out)
}

/// Convert validated [`TrunkCheckConfig`] entries from `.supremal.json` into
/// executable [`TrunkCheckCommand`] values for trusted-trunk rehearsal.
pub fn trunk_check_commands(config: &RepositoryConfig) -> Vec<TrunkCheckCommand> {
    config
        .trunk_checks
        .iter()
        .filter_map(to_trunk_check_command)
        .collect()
}

/// Convert a single [`TrunkCheckConfig`] into a [`TrunkCheckCommand`].
pub fn to_trunk_check_command(check: &TrunkCheckConfig) -> Option<TrunkCheckCommand> {
    let (program, rest) = check.run.split_first()?;
    let mut args: Vec<String> = rest.to_vec();

    if let Some(subject) = &check.subject {
        let mut substituted_placeholder = false;
        for arg in &mut args {
            if arg.contains("{subject}") {
                *arg = arg.replace("{subject}", subject);
                substituted_placeholder = true;
            }
        }
        let already_has_tree = args.iter().any(|arg| arg.contains("{tree}"));
        if !substituted_placeholder && !already_has_tree {
            args.push(subject.clone());
        }
    }

    let checker_paths = if !check.checker_paths.is_empty() {
        check.checker_paths.clone()
    } else if let Some(tool_path) = trusted_tool_path(&check.run) {
        vec![tool_path.to_owned()]
    } else {
        Vec::new()
    };

    Some(TrunkCheckCommand {
        spec: CandidateCheckSpec {
            name: check.name.clone(),
            class: check.class,
            fast: check.fast,
            requires_sandbox: false,
        },
        program: program.clone(),
        args,
        checker_paths,
        timeout: Duration::from_secs(check.timeout_secs),
        sandbox: None,
    })
}

/// Read `.supremal.json` strictly from a pinned Git commit in `repo_dir`.
///
/// Returns `Ok(None)` when `.supremal.json` does not exist at `trunk_commit`.
/// Refuses non-regular files (such as symlinks or trees) and blobs exceeding
/// [`MAX_CONFIG_BYTES`].
pub fn read_repo_config_at_commit(
    repo_dir: &Path,
    trunk_commit: &str,
) -> Result<Option<Vec<u8>>, GitError> {
    validate_safe_rev("trunk_commit", trunk_commit)?;
    let spec = format!("{trunk_commit}^{{commit}}");
    let rev_out = run_git(
        Some(repo_dir),
        &["rev-parse", "--verify", "--end-of-options", &spec],
        None,
        false,
    )?;
    if !rev_out.status.success() {
        return Err(GitError::CommandFailed {
            args: vec!["rev-parse".to_owned(), spec],
            stderr: String::from_utf8_lossy(&rev_out.stderr).into_owned(),
        });
    }
    let commit_oid = String::from_utf8_lossy(&rev_out.stdout).trim().to_owned();

    let ls_out = run_git(
        Some(repo_dir),
        &["ls-tree", "-z", &commit_oid, "--", CONFIG_PATH],
        None,
        false,
    )?;
    if !ls_out.status.success() {
        return Err(GitError::CommandFailed {
            args: vec!["ls-tree".to_owned(), commit_oid, CONFIG_PATH.to_owned()],
            stderr: String::from_utf8_lossy(&ls_out.stderr).into_owned(),
        });
    }
    if ls_out.stdout.is_empty() {
        return Ok(None);
    }
    let entry = ls_out.stdout.strip_suffix(&[0]).unwrap_or(&ls_out.stdout);
    let entry_str = std::str::from_utf8(entry)
        .map_err(|_| GitError::InvalidArg("non-UTF-8 ls-tree output".into()))?;
    let Some((meta, _path)) = entry_str.split_once('\t') else {
        return Err(GitError::InvalidArg("malformed ls-tree entry".into()));
    };
    let mut parts = meta.split_whitespace();
    let mode = parts.next().unwrap_or_default();
    let kind = parts.next().unwrap_or_default();
    let blob_oid = parts.next().unwrap_or_default();
    if kind != "blob" || !matches!(mode, "100644" | "100755") || blob_oid.is_empty() {
        return Err(GitError::InvalidArg(format!(
            "{CONFIG_PATH} at {trunk_commit} is not a regular file"
        )));
    }

    let size_out = run_git(Some(repo_dir), &["cat-file", "-s", blob_oid], None, false)?;
    if !size_out.status.success() {
        return Err(GitError::CommandFailed {
            args: vec!["cat-file".to_owned(), "-s".to_owned(), blob_oid.to_owned()],
            stderr: String::from_utf8_lossy(&size_out.stderr).into_owned(),
        });
    }
    let size: usize = String::from_utf8_lossy(&size_out.stdout)
        .trim()
        .parse()
        .map_err(|_| GitError::InvalidArg("invalid blob size".into()))?;
    if size > MAX_CONFIG_BYTES {
        return Err(GitError::InvalidArg(format!(
            "{CONFIG_PATH} exceeds maximum size of {MAX_CONFIG_BYTES} bytes"
        )));
    }

    let blob_out = run_git(Some(repo_dir), &["cat-file", "blob", blob_oid], None, false)?;
    if !blob_out.status.success() {
        return Err(GitError::CommandFailed {
            args: vec![
                "cat-file".to_owned(),
                "blob".to_owned(),
                blob_oid.to_owned(),
            ],
            stderr: String::from_utf8_lossy(&blob_out.stderr).into_owned(),
        });
    }
    Ok(Some(blob_out.stdout))
}

/// Detect the local Git repository's default trunk branch without network access.
///
/// Checks `refs/remotes/origin/HEAD` first, then the current symbolic `HEAD`.
/// Returns `None` if `repo_dir` is not a Git repository, `HEAD` is detached,
/// or the resolved branch name fails [`forge_core::config::is_safe_branch_name`].
pub fn detect_local_trunk_branch(repo_dir: &Path) -> Option<String> {
    if !repo_dir.join(".git").exists() {
        return None;
    }
    if let Some(branch) =
        symbolic_ref_branch(repo_dir, "refs/remotes/origin/HEAD", "refs/remotes/origin/")
    {
        return Some(branch);
    }
    symbolic_ref_branch(repo_dir, "HEAD", "refs/heads/")
}

fn symbolic_ref_branch(repo_dir: &Path, ref_name: &str, strip_prefix: &str) -> Option<String> {
    let output = run_git(
        Some(repo_dir),
        &["symbolic-ref", "-q", ref_name],
        None,
        false,
    )
    .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = std::str::from_utf8(&output.stdout).ok()?.trim();
    let branch = raw.strip_prefix(strip_prefix)?;
    if forge_core::config::is_safe_branch_name(branch) {
        Some(branch.to_owned())
    } else {
        None
    }
}
