//! Trusted-trunk `[[trunk_check]]` TOML configuration parsing and loading (Design §4).
//!
//! Configuration is always read from the pinned trusted trunk commit inside the
//! managed bare mirror—never from the working tree or an unmerged candidate branch.

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use forge_core::batch_rehearsal::CandidateCheckSpec;
use forge_core::check_class::CheckClass;

use crate::sandbox::{SandboxConfig, SandboxLimits, SandboxRuntime};
use crate::{GitError, ManagedMirror, TrunkCheckCommand, run_git, validate_safe_rev};

/// Candidate filenames searched in order on the trusted trunk commit.
pub const TRUNK_CHECK_CONFIG_PATHS: &[&str] = &[".supremal.toml", "supremal.toml"];

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_SANDBOX_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
const DEFAULT_SANDBOX_DISK_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_SANDBOX_PROCESSES: u32 = 64;

/// Error returned while loading or parsing `[[trunk_check]]` configuration.
#[derive(Debug)]
pub enum TrunkCheckConfigError {
    Git(GitError),
    InvalidToml(String),
    InvalidCheck { name: String, detail: String },
}

impl fmt::Display for TrunkCheckConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Git(err) => err.fmt(f),
            Self::InvalidToml(detail) => write!(f, "invalid trunk_check TOML: {detail}"),
            Self::InvalidCheck { name, detail } => {
                write!(f, "invalid trunk_check '{name}': {detail}")
            }
        }
    }
}

impl std::error::Error for TrunkCheckConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Git(err) => Some(err),
            _ => None,
        }
    }
}

impl From<GitError> for TrunkCheckConfigError {
    fn from(err: GitError) -> Self {
        Self::Git(err)
    }
}

impl ManagedMirror {
    /// Load `[[trunk_check]]` definitions strictly from the trusted trunk commit.
    ///
    /// Returns an empty list if neither `.supremal.toml` nor `supremal.toml`
    /// exists as a regular file on `trusted_trunk`.
    pub fn load_trunk_checks(
        &self,
        trusted_trunk: &str,
    ) -> Result<Vec<TrunkCheckCommand>, TrunkCheckConfigError> {
        validate_safe_rev("trusted_trunk", trusted_trunk)?;
        let trunk_oid = self.rev_parse(trusted_trunk)?;
        for path in TRUNK_CHECK_CONFIG_PATHS {
            if let Some(bytes) = self.read_trusted_blob(&trunk_oid, path)? {
                let text = String::from_utf8(bytes).map_err(|err| {
                    TrunkCheckConfigError::InvalidToml(format!("{path} is not valid UTF-8: {err}"))
                })?;
                return parse_trunk_checks_toml(&text);
            }
        }
        Ok(Vec::new())
    }

    fn read_trusted_blob(&self, commit_oid: &str, path: &str) -> Result<Option<Vec<u8>>, GitError> {
        let out = run_git(
            Some(&self.mirror_dir),
            &["ls-tree", "-z", commit_oid, "--", path],
            None,
            false,
        )?;
        if !out.status.success() {
            return Err(GitError::CommandFailed {
                args: vec!["ls-tree".to_owned(), commit_oid.to_owned(), path.to_owned()],
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        if out.stdout.is_empty() {
            return Ok(None);
        }
        let entry = out
            .stdout
            .split(|b| *b == 0)
            .next()
            .filter(|e| !e.is_empty())
            .ok_or_else(|| GitError::CommandFailed {
                args: vec!["ls-tree".to_owned(), commit_oid.to_owned(), path.to_owned()],
                stderr: String::from("malformed ls-tree output"),
            })?;
        let header = entry
            .split(|b| *b == b'\t')
            .next()
            .and_then(|h| std::str::from_utf8(h).ok())
            .unwrap_or("");
        let mut parts = header.split_whitespace();
        let mode = parts.next().unwrap_or("");
        let kind = parts.next().unwrap_or("");
        let oid = parts.next().unwrap_or("");
        // Only accept regular files (never symlinks or submodules).
        if kind != "blob" || !matches!(mode, "100644" | "100755") || oid.is_empty() {
            return Ok(None);
        }
        let cat = run_git(
            Some(&self.mirror_dir),
            &["cat-file", "blob", oid],
            None,
            false,
        )?;
        if !cat.status.success() {
            return Err(GitError::CommandFailed {
                args: vec!["cat-file".to_owned(), "blob".to_owned(), oid.to_owned()],
                stderr: String::from_utf8_lossy(&cat.stderr).into_owned(),
            });
        }
        Ok(Some(cat.stdout))
    }
}

#[derive(Debug, Default)]
struct RawSandbox {
    runtime: Option<SandboxRuntime>,
    image: Option<String>,
    memory_bytes: Option<u64>,
    disk_bytes: Option<u64>,
    processes: Option<u32>,
}

#[derive(Debug, Default)]
struct RawTrunkCheck {
    name: Option<String>,
    run: Option<Vec<String>>,
    subject: Option<String>,
    class: Option<CheckClass>,
    timeout: Option<Duration>,
    fast: Option<bool>,
    checker_paths: Option<Vec<String>>,
    requires_sandbox: Option<bool>,
    sandbox: Option<RawSandbox>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    TrunkCheck,
    TrunkCheckSandbox,
    Other,
}

#[derive(Debug)]
enum TomlValue {
    Str(String),
    Int(u64),
    Bool(bool),
    StrArray(Vec<String>),
    InlineTable(Vec<(String, TomlValue)>),
}

/// Parse `[[trunk_check]]` entries from a TOML configuration document.
pub fn parse_trunk_checks_toml(
    source: &str,
) -> Result<Vec<TrunkCheckCommand>, TrunkCheckConfigError> {
    let statements = collect_logical_lines(source)?;
    let mut section = Section::None;
    let mut raw_checks: Vec<RawTrunkCheck> = Vec::new();

    for (line_no, stmt) in statements {
        let trimmed = stmt.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("[[") {
            if !trimmed.ends_with("]]") {
                return Err(TrunkCheckConfigError::InvalidToml(format!(
                    "line {line_no}: unterminated array-of-tables header"
                )));
            }
            let header = trimmed[2..trimmed.len() - 2].trim();
            if header == "trunk_check" {
                raw_checks.push(RawTrunkCheck::default());
                section = Section::TrunkCheck;
            } else {
                section = Section::Other;
            }
            continue;
        }
        if trimmed.starts_with('[') {
            if !trimmed.ends_with(']') {
                return Err(TrunkCheckConfigError::InvalidToml(format!(
                    "line {line_no}: unterminated table header"
                )));
            }
            let header = trimmed[1..trimmed.len() - 1].trim();
            if header == "trunk_check.sandbox" {
                let Some(current) = raw_checks.last_mut() else {
                    return Err(TrunkCheckConfigError::InvalidToml(format!(
                        "line {line_no}: [trunk_check.sandbox] requires a preceding [[trunk_check]]"
                    )));
                };
                if current.sandbox.is_none() {
                    current.sandbox = Some(RawSandbox::default());
                }
                section = Section::TrunkCheckSandbox;
            } else {
                section = Section::Other;
            }
            continue;
        }

        if matches!(section, Section::None | Section::Other) {
            continue;
        }

        let Some((raw_key, raw_val)) = split_key_value(trimmed) else {
            return Err(TrunkCheckConfigError::InvalidToml(format!(
                "line {line_no}: expected 'key = value'"
            )));
        };
        let key = raw_key.trim();
        let val = parse_value(raw_val.trim(), line_no)?;

        match section {
            Section::TrunkCheck => {
                let current = raw_checks.last_mut().expect("in TrunkCheck section");
                apply_trunk_check_field(current, key, val, line_no)?;
            }
            Section::TrunkCheckSandbox => {
                let current = raw_checks.last_mut().expect("in TrunkCheckSandbox section");
                let sandbox = current.sandbox.get_or_insert_with(RawSandbox::default);
                apply_sandbox_field(sandbox, key, val, line_no)?;
            }
            Section::None | Section::Other => {}
        }
    }

    let mut seen_names = HashSet::new();
    let mut commands = Vec::with_capacity(raw_checks.len());
    for (idx, raw) in raw_checks.into_iter().enumerate() {
        let name = raw
            .name
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TrunkCheckConfigError::InvalidCheck {
                name: format!("#{idx}"),
                detail: String::from("missing non-empty 'name'"),
            })?;
        if !seen_names.insert(name.clone()) {
            return Err(TrunkCheckConfigError::InvalidCheck {
                name,
                detail: String::from("duplicate trunk_check name"),
            });
        }

        let run = raw.run.ok_or_else(|| TrunkCheckConfigError::InvalidCheck {
            name: name.clone(),
            detail: String::from("missing 'run' command array"),
        })?;
        if run.is_empty() || run[0].trim().is_empty() {
            return Err(TrunkCheckConfigError::InvalidCheck {
                name: name.clone(),
                detail: String::from("'run' must be a non-empty array with a non-empty program"),
            });
        }
        if run.iter().any(|arg| arg.contains('\0')) {
            return Err(TrunkCheckConfigError::InvalidCheck {
                name: name.clone(),
                detail: String::from("'run' arguments must not contain NUL bytes"),
            });
        }

        let program = run[0].clone();
        let mut args = run[1..].to_vec();
        if let Some(subject) = raw.subject {
            if subject.contains('\0') {
                return Err(TrunkCheckConfigError::InvalidCheck {
                    name: name.clone(),
                    detail: String::from("'subject' must not contain NUL bytes"),
                });
            }
            let subject = subject.trim().to_owned();
            if !subject.is_empty() {
                let already_present = args.iter().any(|a| a == &subject)
                    || (subject == "{tree}" && args.iter().any(|a| a.contains("{tree}")));
                if !already_present {
                    args.push(subject);
                }
            }
        }

        let checker_paths = raw.checker_paths.unwrap_or_default();
        if checker_paths
            .iter()
            .any(|p| p.trim().is_empty() || p.contains('\0'))
        {
            return Err(TrunkCheckConfigError::InvalidCheck {
                name: name.clone(),
                detail: String::from("'checker_paths' entries must be non-empty without NUL bytes"),
            });
        }

        let sandbox = match raw.sandbox {
            Some(raw_sb) => Some(finalize_sandbox(&name, raw_sb)?),
            None => None,
        };

        let executes_tree = executes_code_from_tree(&program, &args);
        let requires_sandbox = raw.requires_sandbox.unwrap_or(false) || executes_tree;

        commands.push(TrunkCheckCommand {
            spec: CandidateCheckSpec {
                name,
                class: raw.class.unwrap_or(CheckClass::WholeTree),
                fast: raw.fast.unwrap_or(true),
                requires_sandbox,
            },
            program,
            args,
            checker_paths,
            timeout: raw.timeout.unwrap_or(DEFAULT_TIMEOUT),
            sandbox,
        });
    }

    Ok(commands)
}

fn executes_code_from_tree(program: &str, args: &[String]) -> bool {
    if program.contains("{tree}") {
        return true;
    }
    // If the command invokes a host interpreter directly (not a {tool}/ script)
    // and its first non-flag argument points to a path inside {tree}/, that
    // executes untrusted candidate code and must require a sandbox.
    if !program.starts_with("{tool}/")
        && !program.starts_with("{tool}\\")
        && let Some(first_script) = args.iter().find(|a| !a.starts_with('-'))
        && (first_script.starts_with("{tree}/") || first_script.starts_with("{tree}\\"))
    {
        return true;
    }
    false
}

fn finalize_sandbox(name: &str, raw: RawSandbox) -> Result<SandboxConfig, TrunkCheckConfigError> {
    let image = raw
        .image
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| TrunkCheckConfigError::InvalidCheck {
            name: name.to_owned(),
            detail: String::from("sandbox configuration requires a non-empty 'image'"),
        })?;
    let memory_bytes = raw.memory_bytes.unwrap_or(DEFAULT_SANDBOX_MEMORY_BYTES);
    let disk_bytes = raw.disk_bytes.unwrap_or(DEFAULT_SANDBOX_DISK_BYTES);
    let processes = raw.processes.unwrap_or(DEFAULT_SANDBOX_PROCESSES);
    if memory_bytes == 0 || disk_bytes == 0 || processes == 0 {
        return Err(TrunkCheckConfigError::InvalidCheck {
            name: name.to_owned(),
            detail: String::from(
                "sandbox limits (memory_bytes, disk_bytes, processes) must be > 0",
            ),
        });
    }
    Ok(SandboxConfig {
        runtime: raw.runtime.unwrap_or(SandboxRuntime::Auto),
        image,
        limits: SandboxLimits {
            memory_bytes,
            disk_bytes,
            processes,
        },
    })
}

fn apply_trunk_check_field(
    raw: &mut RawTrunkCheck,
    key: &str,
    val: TomlValue,
    line_no: usize,
) -> Result<(), TrunkCheckConfigError> {
    match key {
        "name" => raw.name = Some(expect_string(key, val, line_no)?),
        "run" => raw.run = Some(expect_str_array(key, val, line_no)?),
        "subject" => raw.subject = Some(expect_string(key, val, line_no)?),
        "class" => {
            let text = expect_string(key, val, line_no)?;
            let class = CheckClass::parse(text.trim()).ok_or_else(|| {
                TrunkCheckConfigError::InvalidToml(format!(
                    "line {line_no}: unknown check class '{text}'"
                ))
            })?;
            raw.class = Some(class);
        }
        "timeout" => {
            let duration = match val {
                TomlValue::Str(s) => parse_duration(&s).ok_or_else(|| {
                    TrunkCheckConfigError::InvalidToml(format!(
                        "line {line_no}: invalid timeout duration '{s}'"
                    ))
                })?,
                TomlValue::Int(secs) if secs > 0 => Duration::from_secs(secs),
                _ => {
                    return Err(TrunkCheckConfigError::InvalidToml(format!(
                        "line {line_no}: 'timeout' must be a positive duration string or integer seconds"
                    )));
                }
            };
            raw.timeout = Some(duration);
        }
        "fast" => raw.fast = Some(expect_bool(key, val, line_no)?),
        "checker_paths" => raw.checker_paths = Some(expect_str_array(key, val, line_no)?),
        "requires_sandbox" => raw.requires_sandbox = Some(expect_bool(key, val, line_no)?),
        "sandbox" => {
            let TomlValue::InlineTable(entries) = val else {
                return Err(TrunkCheckConfigError::InvalidToml(format!(
                    "line {line_no}: 'sandbox' must be an inline table"
                )));
            };
            let sandbox = raw.sandbox.get_or_insert_with(RawSandbox::default);
            for (k, v) in entries {
                apply_sandbox_field(sandbox, &k, v, line_no)?;
            }
        }
        other => {
            return Err(TrunkCheckConfigError::InvalidToml(format!(
                "line {line_no}: unknown trunk_check field '{other}'"
            )));
        }
    }
    Ok(())
}

fn apply_sandbox_field(
    sandbox: &mut RawSandbox,
    key: &str,
    val: TomlValue,
    line_no: usize,
) -> Result<(), TrunkCheckConfigError> {
    match key {
        "runtime" => {
            let text = expect_string(key, val, line_no)?;
            let runtime = match text.trim() {
                "auto" => SandboxRuntime::Auto,
                "docker" => SandboxRuntime::Docker,
                "podman" => SandboxRuntime::Podman,
                "disabled" => SandboxRuntime::Disabled,
                other => {
                    return Err(TrunkCheckConfigError::InvalidToml(format!(
                        "line {line_no}: unknown sandbox runtime '{other}'"
                    )));
                }
            };
            sandbox.runtime = Some(runtime);
        }
        "image" => sandbox.image = Some(expect_string(key, val, line_no)?),
        "memory_bytes" => sandbox.memory_bytes = Some(expect_u64(key, val, line_no)?),
        "disk_bytes" => sandbox.disk_bytes = Some(expect_u64(key, val, line_no)?),
        "processes" => {
            let n = expect_u64(key, val, line_no)?;
            let processes = u32::try_from(n).map_err(|_| {
                TrunkCheckConfigError::InvalidToml(format!(
                    "line {line_no}: 'processes' exceeds u32 range"
                ))
            })?;
            sandbox.processes = Some(processes);
        }
        other => {
            return Err(TrunkCheckConfigError::InvalidToml(format!(
                "line {line_no}: unknown sandbox field '{other}'"
            )));
        }
    }
    Ok(())
}

fn expect_string(
    key: &str,
    val: TomlValue,
    line_no: usize,
) -> Result<String, TrunkCheckConfigError> {
    match val {
        TomlValue::Str(s) => Ok(s),
        _ => Err(TrunkCheckConfigError::InvalidToml(format!(
            "line {line_no}: '{key}' must be a string"
        ))),
    }
}

fn expect_bool(key: &str, val: TomlValue, line_no: usize) -> Result<bool, TrunkCheckConfigError> {
    match val {
        TomlValue::Bool(b) => Ok(b),
        _ => Err(TrunkCheckConfigError::InvalidToml(format!(
            "line {line_no}: '{key}' must be a boolean"
        ))),
    }
}

fn expect_u64(key: &str, val: TomlValue, line_no: usize) -> Result<u64, TrunkCheckConfigError> {
    match val {
        TomlValue::Int(n) => Ok(n),
        _ => Err(TrunkCheckConfigError::InvalidToml(format!(
            "line {line_no}: '{key}' must be an unsigned integer"
        ))),
    }
}

fn expect_str_array(
    key: &str,
    val: TomlValue,
    line_no: usize,
) -> Result<Vec<String>, TrunkCheckConfigError> {
    match val {
        TomlValue::StrArray(items) => Ok(items),
        _ => Err(TrunkCheckConfigError::InvalidToml(format!(
            "line {line_no}: '{key}' must be an array of strings"
        ))),
    }
}

fn parse_duration(raw: &str) -> Option<Duration> {
    let trimmed = raw.trim();
    if let Some(ms) = trimmed.strip_suffix("ms") {
        let n: u64 = ms.trim().parse().ok()?;
        (n > 0).then(|| Duration::from_millis(n))
    } else if let Some(s) = trimmed.strip_suffix('s') {
        let n: u64 = s.trim().parse().ok()?;
        (n > 0).then(|| Duration::from_secs(n))
    } else if let Some(m) = trimmed.strip_suffix('m') {
        let n: u64 = m.trim().parse().ok()?;
        n.checked_mul(60)
            .filter(|v| *v > 0)
            .map(Duration::from_secs)
    } else if let Some(h) = trimmed.strip_suffix('h') {
        let n: u64 = h.trim().parse().ok()?;
        n.checked_mul(3600)
            .filter(|v| *v > 0)
            .map(Duration::from_secs)
    } else {
        None
    }
}

/// Join multiline `[...]` and `{...}` statements while stripping comments.
fn collect_logical_lines(source: &str) -> Result<Vec<(usize, String)>, TrunkCheckConfigError> {
    let mut result = Vec::new();
    let mut current = String::new();
    let mut start_line = 0_usize;
    let mut bracket_depth: i32 = 0;
    let mut brace_depth: i32 = 0;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = strip_comment(raw_line);
        if current.is_empty() {
            if stripped.trim().is_empty() {
                continue;
            }
            start_line = line_no;
        } else {
            current.push(' ');
        }
        current.push_str(stripped.trim());

        let (b_delta, c_delta) = delimiter_deltas(stripped, line_no)?;
        bracket_depth += b_delta;
        brace_depth += c_delta;
        if bracket_depth < 0 || brace_depth < 0 {
            return Err(TrunkCheckConfigError::InvalidToml(format!(
                "line {line_no}: unexpected closing delimiter"
            )));
        }
        if bracket_depth == 0 && brace_depth == 0 {
            result.push((start_line, std::mem::take(&mut current)));
        }
    }

    if bracket_depth != 0 || brace_depth != 0 {
        return Err(TrunkCheckConfigError::InvalidToml(format!(
            "line {start_line}: unterminated array or inline table"
        )));
    }
    Ok(result)
}

fn strip_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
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
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn delimiter_deltas(line: &str, line_no: usize) -> Result<(i32, i32), TrunkCheckConfigError> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut brackets = 0_i32;
    let mut braces = 0_i32;
    for ch in line.chars() {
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
                '[' => brackets += 1,
                ']' => brackets -= 1,
                '{' => braces += 1,
                '}' => braces -= 1,
                _ => {}
            }
        }
    }
    if in_double || in_single {
        return Err(TrunkCheckConfigError::InvalidToml(format!(
            "line {line_no}: unterminated string literal"
        )));
    }
    Ok((brackets, braces))
}

fn split_key_value(stmt: &str) -> Option<(&str, &str)> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in stmt.char_indices() {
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
                '=' => return Some((&stmt[..idx], &stmt[idx + 1..])),
                _ => {}
            }
        }
    }
    None
}

fn parse_value(raw: &str, line_no: usize) -> Result<TomlValue, TrunkCheckConfigError> {
    if raw.starts_with('"') || raw.starts_with('\'') {
        return parse_string(raw, line_no).map(TomlValue::Str);
    }
    if raw == "true" {
        return Ok(TomlValue::Bool(true));
    }
    if raw == "false" {
        return Ok(TomlValue::Bool(false));
    }
    if raw.starts_with('[') && raw.ends_with(']') {
        let inner = raw[1..raw.len() - 1].trim();
        if inner.is_empty() {
            return Ok(TomlValue::StrArray(Vec::new()));
        }
        let mut items = Vec::new();
        for part in split_top_level(inner, ',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            items.push(parse_string(trimmed, line_no)?);
        }
        return Ok(TomlValue::StrArray(items));
    }
    if raw.starts_with('{') && raw.ends_with('}') {
        let inner = raw[1..raw.len() - 1].trim();
        let mut entries = Vec::new();
        if !inner.is_empty() {
            for part in split_top_level(inner, ',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Some((k, v)) = split_key_value(trimmed) else {
                    return Err(TrunkCheckConfigError::InvalidToml(format!(
                        "line {line_no}: expected 'key = value' in inline table"
                    )));
                };
                entries.push((k.trim().to_owned(), parse_value(v.trim(), line_no)?));
            }
        }
        return Ok(TomlValue::InlineTable(entries));
    }
    if !raw.is_empty()
        && !raw.starts_with('_')
        && !raw.ends_with('_')
        && raw.bytes().all(|b| b.is_ascii_digit() || b == b'_')
    {
        let cleaned: String = raw.chars().filter(|c| *c != '_').collect();
        if let Ok(n) = cleaned.parse::<u64>() {
            return Ok(TomlValue::Int(n));
        }
    }
    Err(TrunkCheckConfigError::InvalidToml(format!(
        "line {line_no}: unsupported value '{raw}'"
    )))
}

fn parse_string(raw: &str, line_no: usize) -> Result<String, TrunkCheckConfigError> {
    if raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2 {
        return Ok(raw[1..raw.len() - 1].to_owned());
    }
    if !(raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2) {
        return Err(TrunkCheckConfigError::InvalidToml(format!(
            "line {line_no}: expected quoted string, got '{raw}'"
        )));
    }
    let mut out = String::with_capacity(raw.len() - 2);
    let mut chars = raw[1..raw.len() - 1].chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('b') => out.push('\u{0008}'),
                Some('f') => out.push('\u{000C}'),
                other => {
                    return Err(TrunkCheckConfigError::InvalidToml(format!(
                        "line {line_no}: unsupported escape sequence '\\{other:?}'"
                    )));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn split_top_level(input: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0_usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut depth = 0_i32;

    for (idx, ch) in input.char_indices() {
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
                '[' | '{' => depth += 1,
                ']' | '}' => depth -= 1,
                c if c == sep && depth == 0 => {
                    parts.push(&input[start..idx]);
                    start = idx + c.len_utf8();
                }
                _ => {}
            }
        }
    }
    parts.push(&input[start..]);
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_design_doc_trunk_check_example() {
        let toml = r#"
[[trunk_check]]
name = "file-size-ratchet"
run = ["python", "{tool}/scripts/check-file-size-ratchet.py", "--check-slack"]
subject = "{tree}"
class = "whole-tree"
timeout = "30s"
checker_paths = ["scripts/check-file-size-ratchet.py"]
"#;
        let checks = parse_trunk_checks_toml(toml).unwrap();
        assert_eq!(checks.len(), 1);
        let c = &checks[0];
        assert_eq!(c.spec.name, "file-size-ratchet");
        assert_eq!(c.spec.class, CheckClass::WholeTree);
        assert!(c.spec.fast);
        assert!(!c.spec.requires_sandbox);
        assert_eq!(c.program, "python");
        assert_eq!(
            c.args,
            vec![
                "{tool}/scripts/check-file-size-ratchet.py",
                "--check-slack",
                "{tree}",
            ]
        );
        assert_eq!(c.checker_paths, vec!["scripts/check-file-size-ratchet.py"]);
        assert_eq!(c.timeout, Duration::from_secs(30));
        assert!(c.sandbox.is_none());
    }

    #[test]
    fn marks_tree_execution_without_sandbox_as_requiring_sandbox() {
        let toml = r#"
[[trunk_check]]
name = "unsafe-exec"
run = ["{tree}/scripts/check.sh"]
class = "whole-tree"
timeout = "10s"

[[trunk_check]]
name = "unsafe-python"
run = ["python3", "{tree}/scripts/check.py"]
"#;
        let checks = parse_trunk_checks_toml(toml).unwrap();
        assert_eq!(checks.len(), 2);
        assert!(checks[0].spec.requires_sandbox);
        assert!(checks[0].sandbox.is_none());
        assert!(checks[1].spec.requires_sandbox);
        assert!(checks[1].sandbox.is_none());
    }

    #[test]
    fn parses_sandbox_inline_and_subtable_limits() {
        let toml = r#"
[[trunk_check]]
name = "sandboxed-a"
run = ["{tree}/check.sh"]
sandbox = { runtime = "docker", image = "local/check:v1", memory_bytes = 1048576, disk_bytes = 2097152, processes = 16 }

[[trunk_check]]
name = "sandboxed-b"
run = [
  "python3",
  "{tool}/check.py",
  "{tree}",
]
timeout = "2m"

[trunk_check.sandbox]
runtime = "podman"
image = "local/check:v2"
memory_bytes = 4_194_304
"#;
        let checks = parse_trunk_checks_toml(toml).unwrap();
        assert_eq!(checks.len(), 2);
        let sb_a = checks[0].sandbox.as_ref().unwrap();
        assert_eq!(sb_a.runtime, SandboxRuntime::Docker);
        assert_eq!(sb_a.image, "local/check:v1");
        assert_eq!(sb_a.limits.memory_bytes, 1_048_576);
        assert_eq!(sb_a.limits.disk_bytes, 2_097_152);
        assert_eq!(sb_a.limits.processes, 16);
        assert!(checks[0].spec.requires_sandbox);

        let sb_b = checks[1].sandbox.as_ref().unwrap();
        assert_eq!(sb_b.runtime, SandboxRuntime::Podman);
        assert_eq!(sb_b.image, "local/check:v2");
        assert_eq!(sb_b.limits.memory_bytes, 4_194_304);
        assert_eq!(checks[1].timeout, Duration::from_secs(120));
    }

    #[test]
    fn rejects_missing_or_empty_run_command_array() {
        let missing_run = r#"
[[trunk_check]]
name = "no-run"
class = "whole-tree"
"#;
        assert!(parse_trunk_checks_toml(missing_run).is_err());

        let empty_run = r#"
[[trunk_check]]
name = "empty-run"
run = []
"#;
        assert!(parse_trunk_checks_toml(empty_run).is_err());
    }
}
