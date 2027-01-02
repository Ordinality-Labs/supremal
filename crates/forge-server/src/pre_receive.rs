//! Supremal-managed `pre-receive` hook and external write-policy configuration.
//!
//! Runs inside Git's quarantine environment during `git receive-pack`, scans all
//! newly quarantined objects with `forge_core::write_policy::scan_blob_for_secrets`,
//! evaluates `forge_core::write_policy::evaluate_write`, and fails closed on any
//! missing configuration, scanner failure, or policy refusal without ever echoing
//! raw secret bytes.

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use forge_core::write_policy::{
    ActorRole, PolicyDecision, PolicyRefusal, RefProtectionRule, RefUpdate, SecretScanResult,
    WritePath, WritePolicy, evaluate_write, scan_blob_for_secrets,
};
use serde_json::{Map, Value, json};

pub const ENV_PRE_RECEIVE_BIN: &str = "SUP_PRE_RECEIVE_BIN";
pub const ENV_PRE_RECEIVE_MODE: &str = "SUP_PRE_RECEIVE_MODE";
pub const ENV_GIT_ACTOR: &str = "SUP_GIT_ACTOR";
pub const ENV_GIT_ACTOR_ROLE: &str = "SUP_GIT_ACTOR_ROLE";
pub const ENV_GIT_REPO: &str = "SUP_GIT_REPO";
pub const ENV_WRITE_POLICY_FILE: &str = "SUP_WRITE_POLICY_FILE";

/// Owned, external ref-protection rule configuration (stored outside repository content).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefProtectionRuleConfig {
    pub name: String,
    pub pattern: String,
    pub allow_direct_push: bool,
    pub allow_force_push: bool,
    pub allow_delete: bool,
    pub require_signature: bool,
    pub max_push_bytes: Option<u64>,
    pub max_blob_bytes: Option<u64>,
    pub scan_secrets: bool,
}

impl RefProtectionRuleConfig {
    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "pattern": self.pattern,
            "allow_direct_push": self.allow_direct_push,
            "allow_force_push": self.allow_force_push,
            "allow_delete": self.allow_delete,
            "require_signature": self.require_signature,
            "max_push_bytes": self.max_push_bytes,
            "max_blob_bytes": self.max_blob_bytes,
            "scan_secrets": self.scan_secrets,
        })
    }

    fn from_json(value: Value) -> io::Result<Self> {
        let Value::Object(mut map) = value else {
            return Err(invalid("write policy rule must be a JSON object"));
        };
        let name = required_string(&mut map, "name")?;
        let pattern = required_string(&mut map, "pattern")?;
        let allow_direct_push = optional_bool(&mut map, "allow_direct_push", false)?;
        let allow_force_push = optional_bool(&mut map, "allow_force_push", false)?;
        let allow_delete = optional_bool(&mut map, "allow_delete", false)?;
        let require_signature = optional_bool(&mut map, "require_signature", false)?;
        let max_push_bytes = optional_u64(&mut map, "max_push_bytes")?;
        let max_blob_bytes = optional_u64(&mut map, "max_blob_bytes")?;
        let scan_secrets = optional_bool(&mut map, "scan_secrets", true)?;
        if !map.is_empty() {
            return Err(invalid("unknown field in write policy rule"));
        }
        Ok(Self {
            name,
            pattern,
            allow_direct_push,
            allow_force_push,
            allow_delete,
            require_signature,
            max_push_bytes,
            max_blob_bytes,
            scan_secrets,
        })
    }

    fn as_borrowed(&self) -> RefProtectionRule<'_> {
        RefProtectionRule {
            name: &self.name,
            pattern: &self.pattern,
            allow_direct_push: self.allow_direct_push,
            allow_force_push: self.allow_force_push,
            allow_delete: self.allow_delete,
            require_signature: self.require_signature,
            max_push_bytes: self.max_push_bytes,
            max_blob_bytes: self.max_blob_bytes,
            scan_secrets: self.scan_secrets,
        }
    }
}

/// Owned, external write-policy configuration for hosted Git pushes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitWritePolicyConfig {
    pub rules: Vec<RefProtectionRuleConfig>,
    pub default_max_push_bytes: Option<u64>,
    pub default_max_blob_bytes: Option<u64>,
    pub scan_secrets_globally: bool,
    pub allow_owner_override: bool,
}

impl Default for GitWritePolicyConfig {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            default_max_push_bytes: None,
            default_max_blob_bytes: None,
            scan_secrets_globally: true,
            allow_owner_override: false,
        }
    }
}

impl GitWritePolicyConfig {
    pub fn from_file(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::from_reader(BufReader::new(File::open(path)?))
    }

    pub fn from_reader(reader: impl Read) -> io::Result<Self> {
        let value: Value = serde_json::from_reader(reader)
            .map_err(|_| invalid("write policy file must be valid JSON"))?;
        let Value::Object(mut map) = value else {
            return Err(invalid("write policy must be a JSON object"));
        };
        let rules = match map.remove("rules") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .into_iter()
                .map(RefProtectionRuleConfig::from_json)
                .collect::<io::Result<Vec<_>>>()?,
            Some(_) => return Err(invalid("write policy 'rules' must be an array")),
        };
        let default_max_push_bytes = optional_u64(&mut map, "default_max_push_bytes")?;
        let default_max_blob_bytes = optional_u64(&mut map, "default_max_blob_bytes")?;
        let scan_secrets_globally = optional_bool(&mut map, "scan_secrets_globally", true)?;
        let allow_owner_override = optional_bool(&mut map, "allow_owner_override", false)?;
        if !map.is_empty() {
            return Err(invalid("unknown field in write policy"));
        }
        Ok(Self {
            rules,
            default_max_push_bytes,
            default_max_blob_bytes,
            scan_secrets_globally,
            allow_owner_override,
        })
    }

    pub fn to_json_bytes(&self) -> io::Result<Vec<u8>> {
        let value = json!({
            "rules": self.rules.iter().map(RefProtectionRuleConfig::to_json).collect::<Vec<_>>(),
            "default_max_push_bytes": self.default_max_push_bytes,
            "default_max_blob_bytes": self.default_max_blob_bytes,
            "scan_secrets_globally": self.scan_secrets_globally,
            "allow_owner_override": self.allow_owner_override,
        });
        serde_json::to_vec(&value).map_err(|_| invalid("could not serialize write policy"))
    }

    fn with_policy<R>(&self, f: impl FnOnce(&WritePolicy<'_>) -> R) -> R {
        let rules: Vec<RefProtectionRule<'_>> = self
            .rules
            .iter()
            .map(RefProtectionRuleConfig::as_borrowed)
            .collect();
        let policy = WritePolicy {
            rules: &rules,
            default_max_push_bytes: self.default_max_push_bytes,
            default_max_blob_bytes: self.default_max_blob_bytes,
            scan_secrets_globally: self.scan_secrets_globally,
            allow_owner_override: self.allow_owner_override,
        };
        f(&policy)
    }
}

pub fn role_to_str(role: ActorRole) -> &'static str {
    match role {
        ActorRole::Reader => "reader",
        ActorRole::Contributor => "contributor",
        ActorRole::Maintainer => "maintainer",
        ActorRole::Owner => "owner",
    }
}

pub fn parse_role(value: &str) -> Option<ActorRole> {
    match value {
        "reader" => Some(ActorRole::Reader),
        "contributor" => Some(ActorRole::Contributor),
        "maintainer" => Some(ActorRole::Maintainer),
        "owner" => Some(ActorRole::Owner),
        _ => None,
    }
}

/// Entrypoint for the Supremal-managed `pre-receive` hook.
pub fn run() -> ExitCode {
    let stdin = io::stdin();
    let mut stderr = io::stderr();
    run_with_io(stdin.lock(), &mut stderr)
}

fn run_with_io(stdin: impl BufRead, stderr: &mut impl Write) -> ExitCode {
    let actor = match env::var(ENV_GIT_ACTOR) {
        Ok(value) if !value.trim().is_empty() => value,
        _ => {
            return refuse(
                stderr,
                PolicyRefusal {
                    rule: "policy-evaluation",
                    reason: "authenticated actor identity is missing",
                    next_step: "fix server hook environment and retry the push",
                    overridable: false,
                },
            );
        }
    };

    let role = match env::var(ENV_GIT_ACTOR_ROLE)
        .ok()
        .as_deref()
        .and_then(parse_role)
    {
        Some(role) => role,
        None => {
            return refuse(
                stderr,
                PolicyRefusal {
                    rule: "policy-evaluation",
                    reason: "authenticated actor role is missing or invalid",
                    next_step: "fix server hook environment and retry the push",
                    overridable: false,
                },
            );
        }
    };

    let _repo = match env::var(ENV_GIT_REPO) {
        Ok(value) if !value.trim().is_empty() => value,
        _ => {
            return refuse(
                stderr,
                PolicyRefusal {
                    rule: "policy-evaluation",
                    reason: "repository identity is missing",
                    next_step: "fix server hook environment and retry the push",
                    overridable: false,
                },
            );
        }
    };

    let policy_path = match env::var_os(ENV_WRITE_POLICY_FILE) {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => {
            return refuse(
                stderr,
                PolicyRefusal {
                    rule: "policy-evaluation",
                    reason: "external write-policy configuration path is missing",
                    next_step: "configure write policy on the server and retry the push",
                    overridable: false,
                },
            );
        }
    };

    let policy_config = match GitWritePolicyConfig::from_file(&policy_path) {
        Ok(config) => config,
        Err(_) => {
            return refuse(
                stderr,
                PolicyRefusal {
                    rule: "policy-evaluation",
                    reason: "external write-policy configuration could not be loaded",
                    next_step: "fix write-policy configuration on the server and retry the push",
                    overridable: false,
                },
            );
        }
    };

    let updates = match parse_stdin_updates(stdin) {
        Ok(updates) => updates,
        Err(_) => {
            return refuse(
                stderr,
                PolicyRefusal {
                    rule: "policy-evaluation",
                    reason: "pre-receive ref update stream was malformed",
                    next_step: "retry the push with a compliant Git client",
                    overridable: false,
                },
            );
        }
    };

    if updates.is_empty() {
        return ExitCode::SUCCESS;
    }

    let scan = match scan_quarantine_objects() {
        Ok(scan) => scan,
        Err(_) => QuarantineScan {
            push_bytes: None,
            max_blob_bytes: None,
            secret_scan: SecretScanResult::Unavailable,
            evaluation_error: Some("quarantined object scanner failed"),
        },
    };

    policy_config.with_policy(|policy| {
        for update in &updates {
            let (is_force_push, force_err) =
                match (update.old_oid.as_deref(), update.new_oid.as_deref()) {
                    (Some(old), Some(new)) => match is_ancestor(old, new) {
                        Ok(true) => (false, None),
                        Ok(false) => (true, None),
                        Err(()) => (false, Some("could not determine fast-forward status")),
                    },
                    _ => (false, None),
                };

            let matched_rule = policy
                .rules
                .iter()
                .find(|rule| rule.matches(&update.ref_name));
            let signatures_valid = if matched_rule.is_some_and(|rule| rule.require_signature) {
                match update.new_oid.as_deref() {
                    Some(new) => verify_commit_signatures(update.old_oid.as_deref(), new),
                    None => Some(true),
                }
            } else {
                None
            };

            let ref_update = RefUpdate {
                ref_name: &update.ref_name,
                old_oid: update.old_oid.as_deref(),
                new_oid: update.new_oid.as_deref(),
                is_force_push,
                push_bytes: scan.push_bytes,
                max_blob_bytes: scan.max_blob_bytes,
                signatures_valid,
                secret_scan: scan.secret_scan,
                evaluation_error: scan.evaluation_error.or(force_err),
            };

            let (decision, _) =
                evaluate_write(WritePath::GitPush, &actor, role, policy, &ref_update, None);
            if let PolicyDecision::Refuse(refusal) = decision {
                return refuse(stderr, refusal);
            }
        }
        ExitCode::SUCCESS
    })
}

fn refuse(stderr: &mut impl Write, refusal: PolicyRefusal<'_>) -> ExitCode {
    let _ = writeln!(stderr, "{refusal}");
    ExitCode::from(1)
}

struct ParsedRefUpdate {
    old_oid: Option<String>,
    new_oid: Option<String>,
    ref_name: String,
}

fn parse_stdin_updates(stdin: impl BufRead) -> io::Result<Vec<ParsedRefUpdate>> {
    let mut updates = Vec::new();
    for line in stdin.lines() {
        let line = line?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_ascii_whitespace();
        let (Some(old), Some(new), Some(ref_name), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid("malformed pre-receive line"));
        };
        if !is_valid_oid(old) || !is_valid_oid(new) || ref_name.is_empty() {
            return Err(invalid("invalid OID or ref name in pre-receive input"));
        }
        updates.push(ParsedRefUpdate {
            old_oid: (!is_zero_oid(old)).then(|| old.to_owned()),
            new_oid: (!is_zero_oid(new)).then(|| new.to_owned()),
            ref_name: ref_name.to_owned(),
        });
    }
    Ok(updates)
}

fn is_valid_oid(oid: &str) -> bool {
    matches!(oid.len(), 40 | 64)
        && oid
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn is_zero_oid(oid: &str) -> bool {
    oid.bytes().all(|byte| byte == b'0')
}

struct QuarantineScan {
    push_bytes: Option<u64>,
    max_blob_bytes: Option<u64>,
    secret_scan: SecretScanResult<'static>,
    evaluation_error: Option<&'static str>,
}

fn scan_quarantine_objects() -> io::Result<QuarantineScan> {
    let Some(object_dir) = env::var_os("GIT_OBJECT_DIRECTORY").filter(|v| !v.is_empty()) else {
        return Ok(QuarantineScan {
            push_bytes: Some(0),
            max_blob_bytes: Some(0),
            secret_scan: SecretScanResult::Clean,
            evaluation_error: None,
        });
    };
    let in_quarantine = env::var_os("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .is_some_and(|v| !v.is_empty())
        || env::var_os("GIT_QUARANTINE_PATH").is_some_and(|v| !v.is_empty());
    if !in_quarantine {
        return Ok(QuarantineScan {
            push_bytes: Some(0),
            max_blob_bytes: Some(0),
            secret_scan: SecretScanResult::Clean,
            evaluation_error: None,
        });
    }

    let object_dir = PathBuf::from(object_dir);
    let oids = collect_quarantine_oids(&object_dir)?;
    if oids.is_empty() {
        return Ok(QuarantineScan {
            push_bytes: Some(0),
            max_blob_bytes: Some(0),
            secret_scan: SecretScanResult::Clean,
            evaluation_error: None,
        });
    }

    let mut child = hook_git()
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut child_stdin = child.stdin.take().expect("piped git cat-file stdin");
    let child_stdout = child.stdout.take().expect("piped git cat-file stdout");

    let mut total_bytes = 0u64;
    let mut max_blob_bytes = 0u64;
    let mut secret_scan = SecretScanResult::Clean;

    let oids_count = oids.len();
    let read_result: io::Result<()> = std::thread::scope(|scope| {
        let writer = scope.spawn(move || -> io::Result<()> {
            for oid in &oids {
                writeln!(child_stdin, "{oid}")?;
            }
            drop(child_stdin);
            Ok(())
        });

        let mut reader = BufReader::new(child_stdout);
        let mut header = String::new();
        let mut buf = Vec::new();
        let mut lf = [0u8; 1];

        for _ in 0..oids_count {
            header.clear();
            if reader.read_line(&mut header)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF from git cat-file --batch",
                ));
            }
            let trimmed = header.trim_end_matches(['\r', '\n']);
            let mut fields = trimmed.split_ascii_whitespace();
            let (Some(_oid), Some(kind), Some(size_str), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(invalid("unexpected cat-file --batch header"));
            };
            let size: u64 = size_str
                .parse()
                .map_err(|_| invalid("invalid object size from git cat-file"))?;
            total_bytes = total_bytes.saturating_add(size);
            if kind == "blob" {
                max_blob_bytes = max_blob_bytes.max(size);
            }
            let size_usize = usize::try_from(size)
                .map_err(|_| invalid("object size exceeds addressable memory"))?;
            buf.resize(size_usize, 0);
            reader.read_exact(&mut buf)?;
            reader.read_exact(&mut lf)?;

            if matches!(kind, "blob" | "commit" | "tag")
                && matches!(secret_scan, SecretScanResult::Clean)
            {
                secret_scan = scan_blob_for_secrets(&buf);
            }
        }

        writer
            .join()
            .map_err(|_| io::Error::other("cat-file stdin writer panicked"))??;
        Ok(())
    });

    let status = child.wait()?;
    read_result?;
    if !status.success() {
        return Err(io::Error::other("git cat-file --batch failed"));
    }

    Ok(QuarantineScan {
        push_bytes: Some(total_bytes),
        max_blob_bytes: Some(max_blob_bytes),
        secret_scan,
        evaluation_error: None,
    })
}

fn collect_quarantine_oids(object_dir: &Path) -> io::Result<BTreeSet<String>> {
    let mut oids = BTreeSet::new();
    for entry in fs::read_dir(object_dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if !file_type.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(prefix) = name.to_str() else {
            continue;
        };
        if prefix == "pack" {
            collect_packed_oids(&entry.path(), &mut oids)?;
        } else if prefix.len() == 2
            && prefix
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            for obj in fs::read_dir(entry.path())? {
                let obj = obj?;
                if !obj.file_type()?.is_file() {
                    continue;
                }
                let obj_name = obj.file_name();
                if let Some(suffix) = obj_name.to_str()
                    && matches!(suffix.len(), 38 | 62)
                    && suffix
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                {
                    let mut oid = String::with_capacity(prefix.len() + suffix.len());
                    oid.push_str(prefix);
                    oid.push_str(suffix);
                    oids.insert(oid);
                }
            }
        }
    }
    Ok(oids)
}

fn collect_packed_oids(pack_dir: &Path, oids: &mut BTreeSet<String>) -> io::Result<()> {
    for entry in fs::read_dir(pack_dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("idx") {
            continue;
        }
        let output = hook_git()
            .args(["verify-pack", "-v", "--"])
            .arg(&path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(
                "git verify-pack failed on quarantined pack",
            ));
        }
        let stdout = std::str::from_utf8(&output.stdout)
            .map_err(|_| invalid("non-UTF-8 output from git verify-pack"))?;
        for line in stdout.lines() {
            if let Some(oid) = line.split_ascii_whitespace().next()
                && is_valid_oid(oid)
            {
                oids.insert(oid.to_owned());
            }
        }
    }
    Ok(())
}

fn is_ancestor(old_oid: &str, new_oid: &str) -> Result<bool, ()> {
    let status = hook_git()
        .args(["merge-base", "--is-ancestor", old_oid, new_oid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| ())?;
    match status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(()),
    }
}

fn verify_commit_signatures(old_oid: Option<&str>, new_oid: &str) -> Option<bool> {
    let mut cmd = hook_git();
    cmd.arg("rev-list").arg(new_oid).arg("--not");
    if let Some(old) = old_oid {
        cmd.arg(old);
    }
    cmd.arg("--all");
    let output = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let commits = std::str::from_utf8(&output.stdout).ok()?;
    for commit in commits.lines() {
        if !is_valid_oid(commit) {
            return None;
        }
        let status = hook_git()
            .args(["verify-commit", "--raw", commit])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()?;
        if !status.success() {
            return Some(false);
        }
    }
    Some(true)
}

fn hook_git() -> Command {
    let mut git = Command::new("git");
    git.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        );
    git
}

fn required_string(map: &mut Map<String, Value>, field: &str) -> io::Result<String> {
    match map.remove(field) {
        Some(Value::String(value)) if !value.is_empty() => Ok(value),
        _ => Err(invalid("missing required string field in write policy")),
    }
}

fn optional_bool(map: &mut Map<String, Value>, field: &str, default: bool) -> io::Result<bool> {
    match map.remove(field) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(value),
        Some(_) => Err(invalid("expected boolean field in write policy")),
    }
}

fn optional_u64(map: &mut Map<String, Value>, field: &str) -> io::Result<Option<u64>> {
    match map.remove(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| invalid("expected non-negative integer in write policy")),
        Some(_) => Err(invalid("expected integer or null in write policy")),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
