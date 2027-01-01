use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use forge_core::vcs::{
    AgentRunLink, PairVerdict, RehearsalOutcome, RevisionRecord, UndoExplanation, UndoLocalAction,
    VcsKind, explain_undo,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::derived::host_program;
use crate::vcs::{VcsAdapter, VcsError};

const CLI_SCHEMA: &str = "ordinality.cli.v1";
const REHEARSAL_SCHEMA: &str = "pqvcs/rehearsal/v1";
const UNDO_SCHEMA: &str = "pqvcs/undo/v1";

#[derive(Clone, Debug, PartialEq, Eq)]
enum BinarySource {
    Path,
    EnvVar(&'static str),
    Custom,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrdRehearsalVerdicts {
    pub trunk: Vec<PairVerdict>,
    pub pairs: Vec<PairVerdict>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrdinalityCheckStatus {
    Ok,
    Warning,
    Error,
    Unknown,
}

impl OrdinalityCheckStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrdinalityFinding {
    pub check: &'static str,
    pub status: OrdinalityCheckStatus,
    pub value: String,
    pub next_step: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrdinalityHealth {
    pub colocated: bool,
    pub colocated_dir: Option<PathBuf>,
    pub binary_source: Option<String>,
    pub binary_path: Option<String>,
    pub schema: Option<String>,
    pub findings: Vec<OrdinalityFinding>,
}

impl OrdinalityHealth {
    pub fn ok(&self) -> bool {
        self.findings
            .iter()
            .all(|finding| finding.status != OrdinalityCheckStatus::Error)
    }
}

#[derive(Clone)]
pub struct OrdinalityAdapter {
    program: Result<Option<OsString>, io::ErrorKind>,
    source: BinarySource,
    prefix_args: Vec<OsString>,
    budget: Option<(Instant, Duration)>,
}

impl Default for OrdinalityAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl OrdinalityAdapter {
    pub fn new() -> Self {
        Self {
            program: Ok(None),
            source: BinarySource::Path,
            prefix_args: Vec::new(),
            budget: None,
        }
    }

    pub fn from_env() -> Self {
        match std::env::var_os("SUP_ORD_BIN") {
            Some(bin) => {
                let mut adapter = Self::with_command(bin, [] as [&str; 0]);
                adapter.source = BinarySource::EnvVar("SUP_ORD_BIN");
                adapter
            }
            None => Self::new(),
        }
    }

    pub fn with_command(
        program: impl AsRef<OsStr>,
        prefix_args: impl IntoIterator<Item = impl AsRef<OsStr>>,
    ) -> Self {
        let path = Path::new(program.as_ref());
        let program = if !path.is_absolute() && path.components().count() > 1 {
            std::path::absolute(path).map(|path| path.into_os_string())
        } else {
            Ok(path.as_os_str().to_owned())
        };
        Self {
            program: program.map(Some).map_err(|error| error.kind()),
            source: BinarySource::Custom,
            prefix_args: prefix_args
                .into_iter()
                .map(|arg| arg.as_ref().to_owned())
                .collect(),
            budget: None,
        }
    }

    /// Shares one time budget across all calls through this adapter.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.budget = Some((Instant::now(), timeout));
        self
    }

    pub fn probe(&self, repo: &Path) -> Result<bool, VcsError> {
        match self.run(repo, "status", &["status", "--no-snapshot"]) {
            Ok(_) => Ok(true),
            Err(VcsError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(VcsError::CommandError { kind, .. }) if kind == "no_repository" => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub fn rehearse_all(
        &self,
        repo: &Path,
        trunk: &str,
        heads: &[String],
    ) -> Result<OrdRehearsalVerdicts, VcsError> {
        if heads.is_empty() {
            return Ok(OrdRehearsalVerdicts {
                trunk: Vec::new(),
                pairs: Vec::new(),
            });
        }
        let limit = heads.len().clamp(256, 1024).to_string();
        let mut args = vec!["rehearse", "pairs", "--base", trunk, "--limit", &limit];
        for head in heads {
            args.extend(["--candidate", head]);
        }
        let data = self.run(repo, "rehearse pairs", &args)?;
        parse_rehearsal(&data, trunk, heads)
    }

    pub fn health_check(&self, repo: &Path) -> OrdinalityHealth {
        let colocated_dir = find_colocated_ord_dir(repo);
        let has_dot_ord = colocated_dir.is_some();
        let (binary_source, binary_path, binary_found) = self.resolve_binary_info();

        let status_result = if binary_found {
            Some(self.run(repo, "status", &["status", "--no-snapshot"]))
        } else {
            None
        };

        let status_colocated = matches!(status_result, Some(Ok(_)));
        let colocated = has_dot_ord || status_colocated;

        let colocation_finding = if let Some(dir) = &colocated_dir {
            OrdinalityFinding {
                check: "ord_colocation",
                status: OrdinalityCheckStatus::Ok,
                value: format!("colocated (.ord/ detected at {})", dir.display()),
                next_step: "none".into(),
            }
        } else if status_colocated {
            OrdinalityFinding {
                check: "ord_colocation",
                status: OrdinalityCheckStatus::Ok,
                value: "colocated (detected via ord status)".into(),
                next_step: "none".into(),
            }
        } else {
            OrdinalityFinding {
                check: "ord_colocation",
                status: OrdinalityCheckStatus::Ok,
                value: "not colocated (no .ord/ directory)".into(),
                next_step: "none".into(),
            }
        };

        let binary_finding = if binary_found {
            let source_label = binary_source.as_deref().unwrap_or("PATH");
            let path_label = binary_path.as_deref().unwrap_or("ord");
            OrdinalityFinding {
                check: "ord_binary",
                status: OrdinalityCheckStatus::Ok,
                value: format!("resolved via {source_label} ({path_label})"),
                next_step: "none".into(),
            }
        } else if colocated {
            let detail = match (&binary_source, &binary_path) {
                (Some(src), Some(path)) if !path.is_empty() => {
                    format!("not found ({src}={path})")
                }
                (Some(src), _) => format!("not found ({src} is empty or invalid)"),
                _ => "not found on PATH".into(),
            };
            OrdinalityFinding {
                check: "ord_binary",
                status: OrdinalityCheckStatus::Error,
                value: detail,
                next_step: "install ord on PATH or set SUP_ORD_BIN=/path/to/ord".into(),
            }
        } else {
            let detail = match (&binary_source, &binary_path) {
                (Some(src), Some(path)) if !path.is_empty() => {
                    format!("not found ({src}={path}, no .ord/ detected)")
                }
                _ => "not found (no .ord/ detected)".into(),
            };
            OrdinalityFinding {
                check: "ord_binary",
                status: OrdinalityCheckStatus::Unknown,
                value: detail,
                next_step:
                    "install ord or set SUP_ORD_BIN if using colocated Ordinality repositories"
                        .into(),
            }
        };

        let (schema, schema_finding) = match status_result {
            None => (
                None,
                OrdinalityFinding {
                    check: "ord_schema",
                    status: if colocated {
                        OrdinalityCheckStatus::Error
                    } else {
                        OrdinalityCheckStatus::Unknown
                    },
                    value: "unchecked (ord binary unavailable)".into(),
                    next_step: if colocated {
                        "install ord on PATH or set SUP_ORD_BIN=/path/to/ord".into()
                    } else {
                        "none".into()
                    },
                },
            ),
            Some(Ok(_)) => (
                Some(CLI_SCHEMA.to_owned()),
                OrdinalityFinding {
                    check: "ord_schema",
                    status: OrdinalityCheckStatus::Ok,
                    value: format!("{CLI_SCHEMA} (compatible)"),
                    next_step: "none".into(),
                },
            ),
            Some(Err(VcsError::CommandError { kind, .. })) if kind == "no_repository" => {
                if has_dot_ord {
                    (
                        Some(CLI_SCHEMA.to_owned()),
                        OrdinalityFinding {
                            check: "ord_schema",
                            status: OrdinalityCheckStatus::Error,
                            value: format!(
                                "{CLI_SCHEMA} (ord reported no_repository despite .ord/ directory)"
                            ),
                            next_step: "run `ord status --no-snapshot` to inspect .ord/ integrity"
                                .into(),
                        },
                    )
                } else {
                    (
                        Some(CLI_SCHEMA.to_owned()),
                        OrdinalityFinding {
                            check: "ord_schema",
                            status: OrdinalityCheckStatus::Ok,
                            value: format!("{CLI_SCHEMA} (compatible)"),
                            next_step: "none".into(),
                        },
                    )
                }
            }
            Some(Err(VcsError::UnsupportedSchema { expected, actual })) => (
                Some(actual.clone()),
                OrdinalityFinding {
                    check: "ord_schema",
                    status: if colocated {
                        OrdinalityCheckStatus::Error
                    } else {
                        OrdinalityCheckStatus::Warning
                    },
                    value: format!("unsupported schema {actual:?} (expected {expected})"),
                    next_step: format!(
                        "upgrade or align ord (or SUP_ORD_BIN) to emit {expected}"
                    ),
                },
            ),
            Some(Err(VcsError::InvalidJson(message))) => (
                None,
                OrdinalityFinding {
                    check: "ord_schema",
                    status: if colocated {
                        OrdinalityCheckStatus::Error
                    } else {
                        OrdinalityCheckStatus::Warning
                    },
                    value: format!("invalid JSON from ord status: {message}"),
                    next_step: format!(
                        "verify ord (or SUP_ORD_BIN) emits valid {CLI_SCHEMA} JSON"
                    ),
                },
            ),
            Some(Err(VcsError::CommandError {
                kind,
                message,
                hint,
                ..
            })) => (
                Some(CLI_SCHEMA.to_owned()),
                OrdinalityFinding {
                    check: "ord_schema",
                    status: if colocated {
                        OrdinalityCheckStatus::Error
                    } else {
                        OrdinalityCheckStatus::Warning
                    },
                    value: format!("ord status failed ({kind}): {message}"),
                    next_step: hint.unwrap_or_else(|| {
                        if kind.contains("lock") {
                            "wait for other ord operations to finish and re-run `sup doctor`"
                                .into()
                        } else {
                            "run `ord status --no-snapshot` to diagnose the repository".into()
                        }
                    }),
                },
            ),
            Some(Err(VcsError::Io(error))) if error.kind() == io::ErrorKind::TimedOut => (
                None,
                OrdinalityFinding {
                    check: "ord_schema",
                    status: OrdinalityCheckStatus::Warning,
                    value: "ord status timed out".into(),
                    next_step: "check for a stuck ord process or repository lock, then re-run `sup doctor`"
                        .into(),
                },
            ),
            Some(Err(VcsError::Io(error))) if error.kind() == io::ErrorKind::NotFound => (
                None,
                OrdinalityFinding {
                    check: "ord_schema",
                    status: if colocated {
                        OrdinalityCheckStatus::Error
                    } else {
                        OrdinalityCheckStatus::Unknown
                    },
                    value: "unchecked (ord binary not found)".into(),
                    next_step: if colocated {
                        "install ord on PATH or set SUP_ORD_BIN=/path/to/ord".into()
                    } else {
                        "none".into()
                    },
                },
            ),
            Some(Err(error)) => (
                None,
                OrdinalityFinding {
                    check: "ord_schema",
                    status: if colocated {
                        OrdinalityCheckStatus::Error
                    } else {
                        OrdinalityCheckStatus::Warning
                    },
                    value: format!("ord status failed: {error}"),
                    next_step: "verify ord (or SUP_ORD_BIN) is executable and run `ord status --no-snapshot`"
                        .into(),
                },
            ),
        };

        OrdinalityHealth {
            colocated,
            colocated_dir,
            binary_source,
            binary_path,
            schema,
            findings: vec![colocation_finding, binary_finding, schema_finding],
        }
    }

    fn resolve_binary_info(&self) -> (Option<String>, Option<String>, bool) {
        match &self.program {
            Err(_) => {
                let source = match self.source {
                    BinarySource::EnvVar(name) => Some(name.to_owned()),
                    BinarySource::Custom => Some("custom".to_owned()),
                    BinarySource::Path => Some("PATH".to_owned()),
                };
                (source, None, false)
            }
            Ok(Some(program)) => {
                let source = match self.source {
                    BinarySource::EnvVar(name) => Some(name.to_owned()),
                    BinarySource::Custom => Some("custom".to_owned()),
                    BinarySource::Path => Some("PATH".to_owned()),
                };
                let display = program.to_string_lossy().into_owned();
                if program.is_empty() {
                    return (source, Some(display), false);
                }
                let path = Path::new(program);
                let found = if path.components().count() > 1 || path.is_absolute() {
                    path.is_file()
                } else {
                    program.to_str().and_then(host_program).is_some()
                };
                (source, Some(display), found)
            }
            Ok(None) => match host_program("ord") {
                Some(path) => (
                    Some("PATH".to_owned()),
                    Some(path.display().to_string()),
                    true,
                ),
                None => (None, None, false),
            },
        }
    }

    fn run(&self, repo: &Path, expected: &str, args: &[&str]) -> Result<Value, VcsError> {
        let program = self
            .program
            .as_ref()
            .map_err(|&kind| {
                VcsError::Io(io::Error::new(
                    kind,
                    "cannot resolve ord relative to the caller's working directory",
                ))
            })?
            .clone()
            .or_else(|| host_program("ord").map(|path| path.into_os_string()))
            .ok_or_else(|| {
                VcsError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    "ord was not found on PATH",
                ))
            })?;
        let mut command = Command::new(program);
        command
            .current_dir(repo)
            .args(&self.prefix_args)
            .args(args)
            .arg("--json")
            .env_remove("GH_TOKEN")
            .env_remove("GITHUB_TOKEN")
            .env_remove("GIT_ASKPASS")
            .env_remove("SSH_ASKPASS");
        let out = match self.budget {
            Some((started, timeout)) => timed_output(
                &mut command,
                started,
                timeout,
                "Ordinality rehearsal time limit reached",
            ),
            None => command.output(),
        }
        .map_err(VcsError::Io)?;
        let bytes = if out.stdout.is_empty() {
            &out.stderr
        } else {
            &out.stdout
        };
        let envelope: Value = serde_json::from_slice(bytes)
            .map_err(|error| invalid(format!("{expected}: {error}")))?;
        check_schema(&envelope, CLI_SCHEMA)?;
        let command: String = field(&envelope, "command")?;
        if command != expected {
            return Err(invalid(format!(
                "expected command {expected:?}, got {command:?}"
            )));
        }
        match (
            field::<bool>(&envelope, "ok")?,
            envelope.get("data"),
            envelope.get("error"),
        ) {
            (true, Some(data @ Value::Object(_)), None | Some(Value::Null)) => {
                let rehearsal_exit =
                    expected == "rehearse pairs" && matches!(out.status.code(), Some(1 | 2));
                if !out.status.success() && !rehearsal_exit {
                    return Err(invalid(format!(
                        "{expected} reported success but exited with {}",
                        out.status
                    )));
                }
                Ok(data.clone())
            }
            (false, None | Some(Value::Null), Some(error @ Value::Object(_))) => {
                if out.status.success() {
                    return Err(invalid(format!(
                        "{expected} reported an error but exited successfully"
                    )));
                }
                Err(VcsError::CommandError {
                    command: format!("ord {command}"),
                    kind: field(error, "kind")?,
                    message: field(error, "message")?,
                    hint: optional(error, "hint")?,
                })
            }
            _ => Err(invalid(format!(
                "{expected}: expected either success data or an error object"
            ))),
        }
    }
}

pub(crate) fn timed_output(
    command: &mut Command,
    started: Instant,
    timeout: Duration,
    timeout_message: &'static str,
) -> io::Result<Output> {
    let remaining = || timeout.saturating_sub(started.elapsed());
    let timed_out = || io::Error::new(io::ErrorKind::TimedOut, timeout_message);
    if remaining().is_zero() {
        return Err(timed_out());
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    fn drain(mut pipe: impl Read + Send + 'static) -> mpsc::Receiver<io::Result<Vec<u8>>> {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = pipe.read_to_end(&mut bytes).map(|_| bytes);
            let _ = tx.send(result);
        });
        rx
    }
    let stdout = drain(child.stdout.take().expect("piped stdout"));
    let stderr = drain(child.stderr.take().expect("piped stderr"));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if !remaining().is_zero() => {
                thread::park_timeout(remaining().min(Duration::from_millis(10)));
            }
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(result.err().unwrap_or_else(timed_out));
            }
        }
    };
    let receive = |rx: mpsc::Receiver<io::Result<Vec<u8>>>| {
        rx.recv_timeout(remaining()).map_err(|error| match error {
            mpsc::RecvTimeoutError::Timeout => timed_out(),
            mpsc::RecvTimeoutError::Disconnected => {
                io::Error::other("command output reader stopped")
            }
        })?
    };
    Ok(Output {
        status,
        stdout: receive(stdout)?,
        stderr: receive(stderr)?,
    })
}

impl VcsAdapter for OrdinalityAdapter {
    fn kind(&self) -> VcsKind {
        VcsKind::ColocatedOrdinality
    }

    fn list_revisions(&self, repo: &Path) -> Result<Vec<RevisionRecord>, VcsError> {
        let data = self.run(repo, "log", &["log", "--all"])?;
        array(&data, "revisions")?
            .iter()
            .map(|row| {
                Ok(RevisionRecord {
                    change_id: Some(field(row, "change_id")?),
                    revision: field(row, "revision")?,
                    parents: field(row, "parents")?,
                    agent_run_id: optional(row, "agent_run")?,
                    published_remotes: field(row, "remotes")?,
                    description: field(row, "description")?,
                    ..RevisionRecord::default()
                })
            })
            .collect()
    }

    fn change_history(&self, repo: &Path, rev: &str) -> Result<Vec<RevisionRecord>, VcsError> {
        let data = self.run(repo, "evolog", &["evolog", "-r", rev])?;
        array(&data, "entries")?
            .iter()
            .map(|row| {
                Ok(RevisionRecord {
                    change_id: Some(field(row, "change_id")?),
                    revision: field(row, "revision")?,
                    predecessors: field(row, "predecessors")?,
                    description: field(row, "description")?,
                    ..RevisionRecord::default()
                })
            })
            .collect()
    }

    fn rehearse_pairs(
        &self,
        repo: &Path,
        trunk: &str,
        heads: &[String],
    ) -> Result<Option<Vec<PairVerdict>>, VcsError> {
        Ok(Some(self.rehearse_all(repo, trunk, heads)?.pairs))
    }

    fn agent_runs(&self, repo: &Path) -> Result<Vec<AgentRunLink>, VcsError> {
        let data = self.run(repo, "agent list", &["agent", "list"])?;
        array(&data, "runs")?
            .iter()
            .map(|run| {
                let id: String = field(run, "run_id")?;
                let detail = self.run(repo, "agent show", &["agent", "show", &id])?;
                let run_id = field(&detail, "run_id")?;
                if id != run_id {
                    return Err(invalid("agent show returned a different run_id"));
                }
                let mut seen = BTreeSet::new();
                let mut revisions = Vec::new();
                for row in array(&detail, "timeline")? {
                    if let Some(revision) = optional::<String>(row, "revision")?
                        && seen.insert(revision.clone())
                    {
                        revisions.push(revision);
                    }
                }
                Ok(AgentRunLink {
                    run_id,
                    status: field(&detail, "status")?,
                    workload: optional(&detail, "workload")?,
                    started_at: field(&detail, "started_at")?,
                    ended_at: optional(&detail, "ended_at")?,
                    undone: field(&detail, "undone")?,
                    changed_paths: field(&detail, "changed_paths")?,
                    revisions,
                })
            })
            .collect()
    }

    fn explain_undo(
        &self,
        repo: &Path,
        run_id: Option<&str>,
        revisions: &[RevisionRecord],
    ) -> Result<Option<UndoExplanation>, VcsError> {
        let mut args = vec!["undo"];
        if let Some(id) = run_id {
            args.extend(["--run", id]);
        }
        args.push("--dry-run");
        let data = self.run(repo, "undo", &args)?;
        check_schema(&data, UNDO_SCHEMA)?;
        if !field::<bool>(&data, "dry_run")? {
            return Err(invalid("undo did not report a dry run"));
        }
        let actions_field = if data.get("plans").is_some() {
            "plans"
        } else {
            "working_copy_changes"
        };
        let actions = array(&data, actions_field)?
            .iter()
            .map(|plan| {
                Ok(UndoLocalAction {
                    path: field(plan, "path")?,
                    action: field(plan, "action")?,
                })
            })
            .collect::<Result<_, VcsError>>()?;
        let resolved_run: Option<String> = optional(&data, "run_id")?;
        Ok(Some(explain_undo(
            resolved_run.as_deref().or(run_id),
            true,
            actions,
            revisions,
        )))
    }
}

fn find_colocated_ord_dir(repo: &Path) -> Option<PathBuf> {
    let start = repo.canonicalize().unwrap_or_else(|_| repo.to_path_buf());
    start
        .ancestors()
        .find(|dir| dir.join(".ord").is_dir())
        .map(Path::to_path_buf)
}

fn parse_rehearsal(
    data: &Value,
    trunk: &str,
    heads: &[String],
) -> Result<OrdRehearsalVerdicts, VcsError> {
    check_schema(data, REHEARSAL_SCHEMA)?;
    if string(data, "stage")? != "pairs" {
        return Err(invalid("expected rehearsal stage pairs"));
    }
    let explicit: BTreeSet<_> = heads.iter().map(String::as_str).collect();
    let mut candidates = BTreeMap::new();
    let mut candidate_reasons: BTreeMap<&str, Option<String>> = BTreeMap::new();
    let mut trunk_outcomes: BTreeMap<&str, RehearsalOutcome> = BTreeMap::new();
    for candidate in array(data, "candidates")? {
        let index = field::<usize>(candidate, "index")?;
        let name = string(candidate, "name")?;
        let selected = string(candidate, "source")? == "explicit" && explicit.contains(name);
        if candidates.insert(index, selected.then_some(name)).is_some() {
            return Err(invalid("duplicate rehearsal candidate index"));
        }
        if selected {
            let reason = optional::<String>(candidate, "reason")?;
            let state = string(candidate, "state")?;
            let outcome = match state {
                "rehearsed" => RehearsalOutcome::Clean,
                "conflicts-with-base" => RehearsalOutcome::Conflict {
                    paths: array(candidate, "conflicts")?
                        .iter()
                        .map(|row| field(row, "path"))
                        .collect::<Result<_, _>>()?,
                },
                "unavailable" => RehearsalOutcome::Error {
                    message: reason
                        .clone()
                        .unwrap_or_else(|| "candidate unavailable".to_owned()),
                },
                other => return Err(invalid(format!("unknown candidate state {other:?}"))),
            };
            let pair_reason = reason.or_else(|| {
                (state == "conflicts-with-base").then(|| "conflicts with base".to_owned())
            });
            candidate_reasons.insert(name, pair_reason);
            trunk_outcomes.insert(name, outcome);
        }
    }
    let mut outcomes = BTreeMap::new();
    for pair in array(data, "pairs")? {
        let candidate = |key| {
            candidates
                .get(&field::<usize>(pair, key)?)
                .copied()
                .ok_or_else(|| invalid("unknown rehearsal candidate index"))
        };
        let (Some(a), Some(b)) = (candidate("a")?, candidate("b")?) else {
            continue;
        };
        let outcome = match string(pair, "class")? {
            "clean-disjoint" | "clean-overlap" => RehearsalOutcome::Clean,
            "conflict" => RehearsalOutcome::Conflict {
                paths: array(pair, "conflicts")?
                    .iter()
                    .map(|row| field(row, "path"))
                    .collect::<Result<_, _>>()?,
            },
            "error" => RehearsalOutcome::Error {
                message: field(pair, "error")?,
            },
            class => return Err(invalid(format!("unknown rehearsal class {class:?}"))),
        };
        if a == b || outcomes.insert(pair_key(a, b), outcome).is_some() {
            return Err(invalid("duplicate or self-paired rehearsal verdict"));
        }
    }
    let incomplete_reason = optional::<String>(data, "incomplete_reason")?;
    let mut trunk_verdicts = Vec::with_capacity(explicit.len());
    for &head in &explicit {
        let outcome = trunk_outcomes.remove(head).unwrap_or_else(|| {
            let reason = incomplete_reason
                .as_deref()
                .unwrap_or("no verdict returned");
            RehearsalOutcome::Error {
                message: format!("Ordinality trunk not rehearsed: {reason}"),
            }
        });
        trunk_verdicts.push(PairVerdict {
            left: trunk.into(),
            right: head.into(),
            outcome,
        });
    }
    let mut verdicts = Vec::new();
    for (i, &left) in explicit.iter().enumerate() {
        for &right in explicit.iter().skip(i + 1) {
            let outcome = outcomes.remove(&pair_key(left, right)).unwrap_or_else(|| {
                let reason = candidate_reasons
                    .get(left)
                    .and_then(Option::as_deref)
                    .or_else(|| candidate_reasons.get(right).and_then(Option::as_deref))
                    .or(incomplete_reason.as_deref())
                    .unwrap_or("no verdict returned");
                RehearsalOutcome::Error {
                    message: format!("Ordinality pair not rehearsed: {reason}"),
                }
            });
            verdicts.push(PairVerdict {
                left: left.into(),
                right: right.into(),
                outcome,
            });
        }
    }
    Ok(OrdRehearsalVerdicts {
        trunk: trunk_verdicts,
        pairs: verdicts,
    })
}

fn pair_key<'a>(a: &'a str, b: &'a str) -> (&'a str, &'a str) {
    if a <= b { (a, b) } else { (b, a) }
}

fn invalid(message: impl Into<String>) -> VcsError {
    VcsError::InvalidJson(message.into())
}

fn array<'a>(data: &'a Value, key: &str) -> Result<&'a [Value], VcsError> {
    data.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| invalid(format!("expected array {key:?}")))
}

fn string<'a>(data: &'a Value, key: &str) -> Result<&'a str, VcsError> {
    data.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(format!("expected string {key:?}")))
}

fn field<T: DeserializeOwned>(data: &Value, key: &str) -> Result<T, VcsError> {
    let value = data
        .get(key)
        .ok_or_else(|| invalid(format!("missing {key:?}")))?;
    T::deserialize(value).map_err(|error| invalid(format!("{key}: {error}")))
}

fn optional<T: DeserializeOwned>(data: &Value, key: &str) -> Result<Option<T>, VcsError> {
    if data.get(key).is_some_and(|value| !value.is_null()) {
        field(data, key).map(Some)
    } else {
        Ok(None)
    }
}

fn check_schema(data: &Value, expected: &'static str) -> Result<(), VcsError> {
    let actual = string(data, "schema")?;
    if actual == expected {
        Ok(())
    } else {
        Err(VcsError::UnsupportedSchema {
            expected,
            actual: actual.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_path_is_relative_to_the_caller_not_the_repository() {
        let caller = std::env::current_dir().unwrap();
        let relative = Path::new(".").join("tools").join("ord");
        let adapter = OrdinalityAdapter::with_command(&relative, [] as [&str; 0]);
        let executable = adapter.program.unwrap().unwrap();
        assert_eq!(Path::new(&executable), caller.join("tools").join("ord"));
        assert_eq!(
            caller.join("different-repo").join(executable),
            caller.join("tools").join("ord")
        );
        let bare = OrdinalityAdapter::with_command("ord", [] as [&str; 0]);
        assert_eq!(bare.program.unwrap().unwrap(), "ord");
    }
}
