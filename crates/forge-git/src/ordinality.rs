use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::path::Path;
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
use crate::{GitError, scrub_git_config_env};

const CLI_SCHEMA: &str = "ordinality.cli.v1";
const REHEARSAL_SCHEMA: &str = "pqvcs/rehearsal/v1";
const UNDO_SCHEMA: &str = "pqvcs/undo/v1";

#[derive(Clone)]
pub struct OrdinalityAdapter {
    program: Result<Option<OsString>, io::ErrorKind>,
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
            prefix_args: Vec::new(),
            budget: None,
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
            .arg("--json")
            .args(args)
            .env_remove("GH_TOKEN")
            .env_remove("GITHUB_TOKEN")
            .env_remove("GIT_ASKPASS")
            .env_remove("SSH_ASKPASS");
        scrub_git_config_env(&mut command);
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
        validate_ord_arg("revision", rev)?;
        let rev_arg = format!("--revision={rev}");
        let data = self.run(repo, "evolog", &["evolog", &rev_arg])?;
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
        if heads.len() < 2 {
            return Ok(Some(Vec::new()));
        }
        validate_ord_arg("trunk", trunk)?;
        for head in heads {
            validate_ord_arg("candidate", head)?;
        }
        let limit = heads.len().clamp(256, 1024).to_string();
        let base_arg = format!("--base={trunk}");
        let candidate_args: Vec<String> = heads
            .iter()
            .map(|head| format!("--candidate={head}"))
            .collect();
        let mut args: Vec<&str> = Vec::with_capacity(5 + candidate_args.len());
        args.extend(["rehearse", "pairs", &base_arg, "--limit", &limit]);
        args.extend(candidate_args.iter().map(String::as_str));
        let data = self.run(repo, "rehearse pairs", &args)?;
        Ok(Some(parse_pairs(&data, heads)?))
    }

    fn agent_runs(&self, repo: &Path) -> Result<Vec<AgentRunLink>, VcsError> {
        let data = self.run(repo, "agent list", &["agent", "list"])?;
        array(&data, "runs")?
            .iter()
            .map(|run| {
                let id: String = field(run, "run_id")?;
                if !is_valid_run_id(&id) {
                    return Err(invalid(format!("invalid run_id {id:?}")));
                }
                let detail = self.run(repo, "agent show", &["agent", "show", "--", &id])?;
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
        let run_arg = match run_id {
            Some(id) => {
                validate_ord_run_id(id)?;
                Some(format!("--run={id}"))
            }
            None => None,
        };
        let mut args = vec!["undo"];
        if let Some(arg) = run_arg.as_deref() {
            args.push(arg);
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

fn parse_pairs(data: &Value, heads: &[String]) -> Result<Vec<PairVerdict>, VcsError> {
    check_schema(data, REHEARSAL_SCHEMA)?;
    if string(data, "stage")? != "pairs" {
        return Err(invalid("expected rehearsal stage pairs"));
    }
    let explicit: BTreeSet<_> = heads.iter().map(String::as_str).collect();
    let mut candidates = BTreeMap::new();
    let mut candidate_reasons = BTreeMap::new();
    for candidate in array(data, "candidates")? {
        let index = field::<usize>(candidate, "index")?;
        let name = string(candidate, "name")?;
        let selected = string(candidate, "source")? == "explicit" && explicit.contains(name);
        if candidates.insert(index, selected.then_some(name)).is_some() {
            return Err(invalid("duplicate rehearsal candidate index"));
        }
        if selected {
            candidate_reasons.insert(name, optional::<String>(candidate, "reason")?);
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
    Ok(verdicts)
}

fn pair_key<'a>(a: &'a str, b: &'a str) -> (&'a str, &'a str) {
    if a <= b { (a, b) } else { (b, a) }
}

fn invalid(message: impl Into<String>) -> VcsError {
    VcsError::InvalidJson(message.into())
}

fn validate_ord_arg(field: &str, value: &str) -> Result<(), VcsError> {
    if value.is_empty() || value.starts_with('-') || value.chars().any(char::is_control) {
        return Err(VcsError::Git(GitError::InvalidArg(format!(
            "{field} must not be empty, start with '-', or contain control characters"
        ))));
    }
    Ok(())
}

fn is_valid_run_id(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains("..")
        && !value
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
}

fn validate_ord_run_id(value: &str) -> Result<(), VcsError> {
    if !is_valid_run_id(value) {
        return Err(VcsError::Git(GitError::InvalidArg(
            "run_id must not be empty, start with '-', or contain whitespace, path separators, or control characters"
                .to_owned(),
        )));
    }
    Ok(())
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
