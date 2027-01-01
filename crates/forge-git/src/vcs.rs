use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fmt, io};

use forge_core::vcs::{
    AgentRunLink, GitBackendLoss, PairVerdict, RehearsalDisagreement, RehearsalOutcome,
    RevisionRecord, UndoExplanation, UnsupportedOperation, VcsKind, compare_rehearsal_outcomes,
    describe_git_backend_losses, track_changes,
};

use crate::jujutsu::JujutsuAdapter;
use crate::ordinality::OrdinalityAdapter;
use crate::{
    Comparison, GitError, Rehearsal, RehearsalError, local_heads, resolve_commits, run_git,
    safe_git_command,
};

#[derive(Debug)]
pub enum VcsError {
    UnsupportedSchema {
        expected: &'static str,
        actual: String,
    },
    CommandError {
        command: String,
        kind: String,
        message: String,
        hint: Option<String>,
    },
    InvalidJson(String),
    Rehearsal(RehearsalError),
    Git(GitError),
    Io(io::Error),
}

impl fmt::Display for VcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchema { expected, actual } => {
                write!(
                    f,
                    "unsupported Ordinality schema {actual:?}; expected {expected}"
                )
            }
            Self::CommandError {
                command,
                kind,
                message,
                hint,
            } => {
                write!(f, "{command} failed ({kind}): {message}")?;
                if let Some(hint) = hint {
                    write!(f, "; hint: {hint}")?;
                }
                Ok(())
            }
            Self::InvalidJson(message) => write!(f, "invalid Ordinality JSON: {message}"),
            Self::Git(error) => error.fmt(f),
            Self::Rehearsal(error) => error.fmt(f),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for VcsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Git(error) => Some(error),
            Self::Rehearsal(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

pub trait VcsAdapter {
    fn kind(&self) -> VcsKind;
    fn list_revisions(&self, repo: &Path) -> Result<Vec<RevisionRecord>, VcsError>;
    fn change_history(&self, repo: &Path, rev: &str) -> Result<Vec<RevisionRecord>, VcsError>;
    fn rehearse_pairs(
        &self,
        repo: &Path,
        trunk: &str,
        heads: &[String],
    ) -> Result<Option<Vec<PairVerdict>>, VcsError>;
    fn agent_runs(&self, repo: &Path) -> Result<Vec<AgentRunLink>, VcsError>;
    fn explain_undo(
        &self,
        repo: &Path,
        run_id: Option<&str>,
        revisions: &[RevisionRecord],
    ) -> Result<Option<UndoExplanation>, VcsError>;
}

pub fn pair_verdict(row: &Comparison) -> PairVerdict {
    PairVerdict {
        left: row.left_commit.clone(),
        right: row.right_commit.clone(),
        outcome: if row.result.clean {
            RehearsalOutcome::Clean
        } else {
            RehearsalOutcome::Conflict {
                paths: row.result.conflict_paths.clone(),
            }
        },
    }
}

pub struct GitVcsAdapter;

impl VcsAdapter for GitVcsAdapter {
    fn kind(&self) -> VcsKind {
        VcsKind::Git
    }

    fn list_revisions(&self, repo: &Path) -> Result<Vec<RevisionRecord>, VcsError> {
        git_log(repo, &["--all"])
    }

    fn change_history(&self, repo: &Path, rev: &str) -> Result<Vec<RevisionRecord>, VcsError> {
        let oid = resolve_commits(repo, &[rev]).map_err(VcsError::Git)?;
        git_log(repo, &["-1", &oid[0]])
    }

    fn rehearse_pairs(
        &self,
        _: &Path,
        _: &str,
        _: &[String],
    ) -> Result<Option<Vec<PairVerdict>>, VcsError> {
        Ok(None)
    }

    fn agent_runs(&self, _: &Path) -> Result<Vec<AgentRunLink>, VcsError> {
        Ok(Vec::new())
    }

    fn explain_undo(
        &self,
        _: &Path,
        _: Option<&str>,
        _: &[RevisionRecord],
    ) -> Result<Option<UndoExplanation>, VcsError> {
        Ok(None)
    }
}

fn git_log(repo: &Path, scope: &[&str]) -> Result<Vec<RevisionRecord>, VcsError> {
    let mut args = vec!["log", "-z", "--format=%H%x00%P%x00%s"];
    args.extend_from_slice(scope);
    args.push("--");
    let out = run_git(Some(repo), &args, None, false).map_err(VcsError::Git)?;
    if !out.status.success() {
        return Err(VcsError::Git(GitError::CommandFailed {
            args: args.into_iter().map(String::from).collect(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }));
    }
    if out.stdout.is_empty() {
        return Ok(Vec::new());
    }
    let mut records = Vec::new();
    for row in out
        .stdout
        .strip_suffix(&[0])
        .unwrap_or(&out.stdout)
        .split(|&b| b == 0)
        .collect::<Vec<_>>()
        .chunks(3)
    {
        let [revision, parents, description] = row else {
            return Err(VcsError::Git(GitError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete git log record",
            ))));
        };
        records.push(RevisionRecord {
            revision: String::from_utf8_lossy(revision).into_owned(),
            parents: String::from_utf8_lossy(parents)
                .split_whitespace()
                .map(String::from)
                .collect(),
            description: String::from_utf8_lossy(description).into_owned(),
            ..RevisionRecord::default()
        });
    }
    Ok(records)
}

pub fn detect_adapter(
    repo: &Path,
    ord: &OrdinalityAdapter,
) -> Result<Box<dyn VcsAdapter>, VcsError> {
    if ord.probe(repo)? {
        Ok(Box::new(ord.clone()))
    } else {
        Ok(Box::new(GitVcsAdapter))
    }
}

pub fn detect_adapter_with_jj(
    repo: &Path,
    ord: &OrdinalityAdapter,
    jj: &JujutsuAdapter,
) -> Result<Box<dyn VcsAdapter>, VcsError> {
    if ord.probe(repo)? {
        Ok(Box::new(ord.clone()))
    } else if jj.probe(repo)? {
        Ok(Box::new(jj.clone()))
    } else {
        Ok(Box::new(GitVcsAdapter))
    }
}

#[derive(Debug, Clone)]
pub struct JujutsuGitBackend {
    pub directory: PathBuf,
    pub losses: Vec<GitBackendLoss>,
    pub unsupported: Vec<UnsupportedOperation>,
}

impl JujutsuGitBackend {
    pub fn discover(repo: &Path, jj: &JujutsuAdapter) -> Result<Option<Self>, VcsError> {
        let Some(workspace) = jj.workspace_root(repo)? else {
            return Ok(None);
        };
        if let Some(git) = git_worktree_root(repo).map_err(VcsError::Io)? {
            let workspace = workspace.canonicalize().map_err(VcsError::Io)?;
            if git != workspace && git.starts_with(workspace) {
                return Ok(None);
            }
        }
        let directory = jj.git_backend_dir(repo)?;
        let standalone = directory.ends_with(".jj/repo/store/git");
        let changes = track_changes(&jj.list_revisions(repo)?);
        Ok(Some(Self {
            directory,
            losses: describe_git_backend_losses(&changes, standalone),
            unsupported: jj.unsupported_operations(),
        }))
    }
}

pub fn git_worktree_root(repo: &Path) -> io::Result<Option<PathBuf>> {
    let out =
        safe_git_command(Some(repo), &["rev-parse", "--show-toplevel"], None, false).output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let path = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
    #[cfg(unix)]
    let path = {
        use std::os::unix::ffi::OsStrExt;
        Path::new(std::ffi::OsStr::from_bytes(path))
    };
    #[cfg(not(unix))]
    let path = Path::new(
        std::str::from_utf8(path.strip_suffix(b"\r").unwrap_or(path)).map_err(io::Error::other)?,
    );
    path.canonicalize().map(Some)
}

pub fn jujutsu_default_trunk(
    git: &Path,
    workspace: &Path,
    jj: &JujutsuAdapter,
) -> Result<Option<String>, VcsError> {
    let branches = local_heads(git, None).map_err(VcsError::Git)?;
    if branches.iter().any(|(name, _)| name == "refs/heads/main") {
        Ok(Some("refs/heads/main".to_owned()))
    } else {
        jj.trunk_commit(workspace)
    }
}

#[derive(Debug, Clone)]
pub struct OrdRehearsal {
    pub pairs: Vec<PairVerdict>,
    pub disagreements: Vec<RehearsalDisagreement>,
    pub complete: bool,
    pub incomplete_reason: Option<&'static str>,
}

impl OrdRehearsal {
    pub fn timed_out() -> Self {
        Self {
            pairs: Vec::new(),
            disagreements: Vec::new(),
            complete: false,
            incomplete_reason: Some("Ordinality rehearsal time limit reached"),
        }
    }
}

pub fn ord_rehearsal(
    repo: &Path,
    trunk: &str,
    heads: &[String],
    report: &Rehearsal,
    ord: OrdinalityAdapter,
    remaining: Duration,
) -> Result<Option<OrdRehearsal>, VcsError> {
    if heads.is_empty() || report.coverage.hit_time_limit {
        return Ok(None);
    }
    if remaining.is_zero() {
        return Ok(Some(OrdRehearsal::timed_out()));
    }
    let ord = ord.with_timeout(remaining);
    match compare_ordinality_rehearsal(repo, trunk, &report.pairs, &ord) {
        Err(VcsError::Io(error)) if error.kind() == io::ErrorKind::TimedOut => {
            Ok(Some(OrdRehearsal::timed_out()))
        }
        result => result,
    }
}

pub fn compare_ordinality_rehearsal(
    repo: &Path,
    trunk: &str,
    pairs: &[Comparison],
    ord: &OrdinalityAdapter,
) -> Result<Option<OrdRehearsal>, VcsError> {
    let adapter = detect_adapter(repo, ord)?;
    let mut seen = HashSet::new();
    let heads = pairs
        .iter()
        .flat_map(|pair| [&pair.left_commit, &pair.right_commit])
        .filter(|&head| seen.insert(head))
        .cloned()
        .collect::<Vec<_>>();
    let Some(mut ord_pairs) = adapter.rehearse_pairs(repo, trunk, &heads)? else {
        return Ok(None);
    };
    let git = pairs.iter().map(pair_verdict).collect::<Vec<_>>();
    let disagreements = compare_rehearsal_outcomes(&git, "ord", &ord_pairs);
    let git_pairs: HashSet<_> = git.iter().map(PairVerdict::unordered_key).collect();
    ord_pairs.retain(|pair| git_pairs.contains(&pair.unordered_key()));
    let complete = ord_pairs
        .iter()
        .all(|pair| !matches!(pair.outcome, RehearsalOutcome::Error { .. }));
    Ok(Some(OrdRehearsal {
        pairs: ord_pairs,
        disagreements,
        complete,
        incomplete_reason: None,
    }))
}
