use std::io::Write;
use std::path::Path;
use std::process::{Output, Stdio};

use forge_core::batch_rehearsal::CandidateStatus;
use forge_core::refresh::{RefreshAvoided, RefreshContext, refresh_eligibility};

use crate::derived::{DerivedMergeError, DerivedToolPolicy};
use crate::{
    GitError, ManagedMirror, QueuedHead, TrunkCheckCommand, resolve_commits, safe_git_command,
};

#[derive(Debug)]
pub enum RefreshPreparation {
    Avoided(RefreshAvoided),
    Agent(RefreshPacket),
    RehearsalDidNotPass,
    Ready(RehearsedRefresh),
}

#[derive(Debug)]
pub struct RefreshPacket {
    pub trunk: String,
    pub head: String,
    pub do_not_push: bool,
    pub untrusted_conflict_paths: Vec<String>,
    pub paths_truncated: bool,
}

impl RefreshPacket {
    fn new(trunk: String, head: String, paths: &[String]) -> Self {
        const MAX_PATHS: usize = 32;
        const MAX_PATH_CHARS: usize = 256;
        let untrusted_conflict_paths: Vec<String> = paths
            .iter()
            .take(MAX_PATHS)
            .map(|path| path.chars().take(MAX_PATH_CHARS).collect())
            .collect();
        let paths_truncated = paths.len() > MAX_PATHS
            || paths
                .iter()
                .zip(&untrusted_conflict_paths)
                .any(|(full, bounded)| full != bounded);
        Self {
            trunk,
            head,
            do_not_push: true,
            untrusted_conflict_paths,
            paths_truncated,
        }
    }
}

#[derive(Debug)]
pub struct RehearsedRefresh {
    head: String,
    trunk: String,
    candidate: String,
    mirror: std::path::PathBuf,
}

impl RehearsedRefresh {
    pub fn head(&self) -> &str {
        &self.head
    }
    pub fn trunk(&self) -> &str {
        &self.trunk
    }
    pub fn candidate(&self) -> &str {
        &self.candidate
    }
    pub fn mirror(&self) -> &Path {
        &self.mirror
    }
}

impl ManagedMirror {
    /// Prepare a validated merge commit without moving any local or remote ref.
    pub fn prepare_refresh(
        &self,
        trunk: &str,
        head: &str,
        context: RefreshContext,
        checks: &[TrunkCheckCommand],
    ) -> Result<RefreshPreparation, DerivedMergeError> {
        if let Err(reason @ (RefreshAvoided::NotNearLanding | RefreshAvoided::IncidentOpen)) =
            refresh_eligibility(context, None)
        {
            return Ok(RefreshPreparation::Avoided(reason));
        }
        let ids = resolve_commits(self.mirror_dir(), &[trunk, head])?;
        let [trunk, head] = <[String; 2]>::try_from(ids).expect("two resolved commits");
        let trial = self.trial_merge(&trunk, &head)?;
        let conflict = if trial.clean {
            Some(false)
        } else if trial.conflict_paths.is_empty() {
            None
        } else {
            Some(true)
        };
        if let Err(reason) = refresh_eligibility(context, conflict) {
            return Ok(RefreshPreparation::Avoided(reason));
        }

        let sandbox = checks.iter().find_map(|check| check.sandbox.clone());
        let policy = if checks.iter().any(|check| check.spec.requires_sandbox) {
            DerivedToolPolicy::SandboxRequired(sandbox)
        } else {
            DerivedToolPolicy::AllowHostFallback(sandbox)
        };

        let patch = match self.resolve_derived_candidate(&trunk, &[&head], true, &policy) {
            Ok(Some(patch)) => patch,
            Ok(None) => return Ok(RefreshPreparation::RehearsalDidNotPass),
            Err(
                DerivedMergeError::UnconfiguredConflict { .. }
                | DerivedMergeError::UnsupportedConflict { .. },
            ) => {
                return Ok(RefreshPreparation::Agent(RefreshPacket::new(
                    trunk,
                    head,
                    &trial.conflict_paths,
                )));
            }
            Err(err) => return Err(err),
        };

        let worktree = self.create_worktree(&trunk)?;
        let path = worktree.path();
        if !patch.patch.is_empty() {
            let args = ["apply", "--cached", "--binary", "-"];
            let mut child = safe_git_command(Some(path), &args, None, false)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let mut input = child.stdin.take().expect("piped stdin");
            let result = input.write_all(&patch.patch);
            drop(input);
            git_stdout(&args, child.wait_with_output()?)?;
            result?;
        }
        let tree = git_text(path, &["write-tree"])?;
        let candidate = git_text(
            path,
            &[
                "-c",
                "user.name=Supremal",
                "-c",
                "user.email=supremal@localhost",
                "-c",
                "commit.gpgSign=false",
                "commit-tree",
                &tree,
                "-p",
                &head,
                "-p",
                &trunk,
                "-m",
                "Refresh branch to resolve rehearsal conflict",
            ],
        )?;
        let queue = [QueuedHead {
            change_id: 0,
            revision: candidate.clone(),
        }];
        let report = self.rehearse_next_batch(&trunk, &queue, checks)?;
        if !report.complete
            || !report
                .steps
                .first()
                .is_some_and(|step| step.status == CandidateStatus::CleanTextMergeAndChecksPassed)
        {
            return Ok(RefreshPreparation::RehearsalDidNotPass);
        }
        Ok(RefreshPreparation::Ready(RehearsedRefresh {
            head,
            trunk,
            candidate,
            mirror: self.mirror_dir().to_owned(),
        }))
    }
}

fn git_text(path: &Path, args: &[&str]) -> Result<String, GitError> {
    git_stdout(
        args,
        safe_git_command(Some(path), args, None, false).output()?,
    )
}

fn git_stdout(args: &[&str], output: Output) -> Result<String, GitError> {
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    } else {
        Err(GitError::CommandFailed {
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}
