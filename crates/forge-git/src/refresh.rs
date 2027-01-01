use std::io::Write;
use std::path::Path;
use std::process::{Output, Stdio};

use forge_core::batch_rehearsal::CandidateStatus;
use forge_core::refresh::{RefreshAvoided, RefreshContext, refresh_eligibility};

use crate::derived::DerivedMergeError;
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

pub const REFRESH_REF_PREFIX: &str = "refs/supremal/refresh/";

pub fn refresh_anchor_ref(candidate: &str) -> String {
    format!("{REFRESH_REF_PREFIX}{candidate}")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RehearsedRefresh {
    head: String,
    trunk: String,
    candidate: String,
    mirror: std::path::PathBuf,
    anchor_ref: String,
}

impl RehearsedRefresh {
    pub fn from_persisted(
        head: impl Into<String>,
        trunk: impl Into<String>,
        candidate: impl Into<String>,
        mirror: impl Into<std::path::PathBuf>,
        anchor_ref: impl Into<String>,
    ) -> Result<Self, GitError> {
        let head = head.into();
        let trunk = trunk.into();
        let candidate = candidate.into();
        let mirror = mirror.into();
        let anchor_ref = anchor_ref.into();
        if !is_valid_oid(&head) || !is_valid_oid(&trunk) || !is_valid_oid(&candidate) {
            return Err(GitError::InvalidArg(
                "refresh metadata requires full hex commit OIDs".to_owned(),
            ));
        }
        if mirror.as_os_str().is_empty() {
            return Err(GitError::InvalidArg(
                "refresh metadata requires a mirror path".to_owned(),
            ));
        }
        let expected_anchor = refresh_anchor_ref(&candidate);
        if anchor_ref != expected_anchor {
            return Err(GitError::InvalidArg(format!(
                "refresh anchor ref {anchor_ref} does not match {expected_anchor}"
            )));
        }
        Ok(Self {
            head,
            trunk,
            candidate,
            mirror,
            anchor_ref,
        })
    }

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
    pub fn anchor_ref(&self) -> &str {
        &self.anchor_ref
    }
    pub fn remove_anchor(&self) -> Result<(), GitError> {
        remove_refresh_anchor(&self.mirror, &self.anchor_ref)
    }
}

pub fn remove_refresh_anchor(mirror: &Path, anchor_ref: &str) -> Result<(), GitError> {
    let Some(candidate) = anchor_ref.strip_prefix(REFRESH_REF_PREFIX) else {
        return Err(GitError::InvalidArg(format!(
            "invalid refresh anchor ref: {anchor_ref}"
        )));
    };
    if !is_valid_oid(candidate) {
        return Err(GitError::InvalidArg(format!(
            "invalid refresh anchor ref: {anchor_ref}"
        )));
    }
    if !mirror.exists() {
        return Ok(());
    }
    git_text(mirror, &["update-ref", "-d", anchor_ref])?;
    Ok(())
}

fn is_valid_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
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

        let patch = match self.resolve_derived_candidate(&trunk, &[&head], true) {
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
        let anchor_ref = refresh_anchor_ref(&candidate);
        git_text(self.mirror_dir(), &["update-ref", &anchor_ref, &candidate])?;
        Ok(RefreshPreparation::Ready(RehearsedRefresh {
            head,
            trunk,
            candidate,
            mirror: self.mirror_dir().to_owned(),
            anchor_ref,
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
