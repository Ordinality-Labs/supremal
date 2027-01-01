use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::atomic::Ordering;

use forge_core::batch_rehearsal::CandidateStatus;
use forge_core::refresh::{RefreshAvoided, RefreshContext, refresh_eligibility};

use crate::derived::DerivedMergeError;
use crate::{
    GitError, ManagedMirror, MirrorMaintenancePolicy, NEXT_TEMP_ID, QueuedHead, ScratchGuard,
    TrunkCheckCommand, resolve_commits, safe_git_command,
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

        let lease = self.open_disposable_lease()?;
        lease.lock_shared()?;
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let scratch_root = self
            .scratch_dir
            .join(format!("refresh-{}-{id}", std::process::id()));
        let scratch_objects = scratch_root.join("objects");
        fs::create_dir_all(&scratch_objects)?;
        let scratch_guard = ScratchGuard {
            path: scratch_root,
            _lease: Some(lease),
            lock_path: None,
            _mirror_lease: None,
        };

        let mirror_objects = self.mirror_dir.join("objects");
        let scratch_pair = (scratch_objects.as_path(), mirror_objects.as_path());

        let worktree = self.create_worktree(&trunk)?;
        let path = worktree.path();
        if !patch.patch.is_empty() {
            let args = ["apply", "--cached", "--binary", "-"];
            let mut child = safe_git_command(Some(path), &args, Some(scratch_pair), false)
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
        let tree = git_text_in(path, &["write-tree"], Some(scratch_pair))?;
        let candidate = git_text_in(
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
            Some(scratch_pair),
        )?;
        drop(worktree);

        let queue = [QueuedHead {
            change_id: 0,
            revision: candidate.clone(),
        }];
        let report =
            self.rehearse_next_batch_with_scratch(&trunk, &queue, checks, Some(&scratch_objects))?;
        if !report.complete
            || !report
                .steps
                .first()
                .is_some_and(|step| step.status == CandidateStatus::CleanTextMergeAndChecksPassed)
        {
            return Ok(RefreshPreparation::RehearsalDidNotPass);
        }

        promote_commit_to_mirror(
            self.mirror_dir(),
            &scratch_objects,
            &mirror_objects,
            &candidate,
            &[&head, &trunk],
        )?;
        drop(scratch_guard);
        let _ = self.maintain_if_needed(&MirrorMaintenancePolicy::default());

        Ok(RefreshPreparation::Ready(RehearsedRefresh {
            head,
            trunk,
            candidate,
            mirror: self.mirror_dir().to_owned(),
        }))
    }
}

fn promote_commit_to_mirror(
    mirror_dir: &Path,
    scratch_objects: &Path,
    mirror_objects: &Path,
    commit: &str,
    existing_parents: &[&str],
) -> Result<(), GitError> {
    let pack_args = ["pack-objects", "--revs", "--stdout", "-q"];
    let mut pack_child = safe_git_command(
        Some(mirror_dir),
        &pack_args,
        Some((scratch_objects, mirror_objects)),
        false,
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()?;

    {
        let mut stdin = pack_child.stdin.take().expect("piped stdin");
        writeln!(stdin, "{commit}")?;
        for parent in existing_parents {
            writeln!(stdin, "^{parent}")?;
        }
    }

    let pack_out = pack_child.wait_with_output()?;
    if !pack_out.status.success() {
        return Err(GitError::CommandFailed {
            args: pack_args.iter().map(|arg| (*arg).to_owned()).collect(),
            stderr: String::from_utf8_lossy(&pack_out.stderr).into_owned(),
        });
    }

    let unpack_args = ["unpack-objects", "-q"];
    let mut unpack_child = safe_git_command(Some(mirror_dir), &unpack_args, None, false)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    {
        let mut stdin = unpack_child.stdin.take().expect("piped stdin");
        stdin.write_all(&pack_out.stdout)?;
    }
    let unpack_out = unpack_child.wait_with_output()?;
    git_stdout(&unpack_args, unpack_out)?;
    Ok(())
}

fn git_text_in(
    path: &Path,
    args: &[&str],
    scratch_objects: Option<(&Path, &Path)>,
) -> Result<String, GitError> {
    git_stdout(
        args,
        safe_git_command(Some(path), args, scratch_objects, false).output()?,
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
