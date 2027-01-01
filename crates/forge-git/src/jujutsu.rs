use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use forge_core::vcs::{
    AgentRunLink, PairVerdict, RevisionRecord, UndoExplanation, UnsupportedOperation, VcsKind,
    unsupported_operations,
};

use crate::derived::host_program;
use crate::ordinality::timed_output;
use crate::vcs::{VcsAdapter, VcsError, pair_verdict};
use crate::{
    GitError, RehearsalLimits, null_device, rehearse, resolve_commits, scrub_git_config_env,
};

#[derive(Clone, Default)]
pub struct JujutsuAdapter {
    program: Option<Result<OsString, io::ErrorKind>>,
    prefix_args: Vec<OsString>,
    budget: Option<(Instant, Duration)>,
}

impl JujutsuAdapter {
    pub fn new() -> Self {
        Self::default()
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
            program: Some(program.map_err(|error| error.kind())),
            prefix_args: prefix_args
                .into_iter()
                .map(|arg| arg.as_ref().to_owned())
                .collect(),
            budget: None,
        }
    }

    /// Shares one time budget across all Jujutsu commands through this adapter.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.budget = Some((Instant::now(), timeout));
        self
    }

    pub fn probe(&self, repo: &Path) -> Result<bool, VcsError> {
        Ok(self.workspace_root(repo)?.is_some())
    }

    pub fn workspace_root(&self, repo: &Path) -> Result<Option<PathBuf>, VcsError> {
        match self.run(repo, &["root"]) {
            Ok(output) => parse_path(&output).map(Some),
            Err(VcsError::Io(error))
                if error.kind() == io::ErrorKind::NotFound && repo.is_dir() =>
            {
                Ok(None)
            }
            Err(VcsError::CommandError { kind, .. }) if kind == "no_repository" => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn git_backend_dir(&self, repo: &Path) -> Result<PathBuf, VcsError> {
        parse_path(&self.run(repo, &["git", "root"])?)
    }

    pub fn is_standalone(&self, repo: &Path) -> Result<bool, VcsError> {
        Ok(self.git_backend_dir(repo)?.ends_with(".jj/repo/store/git"))
    }

    pub fn trunk_commit(&self, repo: &Path) -> Result<Option<String>, VcsError> {
        let output = match self.run(
            repo,
            &["log", "--no-graph", "-r", "trunk()", "-T", "commit_id"],
        ) {
            Err(VcsError::CommandError { message, .. })
                if message.lines().any(|line| {
                    line.starts_with("Error: Revision `") && line.ends_with("` doesn't exist")
                }) =>
            {
                return Ok(None);
            }
            result => result?,
        };
        if output.is_empty() {
            return Ok(None);
        }
        if !matches!(output.len(), 40 | 64) || !output.iter().all(u8::is_ascii_hexdigit) {
            return Err(invalid_output());
        }
        Ok(output
            .iter()
            .any(|&byte| byte != b'0')
            .then(|| String::from_utf8(output).expect("validated ASCII commit ID")))
    }

    pub fn unsupported_operations(&self) -> Vec<UnsupportedOperation> {
        unsupported_operations(self.kind())
    }

    fn run(&self, repo: &Path, args: &[&str]) -> Result<Vec<u8>, VcsError> {
        let program = match &self.program {
            Some(Ok(program)) => program.clone(),
            Some(Err(kind)) => {
                return Err(VcsError::Io(io::Error::new(
                    *kind,
                    "cannot resolve jj executable",
                )));
            }
            None => host_program("jj")
                .map(PathBuf::into_os_string)
                .ok_or_else(|| {
                    VcsError::Io(io::Error::new(
                        io::ErrorKind::NotFound,
                        "jj was not found on PATH",
                    ))
                })?,
        };
        let mut command = Command::new(program);
        command
            .current_dir(repo)
            .args(&self.prefix_args)
            .args([
                "--ignore-working-copy",
                "--no-pager",
                "--color=never",
                "--at-operation=@",
                "--config=ui.log-word-wrap=false",
                "--config=ui.paginate=\"never\"",
                "--config=ui.pager=\"\"",
                "--config=ui.diff-formatter=\":summary\"",
                "--config=fsmonitor.backend=\"none\"",
                "--config=git.subprocess=false",
                "--config=git.executable-path=\"git\"",
                "--config=signing.behavior=\"drop\"",
            ])
            .args(args)
            .env("JJ_CONFIG", null_device())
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
                "Jujutsu command time limit reached",
            ),
            None => command.output(),
        }
        .map_err(VcsError::Io)?;
        if out.status.success() {
            return Ok(out.stdout);
        }
        let message = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let kind = if args == ["root"] && message.starts_with("Error: There is no jj repo in ") {
            "no_repository".into()
        } else {
            out.status.to_string()
        };
        let subcommand = if args.starts_with(&["git", "root"]) {
            "git root"
        } else {
            args[0]
        };
        Err(VcsError::CommandError {
            command: format!("jj {subcommand}"),
            kind,
            message,
            hint: None,
        })
    }
}

impl VcsAdapter for JujutsuAdapter {
    fn kind(&self) -> VcsKind {
        VcsKind::Jujutsu
    }

    fn list_revisions(&self, repo: &Path) -> Result<Vec<RevisionRecord>, VcsError> {
        let template = revision_template(false);
        let output = self.run(repo, &["log", "--no-graph", "-r", "all()", "-T", &template])?;
        parse_revisions(&output)
    }

    fn change_history(&self, repo: &Path, rev: &str) -> Result<Vec<RevisionRecord>, VcsError> {
        let is_change_id =
            (1..=32).contains(&rev.len()) && rev.bytes().all(|byte| (b'k'..=b'z').contains(&byte));
        let is_commit_oid =
            (4..=64).contains(&rev.len()) && rev.bytes().all(|byte| byte.is_ascii_hexdigit());
        if !is_change_id && !is_commit_oid {
            return Err(VcsError::Git(GitError::InvalidArg(
                "revision must be a commit OID or Jujutsu change ID".to_owned(),
            )));
        }
        let template = revision_template(true);
        let evolog = |rev| self.run(repo, &["evolog", "--no-graph", "-r", rev, "-T", &template]);
        let output = if is_change_id && rev.len() == 32 {
            evolog(&format!("change_id({rev})"))
        } else if is_commit_oid {
            evolog(&format!("commit_id({rev})"))
        } else {
            match evolog(rev) {
                Err(VcsError::CommandError { message, .. })
                    if message.starts_with("Error: Change ID `")
                        && message
                            .lines()
                            .next()
                            .is_some_and(|line| line.ends_with("` is divergent")) =>
                {
                    evolog(&format!("change_id({rev})"))
                }
                result => result,
            }
        }?;
        parse_revisions(&output)
    }

    fn rehearse_pairs(
        &self,
        repo: &Path,
        trunk: &str,
        heads: &[String],
    ) -> Result<Option<Vec<PairVerdict>>, VcsError> {
        let git = self.git_backend_dir(repo)?;
        let refs: Vec<_> = std::iter::once(trunk)
            .chain(heads.iter().map(String::as_str))
            .collect();
        let commits = resolve_commits(&git, &refs).map_err(VcsError::Git)?;
        let report = rehearse(
            &git,
            &commits[0],
            &commits[1..],
            RehearsalLimits::default(),
            None,
            false,
        )
        .map_err(VcsError::Rehearsal)?;
        if !report.coverage.complete() {
            return Err(VcsError::Io(io::Error::other(
                "incomplete Jujutsu Git-backend rehearsal",
            )));
        }
        Ok(Some(report.pairs.iter().map(pair_verdict).collect()))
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

fn revision_template(evolution: bool) -> String {
    let commit = if evolution { "commit." } else { "self." };
    let predecessors = if evolution {
        r#"predecessors.map(|p| p.commit_id()).join(" ")"#
    } else {
        r#""""#
    };
    let sep = r#"raw_escape_sequence("\0")"#;
    format!(
        r#"concat({commit}commit_id(), {sep}, {commit}change_id(), {sep},
           {commit}parents().map(|p| p.commit_id()).join(" "), {sep},
           {commit}divergent(), {sep}, {commit}conflict(), {sep},
           {commit}remote_bookmarks().map(|b| b.remote()).join(" "), {sep},
           {commit}description().first_line().escape_json(), {sep},
           if({commit}local_bookmarks(), "true", "false"), {sep}, {predecessors},
           raw_escape_sequence("\x1e"))"#
    )
}

fn invalid_output() -> VcsError {
    VcsError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Jujutsu command output",
    ))
}

fn parse_path(output: &[u8]) -> Result<PathBuf, VcsError> {
    let bytes = output.strip_suffix(b"\n").ok_or_else(invalid_output)?;
    #[cfg(windows)]
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    #[cfg(unix)]
    let path = {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(OsStr::from_bytes(bytes))
    };
    #[cfg(not(unix))]
    let path = PathBuf::from(std::str::from_utf8(bytes).map_err(|_| invalid_output())?);
    if !path.is_absolute() || bytes.contains(&0) {
        return Err(invalid_output());
    }
    Ok(path)
}

fn parse_revisions(output: &[u8]) -> Result<Vec<RevisionRecord>, VcsError> {
    if output.is_empty() {
        return Ok(Vec::new());
    }
    let output = output.strip_suffix(&[0x1e]).ok_or_else(invalid_output)?;
    let output = std::str::from_utf8(output).map_err(|_| invalid_output())?;
    output
        .split('\x1e')
        .map(|row| {
            let fields: Vec<_> = row.split('\0').collect();
            let &[
                revision,
                change_id,
                parents,
                divergent,
                conflicted,
                remotes,
                description,
                local_bookmark,
                predecessors,
            ] = fields.as_slice()
            else {
                return Err(invalid_output());
            };
            if revision.is_empty() || change_id.is_empty() {
                return Err(invalid_output());
            }
            let ids = |value: &str| value.split_whitespace().map(String::from).collect();
            let bool = |value: &str| value.parse().map_err(|_| invalid_output());
            Ok(RevisionRecord {
                revision: revision.into(),
                change_id: Some(change_id.into()),
                parents: ids(parents),
                divergent: bool(divergent)?,
                conflicted: bool(conflicted)?,
                published_remotes: ids(remotes),
                description: serde_json::from_str(description).map_err(|_| invalid_output())?,
                has_local_bookmark: bool(local_bookmark)?,
                predecessors: ids(predecessors),
                ..RevisionRecord::default()
            })
        })
        .collect()
}
