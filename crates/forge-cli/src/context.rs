use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use forge_git::jujutsu::JujutsuAdapter;
use forge_git::safe_git_command;
use forge_store::{SqliteStore, StoreError};
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VcsBackend {
    Git,
    Jujutsu,
    None,
}

impl VcsBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Git => "git",
            Self::Jujutsu => "jj",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RepoContext {
    pub repo_root: Option<PathBuf>,
    pub git_dir: Option<PathBuf>,
    pub vcs: VcsBackend,
    pub data_dir: PathBuf,
    pub store_path: PathBuf,
    pub storage_config_path: PathBuf,
    pub repo_config_path: PathBuf,
    pub default_trunk: Option<String>,
    pub head_commit: Option<String>,
}

impl RepoContext {
    pub fn resolve(
        repo_override: Option<&Path>,
        store_override: Option<&Path>,
    ) -> Result<Self, String> {
        let start = match repo_override {
            Some(path) => {
                if !path.exists() {
                    return Err(format!(
                        "repository path does not exist: {}",
                        path.display()
                    ));
                }
                std::path::absolute(path)
                    .map_err(|err| format!("cannot resolve repo path: {err}"))?
            }
            None => env::current_dir()
                .map_err(|err| format!("cannot determine current working directory: {err}"))?,
        };
        let probe_dir = if start.is_dir() {
            start.as_path()
        } else {
            start.parent().unwrap_or(start.as_path())
        };

        let (repo_root, git_dir, vcs) = detect_vcs(probe_dir);
        let walked_data_dir = walk_up_for_supremal(probe_dir, repo_root.as_deref());

        let env_data_dir = env::var_os("SUP_DATA_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let env_store_path = SqliteStore::configured_path();

        let explicit_store = store_override.map(Path::to_path_buf).or(env_store_path);

        let data_dir = if let Some(dir) = env_data_dir {
            dir
        } else if let Some(ref store) = explicit_store {
            store
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .map_or_else(|| PathBuf::from(".supremal"), Path::to_path_buf)
        } else if let Some(found) = walked_data_dir {
            found
        } else if let Some(ref root) = repo_root {
            root.join(".supremal")
        } else {
            probe_dir.join(".supremal")
        };

        let store_path = explicit_store.unwrap_or_else(|| data_dir.join("supremal.db"));
        let storage_config_path = env::var_os("SUPREMAL_STORAGE_CONFIG")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("storage.json"));
        let repo_config_path = data_dir.join("repo.json");

        let saved_trunk = read_saved_trunk(&repo_config_path);
        let default_trunk = saved_trunk
            .or_else(|| detect_default_trunk(git_dir.as_deref(), repo_root.as_deref(), vcs));
        let head_commit = git_dir
            .as_deref()
            .and_then(|dir| forge_git::resolve_commits(dir, &["HEAD"]).ok())
            .and_then(|mut commits| commits.pop());

        Ok(Self {
            repo_root,
            git_dir,
            vcs,
            data_dir,
            store_path,
            storage_config_path,
            repo_config_path,
            default_trunk,
            head_commit,
        })
    }

    /// Open the resolved SQLite store read-only if it already exists, without creating it.
    pub fn open_store_readonly(&self) -> Result<Option<SqliteStore>, StoreError> {
        if self.store_path.try_exists()? {
            SqliteStore::open_readonly(&self.store_path).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Resolve `HEAD^{tree}` safely using `forge-git` helpers.
    pub fn head_tree_oid(&self) -> Option<String> {
        let dir = self.git_dir.as_deref()?;
        let out = safe_git_command(Some(dir), &["rev-parse", "HEAD^{tree}"], None, false)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let oid = String::from_utf8(out.stdout).ok()?.trim().to_owned();
        (!oid.is_empty()).then_some(oid)
    }

    /// Resolve a revision to a commit OID safely using `forge-git`.
    pub fn resolve_rev(&self, rev: &str) -> Option<String> {
        let dir = self.git_dir.as_deref()?;
        forge_git::resolve_commits(dir, &[rev])
            .ok()
            .and_then(|mut commits| commits.pop())
    }

    /// Write local repository defaults to `<data_dir>/repo.json` when absent.
    /// Returns `Ok(true)` if created, `Ok(false)` if already present.
    pub fn write_repo_defaults_if_absent(
        &self,
        trunk_override: Option<&str>,
    ) -> Result<bool, String> {
        if self.repo_config_path.exists() {
            return Ok(false);
        }
        if let Some(parent) = self.repo_config_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| format!("cannot create data directory: {err}"))?;
        }
        let trunk = trunk_override
            .map(str::to_owned)
            .or_else(|| self.default_trunk.clone());
        let body = json!({
            "vcs": self.vcs.as_str(),
            "repo_root": self.repo_root.as_ref().map(|p| p.to_string_lossy().into_owned()),
            "default_trunk": trunk,
        });
        let rendered = serde_json::to_string_pretty(&body)
            .map_err(|err| format!("cannot serialize repo config: {err}"))?;
        fs::write(&self.repo_config_path, format!("{rendered}\n"))
            .map_err(|err| format!("cannot write {}: {err}", self.repo_config_path.display()))?;
        Ok(true)
    }
}

fn detect_vcs(start: &Path) -> (Option<PathBuf>, Option<PathBuf>, VcsBackend) {
    let git_root = git_worktree_root(start).ok().flatten();
    let jj = JujutsuAdapter::new();
    if let Ok(Some(jj_root)) = jj.workspace_root(start) {
        let jj_canonical = jj_root.canonicalize().unwrap_or_else(|_| jj_root.clone());
        let prefer_git = git_root
            .as_ref()
            .is_some_and(|git| *git != jj_canonical && git.starts_with(&jj_canonical));
        if !prefer_git {
            let git_dir = jj.git_backend_dir(start).ok();
            return (Some(jj_canonical), git_dir, VcsBackend::Jujutsu);
        }
    }
    if let Some(root) = git_root {
        return (Some(root.clone()), Some(root), VcsBackend::Git);
    }
    if let Some(bare) = git_bare_dir(start) {
        return (Some(bare.clone()), Some(bare), VcsBackend::Git);
    }
    (None, None, VcsBackend::None)
}

fn git_worktree_root(dir: &Path) -> io::Result<Option<PathBuf>> {
    let out =
        safe_git_command(Some(dir), &["rev-parse", "--show-toplevel"], None, false).output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let raw = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
    #[cfg(unix)]
    let path = {
        use std::os::unix::ffi::OsStrExt;
        Path::new(std::ffi::OsStr::from_bytes(raw))
    };
    #[cfg(not(unix))]
    let path = Path::new(
        std::str::from_utf8(raw.strip_suffix(b"\r").unwrap_or(raw)).map_err(io::Error::other)?,
    );
    path.canonicalize().map(Some)
}

fn git_bare_dir(dir: &Path) -> Option<PathBuf> {
    let out = safe_git_command(
        Some(dir),
        &["rev-parse", "--is-bare-repository"],
        None,
        false,
    )
    .output()
    .ok()?;
    if !out.status.success() || String::from_utf8_lossy(&out.stdout).trim() != "true" {
        return None;
    }
    dir.canonicalize().ok()
}

fn walk_up_for_supremal(start: &Path, stop_at: Option<&Path>) -> Option<PathBuf> {
    let stop = stop_at.and_then(|p| p.canonicalize().ok());
    let mut current = start.canonicalize().unwrap_or_else(|_| start.to_path_buf());
    loop {
        let candidate = current.join(".supremal");
        if candidate.is_dir() {
            return Some(candidate);
        }
        if stop.as_deref() == Some(current.as_path()) {
            break;
        }
        if !current.pop() {
            break;
        }
    }
    None
}

fn read_saved_trunk(repo_config_path: &Path) -> Option<String> {
    let contents = fs::read_to_string(repo_config_path).ok()?;
    let value: Value = serde_json::from_str(&contents).ok()?;
    value["default_trunk"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn detect_default_trunk(
    git_dir: Option<&Path>,
    repo_root: Option<&Path>,
    vcs: VcsBackend,
) -> Option<String> {
    if let Some(git_dir) = git_dir {
        let branches = forge_git::local_heads(git_dir, None).unwrap_or_default();
        if let Ok(out) = safe_git_command(
            Some(git_dir),
            &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"],
            None,
            false,
        )
        .output()
            && out.status.success()
        {
            let target = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if let Some(branch) = target.strip_prefix("refs/remotes/origin/") {
                let local_ref = format!("refs/heads/{branch}");
                if branches.iter().any(|(name, _)| name == &local_ref) {
                    return Some(branch.to_owned());
                }
                return Some(format!("origin/{branch}"));
            }
        }
        for preferred in ["main", "master"] {
            let local_ref = format!("refs/heads/{preferred}");
            if branches.iter().any(|(name, _)| name == &local_ref) {
                return Some(preferred.to_owned());
            }
        }
        if vcs == VcsBackend::Jujutsu
            && let Some(root) = repo_root
            && let Ok(Some(commit)) = JujutsuAdapter::new().trunk_commit(root)
        {
            return Some(commit);
        }
        if branches.len() == 1
            && let Some(short) = branches[0].0.strip_prefix("refs/heads/")
        {
            return Some(short.to_owned());
        }
        if forge_git::resolve_commits(git_dir, &["HEAD"]).is_ok() {
            return Some("HEAD".to_owned());
        }
    } else if vcs == VcsBackend::Jujutsu
        && let Some(root) = repo_root
        && let Ok(Some(commit)) = JujutsuAdapter::new().trunk_commit(root)
    {
        return Some(commit);
    }
    None
}
