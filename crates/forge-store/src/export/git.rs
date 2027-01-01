//! Bare Git repository discovery, bundle inspection, and mirror path helpers.

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};

use rusqlite::Connection;

use super::manifest::GitRepositoryEntry;
use super::{damaged, table_exists};
use crate::mirror::mirror_repository_name;
use crate::{SqliteStore, StoreError};

pub(super) fn validate_repo_name(name: &str) -> Result<(), StoreError> {
    if name.is_empty() || name.contains('\\') || name.starts_with('/') {
        return Err(damaged(
            "manifest.json",
            &format!("invalid git repository name '{name}'"),
        ));
    }
    for component in Path::new(name).components() {
        match component {
            Component::Normal(_) => {}
            _ => {
                return Err(damaged(
                    "manifest.json",
                    &format!("git repository name '{name}' must not escape git/"),
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn read_symbolic_head(repo: &Path) -> Result<Option<String>, StoreError> {
    let output = git_cmd()
        .current_dir(repo)
        .arg("--git-dir=.")
        .args(["symbolic-ref", "-q", "HEAD"])
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    let text = std::str::from_utf8(&output.stdout)
        .map_err(|_| StoreError::Backend {
            backend: "bare-git".into(),
            message: "Git symbolic-ref returned invalid UTF-8".into(),
        })?
        .trim();
    if text.starts_with("refs/") {
        Ok(Some(text.to_owned()))
    } else {
        Ok(None)
    }
}

pub(super) fn export_git_repos(
    git_dir: Option<&Path>,
    conn: &Connection,
) -> Result<Vec<(String, PathBuf)>, StoreError> {
    let mut repos = match git_dir {
        Some(dir) if dir.try_exists()? => discover_bare_git_repos(dir)?,
        _ => Vec::new(),
    };
    if table_exists(conn, "repository_mirrors")? {
        let mut query =
            conn.prepare("SELECT repo_id, local_path FROM repository_mirrors ORDER BY repo_id")?;
        for row in query.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })? {
            let (repo_id, path) = row?;
            let path = PathBuf::from(path).canonicalize()?;
            if !is_bare_repo_dir(&path)? {
                return Err(StoreError::InvalidInput(format!(
                    "mirror repository is not bare: {repo_id}"
                )));
            }
            repos.retain(|(_, existing)| existing.canonicalize().ok().as_ref() != Some(&path));
            repos.push((mirror_repository_name(&repo_id), path));
        }
    }
    repos.sort_by(|a, b| a.0.cmp(&b.0));
    if repos.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(StoreError::InvalidInput(
            "duplicate repository name in export".into(),
        ));
    }
    Ok(repos)
}

pub(super) fn restore_mirror_paths(
    db: &Path,
    target: &Path,
    repositories: &[GitRepositoryEntry],
) -> Result<(), StoreError> {
    let mut store = SqliteStore::open(db)?;
    let mirrors = store.list_mirrors()?;
    let tx = store.conn.transaction()?;
    for mirror in mirrors {
        let name = mirror_repository_name(&mirror.repo_id);
        if mirror.local_path != name || !repositories.iter().any(|repo| repo.name == name) {
            return Err(damaged(
                "records/repository_mirrors.jsonl",
                "missing or invalid mirror repository",
            ));
        }
        let path = target.join("git").join(name).canonicalize()?;
        let local_path = path
            .to_str()
            .ok_or_else(|| StoreError::InvalidInput("mirror path must be UTF-8".into()))?;
        if let forge_core::mirror::MirrorConfig::Incoming { source } = &mirror.config {
            forge_git::mirror::protect_incoming(&path, source).map_err(|error| {
                StoreError::Backend {
                    backend: "bare-git".into(),
                    message: error.to_string(),
                }
            })?;
        }
        tx.execute(
            "UPDATE repository_mirrors SET local_path = ?2 WHERE repo_id = ?1",
            (&mirror.repo_id, local_path),
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn discover_bare_git_repos(git_dir: &Path) -> Result<Vec<(String, PathBuf)>, StoreError> {
    if is_bare_repo_dir(git_dir)? {
        return Ok(vec![("default".to_owned(), git_dir.to_path_buf())]);
    }
    let mut repos = Vec::new();
    collect_bare_repos(git_dir, git_dir, &mut repos)?;
    repos.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(repos)
}

fn collect_bare_repos(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), StoreError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let path = entry.path();
        if is_bare_repo_dir(&path)? {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| StoreError::InvalidInput("invalid git repository path".into()))?;
            let name = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((name, path));
        } else {
            collect_bare_repos(root, &path, out)?;
        }
    }
    Ok(())
}

fn is_bare_repo_dir(path: &Path) -> Result<bool, StoreError> {
    Ok(path.join("HEAD").try_exists()? && path.join("objects").is_dir())
}

pub(super) fn list_bare_repo_refs(repo: &Path) -> Result<Vec<(String, String)>, StoreError> {
    let output = checked_git(
        git_cmd()
            .current_dir(repo)
            .arg("--git-dir=.")
            .args(["for-each-ref", "--format=%(refname) %(objectname)", "refs/"])
            .output()?,
    )?;
    let text = std::str::from_utf8(&output).map_err(|_| StoreError::Backend {
        backend: "bare-git".into(),
        message: "Git returned invalid UTF-8".into(),
    })?;
    let mut refs = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (name, oid) = line.split_once(' ').ok_or_else(|| StoreError::Backend {
            backend: "bare-git".into(),
            message: "invalid Git ref listing".into(),
        })?;
        refs.push((name.to_owned(), oid.to_owned()));
    }
    refs.sort();
    Ok(refs)
}

pub(super) fn list_bundle_heads(bundle: &Path) -> Result<Vec<(String, String)>, StoreError> {
    let output = checked_git(
        git_cmd()
            .args(["bundle", "list-heads"])
            .arg(bundle)
            .output()?,
    )?;
    let text = std::str::from_utf8(&output).map_err(|_| StoreError::Backend {
        backend: "bare-git".into(),
        message: "Git bundle list-heads returned invalid UTF-8".into(),
    })?;
    let mut refs = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (oid, name) = line.split_once(' ').ok_or_else(|| StoreError::Backend {
            backend: "bare-git".into(),
            message: "invalid git bundle list-heads output".into(),
        })?;
        if name.starts_with("refs/") {
            refs.push((name.to_owned(), oid.to_owned()));
        }
    }
    refs.sort();
    Ok(refs)
}

pub(super) fn git_cmd() -> Command {
    let mut cmd = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            cmd.env_remove(key);
        }
    }
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null)
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .args(["-c", "core.fsync=all", "-c", "core.fsyncMethod=fsync", "-c"])
        .arg(format!("core.hooksPath={null}"));
    cmd
}

pub(super) fn checked_git(output: Output) -> Result<Vec<u8>, StoreError> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(StoreError::Backend {
            backend: "bare-git".into(),
            message: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_repo_name_rejects_traversal_and_absolute_paths() {
        assert!(validate_repo_name("default").is_ok());
        assert!(validate_repo_name("org/repo").is_ok());
        assert!(validate_repo_name("").is_err());
        assert!(validate_repo_name("/abs/repo").is_err());
        assert!(validate_repo_name("../escape").is_err());
        assert!(validate_repo_name("org\\repo").is_err());
    }
}
