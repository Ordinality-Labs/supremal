use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::StoreError;
use crate::roles::{
    BackendDescriptor, GitDataStore, GitObject, GitObjectKind, Guarantee, StorageRole,
};

pub struct BareGitDataStore(PathBuf);

impl BareGitDataStore {
    pub const fn declared_guarantees() -> &'static [Guarantee] {
        &[
            Guarantee::ObjectsDurableBeforeRefs,
            Guarantee::AtomicRefUpdatesWithExpectedValues,
        ]
    }

    pub const fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            role: StorageRole::GitData,
            name: "bare-git",
            guarantees: Self::declared_guarantees(),
        }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_with_format(path.as_ref(), None)
    }

    pub(crate) fn open_with_format(path: &Path, format: Option<&str>) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        let path = std::path::absolute(path)?;
        if !path.join("HEAD").try_exists()? {
            let mut ancestor = path.parent();
            while let Some(dir) = ancestor {
                if dir.try_exists()? {
                    break;
                }
                ancestor = dir.parent();
            }
            if path.try_exists()? && std::fs::read_dir(&path)?.next().transpose()?.is_some() {
                return Err(backend(
                    "refusing to initialize Git in a nonempty directory",
                ));
            }
            let mut command = git();
            command.args(["init", "--bare", "--template="]);
            if let Some(format) = format {
                command.arg(format!("--ref-format={format}"));
            }
            checked(command.arg("--").arg(&path).output()?)?;
            sync_file(&path.join("HEAD"))?;
            sync_file(&path.join("config"))?;
            for directory in ["objects/info", "objects/pack", "objects", "refs"] {
                sync_dir(&path.join(directory))?;
            }
            let reftable = path.join("reftable");
            if reftable.try_exists()? {
                for entry in std::fs::read_dir(&reftable)? {
                    sync_file(&entry?.path())?;
                }
                sync_dir(&reftable)?;
            }
            for directory in path.ancestors() {
                sync_dir(directory)?;
                if Some(directory) == ancestor {
                    break;
                }
            }
        }
        let store = Self(path);
        if output_str(&store.run(&["rev-parse", "--is-bare-repository"])?)?.trim_end() != "true" {
            return Err(backend("expected a bare Git repository"));
        }
        Ok(store)
    }

    pub(crate) fn command(&self, args: &[&str]) -> Command {
        let mut cmd = git();
        cmd.arg("--git-dir").arg(&self.0).args(args);
        cmd
    }

    pub(crate) fn run(&self, args: &[&str]) -> Result<Vec<u8>, StoreError> {
        checked(self.command(args).output()?)
    }

    pub(crate) fn check_ref(&self, name: &str) -> Result<(), StoreError> {
        if !is_valid_full_ref_name(name) {
            return Err(StoreError::InvalidInput(
                "expected a full Git ref name under refs/".into(),
            ));
        }
        Ok(())
    }
}

impl GitDataStore for BareGitDataStore {
    fn write_object(&self, kind: GitObjectKind, bytes: &[u8]) -> Result<String, StoreError> {
        let mut child = self
            .command(&["hash-object", "-w", "-t", kind_name(kind), "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let write = child
            .stdin
            .take()
            .expect("piped Git stdin")
            .write_all(bytes);
        let output = checked(child.wait_with_output()?)?;
        write?;
        let id = output_str(&output)?.trim_end();
        check_id(id)?;
        let objects = self.0.join("objects");
        let (prefix, name) = id.split_at(2);
        let loose = objects.join(prefix);
        #[cfg(windows)]
        make_writable(&loose.join(name))?;
        match sync_file(&loose.join(name)) {
            Ok(()) => {
                sync_dir(&loose)?;
                sync_dir(&objects)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
            Err(err) => return Err(err.into()),
        }
        Ok(id.to_owned())
    }

    fn read_object(&self, id: &str) -> Result<GitObject, StoreError> {
        check_id(id)?;
        let output = self.run(&["cat-file", "-t", id])?;
        let kind = match output_str(&output)?.trim_end() {
            "blob" => GitObjectKind::Blob,
            "tree" => GitObjectKind::Tree,
            "commit" => GitObjectKind::Commit,
            "tag" => GitObjectKind::Tag,
            _ => return Err(backend("unrecognized Git object kind")),
        };
        Ok(GitObject {
            kind,
            bytes: self.run(&["cat-file", kind_name(kind), id])?,
        })
    }

    fn read_ref(&self, name: &str) -> Result<Option<String>, StoreError> {
        self.check_ref(name)?;
        let output = self
            .command(&["rev-parse", "--verify", "--quiet", name])
            .output()?;
        if output.status.code() == Some(1) && output.stderr.is_empty() {
            return Ok(None);
        }
        Ok(Some(output_str(&checked(output)?)?.trim_end().into()))
    }

    fn update_ref_if_expected(
        &self,
        name: &str,
        expected: Option<&str>,
        id: &str,
    ) -> Result<(), StoreError> {
        let _lock = lock_repository(&self.0)?;
        self.check_ref(name)?;
        check_id(id)?;
        if let Some(expected) = expected {
            check_id(expected)?;
        }
        self.run(&["update-ref", "--no-deref", name, id, expected.unwrap_or("")])?;
        Ok(())
    }

    fn list_refs(&self) -> Result<Vec<(String, String)>, StoreError> {
        let output = self.run(&["for-each-ref", "--format=%(refname) %(objectname)", "refs/"])?;
        output_str(&output)?
            .lines()
            .map(|line| {
                let (name, id) = line
                    .split_once(' ')
                    .ok_or_else(|| backend("invalid Git ref listing"))?;
                Ok((name.into(), id.into()))
            })
            .collect()
    }
}

pub(crate) fn lock_repository(path: &Path) -> Result<File, StoreError> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path.join("supremal-push.lock"))?;
    file.lock()?;
    Ok(file)
}

pub(crate) fn sync_file(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    let file = File::options().write(true).open(path)?;
    #[cfg(not(windows))]
    let file = File::open(path)?;
    file.sync_all()
}

#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
pub(crate) fn make_writable(path: &Path) -> std::io::Result<()> {
    let mut permissions = match std::fs::metadata(path) {
        Ok(metadata) => metadata.permissions(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if permissions.readonly() {
        permissions.set_readonly(false);
        std::fs::set_permissions(path, permissions)?;
    }
    Ok(())
}

pub(crate) fn sync_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(crate) fn git() -> Command {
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

pub(crate) fn checked(output: Output) -> Result<Vec<u8>, StoreError> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(backend(String::from_utf8_lossy(&output.stderr).trim()))
    }
}

pub(crate) fn backend(message: impl Into<String>) -> StoreError {
    StoreError::Backend {
        backend: BareGitDataStore::descriptor().name.into(),
        message: message.into(),
    }
}

pub(crate) fn output_str(output: &[u8]) -> Result<&str, StoreError> {
    std::str::from_utf8(output).map_err(|_| backend("Git returned invalid UTF-8"))
}

pub(crate) fn check_id(id: &str) -> Result<(), StoreError> {
    if matches!(id.len(), 40 | 64)
        && id.bytes().all(|byte| byte.is_ascii_hexdigit())
        && id.bytes().any(|byte| byte != b'0')
    {
        Ok(())
    } else {
        Err(StoreError::InvalidInput(
            "expected a full, nonzero Git object ID".into(),
        ))
    }
}

fn kind_name(kind: GitObjectKind) -> &'static str {
    match kind {
        GitObjectKind::Blob => "blob",
        GitObjectKind::Tree => "tree",
        GitObjectKind::Commit => "commit",
        GitObjectKind::Tag => "tag",
    }
}

/// Validate a full Git ref name under `refs/` according to `git-check-ref-format(1)`.
pub(crate) fn is_valid_full_ref_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("refs/") else {
        return false;
    };
    if rest.is_empty() || name.ends_with('/') || name.ends_with('.') {
        return false;
    }
    if name.contains("..") || name.contains("@{") {
        return false;
    }
    for byte in name.bytes() {
        if byte < 0x20
            || byte == 0x7f
            || matches!(byte, b' ' | b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        {
            return false;
        }
    }
    for component in rest.split('/') {
        if component.is_empty() || component.starts_with('.') || component.ends_with(".lock") {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_process_ref_validation_matches_git_check_ref_format() {
        let cases = [
            "refs/heads/main",
            "refs/heads/feature/sub-branch_1.0",
            "refs/tags/v1.2.3",
            "refs/heads/@",
            "refs/heads/foo@bar",
            "refs/heads/foo./bar",
            "refs/heads/foo.",
            "refs/heads/.hidden",
            "refs/heads/dir/.hidden",
            "refs/heads/main.lock",
            "refs/heads/dir.lock/main",
            "refs/heads/a..b",
            "refs/heads/a//b",
            "refs/heads/trailing/",
            "refs/",
            "HEAD",
            "heads/main",
            "refs/heads/bad space",
            "refs/heads/bad~1",
            "refs/heads/bad^1",
            "refs/heads/bad:ref",
            "refs/heads/bad?ref",
            "refs/heads/bad*ref",
            "refs/heads/bad[ref",
            "refs/heads/bad\\ref",
            "refs/heads/bad@{0}",
            "refs/heads/bad\x01ctrl",
            "refs/heads/bad\x7fdel",
        ];

        for name in cases {
            let expected = name.starts_with("refs/")
                && git()
                    .args(["check-ref-format", name])
                    .output()
                    .expect("run git check-ref-format")
                    .status
                    .success();
            assert_eq!(
                is_valid_full_ref_name(name),
                expected,
                "mismatch for ref name {name:?}"
            );
        }
    }
}
