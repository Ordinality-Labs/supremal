use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::StoreError;
use crate::roles::{
    BackendDescriptor, GitDataStore, GitObject, GitObjectKind, GitRefUpdate, Guarantee, StorageRole,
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

    pub(crate) fn run_with_stdin(
        &self,
        args: &[&str],
        input: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().expect("piped Git stdin");
        let (write_result, output_result) = std::thread::scope(|scope| {
            let writer = scope.spawn(move || {
                let result = stdin.write_all(input);
                drop(stdin);
                result
            });
            let output = child.wait_with_output();
            let write = writer
                .join()
                .unwrap_or_else(|_| Err(std::io::Error::other("Git stdin writer thread panicked")));
            (write, output)
        });
        let output = checked(output_result?)?;
        write_result?;
        Ok(output)
    }

    pub(crate) fn check_ref(&self, name: &str) -> Result<(), StoreError> {
        if !name.starts_with("refs/")
            || !self
                .command(&["check-ref-format", name])
                .output()?
                .status
                .success()
        {
            return Err(StoreError::InvalidInput(
                "expected a full Git ref name under refs/".into(),
            ));
        }
        Ok(())
    }
}

impl GitDataStore for BareGitDataStore {
    fn write_object(&self, kind: GitObjectKind, bytes: &[u8]) -> Result<String, StoreError> {
        let output = self.run_with_stdin(
            &["hash-object", "-w", "-t", kind_name(kind), "--stdin"],
            bytes,
        )?;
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
        let output = self.run(&["cat-file", "-t", id]).map_err(|err| match err {
            StoreError::Backend { message, .. } if is_git_not_found(&message) => {
                StoreError::NotFound { message }
            }
            other => other,
        })?;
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
        self.update_refs_atomically(&[GitRefUpdate {
            name: name.to_owned(),
            expected: expected.map(ToOwned::to_owned),
            new_id: Some(id.to_owned()),
        }])
    }

    fn update_refs_atomically(&self, updates: &[GitRefUpdate]) -> Result<(), StoreError> {
        if updates.is_empty() {
            return Err(StoreError::InvalidInput(
                "expected at least one Git ref update".into(),
            ));
        }
        let _lock = lock_repository(&self.0)?;
        let mut script = Vec::new();
        script.extend_from_slice(b"start\0");
        for update in updates {
            self.check_ref(&update.name)?;
            if let Some(expected) = update.expected.as_deref() {
                check_id(expected)?;
            }
            match update.new_id.as_deref() {
                Some(new_id) => {
                    check_id(new_id)?;
                    script.extend_from_slice(b"update ");
                    script.extend_from_slice(update.name.as_bytes());
                    script.push(0);
                    script.extend_from_slice(new_id.as_bytes());
                    script.push(0);
                    if let Some(expected) = update.expected.as_deref() {
                        script.extend_from_slice(expected.as_bytes());
                    } else {
                        script.resize(script.len() + new_id.len(), b'0');
                    }
                    script.push(0);
                }
                None => {
                    script.extend_from_slice(b"delete ");
                    script.extend_from_slice(update.name.as_bytes());
                    script.push(0);
                    if let Some(expected) = update.expected.as_deref() {
                        script.extend_from_slice(expected.as_bytes());
                    }
                    script.push(0);
                }
            }
        }
        script.extend_from_slice(b"prepare\0commit\0");
        self.run_with_stdin(&["update-ref", "--no-deref", "--stdin", "-z"], &script)?;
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
fn make_writable(path: &Path) -> std::io::Result<()> {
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
        Err(map_git_error(
            String::from_utf8_lossy(&output.stderr).trim(),
        ))
    }
}

fn map_git_error(stderr: &str) -> StoreError {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("no space left on device")
        || lower.contains("enospc")
        || lower.contains("disk full")
        || lower.contains("insufficient space")
    {
        return StoreError::DiskFull {
            message: stderr.to_owned(),
        };
    }
    if lower.contains("cannot lock ref")
        || lower.contains("reference already exists")
        || lower.contains("but expected")
        || lower.contains("unable to update local ref")
    {
        return StoreError::Conflict {
            message: stderr.to_owned(),
        };
    }
    backend(stderr)
}

fn is_git_not_found(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("not a valid object name")
        || lower.contains("could not get object info")
        || lower.contains("does not exist")
        || lower.contains("bad file")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_git_stderr_to_typed_store_errors() {
        assert!(matches!(
            map_git_error("error: unable to write file: No space left on device"),
            StoreError::DiskFull { .. }
        ));
        assert!(matches!(
            map_git_error("fatal: write failed (ENOSPC)"),
            StoreError::DiskFull { .. }
        ));
        assert!(matches!(
            map_git_error(
                "fatal: prepare: cannot lock ref 'refs/heads/main': is at aaaa but expected bbbb"
            ),
            StoreError::Conflict { .. }
        ));
        assert!(matches!(
            map_git_error(
                "fatal: prepare: cannot lock ref 'refs/tags/v1': reference already exists"
            ),
            StoreError::Conflict { .. }
        ));
        assert!(matches!(
            map_git_error("fatal: trying to write ref 'refs/tags/b' with nonexistent object 1111"),
            StoreError::Backend { ref backend, .. } if backend == "bare-git"
        ));
        assert!(is_git_not_found(
            "fatal: git cat-file: could not get object info"
        ));
        assert!(is_git_not_found("fatal: Not a valid object name 1111"));
        assert!(!is_git_not_found("fatal: permission denied"));
    }
}
