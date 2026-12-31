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
        Self::descriptor().validate()?;
        let path = std::path::absolute(path)?;
        if !path.join("HEAD").try_exists()? {
            if path.try_exists()? && std::fs::read_dir(&path)?.next().transpose()?.is_some() {
                return Err(backend(
                    "refusing to initialize Git in a nonempty directory",
                ));
            }
            checked(
                git()
                    .args(["init", "--bare", "--template=", "--"])
                    .arg(&path)
                    .output()?,
            )?;
        }
        let store = Self(path);
        if output_str(&store.run(&["rev-parse", "--is-bare-repository"])?)?.trim_end() != "true" {
            return Err(backend("expected a bare Git repository"));
        }
        Ok(store)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = git();
        cmd.arg("--git-dir").arg(&self.0).args(args);
        cmd
    }

    fn run(&self, args: &[&str]) -> Result<Vec<u8>, StoreError> {
        checked(self.command(args).output()?)
    }

    fn check_ref(&self, name: &str) -> Result<(), StoreError> {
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
        #[cfg(unix)]
        {
            let objects = self.0.join("objects");
            let (prefix, name) = id.split_at(2);
            let loose = objects.join(prefix);
            match std::fs::File::open(loose.join(name)) {
                Ok(file) => {
                    file.sync_all()?;
                    std::fs::File::open(loose)?.sync_all()?;
                    std::fs::File::open(objects)?.sync_all()?;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
                Err(err) => return Err(err.into()),
            }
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

fn git() -> Command {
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

fn checked(output: Output) -> Result<Vec<u8>, StoreError> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(backend(String::from_utf8_lossy(&output.stderr).trim()))
    }
}

fn backend(message: impl Into<String>) -> StoreError {
    StoreError::Backend {
        backend: BareGitDataStore::descriptor().name.into(),
        message: message.into(),
    }
}

fn output_str(output: &[u8]) -> Result<&str, StoreError> {
    std::str::from_utf8(output).map_err(|_| backend("Git returned invalid UTF-8"))
}

fn check_id(id: &str) -> Result<(), StoreError> {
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
