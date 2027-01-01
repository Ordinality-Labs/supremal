//! Durable publication for exclusively Supremal-managed, reftable-backed repositories.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::push::{
    PolicyDenial, Publication, PushAccess, PushPolicy, RefUpdate, Refs, SecretMatcher, publication,
    reconcile_refs,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

#[cfg(windows)]
use crate::git_data::make_writable;
use crate::git_data::{
    backend, check_id, checked, lock_repository, output_str, sync_dir, sync_file,
};
use crate::roles::GitDataStore;
use crate::{BareGitDataStore, SqliteStore, StoreError};

pub struct PushRequest<'a> {
    pub credential: &'a str,
    pub updates: &'a [RefUpdate],
    pub pack: &'a [u8],
    /// All updates are atomic unless the caller opts out.
    pub atomic: bool,
}

impl<'a> PushRequest<'a> {
    pub fn new(credential: &'a str, updates: &'a [RefUpdate], pack: &'a [u8]) -> Self {
        Self {
            credential,
            updates,
            pack,
            atomic: true,
        }
    }
}

pub trait PushAuthorizer {
    /// Resolve a transport credential into an authenticated actor and current repository rights.
    fn authorize(&self, repository: &str, credential: &str) -> Option<PushAccess>;
}

#[derive(Debug)]
pub struct PushReceipt {
    pub id: i64,
    pub updated: Vec<String>,
    pub conflicts: Vec<String>,
    /// Refs are already committed. Restart repair will restore the record.
    pub record_pending: bool,
}

#[derive(Debug)]
pub enum PushError {
    Unauthorized,
    Policy(PolicyDenial),
    RefConflict(Vec<String>),
    Storage(StoreError),
    /// The transaction may already be visible; do not report a rejection.
    PublicationUncertain(StoreError),
}

impl fmt::Display for PushError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("push is not authorized"),
            Self::Policy(reason) => write!(f, "push denied by policy: {reason:?}"),
            Self::RefConflict(refs) => write!(f, "ref conflict: {}", refs.join(", ")),
            Self::Storage(error) => error.fmt(f),
            Self::PublicationUncertain(error) => {
                write!(f, "push publication is uncertain: {error}")
            }
        }
    }
}

impl std::error::Error for PushError {}

impl From<PolicyDenial> for PushError {
    fn from(error: PolicyDenial) -> Self {
        Self::Policy(error)
    }
}

impl From<StoreError> for PushError {
    fn from(error: StoreError) -> Self {
        Self::Storage(error)
    }
}

impl From<io::Error> for PushError {
    fn from(error: io::Error) -> Self {
        Self::Storage(if error.kind() == io::ErrorKind::StorageFull {
            StoreError::DiskFull {
                message: error.to_string(),
            }
        } else {
            error.into()
        })
    }
}

/// Checkpoints are called immediately before writes, or after a named phase.
/// A harness can exit the process here without running any destructors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PushCheckpoint {
    Authenticated,
    CreateQuarantine,
    ReceivePack,
    Quarantined,
    PolicyChecked,
    WriteIntent,
    PrepareRefs,
    RefsPrepared,
    PromoteObject,
    ObjectsDurable,
    CommitRefs,
    CommitSent,
    RefsDurable,
    Record,
    Recorded,
}

struct PushDb {
    conn: Connection,
    dirty: bool,
    last_tables_list: Option<String>,
}

pub struct PushRepository {
    name: String,
    git: BareGitDataStore,
    root: PathBuf,
    db: Mutex<PushDb>,
}

impl PushRepository {
    /// Open one managed bare repository and repair it before serving.
    ///
    /// Administrative writes, receive-pack, and maintenance must not write the
    /// repository outside Supremal's repository lock. Git's files backend does
    /// not provide crash-atomic multi-ref publication and is not supported here.
    pub fn open(
        database: impl AsRef<Path>,
        repository: impl Into<String>,
        git_dir: impl AsRef<Path>,
    ) -> Result<Self, StoreError> {
        let name = repository.into();
        let root = std::path::absolute(git_dir)?;
        let git = BareGitDataStore::open_with_format(&root, Some("reftable"))?;
        if output_str(&git.run(&["rev-parse", "--show-ref-format"])?)?.trim_end() != "reftable" {
            return Err(backend("hosted pushes require a reftable repository"));
        }
        if name.is_empty() {
            return Err(StoreError::InvalidInput(
                "empty repository identifier".into(),
            ));
        }
        let repo = Self {
            name,
            git,
            root,
            db: Mutex::new(PushDb {
                conn: SqliteStore::open_transactional(database.as_ref())?,
                dirty: true,
                last_tables_list: None,
            }),
        };
        repo.repair_from_git()?;
        Ok(repo)
    }

    pub fn push(
        &self,
        authorizer: &impl PushAuthorizer,
        policy: &PushPolicy,
        request: PushRequest<'_>,
    ) -> Result<PushReceipt, PushError> {
        self.push_with_checkpoints(authorizer, policy, request, |_| Ok(()))
    }

    pub fn push_with_checkpoints(
        &self,
        authorizer: &impl PushAuthorizer,
        policy: &PushPolicy,
        request: PushRequest<'_>,
        mut point: impl FnMut(PushCheckpoint) -> io::Result<()>,
    ) -> Result<PushReceipt, PushError> {
        use PushCheckpoint::*;
        let access = authorizer
            .authorize(&self.name, request.credential)
            .filter(|access| access.can_write && !access.actor.is_empty())
            .ok_or(PushError::Unauthorized)?;
        point(Authenticated)?;
        validate_updates(request.updates)?;
        for update in request.updates {
            self.git.check_ref(&update.name)?;
        }
        policy.check_pack_size(request.pack.len() as u64)?;
        policy.check_refs(&access, request.updates)?;

        point(CreateQuarantine)?;
        let objects = self.root.join("objects");
        let quarantine = Quarantine::new(&objects)?;
        let isolated = |args: &[&str]| {
            let mut command = self.git.command(args);
            // Git accepts C-quoted entries in the alternate object directory list.
            let alternate = format!(
                "\"{}\"",
                objects
                    .to_string_lossy()
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
            );
            command
                .env("GIT_OBJECT_DIRECTORY", &quarantine.path)
                .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", alternate);
            command
        };
        let mut pack = Pack::default();
        if !request.pack.is_empty() {
            point(ReceivePack)?;
            let response = run_input(
                isolated(&[
                    "-c",
                    "pack.writeReverseIndex=false",
                    "index-pack",
                    "--stdin",
                    "--fix-thin",
                    "--strict",
                ]),
                request.pack,
            )?;
            let oid = output_str(&response)?
                .trim_end()
                .strip_prefix("pack\t")
                .ok_or_else(|| backend("unexpected index-pack result"))?;
            check_id(oid)?;
            pack = Pack::new(oid);
        }
        point(Quarantined)?;

        let mut signature_verified = BTreeSet::new();
        if let Some(index) = pack.files.last() {
            let output = checked(
                isolated(&["verify-pack", "-v", "--"])
                    .arg(quarantine.path.join("pack").join(index))
                    .output()?,
            )?;
            let mut packed_objects = BTreeSet::new();
            for line in output_str(&output)?.lines() {
                if let Some(oid) = line.split_ascii_whitespace().next()
                    && check_id(oid).is_ok()
                {
                    packed_objects.insert(oid);
                }
            }
            if !packed_objects.is_empty() {
                let input = packed_objects
                    .iter()
                    .map(|oid| format!("{oid}\n"))
                    .collect::<String>();
                let existing = run_input(
                    self.git.command(&["cat-file", "--batch-check"]),
                    input.as_bytes(),
                )?;
                let mut missing = String::new();
                let mut missing_count = 0usize;
                for line in output_str(&existing)?.lines() {
                    if let Some(oid) = line.strip_suffix(" missing") {
                        missing.push_str(oid);
                        missing.push('\n');
                        missing_count += 1;
                    }
                }
                if missing_count > 0 {
                    let commits_to_verify = if let Some(matcher) = policy.secret_matcher() {
                        inspect_and_scan_batch(
                            isolated(&["cat-file", "--batch"]),
                            missing.as_bytes(),
                            missing_count,
                            policy,
                            &matcher,
                        )?
                    } else {
                        let metadata = run_input(
                            isolated(&["cat-file", "--batch-check"]),
                            missing.as_bytes(),
                        )?;
                        let mut commits = Vec::new();
                        for line in output_str(&metadata)?.lines() {
                            let mut fields = line.split_ascii_whitespace();
                            let (Some(oid), Some(kind), Some(size)) =
                                (fields.next(), fields.next(), fields.next())
                            else {
                                return Err(backend("invalid object metadata from Git").into());
                            };
                            let size = size
                                .parse()
                                .map_err(|_| backend("invalid object size from Git"))?;
                            policy.check_object_size(size)?;
                            if policy.require_signed_commits && kind == "commit" {
                                commits.push(oid.to_owned());
                            }
                        }
                        commits
                    };
                    if policy.require_signed_commits && !commits_to_verify.is_empty() {
                        verify_commits(&isolated, &commits_to_verify)?;
                        signature_verified.extend(commits_to_verify);
                    }
                }
            }
        }

        let _lock = lock_repository(&self.root)?;
        let mut state = self
            .db
            .lock()
            .map_err(|_| backend("push database lock poisoned"))?;
        let current_tables = self.read_tables_list()?;
        let needs_repair = state.dirty
            || state.last_tables_list.as_deref() != Some(current_tables.as_str())
            || has_pending_push(&state.conn, &self.name)?;
        let refs = if needs_repair {
            self.repair_locked(&mut state)?
        } else {
            stored_refs(&state.conn, &self.name)?
        };
        let before_tables: BTreeSet<String> = state
            .last_tables_list
            .as_deref()
            .unwrap_or(&current_tables)
            .lines()
            .map(str::to_owned)
            .collect();

        let (conflicts, updates): (Vec<_>, Vec<_>) = request
            .updates
            .iter()
            .partition(|update| !update.matches(&refs));
        let conflicts: Vec<_> = conflicts
            .into_iter()
            .map(|update| update.name.clone())
            .collect();
        if updates.is_empty() || (request.atomic && !conflicts.is_empty()) {
            return Err(PushError::RefConflict(conflicts));
        }
        let updates = updates.into_iter().cloned().collect::<Vec<_>>();
        let targets = updates
            .iter()
            .filter_map(|update| update.new.as_deref())
            .collect::<Vec<_>>();
        if !targets.is_empty() {
            let mut walk = isolated(&[
                "rev-list",
                "--objects",
                "--missing=error",
                "--no-object-names",
            ]);
            checked(walk.args(&targets).args(["--not", "--all"]).output()?)?;
            if policy.require_signed_commits {
                let mut commit_walk = isolated(&["rev-list", "--no-object-names"]);
                let commits = checked(
                    commit_walk
                        .args(&targets)
                        .args(["--not", "--all"])
                        .output()?,
                )?;
                let mut unverified = Vec::new();
                for oid in output_str(&commits)?.lines() {
                    check_id(oid)?;
                    if !signature_verified.contains(oid) {
                        unverified.push(oid.to_owned());
                    }
                }
                if !unverified.is_empty() {
                    verify_commits(&isolated, &unverified)?;
                }
            }
        }
        point(PolicyChecked)?;

        let destination = objects.join("pack");
        pack.plan(&destination)?;
        point(WriteIntent)?;
        let mut transaction =
            RefTransaction::spawn(isolated(&["update-ref", "--no-deref", "--stdin"]))?;
        let id = insert_intent(
            &mut state.conn,
            &self.name,
            &access.actor,
            &updates,
            transaction.child.id(),
        )?;
        let mut installed = Vec::new();
        let mut commit_attempted = false;
        let publish = (|| {
            point(PrepareRefs)?;
            transaction.prepare(&updates)?;
            point(RefsPrepared)?;
            for name in &pack.files {
                let target = destination.join(name);
                if pack.created.contains(name) {
                    point(PromoteObject)?;
                    let source = quarantine.path.join("pack").join(name);
                    #[cfg(windows)]
                    make_writable(&source)?;
                    sync_file(&source)?;
                    fs::hard_link(&source, &target)?;
                    installed.push(target);
                } else {
                    sync_file(&target)?;
                }
            }
            sync_dir(&destination)?;
            sync_dir(&objects)?;
            point(ObjectsDurable)?;
            point(CommitRefs)?;
            commit_attempted = true;
            if let Err(error) = transaction.commit(|| {
                let _ = point(CommitSent);
            }) {
                let actual = self
                    .git
                    .list_refs()
                    .map_err(PushError::PublicationUncertain)?
                    .into_iter()
                    .collect::<Refs>();
                return Err(
                    if publication(&updates, &actual) == Publication::Unpublished {
                        error.into()
                    } else {
                        PushError::PublicationUncertain(error)
                    },
                );
            }
            let after_tables = self
                .sync_refs_since(Some(&before_tables))
                .map_err(PushError::PublicationUncertain)?;
            Ok::<String, PushError>(after_tables)
        })();
        match publish {
            Err(error @ PushError::PublicationUncertain(_)) => {
                state.dirty = true;
                state.last_tables_list = None;
                return Err(error);
            }
            Err(error) => {
                if !commit_attempted && !installed.is_empty() {
                    for path in installed.iter().rev() {
                        remove_if_exists(path)?;
                    }
                    sync_dir(&destination)?;
                }
                state.dirty = true;
                state.last_tables_list = None;
                self.repair_locked(&mut state)?;
                return Err(error);
            }
            Ok(after_tables) => {
                state.last_tables_list = Some(after_tables);
            }
        }

        let record_pending = point(RefsDurable).is_err()
            || point(Record).is_err()
            || finish_push(&mut state.conn, &self.name, id, &updates, true).is_err();
        if record_pending {
            state.dirty = true;
            state.last_tables_list = None;
        } else {
            let _ = point(Recorded);
        }
        Ok(PushReceipt {
            id,
            updated: updates.into_iter().map(|update| update.name).collect(),
            conflicts,
            record_pending,
        })
    }

    pub fn repair_from_git(&self) -> Result<(), StoreError> {
        let _lock = lock_repository(&self.root)?;
        let mut state = self
            .db
            .lock()
            .map_err(|_| backend("push database lock poisoned"))?;
        self.repair_locked(&mut state).map(|_| ())
    }

    fn read_tables_list(&self) -> Result<String, StoreError> {
        Ok(fs::read_to_string(self.root.join("reftable/tables.list"))?)
    }

    fn sync_refs_since(&self, before: Option<&BTreeSet<String>>) -> Result<String, StoreError> {
        let directory = self.root.join("reftable");
        let list = directory.join("tables.list");
        let content = fs::read_to_string(&list)?;
        for table in content.lines() {
            if before.is_none_or(|existing| !existing.contains(table)) {
                sync_file(&directory.join(table))?;
            }
        }
        sync_file(&list)?;
        sync_dir(&directory)?;
        sync_dir(&self.root)?;
        Ok(content)
    }

    fn repair_locked(&self, state: &mut PushDb) -> Result<Refs, StoreError> {
        let db = &mut state.conn;
        let pending = db
            .query_row(
                "SELECT id, git_pid FROM push_records WHERE repository = ?1 AND accepted = 0",
                [&self.name],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, u32>(1)?)),
            )
            .optional()?;
        if let Some((_, pid)) = pending {
            wait_for_git(pid)?;
            remove_if_exists(&self.root.join("reftable/tables.list.lock"))?;
        }
        cleanup_abandoned_quarantines(&self.root.join("objects"))?;
        let git_refs = self.git.list_refs()?.into_iter().collect::<Refs>();
        if let Some((id, _)) = pending {
            let updates = record_updates(db, id)?;
            match publication(&updates, &git_refs) {
                Publication::Published => {
                    self.sync_refs_since(None)?;
                    finish_push(db, &self.name, id, &updates, false)?;
                }
                Publication::Unpublished | Publication::Diverged => {
                    db.execute("DELETE FROM push_records WHERE id = ?1", [id])?;
                }
            }
        }
        let stored = stored_refs(db, &self.name)?;
        let drift = reconcile_refs(&stored, &git_refs);
        if !drift.is_empty() {
            let tx = db.transaction()?;
            tx.execute(
                "INSERT INTO push_records (repository, accepted) VALUES (?1, 1)",
                [&self.name],
            )?;
            write_updates(&tx, tx.last_insert_rowid(), &drift)?;
            apply_refs(&tx, &self.name, &drift)?;
            tx.commit()?;
        }
        state.last_tables_list = Some(self.read_tables_list()?);
        state.dirty = false;
        Ok(git_refs)
    }
}

fn inspect_and_scan_batch(
    mut command: Command,
    missing_input: &[u8],
    expected_count: usize,
    policy: &PushPolicy,
    matcher: &SecretMatcher,
) -> Result<Vec<String>, PushError> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("piped Git stdin");
    let stdout = child.stdout.take().expect("piped Git stdout");

    std::thread::scope(|scope| {
        let writer = scope.spawn(move || stdin.write_all(missing_input));
        let mut reader = BufReader::new(stdout);
        let mut header = String::new();
        let mut body = Vec::new();
        let mut commits = Vec::new();
        let mut seen = 0usize;
        let mut early_err: Option<PushError> = None;

        loop {
            header.clear();
            let read_bytes = match reader.read_line(&mut header) {
                Ok(n) => n,
                Err(error) => {
                    early_err = Some(error.into());
                    break;
                }
            };
            if read_bytes == 0 {
                break;
            }
            let line = header.trim_end_matches(['\r', '\n']);
            let mut fields = line.split_ascii_whitespace();
            let (Some(oid), Some(kind), Some(size_str)) =
                (fields.next(), fields.next(), fields.next())
            else {
                early_err = Some(backend("invalid object metadata from Git").into());
                break;
            };
            let size: u64 = match size_str.parse() {
                Ok(size) => size,
                Err(_) => {
                    early_err = Some(backend("invalid object size from Git").into());
                    break;
                }
            };
            if let Err(denial) = policy.check_object_size(size) {
                early_err = Some(denial.into());
                break;
            }
            let size_usize = match usize::try_from(size) {
                Ok(size) => size,
                Err(_) => {
                    early_err = Some(backend("object size exceeds addressable memory").into());
                    break;
                }
            };
            body.resize(size_usize, 0);
            if let Err(error) = reader.read_exact(&mut body) {
                early_err = Some(error.into());
                break;
            }
            let mut delimiter = [0u8; 1];
            if let Err(error) = reader.read_exact(&mut delimiter) {
                early_err = Some(error.into());
                break;
            }
            if delimiter[0] != b'\n' {
                early_err = Some(backend("unexpected delimiter from Git cat-file --batch").into());
                break;
            }
            if matcher.matches(&body) {
                early_err = Some(PolicyDenial::Secret.into());
                break;
            }
            if policy.require_signed_commits && kind == "commit" {
                commits.push(oid.to_owned());
            }
            seen += 1;
        }

        drop(reader);
        if let Some(error) = early_err {
            let _ = child.kill();
            let _ = child.wait();
            let _ = writer.join();
            return Err(error);
        }

        let output = child.wait_with_output()?;
        writer.join().expect("Git stdin writer panicked")?;
        checked(output)?;
        if seen != expected_count {
            return Err(backend("truncated output from Git cat-file --batch").into());
        }
        Ok(commits)
    })
}

fn verify_commits(
    isolated: &impl Fn(&[&str]) -> Command,
    oids: &[String],
) -> Result<(), PushError> {
    const CHUNK_SIZE: usize = 256;
    for chunk in oids.chunks(CHUNK_SIZE) {
        let mut command = isolated(&["verify-commit", "--raw", "--"]);
        command.args(chunk);
        if !command.output()?.status.success() {
            return Err(PolicyDenial::SignatureRequired.into());
        }
    }
    Ok(())
}

fn validate_updates(updates: &[RefUpdate]) -> Result<(), StoreError> {
    let mut names = BTreeSet::new();
    if updates.is_empty() {
        return Err(StoreError::InvalidInput("a push needs ref updates".into()));
    }
    for update in updates {
        if !names.insert(&update.name) || update.expected == update.new {
            return Err(StoreError::InvalidInput(
                "duplicate or unchanged ref update".into(),
            ));
        }
        for oid in update.expected.iter().chain(&update.new) {
            check_id(oid)?;
            if oid.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(StoreError::InvalidInput(
                    "expected a lowercase object ID".into(),
                ));
            }
        }
    }
    Ok(())
}

struct Quarantine {
    path: PathBuf,
    lock_path: PathBuf,
    lock: Option<File>,
}

impl Quarantine {
    fn new(objects: &Path) -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let base = format!("incoming-supremal-{}-{id}", std::process::id());
            let lock_path = objects.join(format!("{base}.lock"));
            let lock_file = match OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&lock_path)
            {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            };
            lock_file.lock()?;
            if !lock_path.try_exists()? {
                drop(lock_file);
                continue;
            }
            let path = objects.join(&base);
            let guard = Self {
                path,
                lock_path,
                lock: Some(lock_file),
            };
            fs::create_dir(&guard.path)?;
            fs::create_dir(guard.path.join("pack"))?;
            return Ok(guard);
        }
    }
}

impl Drop for Quarantine {
    fn drop(&mut self) {
        let _ = remove_quarantine(&self.path);
        drop(self.lock.take());
        let _ = remove_if_exists(&self.lock_path);
    }
}

fn cleanup_abandoned_quarantines(objects: &Path) -> io::Result<()> {
    let mut lock_files = Vec::new();
    for entry in fs::read_dir(objects)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with("incoming-") {
            continue;
        }
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            let lock_path = objects.join(format!("{name_str}.lock"));
            if lock_path.try_exists()? {
                let lock_file = match OpenOptions::new().read(true).write(true).open(&lock_path) {
                    Ok(file) => file,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error),
                };
                match lock_file.try_lock() {
                    Ok(()) => {
                        let _ = remove_quarantine(&entry.path());
                        drop(lock_file);
                        remove_if_exists(&lock_path)?;
                    }
                    Err(TryLockError::WouldBlock) => {
                        // Active concurrent quarantine: leave untouched.
                    }
                    Err(TryLockError::Error(error)) => return Err(error),
                }
            } else {
                remove_quarantine(&entry.path())?;
            }
        } else if file_type.is_file() && name_str.ends_with(".lock") {
            lock_files.push(entry.path());
        }
    }
    for lock_path in lock_files {
        let Some(name) = lock_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(dir_name) = name.strip_suffix(".lock") else {
            continue;
        };
        if objects.join(dir_name).try_exists()? {
            continue;
        }
        let lock_file = match OpenOptions::new().read(true).write(true).open(&lock_path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        match lock_file.try_lock() {
            Ok(()) => {
                drop(lock_file);
                remove_if_exists(&lock_path)?;
            }
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(error)) => return Err(error),
        }
    }
    Ok(())
}

fn remove_quarantine(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        fn clear_readonly(path: &Path) -> io::Result<()> {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    clear_readonly(&entry.path())?;
                } else if entry.file_type()?.is_file() {
                    let mut permissions = entry.metadata()?.permissions();
                    if permissions.readonly() {
                        permissions.set_readonly(false);
                        fs::set_permissions(entry.path(), permissions)?;
                    }
                }
            }
            Ok(())
        }
        clear_readonly(path)?;
    }
    fs::remove_dir_all(path)
}

#[derive(Default)]
struct Pack {
    files: Vec<String>,
    created: Vec<String>,
}

impl Pack {
    fn new(oid: &str) -> Self {
        Self {
            files: vec![format!("pack-{oid}.pack"), format!("pack-{oid}.idx")],
            created: Vec::new(),
        }
    }

    fn plan(&mut self, destination: &Path) -> io::Result<()> {
        for name in &self.files {
            if !destination.join(name).try_exists()? {
                self.created.push(name.clone());
            }
        }
        Ok(())
    }
}

fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn wait_for_git(pid: u32) -> Result<(), StoreError> {
    use std::time::{Duration, Instant};

    let started = Instant::now();
    let pid = pid.to_string();
    loop {
        #[cfg(windows)]
        let running = {
            let output = Command::new("tasklist")
                .args(["/NH", "/FO", "CSV", "/FI"])
                .arg(format!("PID eq {pid}"))
                .output()?;
            output.status.success()
                && String::from_utf8_lossy(&output.stdout)
                    .to_ascii_lowercase()
                    .contains("\"git.exe\"")
        };
        #[cfg(unix)]
        let running = {
            let output = Command::new("ps")
                .args(["-p", &pid, "-o", "stat=,comm="])
                .output()?;
            let output = String::from_utf8_lossy(&output.stdout);
            let mut fields = output.split_ascii_whitespace();
            fields.next().is_some_and(|state| !state.starts_with('Z'))
                && fields
                    .next()
                    .is_some_and(|name| name == "git" || name.ends_with("/git"))
        };
        if !running {
            return Ok(());
        }
        if started.elapsed() >= Duration::from_secs(5) {
            return Err(backend("interrupted Git ref transaction is still running"));
        }
        std::thread::park_timeout(Duration::from_millis(20));
    }
}

fn run_input(mut command: Command, input: &[u8]) -> Result<Vec<u8>, StoreError> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("piped Git stdin");
    std::thread::scope(|scope| {
        let write = scope.spawn(move || stdin.write_all(input));
        let output = checked(child.wait_with_output()?)?;
        write.join().expect("Git stdin writer panicked")?;
        Ok(output)
    })
}

struct RefTransaction {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl RefTransaction {
    fn spawn(mut command: Command) -> Result<Self, StoreError> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().expect("piped Git stdout"));
        Ok(Self {
            child,
            input,
            output,
        })
    }

    fn prepare(&mut self, updates: &[RefUpdate]) -> Result<(), StoreError> {
        self.input().write_all(b"start\n")?;
        self.expect("start: ok\n")?;
        for update in updates {
            match (&update.expected, &update.new) {
                (None, Some(new)) => writeln!(self.input(), "create {} {new}", update.name)?,
                (Some(old), Some(new)) => {
                    writeln!(self.input(), "update {} {new} {old}", update.name)?
                }
                (Some(old), None) => writeln!(self.input(), "delete {} {old}", update.name)?,
                _ => unreachable!("validated ref change"),
            }
        }
        self.input().write_all(b"prepare\n")?;
        self.expect("prepare: ok\n")
    }

    fn input(&mut self) -> &mut ChildStdin {
        self.input.as_mut().expect("open ref transaction")
    }

    fn expect(&mut self, expected: &str) -> Result<(), StoreError> {
        let mut response = String::new();
        self.output.read_line(&mut response)?;
        if response == expected {
            return Ok(());
        }
        let mut error = String::new();
        if let Some(stderr) = self.child.stderr.take() {
            BufReader::new(stderr).read_line(&mut error)?;
        }
        Err(backend(if error.is_empty() {
            format!("Git update-ref did not report {expected:?}")
        } else {
            error.trim_end().to_owned()
        }))
    }

    fn commit(mut self, sent: impl FnOnce()) -> Result<(), StoreError> {
        self.input().write_all(b"commit\n")?;
        drop(self.input.take());
        sent();
        self.expect("commit: ok\n")?;
        if !self.child.wait()?.success() {
            return Err(backend("Git update-ref exited unsuccessfully after commit"));
        }
        Ok(())
    }
}

impl Drop for RefTransaction {
    fn drop(&mut self) {
        if let Some(mut input) = self.input.take() {
            let _ = input.write_all(b"abort\n");
        }
        let _ = self.child.wait();
    }
}

fn has_pending_push(db: &Connection, repository: &str) -> Result<bool, StoreError> {
    let exists = db
        .query_row(
            "SELECT 1 FROM push_records WHERE repository = ?1 AND accepted = 0",
            [repository],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    Ok(exists)
}

fn stored_refs(db: &Connection, repository: &str) -> Result<Refs, StoreError> {
    let mut stmt = db.prepare("SELECT name, oid FROM repo_refs WHERE repository = ?1")?;
    Ok(stmt
        .query_map([repository], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?)
}

fn record_updates(db: &Connection, id: i64) -> Result<Vec<RefUpdate>, StoreError> {
    let mut stmt =
        db.prepare("SELECT name, old_oid, new_oid FROM push_record_refs WHERE push_id = ?1")?;
    Ok(stmt
        .query_map([id], |row| {
            Ok(RefUpdate {
                name: row.get(0)?,
                expected: row.get(1)?,
                new: row.get(2)?,
            })
        })?
        .collect::<Result<_, _>>()?)
}

fn write_updates(tx: &Transaction<'_>, id: i64, updates: &[RefUpdate]) -> rusqlite::Result<()> {
    let mut stmt = tx.prepare("INSERT INTO push_record_refs VALUES (?1, ?2, ?3, ?4)")?;
    for update in updates {
        stmt.execute(params![id, update.name, update.expected, update.new])?;
    }
    Ok(())
}

fn insert_intent(
    db: &mut Connection,
    repository: &str,
    actor: &str,
    updates: &[RefUpdate],
    git_pid: u32,
) -> Result<i64, StoreError> {
    let tx = db.transaction()?;
    tx.execute(
        "INSERT INTO push_records (repository, actor, accepted, git_pid) VALUES (?1, ?2, 0, ?3)",
        (repository, actor, git_pid),
    )?;
    let id = tx.last_insert_rowid();
    write_updates(&tx, id, updates)?;
    tx.commit()?;
    Ok(id)
}

fn apply_refs(
    tx: &Transaction<'_>,
    repository: &str,
    updates: &[RefUpdate],
) -> rusqlite::Result<()> {
    for update in updates {
        if let Some(new) = &update.new {
            tx.execute(
                "INSERT INTO repo_refs VALUES (?1, ?2, ?3)
                 ON CONFLICT (repository, name) DO UPDATE SET oid = excluded.oid",
                (repository, &update.name, new),
            )?;
        } else {
            tx.execute(
                "DELETE FROM repo_refs WHERE repository = ?1 AND name = ?2",
                (repository, &update.name),
            )?;
        }
    }
    Ok(())
}

fn finish_push(
    db: &mut Connection,
    repository: &str,
    id: i64,
    updates: &[RefUpdate],
    notify: bool,
) -> Result<(), StoreError> {
    let tx = db.transaction()?;
    tx.execute(
        "UPDATE push_records SET accepted = 1, git_pid = NULL WHERE id = ?1",
        [id],
    )?;
    apply_refs(&tx, repository, updates)?;
    tx.execute("INSERT INTO push_outbox VALUES (?1, 'index')", [id])?;
    if notify {
        tx.execute("INSERT INTO push_outbox VALUES (?1, 'notify')", [id])?;
    }
    tx.commit()?;
    Ok(())
}
