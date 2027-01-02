//! Durable publication for exclusively Supremal-managed, reftable-backed repositories.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::push::{
    PolicyDenial, Publication, PushAccess, PushPolicy, RefUpdate, Refs, publication, reconcile_refs,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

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

pub struct PushRepository {
    name: String,
    git: BareGitDataStore,
    root: PathBuf,
    db: Mutex<Connection>,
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
            db: Mutex::new(SqliteStore::open_transactional(database.as_ref())?),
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
        let _lock = lock_repository(&self.root)?;
        let mut db = self
            .db
            .lock()
            .map_err(|_| backend("push database lock poisoned"))?;
        let refs = self.repair_locked(&mut db)?;
        validate_updates(request.updates)?;

        point(CreateQuarantine)?;
        let quarantine = Quarantine::new(&self.root.join("objects"))?;
        let objects = self.root.join("objects");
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
                .env("GIT_OBJECT_DIRECTORY", &quarantine.0)
                .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", alternate);
            command
        };
        policy.check_pack_size(request.pack.len() as u64)?;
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

        policy.check_refs(&access, request.updates)?;
        let mut signature_verified = BTreeSet::new();
        if let Some(index) = pack.files.last() {
            let output = checked(
                isolated(&["verify-pack", "-v", "--"])
                    .arg(quarantine.0.join("pack").join(index))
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
            let input = packed_objects
                .iter()
                .map(|oid| format!("{oid}\n"))
                .collect::<String>();
            let existing = run_input(
                self.git.command(&["cat-file", "--batch-check"]),
                input.as_bytes(),
            )?;
            let mut missing = String::new();
            for line in output_str(&existing)?.lines() {
                if let Some(oid) = line.strip_suffix(" missing") {
                    missing.push_str(oid);
                    missing.push('\n');
                }
            }
            let metadata = run_input(isolated(&["cat-file", "--batch-check"]), missing.as_bytes())?;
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
                if !policy.secret_patterns.is_empty() {
                    let bytes = checked(isolated(&["cat-file", kind, oid]).output()?)?;
                    policy.check_content(&bytes)?;
                }
                if policy.require_signed_commits && kind == "commit" {
                    verify_commit(&isolated, oid)?;
                    signature_verified.insert(oid.to_owned());
                }
            }
        }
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
        for update in &updates {
            self.git.check_ref(&update.name)?;
        }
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
            let reachable = checked(walk.args(&targets).args(["--not", "--all"]).output()?)?;
            if policy.require_signed_commits {
                for oid in output_str(&reachable)?.lines() {
                    check_id(oid)?;
                    if signature_verified.contains(oid) {
                        continue;
                    }
                    let kind = checked(isolated(&["cat-file", "-t", oid]).output()?)?;
                    if output_str(&kind)?.trim_end() == "commit" {
                        verify_commit(&isolated, oid)?;
                    }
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
            &mut db,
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
                    let mut source = File::open(quarantine.0.join("pack").join(name))?;
                    let staged = quarantine.0.join(name);
                    let mut file = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&staged)?;
                    io::copy(&mut source, &mut file)?;
                    file.sync_all()?;
                    drop(file);
                    fs::hard_link(staged, &target)?;
                    installed.push(target.clone());
                }
                sync_file(&target)?;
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
            self.sync_refs().map_err(PushError::PublicationUncertain)?;
            Ok::<_, PushError>(())
        })();
        match publish {
            Err(error @ PushError::PublicationUncertain(_)) => return Err(error),
            Err(error) => {
                if !commit_attempted && !installed.is_empty() {
                    for path in installed.iter().rev() {
                        remove_if_exists(path)?;
                    }
                    sync_dir(&destination)?;
                }
                self.repair_locked(&mut db)?;
                return Err(error);
            }
            Ok(()) => {}
        }

        let record_pending = point(RefsDurable).is_err()
            || point(Record).is_err()
            || finish_push(&mut db, &self.name, id, &updates, true).is_err();
        if !record_pending {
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
        let mut db = self
            .db
            .lock()
            .map_err(|_| backend("push database lock poisoned"))?;
        self.repair_locked(&mut db).map(|_| ())
    }

    fn sync_refs(&self) -> Result<(), StoreError> {
        let directory = self.root.join("reftable");
        let list = directory.join("tables.list");
        for table in fs::read_to_string(&list)?.lines() {
            sync_file(&directory.join(table))?;
        }
        sync_file(&list)?;
        sync_dir(&directory)?;
        sync_dir(&self.root)?;
        Ok(())
    }

    fn repair_locked(&self, db: &mut Connection) -> Result<Refs, StoreError> {
        self.repair_locked_with(db, wait_for_git)
    }

    fn repair_locked_with(
        &self,
        db: &mut Connection,
        mut wait_for_pid: impl FnMut(u32) -> Result<(), StoreError>,
    ) -> Result<Refs, StoreError> {
        let pending = db
            .query_row(
                "SELECT id, git_pid FROM push_records WHERE repository = ?1 AND accepted = 0",
                [&self.name],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, u32>(1)?)),
            )
            .optional()?;
        if let Some((_, pid)) = pending {
            wait_for_pid(pid)?;
            remove_if_exists(&self.root.join("reftable/tables.list.lock"))?;
        }
        let objects = self.root.join("objects");
        for entry in fs::read_dir(&objects)? {
            let entry = entry?;
            if entry.file_type()?.is_dir()
                && entry.file_name().to_string_lossy().starts_with("incoming-")
            {
                remove_quarantine(&entry.path())?;
            }
        }
        let git_refs = self.git.list_refs()?.into_iter().collect::<Refs>();
        if let Some((id, _)) = pending {
            let updates = record_updates(db, id)?;
            match publication(&updates, &git_refs) {
                Publication::Published => {
                    self.sync_refs()?;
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
        Ok(git_refs)
    }
}

fn verify_commit(isolated: &impl Fn(&[&str]) -> Command, oid: &str) -> Result<(), PushError> {
    if !isolated(&["verify-commit", "--raw", oid])
        .output()?
        .status
        .success()
    {
        return Err(PolicyDenial::SignatureRequired.into());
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

struct Quarantine(PathBuf);

impl Quarantine {
    fn new(objects: &Path) -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = objects.join(format!("incoming-supremal-{}-{id}", std::process::id()));
        fs::create_dir(&path)?;
        let guard = Self(path);
        fs::create_dir(guard.0.join("pack"))?;
        Ok(guard)
    }
}

impl Drop for Quarantine {
    fn drop(&mut self) {
        let _ = remove_quarantine(&self.0);
    }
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
    wait_for_git_with(
        pid,
        crate::process::pid_is_alive,
        std::time::Duration::from_secs(5),
    )
}

fn wait_for_git_with(
    pid: u32,
    mut is_alive: impl FnMut(u32) -> bool,
    timeout: std::time::Duration,
) -> Result<(), StoreError> {
    use std::time::{Duration, Instant};

    let started = Instant::now();
    loop {
        if !is_alive(pid) {
            return Ok(());
        }
        if started.elapsed() >= timeout {
            return Err(backend("interrupted Git ref transaction is still running"));
        }
        std::thread::park_timeout(Duration::from_millis(20).min(timeout));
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "supremal-push-unit-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn wait_for_git_with_returns_ok_when_process_exits() {
        let mut checks = 0;
        let result = wait_for_git_with(
            42,
            |pid| {
                assert_eq!(pid, 42);
                checks += 1;
                checks < 2
            },
            Duration::from_secs(1),
        );
        assert!(result.is_ok(), "expected Ok after process exit: {result:?}");
        assert_eq!(checks, 2);
    }

    #[test]
    fn wait_for_git_with_times_out_when_probe_stays_live_or_inconclusive() {
        let mut checks = 0;
        let result = wait_for_git_with(
            42,
            |pid| {
                assert_eq!(pid, 42);
                checks += 1;
                true
            },
            Duration::from_millis(10),
        );
        match result {
            Err(StoreError::Backend { message, .. }) => {
                assert!(
                    message.contains("interrupted Git ref transaction is still running"),
                    "unexpected backend error: {message}"
                );
            }
            other => panic!("expected Backend timeout error, got {other:?}"),
        }
        assert!(checks >= 1);
    }

    #[test]
    fn repair_locked_preserves_reftable_lock_when_wait_for_git_errors() {
        let dir = TestDir::new("preserve-lock");
        let db_path = dir.0.join("store.db");
        let repo_path = dir.0.join("repo.git");
        let repo = PushRepository::open(&db_path, "repo", &repo_path).expect("open push repo");

        let lock_path = repo.root.join("reftable/tables.list.lock");
        fs::write(&lock_path, b"active-lock").expect("write reftable lock");

        let mut db = repo.db.lock().expect("lock db");
        let pending_id = insert_intent(&mut db, "repo", "alice", &[], 4242).expect("insert intent");

        let err = repo
            .repair_locked_with(&mut db, |pid| {
                assert_eq!(pid, 4242);
                wait_for_git_with(pid, |_| true, Duration::ZERO)
            })
            .expect_err("repair should fail closed when wait_for_git times out");
        assert!(matches!(err, StoreError::Backend { .. }), "got {err:?}");

        assert!(
            lock_path.exists(),
            "reftable/tables.list.lock must be preserved on wait_for_git error"
        );
        assert_eq!(
            fs::read(&lock_path).expect("read lock"),
            b"active-lock",
            "lock contents should remain untouched"
        );
        let still_pending: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM push_records WHERE id = ?1 AND accepted = 0",
                [pending_id],
                |row| row.get(0),
            )
            .expect("query pending record");
        assert_eq!(still_pending, 1);
    }
}
