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
use forge_core::write_policy::{
    ActorRole, OverrideRequest, PolicyDecision, RefUpdate as PolicyRefUpdate, SecretScanResult,
    WritePath, evaluate_write, scan_blob_for_secrets,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::git_data::{
    backend, check_id, checked, lock_repository, output_str, sync_dir, sync_file,
};
use crate::roles::GitDataStore;
use crate::write_policy::{StoredWritePolicy, record_policy_audit_event_in_conn};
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
    WritePolicyRefused {
        ref_name: String,
        rule: String,
        reason: String,
        next_step: String,
        overridable: bool,
    },
    RefConflict(Vec<String>),
    Storage(StoreError),
    /// The transaction may already be visible; do not report a rejection.
    PublicationUncertain(StoreError),
}

/// Context for evaluating a push against a persisted [`StoredWritePolicy`] via `evaluate_write`.
pub struct WritePolicyPushContext<'a> {
    pub role: ActorRole,
    pub policy: &'a StoredWritePolicy,
    pub override_request: Option<OverrideRequest<'a>>,
    pub now_ms: i64,
}

impl fmt::Display for PushError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("push is not authorized"),
            Self::Policy(reason) => write!(f, "push denied by policy: {reason:?}"),
            Self::WritePolicyRefused {
                rule,
                reason,
                next_step,
                ..
            } => write!(
                f,
                "refused by rule '{rule}': {reason} (next step: {next_step})"
            ),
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

    pub fn push_with_write_policy(
        &self,
        authorizer: &impl PushAuthorizer,
        context: WritePolicyPushContext<'_>,
        request: PushRequest<'_>,
    ) -> Result<PushReceipt, PushError> {
        self.push_with_write_policy_and_checkpoints(authorizer, context, request, |_| Ok(()))
    }

    pub fn push_with_write_policy_and_checkpoints(
        &self,
        authorizer: &impl PushAuthorizer,
        context: WritePolicyPushContext<'_>,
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
            checked(walk.args(&targets).args(["--not", "--all"]).output()?)?;
        }

        let need_secret_scan = context.policy.scan_secrets_globally
            || updates.iter().any(|update| {
                context
                    .policy
                    .rules
                    .iter()
                    .find(|rule| rule.as_rule().matches(&update.name))
                    .is_some_and(|rule| rule.scan_secrets)
            });

        let (max_blob_bytes, secret_scan) =
            inspect_quarantined_pack(&self.git, &isolated, &quarantine.0, &pack, need_secret_scan);

        let push_bytes = Some(request.pack.len() as u64);
        for update in &updates {
            let (is_force_push, eval_err) = match (&update.expected, &update.new) {
                (Some(old), Some(new)) => {
                    if update.name.starts_with("refs/tags/") {
                        (true, None)
                    } else {
                        match isolated(&["merge-base", "--is-ancestor", old, new]).status() {
                            Ok(status) if status.code() == Some(0) => (false, None),
                            Ok(status) if status.code() == Some(1) => (true, None),
                            _ => (false, Some("could not evaluate fast-forward ancestry")),
                        }
                    }
                }
                _ => (false, None),
            };

            let matched_requires_sig = context
                .policy
                .rules
                .iter()
                .find(|rule| rule.as_rule().matches(&update.name))
                .is_some_and(|rule| rule.require_signature);

            let signatures_valid = if matched_requires_sig {
                if let Some(new_oid) = update.new.as_deref() {
                    verify_ref_commit_signatures(&isolated, new_oid)
                } else {
                    Some(true)
                }
            } else {
                None
            };

            let core_update = PolicyRefUpdate {
                ref_name: &update.name,
                old_oid: update.expected.as_deref(),
                new_oid: update.new.as_deref(),
                is_force_push,
                push_bytes,
                max_blob_bytes,
                signatures_valid,
                secret_scan,
                evaluation_error: eval_err,
            };

            let refused = context.policy.with_policy(|policy| {
                let (decision, audit) = evaluate_write(
                    WritePath::GitPush,
                    &access.actor,
                    context.role,
                    policy,
                    &core_update,
                    context.override_request,
                );
                let audit_res =
                    record_policy_audit_event_in_conn(&db, &self.name, &audit, context.now_ms);
                match (audit_res, decision) {
                    (Err(err), _) => Err(PushError::Storage(err)),
                    (Ok(_), PolicyDecision::Allow | PolicyDecision::AllowWithOverride { .. }) => {
                        Ok(None)
                    }
                    (Ok(_), PolicyDecision::Refuse(refusal)) => {
                        Ok(Some(PushError::WritePolicyRefused {
                            ref_name: update.name.clone(),
                            rule: refusal.rule.to_owned(),
                            reason: refusal.reason.to_owned(),
                            next_step: refusal.next_step.to_owned(),
                            overridable: refusal.overridable,
                        }))
                    }
                }
            })?;

            if let Some(err) = refused {
                return Err(err);
            }
        }
        point(PolicyChecked)?;

        self.publish_locked(
            &mut db,
            &access.actor,
            &quarantine,
            &objects,
            &isolated,
            &mut pack,
            updates,
            conflicts,
            &mut point,
        )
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

        self.publish_locked(
            &mut db,
            &access.actor,
            &quarantine,
            &objects,
            &isolated,
            &mut pack,
            updates,
            conflicts,
            &mut point,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_locked(
        &self,
        db: &mut Connection,
        actor: &str,
        quarantine: &Quarantine,
        objects: &Path,
        isolated: &impl Fn(&[&str]) -> Command,
        pack: &mut Pack,
        updates: Vec<RefUpdate>,
        conflicts: Vec<String>,
        point: &mut impl FnMut(PushCheckpoint) -> io::Result<()>,
    ) -> Result<PushReceipt, PushError> {
        use PushCheckpoint::*;
        let destination = objects.join("pack");
        pack.plan(&destination)?;
        point(WriteIntent)?;
        let mut transaction =
            RefTransaction::spawn(isolated(&["update-ref", "--no-deref", "--stdin"]))?;
        let id = insert_intent(db, &self.name, actor, &updates, transaction.child.id())?;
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
            sync_dir(objects)?;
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
                self.repair_locked(db)?;
                return Err(error);
            }
            Ok(()) => {}
        }

        let record_pending = point(RefsDurable).is_err()
            || point(Record).is_err()
            || finish_push(db, &self.name, id, &updates, true).is_err();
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

fn inspect_quarantined_pack(
    git: &BareGitDataStore,
    isolated: &impl Fn(&[&str]) -> Command,
    quarantine_dir: &Path,
    pack: &Pack,
    scan_secrets: bool,
) -> (Option<u64>, SecretScanResult<'static>) {
    let Some(index) = pack.files.last() else {
        return (Some(0), SecretScanResult::Clean);
    };
    let Ok(output) = isolated(&["verify-pack", "-v", "--"])
        .arg(quarantine_dir.join("pack").join(index))
        .output()
        .map_err(StoreError::from)
        .and_then(checked)
    else {
        return (
            None,
            if scan_secrets {
                SecretScanResult::Unavailable
            } else {
                SecretScanResult::Clean
            },
        );
    };
    let Ok(output_text) = output_str(&output) else {
        return (
            None,
            if scan_secrets {
                SecretScanResult::Unavailable
            } else {
                SecretScanResult::Clean
            },
        );
    };
    let mut packed_objects = BTreeSet::new();
    for line in output_text.lines() {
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
    let Ok(existing) = run_input(
        git.command(&["cat-file", "--batch-check"]),
        input.as_bytes(),
    ) else {
        return (
            None,
            if scan_secrets {
                SecretScanResult::Unavailable
            } else {
                SecretScanResult::Clean
            },
        );
    };
    let Ok(existing_text) = output_str(&existing) else {
        return (
            None,
            if scan_secrets {
                SecretScanResult::Unavailable
            } else {
                SecretScanResult::Clean
            },
        );
    };
    let mut missing = String::new();
    for line in existing_text.lines() {
        if let Some(oid) = line.strip_suffix(" missing") {
            missing.push_str(oid);
            missing.push('\n');
        }
    }
    if missing.is_empty() {
        return (Some(0), SecretScanResult::Clean);
    }
    let Ok(metadata) = run_input(isolated(&["cat-file", "--batch-check"]), missing.as_bytes())
    else {
        return (
            None,
            if scan_secrets {
                SecretScanResult::Unavailable
            } else {
                SecretScanResult::Clean
            },
        );
    };
    let Ok(metadata_text) = output_str(&metadata) else {
        return (
            None,
            if scan_secrets {
                SecretScanResult::Unavailable
            } else {
                SecretScanResult::Clean
            },
        );
    };
    let mut max_blob = 0u64;
    let mut scan_result = SecretScanResult::Clean;
    for line in metadata_text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let (Some(oid), Some(kind), Some(size_str)) = (fields.next(), fields.next(), fields.next())
        else {
            return (
                None,
                if scan_secrets {
                    SecretScanResult::Unavailable
                } else {
                    SecretScanResult::Clean
                },
            );
        };
        let Ok(size) = size_str.parse::<u64>() else {
            return (
                None,
                if scan_secrets {
                    SecretScanResult::Unavailable
                } else {
                    SecretScanResult::Clean
                },
            );
        };
        if kind == "blob" && size > max_blob {
            max_blob = size;
        }
        if scan_secrets && matches!(scan_result, SecretScanResult::Clean) && kind != "tree" {
            match isolated(&["cat-file", kind, oid])
                .output()
                .map_err(StoreError::from)
                .and_then(checked)
            {
                Ok(bytes) => {
                    let found = scan_blob_for_secrets(&bytes);
                    if !matches!(found, SecretScanResult::Clean) {
                        scan_result = found;
                    }
                }
                Err(_) => {
                    scan_result = SecretScanResult::Unavailable;
                }
            }
        }
    }
    (Some(max_blob), scan_result)
}

fn verify_ref_commit_signatures(
    isolated: &impl Fn(&[&str]) -> Command,
    new_oid: &str,
) -> Option<bool> {
    let output = isolated(&["rev-list", new_oid, "--not", "--all"])
        .output()
        .map_err(StoreError::from)
        .and_then(checked)
        .ok()?;
    let text = output_str(&output).ok()?;
    for oid in text.lines() {
        if check_id(oid).is_err() {
            return None;
        }
        let status = isolated(&["verify-commit", "--raw", oid]).output().ok()?;
        if !status.status.success() {
            return Some(false);
        }
    }
    Some(true)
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
