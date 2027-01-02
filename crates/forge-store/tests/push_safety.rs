use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_core::push::{Publication, RefUpdate, Refs, publication, reconcile_refs};
use forge_core::write_policy::{
    ActorRole, AuditOutcome, OverrideRequest, RefProtectionRule, WritePath, WritePolicy,
};
use forge_store::push::{
    PushActor, PushAuthorizer, PushCheckpoint, PushError, PushRepository, PushRequest,
};
use forge_store::roles::{GitDataStore, GitObjectKind};
use forge_store::{BareGitDataStore, StoreError};
use rusqlite::Connection;

const MAIN: &str = "refs/heads/main";
const OTHER: &str = "refs/heads/other";

struct Access;

impl PushAuthorizer for Access {
    fn authorize(&self, repository: &str, credential: &str) -> Option<PushActor> {
        if repository != "repo" {
            return None;
        }
        let (actor, role) = match credential {
            "allowed" => ("test-actor", ActorRole::Contributor),
            "reader" => ("read-only-actor", ActorRole::Reader),
            "maintainer" => ("maintainer-actor", ActorRole::Maintainer),
            "owner" => ("owner-actor", ActorRole::Owner),
            _ => return None,
        };
        Some(PushActor {
            actor: actor.into(),
            role,
        })
    }
}

fn policy() -> WritePolicy<'static> {
    WritePolicy {
        rules: &[],
        default_max_push_bytes: Some(64 * 1024),
        default_max_blob_bytes: Some(64 * 1024),
        scan_secrets_globally: false,
        allow_owner_override: true,
    }
}

/// Build a synthetic GitHub-style token dynamically so source scanners do not flag test fixtures.
fn synthetic_secret() -> String {
    let mut token = String::from("ghp_");
    token.push_str("0123456789abcdef");
    token
}

struct Fixture {
    root: PathBuf,
    git: BareGitDataStore,
    repo: PushRepository,
    commit: String,
    next: String,
    pack: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = loop {
            let candidate = std::env::temp_dir().join(format!(
                "sup-push-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&candidate) {
                Ok(()) => break candidate,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create {}: {error}", candidate.display()),
            }
        };
        let git_dir = root.join("repo.git");
        let src_dir = root.join("source.git");
        let repo = PushRepository::open(root.join("store.db"), "repo", &git_dir).unwrap();
        let git = BareGitDataStore::open(&git_dir).unwrap();
        let src = BareGitDataStore::open(&src_dir).unwrap();
        let tree = git.write_object(GitObjectKind::Tree, b"").unwrap();
        let commit = git
            .write_object(GitObjectKind::Commit, &commit_data(&tree, "seed"))
            .unwrap();
        git.update_ref_if_expected(MAIN, None, &commit).unwrap();
        repo.repair_from_git().unwrap();
        let blob = src
            .write_object(GitObjectKind::Blob, b"example-pattern")
            .unwrap();
        let mut entry = b"100644 sample\0".to_vec();
        for i in (0..blob.len()).step_by(2) {
            entry.push(u8::from_str_radix(&blob[i..i + 2], 16).unwrap());
        }
        let tree = src.write_object(GitObjectKind::Tree, &entry).unwrap();
        let next = src
            .write_object(GitObjectKind::Commit, &commit_data(&tree, "second"))
            .unwrap();
        let mut child = command(&src_dir, &["pack-objects", "--stdout"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{next}\n{tree}\n{blob}").unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        Self {
            root,
            git,
            repo,
            commit,
            next,
            pack: output.stdout,
        }
    }

    fn updates(&self) -> [RefUpdate; 2] {
        [
            change(MAIN, Some(&self.commit), Some(&self.next)),
            change(OTHER, None, Some(&self.next)),
        ]
    }

    fn assert_unpublished(&self) {
        self.assert_refs_unpublished();
        assert!(self.git.read_object(&self.next).is_err());
        assert_eq!(
            fs::read_dir(self.root.join("repo.git/objects/pack"))
                .unwrap()
                .count(),
            0
        );
    }

    fn assert_refs_unpublished(&self) {
        assert_eq!(
            self.git.list_refs().unwrap(),
            [(MAIN.into(), self.commit.clone())]
        );
        assert_eq!(
            self.git.read_object(&self.commit).unwrap().kind,
            GitObjectKind::Commit
        );
        self.assert_consistent(1, 0);
    }

    fn assert_consistent(&self, records: i64, outbox: i64) {
        let dir = self.root.join("repo.git");
        let checked = command(&dir, &["fsck", "--strict", "--full"])
            .output()
            .unwrap();
        assert!(checked.status.success(), "{checked:?}");
        assert!(fs::read_dir(dir.join("objects")).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("incoming-")
        }));
        let conn = Connection::open(self.root.join("store.db")).unwrap();
        for (table, count) in [("push_records", records), ("push_outbox", outbox)] {
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                count
            );
        }
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM push_records WHERE accepted = 0",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        let mut stmt = conn
            .prepare("SELECT name, oid FROM repo_refs WHERE repository = 'repo'")
            .unwrap();
        let stored = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<Refs, _>>()
            .unwrap();
        let actual = self.git.list_refs().unwrap().into_iter().collect::<Refs>();
        assert_eq!(stored, actual);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn command(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new("git");
    command.arg("--git-dir").arg(dir).args(args);
    command
}

fn commit_data(tree: &str, message: &str) -> Vec<u8> {
    format!("tree {tree}\nauthor Sup Test <test@example.test> 1700000000 +0000\ncommitter Sup Test <test@example.test> 1700000000 +0000\n\n{message}\n").into_bytes()
}

fn change(name: &str, expected: Option<&str>, new: Option<&str>) -> RefUpdate {
    RefUpdate {
        name: name.into(),
        expected: expected.map(str::to_owned),
        new: new.map(str::to_owned),
    }
}

#[test]
fn publishes_and_deletes_refs_with_durable_records_and_outbox() {
    let fixture = Fixture::new();
    let receipt = fixture
        .repo
        .push(
            &Access,
            &policy(),
            PushRequest::new("allowed", &fixture.updates(), &fixture.pack),
        )
        .unwrap();
    assert_eq!(receipt.updated, [MAIN, OTHER]);
    assert!(receipt.conflicts.is_empty());
    assert!(!receipt.record_pending);
    assert_eq!(receipt.audit_events.len(), 2);
    assert!(receipt.audit_events.iter().all(|event| {
        event.write_path == WritePath::GitPush
            && event.actor == "test-actor"
            && event.outcome == AuditOutcome::Allowed
    }));
    assert_eq!(
        fixture.git.read_ref(MAIN).unwrap(),
        Some(fixture.next.clone())
    );
    assert_eq!(
        fixture.git.read_ref(OTHER).unwrap(),
        Some(fixture.next.clone())
    );
    fixture.assert_consistent(2, 2);
    fixture
        .repo
        .push(
            &Access,
            &policy(),
            PushRequest::new("allowed", &[change(OTHER, Some(&fixture.next), None)], &[]),
        )
        .unwrap();
    assert_eq!(fixture.git.read_ref(OTHER).unwrap(), None);
    fixture.assert_consistent(3, 4);
}

#[test]
fn rejects_bad_auth_bad_packs_policy_and_stale_updates_without_leaks() {
    let fixture = Fixture::new();
    let updates = fixture.updates();
    let request = |credential| PushRequest::new(credential, &updates, &fixture.pack);
    assert!(matches!(
        fixture.repo.push(&Access, &policy(), request("denied")),
        Err(PushError::Unauthorized)
    ));
    fixture.assert_unpublished();
    assert!(matches!(
        fixture
            .repo
            .push(&Access, &policy(), PushRequest::new("allowed", &[], &[])),
        Err(PushError::Storage(StoreError::InvalidInput(_)))
    ));
    fixture.assert_unpublished();
    assert!(
        fixture
            .repo
            .push(
                &Access,
                &policy(),
                PushRequest::new("allowed", &updates, b"bad pack")
            )
            .is_err()
    );
    fixture.assert_unpublished();
    const PROTECT_MAIN: [RefProtectionRule<'static>; 1] = [RefProtectionRule {
        name: "protect-main",
        pattern: MAIN,
        allow_direct_push: false,
        allow_force_push: false,
        allow_delete: false,
        require_signature: false,
        max_push_bytes: None,
        max_blob_bytes: None,
        scan_secrets: false,
    }];
    const REQUIRE_SIG_ALL: [RefProtectionRule<'static>; 1] = [RefProtectionRule {
        name: "require-signed",
        pattern: "refs/heads/*",
        allow_direct_push: true,
        allow_force_push: true,
        allow_delete: true,
        require_signature: true,
        max_push_bytes: None,
        max_blob_bytes: None,
        scan_secrets: false,
    }];
    for (p, expected_rule) in [
        (
            WritePolicy {
                rules: &PROTECT_MAIN,
                ..policy()
            },
            "protect-main",
        ),
        (
            WritePolicy {
                default_max_push_bytes: Some(1),
                ..policy()
            },
            "max-push-bytes",
        ),
        (
            WritePolicy {
                default_max_blob_bytes: Some(1),
                ..policy()
            },
            "max-blob-bytes",
        ),
        (
            WritePolicy {
                rules: &REQUIRE_SIG_ALL,
                ..policy()
            },
            "required-signature",
        ),
    ] {
        let Err(PushError::Policy {
            refusal,
            audit_events,
        }) = fixture.repo.push(&Access, &p, request("allowed"))
        else {
            panic!("expected policy refusal for rule {expected_rule}");
        };
        assert_eq!(refusal.rule, expected_rule);
        assert!(!refusal.reason.is_empty());
        assert!(!refusal.next_step.is_empty());
        assert!(audit_events.iter().any(|event| {
            event.write_path == WritePath::GitPush
                && event.actor == "test-actor"
                && event.outcome == AuditOutcome::Refused
                && event.rule == expected_rule
        }));
        fixture.assert_unpublished();
    }
    let stale = [change(MAIN, None, Some(&fixture.next)), updates[1].clone()];
    assert!(
        matches!(fixture.repo.push(&Access, &policy(), PushRequest::new("allowed", &stale, &fixture.pack)), Err(PushError::RefConflict(names)) if names == [MAIN])
    );
    fixture.assert_unpublished();

    let mut non_atomic = PushRequest::new("allowed", &stale, &fixture.pack);
    non_atomic.atomic = false;
    let receipt = fixture.repo.push(&Access, &policy(), non_atomic).unwrap();
    assert_eq!(receipt.conflicts, [MAIN]);
    assert_eq!(receipt.updated, [OTHER]);
    assert_eq!(
        fixture.git.read_ref(MAIN).unwrap(),
        Some(fixture.commit.clone())
    );
    fixture.assert_consistent(2, 2);
}

#[test]
fn exactly_one_of_fifty_clients_wins_each_round() {
    let fixture = Fixture::new();
    let tree = fixture.git.write_object(GitObjectKind::Tree, b"").unwrap();
    let mut previous = fixture.commit.clone();
    for round in 0..2 {
        let next = fixture
            .git
            .write_object(
                GitObjectKind::Commit,
                &commit_data(&tree, &format!("round-{round}")),
            )
            .unwrap();
        let updates = [change(MAIN, Some(&previous), Some(&next))];
        let gate = Barrier::new(50);
        let wins = std::thread::scope(|scope| {
            let handles = (0..50)
                .map(|_| {
                    scope.spawn(|| {
                        gate.wait();
                        fixture.repo.push(
                            &Access,
                            &policy(),
                            PushRequest::new("allowed", &updates, &[]),
                        )
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|handle| match handle.join().unwrap() {
                    Ok(receipt) => {
                        assert_eq!(receipt.updated, [MAIN]);
                        1
                    }
                    Err(PushError::RefConflict(names)) => {
                        assert_eq!(names, [MAIN]);
                        0
                    }
                    Err(error) => panic!("{error:?}"),
                })
                .sum::<usize>()
        });
        assert_eq!(wins, 1);
        assert_eq!(fixture.git.read_ref(MAIN).unwrap(), Some(next.clone()));
        previous = next;
        fixture.assert_consistent(2 + round, 2 + round * 2);
    }
}

#[test]
fn disk_full_is_clean_before_commit_and_repairable_after_commit() {
    use PushCheckpoint::*;
    let fixture = Fixture::new();
    for (checkpoint, occurrences) in [
        (CreateQuarantine, 1),
        (ReceivePack, 1),
        (WriteIntent, 1),
        (PrepareRefs, 1),
        (RefsPrepared, 1),
        (PromoteObject, 1),
        (PromoteObject, 2),
        (ObjectsDurable, 1),
        (CommitRefs, 1),
    ] {
        let mut reached = 0;
        let result = fixture.repo.push_with_checkpoints(
            &Access,
            &policy(),
            PushRequest::new("allowed", &fixture.updates(), &fixture.pack),
            |at| {
                reached += usize::from(at == checkpoint);
                if at == checkpoint && reached == occurrences {
                    Err(io::ErrorKind::StorageFull.into())
                } else {
                    Ok(())
                }
            },
        );
        assert!(
            matches!(result, Err(PushError::Storage(StoreError::DiskFull { .. }))),
            "{checkpoint:?}: {result:?}"
        );
        fixture.assert_unpublished();
    }
    let receipt = fixture
        .repo
        .push_with_checkpoints(
            &Access,
            &policy(),
            PushRequest::new("allowed", &fixture.updates(), &fixture.pack),
            |at| {
                if at == Record {
                    Err(io::ErrorKind::StorageFull.into())
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
    assert!(receipt.record_pending);
    PushRepository::open(
        fixture.root.join("store.db"),
        "repo",
        fixture.root.join("repo.git"),
    )
    .unwrap();
    fixture.assert_consistent(2, 1);
}

#[test]
fn signed_push_rejects_stored_unsigned_commits_even_if_they_are_in_the_pack() {
    let fixture = Fixture::new();
    let tree = fixture.git.write_object(GitObjectKind::Tree, b"").unwrap();
    let stored = fixture
        .git
        .write_object(GitObjectKind::Commit, &commit_data(&tree, "unreachable"))
        .unwrap();
    let mut child = command(
        &fixture.root.join("repo.git"),
        &["pack-objects", "--stdout"],
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .spawn()
    .unwrap();
    writeln!(child.stdin.take().unwrap(), "{stored}").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    const SIGNED_HEADS: [RefProtectionRule<'static>; 1] = [RefProtectionRule {
        name: "signed-heads",
        pattern: "refs/heads/*",
        allow_direct_push: true,
        allow_force_push: true,
        allow_delete: true,
        require_signature: true,
        max_push_bytes: None,
        max_blob_bytes: None,
        scan_secrets: false,
    }];
    let policy = WritePolicy {
        rules: &SIGNED_HEADS,
        ..policy()
    };
    let updates = [change(OTHER, None, Some(&stored))];
    for pack in [&[][..], output.stdout.as_slice()] {
        let Err(PushError::Policy {
            refusal,
            audit_events,
        }) = fixture.repo.push(
            &Access,
            &policy,
            PushRequest::new("allowed", &updates, pack),
        )
        else {
            panic!("expected required-signature policy refusal");
        };
        assert_eq!(refusal.rule, "required-signature");
        assert!(refusal.overridable);
        assert_eq!(audit_events.len(), 1);
        assert_eq!(audit_events[0].outcome, AuditOutcome::Refused);
        assert_eq!(audit_events[0].rule, "required-signature");
        assert!(fixture.git.read_ref(OTHER).unwrap().is_none());
    }
    fixture.assert_consistent(1, 0);
}

#[test]
fn thin_push_can_remove_a_pattern_from_an_existing_delta_base() {
    let fixture = Fixture::new();
    let dir = fixture.root.join("repo.git");
    let src_dir = fixture.root.join("source.git");
    let src = BareGitDataStore::open(&src_dir).unwrap();
    let clean: String = (0..500)
        .map(|i| format!("line {i:04}: enough data for delta reuse\n"))
        .collect();
    let mut dirty = clean.clone();
    dirty.insert_str(clean.len() / 2, &synthetic_secret());
    let tree_with_blob = |git: &BareGitDataStore, content: &str| {
        let blob = git
            .write_object(GitObjectKind::Blob, content.as_bytes())
            .unwrap();
        let mut entry = b"100644 sample\0".to_vec();
        for i in (0..blob.len()).step_by(2) {
            entry.push(u8::from_str_radix(&blob[i..i + 2], 16).unwrap());
        }
        git.write_object(GitObjectKind::Tree, &entry).unwrap()
    };
    let base_tree = tree_with_blob(&fixture.git, &dirty);
    assert_eq!(tree_with_blob(&src, &dirty), base_tree);
    let base_data = commit_data(&base_tree, "dirty base");
    let base = fixture
        .git
        .write_object(GitObjectKind::Commit, &base_data)
        .unwrap();
    assert_eq!(
        src.write_object(GitObjectKind::Commit, &base_data).unwrap(),
        base
    );
    fixture
        .git
        .update_ref_if_expected(MAIN, Some(&fixture.commit), &base)
        .unwrap();
    let clean_tree = tree_with_blob(&src, &clean);
    let new_data = String::from_utf8(commit_data(&clean_tree, "remove pattern")).unwrap();
    let new_data = new_data.replacen('\n', &format!("\nparent {base}\n"), 1);
    let new = src
        .write_object(GitObjectKind::Commit, new_data.as_bytes())
        .unwrap();
    let mut child = command(&src_dir, &["pack-objects", "--stdout", "--thin", "--revs"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{new}\n^{base}").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let pack = output.stdout;
    assert_eq!(&pack[8..12], &3_u32.to_be_bytes());
    assert!(
        pack.len() < 2048,
        "expected the clean blob to be delta-compressed"
    );
    let policy = WritePolicy {
        scan_secrets_globally: true,
        ..policy()
    };
    let receipt = fixture
        .repo
        .push(
            &Access,
            &policy,
            PushRequest::new("allowed", &[change(MAIN, Some(&base), Some(&new))], &pack),
        )
        .unwrap();
    assert_eq!(receipt.audit_events.len(), 1);
    assert_eq!(receipt.audit_events[0].outcome, AuditOutcome::Allowed);
    let promoted = fs::read_dir(dir.join("objects/pack"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|x| x == "pack"))
        .unwrap();
    assert_eq!(
        &fs::read(promoted).unwrap()[8..12],
        &4_u32.to_be_bytes(),
        "Git appended the existing delta base"
    );
    fixture.assert_consistent(3, 2);
}

#[test]
fn recovery_keeps_objects_used_after_refs_are_edited() {
    let fixture = Fixture::new();
    let receipt = fixture
        .repo
        .push_with_checkpoints(
            &Access,
            &policy(),
            PushRequest::new("allowed", &fixture.updates(), &fixture.pack),
            |at| {
                if at == PushCheckpoint::Record {
                    Err(io::ErrorKind::StorageFull.into())
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
    assert!(receipt.record_pending);
    let saved = "refs/heads/saved";
    fixture
        .git
        .update_ref_if_expected(saved, None, &fixture.next)
        .unwrap();
    fixture
        .git
        .update_ref_if_expected(MAIN, Some(&fixture.next), &fixture.commit)
        .unwrap();
    let git = fixture.root.join("repo.git");
    assert!(
        command(&git, &["update-ref", "-d", OTHER, &fixture.next])
            .status()
            .unwrap()
            .success()
    );

    fixture.repo.repair_from_git().unwrap();
    assert_eq!(
        fixture.git.read_object(&fixture.next).unwrap().kind,
        GitObjectKind::Commit
    );
    fixture.assert_consistent(2, 0);
}

#[test]
fn recovery_leaves_unreferenced_promoted_objects_for_git_maintenance() {
    let fixture = Fixture::new();
    let receipt = fixture
        .repo
        .push_with_checkpoints(
            &Access,
            &policy(),
            PushRequest::new("allowed", &fixture.updates(), &fixture.pack),
            |at| {
                if at == PushCheckpoint::Record {
                    Err(io::ErrorKind::StorageFull.into())
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
    assert!(receipt.record_pending);
    fixture
        .git
        .update_ref_if_expected(MAIN, Some(&fixture.next), &fixture.commit)
        .unwrap();
    assert!(
        command(
            &fixture.root.join("repo.git"),
            &["update-ref", "-d", OTHER, &fixture.next],
        )
        .status()
        .unwrap()
        .success()
    );

    fixture.repo.repair_from_git().unwrap();
    fixture.assert_refs_unpublished();
    assert_eq!(
        fixture.git.read_object(&fixture.next).unwrap().kind,
        GitObjectKind::Commit
    );
}

#[test]
fn recovery_reconciles_divergent_refs_and_allows_another_push() {
    let fixture = Fixture::new();
    let receipt = fixture
        .repo
        .push_with_checkpoints(
            &Access,
            &policy(),
            PushRequest::new("allowed", &fixture.updates(), &fixture.pack),
            |at| {
                if at == PushCheckpoint::Record {
                    Err(io::ErrorKind::StorageFull.into())
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
    assert!(receipt.record_pending);
    fixture
        .git
        .update_ref_if_expected(MAIN, Some(&fixture.next), &fixture.commit)
        .unwrap();

    fixture.repo.repair_from_git().unwrap();
    fixture.assert_consistent(2, 0);
    fixture
        .repo
        .push(
            &Access,
            &policy(),
            PushRequest::new(
                "allowed",
                &[change(MAIN, Some(&fixture.commit), Some(&fixture.next))],
                &[],
            ),
        )
        .unwrap();
    fixture.assert_consistent(3, 2);
}

#[test]
fn crash_child() {
    let Some(root) = std::env::var_os("SUP_PUSH_CRASH_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let repo = PushRepository::open(root.join("store.db"), "repo", root.join("repo.git")).unwrap();
    let git = BareGitDataStore::open(root.join("repo.git")).unwrap();
    let previous = git.read_ref(MAIN).unwrap().unwrap();
    let next = fs::read_to_string(root.join("next")).unwrap();
    let pack = fs::read(root.join("input.pack")).unwrap();
    let checkpoint = std::env::var("SUP_PUSH_CRASH_AT").unwrap();
    let mut promoted = 0;
    repo.push_with_checkpoints(
        &Access,
        &policy(),
        PushRequest::new(
            "allowed",
            &[
                change(MAIN, Some(&previous), Some(&next)),
                change(OTHER, None, Some(&next)),
            ],
            &pack,
        ),
        |at| {
            promoted += usize::from(at == PushCheckpoint::PromoteObject);
            if format!("{at:?}") == checkpoint || (checkpoint == "SecondObject" && promoted == 2) {
                std::process::exit(86);
            }
            Ok(())
        },
    )
    .unwrap();
    panic!("crash checkpoint not reached: {checkpoint}");
}

fn crash_fixture(fixture: &Fixture, checkpoint: &str, accepted: bool, recorded: bool) {
    fs::write(fixture.root.join("next"), &fixture.next).unwrap();
    fs::write(fixture.root.join("input.pack"), &fixture.pack).unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_child"])
        .env("SUP_PUSH_CRASH_ROOT", &fixture.root)
        .env("SUP_PUSH_CRASH_AT", checkpoint)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(86), "{checkpoint}: {result:?}");
    PushRepository::open(
        fixture.root.join("store.db"),
        "repo",
        fixture.root.join("repo.git"),
    )
    .unwrap();
    if accepted {
        assert_eq!(
            fixture.git.read_ref(MAIN).unwrap(),
            Some(fixture.next.clone())
        );
        assert_eq!(
            fixture.git.read_ref(OTHER).unwrap(),
            Some(fixture.next.clone())
        );
        fixture.assert_consistent(2, if recorded { 2 } else { 1 });
    } else if matches!(checkpoint, "SecondObject" | "ObjectsDurable" | "CommitRefs") {
        fixture.assert_refs_unpublished();
    } else {
        fixture.assert_unpublished();
    }
}

#[test]
fn process_stops_before_publication() {
    let fixture = Fixture::new();
    for checkpoint in [
        "Authenticated",
        "CreateQuarantine",
        "ReceivePack",
        "Quarantined",
        "PolicyChecked",
        "WriteIntent",
    ] {
        crash_fixture(&fixture, checkpoint, false, false);
    }
}

#[test]
fn process_stops_during_publication() {
    for checkpoint in [
        "PrepareRefs",
        "RefsPrepared",
        "SecondObject",
        "ObjectsDurable",
        "CommitRefs",
    ] {
        crash_fixture(&Fixture::new(), checkpoint, false, false);
    }
}

#[test]
fn process_stops_after_publication() {
    for (checkpoint, recorded) in [
        ("CommitSent", false),
        ("RefsDurable", false),
        ("Record", false),
        ("Recorded", true),
    ] {
        crash_fixture(&Fixture::new(), checkpoint, true, recorded);
    }
}

#[test]
fn ten_thousand_randomized_restart_states() {
    // The subprocess tests exercise each checkpoint on Git and SQLite. Vary
    // ref creation, deletion and replacement in the same repair planner here.
    let mut seed = 0x0859_9cf8_b12d_37a5_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut stops = [0; 14];
    for _ in 0..10_000 {
        let stop = (next() % stops.len() as u64) as usize;
        stops[stop] += 1;
        let mut git = Refs::new();
        let mut proposed = Refs::new();
        let mut durable_objects = std::collections::BTreeSet::new();
        for name in [MAIN, OTHER] {
            if !next().is_multiple_of(3) {
                let oid = format!("{:040x}", next());
                durable_objects.insert(oid.clone());
                git.insert(name.to_owned(), oid);
            }
            if !next().is_multiple_of(3) {
                proposed.insert(name.to_owned(), format!("{:040x}", next()));
            }
        }
        if proposed == git {
            proposed.insert(MAIN.to_owned(), format!("{:040x}", next()));
        }
        let intent = reconcile_refs(&git, &proposed);
        let mut stored = git.clone();
        let mut accepted = stop == 13;
        if stop >= 9 {
            durable_objects.extend(proposed.values().cloned());
        }
        if stop >= 11 {
            git = proposed;
        }
        if accepted {
            stored = git.clone();
        }
        if stop >= 6 && !accepted {
            match publication(&intent, &git) {
                Publication::Published => {
                    for update in reconcile_refs(&stored, &git) {
                        if let Some(oid) = update.new {
                            stored.insert(update.name, oid);
                        } else {
                            stored.remove(&update.name);
                        }
                    }
                    accepted = true;
                }
                Publication::Unpublished => (),
                Publication::Diverged => panic!("partial ref publication"),
            }
        }
        assert!(git.values().all(|oid| durable_objects.contains(oid)));
        assert_eq!(git, stored);
        assert_eq!(accepted, stop >= 11);
    }
    assert!(stops.into_iter().all(|count| count > 0));
}

fn pack_single_commit(
    src_dir: &Path,
    src: &BareGitDataStore,
    blob_content: &[u8],
    parent: Option<&str>,
    message: &str,
) -> (String, Vec<u8>) {
    let blob = src.write_object(GitObjectKind::Blob, blob_content).unwrap();
    let mut entry = b"100644 file.txt\0".to_vec();
    for i in (0..blob.len()).step_by(2) {
        entry.push(u8::from_str_radix(&blob[i..i + 2], 16).unwrap());
    }
    let tree = src.write_object(GitObjectKind::Tree, &entry).unwrap();
    let mut data = String::from_utf8(commit_data(&tree, message)).unwrap();
    if let Some(parent) = parent {
        data = data.replacen('\n', &format!("\nparent {parent}\n"), 1);
    }
    let commit = src
        .write_object(GitObjectKind::Commit, data.as_bytes())
        .unwrap();
    let mut child = command(src_dir, &["pack-objects", "--stdout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{commit}\n{tree}\n{blob}").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    (commit, output.stdout)
}

#[test]
fn write_policy_prefix_globs_block_direct_force_and_delete_pushes() {
    let fixture = Fixture::new();
    let src_dir = fixture.root.join("source.git");
    let src = BareGitDataStore::open(&src_dir).unwrap();
    let release_ref = "refs/heads/release/1.0";

    // Seed release/1.0 with an initial commit.
    let (base_oid, base_pack) = pack_single_commit(&src_dir, &src, b"v1", None, "release base");
    let seed_receipt = fixture
        .repo
        .push(
            &Access,
            &policy(),
            PushRequest::new(
                "allowed",
                &[change(release_ref, None, Some(&base_oid))],
                &base_pack,
            ),
        )
        .unwrap();
    assert_eq!(seed_receipt.audit_events.len(), 1);
    assert_eq!(seed_receipt.audit_events[0].outcome, AuditOutcome::Allowed);

    // Fast-forward child of base_oid, plus an unrelated commit for force-push testing.
    let (ff_oid, ff_pack) =
        pack_single_commit(&src_dir, &src, b"v1.1", Some(&base_oid), "release ff");
    let (diverged_oid, diverged_pack) =
        pack_single_commit(&src_dir, &src, b"v1-alt", None, "release diverged");

    // 1. Prefix rule blocking direct pushes refuses fast-forward push.
    const NO_DIRECT_RELEASE: [RefProtectionRule<'static>; 1] = [RefProtectionRule {
        name: "protect-release-direct",
        pattern: "refs/heads/release/*",
        allow_direct_push: false,
        allow_force_push: false,
        allow_delete: false,
        require_signature: false,
        max_push_bytes: None,
        max_blob_bytes: None,
        scan_secrets: false,
    }];
    let direct_policy = WritePolicy {
        rules: &NO_DIRECT_RELEASE,
        ..policy()
    };
    let Err(PushError::Policy {
        refusal,
        audit_events,
    }) = fixture.repo.push(
        &Access,
        &direct_policy,
        PushRequest::new(
            "allowed",
            &[change(release_ref, Some(&base_oid), Some(&ff_oid))],
            &ff_pack,
        ),
    )
    else {
        panic!("expected direct push refusal on release/*");
    };
    assert_eq!(refusal.rule, "protect-release-direct");
    assert!(refusal.reason.contains("direct updates"));
    assert!(refusal.overridable);
    assert_eq!(audit_events.len(), 1);
    assert_eq!(audit_events[0].write_path, WritePath::GitPush);
    assert_eq!(audit_events[0].ref_name, release_ref);
    assert_eq!(audit_events[0].outcome, AuditOutcome::Refused);
    assert_eq!(
        fixture.git.read_ref(release_ref).unwrap(),
        Some(base_oid.clone())
    );

    // 2. Prefix rule allowing direct pushes but blocking force-push and delete.
    const NO_FORCE_OR_DELETE_RELEASE: [RefProtectionRule<'static>; 1] = [RefProtectionRule {
        name: "protect-release-history",
        pattern: "refs/heads/release/*",
        allow_direct_push: true,
        allow_force_push: false,
        allow_delete: false,
        require_signature: false,
        max_push_bytes: None,
        max_blob_bytes: None,
        scan_secrets: false,
    }];
    let history_policy = WritePolicy {
        rules: &NO_FORCE_OR_DELETE_RELEASE,
        ..policy()
    };

    // Force push is refused.
    let Err(PushError::Policy {
        refusal,
        audit_events,
    }) = fixture.repo.push(
        &Access,
        &history_policy,
        PushRequest::new(
            "allowed",
            &[change(release_ref, Some(&base_oid), Some(&diverged_oid))],
            &diverged_pack,
        ),
    )
    else {
        panic!("expected force-push refusal on release/*");
    };
    assert_eq!(refusal.rule, "protect-release-history");
    assert!(refusal.reason.contains("force-pushing"));
    assert_eq!(audit_events[0].outcome, AuditOutcome::Refused);

    // Delete is refused.
    let Err(PushError::Policy {
        refusal,
        audit_events,
    }) = fixture.repo.push(
        &Access,
        &history_policy,
        PushRequest::new(
            "allowed",
            &[change(release_ref, Some(&base_oid), None)],
            &[],
        ),
    )
    else {
        panic!("expected delete refusal on release/*");
    };
    assert_eq!(refusal.rule, "protect-release-history");
    assert!(refusal.reason.contains("deleting"));
    assert_eq!(audit_events[0].outcome, AuditOutcome::Refused);

    // Fast-forward direct push succeeds and emits Allowed audit event.
    let receipt = fixture
        .repo
        .push(
            &Access,
            &history_policy,
            PushRequest::new(
                "allowed",
                &[change(release_ref, Some(&base_oid), Some(&ff_oid))],
                &ff_pack,
            ),
        )
        .unwrap();
    assert_eq!(receipt.updated, [release_ref]);
    assert_eq!(receipt.audit_events.len(), 1);
    assert_eq!(receipt.audit_events[0].outcome, AuditOutcome::Allowed);
    assert_eq!(fixture.git.read_ref(release_ref).unwrap(), Some(ff_oid));
}

#[test]
fn write_policy_rejects_secrets_via_scan_blob_for_secrets() {
    let fixture = Fixture::new();
    let src_dir = fixture.root.join("source.git");
    let src = BareGitDataStore::open(&src_dir).unwrap();
    let secret_payload = format!("token = {}\n", synthetic_secret());
    let (commit_oid, pack) = pack_single_commit(
        &src_dir,
        &src,
        secret_payload.as_bytes(),
        None,
        "add leaked credential",
    );
    let scan_policy = WritePolicy {
        scan_secrets_globally: true,
        ..policy()
    };
    let Err(PushError::Policy {
        refusal,
        audit_events,
    }) = fixture.repo.push(
        &Access,
        &scan_policy,
        PushRequest::new("allowed", &[change(OTHER, None, Some(&commit_oid))], &pack),
    )
    else {
        panic!("expected secret-scan policy refusal");
    };
    assert_eq!(refusal.rule, "secret-github-token");
    assert!(refusal.overridable);
    assert_eq!(audit_events.len(), 1);
    assert_eq!(audit_events[0].write_path, WritePath::GitPush);
    assert_eq!(audit_events[0].outcome, AuditOutcome::Refused);
    assert_eq!(audit_events[0].rule, "secret-github-token");
    fixture.assert_unpublished();
}

#[test]
fn write_policy_owner_override_requires_reason_and_emits_overridden_audit() {
    let fixture = Fixture::new();
    const PROTECT_RELEASE: [RefProtectionRule<'static>; 1] = [RefProtectionRule {
        name: "protect-release",
        pattern: "refs/heads/release/*",
        allow_direct_push: false,
        allow_force_push: false,
        allow_delete: false,
        require_signature: false,
        max_push_bytes: None,
        max_blob_bytes: None,
        scan_secrets: false,
    }];
    let release_policy = WritePolicy {
        rules: &PROTECT_RELEASE,
        allow_owner_override: true,
        ..policy()
    };
    let release_ref = "refs/heads/release/2.0";
    let updates = [change(release_ref, None, Some(&fixture.next))];

    // Read-only actor is refused before quarantine with write-permission.
    let mut quarantine_created = false;
    let Err(PushError::Policy {
        refusal,
        audit_events,
    }) = fixture.repo.push_with_checkpoints(
        &Access,
        &release_policy,
        PushRequest::new("reader", &updates, &fixture.pack),
        |at| {
            if at == PushCheckpoint::CreateQuarantine {
                quarantine_created = true;
            }
            Ok(())
        },
    )
    else {
        panic!("expected read-only actor refusal");
    };
    assert!(!quarantine_created);
    assert_eq!(refusal.rule, "write-permission");
    assert!(!refusal.overridable);
    assert_eq!(audit_events[0].outcome, AuditOutcome::Refused);
    assert_eq!(audit_events[0].actor, "read-only-actor");
    fixture.assert_unpublished();

    // Non-owner cannot override even with a reason.
    let Err(PushError::Policy { refusal, .. }) = fixture.repo.push(
        &Access,
        &release_policy,
        PushRequest::new("maintainer", &updates, &fixture.pack).with_override(OverrideRequest {
            reason: "not an owner",
        }),
    ) else {
        panic!("expected maintainer override refusal");
    };
    assert_eq!(refusal.rule, "protect-release");
    fixture.assert_unpublished();

    // Owner with empty/whitespace reason is refused with override-reason-required.
    let Err(PushError::Policy {
        refusal,
        audit_events,
    }) = fixture.repo.push(
        &Access,
        &release_policy,
        PushRequest::new("owner", &updates, &fixture.pack)
            .with_override(OverrideRequest { reason: "   " }),
    )
    else {
        panic!("expected empty override reason refusal");
    };
    assert_eq!(refusal.rule, "override-reason-required");
    assert!(!refusal.overridable);
    assert_eq!(audit_events[0].outcome, AuditOutcome::Refused);
    assert_eq!(audit_events[0].rule, "override-reason-required");
    fixture.assert_unpublished();

    // Owner with a non-empty reason succeeds and records AuditOutcome::Overridden.
    let receipt = fixture
        .repo
        .push(
            &Access,
            &release_policy,
            PushRequest::new("owner", &updates, &fixture.pack).with_override(OverrideRequest {
                reason: "  emergency hotfix  ",
            }),
        )
        .unwrap();
    assert_eq!(receipt.updated, [release_ref]);
    assert_eq!(receipt.audit_events.len(), 1);
    assert_eq!(receipt.audit_events[0].write_path, WritePath::GitPush);
    assert_eq!(receipt.audit_events[0].actor, "owner-actor");
    assert_eq!(receipt.audit_events[0].ref_name, release_ref);
    assert_eq!(receipt.audit_events[0].outcome, AuditOutcome::Overridden);
    assert_eq!(receipt.audit_events[0].rule, "protect-release");
    assert_eq!(receipt.audit_events[0].detail, "emergency hotfix");
    assert_eq!(
        fixture.git.read_ref(release_ref).unwrap(),
        Some(fixture.next.clone())
    );
}

#[test]
fn write_policy_fast_rejects_oversized_pack_before_index_pack() {
    let fixture = Fixture::new();
    let tight_policy = WritePolicy {
        default_max_push_bytes: Some(1),
        ..policy()
    };
    let mut receive_pack_reached = false;
    let Err(PushError::Policy {
        refusal,
        audit_events,
    }) = fixture.repo.push_with_checkpoints(
        &Access,
        &tight_policy,
        PushRequest::new("allowed", &fixture.updates(), &fixture.pack),
        |at| {
            if at == PushCheckpoint::ReceivePack {
                receive_pack_reached = true;
            }
            Ok(())
        },
    )
    else {
        panic!("expected max-push-bytes refusal");
    };
    assert!(
        !receive_pack_reached,
        "oversized pack must be rejected before index-pack"
    );
    assert_eq!(refusal.rule, "max-push-bytes");
    assert!(refusal.overridable);
    assert_eq!(audit_events[0].outcome, AuditOutcome::Refused);
    assert_eq!(audit_events[0].rule, "max-push-bytes");
    fixture.assert_unpublished();
}

#[test]
fn write_policy_fails_closed_when_signature_verifier_or_pack_inspection_fails() {
    let fixture = Fixture::new();
    let repo_dir = fixture.root.join("repo.git");
    let src_dir = fixture.root.join("source.git");
    let src = BareGitDataStore::open(&src_dir).unwrap();

    // Part 1: Signature verifier cannot execute -> fail closed (non-overridable even for owner).
    let tree = src.write_object(GitObjectKind::Tree, b"").unwrap();
    let signed_commit_bytes = format!(
        "tree {tree}\nauthor Sup Test <test@example.test> 1700000000 +0000\ncommitter Sup Test <test@example.test> 1700000000 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n fake-signature-body\n -----END PGP SIGNATURE-----\n\nsigned commit\n"
    );
    let signed_oid = src
        .write_object(GitObjectKind::Commit, signed_commit_bytes.as_bytes())
        .unwrap();
    let mut child = command(&src_dir, &["pack-objects", "--stdout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{signed_oid}\n{tree}").unwrap();
    let pack = child.wait_with_output().unwrap().stdout;

    let missing_verifier = fixture
        .root
        .join("nonexistent-gpg-verifier")
        .to_string_lossy()
        .replace('\\', "/");
    assert!(
        command(&repo_dir, &["config", "gpg.program", &missing_verifier])
            .status()
            .unwrap()
            .success()
    );
    const REQUIRE_SIG: [RefProtectionRule<'static>; 1] = [RefProtectionRule {
        name: "signed-other",
        pattern: OTHER,
        allow_direct_push: true,
        allow_force_push: true,
        allow_delete: true,
        require_signature: true,
        max_push_bytes: None,
        max_blob_bytes: None,
        scan_secrets: false,
    }];
    let sig_policy = WritePolicy {
        rules: &REQUIRE_SIG,
        allow_owner_override: true,
        ..policy()
    };
    let Err(PushError::Policy {
        refusal,
        audit_events,
    }) = fixture.repo.push(
        &Access,
        &sig_policy,
        PushRequest::new("owner", &[change(OTHER, None, Some(&signed_oid))], &pack).with_override(
            OverrideRequest {
                reason: "attempt owner bypass when verifier is broken",
            },
        ),
    )
    else {
        panic!("expected fail-closed required-signature refusal");
    };
    assert_eq!(refusal.rule, "required-signature");
    assert!(!refusal.overridable);
    assert_eq!(audit_events[0].outcome, AuditOutcome::Refused);
    fixture.assert_unpublished();

    // Part 2: Pack inspection fails after quarantine -> fail closed (non-overridable even for owner).
    let objects_dir = repo_dir.join("objects");
    let Err(PushError::Policy {
        refusal,
        audit_events,
    }) = fixture.repo.push_with_checkpoints(
        &Access,
        &policy(),
        PushRequest::new("owner", &fixture.updates(), &fixture.pack).with_override(
            OverrideRequest {
                reason: "attempt owner bypass when pack inspection fails",
            },
        ),
        |at| {
            if at == PushCheckpoint::Quarantined {
                // Corrupt/remove the quarantined .idx so verify-pack fails during inspection.
                for entry in fs::read_dir(&objects_dir)? {
                    let path = entry?.path();
                    if path
                        .file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with("incoming-"))
                    {
                        for pack_file in fs::read_dir(path.join("pack"))? {
                            let pack_path = pack_file?.path();
                            if pack_path.extension().is_some_and(|ext| ext == "idx") {
                                #[cfg(windows)]
                                {
                                    #[allow(clippy::permissions_set_readonly_false)]
                                    {
                                        let mut permissions =
                                            fs::metadata(&pack_path)?.permissions();
                                        if permissions.readonly() {
                                            permissions.set_readonly(false);
                                            fs::set_permissions(&pack_path, permissions)?;
                                        }
                                    }
                                }
                                fs::remove_file(&pack_path)?;
                            }
                        }
                    }
                }
            }
            Ok(())
        },
    )
    else {
        panic!("expected fail-closed policy-evaluation refusal");
    };
    assert_eq!(refusal.rule, "policy-evaluation");
    assert!(!refusal.overridable);
    assert_eq!(audit_events[0].outcome, AuditOutcome::Refused);
    fixture.assert_unpublished();
}
