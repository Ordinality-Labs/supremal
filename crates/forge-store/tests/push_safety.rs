use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_core::account::AccountId;
use forge_core::push::{
    PolicyDenial, Publication, PushAccess, PushPolicy, RefUpdate, Refs, publication, reconcile_refs,
};
use forge_store::push::{PushAuthorizer, PushCheckpoint, PushError, PushRepository, PushRequest};
use forge_store::roles::{GitDataStore, GitObjectKind};
use forge_store::{BareGitDataStore, SqliteStore, StoreError};
use rusqlite::Connection;

const MAIN: &str = "refs/heads/main";
const OTHER: &str = "refs/heads/other";
const PROFILE: &str = "work";

fn test_account() -> AccountId {
    AccountId::new("github", "github.com", "test-actor").unwrap()
}

struct Access;

impl PushAuthorizer for Access {
    fn authorize(&self, profile: &str, repository: &str, credential: &str) -> Option<PushAccess> {
        (profile == PROFILE && repository == "repo" && credential == "allowed").then(|| {
            PushAccess {
                profile: profile.to_owned(),
                account_id: test_account(),
                can_write: true,
                can_update_protected_refs: false,
            }
        })
    }
}

fn policy() -> PushPolicy {
    PushPolicy {
        protected_refs: Vec::new(),
        max_pack_bytes: 64 * 1024,
        max_object_bytes: 64 * 1024,
        secret_patterns: Vec::new(),
        require_signed_commits: false,
    }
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
        let db_path = root.join("store.db");
        {
            let mut store = SqliteStore::open(&db_path).unwrap();
            store.activate_account(&test_account()).unwrap();
        }
        let repo = PushRepository::open(&db_path, PROFILE, "repo", &git_dir).unwrap();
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
    for (p, denial) in [
        (
            PushPolicy {
                protected_refs: vec![MAIN.into()],
                ..policy()
            },
            PolicyDenial::ProtectedRef,
        ),
        (
            PushPolicy {
                max_pack_bytes: 1,
                ..policy()
            },
            PolicyDenial::PackTooLarge,
        ),
        (
            PushPolicy {
                max_object_bytes: 1,
                ..policy()
            },
            PolicyDenial::ObjectTooLarge,
        ),
        (
            PushPolicy {
                secret_patterns: vec![b"example-pattern".to_vec()],
                ..policy()
            },
            PolicyDenial::Secret,
        ),
        (
            PushPolicy {
                require_signed_commits: true,
                ..policy()
            },
            PolicyDenial::SignatureRequired,
        ),
    ] {
        assert!(
            matches!(fixture.repo.push(&Access, &p, request("allowed")), Err(PushError::Policy(actual)) if actual == denial)
        );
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
        PROFILE,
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
    let policy = PushPolicy {
        require_signed_commits: true,
        ..policy()
    };
    let updates = [change(OTHER, None, Some(&stored))];
    for pack in [&[][..], output.stdout.as_slice()] {
        assert!(matches!(
            fixture.repo.push(
                &Access,
                &policy,
                PushRequest::new("allowed", &updates, pack)
            ),
            Err(PushError::Policy(PolicyDenial::SignatureRequired))
        ));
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
    dirty.insert_str(clean.len() / 2, "example-pattern");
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
    let policy = PushPolicy {
        secret_patterns: vec![b"example-pattern".to_vec()],
        ..policy()
    };
    fixture
        .repo
        .push(
            &Access,
            &policy,
            PushRequest::new("allowed", &[change(MAIN, Some(&base), Some(&new))], &pack),
        )
        .unwrap();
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
    let repo = PushRepository::open(
        root.join("store.db"),
        PROFILE,
        "repo",
        root.join("repo.git"),
    )
    .unwrap();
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
        PROFILE,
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

#[test]
fn push_rejects_cross_profile_and_inactive_or_unknown_account_and_records_attribution() {
    struct StaticAccess(PushAccess);
    impl PushAuthorizer for StaticAccess {
        fn authorize(
            &self,
            _profile: &str,
            _repository: &str,
            _credential: &str,
        ) -> Option<PushAccess> {
            Some(self.0.clone())
        }
    }

    let fixture = Fixture::new();
    let updates = [change(MAIN, Some(&fixture.commit), Some(&fixture.next))];

    // Cross-profile PushAccess must be rejected even if the account is active.
    let cross_profile = StaticAccess(PushAccess {
        profile: "personal".to_owned(),
        account_id: test_account(),
        can_write: true,
        can_update_protected_refs: false,
    });
    assert!(matches!(
        fixture.repo.push(
            &cross_profile,
            &policy(),
            PushRequest::new("allowed", &updates, &fixture.pack),
        ),
        Err(PushError::Unauthorized)
    ));

    // Account with same user_id on a different instance (not registered in profile_accounts) fails closed.
    let other_instance = AccountId::new("github", "work.example", "test-actor").unwrap();
    let unknown_account = StaticAccess(PushAccess {
        profile: PROFILE.to_owned(),
        account_id: other_instance,
        can_write: true,
        can_update_protected_refs: false,
    });
    assert!(matches!(
        fixture.repo.push(
            &unknown_account,
            &policy(),
            PushRequest::new("allowed", &updates, &fixture.pack),
        ),
        Err(PushError::Unauthorized)
    ));

    // Disconnecting the active account causes push to fail closed.
    {
        let mut store = SqliteStore::open(fixture.root.join("store.db")).unwrap();
        store.disconnect_account(&test_account()).unwrap();
    }
    assert!(matches!(
        fixture.repo.push(
            &Access,
            &policy(),
            PushRequest::new("allowed", &updates, &fixture.pack),
        ),
        Err(PushError::Unauthorized)
    ));

    // Re-activating the account allows the push and records profile + account_id.
    {
        let mut store = SqliteStore::open(fixture.root.join("store.db")).unwrap();
        store.activate_account(&test_account()).unwrap();
    }
    let receipt = fixture
        .repo
        .push(
            &Access,
            &policy(),
            PushRequest::new("allowed", &updates, &fixture.pack),
        )
        .unwrap();
    assert_eq!(receipt.profile, PROFILE);
    assert_eq!(receipt.account_id, test_account());

    let db = Connection::open(fixture.root.join("store.db")).unwrap();
    let (profile, account_id): (String, Option<String>) = db
        .query_row(
            "SELECT profile, account_id FROM push_records WHERE id = ?1",
            [receipt.id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(profile, PROFILE);
    assert_eq!(account_id.as_deref(), Some("github:github.com:test-actor"));
}
