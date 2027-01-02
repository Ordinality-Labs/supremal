use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_core::authority_switch::{SwitchError, SwitchStep, WritableAuthority};
use forge_core::hosted_repo::{RepoLimits, RepoVisibility};
use forge_core::mirror::MirrorConfig;
use forge_core::push::{PushAccess, PushPolicy, RefUpdate};
use forge_store::SqliteStore;
use forge_store::authority_switch::AuthoritySwitchError;
use forge_store::hosted_repo::NewHostedRepo;
use forge_store::push::{PushAuthorizer, PushCheckpoint, PushError, PushRepository, PushRequest};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "sup-authority-fence-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct AllowAll;

impl PushAuthorizer for AllowAll {
    fn authorize(&self, _repository: &str, credential: &str) -> Option<PushAccess> {
        (credential == "writer").then(|| PushAccess {
            actor: "alice".into(),
            can_write: true,
            can_update_protected_refs: true,
        })
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn make_commit_pack(work: &Path, message: &str) -> (String, Vec<u8>) {
    if !work.join(".git").exists() {
        fs::create_dir_all(work).unwrap();
        git(work, &["init", "-b", "main"]);
    }
    git(work, &["commit", "--allow-empty", "-m", message]);
    let oid = git(work, &["rev-parse", "HEAD"]).trim().to_owned();
    let rev_list = git(work, &["rev-list", "--objects", "--all"]);
    let mut pack_cmd = Command::new("git")
        .current_dir(work)
        .args(["pack-objects", "--stdout", "-q"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    pack_cmd
        .stdin
        .take()
        .unwrap()
        .write_all(rev_list.as_bytes())
        .unwrap();
    let pack = pack_cmd.wait_with_output().unwrap();
    assert!(pack.status.success());
    (oid, pack.stdout)
}

#[test]
fn push_repository_enforces_full_authority_switch_lifecycle_and_rollback() {
    let dir = TempDir::new("push-lifecycle");
    let db = dir.0.join("supremal.db");
    let mut store = SqliteStore::open(&db).unwrap();

    let hosted = store
        .create_hosted_repo(
            "alice",
            NewHostedRepo {
                owner: "alice",
                name: "app",
                visibility: RepoVisibility::Private,
                description: "hosted mirror test",
            },
            RepoLimits::default(),
            100,
        )
        .unwrap();
    let hosted_path = store.hosted_repo_path(&hosted.id).unwrap();
    assert!(hosted_path.is_dir());

    let canonical_path = hosted_path.canonicalize().unwrap();
    let config = MirrorConfig::Incoming {
        source: "https://example.invalid/alice/app.git".into(),
    };
    store
        .create_hosted_mirror(
            "alice/app",
            &hosted.id,
            &config,
            canonical_path.to_str().unwrap(),
            86_400,
            100,
        )
        .unwrap();

    let switch = store.get_authority_switch(&hosted.id).unwrap().unwrap();
    assert_eq!(switch.state.step, SwitchStep::Mirror);
    assert_eq!(switch.state.authority, WritableAuthority::Remote);
    assert_eq!(switch.state.epoch, 1);

    let push_repo = PushRepository::open(&db, "alice/app", &hosted_path).unwrap();
    let policy = PushPolicy {
        protected_refs: Vec::new(),
        max_pack_bytes: 64 * 1024,
        max_object_bytes: 64 * 1024,
        secret_patterns: Vec::new(),
        require_signed_commits: false,
    };
    let (oid1, pack1) = make_commit_pack(&dir.0.join("work"), "first");
    let update1 = vec![RefUpdate {
        name: "refs/heads/main".into(),
        expected: None,
        new: Some(oid1.clone()),
    }];

    // 1. Remote authority rejects direct push.
    let err = push_repo
        .push(
            &AllowAll,
            &policy,
            PushRequest::new("writer", &update1, &pack1),
        )
        .unwrap_err();
    assert!(matches!(
        err,
        PushError::Authority(SwitchError::WrongAuthority {
            requested: WritableAuthority::Supremal,
            current: WritableAuthority::Remote,
        })
    ));

    // 2. FreezeSource rejects direct push with RepositoryFrozen.
    let sw = store
        .advance_authority_switch(&hosted.id, SwitchStep::FreezeSource, false, false, 200)
        .unwrap();
    assert_eq!(sw.state.authority, WritableAuthority::Frozen);
    assert_eq!(sw.state.epoch, 2);
    let err = push_repo
        .push(
            &AllowAll,
            &policy,
            PushRequest::new("writer", &update1, &pack1),
        )
        .unwrap_err();
    assert!(matches!(
        err,
        PushError::Authority(SwitchError::RepositoryFrozen)
    ));

    // 3. FinalSyncAndCompare stays Frozen.
    store
        .advance_authority_switch(
            &hosted.id,
            SwitchStep::FinalSyncAndCompare,
            true,
            false,
            300,
        )
        .unwrap();
    let err = push_repo
        .push(
            &AllowAll,
            &policy,
            PushRequest::new("writer", &update1, &pack1),
        )
        .unwrap_err();
    assert!(matches!(
        err,
        PushError::Authority(SwitchError::RepositoryFrozen)
    ));

    // 4. Switch promotes Supremal to authoritative (epoch 3).
    let sw = store
        .advance_authority_switch(&hosted.id, SwitchStep::Switch, true, true, 400)
        .unwrap();
    assert_eq!(sw.state.authority, WritableAuthority::Supremal);
    assert_eq!(sw.state.epoch, 3);

    // Stale fencing epoch is rejected even when authority is Supremal.
    let mut stale_req = PushRequest::new("writer", &update1, &pack1);
    stale_req.fencing_epoch = Some(2);
    let err = push_repo.push(&AllowAll, &policy, stale_req).unwrap_err();
    assert!(matches!(
        err,
        PushError::Authority(SwitchError::StaleEpoch {
            presented: 2,
            current: 3,
        })
    ));

    // Current fencing epoch succeeds.
    let mut valid_req = PushRequest::new("writer", &update1, &pack1);
    valid_req.fencing_epoch = Some(3);
    let receipt = push_repo.push(&AllowAll, &policy, valid_req).unwrap();
    assert_eq!(receipt.updated, vec!["refs/heads/main"]);

    // 5. Concurrent rollback mid-push is caught before committing refs.
    let (oid2, pack2) = make_commit_pack(&dir.0.join("work"), "second");
    let update2 = vec![RefUpdate {
        name: "refs/heads/main".into(),
        expected: Some(oid1.clone()),
        new: Some(oid2.clone()),
    }];
    let err = push_repo
        .push_with_checkpoints(
            &AllowAll,
            &policy,
            PushRequest::new("writer", &update2, &pack2),
            |checkpoint| {
                if checkpoint == PushCheckpoint::PolicyChecked {
                    store
                        .rollback_authority_switch(&hosted.id, true, true, 500)
                        .unwrap();
                }
                Ok(())
            },
        )
        .unwrap_err();
    assert!(matches!(
        err,
        PushError::Authority(SwitchError::StaleEpoch {
            presented: 3,
            current: 4,
        })
    ));

    // Subsequent push after rollback is rejected with WrongAuthority (Remote).
    let err = push_repo
        .push(
            &AllowAll,
            &policy,
            PushRequest::new("writer", &update2, &pack2),
        )
        .unwrap_err();
    assert!(matches!(
        err,
        PushError::Authority(SwitchError::WrongAuthority {
            requested: WritableAuthority::Supremal,
            current: WritableAuthority::Remote,
        })
    ));

    // 6. Complete full cutover through MirrorBack -> Seal.
    store
        .advance_authority_switch(&hosted.id, SwitchStep::FreezeSource, false, false, 600)
        .unwrap();
    store
        .advance_authority_switch(
            &hosted.id,
            SwitchStep::FinalSyncAndCompare,
            true,
            false,
            700,
        )
        .unwrap();
    store
        .advance_authority_switch(&hosted.id, SwitchStep::Switch, true, true, 800)
        .unwrap();
    store
        .advance_authority_switch(&hosted.id, SwitchStep::MirrorBack, true, false, 900)
        .unwrap();
    let sealed = store
        .advance_authority_switch(&hosted.id, SwitchStep::Seal, true, true, 1000)
        .unwrap();
    assert!(sealed.state.sealed);
    assert_eq!(sealed.state.authority, WritableAuthority::Supremal);

    // Pushes succeed after Seal, and rollback is refused with AlreadySealed.
    let receipt2 = push_repo
        .push(
            &AllowAll,
            &policy,
            PushRequest::new("writer", &update2, &pack2),
        )
        .unwrap();
    assert_eq!(receipt2.updated, vec!["refs/heads/main"]);
    let rollback_err = store
        .rollback_authority_switch(&hosted.id, true, true, 1100)
        .unwrap_err();
    assert!(matches!(
        rollback_err,
        AuthoritySwitchError::Switch(SwitchError::AlreadySealed)
    ));
}
