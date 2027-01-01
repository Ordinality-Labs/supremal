use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_core::mirror::{DEFAULT_RETENTION_SECS, MirrorConfig, PushDecision, Refs};
use forge_git::mirror::{
    check_incoming_push, init_bare_mirror, protect_incoming, prune_expired_retained, sync_incoming,
    sync_outgoing,
};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "sup-one-way-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }

    fn repos(&self) -> (PathBuf, PathBuf, PathBuf) {
        let work = self.0.join("work");
        let source = self.0.join("source.git");
        let mirror = self.0.join("mirror.git");
        fs::create_dir(&work).unwrap();
        git(&work, &["init", "-b", "main"]);
        git(&work, &["config", "user.name", "Test"]);
        git(&work, &["config", "user.email", "test@example.invalid"]);
        init_bare_mirror(&source).unwrap();
        init_bare_mirror(&mirror).unwrap();
        (work, source, mirror)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn command(path: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .current_dir(path)
        .args(args)
        .output()
        .unwrap()
}

fn git(path: &Path, args: &[&str]) -> String {
    let output = command(path, args);
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn refs(path: &Path) -> String {
    git(
        path,
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            "refs/heads/",
            "refs/tags/",
        ],
    )
}

#[test]
fn incoming_empty_and_read_only_then_exact_branch_and_tag_updates() {
    let sandbox = Sandbox::new();
    let (work, source, mirror) = sandbox.repos();
    let address = source.to_str().unwrap();
    let config = MirrorConfig::Incoming {
        source: address.into(),
    };
    assert!(matches!(
        check_incoming_push(&config),
        PushDecision::Refused { authoritative_address, .. } if authoritative_address == address
    ));
    assert!(protect_incoming(&source, address).is_err());
    protect_incoming(&mirror, address).unwrap();
    assert_eq!(
        sync_incoming(&mirror, address, DEFAULT_RETENTION_SECS, 1)
            .unwrap()
            .updated_refs,
        0
    );

    git(&work, &["commit", "--allow-empty", "-m", "initial"]);
    git(&work, &["branch", "topic"]);
    git(&work, &["tag", "-m", "initial", "v1"]);
    let rejected = command(&work, &["push", mirror.to_str().unwrap(), "main"]);
    assert!(!rejected.status.success());
    let refusal = String::from_utf8_lossy(&rejected.stderr);
    assert!(refusal.contains("read-only"), "{refusal}");
    assert!(refusal.contains(address), "{refusal}");
    assert!(refs(&mirror).is_empty());

    git(
        &work,
        &[
            "push",
            address,
            "main",
            "topic",
            "v1",
            "HEAD:refs/notes/example",
        ],
    );
    assert_eq!(
        sync_incoming(&mirror, address, DEFAULT_RETENTION_SECS, 2)
            .unwrap()
            .updated_refs,
        4
    );
    assert_eq!(refs(&mirror), refs(&source));
    assert_eq!(git(&mirror, &["show-ref"]), git(&source, &["show-ref"]));
    git(&work, &["commit", "--allow-empty", "-m", "next"]);
    git(&work, &["push", address, "main"]);
    let summary = sync_incoming(&mirror, address, DEFAULT_RETENTION_SECS, 3).unwrap();
    assert_eq!(summary.updated_refs, 1);
    assert!(summary.retained.is_empty());
    assert_eq!(refs(&mirror), refs(&source));
}

#[test]
fn incoming_retains_replaced_and_deleted_objects_for_fourteen_days() {
    let sandbox = Sandbox::new();
    let (work, source, mirror) = sandbox.repos();
    let address = source.to_str().unwrap();
    git(&work, &["commit", "--allow-empty", "-m", "base"]);
    let base = git(&work, &["rev-parse", "HEAD"]);
    git(
        &work,
        &["commit", "--allow-empty", "-m", "will be replaced"],
    );
    let old = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["branch", "removed"]);
    git(&work, &["tag", "-m", "old", "moving"]);
    let old_tag = git(&work, &["rev-parse", "refs/tags/moving"]);
    git(&work, &["tag", "removed"]);
    git(
        &work,
        &[
            "push",
            address,
            "main",
            "refs/heads/removed",
            "refs/tags/moving",
            "refs/tags/removed",
        ],
    );
    sync_incoming(&mirror, address, DEFAULT_RETENTION_SECS, 1).unwrap();

    git(&work, &["reset", "--hard", &base]);
    git(&work, &["commit", "--allow-empty", "-m", "replacement"]);
    git(&work, &["tag", "-f", "moving"]);
    git(
        &work,
        &[
            "push",
            "--force",
            address,
            "main",
            "refs/tags/moving",
            ":refs/heads/removed",
            ":refs/tags/removed",
        ],
    );
    let rewrite = 42;
    let summary = sync_incoming(&mirror, address, DEFAULT_RETENTION_SECS, rewrite).unwrap();
    assert_eq!(summary.updated_refs, 4);
    assert_eq!(refs(&mirror), refs(&source));
    let expiry = rewrite + 14 * 24 * 60 * 60 * 1_000;
    assert_eq!(summary.retained.len(), 4);
    for commit in &summary.retained {
        assert_eq!(commit.expires_at_ms, expiry);
        assert_eq!(
            commit.old_oid,
            if commit.change_kind == "moved_tag" {
                &old_tag
            } else {
                &old
            }
            .as_str()
        );
        assert_eq!(
            git(&mirror, &["rev-parse", &commit.retention_ref]),
            commit.old_oid
        );
    }
    git(&mirror, &["gc", "--prune=now"]);
    git(&mirror, &["cat-file", "-e", &old]);
    git(&mirror, &["cat-file", "-e", &old_tag]);
    assert_eq!(prune_expired_retained(&mirror, expiry - 1).unwrap(), 0);
    assert_eq!(prune_expired_retained(&mirror, expiry).unwrap(), 4);
    assert_eq!(prune_expired_retained(&mirror, expiry).unwrap(), 0);
    assert_eq!(refs(&mirror), refs(&source));
}

#[test]
fn lost_access_does_not_change_refs_or_objects() {
    let sandbox = Sandbox::new();
    let (work, source, mirror) = sandbox.repos();
    let address = source.to_str().unwrap();
    git(&work, &["commit", "--allow-empty", "-m", "keep"]);
    git(&work, &["push", address, "main"]);
    sync_incoming(&mirror, address, DEFAULT_RETENTION_SECS, 1).unwrap();
    let before = git(&mirror, &["show-ref"]);
    let objects = git(&mirror, &["count-objects", "-v"]);
    fs::rename(&source, sandbox.0.join("offline")).unwrap();
    let error = sync_incoming(&mirror, address, DEFAULT_RETENTION_SECS, 2).unwrap_err();
    assert!(error.reason.contains("lost access to mirror remote"));
    assert_eq!(error.refs_behind, None);
    assert_eq!(git(&mirror, &["show-ref"]), before);
    assert_eq!(git(&mirror, &["count-objects", "-v"]), objects);
    assert!(
        sync_outgoing(&mirror, address, &Refs::new())
            .unwrap_err()
            .reason
            .contains("lost access")
    );
}

#[test]
fn incoming_protection_preserves_existing_hidden_refs() {
    let sandbox = Sandbox::new();
    let (work, source, mirror) = sandbox.repos();
    git(&work, &["commit", "--allow-empty", "-m", "source"]);
    git(
        &work,
        &[
            "push",
            source.to_str().unwrap(),
            "main",
            "HEAD:refs/heads/private",
        ],
    );
    git(
        &mirror,
        &[
            "config",
            "--add",
            "uploadpack.hideRefs",
            "refs/heads/private",
        ],
    );
    git(
        &mirror,
        &[
            "config",
            "--add",
            "transfer.hideRefs",
            "refs/heads/also-private",
        ],
    );
    for _ in 0..2 {
        protect_incoming(&mirror, source.to_str().unwrap()).unwrap();
    }
    sync_incoming(&mirror, source.to_str().unwrap(), DEFAULT_RETENTION_SECS, 1).unwrap();
    assert_eq!(
        git(&mirror, &["config", "--get-all", "uploadpack.hideRefs"]),
        "refs/heads/private\nrefs/supremal/"
    );
    assert_eq!(
        git(&mirror, &["config", "--get-all", "transfer.hideRefs"]),
        "refs/heads/also-private"
    );
    let advertised = git(&work, &["ls-remote", mirror.to_str().unwrap()]);
    assert!(advertised.contains("refs/heads/main"));
    assert!(!advertised.contains("refs/heads/private"));
}

#[test]
fn incoming_protection_rejects_localhost_alias_of_source() {
    let sandbox = Sandbox::new();
    let (work, source, _) = sandbox.repos();
    let path = source.to_str().unwrap().replace('\\', "/");
    let url = if path.starts_with('/') {
        format!("file://localhost{path}")
    } else {
        format!("file://localhost/{path}")
    };
    let error = protect_incoming(&source, &url).unwrap_err();
    assert!(error.reason.contains("cannot be the same path"), "{error}");
    git(&work, &["commit", "--allow-empty", "-m", "source"]);
    git(&work, &["push", source.to_str().unwrap(), "main"]);
}

#[test]
fn incoming_clone_checks_out_the_source_default_branch() {
    let sandbox = Sandbox::new();
    let (work, source, mirror) = sandbox.repos();
    git(&work, &["commit", "--allow-empty", "-m", "default"]);
    git(
        &work,
        &[
            "push",
            source.to_str().unwrap(),
            "HEAD:refs/heads/project-default",
        ],
    );
    git(
        &source,
        &["symbolic-ref", "HEAD", "refs/heads/project-default"],
    );
    sync_incoming(&mirror, source.to_str().unwrap(), DEFAULT_RETENTION_SECS, 1).unwrap();
    let clone = sandbox.0.join("clone");
    git(
        &sandbox.0,
        &["clone", mirror.to_str().unwrap(), clone.to_str().unwrap()],
    );
    assert_eq!(
        git(&clone, &["symbolic-ref", "HEAD"]),
        "refs/heads/project-default"
    );
}

#[test]
fn incoming_syncs_branch_names_that_replace_a_ref_directory() {
    let sandbox = Sandbox::new();
    let (work, source, mirror) = sandbox.repos();
    let address = source.to_str().unwrap();
    git(&work, &["commit", "--allow-empty", "-m", "initial"]);
    git(&work, &["push", address, "HEAD:refs/heads/topic"]);
    sync_incoming(&mirror, address, DEFAULT_RETENTION_SECS, 1).unwrap();
    git(&work, &["push", address, ":refs/heads/topic"]);
    git(
        &work,
        &[
            "push",
            address,
            "HEAD:refs/heads/topic/one",
            "HEAD:refs/heads/topic/two",
        ],
    );
    let change = sync_incoming(&mirror, address, DEFAULT_RETENTION_SECS, 2).unwrap();
    assert_eq!(change.updated_refs, 3);
    assert_eq!(change.retained.len(), 1);
    assert_eq!(refs(&mirror), refs(&source));
    git(
        &work,
        &[
            "push",
            address,
            ":refs/heads/topic/one",
            ":refs/heads/topic/two",
        ],
    );
    git(&work, &["push", address, "HEAD:refs/heads/topic"]);
    let change = sync_incoming(&mirror, address, DEFAULT_RETENTION_SECS, 3).unwrap();
    assert_eq!(change.updated_refs, 3);
    assert_eq!(change.retained.len(), 2);
    assert_eq!(refs(&mirror), refs(&source));
}

#[test]
fn outgoing_leases_allow_known_changes_but_stop_on_unexpected_remote_writes() {
    let sandbox = Sandbox::new();
    let (work, source, mirror) = sandbox.repos();
    let destination = mirror.to_str().unwrap();
    git(&work, &["commit", "--allow-empty", "-m", "old"]);
    git(&work, &["tag", "remove-me"]);
    git(
        &work,
        &["push", source.to_str().unwrap(), "main", "remove-me"],
    );
    let first = sync_outgoing(&source, destination, &Refs::new()).unwrap();
    assert_eq!(first.updated_refs, 2);
    assert_eq!(refs(&source), refs(&mirror));
    git(&source, &["update-ref", "-d", "refs/tags/remove-me"]);
    let second = sync_outgoing(&source, destination, &first.remote_refs).unwrap();
    assert_eq!(second.updated_refs, 1);
    assert_eq!(refs(&source), refs(&mirror));
    assert_eq!(
        sync_outgoing(&source, destination, &second.remote_refs)
            .unwrap()
            .updated_refs,
        0
    );
    git(
        &work,
        &[
            "commit",
            "--allow-empty",
            "-m",
            "unrelated destination change",
        ],
    );
    git(
        &work,
        &["push", destination, "main", "HEAD:refs/heads/unexpected"],
    );
    let diverged = refs(&mirror);
    let error = sync_outgoing(&source, destination, &second.remote_refs).unwrap_err();
    assert_eq!(error.refs_behind, Some(2));
    assert!(error.reason.contains("refs/heads/main"));
    assert!(error.reason.contains("refs/heads/unexpected"));
    assert_eq!(refs(&mirror), diverged);
    assert!(sync_outgoing(&source, destination, &Refs::new()).is_err());
}

#[test]
fn outgoing_local_push_honors_destination_hook() {
    let sandbox = Sandbox::new();
    let (work, source, mirror) = sandbox.repos();
    git(&work, &["commit", "--allow-empty", "-m", "source"]);
    git(&work, &["push", source.to_str().unwrap(), "main"]);
    let hook = mirror.join("hooks/pre-receive");
    fs::write(
        &hook,
        "#!/bin/sh\necho 'destination hook refused' >&2\nexit 1\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let error = sync_outgoing(&source, mirror.to_str().unwrap(), &Refs::new()).unwrap_err();
    assert!(error.reason.contains("destination hook refused"), "{error}");
    assert!(refs(&mirror).is_empty());
}

#[test]
fn outgoing_retries_after_destination_accepted_an_unrecorded_push() {
    let sandbox = Sandbox::new();
    let (work, source, mirror) = sandbox.repos();
    let destination = mirror.to_str().unwrap();
    git(&work, &["commit", "--allow-empty", "-m", "source"]);
    git(&work, &["tag", "old"]);
    git(&work, &["push", source.to_str().unwrap(), "main", "old"]);
    let baseline = sync_outgoing(&source, destination, &Refs::new()).unwrap();
    git(&work, &["commit", "--allow-empty", "-m", "advance"]);
    git(
        &work,
        &[
            "push",
            source.to_str().unwrap(),
            "main",
            ":refs/tags/old",
            "HEAD:refs/heads/new",
        ],
    );
    let pushed = sync_outgoing(&source, destination, &baseline.remote_refs).unwrap();
    assert_eq!(pushed.updated_refs, 3);
    let retried = sync_outgoing(&source, destination, &baseline.remote_refs).unwrap();
    assert_eq!(retried.updated_refs, 0);
    assert_eq!(retried.remote_refs, pushed.remote_refs);
}

#[test]
fn outgoing_syncs_nested_branch_renames_in_both_directions() {
    let sandbox = Sandbox::new();
    let (work, source, mirror) = sandbox.repos();
    let destination = mirror.to_str().unwrap();
    git(&work, &["commit", "--allow-empty", "-m", "source"]);
    let commit = git(&work, &["rev-parse", "HEAD"]);
    git(
        &work,
        &["push", source.to_str().unwrap(), "HEAD:refs/heads/topic"],
    );
    let mut baseline = sync_outgoing(&source, destination, &Refs::new()).unwrap();
    for (old, new) in [
        ("refs/heads/topic", "refs/heads/topic/child"),
        ("refs/heads/topic/child", "refs/heads/topic"),
    ] {
        git(&source, &["update-ref", "-d", old]);
        git(&source, &["update-ref", new, &commit]);
        baseline = sync_outgoing(&source, destination, &baseline.remote_refs).unwrap();
        assert_eq!(baseline.updated_refs, 2);
        assert_eq!(refs(&source), refs(&mirror));
    }
}
