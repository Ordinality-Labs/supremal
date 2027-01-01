use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use forge_core::mirror::{DEFAULT_RETENTION_SECS, MirrorConfig, PushDecision, Refs};
use forge_git::mirror::{
    check_incoming_push, init_bare_mirror, protect_incoming, prune_expired_retained, sync_incoming,
    sync_outgoing,
};

static NEXT: AtomicUsize = AtomicUsize::new(0);
static ENV_LOCK: RwLock<()> = RwLock::new(());

struct Sandbox {
    root: PathBuf,
    _env_read_guard: Option<RwLockReadGuard<'static, ()>>,
}

impl std::ops::Deref for Sandbox {
    type Target = PathBuf;

    fn deref(&self) -> &Self::Target {
        &self.root
    }
}

impl Sandbox {
    fn new() -> Self {
        let guard = ENV_LOCK.read().unwrap_or_else(|e| e.into_inner());
        Self::new_inner(Some(guard))
    }

    fn new_without_env_lock() -> Self {
        Self::new_inner(None)
    }

    fn new_inner(guard: Option<RwLockReadGuard<'static, ()>>) -> Self {
        let root = std::env::temp_dir().join(format!(
            "sup-one-way-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&root).unwrap();
        Self {
            root,
            _env_read_guard: guard,
        }
    }

    fn repos(&self) -> (PathBuf, PathBuf, PathBuf) {
        let work = self.root.join("work");
        let source = self.root.join("source.git");
        let mirror = self.root.join("mirror.git");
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
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct EnvGuard {
    saved: Vec<(&'static str, Option<OsString>)>,
    _write_guard: RwLockWriteGuard<'static, ()>,
}

impl EnvGuard {
    fn lock() -> Self {
        let write_guard = ENV_LOCK.write().unwrap_or_else(|e| e.into_inner());
        Self {
            saved: Vec::new(),
            _write_guard: write_guard,
        }
    }

    fn set(&mut self, key: &'static str, value: impl AsRef<std::ffi::OsStr>) {
        if !self.saved.iter().any(|(saved_key, _)| *saved_key == key) {
            self.saved.push((key, std::env::var_os(key)));
        }
        // SAFETY: Serialized against all other tests in this binary via `ENV_LOCK`.
        unsafe {
            std::env::set_var(key, value);
        }
    }

    fn remove(&mut self, key: &'static str) {
        if !self.saved.iter().any(|(saved_key, _)| *saved_key == key) {
            self.saved.push((key, std::env::var_os(key)));
        }
        // SAFETY: Serialized against all other tests in this binary via `ENV_LOCK`.
        unsafe {
            std::env::remove_var(key);
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, value) in self.saved.drain(..).rev() {
            // SAFETY: Serialized against all other tests in this binary via `ENV_LOCK`.
            unsafe {
                match value {
                    Some(previous) => std::env::set_var(key, previous),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}

fn write_executable_hook(path: &Path, script: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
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
    fs::rename(&source, sandbox.join("offline")).unwrap();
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
    let clone = sandbox.join("clone");
    git(
        &sandbox,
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
    write_executable_hook(
        &mirror.join("hooks/pre-receive"),
        "#!/bin/sh\necho 'destination hook refused' >&2\nexit 1\n",
    );
    let error = sync_outgoing(&source, mirror.to_str().unwrap(), &Refs::new()).unwrap_err();
    assert!(error.reason.contains("destination hook refused"), "{error}");
    assert!(refs(&mirror).is_empty());
}

#[test]
fn outgoing_local_push_ignores_global_hooks_and_honors_destination_hooks() {
    let mut env = EnvGuard::lock();
    let sandbox = Sandbox::new_without_env_lock();
    let (work, source, plain_destination) = sandbox.repos();
    let hooked_destination = sandbox.join("hooked.git");
    let custom_hooks_destination = sandbox.join("custom-hooks.git");
    init_bare_mirror(&hooked_destination).unwrap();
    init_bare_mirror(&custom_hooks_destination).unwrap();

    git(&work, &["commit", "--allow-empty", "-m", "source"]);
    git(&work, &["push", source.to_str().unwrap(), "main"]);

    write_executable_hook(
        &hooked_destination.join("hooks/pre-receive"),
        "#!/bin/sh\necho 'destination hook refused' >&2\nexit 1\n",
    );

    let local_hooks_dir = sandbox.join("repo-local-hooks");
    write_executable_hook(
        &local_hooks_dir.join("pre-receive"),
        "#!/bin/sh\necho 'repo-local hooksPath refused' >&2\nexit 1\n",
    );
    let local_hooks_path = local_hooks_dir.to_str().unwrap().replace('\\', "/");
    git(
        &custom_hooks_destination,
        &["config", "--local", "core.hooksPath", &local_hooks_path],
    );

    let fake_home = sandbox.join("home");
    let global_hooks_dir = fake_home.join("global-hooks");
    write_executable_hook(
        &global_hooks_dir.join("pre-receive"),
        "#!/bin/sh\necho 'global hook refused' >&2\nexit 1\n",
    );
    let global_hooks_path = global_hooks_dir.to_str().unwrap().replace('\\', "/");
    fs::write(
        fake_home.join(".gitconfig"),
        format!("[core]\n\thooksPath = {global_hooks_path}\n"),
    )
    .unwrap();

    env.set("HOME", &fake_home);
    env.remove("XDG_CONFIG_HOME");
    env.remove("GIT_CONFIG_GLOBAL");

    // 1. Plain destination succeeds: global core.hooksPath must not run.
    let pushed = sync_outgoing(&source, plain_destination.to_str().unwrap(), &Refs::new()).unwrap();
    assert_eq!(pushed.updated_refs, 1);

    // 2. Destination with hooks/pre-receive runs its own hook, not the global one.
    let error =
        sync_outgoing(&source, hooked_destination.to_str().unwrap(), &Refs::new()).unwrap_err();
    assert!(
        error.reason.contains("destination hook refused"),
        "expected destination hook error, got: {error}"
    );
    assert!(
        !error.reason.contains("global hook refused"),
        "global hook should not run: {error}"
    );

    // 3. Destination with file:// URL and repo-local core.hooksPath runs its local hook.
    let custom_path = custom_hooks_destination
        .to_str()
        .unwrap()
        .replace('\\', "/");
    let file_url = if custom_path.starts_with('/') {
        format!("file://{custom_path}")
    } else {
        format!("file:///{custom_path}")
    };
    let error = sync_outgoing(&source, &file_url, &Refs::new()).unwrap_err();
    assert!(
        error.reason.contains("repo-local hooksPath refused"),
        "expected repo-local hooksPath error, got: {error}"
    );
    assert!(
        !error.reason.contains("global hook refused"),
        "global hook should not run: {error}"
    );

    drop(env);
    assert_eq!(refs(&source), refs(&plain_destination));
    assert!(refs(&hooked_destination).is_empty());
    assert!(refs(&custom_hooks_destination).is_empty());
}

#[test]
fn init_bare_mirror_ignores_git_template_dir() {
    let mut env = EnvGuard::lock();
    let sandbox = Sandbox::new_without_env_lock();
    let template_dir = sandbox.join("template");
    write_executable_hook(
        &template_dir.join("hooks/pre-receive"),
        "#!/bin/sh\necho 'template hook should not be copied' >&2\nexit 1\n",
    );

    env.set("GIT_TEMPLATE_DIR", &template_dir);

    let mirror = sandbox.join("fresh-mirror.git");
    init_bare_mirror(&mirror).unwrap();
    assert!(!mirror.join("hooks/pre-receive").exists());
    assert!(!mirror.join("hooks").exists());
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

#[cfg(unix)]
#[test]
fn sync_incoming_uses_single_remote_round_trip_and_reports_advertised_behind_on_fetch_failure() {
    let mut env = EnvGuard::lock();
    let sandbox = Sandbox::new_without_env_lock();
    let (work, source, mirror) = sandbox.repos();
    let source_str = source.to_str().unwrap();

    git(&work, &["commit", "--allow-empty", "-m", "initial"]);
    git(
        &work,
        &[
            "push",
            source_str,
            "HEAD:refs/heads/project-default",
            "HEAD:refs/heads/extra",
        ],
    );
    git(
        &source,
        &["symbolic-ref", "HEAD", "refs/heads/project-default"],
    );

    let count_file = sandbox.join("remote-calls.log");
    let fail_once_flag = sandbox.join("fail-once");
    let ssh_wrapper = sandbox.join("counting-ssh.sh");
    write_executable_hook(
        &ssh_wrapper,
        &format!(
            "#!/bin/sh\n\
             echo call >> \"{count}\"\n\
             if [ -f \"{fail_once}\" ]; then\n\
               rm -f \"{fail_once}\"\n\
               echo 'simulated fetch transport failure' >&2\n\
               exit 1\n\
             fi\n\
             exec git-upload-pack \"{source}\"\n",
            count = count_file.to_string_lossy(),
            fail_once = fail_once_flag.to_string_lossy(),
            source = source.to_string_lossy(),
        ),
    );
    env.set("GIT_SSH_COMMAND", &ssh_wrapper);
    env.set("GIT_SSH_VARIANT", "simple");

    // 1. Normal sync path: exactly one remote round-trip and HEAD symref is updated.
    let summary =
        sync_incoming(&mirror, "ssh://fake-host/repo", DEFAULT_RETENTION_SECS, 10).unwrap();
    assert_eq!(summary.updated_refs, 2);
    assert_eq!(refs(&mirror), refs(&source));
    assert_eq!(
        git(&mirror, &["symbolic-ref", "HEAD"]),
        "refs/heads/project-default"
    );
    let calls = fs::read_to_string(&count_file).unwrap().lines().count();
    assert_eq!(
        calls, 1,
        "normal sync_incoming must perform exactly one remote round-trip, got {calls}"
    );
    // No leftover internal staging refs after sync.
    assert_eq!(git(&mirror, &["show-ref"]), git(&source, &["show-ref"]));

    // 2. Fetch failure on a reachable remote falls back to remote_refs to report advertised_behind.
    git(&work, &["commit", "--allow-empty", "-m", "ahead"]);
    git(
        &work,
        &[
            "push",
            source_str,
            "HEAD:refs/heads/project-default",
            "HEAD:refs/heads/new-branch",
        ],
    );
    fs::write(&fail_once_flag, "1").unwrap();
    let _ = fs::remove_file(&count_file);
    let err =
        sync_incoming(&mirror, "ssh://fake-host/repo", DEFAULT_RETENTION_SECS, 20).unwrap_err();
    assert!(
        err.reason.contains("source fetch failed"),
        "expected source fetch failed error, got: {err}"
    );
    assert_eq!(err.refs_behind, Some(2));
    let fail_calls = fs::read_to_string(&count_file).unwrap().lines().count();
    assert_eq!(
        fail_calls, 2,
        "fetch failure should invoke fetch + ls-remote fallback (2 calls), got {fail_calls}"
    );
}

#[test]
fn sync_incoming_batches_ancestry_checks_and_300_branch_transactions() {
    use std::io::Write as _;

    let sandbox = Sandbox::new();
    let (work, source, mirror) = sandbox.repos();
    let address = source.to_str().unwrap();

    // Build commits for fast-forward, diverged force-push, and rewound force-push scenarios.
    git(&work, &["commit", "--allow-empty", "-m", "base"]);
    let base = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["commit", "--allow-empty", "-m", "old-tip"]);
    let old_tip = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["commit", "--allow-empty", "-m", "ff-tip"]);
    let ff_tip = git(&work, &["rev-parse", "HEAD"]);

    git(&work, &["checkout", "-b", "diverged", &base]);
    git(&work, &["commit", "--allow-empty", "-m", "diverged-tip"]);
    let diverged_tip = git(&work, &["rev-parse", "HEAD"]);

    // Push base objects into source.
    git(
        &work,
        &[
            "push",
            address,
            &format!("{ff_tip}:refs/heads/main"),
            &format!("{diverged_tip}:refs/heads/diverged"),
        ],
    );

    // Seed 300 branches on source at `old_tip`.
    let mut initial_updates = String::new();
    for i in 0..300 {
        initial_updates.push_str(&format!("create refs/heads/batch/b-{i:03} {old_tip}\n"));
    }
    let mut child = Command::new("git")
        .current_dir(&source)
        .args(["update-ref", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(initial_updates.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());

    let baseline = sync_incoming(&mirror, address, DEFAULT_RETENTION_SECS, 100).unwrap();
    assert_eq!(baseline.updated_refs, 302);
    assert!(baseline.retained.is_empty());
    assert_eq!(refs(&mirror), refs(&source));

    // Mutate 220 branches on source:
    // - 0..80: fast-forward (old_tip -> ff_tip) -> NOT retained
    // - 80..140: diverged force-push (old_tip -> diverged_tip) -> retained as force_push
    // - 140..180: rewound force-push (old_tip -> base) -> retained as force_push
    // - 180..200: deleted -> retained as deleted_branch
    // - 300..320: newly created -> NOT retained
    let mut batch_updates = String::new();
    for i in 0..80 {
        batch_updates.push_str(&format!(
            "update refs/heads/batch/b-{i:03} {ff_tip} {old_tip}\n"
        ));
    }
    for i in 80..140 {
        batch_updates.push_str(&format!(
            "update refs/heads/batch/b-{i:03} {diverged_tip} {old_tip}\n"
        ));
    }
    for i in 140..180 {
        batch_updates.push_str(&format!(
            "update refs/heads/batch/b-{i:03} {base} {old_tip}\n"
        ));
    }
    for i in 180..200 {
        batch_updates.push_str(&format!("delete refs/heads/batch/b-{i:03} {old_tip}\n"));
    }
    for i in 300..320 {
        batch_updates.push_str(&format!("create refs/heads/batch/b-{i:03} {ff_tip}\n"));
    }
    let mut child = Command::new("git")
        .current_dir(&source)
        .args(["update-ref", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(batch_updates.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());

    let summary = sync_incoming(&mirror, address, DEFAULT_RETENTION_SECS, 200).unwrap();
    assert_eq!(summary.updated_refs, 220);
    assert_eq!(summary.retained.len(), 120);
    let force_pushed = summary
        .retained
        .iter()
        .filter(|r| r.change_kind == "force_push")
        .count();
    let deleted = summary
        .retained
        .iter()
        .filter(|r| r.change_kind == "deleted_branch")
        .count();
    assert_eq!(force_pushed, 100);
    assert_eq!(deleted, 20);
    for retained in &summary.retained {
        assert_eq!(retained.old_oid, old_tip);
        assert_eq!(
            git(&mirror, &["rev-parse", &retained.retention_ref]),
            old_tip
        );
    }
    assert_eq!(refs(&mirror), refs(&source));
}
