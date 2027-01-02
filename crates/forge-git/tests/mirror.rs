use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use forge_core::mirror::{DEFAULT_RETENTION_SECS, MirrorConfig, PushDecision, Refs};
use forge_git::mirror::{
    build_push_command, check_incoming_push, init_bare_mirror, is_local_remote, protect_incoming,
    prune_expired_retained, sync_incoming, sync_outgoing,
};
use forge_git::{RemoteAuth, SCRUBBED_CREDENTIAL_ENV_VARS};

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
        sync_incoming(
            &mirror,
            address,
            DEFAULT_RETENTION_SECS,
            1,
            &RemoteAuth::Anonymous
        )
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
        sync_incoming(
            &mirror,
            address,
            DEFAULT_RETENTION_SECS,
            2,
            &RemoteAuth::Anonymous
        )
        .unwrap()
        .updated_refs,
        4
    );
    assert_eq!(refs(&mirror), refs(&source));
    assert_eq!(git(&mirror, &["show-ref"]), git(&source, &["show-ref"]));
    git(&work, &["commit", "--allow-empty", "-m", "next"]);
    git(&work, &["push", address, "main"]);
    let summary = sync_incoming(
        &mirror,
        address,
        DEFAULT_RETENTION_SECS,
        3,
        &RemoteAuth::Anonymous,
    )
    .unwrap();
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
    sync_incoming(
        &mirror,
        address,
        DEFAULT_RETENTION_SECS,
        1,
        &RemoteAuth::Anonymous,
    )
    .unwrap();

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
    let summary = sync_incoming(
        &mirror,
        address,
        DEFAULT_RETENTION_SECS,
        rewrite,
        &RemoteAuth::Anonymous,
    )
    .unwrap();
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
    sync_incoming(
        &mirror,
        address,
        DEFAULT_RETENTION_SECS,
        1,
        &RemoteAuth::Anonymous,
    )
    .unwrap();
    let before = git(&mirror, &["show-ref"]);
    let objects = git(&mirror, &["count-objects", "-v"]);
    fs::rename(&source, sandbox.join("offline")).unwrap();
    let error = sync_incoming(
        &mirror,
        address,
        DEFAULT_RETENTION_SECS,
        2,
        &RemoteAuth::Anonymous,
    )
    .unwrap_err();
    assert!(error.reason.contains("lost access to mirror remote"));
    assert_eq!(error.refs_behind, None);
    assert_eq!(git(&mirror, &["show-ref"]), before);
    assert_eq!(git(&mirror, &["count-objects", "-v"]), objects);
    assert!(
        sync_outgoing(&mirror, address, &Refs::new(), &RemoteAuth::Anonymous)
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
    sync_incoming(
        &mirror,
        source.to_str().unwrap(),
        DEFAULT_RETENTION_SECS,
        1,
        &RemoteAuth::Anonymous,
    )
    .unwrap();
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
    sync_incoming(
        &mirror,
        source.to_str().unwrap(),
        DEFAULT_RETENTION_SECS,
        1,
        &RemoteAuth::Anonymous,
    )
    .unwrap();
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
    sync_incoming(
        &mirror,
        address,
        DEFAULT_RETENTION_SECS,
        1,
        &RemoteAuth::Anonymous,
    )
    .unwrap();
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
    let change = sync_incoming(
        &mirror,
        address,
        DEFAULT_RETENTION_SECS,
        2,
        &RemoteAuth::Anonymous,
    )
    .unwrap();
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
    let change = sync_incoming(
        &mirror,
        address,
        DEFAULT_RETENTION_SECS,
        3,
        &RemoteAuth::Anonymous,
    )
    .unwrap();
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
    let first = sync_outgoing(&source, destination, &Refs::new(), &RemoteAuth::Anonymous).unwrap();
    assert_eq!(first.updated_refs, 2);
    assert_eq!(refs(&source), refs(&mirror));
    git(&source, &["update-ref", "-d", "refs/tags/remove-me"]);
    let second = sync_outgoing(
        &source,
        destination,
        &first.remote_refs,
        &RemoteAuth::Anonymous,
    )
    .unwrap();
    assert_eq!(second.updated_refs, 1);
    assert_eq!(refs(&source), refs(&mirror));
    assert_eq!(
        sync_outgoing(
            &source,
            destination,
            &second.remote_refs,
            &RemoteAuth::Anonymous
        )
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
    let error = sync_outgoing(
        &source,
        destination,
        &second.remote_refs,
        &RemoteAuth::Anonymous,
    )
    .unwrap_err();
    assert_eq!(error.refs_behind, Some(2));
    assert!(error.reason.contains("refs/heads/main"));
    assert!(error.reason.contains("refs/heads/unexpected"));
    assert_eq!(refs(&mirror), diverged);
    assert!(sync_outgoing(&source, destination, &Refs::new(), &RemoteAuth::Anonymous).is_err());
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
    let error = sync_outgoing(
        &source,
        mirror.to_str().unwrap(),
        &Refs::new(),
        &RemoteAuth::Anonymous,
    )
    .unwrap_err();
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
    let pushed = sync_outgoing(
        &source,
        plain_destination.to_str().unwrap(),
        &Refs::new(),
        &RemoteAuth::Anonymous,
    )
    .unwrap();
    assert_eq!(pushed.updated_refs, 1);

    // 2. Destination with hooks/pre-receive runs its own hook, not the global one.
    let error = sync_outgoing(
        &source,
        hooked_destination.to_str().unwrap(),
        &Refs::new(),
        &RemoteAuth::Anonymous,
    )
    .unwrap_err();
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
    let error =
        sync_outgoing(&source, &file_url, &Refs::new(), &RemoteAuth::Anonymous).unwrap_err();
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
    let baseline =
        sync_outgoing(&source, destination, &Refs::new(), &RemoteAuth::Anonymous).unwrap();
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
    let pushed = sync_outgoing(
        &source,
        destination,
        &baseline.remote_refs,
        &RemoteAuth::Anonymous,
    )
    .unwrap();
    assert_eq!(pushed.updated_refs, 3);
    let retried = sync_outgoing(
        &source,
        destination,
        &baseline.remote_refs,
        &RemoteAuth::Anonymous,
    )
    .unwrap();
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
    let mut baseline =
        sync_outgoing(&source, destination, &Refs::new(), &RemoteAuth::Anonymous).unwrap();
    for (old, new) in [
        ("refs/heads/topic", "refs/heads/topic/child"),
        ("refs/heads/topic/child", "refs/heads/topic"),
    ] {
        git(&source, &["update-ref", "-d", old]);
        git(&source, &["update-ref", new, &commit]);
        baseline = sync_outgoing(
            &source,
            destination,
            &baseline.remote_refs,
            &RemoteAuth::Anonymous,
        )
        .unwrap();
        assert_eq!(baseline.updated_refs, 2);
        assert_eq!(refs(&source), refs(&mirror));
    }
}

#[test]
fn push_command_scrubs_ambient_credentials_and_scopes_gh_token() {
    use std::collections::BTreeMap;

    assert!(is_local_remote("/tmp/repo.git"));
    assert!(is_local_remote("source.git"));
    assert!(is_local_remote("file:///tmp/repo.git"));
    assert!(!is_local_remote("https://github.com/org/repo.git"));
    assert!(!is_local_remote("ssh://git@github.com/org/repo.git"));
    assert!(!is_local_remote("git@github.com:org/repo.git"));

    let sandbox = Sandbox::new();
    let actual = Refs::new();
    let desired = Refs::from([("refs/heads/main".to_owned(), "a".repeat(40))]);
    let changes = vec!["refs/heads/main".to_owned()];

    let anon_cmd = build_push_command(
        &sandbox.root,
        "/tmp/dest.git",
        &actual,
        &desired,
        &changes,
        &RemoteAuth::Anonymous,
    );
    let anon_envs: BTreeMap<String, Option<String>> = anon_cmd
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|val| val.to_string_lossy().into_owned()),
            )
        })
        .collect();
    for var in SCRUBBED_CREDENTIAL_ENV_VARS {
        assert_eq!(
            anon_envs.get(*var),
            Some(&None),
            "Anonymous must scrub {var}"
        );
    }

    let auth = RemoteAuth::GhToken {
        config_dir: PathBuf::from("/tmp/profile-work/gh/acct1"),
        host: "ghe.example.com".to_owned(),
        token: "fixture-secret-token-value".to_owned(),
    };
    assert!(!format!("{auth:?}").contains("fixture-secret-token-value"));

    let token_cmd = build_push_command(
        &sandbox.root,
        "https://ghe.example.com/org/repo.git",
        &actual,
        &desired,
        &changes,
        &auth,
    );
    let args: Vec<String> = token_cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(
        args.contains(
            &"credential.https://ghe.example.com.helper=!gh auth git-credential".to_owned()
        )
    );
    let envs: BTreeMap<String, Option<String>> = token_cmd
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|val| val.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert_eq!(
        envs.get("GH_CONFIG_DIR"),
        Some(&Some("/tmp/profile-work/gh/acct1".to_owned()))
    );
    assert_eq!(
        envs.get("GH_HOST"),
        Some(&Some("ghe.example.com".to_owned()))
    );
    assert_eq!(
        envs.get("GH_TOKEN"),
        Some(&Some("fixture-secret-token-value".to_owned()))
    );
    assert_eq!(
        envs.get("GH_ENTERPRISE_TOKEN"),
        Some(&Some("fixture-secret-token-value".to_owned()))
    );
    assert_eq!(envs.get("GITHUB_TOKEN"), Some(&None));
    assert_eq!(envs.get("GITHUB_ENTERPRISE_TOKEN"), Some(&None));
    assert_eq!(envs.get("GIT_ASKPASS"), Some(&None));
    assert_eq!(envs.get("SSH_ASKPASS"), Some(&None));
    assert_eq!(envs.get("SSH_AUTH_SOCK"), Some(&None));
    assert_eq!(envs.get("GIT_SSH_COMMAND"), Some(&None));
}
