use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use forge_core::git_http::{GitAction, GitTransferLimits};
use forge_core::git_ssh::SshKeyOwnerKind;
use forge_server::api::Server;
use forge_server::git_http::jsonl_access_writer;
use forge_server::git_ssh::{
    GitSshConfig, GitSshServer, inspect_host_key_file, parse_openssh_public_key,
};
use forge_store::SqliteStore;
use forge_store::git_ssh::{NewHostKey, NewSshKey};
use serde_json::{Value, json};

struct Sandbox {
    root: PathBuf,
    repos: PathBuf,
    db: PathBuf,
}

impl Sandbox {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "sup-git-ssh-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let repos = root.join("repos");
        std::fs::create_dir_all(&repos).unwrap();
        let db = root.join("supremal.db");
        Self { root, repos, db }
    }

    fn create_bare_repo(&self, repo: &str) -> PathBuf {
        let bare = self.repos.join(format!("{repo}.git"));
        std::fs::create_dir_all(bare.parent().unwrap()).unwrap();
        run_git(&self.root, &["init", "--bare", bare.to_str().unwrap()]);
        run_git(&bare, &["symbolic-ref", "HEAD", "refs/heads/main"]);

        // Seed an initial commit via a temporary working tree.
        let seed = self.root.join(format!("seed-{}", repo.replace('/', "_")));
        std::fs::create_dir_all(&seed).unwrap();
        run_git(&seed, &["init", "-b", "main"]);
        run_git(&seed, &["config", "user.name", "Supremal Test"]);
        run_git(&seed, &["config", "user.email", "test@supremal.local"]);
        std::fs::write(seed.join("README.md"), format!("# {repo}\n")).unwrap();
        run_git(&seed, &["add", "README.md"]);
        run_git(&seed, &["commit", "-m", "initial commit"]);
        run_git(&seed, &["push", bare.to_str().unwrap(), "main"]);
        std::fs::remove_dir_all(&seed).unwrap();
        bare
    }

    fn generate_keypair(&self, name: &str, kind: &str) -> (PathBuf, String, String) {
        let priv_path = self.root.join(name);
        let mut cmd = Command::new("ssh-keygen");
        cmd.args(["-q", "-t", kind, "-N", "", "-f"]).arg(&priv_path);
        if kind == "ecdsa" {
            cmd.args(["-b", "256"]);
        }
        let status = cmd.status().unwrap();
        assert!(status.success(), "ssh-keygen failed for {kind}");
        let pub_raw = std::fs::read_to_string(priv_path.with_extension("pub"))
            .or_else(|_| std::fs::read_to_string(format!("{}.pub", priv_path.display())))
            .unwrap();
        let (canonical, fingerprint) = parse_openssh_public_key(&pub_raw).unwrap();
        (priv_path, canonical, fingerprint)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn run_git(dir: &Path, args: &[&str]) -> Output {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out
}

const KNOWN_HOSTS_NULL: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

fn ssh_command_env(key_path: &Path, extra_opts: &str) -> String {
    let key = key_path.to_string_lossy().replace('\\', "/");
    if extra_opts.is_empty() {
        format!(
            "ssh -i '{key}' -o StrictHostKeyChecking=no -o UserKnownHostsFile={KNOWN_HOSTS_NULL} -o IdentitiesOnly=yes -o BatchMode=yes"
        )
    } else {
        format!(
            "ssh -i '{key}' -o StrictHostKeyChecking=no -o UserKnownHostsFile={KNOWN_HOSTS_NULL} -o IdentitiesOnly=yes -o BatchMode=yes {extra_opts}"
        )
    }
}

fn run_ssh(addr: std::net::SocketAddr, key_path: &Path, extra_args: &[&str]) -> Output {
    let known_hosts_opt = format!("UserKnownHostsFile={KNOWN_HOSTS_NULL}");
    Command::new("ssh")
        .args([
            "-i",
            key_path.to_str().unwrap(),
            "-p",
            &addr.port().to_string(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            &known_hosts_opt,
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
        ])
        .args(extra_args)
        .arg(format!("git@{}", addr.ip()))
        .output()
        .unwrap()
}

#[test]
fn personal_key_clone_push_and_audit_without_key_material() {
    let sb = Sandbox::new("personal");
    let bare = sb.create_bare_repo("team/app");
    let (priv_key, pub_key, fp) = sb.generate_keypair("alice_ed25519", "ed25519");

    let mut store = SqliteStore::open(&sb.db).unwrap();
    let key = store
        .create_ssh_key(
            NewSshKey {
                owner: "alice",
                owner_kind: SshKeyOwnerKind::Person,
                title: "laptop",
                fingerprint: &fp,
                public_key: &pub_key,
                allowed_repos: &["team/app"],
                allowed_action: GitAction::Write,
                expires_at_ms: None,
            },
            1_000,
        )
        .unwrap();
    drop(store);

    let log_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let server = GitSshServer::bind(GitSshConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        repos_root: sb.repos.clone(),
        db_path: sb.db.clone(),
        host_key_paths: Vec::new(),
        limits: GitTransferLimits::default(),
        access_log: Some(jsonl_access_writer(SharedBuf(Arc::clone(&log_buf)))),
        clock: None,
    })
    .unwrap();

    let url = format!("ssh://git@{}/team/app.git", server.local_addr());
    let clone_dir = sb.root.join("clone");
    let clone_out = Command::new("git")
        .env("GIT_SSH_COMMAND", ssh_command_env(&priv_key, ""))
        .args(["clone", &url, clone_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        clone_out.status.success(),
        "git clone failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(clone_dir.join("README.md"))
            .unwrap()
            .replace("\r\n", "\n"),
        "# team/app\n"
    );

    // Push a new commit over SSH.
    run_git(&clone_dir, &["config", "user.name", "Alice"]);
    run_git(&clone_dir, &["config", "user.email", "alice@example.com"]);
    std::fs::write(clone_dir.join("hello.txt"), "hello over ssh\n").unwrap();
    run_git(&clone_dir, &["add", "hello.txt"]);
    run_git(&clone_dir, &["commit", "-m", "add hello"]);
    let push_out = Command::new("git")
        .current_dir(&clone_dir)
        .env("GIT_SSH_COMMAND", ssh_command_env(&priv_key, ""))
        .args(["push", "origin", "main"])
        .output()
        .unwrap();
    assert!(
        push_out.status.success(),
        "git push failed: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );

    // Verify bare repo received the commit.
    let log = run_git(&bare, &["log", "--oneline", "-n", "2"]);
    let log_str = String::from_utf8_lossy(&log.stdout);
    assert!(
        log_str.contains("add hello"),
        "missing pushed commit: {log_str}"
    );

    // Verify last_used_at_ms and audit events, and ensure zero raw key material is logged.
    let reader = SqliteStore::open_readonly(&sb.db).unwrap();
    let updated = reader.get_ssh_key(&key.id).unwrap().unwrap();
    assert!(updated.last_used_at_ms.is_some());
    let events = reader.list_ssh_audit_events(20).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.allowed && e.action == Some(GitAction::Read))
    );
    assert!(
        events
            .iter()
            .any(|e| e.allowed && e.action == Some(GitAction::Write))
    );
    let priv_raw = std::fs::read_to_string(&priv_key).unwrap();
    let pub_token = pub_key.split_whitespace().nth(1).unwrap();
    let jsonl = String::from_utf8(log_buf.lock().unwrap().clone()).unwrap();
    assert!(!jsonl.contains(pub_token));
    assert!(!jsonl.contains("PRIVATE KEY"));
    assert!(!jsonl.contains(&priv_raw));

    server.shutdown().unwrap();
}

#[test]
fn deploy_key_read_only_repo_scope_expiry_and_immediate_revocation() {
    let sb = Sandbox::new("deploy");
    sb.create_bare_repo("team/app");
    sb.create_bare_repo("other/repo");
    let (ci_priv, ci_pub, ci_fp) = sb.generate_keypair("ci_ed25519", "ed25519");

    let mut store = SqliteStore::open(&sb.db).unwrap();
    let ci_key = store
        .create_ssh_key(
            NewSshKey {
                owner: "ci-runner",
                owner_kind: SshKeyOwnerKind::Machine,
                title: "ci-ro",
                fingerprint: &ci_fp,
                public_key: &ci_pub,
                allowed_repos: &["team/app"],
                allowed_action: GitAction::Read,
                expires_at_ms: Some(5_000),
            },
            1_000,
        )
        .unwrap();
    drop(store);

    let clock_val = Arc::new(AtomicU64::new(1_000));
    let clock_ref = Arc::clone(&clock_val);
    let server = GitSshServer::bind(GitSshConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        repos_root: sb.repos.clone(),
        db_path: sb.db.clone(),
        host_key_paths: Vec::new(),
        limits: GitTransferLimits::default(),
        access_log: None,
        clock: Some(Arc::new(move || clock_ref.load(Ordering::Relaxed))),
    })
    .unwrap();

    // 1. Clone allowed repo succeeds.
    let clone_dir = sb.root.join("ci-clone");
    let out = Command::new("git")
        .env("GIT_SSH_COMMAND", ssh_command_env(&ci_priv, ""))
        .args([
            "clone",
            &format!("ssh://git@{}/team/app.git", server.local_addr()),
            clone_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Push with read-only deploy key fails with ForbiddenAction.
    run_git(&clone_dir, &["config", "user.name", "CI"]);
    run_git(&clone_dir, &["config", "user.email", "ci@example.com"]);
    std::fs::write(clone_dir.join("ci.txt"), "nope\n").unwrap();
    run_git(&clone_dir, &["add", "ci.txt"]);
    run_git(&clone_dir, &["commit", "-m", "ci commit"]);
    let push_out = Command::new("git")
        .current_dir(&clone_dir)
        .env("GIT_SSH_COMMAND", ssh_command_env(&ci_priv, ""))
        .args(["push", "origin", "main"])
        .output()
        .unwrap();
    assert!(!push_out.status.success());
    let push_err = String::from_utf8_lossy(&push_out.stderr);
    assert!(
        push_err.contains("SSH key does not permit this action"),
        "unexpected stderr: {push_err}"
    );

    // 3. Clone other repo fails with ForbiddenRepository.
    let other_out = Command::new("git")
        .env("GIT_SSH_COMMAND", ssh_command_env(&ci_priv, ""))
        .args([
            "clone",
            &format!("ssh://git@{}/other/repo.git", server.local_addr()),
            sb.root.join("other-clone").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!other_out.status.success());
    let other_err = String::from_utf8_lossy(&other_out.stderr);
    assert!(
        other_err.contains("SSH key does not grant access to this repository"),
        "unexpected stderr: {other_err}"
    );

    // 4. Advance clock past expiry -> fails with KeyExpired.
    clock_val.store(5_000, Ordering::Relaxed);
    let expired_out = Command::new("git")
        .env("GIT_SSH_COMMAND", ssh_command_env(&ci_priv, ""))
        .args([
            "ls-remote",
            &format!("ssh://git@{}/team/app.git", server.local_addr()),
        ])
        .output()
        .unwrap();
    assert!(!expired_out.status.success());

    // 5. Rewind clock, revoke key in SQLite -> fails immediately with KeyRevoked.
    clock_val.store(2_000, Ordering::Relaxed);
    let mut store = SqliteStore::open(&sb.db).unwrap();
    store.revoke_ssh_key(&ci_key.id, 2_000).unwrap();
    drop(store);
    let revoked_out = Command::new("git")
        .env("GIT_SSH_COMMAND", ssh_command_env(&ci_priv, ""))
        .args([
            "ls-remote",
            &format!("ssh://git@{}/team/app.git", server.local_addr()),
        ])
        .output()
        .unwrap();
    assert!(!revoked_out.status.success());

    let reader = SqliteStore::open_readonly(&sb.db).unwrap();
    let events = reader.list_ssh_audit_events(50).unwrap();
    let refusals: Vec<&str> = events.iter().filter_map(|e| e.refusal.as_deref()).collect();
    assert!(refusals.contains(&"forbidden_action"), "{refusals:?}");
    assert!(refusals.contains(&"forbidden_repository"), "{refusals:?}");
    assert!(refusals.contains(&"key_expired"), "{refusals:?}");
    assert!(refusals.contains(&"key_revoked"), "{refusals:?}");

    server.shutdown().unwrap();
}

#[test]
fn refuses_shell_subsystem_traversal_and_command_injection_and_logs_audit() {
    let sb = Sandbox::new("refusals");
    sb.create_bare_repo("team/app");
    let (priv_key, pub_key, fp) = sb.generate_keypair("dev_ed25519", "ed25519");

    let mut store = SqliteStore::open(&sb.db).unwrap();
    store
        .create_ssh_key(
            NewSshKey {
                owner: "dev",
                owner_kind: SshKeyOwnerKind::Person,
                title: "dev-key",
                fingerprint: &fp,
                public_key: &pub_key,
                allowed_repos: &["team/app"],
                allowed_action: GitAction::Write,
                expires_at_ms: None,
            },
            1_000,
        )
        .unwrap();
    drop(store);

    let server = GitSshServer::bind(GitSshConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        repos_root: sb.repos.clone(),
        db_path: sb.db.clone(),
        host_key_paths: Vec::new(),
        limits: GitTransferLimits::default(),
        access_log: None,
        clock: None,
    })
    .unwrap();
    let addr = server.local_addr();

    // Shell request
    let shell_out = run_ssh(addr, &priv_key, &["-T"]);
    assert!(!shell_out.status.success());

    let known_hosts_opt = format!("UserKnownHostsFile={KNOWN_HOSTS_NULL}");

    // SFTP subsystem request (`ssh ... -s git@host sftp`)
    let sftp_out = Command::new("ssh")
        .args([
            "-i",
            priv_key.to_str().unwrap(),
            "-p",
            &addr.port().to_string(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            &known_hosts_opt,
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-s",
            &format!("git@{}", addr.ip()),
            "sftp",
        ])
        .output()
        .unwrap();
    assert!(!sftp_out.status.success());

    // Reverse port forwarding request (`ssh -R ... -o ExitOnForwardFailure=yes`)
    let fwd_out = Command::new("ssh")
        .args([
            "-i",
            priv_key.to_str().unwrap(),
            "-p",
            &addr.port().to_string(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            &known_hosts_opt,
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "ExitOnForwardFailure=yes",
            "-N",
            "-R",
            "127.0.0.1:0:127.0.0.1:80",
            &format!("git@{}", addr.ip()),
        ])
        .output()
        .unwrap();
    assert!(!fwd_out.status.success());

    // Path traversal exec
    let traversal_out = Command::new("ssh")
        .args([
            "-i",
            priv_key.to_str().unwrap(),
            "-p",
            &addr.port().to_string(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            &known_hosts_opt,
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            &format!("git@{}", addr.ip()),
            "git-upload-pack '../etc/passwd'",
        ])
        .output()
        .unwrap();
    assert!(!traversal_out.status.success());

    // Command injection exec
    let inject_out = Command::new("ssh")
        .args([
            "-i",
            priv_key.to_str().unwrap(),
            "-p",
            &addr.port().to_string(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            &known_hosts_opt,
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            &format!("git@{}", addr.ip()),
            "git-upload-pack 'team/app.git' && id",
        ])
        .output()
        .unwrap();
    assert!(!inject_out.status.success());

    let reader = SqliteStore::open_readonly(&sb.db).unwrap();
    let events = reader.list_ssh_audit_events(50).unwrap();
    let refusals: Vec<&str> = events.iter().filter_map(|e| e.refusal.as_deref()).collect();
    assert!(refusals.contains(&"shell_disallowed"), "{refusals:?}");
    assert!(refusals.contains(&"subsystem_disallowed"), "{refusals:?}");
    assert!(refusals.contains(&"forwarding_disallowed"), "{refusals:?}");
    assert!(
        refusals.contains(&"invalid_repository_path"),
        "{refusals:?}"
    );
    assert!(refusals.contains(&"command_disallowed"), "{refusals:?}");

    server.shutdown().unwrap();
}

#[test]
fn host_key_rotation_window_serves_both_then_retires_old() {
    let sb = Sandbox::new("host-rotation");
    sb.create_bare_repo("team/app");
    let (client_priv, client_pub, client_fp) = sb.generate_keypair("client_ed25519", "ed25519");
    let (host_ed25519, _, _) = sb.generate_keypair("host_ed25519", "ed25519");
    let (host_ecdsa, _, _) = sb.generate_keypair("host_ecdsa", "ecdsa");
    let (alg_ed, fp_ed) = inspect_host_key_file(&host_ed25519).unwrap();
    let (alg_ec, fp_ec) = inspect_host_key_file(&host_ecdsa).unwrap();

    let mut store = SqliteStore::open(&sb.db).unwrap();
    store
        .create_ssh_key(
            NewSshKey {
                owner: "alice",
                owner_kind: SshKeyOwnerKind::Person,
                title: "laptop",
                fingerprint: &client_fp,
                public_key: &client_pub,
                allowed_repos: &["team/app"],
                allowed_action: GitAction::Read,
                expires_at_ms: None,
            },
            0,
        )
        .unwrap();
    store
        .register_ssh_host_key(
            NewHostKey {
                id: Some("hk-ed25519"),
                fingerprint: &fp_ed,
                algorithm: &alg_ed,
                key_path: host_ed25519.to_str().unwrap(),
                active_from_ms: 0,
                retire_after_ms: Some(1_000),
            },
            0,
        )
        .unwrap();
    store
        .register_ssh_host_key(
            NewHostKey {
                id: Some("hk-ecdsa"),
                fingerprint: &fp_ec,
                algorithm: &alg_ec,
                key_path: host_ecdsa.to_str().unwrap(),
                active_from_ms: 800,
                retire_after_ms: None,
            },
            800,
        )
        .unwrap();
    drop(store);

    let clock_val = Arc::new(AtomicU64::new(500));
    let clock_ref = Arc::clone(&clock_val);
    let server = GitSshServer::bind(GitSshConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        repos_root: sb.repos.clone(),
        db_path: sb.db.clone(),
        host_key_paths: Vec::new(),
        limits: GitTransferLimits::default(),
        access_log: None,
        clock: Some(Arc::new(move || clock_ref.load(Ordering::Relaxed))),
    })
    .unwrap();
    let url = format!("ssh://git@{}/team/app.git", server.local_addr());

    let ls_remote_with_alg = |alg: &str| {
        Command::new("git")
            .env(
                "GIT_SSH_COMMAND",
                ssh_command_env(&client_priv, &format!("-o HostKeyAlgorithms={alg}")),
            )
            .args(["ls-remote", &url])
            .output()
            .unwrap()
            .status
            .success()
    };

    // Before overlap (t = 500): only ed25519 active.
    assert!(ls_remote_with_alg("ssh-ed25519"));
    assert!(!ls_remote_with_alg("ecdsa-sha2-nistp256"));

    // During overlap window (t = 900): both keys served simultaneously.
    clock_val.store(900, Ordering::Relaxed);
    assert_eq!(server.active_host_keys_at(900).unwrap().len(), 2);
    assert!(ls_remote_with_alg("ssh-ed25519"));
    assert!(ls_remote_with_alg("ecdsa-sha2-nistp256"));

    // After retirement (t = 1_000): old ed25519 stops being advertised; ecdsa stays active.
    clock_val.store(1_000, Ordering::Relaxed);
    assert_eq!(server.active_host_keys_at(1_000).unwrap().len(), 1);
    assert!(!ls_remote_with_alg("ssh-ed25519"));
    assert!(ls_remote_with_alg("ecdsa-sha2-nistp256"));

    server.shutdown().unwrap();
}

#[test]
fn http_api_personal_and_deploy_key_crud_rotation_and_revocation() {
    let sb = Sandbox::new("http-api");
    let (priv1, pub1, fp1) = sb.generate_keypair("k1", "ed25519");
    let (_priv2, pub2, fp2) = sb.generate_keypair("k2", "ed25519");
    let (_priv3, pub3, fp3) = sb.generate_keypair("k3", "ed25519");
    let (_priv4, pub4, fp4) = sb.generate_keypair("k4", "ed25519");
    let priv1_raw = std::fs::read_to_string(&priv1).unwrap();

    let server = Server::bind("127.0.0.1:0".parse().unwrap(), &sb.db).unwrap();

    let api_call = |method: &str, path: &str, body: Option<Value>| -> (u16, Value) {
        let mut stream = TcpStream::connect(server.local_addr()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let body_bytes = body.map(|v| v.to_string()).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            server.local_addr(),
            server.session_token(),
            body_bytes.len(),
            body_bytes,
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap();
        let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        (status, serde_json::from_str(resp_body).unwrap())
    };

    // Private key material is rejected.
    let (status, _) = api_call(
        "POST",
        "/api/v1/ssh-keys",
        Some(json!({
            "title": "bad",
            "public_key": priv1_raw,
            "allowed_repos": ["team/app"]
        })),
    );
    assert_eq!(status, 400);

    // Personal key CRUD + rotate + revoke + delete.
    let (status, created) = api_call(
        "POST",
        "/api/v1/ssh-keys",
        Some(json!({
            "title": "laptop",
            "public_key": pub1,
            "allowed_repos": ["team/app"],
            "allowed_action": "write"
        })),
    );
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["data"]["fingerprint"], fp1);
    let id1 = created["data"]["id"].as_str().unwrap().to_owned();

    let (status, listed) = api_call("GET", "/api/v1/ssh-keys", None);
    assert_eq!(status, 200);
    assert_eq!(listed["data"]["items"].as_array().unwrap().len(), 1);

    let (status, rotated) = api_call(
        "POST",
        &format!("/api/v1/ssh-keys/{id1}/rotate"),
        Some(json!({"public_key": pub2})),
    );
    assert_eq!(status, 200, "{rotated}");
    assert_eq!(rotated["data"]["fingerprint"], fp2);
    assert_eq!(rotated["data"]["rotated_from_id"], id1);
    let id2 = rotated["data"]["id"].as_str().unwrap().to_owned();

    let (status, revoked) = api_call("POST", &format!("/api/v1/ssh-keys/{id2}/revoke"), None);
    assert_eq!(status, 200);
    assert!(revoked["data"]["revoked_at_ms"].is_u64());

    let (status, deleted) = api_call("DELETE", &format!("/api/v1/ssh-keys/{id2}"), None);
    assert_eq!(status, 200);
    assert_eq!(deleted["data"]["deleted"], true);

    // Deploy key CRUD + rotate + revoke + delete.
    let (status, dep) = api_call(
        "POST",
        "/api/v1/repos/team/app/deploy-keys",
        Some(json!({
            "title": "ci-bot",
            "public_key": pub3,
            "allowed_action": "read"
        })),
    );
    assert_eq!(status, 201, "{dep}");
    assert_eq!(dep["data"]["owner_kind"], "machine");
    assert_eq!(dep["data"]["fingerprint"], fp3);
    let dep_id = dep["data"]["id"].as_str().unwrap().to_owned();

    let (status, dep_list) = api_call("GET", "/api/v1/repos/team/app/deploy-keys", None);
    assert_eq!(status, 200);
    assert_eq!(dep_list["data"]["items"].as_array().unwrap().len(), 1);

    let (status, dep_rot) = api_call(
        "POST",
        &format!("/api/v1/repos/team/app/deploy-keys/{dep_id}/rotate"),
        Some(json!({"public_key": pub4})),
    );
    assert_eq!(status, 200, "{dep_rot}");
    assert_eq!(dep_rot["data"]["fingerprint"], fp4);
    let dep_id2 = dep_rot["data"]["id"].as_str().unwrap().to_owned();

    let (status, dep_rev) = api_call(
        "POST",
        &format!("/api/v1/repos/team/app/deploy-keys/{dep_id2}/revoke"),
        None,
    );
    assert_eq!(status, 200);
    assert!(dep_rev["data"]["revoked_at_ms"].is_u64());

    let (status, dep_del) = api_call(
        "DELETE",
        &format!("/api/v1/repos/team/app/deploy-keys/{dep_id2}"),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(dep_del["data"]["deleted"], true);

    server.shutdown().unwrap();
}

#[cfg(unix)]
#[test]
fn revoked_key_fails_immediately_on_reused_ssh_connection() {
    let sb = Sandbox::new("reused-revoke");
    sb.create_bare_repo("team/app");
    let (priv_key, pub_key, fp) = sb.generate_keypair("reuse_ed25519", "ed25519");

    let mut store = SqliteStore::open(&sb.db).unwrap();
    let key = store
        .create_ssh_key(
            NewSshKey {
                owner: "alice",
                owner_kind: SshKeyOwnerKind::Person,
                title: "mux-key",
                fingerprint: &fp,
                public_key: &pub_key,
                allowed_repos: &["team/app"],
                allowed_action: GitAction::Read,
                expires_at_ms: None,
            },
            1_000,
        )
        .unwrap();
    drop(store);

    let server = GitSshServer::bind(GitSshConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        repos_root: sb.repos.clone(),
        db_path: sb.db.clone(),
        host_key_paths: Vec::new(),
        limits: GitTransferLimits::default(),
        access_log: None,
        clock: None,
    })
    .unwrap();
    let url = format!("ssh://git@{}/team/app.git", server.local_addr());

    // Keep ControlPath under /tmp so it stays well below macOS's 104-byte sun_path
    // limit even with OpenSSH's 17-character temporary socket suffix.
    struct ControlSocketGuard {
        path: PathBuf,
        target: String,
    }
    impl Drop for ControlSocketGuard {
        fn drop(&mut self) {
            let _ = Command::new("ssh")
                .args([
                    "-o",
                    &format!("ControlPath={}", self.path.display()),
                    "-O",
                    "exit",
                    &self.target,
                ])
                .output();
            let _ = std::fs::remove_file(&self.path);
        }
    }

    static NEXT_CTL: AtomicUsize = AtomicUsize::new(0);
    let ctl = PathBuf::from(format!(
        "/tmp/sup-ssh-{}-{}.sock",
        std::process::id(),
        NEXT_CTL.fetch_add(1, Ordering::Relaxed)
    ));
    let ctl_guard = ControlSocketGuard {
        path: ctl.clone(),
        target: format!("git@{}", server.local_addr().ip()),
    };
    let mux_opts = format!(
        "-o ControlMaster=auto -o ControlPath={} -o ControlPersist=30s",
        ctl.display()
    );

    // 1. First ls-remote establishes the multiplexed SSH master connection.
    let first = Command::new("git")
        .env("GIT_SSH_COMMAND", ssh_command_env(&priv_key, &mux_opts))
        .args(["ls-remote", &url])
        .output()
        .unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );

    // 2. Revoke the key while the multiplexed SSH connection is still open!
    let mut store = SqliteStore::open(&sb.db).unwrap();
    store.revoke_ssh_key(&key.id, 2_000).unwrap();
    drop(store);

    // 3. Second ls-remote reuses the already-authenticated SSH connection -> must fail with KeyRevoked!
    let second = Command::new("git")
        .env("GIT_SSH_COMMAND", ssh_command_env(&priv_key, &mux_opts))
        .args(["ls-remote", &url])
        .output()
        .unwrap();
    assert!(!second.status.success());
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        stderr.contains("SSH key has been revoked"),
        "expected KeyRevoked on reused connection, got: {stderr}"
    );

    // Clean up control master socket before shutting down the server.
    drop(ctl_guard);
    server.shutdown().unwrap();
}
