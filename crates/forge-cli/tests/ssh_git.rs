use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct CliSandbox {
    root: PathBuf,
    repos: PathBuf,
    db: PathBuf,
}

impl CliSandbox {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "sup-cli-ssh-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let repos = root.join("repos");
        std::fs::create_dir_all(&repos).unwrap();
        let db = root.join("supremal.db");
        Self { root, repos, db }
    }

    fn sup(&self, args: &[&str]) -> (bool, Value) {
        let output = Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(args)
            .arg("--store")
            .arg(&self.db)
            .arg("--json")
            .output()
            .unwrap();
        let value: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!(
                "invalid json stdout={:?} stderr={:?}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
        (output.status.success(), value["data"].clone())
    }

    fn keygen(&self, name: &str) -> (PathBuf, PathBuf) {
        let priv_path = self.root.join(name);
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&priv_path)
            .status()
            .unwrap();
        assert!(status.success());
        let pub_path = PathBuf::from(format!("{}.pub", priv_path.display()));
        (priv_path, pub_path)
    }

    fn init_bare_repo(&self, repo: &str) {
        let bare = self.repos.join(format!("{repo}.git"));
        std::fs::create_dir_all(bare.parent().unwrap()).unwrap();
        git(&self.root, &["init", "--bare", bare.to_str().unwrap()]);
        git(&bare, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        let seed = self.root.join("seed");
        std::fs::create_dir_all(&seed).unwrap();
        git(&seed, &["init", "-b", "main"]);
        git(&seed, &["config", "user.name", "Supremal"]);
        git(&seed, &["config", "user.email", "sup@example.com"]);
        std::fs::write(seed.join("README.md"), "# cli test\n").unwrap();
        git(&seed, &["add", "README.md"]);
        git(&seed, &["commit", "-m", "seed"]);
        git(&seed, &["push", bare.to_str().unwrap(), "main"]);
        std::fs::remove_dir_all(&seed).unwrap();
    }
}

impl Drop for CliSandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cli_ssh_key_commands_and_serve_git_ssh_clone_push() {
    let sb = CliSandbox::new("e2e");
    sb.init_bare_repo("team/app");
    let (priv1, pub1) = sb.keygen("alice1");
    let (_priv2, pub2) = sb.keygen("alice2");
    let (_ci_priv, ci_pub) = sb.keygen("ci1");
    let (host_priv, _) = sb.keygen("host1");

    // Personal key add / list / show / rotate / revoke / delete
    let (ok, added) = sb.sup(&[
        "ssh-key",
        "add",
        "--title",
        "laptop",
        "--key-file",
        pub1.to_str().unwrap(),
        "--repo",
        "team/app",
        "--write",
    ]);
    assert!(ok, "{added}");
    let key_id = added["id"].as_str().unwrap().to_owned();

    let (ok, listed) = sb.sup(&["ssh-key", "list"]);
    assert!(ok);
    assert_eq!(listed.as_array().unwrap().len(), 1);

    // Deploy key add / list / revoke
    let (ok, dep) = sb.sup(&[
        "ssh-key",
        "deploy-add",
        "team/app",
        "--title",
        "ci-ro",
        "--key-file",
        ci_pub.to_str().unwrap(),
        "--read-only",
    ]);
    assert!(ok, "{dep}");
    assert_eq!(dep["owner_kind"], "machine");
    let dep_id = dep["id"].as_str().unwrap().to_owned();

    let (ok, dep_list) = sb.sup(&["ssh-key", "deploy-list", "team/app"]);
    assert!(ok);
    assert_eq!(dep_list.as_array().unwrap().len(), 1);

    let (ok, dep_rev) = sb.sup(&["ssh-key", "deploy-revoke", &dep_id]);
    assert!(ok);
    assert!(dep_rev["revoked_at_ms"].is_u64());

    // Host key add & list
    let (ok, hk) = sb.sup(&[
        "ssh-key",
        "host-add",
        "--id",
        "hk-1",
        "--active-from-ms",
        "0",
        "--key-file",
        host_priv.to_str().unwrap(),
    ]);
    assert!(ok, "{hk}");
    let (ok, hk_list) = sb.sup(&["ssh-key", "host-list"]);
    assert!(ok);
    assert_eq!(hk_list.as_array().unwrap().len(), 1);

    // Start `sup serve --git --repos-dir PATH --db PATH --ssh-bind 127.0.0.1:0 --json`
    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args([
                "serve",
                "--git",
                "--repos-dir",
                sb.repos.to_str().unwrap(),
                "--db",
                sb.db.to_str().unwrap(),
                "--ssh-bind",
                "127.0.0.1:0",
                "--json",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let startup: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(startup["command"], "serve");
    assert_eq!(startup["ok"], true);
    let ssh_addr = startup["data"]["ssh_address"].as_str().unwrap();
    assert_eq!(startup["data"]["ssh_url"], format!("ssh://{ssh_addr}"));
    assert!(startup["data"].get("address").is_none());

    // Run real git clone and git push over SSH against the CLI daemon.
    let clone_dir = sb.root.join("clone");
    let key = priv1.to_string_lossy().replace('\\', "/");
    let known_hosts_null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let ssh_cmd = format!(
        "ssh -i '{key}' -o StrictHostKeyChecking=no -o UserKnownHostsFile={known_hosts_null} -o IdentitiesOnly=yes -o BatchMode=yes"
    );
    let out = Command::new("git")
        .env("GIT_SSH_COMMAND", &ssh_cmd)
        .args([
            "clone",
            &format!("ssh://git@{ssh_addr}/team/app.git"),
            clone_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    git(&clone_dir, &["config", "user.name", "Alice"]);
    git(&clone_dir, &["config", "user.email", "alice@example.com"]);
    std::fs::write(clone_dir.join("note.txt"), "pushed via sup serve --git\n").unwrap();
    git(&clone_dir, &["add", "note.txt"]);
    git(&clone_dir, &["commit", "-m", "cli ssh push"]);
    let push = Command::new("git")
        .current_dir(&clone_dir)
        .env("GIT_SSH_COMMAND", &ssh_cmd)
        .args(["push", "origin", "main"])
        .output()
        .unwrap();
    assert!(
        push.status.success(),
        "{}",
        String::from_utf8_lossy(&push.stderr)
    );

    // Rotate key while server is running -> old key immediately stops working.
    let (ok, rotated) = sb.sup(&[
        "ssh-key",
        "rotate",
        &key_id,
        "--key-file",
        pub2.to_str().unwrap(),
    ]);
    assert!(ok, "{rotated}");
    let ls_old = Command::new("git")
        .env("GIT_SSH_COMMAND", &ssh_cmd)
        .args(["ls-remote", &format!("ssh://git@{ssh_addr}/team/app.git")])
        .output()
        .unwrap();
    assert!(!ls_old.status.success());

    // Audit log recorded the allowed transfers and refused revoked key.
    let (ok, audit) = sb.sup(&["ssh-key", "audit"]);
    assert!(ok);
    assert!(!audit.as_array().unwrap().is_empty());

    drop(child);
}

#[test]
fn serve_git_can_run_http_and_ssh_together() {
    let sb = CliSandbox::new("dual");
    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args([
                "serve",
                "--git",
                "--repos-dir",
                sb.repos.to_str().unwrap(),
                "--db",
                sb.db.to_str().unwrap(),
                "--bind",
                "127.0.0.1:0",
                "--ssh-bind",
                "127.0.0.1:0",
                "--json",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let startup: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(startup["ok"], true);
    assert!(startup["data"]["address"].is_string());
    assert!(startup["data"]["url"].is_string());
    assert!(startup["data"]["ssh_address"].is_string());
    assert!(startup["data"]["ssh_url"].is_string());
    drop(child);
}
