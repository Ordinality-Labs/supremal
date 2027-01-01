use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_store::SqliteStore;
use serde_json::Value;

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "sup-store-res-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sup"));
        cmd.current_dir(&self.0)
            .env_remove("SUP_STORE_PATH")
            .env_remove("SUP_DATA_DIR")
            .env_remove("SUPREMAL_STORAGE_CONFIG")
            .args(args);
        cmd
    }

    fn git(&self, dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn init_git_repo(&self, name: &str) -> PathBuf {
        let repo = self.0.join(name);
        fs::create_dir_all(&repo).unwrap();
        self.git(&repo, &["init", "-b", "main"]);
        self.git(&repo, &["config", "user.name", "Supremal Test"]);
        self.git(&repo, &["config", "user.email", "test@supremal.invalid"]);
        fs::write(repo.join("file.txt"), "base\n").unwrap();
        self.git(&repo, &["add", "file.txt"]);
        self.git(&repo, &["commit", "-m", "initial"]);
        repo
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_code(out: &Output, expected: i32, context: &str) {
    assert_eq!(
        out.status.code(),
        Some(expected),
        "{context}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn start_and_stop_serve(mut cmd: Command, context: &str) -> Value {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let _ = child.kill();
    let output = child.wait_with_output().unwrap();
    assert!(
        !line.is_empty(),
        "{context}: serve produced no stdout; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(&line)
        .unwrap_or_else(|err| panic!("{context}: invalid JSON {line}: {err}"))
}

#[test]
fn sup_store_path_honored_across_all_store_commands_without_creating_default_db() {
    let dir = Sandbox::new("env-store-path");
    let configured_db = dir.path().join("isolated").join("custom.db");
    let default_db = dir.path().join(".supremal").join("supremal.db");

    // Seed the configured store with a budget, runner, and review draft so we verify
    // commands read and write the exact configured path.
    let run_with_store = |args: &[&str]| {
        let mut cmd = dir.cmd(args);
        cmd.env("SUP_STORE_PATH", &configured_db);
        cmd.output().unwrap()
    };

    assert_code(
        &run_with_store(&["budget", "set", "--money", "100", "--json"]),
        0,
        "budget set",
    );
    let budget_list = run_with_store(&["budget", "list", "--json"]);
    assert_code(&budget_list, 0, "budget list");
    let body: Value = serde_json::from_slice(&budget_list.stdout).unwrap();
    assert_eq!(body["data"]["budgets"].as_array().unwrap().len(), 1);

    let claims = run_with_store(&["claims", "--json"]);
    assert_code(&claims, 0, "claims");

    let runner_list = run_with_store(&["runner", "list", "--json"]);
    assert_code(&runner_list, 0, "runner list");

    let reuse_check = run_with_store(&["result", "reuse-policy", "--check", "lint", "--json"]);
    assert_code(&reuse_check, 0, "result reuse-policy read");
    let body: Value = serde_json::from_slice(&reuse_check.stdout).unwrap();
    assert_eq!(body["data"]["enabled"], false);

    let stop = run_with_store(&["stop", "--json"]);
    assert_code(&stop, 0, "stop");

    let auth = run_with_store(&["auth", "status"]);
    assert_code(&auth, 0, "auth status");

    let reviews = run_with_store(&["reviews", "--json"]);
    assert_code(&reviews, 0, "reviews");

    let mut serve_cmd = dir.cmd(&["serve", "--bind", "127.0.0.1:0", "--json"]);
    serve_cmd.env("SUP_STORE_PATH", &configured_db);
    let serve_json = start_and_stop_serve(serve_cmd, "serve with SUP_STORE_PATH");
    assert_eq!(serve_json["ok"], true);

    assert!(configured_db.exists(), "configured store should exist");
    assert!(
        !default_db.exists(),
        "default .supremal/supremal.db must not be created when SUP_STORE_PATH is set"
    );
}

#[test]
fn sup_data_dir_alone_directs_data_root_and_store_commands_to_same_root() {
    let dir = Sandbox::new("env-data-dir");
    let data_dir = dir.path().join("shared-root");
    let expected_db = data_dir.join("supremal.db");
    let default_root = dir.path().join(".supremal");

    let run_with_data_dir = |args: &[&str]| {
        let mut cmd = dir.cmd(args);
        cmd.env("SUP_DATA_DIR", &data_dir);
        cmd.output().unwrap()
    };

    // Store-backed commands resolve <SUP_DATA_DIR>/supremal.db
    assert_code(
        &run_with_data_dir(&["budget", "set", "--money", "250", "--json"]),
        0,
        "budget set via SUP_DATA_DIR",
    );
    assert!(expected_db.exists());

    assert_code(
        &run_with_data_dir(&["budget", "list", "--json"]),
        0,
        "budget list via SUP_DATA_DIR",
    );
    assert_code(
        &run_with_data_dir(&["claims", "--json"]),
        0,
        "claims via SUP_DATA_DIR",
    );
    assert_code(
        &run_with_data_dir(&["runner", "list", "--json"]),
        0,
        "runner list via SUP_DATA_DIR",
    );
    assert_code(
        &run_with_data_dir(&["result", "reuse-policy", "--check", "ci", "--json"]),
        0,
        "result reuse-policy via SUP_DATA_DIR",
    );
    assert_code(
        &run_with_data_dir(&["stop", "--json"]),
        0,
        "stop via SUP_DATA_DIR",
    );

    // Profile uses <SUP_DATA_DIR>
    let gh_cfg = run_with_data_dir(&[
        "profile",
        "work",
        "gh-config",
        "github:github.com:101",
        "--json",
    ]);
    assert_code(&gh_cfg, 0, "profile gh-config via SUP_DATA_DIR");
    let body: Value = serde_json::from_slice(&gh_cfg.stdout).unwrap();
    let cfg_path = body["data"]["path"].as_str().unwrap();
    assert!(
        Path::new(cfg_path).starts_with(&data_dir),
        "expected profile path under {data_dir:?}, got {cfg_path}"
    );

    // Doctor reads storage.json from <SUP_DATA_DIR>
    fs::write(
        data_dir.join("storage.json"),
        r#"{"files":{"backend":"invalid-backend"}}"#,
    )
    .unwrap();
    let doctor = run_with_data_dir(&["doctor", "--json"]);
    assert_code(&doctor, 1, "doctor rejects invalid storage.json");
    fs::remove_file(data_dir.join("storage.json")).unwrap();
    assert_code(
        &run_with_data_dir(&["doctor", "--json"]),
        0,
        "doctor ok via SUP_DATA_DIR",
    );

    // Export reads from <SUP_DATA_DIR>
    let bundle = dir.path().join("bundle");
    let export = run_with_data_dir(&["export", "--output", bundle.to_str().unwrap(), "--json"]);
    assert_code(&export, 0, "export via SUP_DATA_DIR");

    assert!(
        !default_root.exists(),
        "default .supremal directory must not be created when SUP_DATA_DIR is set"
    );
}

#[test]
fn empty_env_vars_are_treated_as_unset() {
    let dir = Sandbox::new("empty-env");
    let default_db = dir.path().join(".supremal").join("supremal.db");

    let mut cmd = dir.cmd(&["budget", "list", "--json"]);
    cmd.env("SUP_STORE_PATH", "").env("SUP_DATA_DIR", "");
    assert_code(&cmd.output().unwrap(), 0, "budget list with empty env vars");
    assert!(
        default_db.exists(),
        "empty env vars should fall back to .supremal/supremal.db"
    );

    let mut auth = dir.cmd(&["auth", "status"]);
    auth.env("SUP_STORE_PATH", "").env("SUP_DATA_DIR", "");
    assert_code(
        &auth.output().unwrap(),
        0,
        "auth status with empty env vars",
    );

    let mut profile = dir.cmd(&[
        "profile",
        "work",
        "gh-config",
        "github:github.com:101",
        "--json",
    ]);
    profile.env("SUP_STORE_PATH", "").env("SUP_DATA_DIR", "");
    let out = profile.output().unwrap();
    assert_code(&out, 0, "profile gh-config with empty env vars");
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    let path = body["data"]["path"].as_str().unwrap();
    let expected_root = dir.path().join(".supremal").canonicalize().unwrap();
    assert!(
        Path::new(path).starts_with(&expected_root),
        "expected default .supremal root {expected_root:?} for empty env vars, got {path}"
    );
}

#[test]
fn store_and_db_alias_parity_and_conflict_rejection() {
    let dir = Sandbox::new("flags-and-conflicts");
    let repo = dir.init_git_repo("repo");
    let db_a = dir.path().join("a").join("store.db");
    let db_b = dir.path().join("b").join("store.db");

    // sup serve --store PATH and sup serve --db PATH
    let serve_store = start_and_stop_serve(
        dir.cmd(&[
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--store",
            db_a.to_str().unwrap(),
            "--json",
        ]),
        "serve --store",
    );
    assert_eq!(serve_store["ok"], true);
    assert!(db_a.exists());

    let serve_db = start_and_stop_serve(
        dir.cmd(&[
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--db",
            db_b.to_str().unwrap(),
            "--json",
        ]),
        "serve --db",
    );
    assert_eq!(serve_db["ok"], true);
    assert!(db_b.exists());

    // sup budget list --store PATH
    let budget_db = dir.path().join("budget").join("b.db");
    assert_code(
        &dir.cmd(&[
            "budget",
            "list",
            "--store",
            budget_db.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap(),
        0,
        "budget list --store",
    );
    assert!(budget_db.exists());

    // sup stop --store PATH and sup doctor --store PATH
    let stop_db = dir.path().join("stop").join("s.db");
    {
        let mut store = SqliteStore::open(&stop_db).unwrap();
        store
            .record_queue_pause("owner/repo", "incident", 100)
            .unwrap();
    }
    assert_code(
        &dir.cmd(&["stop", "--store", stop_db.to_str().unwrap(), "--json"])
            .output()
            .unwrap(),
        0,
        "stop --store",
    );

    let doctor_out = dir
        .cmd(&["doctor", "--store", stop_db.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_code(&doctor_out, 0, "doctor --store");
    assert!(
        String::from_utf8_lossy(&doctor_out.stdout).contains("owner/repo"),
        "doctor --store should report queue pause from explicit store"
    );

    // sup resume --store PATH parses --store and exits 64 non-interactively
    let resume_out = dir
        .cmd(&["resume", "--store", stop_db.to_str().unwrap()])
        .output()
        .unwrap();
    assert_code(&resume_out, 64, "resume --store non-interactive");
    assert!(String::from_utf8_lossy(&resume_out.stderr).contains("sup resume [--store PATH]"));

    // sup export --store PATH and sup backup run --store PATH
    let bundle = dir.path().join("export-bundle");
    assert_code(
        &dir.cmd(&[
            "export",
            "--output",
            bundle.to_str().unwrap(),
            "--store",
            stop_db.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap(),
        0,
        "export --store",
    );

    let backup_dest = dir.path().join("backup-dest");
    assert_code(
        &dir.cmd(&[
            "backup",
            "run",
            "--store",
            stop_db.to_str().unwrap(),
            "--destination",
            backup_dest.to_str().unwrap(),
            "--force",
            "--json",
        ])
        .output()
        .unwrap(),
        0,
        "backup run --store",
    );

    // sup rehearse --store PATH succeeds and persists cache
    let rehearse_db = dir.path().join("rehearse").join("cache.db");
    let rehearse_out = dir
        .cmd(&[
            "rehearse",
            "--repo",
            repo.to_str().unwrap(),
            "--store",
            rehearse_db.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_code(&rehearse_out, 0, "rehearse --store");
    assert!(rehearse_db.exists());

    // sup mirror status --store PATH succeeds
    let mirror_db = dir.path().join("mirror").join("m.db");
    assert_code(
        &dir.cmd(&[
            "mirror",
            "status",
            "--store",
            mirror_db.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap(),
        0,
        "mirror status --store",
    );
    assert!(mirror_db.exists());

    // Passing both --store and --db exits 64 with a plain-text usage error
    let a = db_a.to_str().unwrap();
    let b = db_b.to_str().unwrap();
    let conflict_cases: &[(&str, &[&str])] = &[
        ("serve", &["serve", "--store", a, "--db", b]),
        (
            "rehearse",
            &[
                "rehearse",
                "--repo",
                repo.to_str().unwrap(),
                "--store",
                a,
                "--db",
                b,
            ],
        ),
        (
            "export",
            &[
                "export",
                "--output",
                bundle.to_str().unwrap(),
                "--store",
                a,
                "--db",
                b,
            ],
        ),
        ("backup run", &["backup", "run", "--store", a, "--db", b]),
        ("mirror", &["mirror", "status", "--store", a, "--db", b]),
    ];
    for (name, args) in conflict_cases {
        let out = dir.cmd(args).output().unwrap();
        assert_code(&out, 64, &format!("{name} conflict"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--store") && stderr.contains("--db"),
            "{name} conflict error should mention --store and --db, got: {stderr}"
        );
    }
}

#[test]
fn rehearse_remains_opt_in_for_cache_persistence() {
    let dir = Sandbox::new("rehearse-opt-in");
    let repo = dir.init_git_repo("repo");
    let data_dir = dir.path().join("only-data-dir");
    let default_db = dir.path().join(".supremal").join("supremal.db");

    // With neither --store, --db, nor SUP_STORE_PATH (even with SUP_DATA_DIR set),
    // rehearse does not create any SQLite database.
    let mut cmd = dir.cmd(&["rehearse", "--repo", repo.to_str().unwrap(), "--json"]);
    cmd.env("SUP_DATA_DIR", &data_dir);
    assert_code(&cmd.output().unwrap(), 0, "rehearse without store config");
    assert!(!default_db.exists());
    assert!(!data_dir.join("supremal.db").exists());

    // With SUP_STORE_PATH set, rehearse persists cache to SUP_STORE_PATH.
    let env_db = dir.path().join("env-rehearse").join("cache.db");
    let mut cmd = dir.cmd(&["rehearse", "--repo", repo.to_str().unwrap(), "--json"]);
    cmd.env("SUP_STORE_PATH", &env_db);
    assert_code(&cmd.output().unwrap(), 0, "rehearse with SUP_STORE_PATH");
    assert!(env_db.exists());
}

#[test]
fn data_dir_flag_on_profile_fixture_and_refresh_with_positional_refresh_compat() {
    let dir = Sandbox::new("data-dir-flags");
    let explicit_dir = dir.path().join("explicit-data");
    let env_dir = dir.path().join("env-data");

    // profile --data-dir overrides SUP_DATA_DIR
    let mut cmd = dir.cmd(&[
        "profile",
        "work",
        "gh-config",
        "github:github.com:42",
        "--data-dir",
        explicit_dir.to_str().unwrap(),
        "--json",
    ]);
    cmd.env("SUP_DATA_DIR", &env_dir);
    let out = cmd.output().unwrap();
    assert_code(&out, 0, "profile --data-dir");
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        Path::new(body["data"]["path"].as_str().unwrap()).starts_with(&explicit_dir),
        "profile --data-dir must override SUP_DATA_DIR"
    );

    // fixture record github accepts --data-dir (fails cleanly because profile DB doesn't exist in explicit_dir, not usage 64)
    let fixture_out = dir
        .cmd(&[
            "fixture",
            "record",
            "github",
            "owner/repo",
            "--profile",
            "work",
            "--data-dir",
            explicit_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_code(&fixture_out, 1, "fixture record github --data-dir parsed");

    // refresh with --data-dir and legacy positional DATA_DIR both succeed
    let repo = dir.init_git_repo("refresh-repo");
    let refresh_flag_dir = dir.path().join("refresh-flag-data");
    let out_flag = dir
        .cmd(&[
            "refresh",
            "--data-dir",
            refresh_flag_dir.to_str().unwrap(),
            repo.to_str().unwrap(),
            "main",
            "HEAD",
            "near",
            "no-incident",
        ])
        .output()
        .unwrap();
    assert_code(&out_flag, 0, "refresh --data-dir");

    let refresh_pos_dir = dir.path().join("refresh-pos-data");
    let out_pos = dir
        .cmd(&[
            "refresh",
            repo.to_str().unwrap(),
            refresh_pos_dir.to_str().unwrap(),
            "main",
            "HEAD",
            "near",
            "no-incident",
        ])
        .output()
        .unwrap();
    assert_code(&out_pos, 0, "refresh positional DATA_DIR");

    // Passing both --data-dir and positional DATA_DIR exits 64
    let out_conflict = dir
        .cmd(&[
            "refresh",
            "--data-dir",
            refresh_flag_dir.to_str().unwrap(),
            repo.to_str().unwrap(),
            refresh_pos_dir.to_str().unwrap(),
            "main",
            "HEAD",
            "near",
            "no-incident",
        ])
        .output()
        .unwrap();
    assert_code(
        &out_conflict,
        64,
        "refresh conflicting --data-dir + positional",
    );
}

#[test]
fn diff_defaults_repo_to_current_directory() {
    let dir = Sandbox::new("diff-default-repo");
    let repo = dir.init_git_repo("checkout");

    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&repo)
        .args(["diff", "--base", "HEAD", "--head", "HEAD", "--json"])
        .output()
        .unwrap();
    assert_code(&out, 0, "sup diff without --repo");
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["command"], "diff");
    assert_eq!(body["data"]["total_files"], 0);
}
