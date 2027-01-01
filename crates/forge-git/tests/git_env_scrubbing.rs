use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use forge_core::batch_rehearsal::CandidateCheckSpec;
use forge_core::check_class::CheckClass;
use forge_core::trunk::CheckVerdict;
use forge_git::{
    ManagedMirror, QueuedHead, TrunkCheckCommand, local_heads, resolve_commits, safe_git_command,
};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
static ENV_LOCK: Mutex<()> = Mutex::new(());

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "supremal-git-env-scrub-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct EnvGuard {
    saved: Vec<(String, Option<OsString>)>,
}

impl EnvGuard {
    fn set(vars: &[(&str, &str)]) -> Self {
        let mut saved = Vec::with_capacity(vars.len());
        for (key, value) in vars {
            saved.push(((*key).to_owned(), std::env::var_os(key)));
            // SAFETY: Every test in this binary that mutates process env holds ENV_LOCK.
            unsafe {
                std::env::set_var(key, value);
            }
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, old) in self.saved.iter().rev() {
            // SAFETY: Restored while ENV_LOCK is still held by the caller.
            unsafe {
                match old {
                    Some(val) => std::env::set_var(key, val),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}

fn clean_git(dir: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            cmd.env_remove(key);
        }
    }
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    cmd.current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args);
    let out = cmd.output().expect("git should run");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn file_url(path: &Path) -> String {
    let abs = std::path::absolute(path).unwrap();
    let raw = abs.to_string_lossy().replace('\\', "/");
    if raw.starts_with('/') {
        format!("file://{raw}")
    } else {
        format!("file:///{raw}")
    }
}

fn python_exe() -> &'static str {
    for candidate in ["python3", "python"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return candidate;
        }
    }
    panic!("python3 or python is required to run git_env_scrubbing tests");
}

#[test]
fn safe_git_command_and_worktree_ignore_inherited_git_env_and_block_alternate_refs_command() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = TempRoot::new("env-leak");
    let source = root.path().join("source");
    let decoy = root.path().join("decoy.git");
    let data = root.path().join("data");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&decoy).unwrap();

    clean_git(&source, &["init", "-b", "main"]);
    fs::write(source.join("hello.txt"), "hello world\n").unwrap();
    clean_git(&source, &["add", "hello.txt"]);
    clean_git(&source, &["commit", "-m", "initial"]);
    let head_oid = clean_git(&source, &["rev-parse", "HEAD"]);

    clean_git(&decoy, &["init", "--bare", "-b", "main"]);

    let user_index = source.join(".git").join("index");
    let index_before = fs::read(&user_index).expect("source .git/index should exist");

    let index_str = user_index.to_string_lossy().into_owned();
    let decoy_str = decoy.to_string_lossy().into_owned();
    let decoy_objects = decoy.join("objects").to_string_lossy().into_owned();
    let root_str = root.path().to_string_lossy().into_owned();

    let _env = EnvGuard::set(&[
        ("GIT_INDEX_FILE", &index_str),
        (
            "GIT_CONFIG_PARAMETERS",
            "'core.alternateRefsCommand=echo INJECTED'",
        ),
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_CONFIG_KEY_0", "core.alternateRefsCommand"),
        ("GIT_CONFIG_VALUE_0", "echo INJECTED"),
        ("GIT_COMMON_DIR", &decoy_str),
        ("GIT_OBJECT_DIRECTORY", &decoy_objects),
        ("GIT_DIR", &decoy_str),
        ("GIT_WORK_TREE", &root_str),
    ]);

    // ensure_from_local uses allow_credentials=false and must succeed despite polluted GIT_* env.
    let mirror = ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();
    assert_eq!(mirror.rev_parse("HEAD").unwrap(), head_oid);

    // create_worktree must not mutate the user's .git/index via inherited GIT_INDEX_FILE.
    let wt = mirror.create_worktree(&head_oid).unwrap();
    assert_eq!(
        fs::read_to_string(wt.path().join("hello.txt")).unwrap(),
        "hello world\n"
    );
    drop(wt);

    let index_after = fs::read(&user_index).unwrap();
    assert_eq!(
        index_before, index_after,
        "user .git/index must remain byte-identical after ensure_from_local and create_worktree"
    );

    // safe_git_command must block core.alternateRefsCommand injection from GIT_CONFIG_PARAMETERS/COUNT.
    let cfg_out = safe_git_command(
        Some(mirror.mirror_dir()),
        &["config", "--get", "core.alternateRefsCommand"],
        None,
        false,
    )
    .output()
    .unwrap();
    assert!(cfg_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&cfg_out.stdout).trim(),
        "",
        "core.alternateRefsCommand must be overridden to empty string"
    );

    // safe_git_command must resolve HEAD in source, ignoring inherited GIT_DIR/GIT_COMMON_DIR/GIT_OBJECT_DIRECTORY.
    let rev_out = safe_git_command(Some(&source), &["rev-parse", "HEAD"], None, false)
        .output()
        .unwrap();
    assert!(rev_out.status.success());
    assert_eq!(String::from_utf8_lossy(&rev_out.stdout).trim(), head_oid);
}

#[test]
fn safe_git_command_does_not_lazy_fetch_packs_on_partial_clone() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = TempRoot::new("partial-clone");
    let seed = root.path().join("seed");
    let origin = root.path().join("origin.git");
    let partial = root.path().join("partial");
    fs::create_dir_all(&seed).unwrap();
    fs::create_dir_all(&origin).unwrap();

    clean_git(&origin, &["init", "--bare", "-b", "main"]);
    clean_git(&origin, &["config", "uploadpack.allowFilter", "true"]);

    clean_git(&seed, &["init", "-b", "main"]);
    fs::write(seed.join("blob.txt"), "promisor blob payload\n").unwrap();
    clean_git(&seed, &["add", "blob.txt"]);
    clean_git(&seed, &["commit", "-m", "add blob"]);
    let head_oid = clean_git(&seed, &["rev-parse", "HEAD"]);
    let blob_oid = clean_git(&seed, &["rev-parse", "HEAD:blob.txt"]);
    clean_git(&seed, &["push", &origin.to_string_lossy(), "main:main"]);

    let origin_url = file_url(&origin);
    clean_git(
        root.path(),
        &[
            "clone",
            "--filter=blob:none",
            "--no-checkout",
            &origin_url,
            &partial.to_string_lossy(),
        ],
    );

    let pack_dir = partial.join(".git").join("objects").join("pack");
    let count_packs = || -> usize {
        fs::read_dir(&pack_dir)
            .map(|entries| entries.filter_map(Result::ok).count())
            .unwrap_or(0)
    };
    let packs_before = count_packs();

    // cat-file -s on a missing promisor blob would trigger a lazy pack fetch without GIT_NO_LAZY_FETCH=1.
    let cat_out = safe_git_command(Some(&partial), &["cat-file", "-s", &blob_oid], None, false)
        .output()
        .unwrap();
    assert!(
        !cat_out.status.success(),
        "missing promisor blob should not be lazily fetched"
    );
    assert_eq!(
        count_packs(),
        packs_before,
        ".git/objects/pack file count must remain unchanged after cat-file -s"
    );

    // Read-only metadata inspection must succeed without changing pack count.
    let heads = local_heads(&partial, None).unwrap();
    assert_eq!(
        heads,
        vec![("refs/heads/main".to_owned(), head_oid.clone())]
    );
    let resolved = resolve_commits(&partial, &["HEAD"]).unwrap();
    assert_eq!(resolved, vec![head_oid]);
    assert_eq!(
        count_packs(),
        packs_before,
        ".git/objects/pack file count must remain unchanged after read-only inspection"
    );
}

#[test]
fn run_trusted_check_strips_inherited_git_env_and_sets_safe_defaults() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = TempRoot::new("trusted-check-env");
    let source = root.path().join("source");
    let data = root.path().join("data");
    fs::create_dir_all(source.join("scripts")).unwrap();

    clean_git(&source, &["init", "-b", "main"]);
    let script = r#"import os, sys

forbidden = [
    "GIT_INDEX_FILE",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CUSTOM_PROBE",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
]
leaked = [k for k in forbidden if k in os.environ]
if leaked:
    sys.stderr.write("leaked env vars: " + ",".join(leaked) + "\n")
    sys.exit(1)

expected = {
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_TERMINAL_PROMPT": "0",
}
for k, v in expected.items():
    if os.environ.get(k) != v:
        sys.stderr.write(f"expected {k}={v}, got {os.environ.get(k)!r}\n")
        sys.exit(1)

if not os.environ.get("PATH"):
    sys.stderr.write("PATH was stripped\n")
    sys.exit(1)
"#;
    fs::write(source.join("scripts").join("check_env.py"), script).unwrap();
    clean_git(&source, &["add", "."]);
    clean_git(&source, &["commit", "-m", "initial trunk"]);
    let trunk_oid = clean_git(&source, &["rev-parse", "HEAD"]);

    clean_git(&source, &["checkout", "-b", "pr-1", &trunk_oid]);
    fs::write(source.join("feature.txt"), "ok\n").unwrap();
    clean_git(&source, &["add", "feature.txt"]);
    clean_git(&source, &["commit", "-m", "pr 1"]);
    let pr_oid = clean_git(&source, &["rev-parse", "HEAD"]);
    clean_git(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();

    let synthetic_val = format!("placeholder-{}", "value");
    let _env = EnvGuard::set(&[
        ("GIT_INDEX_FILE", "/tmp/fake-index"),
        ("GIT_DIR", "/tmp/fake-git-dir"),
        ("GIT_WORK_TREE", "/tmp/fake-work-tree"),
        ("GIT_COMMON_DIR", "/tmp/fake-common-dir"),
        ("GIT_OBJECT_DIRECTORY", "/tmp/fake-objects"),
        ("GIT_CONFIG_PARAMETERS", "'core.alternateRefsCommand=echo'"),
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_CUSTOM_PROBE", "leaked"),
        ("GH_TOKEN", &synthetic_val),
        ("GITHUB_TOKEN", &synthetic_val),
        ("GIT_ASKPASS", "/bin/true"),
        ("SSH_ASKPASS", "/bin/true"),
    ]);

    let check = TrunkCheckCommand {
        spec: CandidateCheckSpec {
            name: String::from("env-check"),
            class: CheckClass::WholeTree,
            fast: true,
            requires_sandbox: false,
        },
        program: String::from(python_exe()),
        args: vec![String::from("{tool}/scripts/check_env.py")],
        checker_paths: vec![String::from("scripts/check_env.py")],
        timeout: Duration::from_secs(10),
        sandbox: None,
    };

    let report = mirror
        .rehearse_next_batch(
            &trunk_oid,
            &[QueuedHead {
                change_id: 1,
                revision: pr_oid,
            }],
            &[check],
        )
        .unwrap();

    assert_eq!(report.steps.len(), 1);
    let outcome = &report.steps[0].checks[0];
    assert_eq!(
        outcome.verdict,
        CheckVerdict::Pass,
        "trusted check failed: {:?}",
        outcome.diagnostic
    );
}
