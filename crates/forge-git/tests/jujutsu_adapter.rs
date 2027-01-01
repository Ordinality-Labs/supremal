use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use forge_core::vcs::{
    RehearsalOutcome, VcsKind, describe_git_backend_losses, suggest_change_links, track_changes,
};
use forge_git::jujutsu::JujutsuAdapter;
use forge_git::ordinality::OrdinalityAdapter;
use forge_git::vcs::{GitVcsAdapter, VcsAdapter, VcsError, detect_adapter_with_jj, pair_verdict};
use forge_git::{RehearsalLimits, rehearse};

static NEXT: AtomicU64 = AtomicU64::new(0);
const CHANGE_ID: &str = "klmnopqrstuvzyxwklmnopqrstuvzyxw";

struct Repo(PathBuf);

impl Repo {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "sup-jj-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn fixture(&self, standalone: bool) -> [String; 3] {
        let git = |args: &[&str]| {
            let output = forge_git::safe_git_command(Some(&self.0), args, None, false)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Test"]);
        git(&["config", "user.email", "test@example.invalid"]);
        git(&["commit", "--allow-empty", "-m", "base"]);
        let base = git(&["rev-parse", "HEAD"]);
        git(&["checkout", "-b", "left"]);
        fs::write(self.0.join("left.txt"), "left\n").unwrap();
        git(&["add", "left.txt"]);
        git(&["commit", "-m", "Published change"]);
        let left = git(&["rev-parse", "HEAD"]);
        git(&["checkout", "-b", "right", "main"]);
        fs::write(self.0.join("right.txt"), "right\n").unwrap();
        git(&["add", "right.txt"]);
        git(&["commit", "-m", "Other head"]);
        let right = git(&["rev-parse", "HEAD"]);
        fs::create_dir(self.0.join(".jj")).unwrap();
        if standalone {
            git(&["init", "--bare", ".jj/repo/store/git"]);
            git(&["push", ".jj/repo/store/git", "main", "left", "right"]);
            fs::remove_dir_all(self.0.join(".git")).unwrap();
            assert!(!self.0.join(".git").exists());
        }
        let commits = [base, left, right];
        fs::write(
            self.0.join("jj-fixture.json"),
            serde_json::to_vec(&commits).unwrap(),
        )
        .unwrap();
        commits
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn python() -> &'static str {
    ["python3", "python"]
        .into_iter()
        .find(|program| {
            Command::new(program)
                .arg("--version")
                .output()
                .is_ok_and(|out| out.status.success())
        })
        .expect("python3 or python is required for Jujutsu adapter tests")
}

fn mock(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(name)
}

fn jj(scenario: &str) -> JujutsuAdapter {
    JujutsuAdapter::with_command(
        python(),
        [mock("mock_jj.py").as_os_str(), scenario.as_ref()],
    )
}

fn ord(scenario: &str, args: &[&str]) -> OrdinalityAdapter {
    OrdinalityAdapter::with_command(
        python(),
        [mock("mock_ord.py").as_os_str(), scenario.as_ref()]
            .into_iter()
            .chain(args.iter().map(std::ffi::OsStr::new)),
    )
}

#[test]
fn reads_and_rehearses_the_same_change_in_git_ordinality_and_jj() {
    let repo = Repo::new();
    let [trunk, left, right] = repo.fixture(false);
    let heads = [left.clone(), right];
    let jj = jj("colocated");
    let ord = ord("shared", &[&left, &trunk]);
    assert_eq!(
        detect_adapter_with_jj(&repo.0, &ord, &jj).unwrap().kind(),
        VcsKind::ColocatedOrdinality
    );
    let adapter = detect_adapter_with_jj(&repo.0, &self::ord("plain", &[]), &jj).unwrap();
    assert_eq!(adapter.kind(), VcsKind::Jujutsu);
    assert!(!jj.is_standalone(&repo.0).unwrap());
    assert_eq!(
        jj.git_backend_dir(&repo.0).unwrap().canonicalize().unwrap(),
        repo.0.join(".git").canonicalize().unwrap()
    );
    let git = GitVcsAdapter.change_history(&repo.0, &left).unwrap();
    let ord_history = ord.change_history(&repo.0, &left).unwrap();
    let jj_history = adapter.change_history(&repo.0, CHANGE_ID).unwrap();
    for history in [&git, &ord_history, &jj_history] {
        assert_eq!(history[0].revision, left);
        assert_eq!(history[0].description, "Published change");
    }
    let jj_changes = track_changes(&jj_history);
    assert_eq!(jj_changes[0].heads, heads);
    for previous in [&git, &ord_history] {
        let links = suggest_change_links(&jj_changes, &track_changes(previous));
        assert_eq!(links[0].existing_head, left);
        assert!(links[0].question.ends_with('?'));
    }
    let baseline = rehearse(
        &repo.0,
        &trunk,
        &heads,
        RehearsalLimits::default(),
        None,
        false,
    )
    .unwrap();
    let git_verdict = pair_verdict(&baseline.pairs[0]);
    let jj_verdicts = adapter
        .rehearse_pairs(&repo.0, "main", &heads)
        .unwrap()
        .unwrap();
    let ord_verdicts = ord
        .rehearse_pairs(&repo.0, &trunk, &heads)
        .unwrap()
        .unwrap();
    assert_eq!(jj_verdicts, [git_verdict]);
    assert_eq!(
        ord_verdicts[0].unordered_key(),
        jj_verdicts[0].unordered_key()
    );
    assert_eq!(ord_verdicts[0].outcome, RehearsalOutcome::Clean);
    assert!(
        GitVcsAdapter
            .explain_undo(&repo.0, None, &git)
            .unwrap()
            .is_none()
    );
    let ord_log = ord.list_revisions(&repo.0).unwrap();
    let explained = ord
        .explain_undo(&repo.0, Some("run-001"), &ord_log)
        .unwrap()
        .unwrap();
    assert_eq!(explained.not_reversible_published[0].revision, left);
    assert!(
        adapter
            .explain_undo(&repo.0, None, &jj_history)
            .unwrap()
            .is_none()
    );
}

#[test]
fn standalone_git_backend_retains_jj_only_metadata_in_the_report() {
    let repo = Repo::new();
    let [trunk, left, right] = repo.fixture(true);
    let adapter = jj("standalone");
    assert!(adapter.is_standalone(&repo.0).unwrap());
    let git = adapter.git_backend_dir(&repo.0).unwrap();
    assert_eq!(
        git.canonicalize().unwrap(),
        repo.0.join(".jj/repo/store/git").canonicalize().unwrap()
    );
    assert_eq!(
        adapter.trunk_commit(&repo.0).unwrap().as_deref(),
        Some(trunk.as_str())
    );
    let listed = adapter.list_revisions(&repo.0).unwrap();
    assert_eq!(listed[0].published_remotes, ["origin", "upstream"]);
    assert_eq!(listed[0].parents, std::slice::from_ref(&trunk));
    assert!(listed[0].conflicted);
    assert!(!listed[1].conflicted);
    assert_eq!(listed[1].description, "Other | \0 \x1e head");
    let history = adapter.change_history(&repo.0, &CHANGE_ID[..8]).unwrap();
    assert_eq!(history[0].predecessors, [history[2].revision.clone()]);
    let tracked = track_changes(&[listed, history].concat());
    let heads = [left, right];
    assert_eq!(tracked[0].heads, heads);
    assert!(tracked[0].divergent);
    assert!(tracked[0].has_conflicts);
    assert_eq!(describe_git_backend_losses(&tracked, true).len(), 4);
    let report = rehearse(
        &git,
        &trunk,
        &heads,
        RehearsalLimits::default(),
        None,
        false,
    )
    .unwrap();
    assert_eq!(report.trunk.len(), 2);
    assert_eq!(report.pairs.len(), 1);
    let pairs = adapter
        .rehearse_pairs(&repo.0, &trunk, &heads)
        .unwrap()
        .unwrap();
    assert_eq!(pairs, [pair_verdict(&report.pairs[0])]);
    assert!(adapter.agent_runs(&repo.0).unwrap().is_empty());
    assert!(
        adapter
            .explain_undo(&repo.0, None, &tracked[0].revisions)
            .unwrap()
            .is_none()
    );
    let unsupported = adapter.unsupported_operations();
    assert_eq!(unsupported.len(), 4);
    assert!(
        unsupported
            .iter()
            .any(|item| item.operation == "native_jj_rehearsal")
    );
}

#[test]
fn falls_back_only_when_jj_or_the_workspace_is_missing() {
    let repo = Repo::new();
    let ord = ord("plain", &[]);
    for adapter in [
        jj("plain"),
        JujutsuAdapter::with_command(repo.0.join("missing"), [] as [&str; 0]),
    ] {
        assert_eq!(
            detect_adapter_with_jj(&repo.0, &ord, &adapter)
                .unwrap()
                .kind(),
            VcsKind::Git
        );
    }
    let denied = detect_adapter_with_jj(&repo.0, &ord, &jj("denied"))
        .err()
        .unwrap();
    assert!(denied.to_string().starts_with("jj root failed"));
}

#[test]
fn rejects_malformed_output_and_unsafe_revisions_but_accepts_empty_output() {
    let repo = Repo::new();
    repo.fixture(false);
    for scenario in ["empty", "virtual", "missing-trunk"] {
        assert!(jj(scenario).trunk_commit(&repo.0).unwrap().is_none());
    }
    assert!(matches!(
        jj("trunk-error").trunk_commit(&repo.0),
        Err(VcsError::CommandError { .. })
    ));
    assert!(matches!(
        jj("malformed").trunk_commit(&repo.0),
        Err(VcsError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidData
    ));
    assert!(jj("empty").list_revisions(&repo.0).unwrap().is_empty());
    assert!(
        jj("empty")
            .change_history(&repo.0, CHANGE_ID)
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        jj("malformed").list_revisions(&repo.0),
        Err(VcsError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidData
    ));
    assert!(matches!(
        jj("empty").change_history(&repo.0, "--config"),
        Err(VcsError::Git(forge_git::GitError::InvalidArg(_)))
    ));
}

#[test]
fn a_hung_jj_command_returns_within_the_budget() {
    let repo = Repo::new();
    let adapter = jj("slow").with_timeout(Duration::from_secs(1));
    let started = Instant::now();
    assert!(matches!(
        adapter.probe(&repo.0),
        Err(VcsError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut
    ));
    assert!(started.elapsed() < Duration::from_secs(8));
}

#[test]
fn a_hung_trunk_lookup_is_not_treated_as_a_missing_trunk() {
    let repo = Repo::new();
    repo.fixture(false);
    let adapter = jj("slow-trunk").with_timeout(Duration::from_secs(1));
    assert!(matches!(
        adapter.trunk_commit(&repo.0),
        Err(VcsError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut
    ));
}

#[test]
fn jujutsu_adapter_strips_unallowlisted_secret_env_vars() {
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    const SYNTHETIC_SECRETS: [(&str, &str); 5] = [
        ("AWS_SECRET_ACCESS_KEY", "synthetic-aws-secret"),
        ("SUP_GITLAB_REPORT_TOKEN", "synthetic-gitlab-token"),
        ("GH_ENTERPRISE_TOKEN", "synthetic-ghe-token"),
        ("GIT_SSH_COMMAND", "echo synthetic-ssh"),
        ("SSLKEYLOGFILE", "/tmp/synthetic-sslkeylog"),
    ];

    let prior: Vec<(&str, Option<std::ffi::OsString>)> = SYNTHETIC_SECRETS
        .iter()
        .map(|&(k, _)| (k, std::env::var_os(k)))
        .collect();
    for &(k, v) in &SYNTHETIC_SECRETS {
        // SAFETY: serialized by ENV_LOCK within this test binary.
        unsafe { std::env::set_var(k, v) };
    }

    let repo = Repo::new();
    let script = "import os, sys\nleaked = [k for k in ('AWS_SECRET_ACCESS_KEY','SUP_GITLAB_REPORT_TOKEN','GH_ENTERPRISE_TOKEN','GIT_SSH_COMMAND','SSLKEYLOGFILE') if k in os.environ]\nif leaked:\n    sys.stderr.write('leaked:' + ','.join(leaked))\n    sys.exit(1)\nprint(os.getcwd())\n";
    let adapter = JujutsuAdapter::with_command(python(), ["-c", script]);
    let result = adapter.probe(&repo.0);

    for (k, old) in prior {
        // SAFETY: serialized by ENV_LOCK within this test binary.
        unsafe {
            match old {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }

    assert!(
        result.is_ok(),
        "JujutsuAdapter leaked unallowlisted env vars: {result:?}"
    );
}
