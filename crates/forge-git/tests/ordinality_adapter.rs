use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use forge_core::vcs::{
    DisagreementKind, PairVerdict, RehearsalOutcome, VcsKind, compare_rehearsal_outcomes,
    track_changes,
};
use forge_git::ordinality::OrdinalityAdapter;
use forge_git::vcs::{VcsAdapter, VcsError, detect_adapter};
use forge_git::{RehearsalLimits, rehearse};

static NEXT: AtomicU64 = AtomicU64::new(0);

#[test]
fn a_hung_ordinality_command_returns_within_the_budget() {
    let repo = Repo::new();
    let adapter = ord("slow-status").with_timeout(Duration::from_secs(1));
    let started = Instant::now();
    assert!(matches!(
        adapter.probe(&repo.0),
        Err(VcsError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut
    ));
    assert!(started.elapsed() < Duration::from_secs(8));
}

struct Repo(PathBuf);

impl Repo {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sup-ord-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn git(&self, args: &[&str]) -> String {
        let output = forge_git::safe_git_command(Some(&self.0), args, None, false)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().into()
    }

    fn init(&self) {
        self.git(&["init", "-b", "main"]);
        self.git(&["config", "user.name", "Test"]);
        self.git(&["config", "user.email", "test@example.invalid"]);
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn ord(scenario: &str) -> OrdinalityAdapter {
    let python = ["python3", "python"]
        .into_iter()
        .find(|program| {
            Command::new(program)
                .arg("--version")
                .output()
                .is_ok_and(|out| out.status.success())
        })
        .expect("python3 or python is required for Ordinality adapter tests");
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("mock_ord.py");
    OrdinalityAdapter::with_command(python, [script.as_os_str(), scenario.as_ref()])
}

#[test]
fn amended_and_rebased_revisions_stay_one_change_without_a_dot_ord_directory() {
    let repo = Repo::new();
    let adapter = detect_adapter(&repo.0, &ord("colocated")).unwrap();
    assert_eq!(adapter.kind(), VcsKind::ColocatedOrdinality);
    let revisions = adapter.list_revisions(&repo.0).unwrap();
    let current = &revisions[0];
    let mut history = adapter.change_history(&repo.0, &current.revision).unwrap();
    history.insert(0, current.clone());
    let changes = track_changes(&history);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].head, current.revision);
    assert_eq!(changes[0].revisions.len(), 4);
    assert_eq!(changes[0].agent_run_ids, ["run-001"]);
    assert_eq!(changes[0].revisions[0].predecessors, ["ord-revision:3"]);
}

#[test]
fn plain_git_falls_back_without_rehearsal_or_agent_features() {
    let repo = Repo::new();
    repo.init();
    // A marker is not enough: ord itself must report a repository.
    fs::write(repo.0.join(".ord"), "not a repository").unwrap();
    let adapter = detect_adapter(&repo.0, &ord("plain")).unwrap();
    assert_eq!(adapter.kind(), VcsKind::Git);
    assert!(adapter.list_revisions(&repo.0).unwrap().is_empty());
    repo.git(&["commit", "--allow-empty", "-m", "base"]);
    let base = repo.git(&["rev-parse", "HEAD"]);
    repo.git(&["commit", "--allow-empty", "-m", "head"]);
    let revisions = adapter.list_revisions(&repo.0).unwrap();
    assert_eq!(revisions.len(), 2);
    assert_eq!(revisions[0].parents, [base]);
    assert_eq!(revisions[0].description, "head");
    assert_eq!(revisions[0].change_id, None);
    assert_eq!(
        adapter.change_history(&repo.0, "HEAD").unwrap(),
        revisions[..1]
    );
    assert!(adapter.change_history(&repo.0, "not-a-revision").is_err());
    assert!(
        adapter
            .rehearse_pairs(&repo.0, "HEAD", &[])
            .unwrap()
            .is_none()
    );
    assert!(adapter.agent_runs(&repo.0).unwrap().is_empty());
    assert!(
        adapter
            .explain_undo(&repo.0, None, &revisions)
            .unwrap()
            .is_none()
    );
    let missing = OrdinalityAdapter::with_command(repo.0.join("does-not-exist"), [] as [&str; 0]);
    assert_eq!(
        detect_adapter(&repo.0, &missing).unwrap().kind(),
        VcsKind::Git
    );
}

#[test]
fn refuses_unknown_schema_and_reports_other_probe_errors() {
    let repo = Repo::new();
    let Err(error) = detect_adapter(&repo.0, &ord("unknown")) else {
        panic!("unknown schema accepted")
    };
    assert!(matches!(error, VcsError::UnsupportedSchema {
        expected: "ordinality.cli.v1", ref actual,
    } if actual == "ordinality.cli.v2"));
    assert_eq!(
        error.to_string(),
        "unsupported Ordinality schema \"ordinality.cli.v2\"; expected ordinality.cli.v1"
    );
    assert!(matches!(
        ord("malformed").probe(&repo.0),
        Err(VcsError::InvalidJson(_))
    ));
    assert!(
        matches!(ord("denied").probe(&repo.0), Err(VcsError::CommandError { kind, hint: Some(_), .. }) if kind == "permission_denied")
    );
}

#[test]
fn shows_the_m9_rename_vs_edit_disagreement() {
    let repo = Repo::new();
    repo.init();
    let original = (0..12)
        .map(|i| format!("line {i} unchanged\n"))
        .collect::<String>();
    fs::write(repo.0.join("a.txt"), &original).unwrap();
    repo.git(&["add", "a.txt"]);
    repo.git(&["commit", "-m", "base"]);
    let base = repo.git(&["rev-parse", "HEAD"]);
    repo.git(&["checkout", "-b", "rename"]);
    repo.git(&["mv", "a.txt", "b.txt"]);
    repo.git(&["commit", "-m", "rename a to b"]);
    let renamed = repo.git(&["rev-parse", "HEAD"]);
    repo.git(&["checkout", "-b", "edit", "main"]);
    fs::write(
        repo.0.join("a.txt"),
        original.replacen("line 3 unchanged", "line 3 edited", 1),
    )
    .unwrap();
    repo.git(&["commit", "-am", "edit old path"]);
    let edited = repo.git(&["rev-parse", "HEAD"]);
    let heads = [renamed, edited];
    let report = rehearse(
        &repo.0,
        &base,
        &heads,
        RehearsalLimits::default(),
        None,
        false,
    )
    .unwrap();
    let [pair] = report.pairs.as_slice() else {
        panic!("expected one Git pair")
    };
    assert!(pair.result.clean);
    let git = [PairVerdict {
        left: pair.left_commit.clone(),
        right: pair.right_commit.clone(),
        outcome: RehearsalOutcome::Clean,
    }];
    let vcs = ord("colocated")
        .rehearse_pairs(&repo.0, &base, &heads)
        .unwrap()
        .unwrap();
    let result = compare_rehearsal_outcomes(&git, "ord", &vcs);
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].kind, DisagreementKind::GitCleanVcsConflict);
    assert_eq!(
        result[0].vcs,
        RehearsalOutcome::Conflict {
            paths: vec!["a.txt".into()]
        }
    );

    for (scenario, reason) in [
        ("pair-error", "missing blob"),
        ("pair-incomplete", "overlay cap"),
    ] {
        let verdicts = ord(scenario)
            .rehearse_pairs(&repo.0, &base, &heads)
            .unwrap()
            .unwrap();
        assert!(
            matches!(&verdicts[0].outcome, RehearsalOutcome::Error { message } if message.contains(reason))
        );
    }
    assert!(matches!(
        ord("invalid-pair").rehearse_pairs(&repo.0, &base, &heads),
        Err(VcsError::InvalidJson(_))
    ));
}

#[test]
fn links_agent_runs_and_explains_what_local_undo_cannot_reverse() {
    let repo = Repo::new();
    let adapter = ord("colocated");
    let revisions = adapter.list_revisions(&repo.0).unwrap();
    let runs = adapter.agent_runs(&repo.0).unwrap();
    assert_eq!(runs.len(), 1);
    let run = &runs[0];
    let revision = &revisions[0];
    assert_eq!(revision.agent_run_id.as_deref(), Some(run.run_id.as_str()));
    assert_eq!(run.changed_paths, ["a.txt"]);
    assert_eq!(run.revisions, std::slice::from_ref(&revision.revision));

    let undo = adapter
        .explain_undo(&repo.0, Some(&run.run_id), &revisions)
        .unwrap()
        .unwrap();
    assert!(undo.dry_run);
    assert_eq!(undo.run_id.as_deref(), Some(run.run_id.as_str()));
    assert_eq!(undo.reversible_local[0].path, "a.txt");
    assert_eq!(undo.reversible_local[0].action, "restore");
    assert_eq!(undo.not_reversible_published.len(), 1);
    let published = &undo.not_reversible_published[0];
    assert_eq!(published.revision, revision.revision);
    assert_eq!(published.remotes, ["origin/main"]);
    assert!(published.reason.contains("local ord undo cannot reverse"));

    let empty = ord("empty");
    assert!(empty.agent_runs(&repo.0).unwrap().is_empty());
    assert!(empty.list_revisions(&repo.0).unwrap().is_empty());
    assert!(
        empty
            .rehearse_pairs(&repo.0, "", &[])
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert!(
        empty
            .explain_undo(&repo.0, None, &[])
            .unwrap()
            .unwrap()
            .reversible_local
            .is_empty()
    );
    assert!(matches!(
        ord("unsafe-undo").explain_undo(&repo.0, None, &[]),
        Err(VcsError::InvalidJson(_))
    ));
}

#[test]
fn ordinality_adapter_strips_unallowlisted_secret_env_vars() {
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

    let python = ["python3", "python"]
        .into_iter()
        .find(|program| {
            Command::new(program)
                .arg("--version")
                .output()
                .is_ok_and(|out| out.status.success())
        })
        .expect("python3 or python is required for Ordinality adapter tests");

    let repo = Repo::new();
    let script = "import json, os, sys\nleaked = [k for k in ('AWS_SECRET_ACCESS_KEY','SUP_GITLAB_REPORT_TOKEN','GH_ENTERPRISE_TOKEN','GIT_SSH_COMMAND','SSLKEYLOGFILE') if k in os.environ]\nif leaked:\n    sys.stderr.write('leaked:' + ','.join(leaked))\n    sys.exit(1)\nprint(json.dumps({'schema':'ordinality.cli.v1','command':'status','ok':True,'data':{'backend':'git','colocated':True,'root':os.getcwd()}}))\n";
    let adapter = OrdinalityAdapter::with_command(python, ["-c", script]);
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
        "OrdinalityAdapter leaked unallowlisted env vars: {result:?}"
    );
}
