use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use forge_core::account::AccountId;
use forge_core::action::{ActionActors, ActionKind, ActionPreview, ActionState, ActorRole, Grant};
use forge_core::batch_rehearsal::CandidateCheckSpec;
use forge_core::check_class::CheckClass;
use forge_core::refresh::RefreshContext;
use forge_git::ManagedMirror;
use forge_git::TrunkCheckCommand;
use forge_git::refresh::{RefreshPreparation, RehearsedRefresh};
use forge_store::SqliteStore;
use forge_store::profile::Profile;
use serde_json::{Value, json};

use crate::TransportError;
use crate::action::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, ActionTransport, Dispatch,
};
use crate::github::GhCliTransport;

use super::{GitHubRefresh, TestPushFault};

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);
const NOW: i64 = 1_000;
const REPO: &str = "org/repo";
const PULL: u64 = 42;
const BRANCH: &str = "refs/heads/change";
const BASELINE: &str = "scripts/file-size-ratchet-baseline.json";
const CONFIG: &str = ".supremal.json";
const NEAR: RefreshContext = RefreshContext {
    near_landing: true,
    incident_open: false,
};
const CHECK_PY: &str = r#"
import json, pathlib, sys
tree = pathlib.Path(sys.argv[1])
data = json.loads((tree / sys.argv[2]).read_text())
limit = data["max_lines"]
counts = {
    p.name: len(p.read_text().splitlines())
    for p in tree.glob("*.txt")
}
assert data["allowlist"] == {p: n for p, n in counts.items() if n > limit}, data
"#;
const STUB_GH_PY: &str = r#"
import json, pathlib, subprocess, sys

root = pathlib.Path(__file__).resolve().parent
state_path = root / "gh-state.json"
state = json.loads(state_path.read_text())
args = sys.argv[1:]

if len(args) >= 4 and args[0] == "api" and args[1] == "--hostname" and args[3] == "user":
    print(json.dumps({"id": 1, "login": "tester"}))
    sys.exit(0)

if len(args) >= 6 and args[0] == "api" and args[1] == "--hostname" and args[3] == "--method" and args[4] == "GET":
    endpoint = args[5]
    repo = state["repo"]
    if endpoint == f"repos/{repo}":
        print(json.dumps({"permissions": {"push": state.get("push_permission", True)}}))
        sys.exit(0)
    if endpoint == f"repos/{repo}/pulls/{state['pull']}":
        fail_reads = state.get("fail_pull_reads", 0)
        if fail_reads > 0:
            state["fail_pull_reads"] = fail_reads - 1
            state_path.write_text(json.dumps(state))
            sys.stderr.write("dial tcp: lookup api.github.com: temporary failure\n")
            sys.exit(1)
        bare = state["bare_remote"]
        branch = state["branch"]
        base_branch = state["base_branch"]
        stale_reads = state.get("stale_head_reads", 0)
        if stale_reads > 0:
            state["stale_head_reads"] = stale_reads - 1
            state_path.write_text(json.dumps(state))
            head_sha = state["stale_head_sha"]
        else:
            head_sha = subprocess.check_output(
                ["git", "--git-dir", bare, "rev-parse", f"refs/heads/{branch}"],
                text=True,
            ).strip()
        base_sha = subprocess.check_output(
            ["git", "--git-dir", bare, "rev-parse", f"refs/heads/{base_branch}"],
            text=True,
        ).strip()
        print(json.dumps({
            "state": state.get("pr_state", "open"),
            "head": {
                "ref": branch,
                "sha": head_sha,
                "repo": {"full_name": state.get("head_repo", repo)},
            },
            "base": {
                "ref": base_branch,
                "sha": base_sha,
                "repo": {
                    "full_name": repo,
                    "default_branch": state.get("default_branch", base_branch),
                },
            },
        }))
        sys.exit(0)

sys.stderr.write(f"unexpected gh invocation: {args!r}\n")
sys.exit(1)
"#;

fn python() -> &'static str {
    if cfg!(windows) { "python" } else { "python3" }
}

fn run_cmd(dir: &Path, program: &str, args: &[&str]) -> String {
    let output = Command::new(program)
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{program} {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn test_actors(account: &AccountId) -> ActionActors {
    ActionActors {
        initiator: "person".to_owned(),
        agent: Some("agent".to_owned()),
        executor: "local-process".to_owned(),
        account: account.to_string(),
    }
}

fn push_grant() -> Grant {
    Grant {
        id: "refresh-grant".to_owned(),
        actor: "agent".to_owned(),
        repository: REPO.to_owned(),
        max_class: ActionKind::PushBranch.class(),
        kinds: vec![ActionKind::PushBranch],
        expires_at_ms: NOW + 60_000,
        rate_limit_count: 10,
        rate_limit_window_ms: 60_000,
        issued_by: "person".to_owned(),
        issued_by_role: ActorRole::Human,
    }
}

fn ok_conditions(_: &ActionPreview) -> Result<ActionConditions, TransportError> {
    Ok(ActionConditions {
        now_ms: NOW,
        permission_allowed: true,
        policy_allowed: true,
    })
}

struct NoopTransport;

impl ActionTransport for NoopTransport {
    fn read_revision(&self, _: &str, _: &str) -> Result<String, TransportError> {
        unreachable!()
    }
    fn read_effect_applied(&self, _: &ActionPreview) -> Result<bool, TransportError> {
        unreachable!()
    }
    fn send(&self, _: &ActionPreview, _: Dispatch<'_>) -> Result<String, TransportError> {
        unreachable!()
    }
}

struct RefreshFixture {
    root: PathBuf,
    source: PathBuf,
    bare_remote: PathBuf,
    gh_wrapper: PathBuf,
    state_path: PathBuf,
    profile: Profile,
    account: AccountId,
    trunk: String,
    head: String,
    rehearsal: RehearsedRefresh,
    cleanup_on_drop: bool,
}

impl RefreshFixture {
    fn new(name: &str) -> Self {
        let id = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("sup-gh-refresh-{name}-{}-{id}", std::process::id()));
        let source = root.join("source");
        let bare_remote = root.join("remote.git");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&bare_remote).unwrap();

        run_cmd(&bare_remote, "git", &["init", "--bare", "-b", "main"]);
        run_cmd(&source, "git", &["init", "-b", "main"]);
        run_cmd(&source, "git", &["config", "user.name", "Test"]);
        run_cmd(
            &source,
            "git",
            &["config", "user.email", "test@example.invalid"],
        );
        run_cmd(&source, "git", &["config", "core.autocrlf", "false"]);
        run_cmd(
            &source,
            "git",
            &["remote", "add", "origin", bare_remote.to_str().unwrap()],
        );

        let base_text: String = (0..1000).map(|n| format!("line {n}\n")).collect();
        Self::write_file(&source, "large.txt", &base_text);
        Self::write_file(&source, "check.py", CHECK_PY);
        Self::write_file(
            &source,
            CONFIG,
            serde_json::to_vec(&json!({
                "derived_files": [{
                    "path": BASELINE,
                    "rule": "add_differences",
                    "format": "file_size_ratchet",
                    "check": [python(), "{tool}/check.py", "{tree}", "{path}"],
                }]
            }))
            .unwrap(),
        );
        Self::write_baseline(&source, 1000);
        Self::commit(&source, "base");

        run_cmd(&source, "git", &["switch", "-c", "change"]);
        Self::write_file(
            &source,
            "large.txt",
            format!("change added 1\nchange added 2\n{base_text}"),
        );
        Self::write_baseline(&source, 1002);
        let head = Self::commit(&source, "change");

        run_cmd(&source, "git", &["switch", "main"]);
        Self::write_file(&source, "large.txt", format!("{base_text}trunk added\n"));
        Self::write_baseline(&source, 1001);
        let trunk = Self::commit(&source, "trunk");

        run_cmd(&source, "git", &["push", "origin", "main", "change"]);

        let mirror = ManagedMirror::ensure_from_local(root.join("data"), "repo", &source).unwrap();
        let check = TrunkCheckCommand {
            spec: CandidateCheckSpec {
                name: "ratchet".into(),
                class: CheckClass::WholeTree,
                fast: true,
                requires_sandbox: false,
            },
            program: python().to_owned(),
            args: vec!["{tool}/check.py".into(), "{tree}".into(), BASELINE.into()],
            checker_paths: vec!["check.py".into()],
            timeout: Duration::from_secs(10),
            sandbox: None,
        };
        let RefreshPreparation::Ready(rehearsal) = mirror
            .prepare_refresh(&trunk, &head, NEAR, std::slice::from_ref(&check))
            .unwrap()
        else {
            panic!("expected rehearsal to succeed");
        };

        let gh_wrapper = Self::install_stub_gh(&root);
        let state_path = root.join("gh-state.json");
        fs::write(
            &state_path,
            serde_json::to_vec(&json!({
                "bare_remote": bare_remote.to_string_lossy(),
                "repo": REPO,
                "pull": PULL,
                "branch": "change",
                "base_branch": "main",
                "push_permission": true,
                "stale_head_reads": 0,
                "fail_pull_reads": 0,
            }))
            .unwrap(),
        )
        .unwrap();

        let profile = Profile::new(&root, "work").unwrap();
        let account = AccountId::new("github", "github.com", "1").unwrap();
        let mut store = SqliteStore::open(profile.database()).unwrap();
        let _ = store.prepare_account_credential(&account).unwrap();
        store.activate_account(&account).unwrap();
        store.bind_repository(REPO, &account).unwrap();

        Self {
            root,
            source,
            bare_remote,
            gh_wrapper,
            state_path,
            profile,
            account,
            trunk,
            head,
            rehearsal,
            cleanup_on_drop: true,
        }
    }

    fn write_file(dir: &Path, rel: &str, contents: impl AsRef<[u8]>) {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn write_baseline(dir: &Path, lines: usize) {
        Self::write_file(
            dir,
            BASELINE,
            format!(
                "{{\n  \"max_lines\": 800,\n  \"allowlist\": {{\n    \"large.txt\": {lines}\n  }},\n  \"test_allowlist\": {{}},\n  \"inline_test_allowlist\": {{}}\n}}\n"
            ),
        );
    }

    fn commit(dir: &Path, message: &str) -> String {
        run_cmd(dir, "git", &["add", "--all"]);
        run_cmd(dir, "git", &["commit", "-m", message]);
        run_cmd(dir, "git", &["rev-parse", "HEAD"])
    }

    fn install_stub_gh(root: &Path) -> PathBuf {
        let script = root.join("stub_gh.py");
        fs::write(&script, STUB_GH_PY).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let wrapper = root.join("stub-gh");
            fs::write(
                &wrapper,
                format!(
                    "#!/bin/sh\nexec {} \"$(dirname \"$0\")/stub_gh.py\" \"$@\"\n",
                    python()
                ),
            )
            .unwrap();
            fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
            wrapper
        }
        #[cfg(windows)]
        {
            let wrapper = root.join("stub-gh.cmd");
            fs::write(
                &wrapper,
                format!("@echo off\r\n{} \"%~dp0stub_gh.py\" %*\r\n", python()),
            )
            .unwrap();
            wrapper
        }
    }

    fn open_store(&self) -> SqliteStore {
        SqliteStore::open(self.profile.database()).unwrap()
    }

    fn install_grant(&self, store: &mut SqliteStore) {
        ActionPipeline::new(store, &NoopTransport)
            .create_grant(&push_grant(), NOW)
            .unwrap();
    }

    fn transport(&self) -> GhCliTransport {
        GhCliTransport::new(self.profile.clone(), self.account.clone())
            .unwrap()
            .with_test_stub(self.gh_wrapper.clone(), "fixture-refresh-token")
    }

    fn refresh(&self) -> GitHubRefresh {
        GitHubRefresh::new(self.transport(), REPO, PULL, BRANCH, self.rehearsal.clone())
            .unwrap()
            .with_remote_url(self.bare_remote.to_string_lossy().into_owned())
    }

    fn update_gh_state(&self, mutate: impl FnOnce(&mut Value)) {
        let mut state: Value =
            serde_json::from_slice(&fs::read(&self.state_path).unwrap()).unwrap();
        mutate(&mut state);
        fs::write(&self.state_path, serde_json::to_vec(&state).unwrap()).unwrap();
    }

    fn push_competing_commit(&self) -> String {
        run_cmd(&self.source, "git", &["switch", "change"]);
        Self::write_file(&self.source, "developer.txt", "developer commit\n");
        let new_head = Self::commit(&self.source, "developer push");
        run_cmd(&self.source, "git", &["push", "origin", "change"]);
        new_head
    }

    fn bare_branch_sha(&self) -> String {
        run_cmd(&self.bare_remote, "git", &["rev-parse", BRANCH])
    }

    fn mirror_has_anchor(&self) -> bool {
        Command::new("git")
            .current_dir(self.rehearsal.mirror())
            .args(["rev-parse", "--verify", self.rehearsal.anchor_ref()])
            .output()
            .unwrap()
            .status
            .success()
    }
}

impl Drop for RefreshFixture {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

#[test]
fn eligible_target_rejects_fork_closed_default_and_mismatched_targets() {
    let fixture = RefreshFixture::new("eligible");
    let refresh = fixture.refresh();
    let valid = json!({
        "state": "open",
        "head": {
            "ref": "change",
            "sha": fixture.head,
            "repo": {"full_name": "ORG/REPO"},
        },
        "base": {
            "ref": "main",
            "sha": fixture.trunk,
            "repo": {"full_name": REPO, "default_branch": "main"},
        },
    });
    assert!(refresh.eligible_target(&valid));

    let mut fork = valid.clone();
    fork["head"]["repo"]["full_name"] = json!("contributor/repo");
    assert!(!refresh.eligible_target(&fork));

    let mut closed = valid.clone();
    closed["state"] = json!("closed");
    assert!(!refresh.eligible_target(&closed));

    let mut default_branch = valid.clone();
    default_branch["base"]["repo"]["default_branch"] = json!("change");
    assert!(!refresh.eligible_target(&default_branch));

    let mut same_as_base = valid.clone();
    same_as_base["base"]["ref"] = json!("change");
    assert!(!refresh.eligible_target(&same_as_base));

    let mut wrong_branch = valid.clone();
    wrong_branch["head"]["ref"] = json!("other-branch");
    assert!(!refresh.eligible_target(&wrong_branch));

    let mut wrong_base_sha = valid.clone();
    wrong_base_sha["base"]["sha"] = json!("0000000000000000000000000000000000000000");
    assert!(!refresh.eligible_target(&wrong_base_sha));
}

#[test]
fn validate_preview_and_request_reject_tampered_fields_and_mismatched_metadata() {
    let fixture = RefreshFixture::new("preview");
    let refresh = fixture.refresh();
    let mut store = fixture.open_store();
    fixture.install_grant(&mut store);
    let request = refresh.request(
        "refresh-1",
        "idem-1",
        test_actors(&fixture.account),
        Some("refresh-grant".to_owned()),
    );
    assert!(refresh.validate_preview(&request.preview).is_ok());
    assert!(refresh.validate_request(&request).is_ok());

    let mut bad_effect = request.preview.clone();
    bad_effect.effect = "tampered".to_owned();
    assert!(refresh.validate_preview(&bad_effect).is_err());

    let mut bad_revision = request.preview.clone();
    bad_revision.expected_revision = "deadbeef".to_owned();
    assert!(refresh.validate_preview(&bad_revision).is_err());

    let mut bad_account = request.preview.clone();
    bad_account.account = "github:github.com:999".to_owned();
    assert!(refresh.validate_preview(&bad_account).is_err());

    let mut missing_refresh = refresh.request(
        "refresh-2",
        "idem-2",
        test_actors(&fixture.account),
        Some("refresh-grant".to_owned()),
    );
    missing_refresh.refresh = None;
    assert!(refresh.validate_request(&missing_refresh).is_err());

    let mut tampered_refresh = refresh.request(
        "refresh-3",
        "idem-3",
        test_actors(&fixture.account),
        Some("refresh-grant".to_owned()),
    );
    tampered_refresh.refresh.as_mut().unwrap().branch = "refs/heads/other".to_owned();
    assert!(refresh.validate_request(&tampered_refresh).is_err());
}

#[test]
fn bare_remote_push_succeeds_persists_metadata_and_removes_anchor() {
    let fixture = RefreshFixture::new("push-ok");
    assert!(fixture.mirror_has_anchor());

    let mut store = fixture.open_store();
    fixture.install_grant(&mut store);
    let refresh = fixture.refresh();
    let request = refresh.request(
        "refresh-ok",
        "idem-ok",
        test_actors(&fixture.account),
        Some("refresh-grant".to_owned()),
    );

    let record = refresh
        .execute(&mut store, &request, ok_conditions)
        .unwrap();
    assert_eq!(record.state, ActionState::Confirmed.as_str());
    assert_eq!(fixture.bare_branch_sha(), fixture.rehearsal.candidate());
    assert!(!fixture.mirror_has_anchor());

    // Verify structured refresh metadata is persisted inside actions.payload.
    let payload: Value = serde_json::from_str(&record.payload).unwrap();
    assert_eq!(payload["refresh"]["head"], fixture.head);
    assert_eq!(payload["refresh"]["trunk"], fixture.trunk);
    assert_eq!(
        payload["refresh"]["candidate"],
        fixture.rehearsal.candidate()
    );
    assert_eq!(payload["refresh"]["branch"], BRANCH);
    assert_eq!(
        payload["refresh"]["mirror_path"],
        fixture.rehearsal.mirror().to_string_lossy().as_ref()
    );
    assert_eq!(
        payload["refresh"]["anchor_ref"],
        fixture.rehearsal.anchor_ref()
    );

    // Reusing the same idempotency key with altered refresh metadata is rejected.
    let mut conflicting = request;
    conflicting.refresh.as_mut().unwrap().anchor_ref = "refs/supremal/refresh/other".to_owned();
    assert!(matches!(
        ActionPipeline::new(&mut store, &NoopTransport).execute(&conflicting, ok_conditions),
        Err(ActionError::Invalid(_))
    ));
}

#[test]
fn refused_refresh_without_grant_removes_anchor_without_pushing() {
    let fixture = RefreshFixture::new("refused");
    assert!(fixture.mirror_has_anchor());

    let mut store = fixture.open_store();
    let refresh = fixture.refresh();
    let request = refresh.request(
        "refresh-refused",
        "idem-refused",
        test_actors(&fixture.account),
        None,
    );

    let record = refresh
        .execute(&mut store, &request, ok_conditions)
        .unwrap();
    assert_eq!(record.state, ActionState::Refused.as_str());
    assert_eq!(fixture.bare_branch_sha(), fixture.head);
    assert!(!fixture.mirror_has_anchor());
}

#[test]
fn head_moved_before_push_supersedes_and_removes_anchor() {
    let fixture = RefreshFixture::new("head-moved");
    let developer_head = fixture.push_competing_commit();
    assert!(fixture.mirror_has_anchor());

    let mut store = fixture.open_store();
    fixture.install_grant(&mut store);
    let refresh = fixture.refresh();
    let request = refresh.request(
        "refresh-moved",
        "idem-moved",
        test_actors(&fixture.account),
        Some("refresh-grant".to_owned()),
    );

    let record = refresh
        .execute(&mut store, &request, ok_conditions)
        .unwrap();
    assert_eq!(record.state, ActionState::Superseded.as_str());
    assert_eq!(fixture.bare_branch_sha(), developer_head);
    assert!(!fixture.mirror_has_anchor());
}

#[test]
fn force_with_lease_rejection_supersedes_without_overwriting_remote_branch() {
    let fixture = RefreshFixture::new("lease-reject");
    let developer_head = fixture.push_competing_commit();
    // Simulate a race where the API returns the stale head for permission_allowed,
    // read_revision, and send's pre-check (3 reads), so git push --force-with-lease
    // actually runs against the moved bare remote and rejects the push.
    fixture.update_gh_state(|state| {
        state["stale_head_reads"] = json!(3);
        state["stale_head_sha"] = json!(fixture.head);
    });

    let mut store = fixture.open_store();
    fixture.install_grant(&mut store);
    let refresh = fixture.refresh();
    let request = refresh.request(
        "refresh-lease-reject",
        "idem-lease-reject",
        test_actors(&fixture.account),
        Some("refresh-grant".to_owned()),
    );

    let record = refresh
        .execute(&mut store, &request, ok_conditions)
        .unwrap();
    assert_eq!(record.state, ActionState::Superseded.as_str());
    assert_eq!(fixture.bare_branch_sha(), developer_head);
    assert!(!fixture.mirror_has_anchor());

    let log = store.list_action_log(&request.id).unwrap();
    let sending_count = log
        .iter()
        .filter(|entry| entry.entry.state == ActionState::Sending.as_str())
        .count();
    assert_eq!(sending_count, 1);
}

#[test]
fn lost_reply_recovers_from_unconfirmed_to_confirmed_using_reconstructed_refresh() {
    let fixture = RefreshFixture::new("lost-reply");
    // Fail the first read-back after the lost reply so the action persists as Unconfirmed.
    fixture.update_gh_state(|state| {
        state["fail_pull_reads"] = json!(0);
    });

    let mut store = fixture.open_store();
    fixture.install_grant(&mut store);
    let refresh = fixture
        .refresh()
        .with_test_send_fault(TestPushFault::LostReply);
    let request = refresh.request(
        "refresh-lost-reply",
        "idem-lost-reply",
        test_actors(&fixture.account),
        Some("refresh-grant".to_owned()),
    );

    let mut condition_calls = 0;
    let unconfirmed = refresh
        .execute(&mut store, &request, |preview| {
            condition_calls += 1;
            // Right before ActionPipeline runs recover() after LostReplyAfterPush,
            // make the first read-back fail so Unconfirmed is returned.
            if condition_calls == 5 {
                fixture.update_gh_state(|state| {
                    state["fail_pull_reads"] = json!(1);
                });
            }
            ok_conditions(preview)
        })
        .unwrap();
    assert_eq!(unconfirmed.state, ActionState::Unconfirmed.as_str());
    assert_eq!(fixture.bare_branch_sha(), fixture.rehearsal.candidate());
    // Anchor must remain in the mirror while the action is still non-terminal.
    assert!(fixture.mirror_has_anchor());

    // Reconstruct both ActionRequest and GitHubRefresh solely from the persisted ActionRecord.
    let persisted = store.get_action(&request.id).unwrap().unwrap();
    let recovered_request = ActionRequest::from_record(&persisted).unwrap();
    let recovered_refresh = GitHubRefresh::from_record(fixture.transport(), &persisted)
        .unwrap()
        .with_remote_url(fixture.bare_remote.to_string_lossy().into_owned());
    assert!(
        recovered_refresh
            .read_effect_applied(&recovered_request.preview)
            .unwrap()
    );

    let confirmed = recovered_refresh
        .execute(&mut store, &recovered_request, ok_conditions)
        .unwrap();
    assert_eq!(confirmed.state, ActionState::Confirmed.as_str());
    assert!(!fixture.mirror_has_anchor());

    let log = store.list_action_log(&request.id).unwrap();
    let sending_count = log
        .iter()
        .filter(|entry| entry.entry.state == ActionState::Sending.as_str())
        .count();
    assert_eq!(sending_count, 1);
}

#[test]
fn subprocess_crash_during_sending_recovers_before_and_after_push() {
    for mode in ["before_push", "after_push"] {
        let fixture = RefreshFixture::new(&format!("crash-{mode}"));
        let mut store = fixture.open_store();
        fixture.install_grant(&mut store);
        drop(store);

        let worker_config = json!({
            "root": fixture.root.to_string_lossy(),
            "bare_remote": fixture.bare_remote.to_string_lossy(),
            "gh_wrapper": fixture.gh_wrapper.to_string_lossy(),
            "head": fixture.head,
            "trunk": fixture.trunk,
            "candidate": fixture.rehearsal.candidate(),
            "mirror": fixture.rehearsal.mirror().to_string_lossy(),
            "anchor_ref": fixture.rehearsal.anchor_ref(),
            "mode": mode,
        });
        let config_path = fixture.root.join("crash-worker.json");
        fs::write(&config_path, serde_json::to_vec(&worker_config).unwrap()).unwrap();

        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "action::github::refresh_tests::refresh_crash_worker",
            ])
            .env("SUP_REFRESH_CRASH_CONFIG", &config_path)
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(73),
            "{mode}: stdout={} stderr={}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );

        let mut store = fixture.open_store();
        let persisted = store.get_action("refresh-crash").unwrap().unwrap();
        assert_eq!(persisted.state, ActionState::Sending.as_str(), "{mode}");
        assert!(fixture.mirror_has_anchor(), "{mode}");
        if mode == "before_push" {
            assert_eq!(fixture.bare_branch_sha(), fixture.head);
        } else {
            assert_eq!(fixture.bare_branch_sha(), fixture.rehearsal.candidate());
        }

        // Fresh recovery in a new GitHubRefresh reconstructed solely from SqliteStore.
        let recovered_request = ActionRequest::from_record(&persisted).unwrap();
        let recovered_refresh = GitHubRefresh::from_record(fixture.transport(), &persisted)
            .unwrap()
            .with_remote_url(fixture.bare_remote.to_string_lossy().into_owned());
        let confirmed = recovered_refresh
            .execute(&mut store, &recovered_request, ok_conditions)
            .unwrap();
        assert_eq!(confirmed.state, ActionState::Confirmed.as_str(), "{mode}");
        assert_eq!(fixture.bare_branch_sha(), fixture.rehearsal.candidate());
        assert!(!fixture.mirror_has_anchor(), "{mode}");

        let log = store.list_action_log("refresh-crash").unwrap();
        let sending_count = log
            .iter()
            .filter(|entry| entry.entry.state == ActionState::Sending.as_str())
            .count();
        let expected_sends = if mode == "before_push" { 2 } else { 1 };
        assert_eq!(sending_count, expected_sends, "{mode}");
    }
}

#[test]
fn refresh_crash_worker() {
    let Some(config_path) = std::env::var_os("SUP_REFRESH_CRASH_CONFIG").map(PathBuf::from) else {
        return;
    };
    let config: Value = serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    let root = PathBuf::from(config["root"].as_str().unwrap());
    let bare_remote = config["bare_remote"].as_str().unwrap().to_owned();
    let gh_wrapper = PathBuf::from(config["gh_wrapper"].as_str().unwrap());
    let mode = config["mode"].as_str().unwrap();

    let profile = Profile::new(&root, "work").unwrap();
    let account = AccountId::new("github", "github.com", "1").unwrap();
    let mut store = SqliteStore::open(profile.database()).unwrap();
    let transport = GhCliTransport::new(profile, account.clone())
        .unwrap()
        .with_test_stub(gh_wrapper, "fixture-refresh-token");
    let rehearsal = RehearsedRefresh::from_persisted(
        config["head"].as_str().unwrap(),
        config["trunk"].as_str().unwrap(),
        config["candidate"].as_str().unwrap(),
        PathBuf::from(config["mirror"].as_str().unwrap()),
        config["anchor_ref"].as_str().unwrap(),
    )
    .unwrap();
    let fault = match mode {
        "before_push" => TestPushFault::CrashBefore,
        "after_push" => TestPushFault::CrashAfter,
        other => panic!("unknown crash mode: {other}"),
    };
    let refresh = GitHubRefresh::new(transport, REPO, PULL, BRANCH, rehearsal)
        .unwrap()
        .with_remote_url(bare_remote)
        .with_test_send_fault(fault);
    let request = refresh.request(
        "refresh-crash",
        "idem-crash",
        test_actors(&account),
        Some("refresh-grant".to_owned()),
    );
    let _ = refresh.execute(&mut store, &request, ok_conditions);
    panic!("crash worker did not exit at the configured send boundary");
}
