use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use forge_core::batch_rehearsal::{CandidateCheckSpec, CandidateStatus};
use forge_core::check_class::CheckClass;
use forge_core::trunk::{CheckVerdict, NotEvaluatedReason};
use forge_git::config::CONFIG_PATH;
use forge_git::sandbox::{
    SandboxConfig, SandboxLimits, SandboxRuntime, probe_sandbox_runtime, run_check_in_sandbox,
};
use forge_git::{ManagedMirror, QueuedHead, TrunkCheckCommand};
use serde_json::json;

const IMAGE: &str = "docker.io/library/busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028";
const SEED: &str = "SUPREMAL_SANDBOX_TEST_TOKEN";

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "supremal-sandbox-test-{label}-{}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config(runtime: SandboxRuntime) -> SandboxConfig {
    SandboxConfig {
        runtime,
        image: IMAGE.to_owned(),
        limits: SandboxLimits {
            memory_bytes: 64 * 1024 * 1024,
            disk_bytes: 1024 * 1024,
            processes: 16,
        },
    }
}

fn check(program: &str, args: &[&str], requires_sandbox: bool) -> TrunkCheckCommand {
    TrunkCheckCommand {
        spec: CandidateCheckSpec {
            name: "candidate-check".to_owned(),
            class: CheckClass::WholeTree,
            fast: true,
            requires_sandbox,
        },
        program: program.to_owned(),
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        checker_paths: Vec::new(),
        timeout: Duration::from_secs(10),
        sandbox: None,
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[test]
fn unavailable_sandbox_never_runs_an_explicit_or_edited_checker_on_host() {
    let scratch = Scratch::new("unavailable");
    let src = &scratch.0;
    git(src, &["init", "-b", "main"]);
    git(src, &["config", "user.name", "Test"]);
    git(src, &["config", "user.email", "test@example.invalid"]);
    fs::write(src.join("check-é.txt"), "trusted checker\n").unwrap();
    git(src, &["add", "--", "check-é.txt"]);
    git(src, &["commit", "-m", "trunk"]);
    let trunk = git(src, &["rev-parse", "HEAD"]);
    fs::write(src.join("data"), "unchanged checker\n").unwrap();
    git(src, &["add", "--", "data"]);
    git(src, &["commit", "-m", "ordinary change"]);
    let ordinary = git(src, &["rev-parse", "HEAD"]);
    fs::write(src.join("check-é.txt"), "edited checker\n").unwrap();
    git(src, &["add", "--", "check-é.txt"]);
    git(src, &["commit", "-m", "edit checker"]);
    let edits = git(src, &["rev-parse", "HEAD"]);
    let marker = src.join("ran-on-host");
    let (program, args) = if cfg!(windows) {
        (
            "cmd.exe",
            vec![
                "/C".to_owned(),
                "echo".to_owned(),
                "ran".to_owned(),
                ">".to_owned(),
                marker.to_string_lossy().into_owned(),
            ],
        )
    } else {
        (
            "sh",
            vec![
                "-c".to_owned(),
                "touch \"$1\"".to_owned(),
                "sh".to_owned(),
                marker.to_string_lossy().into_owned(),
            ],
        )
    };
    let refs: Vec<_> = args.iter().map(String::as_str).collect();
    assert!(
        Command::new(program)
            .args(&refs)
            .status()
            .unwrap()
            .success()
    );
    fs::remove_file(&marker).unwrap();
    let mirror = ManagedMirror::ensure_from_local(src.join("managed"), "fallback", src).unwrap();

    for (requires_sandbox, revision) in [(true, ordinary), (false, edits)] {
        let mut cmd = check(program, &refs, requires_sandbox);
        cmd.sandbox = Some(config(SandboxRuntime::Disabled));
        cmd.checker_paths.push("check-é.txt".to_owned());
        let direct = run_check_in_sandbox(cmd.sandbox.as_ref().unwrap(), &cmd, src, src);
        assert_eq!(direct.reason, Some(NotEvaluatedReason::SandboxUnavailable));
        let batch = mirror
            .rehearse_next_batch(
                &trunk,
                &[QueuedHead {
                    change_id: 1,
                    revision,
                }],
                &[cmd],
            )
            .unwrap();
        let result = &batch.steps[0].checks[0];
        assert_eq!(result.verdict, CheckVerdict::NotEvaluated);
        assert_eq!(result.reason, Some(NotEvaluatedReason::SandboxUnavailable));
        assert!(!result.ran_in_sandbox);
        assert!(!batch.complete);
        assert!(!marker.exists());
    }
}

fn live_config() -> Option<SandboxConfig> {
    let Some(runtime) = probe_sandbox_runtime(SandboxRuntime::Auto) else {
        eprintln!("no supported local Linux container runtime; skipping live checks");
        return None;
    };
    let bin = if runtime == SandboxRuntime::Docker {
        "docker"
    } else {
        "podman"
    };
    let exists = Command::new(bin)
        .args(["image", "inspect", IMAGE])
        .output()
        .is_ok_and(|out| out.status.success());
    if !exists {
        let pull = Command::new(bin).args(["pull", IMAGE]).output().unwrap();
        assert!(
            pull.status.success(),
            "test image pull failed: {}",
            String::from_utf8_lossy(&pull.stderr)
        );
    }
    Some(config(runtime))
}

#[test]
fn local_container_isolates_candidate_code() {
    if std::env::var_os(SEED).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "local_container_isolates_candidate_code",
                "--nocapture",
            ])
            .env(SEED, "synthetic-sandbox-test-secret")
            .output()
            .unwrap();
        print!("{}", String::from_utf8_lossy(&output.stdout));
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let Some(cfg) = live_config() else { return };
    let scratch = Scratch::new("isolation");
    let tool = scratch.0.join("tool");
    let tree = scratch.0.join("tree");
    fs::create_dir(&tool).unwrap();
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("subject"), "candidate data\n").unwrap();
    fs::write(tree.join("isolation.sh"), r#"set -eu
test -z "${SUPREMAL_SANDBOX_TEST_TOKEN+x}"
test "$(id -u)" = 65534
test "$(cat /tree/subject)" = 'candidate data'
test "$(wc -l < /proc/net/route)" = 1
test "$(cat /sys/fs/cgroup/memory.max 2>/dev/null || cat /sys/fs/cgroup/memory/memory.limit_in_bytes)" = 67108864
if nc -w 2 192.0.2.1 80 </dev/null; then exit 1; fi
if touch /outside /tree/escape /tool/escape; then exit 1; fi
test ! -e /outside && test ! -e /tree/escape && test ! -e /tool/escape
touch /tmp/allowed
"#).unwrap();
    let cmd = check("/bin/sh", &["{tree}/isolation.sh"], true);
    let isolation = run_check_in_sandbox(&cfg, &cmd, &tool, &tree);
    assert_eq!(isolation.verdict, CheckVerdict::Pass, "{isolation:?}");
    assert!(isolation.ran_in_sandbox);
    assert!(!tree.join("escape").exists() && !tool.join("escape").exists());
}

#[test]
fn local_container_caps_disk_and_process_growth() {
    let Some(cfg) = live_config() else { return };
    let scratch = Scratch::new("limits");
    let limits = [
        r#"set -eu
test "$(cat /sys/fs/cgroup/pids.max 2>/dev/null || cat /sys/fs/cgroup/pids/pids.max)" = 16
events=/sys/fs/cgroup/pids.events
if test ! -r "$events"; then events=/sys/fs/cgroup/pids/pids.events; fi
if /bin/sh -c 'i=0; while test "$i" -lt 40; do sleep 10 & i=$((i + 1)); done'; then exit 1; fi
while read -r name count; do
    if test "$name" = max && test "$count" -gt 0; then exit 0; fi
done <"${events}"
exit 2"#,
        r#"set -eu
if dd if=/dev/zero of=/tmp/fill bs=1048576 count=8; then exit 1; fi
test "$(stat -c '%s' /tmp/fill)" = 1048576"#,
    ];
    for script in limits {
        let cmd = check("/bin/sh", &["-c", script], true);
        let result = run_check_in_sandbox(&cfg, &cmd, &scratch.0, &scratch.0);
        assert!(result.ran_in_sandbox, "{result:?}");
        assert_eq!(result.verdict, CheckVerdict::Pass, "{script}: {result:?}");
    }
}

#[test]
fn local_container_reports_failure_and_removes_timed_out_checks() {
    let Some(cfg) = live_config() else { return };
    let scratch = Scratch::new("timeout");
    let run = |cmd: &TrunkCheckCommand| run_check_in_sandbox(&cfg, cmd, &scratch.0, &scratch.0);
    let failure = run(&check("/bin/sh", &["-c", "exit 7"], true));
    assert_eq!(failure.verdict, CheckVerdict::Fail, "{failure:?}");
    assert!(failure.ran_in_sandbox);
    let mut slow = check("/bin/sleep", &["60"], true);
    slow.timeout = Duration::from_secs(2);
    let timeout = run(&slow);
    assert_eq!(
        timeout.reason,
        Some(NotEvaluatedReason::TimedOut),
        "{timeout:?}"
    );
    assert!(timeout.ran_in_sandbox);
    assert!(timeout.diagnostic.is_none(), "{timeout:?}");
}

fn write_executable_script(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }
}

#[test]
fn rehearse_next_batch_from_trunk_config_with_sandbox_verifies_checker_repair() {
    let scratch = Scratch::new("checker-repair");
    let src = scratch.0.join("src");
    let data = scratch.0.join("data");
    fs::create_dir_all(&src).unwrap();

    git(&src, &["init", "-b", "main"]);
    git(&src, &["config", "user.name", "Test"]);
    git(&src, &["config", "user.email", "test@example.invalid"]);

    // Trunk starts with a broken checker script that always exits 1.
    write_executable_script(
        &src.join("scripts/check.sh"),
        "#!/bin/sh\nset -eu\nexit 1\n",
    );
    fs::write(src.join("subject.txt"), "ok\n").unwrap();
    let trunk_config = json!({
        "schema_version": 1,
        "trunk_checks": [
            {
                "name": "repo-checker",
                "run": ["{tool}/scripts/check.sh", "{tree}"],
                "class": "whole-tree",
                "checker_paths": ["scripts/check.sh"],
                "timeout_secs": 15,
                "fast": true
            }
        ]
    });
    fs::write(src.join(CONFIG_PATH), trunk_config.to_string()).unwrap();
    git(&src, &["add", "."]);
    git(&src, &["update-index", "--chmod=+x", "scripts/check.sh"]);
    git(&src, &["commit", "-m", "trunk with broken checker"]);
    let trunk = git(&src, &["rev-parse", "HEAD"]);

    // PR 1 repairs scripts/check.sh so it validates subject.txt in {tree} and passes.
    git(&src, &["checkout", "-b", "pr-repair", &trunk]);
    write_executable_script(
        &src.join("scripts/check.sh"),
        "#!/bin/sh\nset -eu\ntest \"$(cat \"$1/subject.txt\")\" = 'ok'\n",
    );
    git(&src, &["add", "scripts/check.sh"]);
    git(&src, &["update-index", "--chmod=+x", "scripts/check.sh"]);
    git(&src, &["commit", "-m", "repair broken checker"]);
    let repair_head = git(&src, &["rev-parse", "HEAD"]);

    // PR 2 modifies scripts/check.sh but leaves it failing.
    git(&src, &["checkout", "-b", "pr-still-broken", &trunk]);
    write_executable_script(
        &src.join("scripts/check.sh"),
        "#!/bin/sh\nset -eu\nexit 2\n",
    );
    git(&src, &["add", "scripts/check.sh"]);
    git(&src, &["update-index", "--chmod=+x", "scripts/check.sh"]);
    git(&src, &["commit", "-m", "still broken checker"]);
    let still_broken_head = git(&src, &["rev-parse", "HEAD"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "checker-repair", &src).unwrap();

    // Without a SandboxConfig, a checker edit returns CheckerModifiedByChange.
    let no_sandbox = mirror
        .rehearse_next_batch_from_trunk_config_with_sandbox(
            &trunk,
            &[QueuedHead {
                change_id: 1,
                revision: repair_head.clone(),
            }],
            None,
        )
        .unwrap();
    let no_sandbox_check = &no_sandbox.steps[0].checks[0];
    assert_eq!(no_sandbox_check.verdict, CheckVerdict::NotEvaluated);
    assert_eq!(
        no_sandbox_check.reason,
        Some(NotEvaluatedReason::CheckerModifiedByChange)
    );
    assert!(!no_sandbox_check.ran_in_sandbox);
    assert!(!no_sandbox.complete);

    // With SandboxRuntime::Disabled, a checker edit returns SandboxUnavailable.
    let disabled = config(SandboxRuntime::Disabled);
    let disabled_report = mirror
        .rehearse_next_batch_from_trunk_config_with_sandbox(
            &trunk,
            &[QueuedHead {
                change_id: 1,
                revision: repair_head.clone(),
            }],
            Some(&disabled),
        )
        .unwrap();
    let disabled_check = &disabled_report.steps[0].checks[0];
    assert_eq!(disabled_check.verdict, CheckVerdict::NotEvaluated);
    assert_eq!(
        disabled_check.reason,
        Some(NotEvaluatedReason::SandboxUnavailable)
    );
    assert!(!disabled_check.ran_in_sandbox);
    assert!(!disabled_check.used_trusted_trunk_tool);
    assert!(!disabled_report.complete);

    // With a live container runtime, the candidate tree is bound at /tool so the
    // repaired checker runs inside the sandbox and passes.
    let Some(cfg) = live_config() else { return };
    let repair_report = mirror
        .rehearse_next_batch_from_trunk_config_with_sandbox(
            &trunk,
            &[QueuedHead {
                change_id: 1,
                revision: repair_head,
            }],
            Some(&cfg),
        )
        .unwrap();
    assert_eq!(repair_report.steps.len(), 1);
    assert_eq!(
        repair_report.steps[0].status,
        CandidateStatus::CleanTextMergeAndChecksPassed,
        "{repair_report:?}"
    );
    let repair_check = &repair_report.steps[0].checks[0];
    assert_eq!(repair_check.verdict, CheckVerdict::Pass, "{repair_check:?}");
    assert!(repair_check.ran_in_sandbox);
    assert!(!repair_check.used_trusted_trunk_tool);
    assert!(repair_report.complete);
    assert!(repair_report.first_breakage.is_none());

    // A PR that edits the checker but leaves it broken fails in the sandbox
    // rather than returning CheckerModifiedByChange.
    let broken_report = mirror
        .rehearse_next_batch_from_trunk_config_with_sandbox(
            &trunk,
            &[QueuedHead {
                change_id: 2,
                revision: still_broken_head,
            }],
            Some(&cfg),
        )
        .unwrap();
    assert_eq!(
        broken_report.steps[0].status,
        CandidateStatus::CheckFailed {
            failing_checks: vec![String::from("repo-checker")]
        },
        "{broken_report:?}"
    );
    let broken_check = &broken_report.steps[0].checks[0];
    assert_eq!(broken_check.verdict, CheckVerdict::Fail, "{broken_check:?}");
    assert!(broken_check.ran_in_sandbox);
    assert!(!broken_check.used_trusted_trunk_tool);
    assert!(broken_report.first_breakage.is_some());
}

#[test]
fn checker_resolving_relative_helper_matches_between_host_and_sandbox() {
    let Some(cfg) = live_config() else { return };
    let scratch = Scratch::new("workdir-parity");
    let src = scratch.0.join("src");
    let data = scratch.0.join("data");
    fs::create_dir_all(&src).unwrap();

    git(&src, &["init", "-b", "main"]);
    git(&src, &["config", "user.name", "Test"]);
    git(&src, &["config", "user.email", "test@example.invalid"]);

    // Checker resolves helper/expected.txt relative to its working directory
    // (tool_dir on host, /tool in container) and compares it against {tree}/subject.txt.
    fs::create_dir_all(src.join("helper")).unwrap();
    fs::write(src.join("helper/expected.txt"), "expected-value\n").unwrap();
    write_executable_script(
        &src.join("scripts/check_rel.sh"),
        "#!/bin/sh\nset -eu\nexpected=$(cat ./helper/expected.txt)\nactual=$(cat \"$1/subject.txt\")\ntest \"$actual\" = \"$expected\"\n",
    );
    fs::write(src.join("subject.txt"), "expected-value\n").unwrap();
    let trunk_config = json!({
        "schema_version": 1,
        "trunk_checks": [
            {
                "name": "relative-helper-check",
                "run": ["{tool}/scripts/check_rel.sh", "{tree}"],
                "class": "whole-tree",
                "checker_paths": ["scripts/check_rel.sh"],
                "timeout_secs": 15,
                "fast": true
            }
        ]
    });
    fs::write(src.join(CONFIG_PATH), trunk_config.to_string()).unwrap();
    git(&src, &["add", "."]);
    git(
        &src,
        &["update-index", "--chmod=+x", "scripts/check_rel.sh"],
    );
    git(
        &src,
        &["commit", "-m", "trunk with relative helper checker"],
    );
    let trunk = git(&src, &["rev-parse", "HEAD"]);

    // Candidate 1 removes helper/expected.txt from {tree} while keeping subject.txt matching.
    // Because working directory must be the tool root (where helper/expected.txt exists),
    // both host run_trusted_check and container run_check_in_sandbox must pass.
    git(&src, &["checkout", "-b", "pr-pass", &trunk]);
    fs::remove_file(src.join("helper/expected.txt")).unwrap();
    git(&src, &["add", "-A"]);
    git(&src, &["commit", "-m", "remove helper from tree only"]);
    let pass_head = git(&src, &["rev-parse", "HEAD"]);

    // Candidate 2 sets subject.txt to a mismatched value; both host and sandbox must fail.
    git(&src, &["checkout", "-b", "pr-fail", &trunk]);
    fs::write(src.join("subject.txt"), "wrong-value\n").unwrap();
    git(&src, &["add", "subject.txt"]);
    git(&src, &["commit", "-m", "mismatch subject"]);
    let fail_head = git(&src, &["rev-parse", "HEAD"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "workdir-parity", &src).unwrap();

    // Host execution via run_trusted_check (through rehearse_next_batch_from_trunk_config).
    let host_pass = mirror
        .rehearse_next_batch_from_trunk_config(
            &trunk,
            &[QueuedHead {
                change_id: 1,
                revision: pass_head,
            }],
        )
        .unwrap();
    let host_fail = mirror
        .rehearse_next_batch_from_trunk_config(
            &trunk,
            &[QueuedHead {
                change_id: 2,
                revision: fail_head,
            }],
        )
        .unwrap();

    assert_eq!(host_pass.steps[0].checks[0].verdict, CheckVerdict::Pass);
    assert!(!host_pass.steps[0].checks[0].ran_in_sandbox);
    assert!(host_pass.steps[0].checks[0].used_trusted_trunk_tool);
    assert_eq!(host_fail.steps[0].checks[0].verdict, CheckVerdict::Fail);
    assert!(!host_fail.steps[0].checks[0].ran_in_sandbox);
    assert!(host_fail.steps[0].checks[0].used_trusted_trunk_tool);

    // Sandbox execution via run_check_in_sandbox with distinct tool (has helper/)
    // and tree (does NOT have helper/).
    let tool_dir = scratch.0.join("tool-only");
    let tree_pass = scratch.0.join("tree-pass");
    let tree_fail = scratch.0.join("tree-fail");
    fs::create_dir_all(tool_dir.join("helper")).unwrap();
    fs::write(tool_dir.join("helper/expected.txt"), "expected-value\n").unwrap();
    write_executable_script(
        &tool_dir.join("scripts/check_rel.sh"),
        "#!/bin/sh\nset -eu\nexpected=$(cat ./helper/expected.txt)\nactual=$(cat \"$1/subject.txt\")\ntest \"$actual\" = \"$expected\"\n",
    );
    fs::create_dir_all(&tree_pass).unwrap();
    fs::write(tree_pass.join("subject.txt"), "expected-value\n").unwrap();
    fs::create_dir_all(&tree_fail).unwrap();
    fs::write(tree_fail.join("subject.txt"), "wrong-value\n").unwrap();

    let cmd = check("{tool}/scripts/check_rel.sh", &["{tree}"], true);
    let sandbox_pass = run_check_in_sandbox(&cfg, &cmd, &tool_dir, &tree_pass);
    let sandbox_fail = run_check_in_sandbox(&cfg, &cmd, &tool_dir, &tree_fail);

    assert_eq!(
        sandbox_pass.verdict, host_pass.steps[0].checks[0].verdict,
        "{sandbox_pass:?}"
    );
    assert!(sandbox_pass.ran_in_sandbox);
    assert_eq!(
        sandbox_fail.verdict, host_fail.steps[0].checks[0].verdict,
        "{sandbox_fail:?}"
    );
    assert!(sandbox_fail.ran_in_sandbox);
}
