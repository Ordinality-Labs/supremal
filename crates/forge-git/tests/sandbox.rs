use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use forge_core::batch_rehearsal::CandidateCheckSpec;
use forge_core::check_class::CheckClass;
use forge_core::incident::{extract_failing_files, parse_failure_signature};
use forge_core::trunk::{CheckVerdict, NotEvaluatedReason};
use forge_git::sandbox::{
    SandboxConfig, SandboxLimits, SandboxRuntime, probe_sandbox_runtime, run_check_in_sandbox,
};
use forge_git::{ManagedMirror, QueuedHead, TrunkCheckCommand};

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
    assert_eq!(
        failure.diagnostic.as_deref(),
        Some("sandbox check exited with status 7"),
        "{failure:?}"
    );
    let multiline = run(&check(
        "/bin/sh",
        &[
            "-c",
            concat!(
                "printf 'error: unused variable\\n' >&2; ",
                "printf '  --> crates/forge-git/src/sandbox.rs:12:5\\n' >&2; ",
                "printf '  = note: `-D clippy::let_unit_value` implied by `-D warnings`\\n' >&2; ",
                "printf '  --> crates/forge-git/src/rehearsal.rs:34:9\\n'; ",
                "exit 1"
            ),
        ],
        true,
    ));
    assert_eq!(multiline.verdict, CheckVerdict::Fail, "{multiline:?}");
    assert!(multiline.ran_in_sandbox);
    let diag = multiline.diagnostic.as_deref().unwrap();
    assert_eq!(
        diag,
        concat!(
            "error: unused variable\n",
            "  --> crates/forge-git/src/sandbox.rs:12:5\n",
            "  = note: `-D clippy::let_unit_value` implied by `-D warnings`\n",
            "  --> crates/forge-git/src/rehearsal.rs:34:9"
        )
    );
    let sig = parse_failure_signature("clippy", diag);
    assert_eq!(sig.kind, "clippy");
    assert_eq!(sig.subject, "clippy::let_unit_value");
    assert_eq!(
        extract_failing_files(diag),
        vec![
            "crates/forge-git/src/sandbox.rs",
            "crates/forge-git/src/rehearsal.rs",
        ]
    );

    let noisy = run(&check(
        "/bin/sh",
        &[
            "-c",
            "i=0; line='€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€'; while [ $i -lt 500 ]; do printf '%s\\n' \"$line\" >&2; printf '%s\\n' \"$line\"; i=$((i + 1)); done; exit 1",
        ],
        true,
    ));
    assert_eq!(noisy.verdict, CheckVerdict::Fail, "{noisy:?}");
    assert!(noisy.ran_in_sandbox);
    let noisy_diag = noisy.diagnostic.as_deref().unwrap();
    assert!(!noisy_diag.is_empty());
    assert!(
        noisy_diag.len() <= 64 * 1024 + 1,
        "sandbox diagnostic exceeded bound: {} bytes",
        noisy_diag.len()
    );
    assert!(
        !noisy_diag.contains('\u{FFFD}'),
        "truncated sandbox UTF-8 emitted replacement character"
    );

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
