//! Local container execution for checks that may run candidate code.

use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use forge_core::batch_rehearsal::CandidateCheckOutcome;
use forge_core::trunk::{CheckVerdict, NotEvaluatedReason};

use crate::{NEXT_TEMP_ID, TrunkCheckCommand};

const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
const CREATE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxRuntime {
    Auto,
    Docker,
    Podman,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxLimits {
    pub memory_bytes: u64,
    pub disk_bytes: u64,
    pub processes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScratchMode {
    DataOnly,
    /// Compile and execute tests in the bounded, ephemeral scratch directory.
    ExecutableBuilds,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxConfig {
    pub runtime: SandboxRuntime,
    /// Operator-trusted, locally available Linux image with no declared volumes.
    pub image: String,
    pub limits: SandboxLimits,
}

struct Engine {
    kind: SandboxRuntime,
    executable: PathBuf,
    docker_config: Option<PathBuf>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Some(path) = &self.docker_config {
            let _ = fs::remove_dir(path);
        }
    }
}

impl Engine {
    fn new(kind: SandboxRuntime) -> Option<Self> {
        let name = match kind {
            SandboxRuntime::Docker if cfg!(windows) => "docker.exe",
            SandboxRuntime::Docker if cfg!(target_os = "linux") => "docker",
            SandboxRuntime::Podman if cfg!(target_os = "linux") => "podman",
            _ => return None,
        };
        let executable = env::split_paths(&env::var_os("PATH")?)
            .filter(|path| path.is_absolute())
            .map(|path| path.join(name))
            .find(|path| path.is_file())?;
        let docker_config = if kind == SandboxRuntime::Docker {
            let path = env::temp_dir().join(unique_name());
            fs::create_dir(&path).ok()?;
            Some(path)
        } else {
            None
        };
        Some(Self {
            kind,
            executable,
            docker_config,
        })
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.executable);
        cmd.env_clear();
        if let Some(config) = &self.docker_config {
            let endpoint = if cfg!(windows) {
                if let Some(value) = env::var_os("SYSTEMROOT") {
                    cmd.env("SYSTEMROOT", value);
                }
                "npipe:////./pipe/docker_engine"
            } else {
                "unix:///var/run/docker.sock"
            };
            cmd.arg("--config").arg(config).args(["--host", endpoint]);
        } else {
            for key in ["HOME", "PATH", "XDG_RUNTIME_DIR"] {
                if let Some(value) = env::var_os(key) {
                    cmd.env(key, value);
                }
            }
            cmd.args(["--default-mounts-file", "/dev/null", "--remote=false"]);
        }
        cmd
    }

    fn control(&self, args: &[&str]) -> Option<String> {
        run_cli(self.command().args(args), CONTROL_TIMEOUT)
            .ok()
            .map(|output| output.trim().to_owned())
    }

    fn available(&self) -> bool {
        match self.kind {
            SandboxRuntime::Docker => {
                self.control(&[
                    "info",
                    "--format",
                    "{{.OSType}} {{.MemoryLimit}} {{.SwapLimit}} {{.PidsLimit}}",
                ])
                .as_deref()
                    == Some("linux true true true")
            }
            SandboxRuntime::Podman => self
                .control(&[
                    "info",
                    "--format",
                    "{{.Host.CgroupVersion}} {{range .Host.CgroupControllers}}{{.}} {{end}}",
                ])
                .is_some_and(|info| {
                    let mut fields = info.split_whitespace();
                    fields.next() == Some("v2") && {
                        let controllers: Vec<_> = fields.collect();
                        controllers.contains(&"memory") && controllers.contains(&"pids")
                    }
                }),
            _ => false,
        }
    }

    fn image_id(&self, image: &str) -> Option<String> {
        let format = if self.kind == SandboxRuntime::Docker {
            "{{if index .Config \"Volumes\"}}volumes{{else}}empty{{end}} {{.Os}} {{.Id}}"
        } else {
            "{{if .Config.Volumes}}volumes{{else}}empty{{end}} {{.Os}} {{.Id}}"
        };
        let info = self.control(&["image", "inspect", "--format", format, "--", image])?;
        let mut fields = info.split_whitespace();
        if fields.next()? != "empty" || fields.next()? != "linux" {
            return None;
        }
        let id = fields.next()?;
        let hex = id.strip_prefix("sha256:").unwrap_or(id);
        (hex.len() == 64
            && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
            && fields.next().is_none())
        .then(|| id.to_owned())
    }
}

fn local_engine(runtime: SandboxRuntime) -> Option<Engine> {
    let kinds = match runtime {
        SandboxRuntime::Auto => &[SandboxRuntime::Docker, SandboxRuntime::Podman][..],
        SandboxRuntime::Disabled => &[],
        _ => std::slice::from_ref(&runtime),
    };
    kinds
        .iter()
        .filter_map(|kind| Engine::new(*kind))
        .find(Engine::available)
}

/// Detect a local Linux container runtime able to apply memory and PID limits.
pub fn probe_sandbox_runtime(runtime: SandboxRuntime) -> Option<SandboxRuntime> {
    local_engine(runtime).map(|engine| engine.kind)
}

/// Resolve one local image to immutable content before a multi-step operation.
/// This never pulls an image or uses remote container endpoints.
pub fn resolve_local_sandbox_image(
    runtime: SandboxRuntime,
    image: &str,
) -> Option<(SandboxRuntime, String)> {
    let engine = local_engine(runtime)?;
    Some((engine.kind, engine.image_id(image)?))
}

fn unique_name() -> String {
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    format!("supremal-sandbox-{}-{id}", std::process::id())
}

fn bind_arg(runtime: SandboxRuntime, source: &Path, target: &str) -> Option<String> {
    let source = std::path::absolute(source).ok()?;
    let source = source.to_str()?;
    // Container --mount uses a CSV-like grammar.
    if source.contains([',', '"', '\r', '\n']) {
        return None;
    }
    let mount_option = match runtime {
        SandboxRuntime::Docker => ",bind-recursive=disabled",
        SandboxRuntime::Podman => ",relabel=shared",
        SandboxRuntime::Auto | SandboxRuntime::Disabled => return None,
    };
    Some(format!(
        "type=bind,source={source},target={target},readonly{mount_option}"
    ))
}

fn build_container_args(
    runtime: SandboxRuntime,
    (limits, scratch): (SandboxLimits, ScratchMode),
    name: &str,
    image_id: &str,
    check: &TrunkCheckCommand,
    tool: &Path,
    tree: &Path,
) -> Option<Vec<String>> {
    if check.program.is_empty()
        || limits.memory_bytes == 0
        || limits.disk_bytes == 0
        || limits.processes == 0
    {
        return None;
    }
    let substitute = |s: &str| s.replace("{tool}", "/tool").replace("{tree}", "/tree");
    let mut args = [
        "create",
        "--pull=never",
        "--network=none",
        "--ipc=none",
        "--read-only",
        "--no-healthcheck",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user=65534:65534",
        "--workdir=/tree",
        "--log-driver=none",
        "--env=HOME=/tmp",
        "--env=TMPDIR=/tmp",
    ]
    .map(String::from)
    .to_vec();
    if runtime == SandboxRuntime::Podman {
        args.extend(
            [
                "--http-proxy=false",
                "--env-host=false",
                "--read-only-tmpfs=false",
            ]
            .map(String::from),
        );
    }
    args.extend([
        format!("--name={name}"),
        format!("--memory={}", limits.memory_bytes),
        format!("--memory-swap={}", limits.memory_bytes),
        format!("--pids-limit={}", limits.processes),
        format!(
            "--tmpfs=/tmp:rw,{},nosuid,nodev,mode=1777,size={}",
            if scratch == ScratchMode::ExecutableBuilds {
                "exec"
            } else {
                "noexec"
            },
            limits.disk_bytes,
        ),
        format!("--mount={}", bind_arg(runtime, tree, "/tree")?),
        format!("--mount={}", bind_arg(runtime, tool, "/tool")?),
        format!("--entrypoint={}", substitute(&check.program)),
        String::from("--"),
        image_id.to_owned(),
    ]);
    args.extend(check.args.iter().map(|arg| substitute(arg)));
    Some(args)
}

/// Evaluate a check inside a fresh container, or report why it could not run.
/// The operator must provide trusted checkout paths and a trusted image.
pub fn run_check_in_sandbox(
    config: &SandboxConfig,
    check: &TrunkCheckCommand,
    tool: &Path,
    tree: &Path,
) -> CandidateCheckOutcome {
    run_check_in_sandbox_with_status(config, check, tool, tree, ScratchMode::DataOnly).0
}

/// Retain the process status for protocols that distinguish a different result
/// from a missing command. Limits and failed cleanup leave the status unknown.
pub fn run_check_in_sandbox_with_status(
    config: &SandboxConfig,
    check: &TrunkCheckCommand,
    tool: &Path,
    tree: &Path,
    scratch: ScratchMode,
) -> (CandidateCheckOutcome, Option<u8>) {
    let mut status = None;
    let result = run_check(config, check, tool, tree, scratch, &mut status, None);
    (result, status)
}

/// Retain the process status and bounded stdout (up to 4096 bytes) for
/// structured probe protocols. Limits and failed cleanup leave both unknown.
pub fn run_check_in_sandbox_with_output(
    config: &SandboxConfig,
    check: &TrunkCheckCommand,
    tool: &Path,
    tree: &Path,
    scratch: ScratchMode,
) -> (CandidateCheckOutcome, Option<u8>, Option<String>) {
    let mut status = None;
    let mut stdout = None;
    let result = run_check(
        config,
        check,
        tool,
        tree,
        scratch,
        &mut status,
        Some(&mut stdout),
    );
    (result, status, stdout)
}

fn run_check(
    config: &SandboxConfig,
    check: &TrunkCheckCommand,
    tool: &Path,
    tree: &Path,
    scratch: ScratchMode,
    status: &mut Option<u8>,
    mut stdout: Option<&mut Option<String>>,
) -> CandidateCheckOutcome {
    let unavailable = |diagnostic: &str| {
        outcome(
            check,
            CheckVerdict::NotEvaluated,
            Some(NotEvaluatedReason::SandboxUnavailable),
            false,
            Some(diagnostic.to_owned()),
        )
    };
    let Some(engine) = local_engine(config.runtime) else {
        return unavailable("no supported local container runtime");
    };
    let Some(image_id) = engine.image_id(&config.image) else {
        return unavailable("sandbox needs a local Linux image with no declared volumes");
    };
    let name = unique_name();
    let Some(args) = build_container_args(
        engine.kind,
        (config.limits, scratch),
        &name,
        &image_id,
        check,
        tool,
        tree,
    ) else {
        return unavailable("invalid sandbox command, limits, or mount paths");
    };
    let id = match run_cli(engine.command().args(args), CREATE_TIMEOUT) {
        Ok(id) => id,
        Err(error) => {
            // A timed-out create can leave a stopped container, but cannot run it.
            let _ = engine.control(&["rm", "-f", &name]);
            return match error {
                CliError::Timeout => unavailable("container creation timed out"),
                CliError::Exit(status) => {
                    unavailable(&format!("container creation failed: {status}"))
                }
                CliError::Failed => unavailable("could not invoke container creation"),
            };
        }
    };
    let id = id.trim();
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        let _ = engine.control(&["rm", "-f", &name]);
        return unavailable("container creation returned no container ID");
    }

    let result = run_created_container(&engine, id, check, status, stdout.as_deref_mut());
    if engine.control(&["rm", "-f", id]).is_none() {
        *status = None;
        if let Some(captured) = stdout {
            *captured = None;
        }
        return outcome(
            check,
            CheckVerdict::NotEvaluated,
            result
                .reason
                .or(Some(NotEvaluatedReason::SandboxUnavailable)),
            result.ran_in_sandbox,
            Some(format!("failed to remove sandbox container {id}")),
        );
    }
    result
}

fn run_created_container(
    engine: &Engine,
    id: &str,
    check: &TrunkCheckCommand,
    status: &mut Option<u8>,
    stdout: Option<&mut Option<String>>,
) -> CandidateCheckOutcome {
    let started = Instant::now();
    let not_evaluated = |reason, ran_in_sandbox| {
        outcome(
            check,
            CheckVerdict::NotEvaluated,
            Some(reason),
            ran_in_sandbox,
            None,
        )
    };
    let mut attached_output = None;
    if let Some(captured) = stdout {
        match run_cli(
            engine.command().args(["start", "--attach", id]),
            check.timeout,
        ) {
            Err(CliError::Timeout) => return not_evaluated(NotEvaluatedReason::TimedOut, true),
            Err(CliError::Failed) => {
                return not_evaluated(NotEvaluatedReason::SandboxUnavailable, false);
            }
            Err(CliError::Exit(_)) => {}
            Ok(output) => attached_output = Some((captured, output)),
        }
    } else {
        match run_cli(engine.command().args(["start", id]), check.timeout) {
            Err(CliError::Timeout) => return not_evaluated(NotEvaluatedReason::TimedOut, false),
            Err(CliError::Failed | CliError::Exit(_)) => {
                return not_evaluated(NotEvaluatedReason::SandboxUnavailable, false);
            }
            Ok(_) => {}
        }
        match run_cli(
            engine.command().args(["wait", id]),
            check.timeout.saturating_sub(started.elapsed()),
        ) {
            Err(CliError::Timeout) => return not_evaluated(NotEvaluatedReason::TimedOut, true),
            Err(CliError::Failed | CliError::Exit(_)) => {
                return not_evaluated(NotEvaluatedReason::SandboxUnavailable, true);
            }
            Ok(_) => {}
        }
    }
    let Some(state) = engine.control(&[
        "inspect",
        "--format",
        "{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}",
        id,
    ]) else {
        return not_evaluated(NotEvaluatedReason::SandboxUnavailable, true);
    };
    let (result, exit_status) = classify_container_state(check, &state);
    *status = exit_status;
    if result.verdict == CheckVerdict::Pass
        && let Some((captured, output)) = attached_output
    {
        *captured = Some(output);
    }
    result
}

fn classify_container_state(
    check: &TrunkCheckCommand,
    state: &str,
) -> (CandidateCheckOutcome, Option<u8>) {
    let not_evaluated = |reason, ran_in_sandbox| {
        (
            outcome(
                check,
                CheckVerdict::NotEvaluated,
                Some(reason),
                ran_in_sandbox,
                None,
            ),
            None,
        )
    };
    let mut fields = state.split_whitespace();
    let (Some(container_status), Some(code), Some(oom), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return not_evaluated(NotEvaluatedReason::SandboxUnavailable, true);
    };
    if matches!(container_status, "created" | "configured") {
        return not_evaluated(NotEvaluatedReason::SandboxUnavailable, false);
    }
    if !matches!(container_status, "exited" | "stopped") {
        return not_evaluated(NotEvaluatedReason::SandboxUnavailable, true);
    }
    match (code, oom) {
        (_, "true") => not_evaluated(NotEvaluatedReason::MemoryLimit, true),
        ("0", "false") => (
            outcome(check, CheckVerdict::Pass, None, true, None),
            Some(0),
        ),
        ("126" | "127", "false") => not_evaluated(NotEvaluatedReason::SandboxUnavailable, true),
        (code, "false") => match code.parse::<u8>() {
            Ok(exit_code) => (
                outcome(
                    check,
                    CheckVerdict::Fail,
                    None,
                    true,
                    Some(format!("sandbox check exited with status {code}")),
                ),
                Some(exit_code),
            ),
            Err(_) => not_evaluated(NotEvaluatedReason::SandboxUnavailable, true),
        },
        _ => not_evaluated(NotEvaluatedReason::SandboxUnavailable, true),
    }
}

fn outcome(
    check: &TrunkCheckCommand,
    verdict: CheckVerdict,
    reason: Option<NotEvaluatedReason>,
    ran_in_sandbox: bool,
    diagnostic: Option<String>,
) -> CandidateCheckOutcome {
    CandidateCheckOutcome {
        check: check.spec.name.clone(),
        class: check.spec.class,
        verdict,
        reason,
        used_trusted_trunk_tool: false,
        ran_in_sandbox,
        diagnostic,
    }
}

#[derive(Debug)]
enum CliError {
    Timeout,
    Exit(ExitStatus),
    Failed,
}

fn run_cli(cmd: &mut Command, timeout: Duration) -> Result<String, CliError> {
    let started = Instant::now();
    if timeout.is_zero() {
        return Err(CliError::Timeout);
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| CliError::Failed)?;
    let mut pipe = child.stdout.take().expect("stdout configured as a pipe");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let read = pipe.by_ref().take(4096).read_to_end(&mut bytes);
        let _ = std::io::copy(&mut pipe, &mut std::io::sink());
        let _ = tx.send(read.map(|_| bytes));
    });
    loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(CliError::Timeout);
        }
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                let bytes = rx
                    .recv_timeout(remaining)
                    .map_err(|err| match err {
                        mpsc::RecvTimeoutError::Timeout => CliError::Timeout,
                        mpsc::RecvTimeoutError::Disconnected => CliError::Failed,
                    })?
                    .map_err(|_| CliError::Failed)?;
                return Ok(String::from_utf8_lossy(&bytes).into_owned());
            }
            Ok(Some(status)) => return Err(CliError::Exit(status)),
            Ok(None) => thread::park_timeout(remaining.min(Duration::from_millis(10))),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CliError::Failed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_core::batch_rehearsal::CandidateCheckSpec;
    use forge_core::check_class::CheckClass;

    #[test]
    fn container_args_keep_limits_and_candidate_arguments_separate() {
        let cmd = TrunkCheckCommand {
            spec: CandidateCheckSpec {
                name: String::from("test"),
                class: CheckClass::WholeTree,
                fast: true,
                requires_sandbox: true,
            },
            program: String::from("{tree}/check"),
            args: vec![String::from("--privileged"), String::from("{tool}/data")],
            checker_paths: vec![],
            timeout: Duration::from_secs(10),
            sandbox: None,
        };
        let limits = SandboxLimits {
            memory_bytes: 123,
            disk_bytes: 456,
            processes: 7,
        };
        let args = build_container_args(
            SandboxRuntime::Docker,
            (limits, ScratchMode::DataOnly),
            "test-name",
            "test-image",
            &cmd,
            Path::new("tool directory"),
            Path::new("tree directory"),
        )
        .unwrap();
        for expected in [
            "--network=none",
            "--ipc=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user=65534:65534",
            "--pull=never",
            "--memory=123",
            "--memory-swap=123",
            "--pids-limit=7",
            "--log-driver=none",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,mode=1777,size=456",
        ] {
            assert!(args.iter().any(|arg| arg == expected), "missing {expected}");
        }
        assert!(args.iter().any(|arg| {
            arg.ends_with("tree directory,target=/tree,readonly,bind-recursive=disabled")
        }));
        assert!(args.iter().any(|arg| {
            arg.ends_with("tool directory,target=/tool,readonly,bind-recursive=disabled")
        }));
        let podman_args = build_container_args(
            SandboxRuntime::Podman,
            (limits, ScratchMode::ExecutableBuilds),
            "test-name",
            "test-image",
            &cmd,
            Path::new("tool directory"),
            Path::new("tree directory"),
        )
        .unwrap();
        assert!(
            podman_args
                .iter()
                .any(|arg| arg == "--tmpfs=/tmp:rw,exec,nosuid,nodev,mode=1777,size=456")
        );
        assert!(
            podman_args.iter().any(|arg| {
                arg.ends_with("tree directory,target=/tree,readonly,relabel=shared")
            })
        );
        assert!(
            podman_args.iter().any(|arg| {
                arg.ends_with("tool directory,target=/tool,readonly,relabel=shared")
            })
        );
        assert!(args.ends_with(&[
            String::from("--entrypoint=/tree/check"),
            String::from("--"),
            String::from("test-image"),
            String::from("--privileged"),
            String::from("/tool/data"),
        ]));
        assert!(
            bind_arg(
                SandboxRuntime::Docker,
                Path::new("tree,readonly=false"),
                "/tree"
            )
            .is_none()
        );
        assert!(
            build_container_args(
                SandboxRuntime::Docker,
                (
                    SandboxLimits {
                        processes: 0,
                        ..limits
                    },
                    ScratchMode::DataOnly
                ),
                "test-name",
                "test-image",
                &cmd,
                Path::new("tool"),
                Path::new("tree"),
            )
            .is_none()
        );
    }

    #[test]
    fn engine_invocation_allows_only_runtime_environment() {
        for (kind, docker_config) in [
            (
                SandboxRuntime::Docker,
                Some(PathBuf::from("isolated-config")),
            ),
            (SandboxRuntime::Podman, None),
        ] {
            let engine = Engine {
                kind,
                executable: PathBuf::from("not-executed"),
                docker_config,
            };
            let cmd = engine.command();
            let allowed = if kind == SandboxRuntime::Docker {
                &["SYSTEMROOT"][..]
            } else {
                &["HOME", "PATH", "XDG_RUNTIME_DIR"][..]
            };
            assert!(
                cmd.get_envs()
                    .all(|(key, _)| allowed.iter().any(|name| key == *name))
            );
            let args: Vec<_> = cmd.get_args().collect();
            if kind == SandboxRuntime::Docker {
                assert_eq!(&args[..2], ["--config", "isolated-config"]);
            } else {
                assert_eq!(
                    args,
                    ["--default-mounts-file", "/dev/null", "--remote=false"]
                );
            }
        }
        assert_eq!(probe_sandbox_runtime(SandboxRuntime::Disabled), None);
    }

    #[test]
    fn run_check_in_sandbox_with_output_reports_disabled_runtime() {
        let cmd = TrunkCheckCommand {
            spec: CandidateCheckSpec {
                name: String::from("probe"),
                class: CheckClass::WholeTree,
                fast: false,
                requires_sandbox: true,
            },
            program: String::from("/bin/sh"),
            args: vec![String::from("-c"), String::from("echo 0")],
            checker_paths: vec![],
            timeout: Duration::from_secs(5),
            sandbox: None,
        };
        let config = SandboxConfig {
            runtime: SandboxRuntime::Disabled,
            image: String::from("unused"),
            limits: SandboxLimits {
                memory_bytes: 123,
                disk_bytes: 456,
                processes: 7,
            },
        };
        let (result, status, stdout) = run_check_in_sandbox_with_output(
            &config,
            &cmd,
            Path::new("."),
            Path::new("."),
            ScratchMode::DataOnly,
        );
        assert_eq!(result.verdict, CheckVerdict::NotEvaluated);
        assert_eq!(result.reason, Some(NotEvaluatedReason::SandboxUnavailable));
        assert_eq!(status, None);
        assert_eq!(stdout, None);
    }

    #[cfg(unix)]
    #[test]
    fn run_cli_bounds_stdout_to_4096_bytes() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "head -c 8192 /dev/zero | tr '\\0' 'a'"]);
        let output = run_cli(&mut cmd, Duration::from_secs(5)).unwrap();
        assert_eq!(output.len(), 4096);
        assert!(output.bytes().all(|b| b == b'a'));
    }

    #[test]
    fn classify_container_state_rejects_non_exited_states() {
        let cmd = TrunkCheckCommand {
            spec: CandidateCheckSpec {
                name: String::from("test"),
                class: CheckClass::WholeTree,
                fast: true,
                requires_sandbox: true,
            },
            program: String::from("{tree}/check"),
            args: vec![],
            checker_paths: vec![],
            timeout: Duration::from_secs(5),
            sandbox: None,
        };
        for state in ["created 0 false", "configured 0 false"] {
            let (result, status) = classify_container_state(&cmd, state);
            assert_eq!(result.verdict, CheckVerdict::NotEvaluated, "{state}");
            assert_eq!(
                result.reason,
                Some(NotEvaluatedReason::SandboxUnavailable),
                "{state}"
            );
            assert!(!result.ran_in_sandbox, "{state}");
            assert_eq!(status, None, "{state}");
        }
        for state in [
            "running 0 false",
            "paused 0 false",
            "dead 0 false",
            "dead 1 false",
            "restarting 0 false",
        ] {
            let (result, status) = classify_container_state(&cmd, state);
            assert_eq!(result.verdict, CheckVerdict::NotEvaluated, "{state}");
            assert_eq!(
                result.reason,
                Some(NotEvaluatedReason::SandboxUnavailable),
                "{state}"
            );
            assert!(result.ran_in_sandbox, "{state}");
            assert_eq!(status, None, "{state}");
        }
    }

    #[test]
    fn classify_container_state_handles_exited_and_stopped_outcomes() {
        let cmd = TrunkCheckCommand {
            spec: CandidateCheckSpec {
                name: String::from("test"),
                class: CheckClass::WholeTree,
                fast: true,
                requires_sandbox: true,
            },
            program: String::from("{tree}/check"),
            args: vec![],
            checker_paths: vec![],
            timeout: Duration::from_secs(5),
            sandbox: None,
        };
        for state in ["exited 0 false", "stopped 0 false"] {
            let (result, status) = classify_container_state(&cmd, state);
            assert_eq!(result.verdict, CheckVerdict::Pass, "{state}");
            assert_eq!(result.reason, None, "{state}");
            assert!(result.ran_in_sandbox, "{state}");
            assert_eq!(result.diagnostic, None, "{state}");
            assert_eq!(status, Some(0), "{state}");
        }
        for (state, expected_code) in [("exited 1 false", 1), ("stopped 2 false", 2)] {
            let (result, status) = classify_container_state(&cmd, state);
            assert_eq!(result.verdict, CheckVerdict::Fail, "{state}");
            assert_eq!(result.reason, None, "{state}");
            assert!(result.ran_in_sandbox, "{state}");
            assert_eq!(
                result.diagnostic.as_deref(),
                Some(format!("sandbox check exited with status {expected_code}").as_str()),
                "{state}"
            );
            assert_eq!(status, Some(expected_code), "{state}");
        }
        for state in ["exited 137 true", "stopped 137 true"] {
            let (result, status) = classify_container_state(&cmd, state);
            assert_eq!(result.verdict, CheckVerdict::NotEvaluated, "{state}");
            assert_eq!(
                result.reason,
                Some(NotEvaluatedReason::MemoryLimit),
                "{state}"
            );
            assert!(result.ran_in_sandbox, "{state}");
            assert_eq!(status, None, "{state}");
        }
        for state in ["exited 0", "exited 999 false", "exited 0 maybe"] {
            let (result, status) = classify_container_state(&cmd, state);
            assert_eq!(result.verdict, CheckVerdict::NotEvaluated, "{state}");
            assert_eq!(
                result.reason,
                Some(NotEvaluatedReason::SandboxUnavailable),
                "{state}"
            );
            assert!(result.ran_in_sandbox, "{state}");
            assert_eq!(status, None, "{state}");
        }
    }

    #[test]
    fn classify_container_state_maps_exit_126_and_127_to_not_evaluated() {
        let cmd = TrunkCheckCommand {
            spec: CandidateCheckSpec {
                name: String::from("test"),
                class: CheckClass::WholeTree,
                fast: true,
                requires_sandbox: true,
            },
            program: String::from("{tree}/check"),
            args: vec![],
            checker_paths: vec![],
            timeout: Duration::from_secs(5),
            sandbox: None,
        };
        for state in [
            "exited 126 false",
            "exited 127 false",
            "stopped 126 false",
            "stopped 127 false",
        ] {
            let (result, status) = classify_container_state(&cmd, state);
            assert_eq!(result.verdict, CheckVerdict::NotEvaluated, "{state}");
            assert_eq!(
                result.reason,
                Some(NotEvaluatedReason::SandboxUnavailable),
                "{state}"
            );
            assert!(result.ran_in_sandbox, "{state}");
            assert_eq!(result.diagnostic, None, "{state}");
            assert_eq!(status, None, "{state}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_cli_decodes_non_utf8_and_split_multibyte_stdout_lossily() {
        let mut raw_cmd = Command::new("sh");
        raw_cmd.args(["-c", "printf 'ok-\\377-end'"]);
        let raw_output = run_cli(&mut raw_cmd, Duration::from_secs(5)).unwrap();
        assert_eq!(raw_output, "ok-\u{FFFD}-end");

        let mut split_cmd = Command::new("sh");
        split_cmd.args([
            "-c",
            "head -c 4095 /dev/zero | tr '\\0' 'a'; printf '\\303\\251tail'",
        ]);
        let split_output = run_cli(&mut split_cmd, Duration::from_secs(5)).unwrap();
        assert_eq!(split_output, format!("{}\u{FFFD}", "a".repeat(4095)));
    }
}
