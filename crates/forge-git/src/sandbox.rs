//! Local container execution for checks that may run candidate code.

use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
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

fn bind_arg_mode(
    runtime: SandboxRuntime,
    source: &Path,
    target: &str,
    readonly: bool,
) -> Option<String> {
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
    let ro = if readonly { ",readonly" } else { "" };
    Some(format!(
        "type=bind,source={source},target={target}{ro}{mount_option}"
    ))
}

fn bind_arg(runtime: SandboxRuntime, source: &Path, target: &str) -> Option<String> {
    bind_arg_mode(runtime, source, target, true)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerContainerSpec {
    pub program: String,
    pub args: Vec<String>,
    pub workspace: PathBuf,
    pub allow_network: bool,
    pub allow_secrets: bool,
    pub env: Vec<(String, String)>,
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerContainerOutcome {
    Passed,
    Failed(u8),
    TimedOut,
    Canceled,
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerContainerOutput {
    pub outcome: RunnerContainerOutcome,
    pub stdout: String,
    pub stderr: String,
}

pub fn build_runner_container_args(
    runtime: SandboxRuntime,
    limits: SandboxLimits,
    name: &str,
    image_id: &str,
    spec: &RunnerContainerSpec,
) -> Option<Vec<String>> {
    if spec.program.is_empty()
        || limits.memory_bytes == 0
        || limits.disk_bytes == 0
        || limits.processes == 0
    {
        return None;
    }
    let mut args = vec![
        String::from("create"),
        String::from("--pull=never"),
        String::from("--ipc=none"),
        String::from("--read-only"),
        String::from("--no-healthcheck"),
        String::from("--cap-drop=ALL"),
        String::from("--security-opt=no-new-privileges:true"),
        String::from("--user=65534:65534"),
        String::from("--workdir=/workspace"),
        String::from("--env=HOME=/tmp"),
        String::from("--env=TMPDIR=/tmp"),
    ];
    if !spec.allow_network {
        args.push(String::from("--network=none"));
    }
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
    if spec.allow_secrets {
        for (key, value) in &spec.env {
            if key.is_empty() || key.contains(['=', '\0', '\r', '\n']) {
                return None;
            }
            args.push(format!("--env={key}={value}"));
        }
    }
    args.extend([
        format!("--name={name}"),
        format!("--memory={}", limits.memory_bytes),
        format!("--memory-swap={}", limits.memory_bytes),
        format!("--pids-limit={}", limits.processes),
        format!(
            "--tmpfs=/tmp:rw,exec,nosuid,nodev,mode=1777,size={}",
            limits.disk_bytes
        ),
        format!(
            "--mount={}",
            bind_arg_mode(runtime, &spec.workspace, "/workspace", false)?
        ),
        format!("--entrypoint={}", spec.program),
        String::from("--"),
        image_id.to_owned(),
    ]);
    args.extend(spec.args.iter().cloned());
    Some(args)
}

/// Execute a runner job inside a fresh isolated container with cooperative cancellation.
pub fn run_runner_container(
    config: &SandboxConfig,
    spec: &RunnerContainerSpec,
    cancel: &AtomicBool,
) -> RunnerContainerOutput {
    let unavailable = |msg: &str| RunnerContainerOutput {
        outcome: RunnerContainerOutcome::Unavailable(msg.to_owned()),
        stdout: String::new(),
        stderr: String::new(),
    };
    let Some(engine) = local_engine(config.runtime) else {
        return unavailable("no supported local container runtime");
    };
    let Some(image_id) = engine.image_id(&config.image) else {
        return unavailable("sandbox needs a local Linux image with no declared volumes");
    };
    let name = unique_name();
    let Some(args) =
        build_runner_container_args(engine.kind, config.limits, &name, &image_id, spec)
    else {
        return unavailable("invalid runner container command, limits, or mounts");
    };
    let id = match run_cli(engine.command().args(args), CREATE_TIMEOUT) {
        Ok(id) => id.trim().to_owned(),
        Err(error) => {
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
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        let _ = engine.control(&["rm", "-f", &name]);
        return unavailable("container creation returned no container ID");
    }

    let output = run_attached_container(&engine, &id, spec.timeout, cancel);
    let _ = engine.control(&["rm", "-f", &id]);
    output
}

fn run_attached_container(
    engine: &Engine,
    id: &str,
    timeout: Duration,
    cancel: &AtomicBool,
) -> RunnerContainerOutput {
    let started = Instant::now();
    let mut child = match engine
        .command()
        .args(["start", "-a", id])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => {
            return RunnerContainerOutput {
                outcome: RunnerContainerOutcome::Unavailable(
                    "could not start runner container".into(),
                ),
                stdout: String::new(),
                stderr: String::new(),
            };
        }
    };

    let mut out_pipe = child.stdout.take().expect("stdout piped");
    let mut err_pipe = child.stderr.take().expect("stderr piped");
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.by_ref().take(256 * 1024).read_to_end(&mut buf);
        let _ = std::io::copy(&mut out_pipe, &mut std::io::sink());
        let _ = out_tx.send(String::from_utf8_lossy(&buf).into_owned());
    });
    thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.by_ref().take(256 * 1024).read_to_end(&mut buf);
        let _ = std::io::copy(&mut err_pipe, &mut std::io::sink());
        let _ = err_tx.send(String::from_utf8_lossy(&buf).into_owned());
    });

    let mut aborted: Option<RunnerContainerOutcome> = None;
    loop {
        if cancel.load(Ordering::Relaxed) {
            let _ = engine.control(&["kill", id]);
            let _ = child.kill();
            let _ = child.wait();
            aborted = Some(RunnerContainerOutcome::Canceled);
            break;
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            let _ = engine.control(&["kill", id]);
            let _ = child.kill();
            let _ = child.wait();
            aborted = Some(RunnerContainerOutcome::TimedOut);
            break;
        }
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => thread::park_timeout(remaining.min(Duration::from_millis(20))),
            Err(_) => {
                let _ = engine.control(&["kill", id]);
                let _ = child.kill();
                let _ = child.wait();
                aborted = Some(RunnerContainerOutcome::Unavailable(
                    "failed waiting for runner container".into(),
                ));
                break;
            }
        }
    }

    let stdout = out_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap_or_default();
    let stderr = err_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap_or_default();
    if let Some(outcome) = aborted {
        return RunnerContainerOutput {
            outcome,
            stdout,
            stderr,
        };
    }

    let Some(state) = engine.control(&[
        "inspect",
        "--format",
        "{{.State.ExitCode}} {{.State.OOMKilled}}",
        id,
    ]) else {
        return RunnerContainerOutput {
            outcome: RunnerContainerOutcome::Unavailable(
                "could not inspect finished runner container".into(),
            ),
            stdout,
            stderr,
        };
    };
    let outcome = match state.split_once(' ') {
        Some((_, "true")) => RunnerContainerOutcome::TimedOut,
        Some(("0", "false")) => RunnerContainerOutcome::Passed,
        Some((code, "false")) if code.parse::<u8>().is_ok() => {
            RunnerContainerOutcome::Failed(code.parse().unwrap_or(1))
        }
        _ => RunnerContainerOutcome::Unavailable("unexpected container exit state".into()),
    };
    RunnerContainerOutput {
        outcome,
        stdout,
        stderr,
    }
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
    let result = run_check(config, check, tool, tree, scratch, &mut status);
    (result, status)
}

fn run_check(
    config: &SandboxConfig,
    check: &TrunkCheckCommand,
    tool: &Path,
    tree: &Path,
    scratch: ScratchMode,
    status: &mut Option<u8>,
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

    let result = run_created_container(&engine, id, check, status);
    if engine.control(&["rm", "-f", id]).is_none() {
        *status = None;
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
    let Some(state) = engine.control(&[
        "inspect",
        "--format",
        "{{.State.ExitCode}} {{.State.OOMKilled}}",
        id,
    ]) else {
        return not_evaluated(NotEvaluatedReason::SandboxUnavailable, true);
    };
    match state.split_once(' ') {
        Some((_, "true")) => not_evaluated(NotEvaluatedReason::MemoryLimit, true),
        Some(("0", "false")) => {
            *status = Some(0);
            outcome(check, CheckVerdict::Pass, None, true, None)
        }
        Some((code, "false")) if code.parse::<u8>().is_ok() => {
            *status = code.parse().ok();
            outcome(
                check,
                CheckVerdict::Fail,
                None,
                true,
                Some(format!("sandbox check exited with status {code}")),
            )
        }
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
                return String::from_utf8(bytes).map_err(|_| CliError::Failed);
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
    fn runner_container_args_enforce_untrusted_network_and_zero_secrets() {
        let limits = SandboxLimits {
            memory_bytes: 256 * 1024 * 1024,
            disk_bytes: 64 * 1024 * 1024,
            processes: 32,
        };
        let untrusted = RunnerContainerSpec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "echo ok".into()],
            workspace: PathBuf::from("ws"),
            allow_network: false,
            allow_secrets: false,
            env: vec![("DEPLOY_TOKEN".into(), "value-should-not-appear".into())],
            timeout: Duration::from_secs(30),
        };
        let args = build_runner_container_args(
            SandboxRuntime::Docker,
            limits,
            "runner-job-1",
            "sha256:0000",
            &untrusted,
        )
        .unwrap();
        assert!(args.iter().any(|a| a == "--network=none"));
        assert!(args.iter().any(|a| a == "--cap-drop=ALL"));
        assert!(
            args.iter()
                .any(|a| a == "--security-opt=no-new-privileges:true")
        );
        assert!(args.iter().all(|a| !a.contains("DEPLOY_TOKEN")));

        let trusted = RunnerContainerSpec {
            allow_network: true,
            allow_secrets: true,
            ..untrusted
        };
        let trusted_args = build_runner_container_args(
            SandboxRuntime::Docker,
            limits,
            "runner-job-2",
            "sha256:0000",
            &trusted,
        )
        .unwrap();
        assert!(trusted_args.iter().all(|a| a != "--network=none"));
        assert!(
            trusted_args
                .iter()
                .any(|a| a == "--env=DEPLOY_TOKEN=value-should-not-appear")
        );
    }
}
