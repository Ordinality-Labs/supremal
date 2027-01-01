//! Local container execution for checks that may run candidate code.

use std::env;
use std::fmt;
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

/// Typed error explaining why a local sandbox runtime or image could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxImageError {
    Disabled,
    UnsupportedPlatform(SandboxRuntime),
    NoRuntimeFound,
    RuntimeBinaryNotFound(SandboxRuntime),
    ConfigSetupFailed {
        runtime: SandboxRuntime,
        detail: String,
    },
    RuntimeUnavailable {
        runtime: SandboxRuntime,
        detail: String,
    },
    UnsupportedRuntimeLimits {
        runtime: SandboxRuntime,
        detail: String,
    },
    ImageNotFound {
        runtime: SandboxRuntime,
        image: String,
        detail: String,
    },
    ImageHasVolumes {
        image: String,
    },
    NonLinuxImage {
        image: String,
        os: String,
    },
    InvalidImageId {
        image: String,
    },
}

fn runtime_name(runtime: SandboxRuntime) -> &'static str {
    match runtime {
        SandboxRuntime::Auto => "auto",
        SandboxRuntime::Docker => "docker",
        SandboxRuntime::Podman => "podman",
        SandboxRuntime::Disabled => "disabled",
    }
}

impl SandboxImageError {
    fn specificity(&self) -> u8 {
        match self {
            Self::Disabled => 0,
            Self::UnsupportedPlatform(_) => 1,
            Self::NoRuntimeFound => 2,
            Self::RuntimeBinaryNotFound(_) => 3,
            Self::ConfigSetupFailed { .. } => 4,
            Self::RuntimeUnavailable { .. } => 5,
            Self::UnsupportedRuntimeLimits { .. } => 6,
            Self::ImageNotFound { .. }
            | Self::ImageHasVolumes { .. }
            | Self::NonLinuxImage { .. }
            | Self::InvalidImageId { .. } => 7,
        }
    }
}

impl fmt::Display for SandboxImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => write!(f, "sandbox runtime is disabled"),
            Self::UnsupportedPlatform(SandboxRuntime::Auto) => {
                write!(
                    f,
                    "no supported local Linux container runtime is available on this platform"
                )
            }
            Self::UnsupportedPlatform(runtime) => write!(
                f,
                "local sandbox runtime '{}' is not supported on this platform",
                runtime_name(*runtime)
            ),
            Self::NoRuntimeFound => write!(
                f,
                "no supported local container runtime (docker or podman) found on PATH"
            ),
            Self::RuntimeBinaryNotFound(runtime) => write!(
                f,
                "container runtime binary '{}' not found on PATH",
                runtime_name(*runtime)
            ),
            Self::ConfigSetupFailed { runtime, detail } => write!(
                f,
                "failed to prepare '{}' config directory: {detail}",
                runtime_name(*runtime)
            ),
            Self::RuntimeUnavailable { runtime, detail } => write!(
                f,
                "{} daemon or runtime is unavailable: {detail}",
                runtime_name(*runtime)
            ),
            Self::UnsupportedRuntimeLimits { runtime, detail } => write!(
                f,
                "{} runtime does not support required Linux cgroup memory and PID limits: {detail}",
                runtime_name(*runtime)
            ),
            Self::ImageNotFound {
                runtime,
                image,
                detail,
            } => write!(
                f,
                "local image '{image}' is not available in {}: {detail}",
                runtime_name(*runtime)
            ),
            Self::ImageHasVolumes { image } => write!(
                f,
                "local image '{image}' declares volumes, which are disallowed by the sandbox"
            ),
            Self::NonLinuxImage { image, os } => write!(
                f,
                "local image '{image}' targets '{os}', but the sandbox requires a linux image"
            ),
            Self::InvalidImageId { image } => write!(
                f,
                "local image '{image}' returned an invalid image ID from inspect"
            ),
        }
    }
}

impl std::error::Error for SandboxImageError {}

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
    fn new(kind: SandboxRuntime) -> Result<Self, SandboxImageError> {
        let name = match kind {
            SandboxRuntime::Docker if cfg!(windows) => "docker.exe",
            SandboxRuntime::Docker if cfg!(target_os = "linux") => "docker",
            SandboxRuntime::Podman if cfg!(target_os = "linux") => "podman",
            SandboxRuntime::Disabled => return Err(SandboxImageError::Disabled),
            _ => return Err(SandboxImageError::UnsupportedPlatform(kind)),
        };
        let path_var = env::var_os("PATH").ok_or(SandboxImageError::RuntimeBinaryNotFound(kind))?;
        let executable = env::split_paths(&path_var)
            .filter(|path| path.is_absolute())
            .map(|path| path.join(name))
            .find(|path| path.is_file())
            .ok_or(SandboxImageError::RuntimeBinaryNotFound(kind))?;
        let docker_config = if kind == SandboxRuntime::Docker {
            let path = env::temp_dir().join(unique_name());
            fs::create_dir(&path).map_err(|err| SandboxImageError::ConfigSetupFailed {
                runtime: kind,
                detail: err.to_string(),
            })?;
            Some(path)
        } else {
            None
        };
        Ok(Self {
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

    fn control_result(&self, args: &[&str]) -> Result<String, CliError> {
        run_cli(self.command().args(args), CONTROL_TIMEOUT).map(|output| output.trim().to_owned())
    }

    fn control(&self, args: &[&str]) -> Option<String> {
        self.control_result(args).ok()
    }

    fn available(&self) -> Result<(), SandboxImageError> {
        match self.kind {
            SandboxRuntime::Docker => {
                let info = self
                    .control_result(&[
                        "info",
                        "--format",
                        "{{.OSType}} {{.MemoryLimit}} {{.SwapLimit}} {{.PidsLimit}}",
                    ])
                    .map_err(|err| SandboxImageError::RuntimeUnavailable {
                        runtime: self.kind,
                        detail: err.describe(),
                    })?;
                parse_docker_info(&info)
            }
            SandboxRuntime::Podman => {
                let info = self
                    .control_result(&[
                        "info",
                        "--format",
                        "{{.Host.CgroupVersion}} {{range .Host.CgroupControllers}}{{.}} {{end}}",
                    ])
                    .map_err(|err| SandboxImageError::RuntimeUnavailable {
                        runtime: self.kind,
                        detail: err.describe(),
                    })?;
                parse_podman_info(&info)
            }
            SandboxRuntime::Disabled => Err(SandboxImageError::Disabled),
            other => Err(SandboxImageError::UnsupportedPlatform(other)),
        }
    }

    fn image_id(&self, image: &str) -> Result<String, SandboxImageError> {
        let format = if self.kind == SandboxRuntime::Docker {
            "{{if index .Config \"Volumes\"}}volumes{{else}}empty{{end}} {{.Os}} {{.Id}}"
        } else {
            "{{if .Config.Volumes}}volumes{{else}}empty{{end}} {{.Os}} {{.Id}}"
        };
        let info = self
            .control_result(&["image", "inspect", "--format", format, "--", image])
            .map_err(|err| SandboxImageError::ImageNotFound {
                runtime: self.kind,
                image: image.to_owned(),
                detail: err.describe(),
            })?;
        parse_image_inspect(image, &info)
    }
}

fn parse_docker_info(info: &str) -> Result<(), SandboxImageError> {
    if info == "linux true true true" {
        return Ok(());
    }
    Err(SandboxImageError::UnsupportedRuntimeLimits {
        runtime: SandboxRuntime::Docker,
        detail: format!("expected 'linux true true true', got '{info}'"),
    })
}

fn parse_podman_info(info: &str) -> Result<(), SandboxImageError> {
    let mut fields = info.split_whitespace();
    let version = fields.next();
    let controllers: Vec<_> = fields.collect();
    if version == Some("v2") && controllers.contains(&"memory") && controllers.contains(&"pids") {
        return Ok(());
    }
    Err(SandboxImageError::UnsupportedRuntimeLimits {
        runtime: SandboxRuntime::Podman,
        detail: format!("expected cgroup v2 with memory and pids controllers, got '{info}'"),
    })
}

fn parse_image_inspect(image: &str, info: &str) -> Result<String, SandboxImageError> {
    let mut fields = info.split_whitespace();
    let Some(volumes) = fields.next() else {
        return Err(SandboxImageError::InvalidImageId {
            image: image.to_owned(),
        });
    };
    let Some(os) = fields.next() else {
        return Err(SandboxImageError::InvalidImageId {
            image: image.to_owned(),
        });
    };
    let Some(id) = fields.next() else {
        return Err(SandboxImageError::InvalidImageId {
            image: image.to_owned(),
        });
    };
    if os != "linux" {
        return Err(SandboxImageError::NonLinuxImage {
            image: image.to_owned(),
            os: os.to_owned(),
        });
    }
    if volumes != "empty" {
        return Err(SandboxImageError::ImageHasVolumes {
            image: image.to_owned(),
        });
    }
    let hex = id.strip_prefix("sha256:").unwrap_or(id);
    if hex.len() == 64
        && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
        && fields.next().is_none()
    {
        Ok(id.to_owned())
    } else {
        Err(SandboxImageError::InvalidImageId {
            image: image.to_owned(),
        })
    }
}

fn select_auto_error(errors: Vec<SandboxImageError>) -> SandboxImageError {
    if errors.is_empty() {
        return SandboxImageError::NoRuntimeFound;
    }
    if errors
        .iter()
        .all(|err| matches!(err, SandboxImageError::RuntimeBinaryNotFound(_)))
    {
        return SandboxImageError::NoRuntimeFound;
    }
    if errors
        .iter()
        .all(|err| matches!(err, SandboxImageError::UnsupportedPlatform(_)))
    {
        return SandboxImageError::UnsupportedPlatform(SandboxRuntime::Auto);
    }
    errors
        .into_iter()
        .max_by_key(SandboxImageError::specificity)
        .unwrap_or(SandboxImageError::NoRuntimeFound)
}

fn local_engine(runtime: SandboxRuntime) -> Result<Engine, SandboxImageError> {
    match runtime {
        SandboxRuntime::Disabled => Err(SandboxImageError::Disabled),
        SandboxRuntime::Auto => {
            let mut errors = Vec::new();
            for kind in [SandboxRuntime::Docker, SandboxRuntime::Podman] {
                match Engine::new(kind).and_then(|engine| engine.available().map(|()| engine)) {
                    Ok(engine) => return Ok(engine),
                    Err(err) => errors.push(err),
                }
            }
            Err(select_auto_error(errors))
        }
        kind => {
            let engine = Engine::new(kind)?;
            engine.available()?;
            Ok(engine)
        }
    }
}

/// Detect a local Linux container runtime able to apply memory and PID limits.
pub fn probe_sandbox_runtime(runtime: SandboxRuntime) -> Option<SandboxRuntime> {
    local_engine(runtime).ok().map(|engine| engine.kind)
}

/// Resolve one local image to immutable content before a multi-step operation.
/// This never pulls an image or uses remote container endpoints.
pub fn resolve_local_sandbox_image(
    runtime: SandboxRuntime,
    image: &str,
) -> Result<(SandboxRuntime, String), SandboxImageError> {
    let engine = local_engine(runtime)?;
    let image_id = engine.image_id(image)?;
    Ok((engine.kind, image_id))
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
    let engine = match local_engine(config.runtime) {
        Ok(engine) => engine,
        Err(error) => return unavailable(&error.to_string()),
    };
    let image_id = match engine.image_id(&config.image) {
        Ok(image_id) => image_id,
        Err(error) => return unavailable(&error.to_string()),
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

impl CliError {
    fn describe(&self) -> String {
        match self {
            Self::Timeout => String::from("command timed out"),
            Self::Exit(status) => format!("command exited with {status}"),
            Self::Failed => String::from("failed to invoke command"),
        }
    }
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
    fn sandbox_image_errors_distinguish_runtime_and_image_failure_modes() {
        assert_eq!(
            resolve_local_sandbox_image(SandboxRuntime::Disabled, "img:latest"),
            Err(SandboxImageError::Disabled)
        );
        assert!(SandboxImageError::Disabled.to_string().contains("disabled"));

        assert_eq!(parse_docker_info("linux true true true"), Ok(()));
        let docker_err = parse_docker_info("linux true false true").unwrap_err();
        assert!(matches!(
            docker_err,
            SandboxImageError::UnsupportedRuntimeLimits {
                runtime: SandboxRuntime::Docker,
                ..
            }
        ));
        assert!(docker_err.to_string().contains("cgroup"));

        assert_eq!(parse_podman_info("v2 cpu memory pids"), Ok(()));
        let podman_err = parse_podman_info("v1 memory pids").unwrap_err();
        assert!(matches!(
            podman_err,
            SandboxImageError::UnsupportedRuntimeLimits {
                runtime: SandboxRuntime::Podman,
                ..
            }
        ));
        assert!(parse_podman_info("v2 memory").is_err());

        let valid_id = format!("sha256:{}", "a".repeat(64));
        assert_eq!(
            parse_image_inspect("img:latest", &format!("empty linux {valid_id}")),
            Ok(valid_id.clone())
        );
        let volumes_err =
            parse_image_inspect("img:latest", &format!("volumes linux {valid_id}")).unwrap_err();
        assert_eq!(
            volumes_err,
            SandboxImageError::ImageHasVolumes {
                image: String::from("img:latest"),
            }
        );
        assert!(volumes_err.to_string().contains("volumes"));

        let os_err =
            parse_image_inspect("img:latest", &format!("empty windows {valid_id}")).unwrap_err();
        assert_eq!(
            os_err,
            SandboxImageError::NonLinuxImage {
                image: String::from("img:latest"),
                os: String::from("windows"),
            }
        );
        assert!(os_err.to_string().contains("windows"));

        let invalid_id_err =
            parse_image_inspect("img:latest", "empty linux not-a-sha").unwrap_err();
        assert_eq!(
            invalid_id_err,
            SandboxImageError::InvalidImageId {
                image: String::from("img:latest"),
            }
        );
    }

    #[test]
    fn auto_runtime_selects_most_specific_error() {
        assert_eq!(
            select_auto_error(vec![
                SandboxImageError::RuntimeBinaryNotFound(SandboxRuntime::Docker),
                SandboxImageError::RuntimeBinaryNotFound(SandboxRuntime::Podman),
            ]),
            SandboxImageError::NoRuntimeFound
        );
        assert_eq!(
            select_auto_error(vec![
                SandboxImageError::UnsupportedPlatform(SandboxRuntime::Docker),
                SandboxImageError::UnsupportedPlatform(SandboxRuntime::Podman),
            ]),
            SandboxImageError::UnsupportedPlatform(SandboxRuntime::Auto)
        );
        let daemon_err = SandboxImageError::RuntimeUnavailable {
            runtime: SandboxRuntime::Docker,
            detail: String::from("command exited with exit status: 1"),
        };
        assert_eq!(
            select_auto_error(vec![
                daemon_err.clone(),
                SandboxImageError::RuntimeBinaryNotFound(SandboxRuntime::Podman),
            ]),
            daemon_err
        );
        let limits_err = SandboxImageError::UnsupportedRuntimeLimits {
            runtime: SandboxRuntime::Podman,
            detail: String::from("expected cgroup v2"),
        };
        assert_eq!(
            select_auto_error(vec![daemon_err, limits_err.clone()]),
            limits_err
        );
    }
}
