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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgMode {
    /// Replace `{tree}` with `/tree` and `{tool}` with `/tool`.
    SubstitutePlaceholders,
    /// Pass program and arguments verbatim without placeholder substitution.
    Verbatim,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    Disabled,
    UnsupportedHost,
    RemoteEndpointRejected(String),
    BinaryMissing,
    SocketUnreachable,
    LimitsUnavailable,
    ImageUnavailable(String),
}

impl SandboxError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Disabled => "sandbox_disabled",
            Self::UnsupportedHost => "unsupported_host",
            Self::RemoteEndpointRejected(_) => "remote_endpoint_rejected",
            Self::BinaryMissing => "runtime_binary_missing",
            Self::SocketUnreachable => "socket_unreachable",
            Self::LimitsUnavailable => "resource_limits_unavailable",
            Self::ImageUnavailable(_) => "image_unavailable",
        }
    }

    pub fn message(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => write!(f, "sandbox runtime is disabled"),
            Self::UnsupportedHost => {
                write!(f, "sandbox container runtime is not supported on this host")
            }
            Self::RemoteEndpointRejected(detail) => write!(f, "{detail}"),
            Self::BinaryMissing => write!(f, "container runtime binary not found on PATH"),
            Self::SocketUnreachable => {
                write!(f, "local container runtime socket is unreachable")
            }
            Self::LimitsUnavailable => write!(
                f,
                "container runtime lacks required Linux memory, swap, or PID limit controllers"
            ),
            Self::ImageUnavailable(detail) => write!(f, "{detail}"),
        }
    }
}

impl std::error::Error for SandboxError {}

#[derive(Debug, Clone)]
pub struct SandboxCapture {
    pub outcome: CandidateCheckOutcome,
    pub exit_code: Option<u8>,
    pub stdout: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxConfig {
    pub runtime: SandboxRuntime,
    /// Operator-trusted, locally available Linux image with no declared volumes.
    pub image: String,
    pub limits: SandboxLimits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetOs {
    Linux,
    MacOs,
    Windows,
    Other,
}

impl TargetOs {
    fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(windows) {
            Self::Windows
        } else {
            Self::Other
        }
    }
}

fn binary_name_for_os(kind: SandboxRuntime, os: TargetOs) -> Option<&'static str> {
    match (kind, os) {
        (SandboxRuntime::Docker, TargetOs::Windows) => Some("docker.exe"),
        (SandboxRuntime::Docker, TargetOs::Linux | TargetOs::MacOs) => Some("docker"),
        (SandboxRuntime::Podman, TargetOs::Linux) => Some("podman"),
        _ => None,
    }
}

fn validate_local_docker_host(raw: &str, os: TargetOs) -> Result<String, SandboxError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(['\0', '\r', '\n']) {
        return Err(SandboxError::RemoteEndpointRejected(String::from(
            "invalid DOCKER_HOST value; only local container sockets are allowed",
        )));
    }
    match os {
        TargetOs::Linux | TargetOs::MacOs => {
            if let Some(path) = trimmed.strip_prefix("unix://") {
                if path.starts_with('/') && path.len() > 1 {
                    return Ok(trimmed.to_owned());
                }
                return Err(SandboxError::RemoteEndpointRejected(String::from(
                    "DOCKER_HOST unix:// endpoint must be an absolute local socket path",
                )));
            }
            Err(SandboxError::RemoteEndpointRejected(String::from(
                "non-local DOCKER_HOST endpoint rejected; only local unix:// sockets are allowed",
            )))
        }
        TargetOs::Windows => {
            if let Some(pipe) = trimmed.strip_prefix("npipe:////./pipe/")
                && !pipe.is_empty()
                && !pipe.contains(['/', '\\'])
            {
                return Ok(trimmed.to_owned());
            }
            Err(SandboxError::RemoteEndpointRejected(String::from(
                "non-local DOCKER_HOST endpoint rejected; only local npipe:////./pipe/ endpoints are allowed on Windows",
            )))
        }
        TargetOs::Other => Err(SandboxError::UnsupportedHost),
    }
}

fn join_unix_path(base: &Path, rel: &str) -> Option<String> {
    let base = base.to_str()?;
    if !base.starts_with('/') || base.contains(['\0', '\r', '\n']) {
        return None;
    }
    let trimmed = base.trim_end_matches('/');
    let rel = rel.trim_start_matches('/');
    Some(format!("{trimmed}/{rel}"))
}

fn docker_candidate_endpoints(
    os: TargetOs,
    docker_host: Option<&str>,
    home: Option<&Path>,
    xdg_runtime_dir: Option<&Path>,
) -> Result<Vec<String>, SandboxError> {
    if let Some(host) = docker_host
        && !host.trim().is_empty()
    {
        return Ok(vec![validate_local_docker_host(host, os)?]);
    }
    let mut endpoints = Vec::new();
    let mut push_unix = |text: String| {
        if text.starts_with('/') && !text.contains(['\0', '\r', '\n']) {
            let endpoint = format!("unix://{text}");
            if !endpoints.contains(&endpoint) {
                endpoints.push(endpoint);
            }
        }
    };
    match os {
        TargetOs::Linux => {
            push_unix(String::from("/var/run/docker.sock"));
            if let Some(dir) = xdg_runtime_dir
                && let Some(joined) = join_unix_path(dir, "docker.sock")
            {
                push_unix(joined);
            }
            if let Some(home) = home {
                for rel in [
                    ".docker/desktop/docker.sock",
                    ".colima/default/docker.sock",
                    ".config/colima/default/docker.sock",
                ] {
                    if let Some(joined) = join_unix_path(home, rel) {
                        push_unix(joined);
                    }
                }
            }
        }
        TargetOs::MacOs => {
            if let Some(home) = home
                && let Some(joined) = join_unix_path(home, ".docker/run/docker.sock")
            {
                push_unix(joined);
            }
            push_unix(String::from("/var/run/docker.sock"));
            if let Some(home) = home {
                for rel in [
                    ".colima/default/docker.sock",
                    ".config/colima/default/docker.sock",
                ] {
                    if let Some(joined) = join_unix_path(home, rel) {
                        push_unix(joined);
                    }
                }
            }
        }
        TargetOs::Windows => {
            endpoints.push(String::from("npipe:////./pipe/docker_engine"));
        }
        TargetOs::Other => return Err(SandboxError::UnsupportedHost),
    }
    Ok(endpoints)
}

fn endpoint_path_exists(endpoint: &str) -> bool {
    match endpoint.strip_prefix("unix://") {
        Some(path) => Path::new(path).exists(),
        None => true,
    }
}

struct Engine {
    kind: SandboxRuntime,
    executable: PathBuf,
    docker_config: Option<PathBuf>,
    docker_endpoint: Option<String>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Some(path) = &self.docker_config {
            let _ = fs::remove_dir(path);
        }
    }
}

impl Engine {
    fn new(kind: SandboxRuntime, docker_endpoint: Option<String>) -> Result<Self, SandboxError> {
        let Some(name) = binary_name_for_os(kind, TargetOs::current()) else {
            return Err(SandboxError::UnsupportedHost);
        };
        let executable = env::var_os("PATH")
            .and_then(|path_var| {
                env::split_paths(&path_var)
                    .filter(|path| path.is_absolute())
                    .map(|path| path.join(name))
                    .find(|path| path.is_file())
            })
            .ok_or(SandboxError::BinaryMissing)?;
        let docker_config = if kind == SandboxRuntime::Docker {
            let path = env::temp_dir().join(unique_name());
            fs::create_dir(&path).map_err(|_| SandboxError::SocketUnreachable)?;
            Some(path)
        } else {
            None
        };
        Ok(Self {
            kind,
            executable,
            docker_config,
            docker_endpoint,
        })
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.executable);
        cmd.env_clear();
        if let Some(config) = &self.docker_config {
            if cfg!(windows)
                && let Some(value) = env::var_os("SYSTEMROOT")
            {
                cmd.env("SYSTEMROOT", value);
            }
            let endpoint = self.docker_endpoint.as_deref().unwrap_or(if cfg!(windows) {
                "npipe:////./pipe/docker_engine"
            } else {
                "unix:///var/run/docker.sock"
            });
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

    fn check_available(&self) -> Result<(), SandboxError> {
        match self.kind {
            SandboxRuntime::Docker => {
                let info = self
                    .control(&[
                        "info",
                        "--format",
                        "{{.OSType}} {{.MemoryLimit}} {{.SwapLimit}} {{.PidsLimit}}",
                    ])
                    .ok_or(SandboxError::SocketUnreachable)?;
                if info == "linux true true true" {
                    Ok(())
                } else {
                    Err(SandboxError::LimitsUnavailable)
                }
            }
            SandboxRuntime::Podman => {
                let info = self
                    .control(&[
                        "info",
                        "--format",
                        "{{.Host.CgroupVersion}} {{range .Host.CgroupControllers}}{{.}} {{end}}",
                    ])
                    .ok_or(SandboxError::SocketUnreachable)?;
                let mut fields = info.split_whitespace();
                let supported = fields.next() == Some("v2") && {
                    let controllers: Vec<_> = fields.collect();
                    controllers.contains(&"memory") && controllers.contains(&"pids")
                };
                if supported {
                    Ok(())
                } else {
                    Err(SandboxError::LimitsUnavailable)
                }
            }
            SandboxRuntime::Disabled => Err(SandboxError::Disabled),
            SandboxRuntime::Auto => Err(SandboxError::UnsupportedHost),
        }
    }

    fn image_id(&self, image: &str) -> Result<String, SandboxError> {
        let format = if self.kind == SandboxRuntime::Docker {
            "{{if index .Config \"Volumes\"}}volumes{{else}}empty{{end}} {{.Os}} {{.Id}}"
        } else {
            "{{if .Config.Volumes}}volumes{{else}}empty{{end}} {{.Os}} {{.Id}}"
        };
        let Some(info) = self.control(&["image", "inspect", "--format", format, "--", image])
        else {
            return Err(SandboxError::ImageUnavailable(String::from(
                "local image not found (Supremal never pulls images)",
            )));
        };
        let mut fields = info.split_whitespace();
        match fields.next() {
            Some("empty") => {}
            Some("volumes") => {
                return Err(SandboxError::ImageUnavailable(String::from(
                    "local image declares volumes, which are disallowed in sandbox",
                )));
            }
            _ => {
                return Err(SandboxError::ImageUnavailable(String::from(
                    "local image inspection returned an unexpected volume state",
                )));
            }
        }
        if fields.next() != Some("linux") {
            return Err(SandboxError::ImageUnavailable(String::from(
                "local image is not a Linux image",
            )));
        }
        let Some(id) = fields.next() else {
            return Err(SandboxError::ImageUnavailable(String::from(
                "local image inspection returned no image ID",
            )));
        };
        let hex = id.strip_prefix("sha256:").unwrap_or(id);
        if hex.len() == 64
            && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
            && fields.next().is_none()
        {
            Ok(id.to_owned())
        } else {
            Err(SandboxError::ImageUnavailable(String::from(
                "local image inspection returned an invalid image ID",
            )))
        }
    }
}

fn try_docker_engine() -> Result<Engine, SandboxError> {
    let os = TargetOs::current();
    if binary_name_for_os(SandboxRuntime::Docker, os).is_none() {
        return Err(SandboxError::UnsupportedHost);
    }
    let docker_host = env::var("DOCKER_HOST").ok();
    let explicit_host = docker_host
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty());
    let home = env::var_os("HOME").map(PathBuf::from);
    let xdg = env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let endpoints =
        docker_candidate_endpoints(os, docker_host.as_deref(), home.as_deref(), xdg.as_deref())?;
    let mut last_err = SandboxError::SocketUnreachable;
    for endpoint in endpoints {
        if !explicit_host && !endpoint_path_exists(&endpoint) {
            continue;
        }
        let engine = Engine::new(SandboxRuntime::Docker, Some(endpoint))?;
        match engine.check_available() {
            Ok(()) => return Ok(engine),
            Err(err) => {
                // Prefer LimitsUnavailable over SocketUnreachable when probing multiple sockets.
                if matches!(err, SandboxError::LimitsUnavailable)
                    || !matches!(last_err, SandboxError::LimitsUnavailable)
                {
                    last_err = err;
                }
            }
        }
    }
    // Verify binary presence even when no fallback socket path exists on disk.
    let _ = Engine::new(SandboxRuntime::Docker, None)?;
    Err(last_err)
}

fn try_podman_engine() -> Result<Engine, SandboxError> {
    let engine = Engine::new(SandboxRuntime::Podman, None)?;
    engine.check_available()?;
    Ok(engine)
}

fn local_engine(runtime: SandboxRuntime) -> Result<Engine, SandboxError> {
    match runtime {
        SandboxRuntime::Disabled => Err(SandboxError::Disabled),
        SandboxRuntime::Docker => try_docker_engine(),
        SandboxRuntime::Podman => try_podman_engine(),
        SandboxRuntime::Auto => match try_docker_engine() {
            Ok(engine) => Ok(engine),
            Err(err @ SandboxError::RemoteEndpointRejected(_)) => Err(err),
            Err(docker_err) => match try_podman_engine() {
                Ok(engine) => Ok(engine),
                Err(SandboxError::UnsupportedHost | SandboxError::BinaryMissing) => Err(docker_err),
                Err(podman_err) => {
                    if matches!(docker_err, SandboxError::LimitsUnavailable) {
                        Err(docker_err)
                    } else {
                        Err(podman_err)
                    }
                }
            },
        },
    }
}

/// Detect a local Linux container runtime able to apply memory and PID limits.
pub fn probe_sandbox_runtime(runtime: SandboxRuntime) -> Option<SandboxRuntime> {
    probe_sandbox_runtime_detailed(runtime).ok()
}

/// Detect a local Linux container runtime with structured unavailability diagnostics.
pub fn probe_sandbox_runtime_detailed(
    runtime: SandboxRuntime,
) -> Result<SandboxRuntime, SandboxError> {
    local_engine(runtime).map(|engine| engine.kind)
}

/// Resolve one local image to immutable content before a multi-step operation.
/// This never pulls an image or uses remote container endpoints.
pub fn resolve_local_sandbox_image(
    runtime: SandboxRuntime,
    image: &str,
) -> Option<(SandboxRuntime, String)> {
    resolve_local_sandbox_image_detailed(runtime, image).ok()
}

/// Resolve one local image with structured unavailability diagnostics.
/// This never pulls an image or uses remote container endpoints.
pub fn resolve_local_sandbox_image_detailed(
    runtime: SandboxRuntime,
    image: &str,
) -> Result<(SandboxRuntime, String), SandboxError> {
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
    (limits, scratch, arg_mode): (SandboxLimits, ScratchMode, ArgMode),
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
    let transform = |s: &str| match arg_mode {
        ArgMode::SubstitutePlaceholders => s.replace("{tool}", "/tool").replace("{tree}", "/tree"),
        ArgMode::Verbatim => s.to_owned(),
    };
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
        format!("--entrypoint={}", transform(&check.program)),
        String::from("--"),
        image_id.to_owned(),
    ]);
    args.extend(check.args.iter().map(|arg| transform(arg)));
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
    run_check_in_sandbox_captured(
        config,
        check,
        tool,
        tree,
        ScratchMode::DataOnly,
        ArgMode::SubstitutePlaceholders,
        0,
    )
    .outcome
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
    let capture = run_check_in_sandbox_captured(
        config,
        check,
        tool,
        tree,
        scratch,
        ArgMode::SubstitutePlaceholders,
        0,
    );
    (capture.outcome, capture.exit_code)
}

/// Run a check inside a fresh container with explicit argument substitution mode
/// and optional bounded stdout capture (0 disables stdout attachment).
pub fn run_check_in_sandbox_captured(
    config: &SandboxConfig,
    check: &TrunkCheckCommand,
    tool: &Path,
    tree: &Path,
    scratch: ScratchMode,
    arg_mode: ArgMode,
    max_stdout_bytes: usize,
) -> SandboxCapture {
    let mut status = None;
    let mut stdout = None;
    let outcome = run_check(
        config,
        check,
        tool,
        tree,
        (scratch, arg_mode, max_stdout_bytes),
        &mut status,
        &mut stdout,
    );
    SandboxCapture {
        outcome,
        exit_code: status,
        stdout,
    }
}

fn run_check(
    config: &SandboxConfig,
    check: &TrunkCheckCommand,
    tool: &Path,
    tree: &Path,
    (scratch, arg_mode, max_stdout_bytes): (ScratchMode, ArgMode, usize),
    status: &mut Option<u8>,
    captured_stdout: &mut Option<String>,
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
        Err(err) => return unavailable(&err.message()),
    };
    let image_id = match engine.image_id(&config.image) {
        Ok(id) => id,
        Err(err) => return unavailable(&err.message()),
    };
    let name = unique_name();
    let Some(args) = build_container_args(
        engine.kind,
        (config.limits, scratch, arg_mode),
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

    let result = run_created_container(
        &engine,
        id,
        check,
        max_stdout_bytes,
        status,
        captured_stdout,
    );
    if engine.control(&["rm", "-f", id]).is_none() {
        *status = None;
        *captured_stdout = None;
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
    max_stdout_bytes: usize,
    status: &mut Option<u8>,
    captured_stdout: &mut Option<String>,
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
    let maybe_stdout = if max_stdout_bytes > 0 {
        match run_cli_bounded(
            engine.command().args(["start", "--attach", id]),
            check.timeout,
            max_stdout_bytes,
            true,
        ) {
            Err(CliError::Timeout) => return not_evaluated(NotEvaluatedReason::TimedOut, true),
            Err(CliError::Failed | CliError::Exit(_)) => {
                return not_evaluated(NotEvaluatedReason::SandboxUnavailable, false);
            }
            Ok(out) => Some(out),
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
        None
    };
    let Some(state) = engine.control(&[
        "inspect",
        "--format",
        "{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}",
        id,
    ]) else {
        return not_evaluated(NotEvaluatedReason::SandboxUnavailable, true);
    };
    let mut parts = state.split_whitespace();
    let Some(container_status) = parts.next() else {
        return not_evaluated(NotEvaluatedReason::SandboxUnavailable, true);
    };
    let Some(code) = parts.next() else {
        return not_evaluated(NotEvaluatedReason::SandboxUnavailable, true);
    };
    let Some(oom) = parts.next() else {
        return not_evaluated(NotEvaluatedReason::SandboxUnavailable, true);
    };
    if container_status == "created" {
        return not_evaluated(NotEvaluatedReason::SandboxUnavailable, false);
    }
    match (code, oom) {
        (_, "true") => not_evaluated(NotEvaluatedReason::MemoryLimit, true),
        ("0", "false") => {
            *status = Some(0);
            *captured_stdout = maybe_stdout;
            outcome(check, CheckVerdict::Pass, None, true, None)
        }
        (code, "false") if code.parse::<u8>().is_ok() => {
            *status = code.parse().ok();
            *captured_stdout = maybe_stdout;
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
    run_cli_bounded(cmd, timeout, 4096, false)
}

fn run_cli_bounded(
    cmd: &mut Command,
    timeout: Duration,
    max_bytes: usize,
    allow_nonzero: bool,
) -> Result<String, CliError> {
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
        let read = pipe.by_ref().take(max_bytes as u64).read_to_end(&mut bytes);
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
            Ok(Some(status)) if status.success() || allow_nonzero => {
                let bytes = rx
                    .recv_timeout(remaining)
                    .map_err(|err| match err {
                        mpsc::RecvTimeoutError::Timeout => CliError::Timeout,
                        mpsc::RecvTimeoutError::Disconnected => CliError::Failed,
                    })?
                    .map_err(|_| CliError::Failed)?;
                return if allow_nonzero {
                    Ok(String::from_utf8_lossy(&bytes).into_owned())
                } else {
                    String::from_utf8(bytes).map_err(|_| CliError::Failed)
                };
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
            (
                limits,
                ScratchMode::DataOnly,
                ArgMode::SubstitutePlaceholders,
            ),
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
            (
                limits,
                ScratchMode::ExecutableBuilds,
                ArgMode::SubstitutePlaceholders,
            ),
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
                    ScratchMode::DataOnly,
                    ArgMode::SubstitutePlaceholders,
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
    fn verbatim_arg_mode_preserves_tree_and_tool_literals() {
        let cmd = TrunkCheckCommand {
            spec: CandidateCheckSpec {
                name: String::from("reproduce"),
                class: CheckClass::WholeTree,
                fast: false,
                requires_sandbox: true,
            },
            program: String::from("/bin/sh"),
            args: vec![
                String::from("-c"),
                String::from("echo {tree} {tool}"),
                String::from("supremal"),
                String::from("--arg={tree}/foo"),
                String::from("{tool}"),
            ],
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
            (limits, ScratchMode::ExecutableBuilds, ArgMode::Verbatim),
            "test-name",
            "test-image",
            &cmd,
            Path::new("tool"),
            Path::new("tree"),
        )
        .unwrap();
        assert!(args.ends_with(&[
            String::from("--entrypoint=/bin/sh"),
            String::from("--"),
            String::from("test-image"),
            String::from("-c"),
            String::from("echo {tree} {tool}"),
            String::from("supremal"),
            String::from("--arg={tree}/foo"),
            String::from("{tool}"),
        ]));
    }

    #[test]
    fn engine_selection_and_local_socket_resolution_support_linux_macos_and_windows() {
        assert_eq!(
            binary_name_for_os(SandboxRuntime::Docker, TargetOs::MacOs),
            Some("docker")
        );
        assert_eq!(
            binary_name_for_os(SandboxRuntime::Podman, TargetOs::MacOs),
            None
        );
        assert_eq!(
            binary_name_for_os(SandboxRuntime::Docker, TargetOs::Linux),
            Some("docker")
        );
        assert_eq!(
            binary_name_for_os(SandboxRuntime::Podman, TargetOs::Linux),
            Some("podman")
        );
        assert_eq!(
            binary_name_for_os(SandboxRuntime::Docker, TargetOs::Windows),
            Some("docker.exe")
        );

        let home = Path::new("/Users/dev");
        let mac_endpoints =
            docker_candidate_endpoints(TargetOs::MacOs, None, Some(home), None).unwrap();
        assert_eq!(
            mac_endpoints,
            vec![
                "unix:///Users/dev/.docker/run/docker.sock",
                "unix:///var/run/docker.sock",
                "unix:///Users/dev/.colima/default/docker.sock",
                "unix:///Users/dev/.config/colima/default/docker.sock",
            ]
        );

        let linux_home = Path::new("/home/dev");
        let xdg = Path::new("/run/user/1000");
        let linux_endpoints =
            docker_candidate_endpoints(TargetOs::Linux, None, Some(linux_home), Some(xdg)).unwrap();
        assert_eq!(
            linux_endpoints,
            vec![
                "unix:///var/run/docker.sock",
                "unix:///run/user/1000/docker.sock",
                "unix:///home/dev/.docker/desktop/docker.sock",
                "unix:///home/dev/.colima/default/docker.sock",
                "unix:///home/dev/.config/colima/default/docker.sock",
            ]
        );

        let explicit = docker_candidate_endpoints(
            TargetOs::MacOs,
            Some("unix:///Users/dev/.colima/custom/docker.sock"),
            Some(home),
            None,
        )
        .unwrap();
        assert_eq!(
            explicit,
            vec!["unix:///Users/dev/.colima/custom/docker.sock"]
        );
    }

    #[test]
    fn remote_docker_host_endpoints_are_rejected() {
        for bad in [
            "tcp://127.0.0.1:2375",
            "tcp://docker.example.com:2376",
            "ssh://user@remote-host",
            "http://localhost:2375",
            "https://docker.example.com:2376",
            "fd://",
            "unix://relative.sock",
            "unix:///",
            "unix:///tmp/bad\nsock",
        ] {
            for os in [TargetOs::Linux, TargetOs::MacOs] {
                let err = docker_candidate_endpoints(os, Some(bad), None, None).unwrap_err();
                assert_eq!(err.code(), "remote_endpoint_rejected", "{os:?} {bad}");
                assert!(matches!(err, SandboxError::RemoteEndpointRejected(_)));
            }
        }
        let win_err =
            docker_candidate_endpoints(TargetOs::Windows, Some("tcp://127.0.0.1:2375"), None, None)
                .unwrap_err();
        assert_eq!(win_err.code(), "remote_endpoint_rejected");
        assert_eq!(
            docker_candidate_endpoints(
                TargetOs::Windows,
                Some("npipe:////./pipe/docker_engine"),
                None,
                None,
            )
            .unwrap(),
            vec!["npipe:////./pipe/docker_engine"]
        );
    }

    #[test]
    fn sandbox_error_exposes_distinct_codes_and_messages() {
        let cases = [
            (SandboxError::Disabled, "sandbox_disabled"),
            (SandboxError::UnsupportedHost, "unsupported_host"),
            (
                SandboxError::RemoteEndpointRejected(String::from("remote rejected")),
                "remote_endpoint_rejected",
            ),
            (SandboxError::BinaryMissing, "runtime_binary_missing"),
            (SandboxError::SocketUnreachable, "socket_unreachable"),
            (
                SandboxError::LimitsUnavailable,
                "resource_limits_unavailable",
            ),
            (
                SandboxError::ImageUnavailable(String::from("missing image")),
                "image_unavailable",
            ),
        ];
        for (err, code) in cases {
            assert_eq!(err.code(), code);
            assert!(!err.message().is_empty());
        }
        assert_eq!(
            probe_sandbox_runtime_detailed(SandboxRuntime::Disabled),
            Err(SandboxError::Disabled)
        );
    }

    #[test]
    fn engine_invocation_allows_only_runtime_environment() {
        for (kind, docker_config, docker_endpoint) in [
            (
                SandboxRuntime::Docker,
                Some(PathBuf::from("isolated-config")),
                Some(String::from("unix:///tmp/custom-docker.sock")),
            ),
            (SandboxRuntime::Podman, None, None),
        ] {
            let engine = Engine {
                kind,
                executable: PathBuf::from("not-executed"),
                docker_config,
                docker_endpoint,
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
                assert_eq!(
                    args,
                    [
                        "--config",
                        "isolated-config",
                        "--host",
                        "unix:///tmp/custom-docker.sock"
                    ]
                );
            } else {
                assert_eq!(
                    args,
                    ["--default-mounts-file", "/dev/null", "--remote=false"]
                );
            }
        }
        assert_eq!(probe_sandbox_runtime(SandboxRuntime::Disabled), None);
    }
}
