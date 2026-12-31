//! Isolated check worker execution with credential stripping, strict timeout,
//! memory ceiling, network isolation, and `judge_check` mapping (Design §4, §20).

use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use forge_core::trunk::{
    CheckJudgmentInput, EvaluationRun, ObservedConclusion, ObservedRun, VerdictDecision,
    judge_check,
};

use crate::config::TrunkCheckConfig;

/// Default per-worker virtual memory ceiling: 512 MiB.
pub const DEFAULT_MEMORY_LIMIT_BYTES: u64 = 512 * 1024 * 1024;

/// Optional container or VM sandbox backend required when a candidate edits
/// the checker path or a check cannot separate `{tool}` from `{tree}` (Design §4, §20).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SandboxBackend {
    /// No container or VM sandbox is available; modified or non-separable
    /// checks are skipped and reported as `NotEvaluated`.
    #[default]
    None,
    /// External container or VM wrapper command invoked with `-- <program> <args...>`.
    Command { program: String, args: Vec<String> },
}

impl SandboxBackend {
    pub fn is_available(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Isolation and resource limits applied to every check worker process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalPolicy {
    /// Virtual memory ceiling in bytes (`None` disables OS memory capping).
    pub memory_limit_bytes: Option<u64>,
    /// Block outbound network access in the worker process.
    pub block_network: bool,
    /// Optional container/VM sandbox for modified or non-separable checks.
    pub sandbox: SandboxBackend,
}

impl Default for EvalPolicy {
    fn default() -> Self {
        Self {
            memory_limit_bytes: Some(DEFAULT_MEMORY_LIMIT_BYTES),
            block_network: true,
            sandbox: SandboxBackend::None,
        }
    }
}

/// Raw outcome produced by executing (or refusing) a single check worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerOutcome {
    pub evaluation: Option<EvaluationRun>,
    pub change_edits_checker: bool,
    pub requires_sandbox_unavailable: bool,
    pub diagnostic: Option<String>,
    pub elapsed_ms: u64,
}

/// Map a [`WorkerOutcome`] through `forge_core::trunk::judge_check` into a
/// [`VerdictDecision`].
pub fn judge_worker_outcome(outcome: &WorkerOutcome) -> VerdictDecision {
    if outcome.requires_sandbox_unavailable && outcome.evaluation.is_none() {
        return judge_check(&CheckJudgmentInput {
            observed: Some(ObservedRun {
                conclusion: ObservedConclusion::Other,
                trusted_reporter: false,
            }),
            evaluated: None,
            previous_verdict: None,
            declares_inputs: false,
            inputs_unchanged: false,
            change_edits_checker: outcome.change_edits_checker,
        });
    }

    judge_check(&CheckJudgmentInput {
        observed: None,
        evaluated: outcome.evaluation,
        previous_verdict: None,
        declares_inputs: false,
        inputs_unchanged: false,
        change_edits_checker: outcome.change_edits_checker,
    })
}

/// Execute `check` using `{tool}` (checked out from trusted trunk) against
/// `{tree}` (exported as plain read-only data) under `policy`.
///
/// Never performs shell interpolation and always strips host/provider credentials.
pub fn execute_check_isolated(
    check: &TrunkCheckConfig,
    tool_dir: &Path,
    tree_dir: &Path,
    change_edits_checker: bool,
    policy: &EvalPolicy,
) -> WorkerOutcome {
    let started = Instant::now();

    // Requirement 6: If the candidate modifies the checker path, require a
    // container/VM sandbox or skip execution and return NotEvaluated.
    if change_edits_checker && !policy.sandbox.is_available() {
        return WorkerOutcome {
            evaluation: Some(EvaluationRun {
                passed: false,
                used_trusted_tool: false,
                hit_timeout: false,
                hit_memory_limit: false,
                hit_network_block: false,
                hit_disk_limit: false,
                hit_process_limit: false,
                sandbox_unavailable: false,
                ran_in_sandbox: false,
            }),
            change_edits_checker: true,
            requires_sandbox_unavailable: true,
            diagnostic: Some(String::from(
                "candidate edits checker path and no container/VM sandbox is available",
            )),
            elapsed_ms: elapsed_ms(started),
        };
    }

    // Requirement 6: If the check cannot separate {tool} from {tree}, require a
    // container/VM sandbox or skip execution and return NotEvaluated.
    if !check.can_separate_tool_and_tree() && !policy.sandbox.is_available() {
        return WorkerOutcome {
            evaluation: None,
            change_edits_checker,
            requires_sandbox_unavailable: true,
            diagnostic: Some(String::from(
                "check cannot separate {tool} from {tree} and no container/VM sandbox is available",
            )),
            elapsed_ms: elapsed_ms(started),
        };
    }

    let Some((program, args)) = build_argv(check, tool_dir, tree_dir) else {
        return WorkerOutcome {
            evaluation: None,
            change_edits_checker,
            requires_sandbox_unavailable: true,
            diagnostic: Some(String::from("check has empty command")),
            elapsed_ms: elapsed_ms(started),
        };
    };

    // Guard: reject any program that resolves inside the candidate tree.
    if program_points_inside_tree(&program, tool_dir, tree_dir) {
        return WorkerOutcome {
            evaluation: None,
            change_edits_checker,
            requires_sandbox_unavailable: true,
            diagnostic: Some(String::from(
                "check program resolves inside candidate tree ({tree})",
            )),
            elapsed_ms: elapsed_ms(started),
        };
    }

    let effective_mem_limit = check.memory_limit_bytes.or(policy.memory_limit_bytes);
    let use_sandbox = (change_edits_checker || !check.can_separate_tool_and_tree())
        && policy.sandbox.is_available();

    let (mut cmd, applied_mem_limit, applied_net_ns) = build_isolated_command(
        &program,
        &args,
        tool_dir,
        effective_mem_limit,
        policy.block_network,
        if use_sandbox {
            &policy.sandbox
        } else {
            &SandboxBackend::None
        },
    );

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            return WorkerOutcome {
                evaluation: None,
                change_edits_checker,
                requires_sandbox_unavailable: false,
                diagnostic: Some(format!("failed to spawn check worker: {err}")),
                elapsed_ms: elapsed_ms(started),
            };
        }
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (stdout_tx, stdout_rx) = mpsc::channel();
    let (stderr_tx, stderr_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        let _ = stdout_tx.send(buf);
    });
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        let _ = stderr_tx.send(buf);
    });

    let deadline = started + check.timeout;
    let (_tx, rx) = mpsc::channel::<()>();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                let remaining = deadline.saturating_duration_since(now);
                let step = remaining.min(Duration::from_millis(10));
                let _ = rx.recv_timeout(step);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let Some(status) = status else {
        return WorkerOutcome {
            evaluation: Some(EvaluationRun {
                passed: false,
                used_trusted_tool: true,
                hit_timeout: true,
                hit_memory_limit: false,
                hit_network_block: false,
                hit_disk_limit: false,
                hit_process_limit: false,
                sandbox_unavailable: false,
                ran_in_sandbox: use_sandbox,
            }),
            change_edits_checker,
            requires_sandbox_unavailable: false,
            diagnostic: Some(format!("check timed out after {:?}", check.timeout)),
            elapsed_ms: elapsed_ms(started),
        };
    };

    let drain_stdout = deadline.saturating_duration_since(Instant::now());
    let stdout_bytes = match stdout_rx.recv_timeout(drain_stdout) {
        Ok(bytes) => bytes,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            return WorkerOutcome {
                evaluation: Some(EvaluationRun {
                    passed: false,
                    used_trusted_tool: true,
                    hit_timeout: true,
                    hit_memory_limit: false,
                    hit_network_block: false,
                    hit_disk_limit: false,
                    hit_process_limit: false,
                    sandbox_unavailable: false,
                    ran_in_sandbox: use_sandbox,
                }),
                change_edits_checker,
                requires_sandbox_unavailable: false,
                diagnostic: Some(format!(
                    "check timed out draining stdout after {:?}",
                    check.timeout
                )),
                elapsed_ms: elapsed_ms(started),
            };
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Vec::new(),
    };
    let drain_stderr = deadline.saturating_duration_since(Instant::now());
    let stderr_bytes = match stderr_rx.recv_timeout(drain_stderr) {
        Ok(bytes) => bytes,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            return WorkerOutcome {
                evaluation: Some(EvaluationRun {
                    passed: false,
                    used_trusted_tool: true,
                    hit_timeout: true,
                    hit_memory_limit: false,
                    hit_network_block: false,
                    hit_disk_limit: false,
                    hit_process_limit: false,
                    sandbox_unavailable: false,
                    ran_in_sandbox: use_sandbox,
                }),
                change_edits_checker,
                requires_sandbox_unavailable: false,
                diagnostic: Some(format!(
                    "check timed out draining stderr after {:?}",
                    check.timeout
                )),
                elapsed_ms: elapsed_ms(started),
            };
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Vec::new(),
    };

    if status.success() {
        return WorkerOutcome {
            evaluation: Some(EvaluationRun {
                passed: true,
                used_trusted_tool: true,
                hit_timeout: false,
                hit_memory_limit: false,
                hit_network_block: false,
                hit_disk_limit: false,
                hit_process_limit: false,
                sandbox_unavailable: false,
                ran_in_sandbox: use_sandbox,
            }),
            change_edits_checker,
            requires_sandbox_unavailable: false,
            diagnostic: None,
            elapsed_ms: elapsed_ms(started),
        };
    }

    let stderr_text = String::from_utf8_lossy(&stderr_bytes);
    let stdout_text = String::from_utf8_lossy(&stdout_bytes);
    let combined_lower = format!(
        "{}\n{}",
        stderr_text.to_ascii_lowercase(),
        stdout_text.to_ascii_lowercase()
    );

    let hit_memory_limit = detect_memory_limit(&status, &combined_lower, applied_mem_limit);
    let hit_network_block = !hit_memory_limit
        && detect_network_block(&combined_lower, policy.block_network || applied_net_ns);

    let diagnostic = stderr_text
        .lines()
        .chain(stdout_text.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(ToOwned::to_owned);

    WorkerOutcome {
        evaluation: Some(EvaluationRun {
            passed: false,
            used_trusted_tool: true,
            hit_timeout: false,
            hit_memory_limit,
            hit_network_block,
            hit_disk_limit: false,
            hit_process_limit: false,
            sandbox_unavailable: false,
            ran_in_sandbox: use_sandbox,
        }),
        change_edits_checker,
        requires_sandbox_unavailable: false,
        diagnostic,
        elapsed_ms: elapsed_ms(started),
    }
}

fn build_argv(
    check: &TrunkCheckConfig,
    tool_dir: &Path,
    tree_dir: &Path,
) -> Option<(String, Vec<String>)> {
    let (first, rest) = check.run.split_first()?;
    let tool_str = tool_dir.to_string_lossy();
    let tree_str = tree_dir.to_string_lossy();
    let substitute = |s: &str| s.replace("{tool}", &tool_str).replace("{tree}", &tree_str);

    let program = substitute(first);
    let mut args: Vec<String> = rest.iter().map(|a| substitute(a)).collect();
    let run_mentions_tree = check.run.iter().any(|tok| tok.contains("{tree}"));
    if !run_mentions_tree && !check.subject.trim().is_empty() {
        args.push(substitute(&check.subject));
    }
    Some((program, args))
}

fn program_points_inside_tree(program: &str, tool_dir: &Path, tree_dir: &Path) -> bool {
    let program_path = Path::new(program);
    let resolved = if program_path.is_absolute() {
        program_path.to_path_buf()
    } else if program.contains('/') || program.contains('\\') {
        tool_dir.join(program_path)
    } else {
        program_path.to_path_buf()
    };
    if let (Ok(canon_prog), Ok(canon_tree)) =
        (fs::canonicalize(&resolved), fs::canonicalize(tree_dir))
    {
        return canon_prog.starts_with(&canon_tree);
    }
    false
}

fn build_isolated_command(
    program: &str,
    args: &[String],
    tool_dir: &Path,
    memory_limit_bytes: Option<u64>,
    block_network: bool,
    sandbox: &SandboxBackend,
) -> (Command, bool, bool) {
    let mut argv: Vec<String> = Vec::new();
    let mut applied_net_ns = false;
    let mut applied_mem_limit = false;

    if let SandboxBackend::Command {
        program: sb_prog,
        args: sb_args,
    } = sandbox
    {
        argv.push(sb_prog.clone());
        argv.extend(sb_args.iter().cloned());
        argv.push(String::from("--"));
    }

    if block_network && unshare_net_available() {
        argv.push(String::from("unshare"));
        argv.push(String::from("-c"));
        argv.push(String::from("-n"));
        argv.push(String::from("--"));
        applied_net_ns = true;
    }

    if let Some(limit_bytes) = memory_limit_bytes
        && prlimit_available()
    {
        argv.push(String::from("prlimit"));
        argv.push(format!("--as={limit_bytes}"));
        argv.push(String::from("--"));
        applied_mem_limit = true;
    }

    argv.push(program.to_owned());
    argv.extend(args.iter().cloned());

    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .current_dir(tool_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    strip_credentials_and_harden_env(&mut cmd, block_network);
    (cmd, applied_mem_limit, applied_net_ns)
}

/// Strip host credentials matching `forge_git::safe_git_command` plus common
/// CI/provider secrets and git environment overrides.
fn strip_credentials_and_harden_env(cmd: &mut Command, block_network: bool) {
    const STRIPPED_VARS: &[&str] = &[
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GITLAB_TOKEN",
        "MERGIFY_TOKEN",
        "FORGE_TOKEN",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "NPM_TOKEN",
        "CARGO_REGISTRY_TOKEN",
        "NETRC",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
    ];
    for var in STRIPPED_VARS {
        cmd.env_remove(var);
    }

    let null_dev = if cfg!(windows) { "NUL" } else { "/dev/null" };
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_dev)
        .env("GIT_TERMINAL_PROMPT", "0");

    if block_network {
        cmd.env("HTTP_PROXY", "http://127.0.0.1:0")
            .env("HTTPS_PROXY", "http://127.0.0.1:0")
            .env("ALL_PROXY", "http://127.0.0.1:0")
            .env("http_proxy", "http://127.0.0.1:0")
            .env("https_proxy", "http://127.0.0.1:0")
            .env("all_proxy", "http://127.0.0.1:0")
            .env_remove("NO_PROXY")
            .env_remove("no_proxy");
    }
}

fn unshare_net_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        if !cfg!(target_os = "linux") {
            return false;
        }
        Command::new("unshare")
            .args(["-c", "-n", "--", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

fn prlimit_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        if !cfg!(target_os = "linux") {
            return false;
        }
        Command::new("prlimit")
            .args(["--as=1073741824", "--", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

fn detect_memory_limit(
    status: &std::process::ExitStatus,
    combined_lower: &str,
    applied_mem_limit: bool,
) -> bool {
    if combined_lower.contains("memoryerror")
        || combined_lower.contains("cannot allocate memory")
        || combined_lower.contains("out of memory")
        || combined_lower.contains("memory allocation of")
        || combined_lower.contains("std::bad_alloc")
        || combined_lower.contains("enomem")
    {
        return true;
    }

    if !applied_mem_limit {
        return false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            // SIGABRT(6), SIGBUS(7), SIGKILL(9), SIGSEGV(11) under RLIMIT_AS
            if matches!(sig, 6 | 7 | 9 | 11) {
                return true;
            }
        }
    }

    matches!(status.code(), Some(134 | 137 | 139))
}

fn detect_network_block(combined_lower: &str, network_blocked: bool) -> bool {
    if !network_blocked {
        return false;
    }
    combined_lower.contains("network is unreachable")
        || combined_lower.contains("errno 101")
        || combined_lower.contains("enetunreach")
        || combined_lower.contains("ehostunreach")
        || combined_lower.contains("temporary failure in name resolution")
        || combined_lower.contains("name or service not known")
        || combined_lower.contains("nodename nor servname provided")
        || combined_lower.contains("proxyerror")
        || combined_lower.contains("network access blocked")
        || combined_lower.contains("127.0.0.1:0")
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
