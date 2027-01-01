//! Authenticated runner worker daemon.
//! Communicates exclusively with the control-plane HTTP API using its per-runner
//! bearer credential. Never accesses SQLite or host status-writing credentials.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use forge_core::runner::{HashedBlobRef, JobOutcome, LogStream};
use forge_git::sandbox::{
    RunnerContainerOutcome, RunnerContainerOutput, RunnerContainerSpec, SandboxConfig,
    SandboxLimits, SandboxRuntime, run_runner_container,
};
use forge_server::runner_client::RunnerClient;
use forge_store::sha256_hex;
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json};

const WORKER_USAGE: &str = "Usage: sup runner worker --server URL (--token TOKEN | --token-env VAR) [--image IMAGE] [--runtime auto|docker|podman] [--lease-ms MS] [--poll-ms MS] [--cost-rate MICRO_USD_PER_SEC] [--once] [--json]";

const DEFAULT_LEASE_MS: u64 = 30_000;
const DEFAULT_POLL_MS: u64 = 250;
const DEFAULT_COST_RATE_MICRO_USD_PER_SEC: u64 = 1;
const DEFAULT_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
const DEFAULT_DISK_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_PROCESSES: u32 = 128;

#[derive(Clone, Debug)]
pub struct WorkerConfig {
    pub server_url: String,
    pub token: String,
    pub default_image: String,
    pub runtime: SandboxRuntime,
    pub lease_duration_ms: u64,
    pub poll_interval_ms: u64,
    pub cost_rate_micro_usd_per_sec: u64,
    pub once: bool,
}

pub trait JobExecutor: Send + Sync {
    fn execute(
        &self,
        image: &str,
        spec: &RunnerContainerSpec,
        cancel: &AtomicBool,
    ) -> RunnerContainerOutput;
}

pub struct ContainerExecutor {
    pub runtime: SandboxRuntime,
    pub limits: SandboxLimits,
}

impl Default for ContainerExecutor {
    fn default() -> Self {
        Self {
            runtime: SandboxRuntime::Auto,
            limits: SandboxLimits {
                memory_bytes: DEFAULT_MEMORY_BYTES,
                disk_bytes: DEFAULT_DISK_BYTES,
                processes: DEFAULT_PROCESSES,
            },
        }
    }
}

impl JobExecutor for ContainerExecutor {
    fn execute(
        &self,
        image: &str,
        spec: &RunnerContainerSpec,
        cancel: &AtomicBool,
    ) -> RunnerContainerOutput {
        let config = SandboxConfig {
            runtime: self.runtime,
            image: image.to_owned(),
            limits: self.limits,
        };
        run_runner_container(&config, spec, cancel)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerRunSummary {
    pub runner_id: String,
    pub processed_jobs: u64,
    pub last_job_id: Option<String>,
    pub last_status: Option<String>,
}

pub fn run(args: &[String], json_out: bool) -> ExitCode {
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{WORKER_USAGE}");
        return ExitCode::from(EXIT_OK);
    }
    let config = match parse_args(args) {
        Ok(cfg) => cfg,
        Err(msg) => {
            if json_out {
                emit_json("runner", false, &json!({"error": msg}).to_string());
            } else {
                eprintln!("{msg}");
            }
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let executor = ContainerExecutor {
        runtime: config.runtime,
        ..ContainerExecutor::default()
    };
    let stop = AtomicBool::new(false);
    match run_worker(&config, &executor, &stop) {
        Ok(summary) => {
            let payload = json!({
                "runner_id": summary.runner_id,
                "processed_jobs": summary.processed_jobs,
                "last_job_id": summary.last_job_id,
                "last_status": summary.last_status,
            });
            if json_out {
                emit_json("runner", true, &payload.to_string());
            } else {
                println!("{payload:#}");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            let redacted = forge_server::views::redact_secrets(&err);
            if json_out {
                emit_json("runner", false, &json!({"error": redacted}).to_string());
            } else {
                eprintln!("sup runner worker: {redacted}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

pub fn run_worker(
    config: &WorkerConfig,
    executor: &dyn JobExecutor,
    stop: &AtomicBool,
) -> Result<WorkerRunSummary, String> {
    let client =
        RunnerClient::new(&config.server_url, &config.token).map_err(|err| err.to_string())?;
    let me = client.me().map_err(|err| err.to_string())?;
    let runner_id = me["id"]
        .as_str()
        .ok_or_else(|| "control plane returned invalid runner identity".to_owned())?
        .to_owned();

    let mut processed_jobs = 0u64;
    let mut last_job_id = None;
    let mut last_status = None;

    while !stop.load(Ordering::Relaxed) {
        let leased = client
            .lease(config.lease_duration_ms)
            .map_err(|err| err.to_string())?;
        if leased.is_null() {
            if config.once {
                break;
            }
            thread::park_timeout(Duration::from_millis(config.poll_interval_ms.max(10)));
            continue;
        }
        let (job_id, status) = execute_leased_job(&client, config, executor, &leased)?;
        processed_jobs += 1;
        last_job_id = Some(job_id);
        last_status = Some(status);
        if config.once {
            break;
        }
    }

    Ok(WorkerRunSummary {
        runner_id,
        processed_jobs,
        last_job_id,
        last_status,
    })
}

fn execute_leased_job(
    client: &RunnerClient,
    config: &WorkerConfig,
    executor: &dyn JobExecutor,
    leased: &Value,
) -> Result<(String, String), String> {
    let job_id = leased["id"]
        .as_str()
        .ok_or_else(|| "leased job missing id".to_owned())?
        .to_owned();
    let fence = leased["lease"]["fence"]
        .as_u64()
        .ok_or_else(|| "leased job missing fence".to_owned())?;
    let budget = &leased["policy"]["effective"]["budget"];
    let max_duration_secs = budget["max_duration_secs"].as_u64().unwrap_or(60);
    let max_cost_micro_usd = budget["max_cost_micro_usd"].as_u64().unwrap_or(1);

    // Enforce trust-class isolation rules: untrusted jobs get no network and zero secrets.
    let limited_network = leased["isolation"]["limited_network"]
        .as_bool()
        .unwrap_or(true);
    let allow_secrets = leased["isolation"]["allow_secrets"]
        .as_bool()
        .unwrap_or(false);

    let (image, program, args) = if let Some(cmd) = leased.get("command").filter(|v| !v.is_null()) {
        let image = cmd["image"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(&config.default_image)
            .to_owned();
        let program = cmd["program"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("/bin/sh")
            .to_owned();
        let args = cmd["args"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        (image, program, args)
    } else {
        (
            config.default_image.clone(),
            "/bin/sh".to_owned(),
            vec!["-c".to_owned(), "true".to_owned()],
        )
    };

    // Resolve allowed secret references ONLY when allow_secrets is true.
    let mut env_vars = Vec::new();
    if allow_secrets && let Some(secret_refs) = leased["policy"]["effective"]["secrets"].as_array()
    {
        for item in secret_refs {
            if let Some(name) = item.as_str()
                && !name.is_empty()
                && let Ok(val) = env::var(name)
            {
                env_vars.push((name.to_owned(), val));
            }
        }
    }

    let workspace = TempWorkspace::create(&job_id, fence)?;
    let spec = RunnerContainerSpec {
        program,
        args,
        workspace: workspace.path().to_path_buf(),
        allow_network: !limited_network,
        allow_secrets,
        env: env_vars,
        timeout: Duration::from_secs(max_duration_secs.max(1)),
    };

    let cancel = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let budget_exceeded = Arc::new(AtomicBool::new(false));
    let lease_lost = Arc::new(AtomicBool::new(false));
    let spent_micro_usd = Arc::new(AtomicU64::new(0));

    let started = Instant::now();
    let heartbeat = {
        let client = client.clone();
        let job_id = job_id.clone();
        let cancel = Arc::clone(&cancel);
        let done = Arc::clone(&done);
        let budget_exceeded = Arc::clone(&budget_exceeded);
        let lease_lost = Arc::clone(&lease_lost);
        let spent_micro_usd = Arc::clone(&spent_micro_usd);
        let lease_ms = config.lease_duration_ms;
        let cost_rate = config.cost_rate_micro_usd_per_sec;
        let interval = Duration::from_millis((lease_ms / 3).clamp(50, 5_000));
        thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                thread::park_timeout(interval);
                if done.load(Ordering::Relaxed) {
                    break;
                }
                let elapsed_secs = started.elapsed().as_secs();
                let spend = elapsed_secs.saturating_mul(cost_rate);
                spent_micro_usd.store(spend, Ordering::Relaxed);
                if elapsed_secs >= max_duration_secs || spend > max_cost_micro_usd {
                    budget_exceeded.store(true, Ordering::Relaxed);
                    cancel.store(true, Ordering::Relaxed);
                    break;
                }
                if let Err(err) = client.renew(&job_id, fence, lease_ms, spend) {
                    if err.code.as_deref() == Some("budget_exceeded") {
                        budget_exceeded.store(true, Ordering::Relaxed);
                    } else {
                        lease_lost.store(true, Ordering::Relaxed);
                    }
                    cancel.store(true, Ordering::Relaxed);
                    break;
                }
            }
        })
    };

    let output = executor.execute(&image, &spec, &cancel);
    done.store(true, Ordering::Relaxed);
    let _ = heartbeat.join();

    let elapsed_secs = started.elapsed().as_secs();
    let final_spend = elapsed_secs
        .saturating_mul(config.cost_rate_micro_usd_per_sec)
        .max(spent_micro_usd.load(Ordering::Relaxed));

    if lease_lost.load(Ordering::Relaxed) {
        return Ok((job_id, "lease_lost".to_owned()));
    }

    if !output.stdout.is_empty() {
        let _ = client.append_log(&job_id, fence, LogStream::Stdout, &output.stdout);
    }
    if !output.stderr.is_empty() {
        let _ = client.append_log(&job_id, fence, LogStream::Stderr, &output.stderr);
    }

    let outcome = if budget_exceeded.load(Ordering::Relaxed)
        || final_spend > max_cost_micro_usd
        || elapsed_secs > max_duration_secs
    {
        JobOutcome::Quota
    } else {
        match output.outcome {
            RunnerContainerOutcome::Passed => JobOutcome::Passed,
            RunnerContainerOutcome::Failed(_) => JobOutcome::Failed,
            RunnerContainerOutcome::TimedOut => JobOutcome::Quota,
            RunnerContainerOutcome::Canceled => JobOutcome::Canceled,
            RunnerContainerOutcome::Unavailable(reason) => {
                let _ = client.append_log(&job_id, fence, LogStream::Stderr, &reason);
                JobOutcome::Infrastructure
            }
        }
    };

    let mut uploaded = Vec::new();
    let artifacts_dir = workspace.path().join("artifacts");
    if artifacts_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&artifacts_dir)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let bytes = fs::read(&path).map_err(|err| format!("failed reading artifact: {err}"))?;
            let reference = HashedBlobRef {
                name: name.to_owned(),
                sha256: sha256_hex(&bytes),
                size_bytes: bytes.len() as u64,
            };
            client
                .upload_artifact(&job_id, fence, &reference, &bytes)
                .map_err(|err| err.to_string())?;
            uploaded.push(reference);
        }
    }

    match client.submit_result(&job_id, fence, outcome, &uploaded, final_spend) {
        Ok(submitted) => {
            let status = submitted["status"].as_str().unwrap_or("unknown").to_owned();
            Ok((job_id, status))
        }
        Err(err) if err.code.as_deref() == Some("budget_exceeded") => {
            Ok((job_id, "budget_exceeded".to_owned()))
        }
        Err(err) => Err(err.to_string()),
    }
}

struct TempWorkspace(PathBuf);

impl TempWorkspace {
    fn create(job_id: &str, fence: u64) -> Result<Self, String> {
        static NEXT_WS: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT_WS.fetch_add(1, Ordering::Relaxed);
        let sanitized: String = job_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .take(32)
            .collect();
        let path = env::temp_dir().join(format!(
            "sup-worker-ws-{}-{sanitized}-{fence}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path)
            .map_err(|err| format!("failed creating attempt workspace: {err}"))?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn parse_args(args: &[String]) -> Result<WorkerConfig, String> {
    let mut server_url = None;
    let mut token = None;
    let mut default_image = String::from("alpine:3.20");
    let mut runtime = SandboxRuntime::Auto;
    let mut lease_duration_ms = DEFAULT_LEASE_MS;
    let mut poll_interval_ms = DEFAULT_POLL_MS;
    let mut cost_rate = DEFAULT_COST_RATE_MICRO_USD_PER_SEC;
    let mut once = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {}
            "--once" => once = true,
            "--server" => {
                i += 1;
                server_url = Some(args.get(i).ok_or(WORKER_USAGE)?.clone());
            }
            "--token" => {
                i += 1;
                token = Some(args.get(i).ok_or(WORKER_USAGE)?.clone());
            }
            "--token-env" => {
                i += 1;
                let var = args.get(i).ok_or(WORKER_USAGE)?;
                let value =
                    env::var(var).map_err(|_| format!("environment variable {var} is not set"))?;
                token = Some(value);
            }
            "--image" => {
                i += 1;
                default_image = args.get(i).ok_or(WORKER_USAGE)?.clone();
            }
            "--runtime" => {
                i += 1;
                runtime = match args.get(i).map(String::as_str) {
                    Some("auto") => SandboxRuntime::Auto,
                    Some("docker") => SandboxRuntime::Docker,
                    Some("podman") => SandboxRuntime::Podman,
                    _ => return Err(WORKER_USAGE.to_owned()),
                };
            }
            "--lease-ms" => {
                i += 1;
                lease_duration_ms = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .filter(|&n| n > 0)
                    .ok_or(WORKER_USAGE)?;
            }
            "--poll-ms" => {
                i += 1;
                poll_interval_ms = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .filter(|&n| n > 0)
                    .ok_or(WORKER_USAGE)?;
            }
            "--cost-rate" => {
                i += 1;
                cost_rate = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .ok_or(WORKER_USAGE)?;
            }
            _ => return Err(WORKER_USAGE.to_owned()),
        }
        i += 1;
    }

    Ok(WorkerConfig {
        server_url: server_url.ok_or(WORKER_USAGE)?,
        token: token.filter(|t| !t.is_empty()).ok_or(WORKER_USAGE)?,
        default_image,
        runtime,
        lease_duration_ms,
        poll_interval_ms,
        cost_rate_micro_usd_per_sec: cost_rate,
        once,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_core::ci_evidence::ReporterTrust;
    use forge_core::routing::TrustClass;
    use forge_core::runner::{
        ChangeRequest, DEFAULT_MAX_ATTEMPTS, JobBinding, JobBudget, JobCommand, JobSpec, JobStatus,
        RunnerConstraints, RunnerRecord, RunnerStatus, TrunkPolicy, resolve_job_policy,
    };
    use forge_server::api::Server;
    use forge_store::SqliteStore;
    use forge_store::ci_evidence::CiScope;

    struct ScriptedExecutor {
        outcome: RunnerContainerOutcome,
        write_artifact: bool,
    }

    impl JobExecutor for ScriptedExecutor {
        fn execute(
            &self,
            _image: &str,
            spec: &RunnerContainerSpec,
            _cancel: &AtomicBool,
        ) -> RunnerContainerOutput {
            assert!(!spec.allow_network, "untrusted job must disable network");
            assert!(!spec.allow_secrets, "untrusted job must forbid secrets");
            assert!(
                spec.env.is_empty(),
                "untrusted job must receive zero secrets"
            );
            if self.write_artifact {
                let dir = spec.workspace.join("artifacts");
                fs::create_dir_all(&dir).unwrap();
                fs::write(dir.join("verdict.txt"), b"ok-from-container").unwrap();
            }
            RunnerContainerOutput {
                outcome: self.outcome.clone(),
                stdout: "container stdout line\n".into(),
                stderr: String::new(),
            }
        }
    }

    fn sample_job(id: &str, max_attempts: u64) -> JobSpec {
        let trunk = TrunkPolicy {
            checks: vec!["build".into()],
            trust_class: TrustClass::Untrusted,
            runner: RunnerConstraints {
                platform: "linux".into(),
                arch: "x86_64".into(),
                tools: vec!["cargo".into()],
            },
            budget: JobBudget {
                max_duration_secs: 60,
                max_cost_micro_usd: 100,
            },
            secrets: vec![],
        };
        JobSpec {
            id: id.into(),
            repository: "owner/repo".into(),
            policy: resolve_job_policy(&trunk, &ChangeRequest::default(), false),
            publishes: false,
            protected_approved: false,
            binding: JobBinding {
                provider: Some("supremal".into()),
                instance: Some("local".into()),
                commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                base: "cccccccccccccccccccccccccccccccccccccccc".into(),
                workflow_digest: "sha256:wf-worker".into(),
                environment: "linux/x86_64".into(),
            },
            command: Some(JobCommand {
                image: "alpine:3.20".into(),
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "echo ok".into()],
            }),
            max_attempts,
        }
    }

    #[test]
    fn worker_daemon_runs_job_end_to_end_and_requeues_infra_failures() {
        let dir = env::temp_dir().join(format!("sup-worker-e2e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db = dir.join("worker.db");

        let mut store = SqliteStore::open(&db).unwrap();
        let (_, token) = store
            .register_runner_with_credential(RunnerRecord {
                id: "daemon-1".into(),
                status: RunnerStatus::Pending,
                trust_class: TrustClass::Untrusted,
                capabilities: RunnerConstraints {
                    platform: "linux".into(),
                    arch: "x86_64".into(),
                    tools: vec!["cargo".into()],
                },
                credential_digest: None,
            })
            .unwrap();
        store.approve_runner("daemon-1").unwrap();
        store
            .enqueue_runner_job(sample_job("job-pass", DEFAULT_MAX_ATTEMPTS))
            .unwrap();
        store
            .enqueue_runner_job(sample_job("job-infra", 3))
            .unwrap();
        drop(store);

        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &db).unwrap();
        let cfg = WorkerConfig {
            server_url: format!("http://{}", server.local_addr()),
            token,
            default_image: "alpine:3.20".into(),
            runtime: SandboxRuntime::Auto,
            lease_duration_ms: 15_000,
            poll_interval_ms: 50,
            cost_rate_micro_usd_per_sec: 1,
            once: true,
        };
        let stop = AtomicBool::new(false);

        // First job succeeds end-to-end with logs, artifact, and trusted ci_results row
        let summary = run_worker(
            &cfg,
            &ScriptedExecutor {
                outcome: RunnerContainerOutcome::Passed,
                write_artifact: true,
            },
            &stop,
        )
        .unwrap();
        assert_eq!(summary.processed_jobs, 1);
        assert_eq!(summary.last_job_id.as_deref(), Some("job-pass"));
        assert_eq!(summary.last_status.as_deref(), Some("completed"));

        // Second job hits container runtime unavailability -> Infrastructure -> automatically re-queued
        let summary2 = run_worker(
            &cfg,
            &ScriptedExecutor {
                outcome: RunnerContainerOutcome::Unavailable("docker daemon restarting".into()),
                write_artifact: false,
            },
            &stop,
        )
        .unwrap();
        assert_eq!(summary2.processed_jobs, 1);
        assert_eq!(summary2.last_job_id.as_deref(), Some("job-infra"));
        assert_eq!(summary2.last_status.as_deref(), Some("queued"));

        server.shutdown().unwrap();

        let store = SqliteStore::open_readonly(&db).unwrap();
        let passed = store.get_runner_job("job-pass").unwrap().unwrap();
        assert_eq!(passed.status, JobStatus::Completed);
        assert_eq!(passed.result.as_ref().unwrap().artifacts.len(), 1);
        let logs = store.list_finished_runner_logs("job-pass").unwrap();
        assert_eq!(logs.len(), 1);
        assert!(logs[0].text.contains("container stdout line"));
        let ci = store
            .list_ci_results(CiScope {
                provider: "supremal",
                instance: "local",
                repository: "owner/repo",
            })
            .unwrap();
        assert!(ci.iter().any(|row| {
            row.reporter_trust == ReporterTrust::Trusted
                && row.conclusion.as_deref() == Some("success")
                && row.binding.workflow_digest.as_deref() == Some("sha256:wf-worker")
        }));
        let requeued = store.get_runner_job("job-infra").unwrap().unwrap();
        assert_eq!(requeued.status, JobStatus::Queued);
        assert_eq!(
            requeued.result.as_ref().unwrap().outcome,
            JobOutcome::Infrastructure
        );

        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }
}
