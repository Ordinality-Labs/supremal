use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_core::runner::{
    HashedBlobRef, JobResultSubmission, JobSpec, LogChunk, RunnerRecord, RunnerStatus,
    resolve_job_policy,
};
use forge_store::runner::{LeaseClaim, RunnerStoreError, wire};
use forge_store::{SqliteStore, sha256_hex};
use serde_json::{Value, json};

use crate::cli::{GlobalContext, RunnerArgs, RunnerCommand};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

const USAGE: &str = "Usage: sup runner <command> [--store PATH] [--json]
  register ID TRUST PLATFORM ARCH [TOOL...]
  approve ID | drain ID | revoke ID | list
  enqueue TRUNK_JOB_JSON [CHANGE_JSON]
  lease RUNNER DURATION_MS
  renew RUNNER JOB FENCE DURATION_MS
  log RUNNER JOB FENCE stdout|stderr TEXT
  result RUNNER JOB FENCE OUTCOME [ARTIFACT_FILE...]
  status [JOB]
  report TARGET_JSON RESULT_JSON";

enum Error {
    Usage,
    Input(&'static str),
    Store(forge_store::StoreError),
    Runner(RunnerStoreError),
}

impl From<RunnerStoreError> for Error {
    fn from(err: RunnerStoreError) -> Self {
        Self::Runner(err)
    }
}

pub fn run(args: &RunnerArgs, global: &GlobalContext) -> ExitCode {
    if let RunnerCommand::Report {
        target_json,
        result_json,
    } = &args.command
    {
        return crate::runner_report::run(
            target_json,
            result_json,
            global.explicit_store(),
            global.json,
        );
    }
    let store_path = global.store_path();
    let (exit, data) = match execute(&args.command, &store_path) {
        Ok(data) => (EXIT_OK, data),
        Err(err) => {
            let (exit, message) = match err {
                Error::Usage => (EXIT_USAGE, USAGE.into()),
                Error::Input(msg) => (EXIT_USAGE, msg.into()),
                Error::Store(err) => (EXIT_UNREADABLE, err.to_string()),
                Error::Runner(RunnerStoreError::Store(err)) => (EXIT_UNREADABLE, err.to_string()),
                Error::Runner(err) => (EXIT_FAILED, err.to_string()),
            };
            (
                exit,
                json!({"error": forge_server::views::redact_secrets(&message)}),
            )
        }
    };
    if global.json {
        emit_json("runner", exit == EXIT_OK, &data.to_string());
    } else if exit == EXIT_OK {
        println!("{data:#}");
    } else {
        eprintln!("{}", data["error"].as_str().unwrap_or_default());
    }
    ExitCode::from(exit)
}

fn execute(command: &RunnerCommand, path: &Path) -> Result<Value, Error> {
    let open = || SqliteStore::open(path).map_err(Error::Store);
    match command {
        RunnerCommand::Register {
            id,
            trust,
            platform,
            arch,
            tools,
        } => {
            let trust_class = wire::parse_trust(trust).ok_or(Error::Usage)?;
            let runner = RunnerRecord {
                id: id.clone(),
                status: RunnerStatus::Pending,
                trust_class,
                capabilities: forge_core::runner::RunnerConstraints {
                    platform: platform.clone(),
                    arch: arch.clone(),
                    tools: tools.clone(),
                },
            };
            Ok(wire::runner(&open()?.register_runner(runner)?))
        }
        RunnerCommand::Approve { id } => {
            let mut store = open()?;
            Ok(wire::runner(&store.approve_runner(id)?))
        }
        RunnerCommand::Drain { id } => {
            let mut store = open()?;
            Ok(wire::runner(&store.drain_runner(id)?))
        }
        RunnerCommand::Revoke { id } => {
            let mut store = open()?;
            Ok(wire::runner(&store.revoke_runner(id)?))
        }
        RunnerCommand::List => Ok(Value::Array(
            open()?.list_runners()?.iter().map(wire::runner).collect(),
        )),
        RunnerCommand::Enqueue {
            trunk_job_json,
            change_json,
        } => enqueue(&mut open()?, trunk_job_json, change_json.as_deref()),
        RunnerCommand::Lease {
            runner,
            duration_ms,
        } => {
            let duration_ms = positive_number(duration_ms)?;
            let job = open()?.lease_runner_job(runner, now_ms()?, duration_ms)?;
            Ok(job.as_ref().map_or(Value::Null, wire::job))
        }
        RunnerCommand::Renew {
            runner,
            job,
            fence,
            duration_ms,
        } => {
            let claim = claim(runner, job, fence)?;
            let duration_ms = positive_number(duration_ms)?;
            Ok(wire::lease(&open()?.renew_runner_lease(
                claim,
                now_ms()?,
                duration_ms,
            )?))
        }
        RunnerCommand::Log {
            runner,
            job,
            fence,
            stream,
            text,
        } => {
            let claim = claim(runner, job, fence)?;
            let stream = wire::parse_stream(stream).ok_or(Error::Usage)?;
            open()?.append_runner_log(
                claim,
                now_ms()?,
                &LogChunk {
                    stream,
                    text: text.clone(),
                },
            )?;
            Ok(json!({"logged": true}))
        }
        RunnerCommand::Result {
            runner,
            job,
            fence,
            outcome,
            artifact_files,
        } => {
            let claim = claim(runner, job, fence)?;
            let outcome = wire::parse_outcome(outcome).ok_or(Error::Usage)?;
            let mut store = open()?;
            let mut artifacts = Vec::new();
            if !artifact_files.is_empty() {
                let blobs = store.runner_blobs(claim, now_ms()?)?;
                for path in artifact_files {
                    let path = Path::new(path);
                    let name = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .ok_or(Error::Usage)?;
                    let bytes =
                        fs::read(path).map_err(|_| Error::Input("could not read artifact file"))?;
                    let reference = HashedBlobRef {
                        name: name.into(),
                        sha256: sha256_hex(&bytes),
                        size_bytes: bytes.len() as u64,
                    };
                    blobs.write_artifact(&reference, &bytes)?;
                    artifacts.push(reference);
                }
            }
            Ok(wire::job(&store.submit_runner_result(
                claim,
                now_ms()?,
                JobResultSubmission { outcome, artifacts },
            )?))
        }
        RunnerCommand::Status { job: None } => {
            let mut store = open()?;
            store.expire_runner_leases(now_ms()?)?;
            Ok(Value::Array(
                store.list_runner_jobs()?.iter().map(wire::job).collect(),
            ))
        }
        RunnerCommand::Status { job: Some(id) } => {
            let mut store = open()?;
            store.expire_runner_leases(now_ms()?)?;
            Ok(store
                .get_runner_job(id)?
                .as_ref()
                .map_or(Value::Null, wire::job))
        }
        RunnerCommand::Report { .. } => unreachable!("handled before execute"),
    }
}

fn enqueue(
    store: &mut SqliteStore,
    trunk_path: &str,
    change_path: Option<&str>,
) -> Result<Value, Error> {
    let input = read_json(trunk_path)?;
    let invalid = || Error::Input("invalid trunk job specification");
    let field = |name| {
        input
            .get(name)
            .and_then(Value::as_str)
            .map(String::from)
            .ok_or_else(invalid)
    };
    let flag = |name| match input.get(name) {
        Some(value) => value.as_bool().ok_or_else(invalid),
        None => Ok(false),
    };
    let trunk = wire::parse_policy(input.get("policy").ok_or_else(invalid)?).ok_or_else(invalid)?;
    let change = if let Some(path) = change_path {
        wire::parse_change(&read_json(path)?).ok_or(Error::Input("invalid change overrides"))?
    } else {
        Default::default()
    };
    let spec = JobSpec {
        id: field("id")?,
        repository: field("repository")?,
        policy: resolve_job_policy(&trunk, &change, flag("is_fork")?),
        publishes: flag("publishes")?,
        protected_approved: flag("protected_approved")?,
    };
    Ok(wire::job(&store.enqueue_runner_job(spec)?))
}

fn read_json(path: &str) -> Result<Value, Error> {
    let bytes = fs::read(path).map_err(|_| Error::Input("could not read runner JSON input"))?;
    serde_json::from_slice(&bytes).map_err(|_| Error::Input("invalid runner JSON input"))
}

fn claim<'a>(runner_id: &'a str, job_id: &'a str, fence: &str) -> Result<LeaseClaim<'a>, Error> {
    Ok(LeaseClaim {
        runner_id,
        job_id,
        fence: fence.parse().map_err(|_| Error::Usage)?,
    })
}

fn positive_number(value: &str) -> Result<u64, Error> {
    value.parse().ok().filter(|&n| n > 0).ok_or(Error::Usage)
}

#[expect(
    clippy::disallowed_methods,
    reason = "Wall clock adapter for real runner leases"
)]
fn now_ms() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .ok_or(Error::Input("system clock unavailable"))
}
