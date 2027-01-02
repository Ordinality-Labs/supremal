use std::fs;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_core::runner::{
    HashedBlobRef, JobResultSubmission, JobSpec, LogChunk, RunnerRecord, RunnerStatus,
    resolve_job_policy,
};
use forge_store::runner::{LeaseClaim, RunnerStoreError, wire};
use forge_store::{SqliteStore, sha256_hex};
use serde_json::{Value, json};

use crate::output::{OutputMode, emit_ok};
use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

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

pub fn run(args: &[String]) -> ExitCode {
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    if let Some((command, args)) = args.split_first()
        && command == "report"
    {
        return crate::runner_report::run(parse_options(args), json);
    }
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return ExitCode::from(EXIT_OK);
    }
    let (exit, data) = match execute(args) {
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
    let subcommand = args.first().map(String::as_str).unwrap_or_default();
    let mode = OutputMode::from_json_flag(json);
    if exit == EXIT_OK {
        emit_ok("runner", mode, &data, || format_human(subcommand, &data));
    } else if mode.is_json() {
        emit_json("runner", false, &data.to_string());
    } else {
        eprintln!("{}", data["error"].as_str().unwrap_or_default());
    }
    ExitCode::from(exit)
}

fn format_human(subcommand: &str, data: &Value) {
    match subcommand {
        "register" | "approve" | "drain" | "revoke" => print_runner_line(data),
        "list" => {
            let runners = data.as_array();
            if runners.is_none_or(Vec::is_empty) {
                println!("No runners registered.");
                return;
            }
            if let Some(runners) = runners {
                for runner in runners {
                    print_runner_line(runner);
                }
            }
        }
        "renew" => {
            println!(
                "Renewed lease for job {} on runner {} (fence {}, expires_at_ms {}).",
                data["job_id"].as_str().unwrap_or_default(),
                data["runner_id"].as_str().unwrap_or_default(),
                data["fence"],
                data["expires_at_ms"],
            );
        }
        "log" => println!("Logged runner output."),
        "lease" => {
            if data.is_null() {
                println!("No job available to lease.");
            } else {
                print_job_line(data);
            }
        }
        "enqueue" | "result" => print_job_line(data),
        "status" => {
            if data.is_null() {
                println!("No matching runner job.");
            } else if let Some(jobs) = data.as_array() {
                if jobs.is_empty() {
                    println!("No runner jobs.");
                } else {
                    for job in jobs {
                        print_job_line(job);
                    }
                }
            } else {
                print_job_line(data);
            }
        }
        _ => println!("{data:#}"),
    }
}

fn print_runner_line(runner: &Value) {
    let id = runner["id"].as_str().unwrap_or_default();
    let status = runner["status"].as_str().unwrap_or("unknown");
    let trust = runner["trust_class"].as_str().unwrap_or("unknown");
    let platform = runner["capabilities"]["platform"].as_str().unwrap_or("-");
    let arch = runner["capabilities"]["arch"].as_str().unwrap_or("-");
    let tools = runner["capabilities"]["tools"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    if tools.is_empty() {
        println!("Runner {id}: {status} (trust: {trust}, {platform}/{arch})");
    } else {
        println!("Runner {id}: {status} (trust: {trust}, {platform}/{arch}, tools: {tools})");
    }
}

fn print_job_line(job: &Value) {
    let id = job["id"].as_str().unwrap_or_default();
    let status = job["status"].as_str().unwrap_or("unknown");
    let repo = job["repository"].as_str().unwrap_or("-");
    let fence = &job["current_fence"];
    let isolation = job["isolation"]["kind"].as_str().unwrap_or("-");
    println!("Job {id} [{status}] repo={repo} fence={fence} isolation={isolation}");
    if let Some(lease) = job["lease"].as_object() {
        println!(
            "  Lease: runner={} fence={} expires_at_ms={}",
            lease
                .get("runner_id")
                .and_then(Value::as_str)
                .unwrap_or("-"),
            lease.get("fence").unwrap_or(&Value::Null),
            lease.get("expires_at_ms").unwrap_or(&Value::Null),
        );
    }
    if let Some(result) = job["result"].as_object() {
        let outcome = result
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let artifacts = result
            .get("artifacts")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        println!("  Result: {outcome} ({artifacts} artifact(s))");
    }
}

pub(crate) struct Options<'a> {
    pub(crate) store: Option<&'a str>,
    pub(crate) positional: Vec<&'a str>,
}

fn parse_options(args: &[String]) -> Option<Options<'_>> {
    let mut path = None;
    let mut positional = Vec::new();
    let mut flags = true;
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        match arg {
            "--" if flags => flags = false,
            "--json" if flags => {}
            "--store" if flags && path.is_none() => {
                path = Some(
                    args.next()
                        .filter(|path| !path.is_empty() && !path.starts_with("--"))?,
                );
            }
            arg if flags && arg.starts_with("--") => return None,
            value => positional.push(value),
        }
    }
    Some(Options {
        store: path,
        positional,
    })
}

fn execute(args: &[String]) -> Result<Value, Error> {
    let (command, args) = args.split_first().ok_or(Error::Usage)?;
    let Options { store, positional } = parse_options(args).ok_or(Error::Usage)?;
    let path = store.unwrap_or(DEFAULT_STORE_PATH);
    let open = || SqliteStore::open(path).map_err(Error::Store);
    match (command.as_str(), positional.as_slice()) {
        ("register", [id, trust, platform, arch, tools @ ..]) => {
            let trust_class = wire::parse_trust(trust).ok_or(Error::Usage)?;
            let runner = RunnerRecord {
                id: (*id).into(),
                status: RunnerStatus::Pending,
                trust_class,
                capabilities: forge_core::runner::RunnerConstraints {
                    platform: (*platform).into(),
                    arch: (*arch).into(),
                    tools: tools.iter().map(|tool| (*tool).into()).collect(),
                },
            };
            Ok(wire::runner(&open()?.register_runner(runner)?))
        }
        ("approve" | "drain" | "revoke", [id]) => {
            let mut store = open()?;
            let runner = match command.as_str() {
                "approve" => store.approve_runner(id)?,
                "drain" => store.drain_runner(id)?,
                _ => store.revoke_runner(id)?,
            };
            Ok(wire::runner(&runner))
        }
        ("list", []) => {
            let path = std::path::Path::new(path);
            if !path.try_exists().map_err(|err| Error::Store(err.into()))? {
                return Ok(Value::Array(Vec::new()));
            }
            Ok(Value::Array(
                SqliteStore::open_readonly(path)
                    .map_err(Error::Store)?
                    .list_runners()?
                    .iter()
                    .map(wire::runner)
                    .collect(),
            ))
        }
        ("enqueue", [trunk]) => enqueue(&mut open()?, trunk, None),
        ("enqueue", [trunk, change]) => enqueue(&mut open()?, trunk, Some(change)),
        ("lease", [runner, duration]) => {
            let duration_ms = positive_number(duration)?;
            let job = open()?.lease_runner_job(runner, now_ms()?, duration_ms)?;
            Ok(job.as_ref().map_or(Value::Null, wire::job))
        }
        ("renew", [runner, job, fence, duration]) => {
            let claim = claim(runner, job, fence)?;
            let duration_ms = positive_number(duration)?;
            Ok(wire::lease(&open()?.renew_runner_lease(
                claim,
                now_ms()?,
                duration_ms,
            )?))
        }
        ("log", [runner, job, fence, stream, text]) => {
            let claim = claim(runner, job, fence)?;
            let stream = wire::parse_stream(stream).ok_or(Error::Usage)?;
            open()?.append_runner_log(
                claim,
                now_ms()?,
                &LogChunk {
                    stream,
                    text: (*text).into(),
                },
            )?;
            Ok(json!({"logged": true}))
        }
        ("result", [runner, job, fence, outcome, files @ ..]) => {
            let claim = claim(runner, job, fence)?;
            let outcome = wire::parse_outcome(outcome).ok_or(Error::Usage)?;
            let mut store = open()?;
            let mut artifacts = Vec::new();
            if !files.is_empty() {
                let blobs = store.runner_blobs(claim, now_ms()?)?;
                for path in files {
                    let path = std::path::Path::new(path);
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
        ("status", []) => {
            let mut store = open()?;
            store.expire_runner_leases(now_ms()?)?;
            Ok(Value::Array(
                store.list_runner_jobs()?.iter().map(wire::job).collect(),
            ))
        }
        ("status", [id]) => {
            let mut store = open()?;
            store.expire_runner_leases(now_ms()?)?;
            Ok(store
                .get_runner_job(id)?
                .as_ref()
                .map_or(Value::Null, wire::job))
        }
        _ => Err(Error::Usage),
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
