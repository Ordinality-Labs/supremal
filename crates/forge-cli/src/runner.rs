use std::fs;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_connect::action::{ActionError, approve_protected_runner_job};
use forge_core::routing::Network;
use forge_core::runner::{
    HashedBlobRef, JobResultSubmission, JobSpec, LogChunk, RunnerRecord, RunnerStatus,
    resolve_job_policy,
};
use forge_store::runner::{LeaseClaim, RunnerStoreError, wire};
use forge_store::{SqliteStore, sha256_hex};
use serde_json::{Value, json};

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

const USAGE: &str = "Usage: sup runner <command> [--store PATH] [--json]
  register ID TRUST PLATFORM ARCH [TOOL...]
    [--network offline|limited|internet] [--region REGION] [--licence LICENCE]
    [--secrets-allowed] [--price-per-min USD_MICROS]
  approve ID | drain ID | revoke ID | list
  approve-job JOB APPROVER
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
    Action(ActionError),
}

impl From<RunnerStoreError> for Error {
    fn from(err: RunnerStoreError) -> Self {
        Self::Runner(err)
    }
}

impl From<ActionError> for Error {
    fn from(err: ActionError) -> Self {
        Self::Action(err)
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
                Error::Action(ActionError::Store(err)) => (EXIT_UNREADABLE, err.to_string()),
                Error::Action(err) => (EXIT_FAILED, err.to_string()),
            };
            (
                exit,
                json!({"error": forge_server::views::redact_secrets(&message)}),
            )
        }
    };
    if json {
        emit_json("runner", exit == EXIT_OK, &data.to_string());
    } else if exit == EXIT_OK {
        println!("{data:#}");
    } else {
        eprintln!("{}", data["error"].as_str().unwrap_or_default());
    }
    ExitCode::from(exit)
}

pub(crate) struct Options<'a> {
    pub(crate) store: Option<&'a str>,
    pub(crate) positional: Vec<&'a str>,
}

struct RegisterOptions<'a> {
    store: Option<&'a str>,
    positional: Vec<&'a str>,
    network: Network,
    region: Option<&'a str>,
    licence: Option<&'a str>,
    secrets_allowed: bool,
    price_per_min_micro_usd: Option<u64>,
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

fn parse_register_options(args: &[String]) -> Option<RegisterOptions<'_>> {
    let mut path = None;
    let mut positional = Vec::new();
    let mut network = None;
    let mut region = None;
    let mut licence = None;
    let mut secrets_allowed = false;
    let mut price_per_min_micro_usd = None;
    let mut flags = true;
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        match arg {
            "--" if flags => flags = false,
            "--json" if flags => {}
            "--store" if flags && path.is_none() => {
                path = Some(
                    args.next()
                        .filter(|value| !value.is_empty() && !value.starts_with("--"))?,
                );
            }
            "--network" if flags && network.is_none() => {
                network = Some(wire::parse_network(args.next()?)?);
            }
            "--region" if flags && region.is_none() => {
                region = Some(
                    args.next()
                        .filter(|value| !value.is_empty() && !value.starts_with("--"))?,
                );
            }
            "--licence" if flags && licence.is_none() => {
                licence = Some(
                    args.next()
                        .filter(|value| !value.is_empty() && !value.starts_with("--"))?,
                );
            }
            "--secrets-allowed" if flags && !secrets_allowed => {
                secrets_allowed = true;
            }
            "--price-per-min" if flags && price_per_min_micro_usd.is_none() => {
                price_per_min_micro_usd = Some(args.next()?.parse().ok()?);
            }
            arg if flags && arg.starts_with("--") => return None,
            value => positional.push(value),
        }
    }
    Some(RegisterOptions {
        store: path,
        positional,
        network: network.unwrap_or(Network::Limited),
        region,
        licence,
        secrets_allowed,
        price_per_min_micro_usd,
    })
}

fn execute(args: &[String]) -> Result<Value, Error> {
    let (command, args) = args.split_first().ok_or(Error::Usage)?;
    if command == "register" {
        let opts = parse_register_options(args).ok_or(Error::Usage)?;
        let [id, trust, platform, arch, tools @ ..] = opts.positional.as_slice() else {
            return Err(Error::Usage);
        };
        let trust_class = wire::parse_trust(trust).ok_or(Error::Usage)?;
        let path = opts.store.unwrap_or(DEFAULT_STORE_PATH);
        let mut store = SqliteStore::open(path).map_err(Error::Store)?;
        let runner = RunnerRecord {
            id: (*id).into(),
            status: RunnerStatus::Pending,
            trust_class,
            capabilities: forge_core::runner::RunnerConstraints {
                platform: (*platform).into(),
                arch: (*arch).into(),
                tools: tools.iter().map(|tool| (*tool).into()).collect(),
                network: opts.network,
                region: opts.region.map(String::from),
                licence: opts.licence.map(String::from),
            },
            secrets_allowed: opts.secrets_allowed,
            price_per_min_micro_usd: opts.price_per_min_micro_usd,
        };
        return Ok(wire::runner(&store.register_runner(runner)?));
    }
    let Options { store, positional } = parse_options(args).ok_or(Error::Usage)?;
    let path = store.unwrap_or(DEFAULT_STORE_PATH);
    let open = || SqliteStore::open(path).map_err(Error::Store);
    match (command.as_str(), positional.as_slice()) {
        ("approve" | "drain" | "revoke", [id]) => {
            let mut store = open()?;
            let runner = match command.as_str() {
                "approve" => store.approve_runner(id)?,
                "drain" => store.drain_runner(id)?,
                _ => store.revoke_runner(id)?,
            };
            Ok(wire::runner(&runner))
        }
        ("approve-job", [job_id, approver]) => {
            let mut store = open()?;
            let now = i64::try_from(now_ms()?).map_err(|_| Error::Input("clock out of range"))?;
            let record = approve_protected_runner_job(&mut store, job_id, approver, now)?;
            let job = store
                .get_runner_job(job_id)?
                .ok_or(RunnerStoreError::Domain(
                    forge_core::runner::RunnerError::UnknownJob,
                ))?;
            Ok(json!({
                "action_id": record.id,
                "action_state": record.state,
                "job": wire::job(&job)
            }))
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
    // Untrusted JSON input must never self-approve a protected job.
    let spec = JobSpec {
        id: field("id")?,
        repository: field("repository")?,
        policy: resolve_job_policy(&trunk, &change, flag("is_fork")?),
        publishes: flag("publishes")?,
        approval_action_id: None,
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
