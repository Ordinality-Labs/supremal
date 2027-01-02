use std::env;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::process::ExitCode;

use forge_connect::RateBudget;
use forge_connect::runner_report::{
    Authorization, CurlTransport, Destination, GitHubAppSession, Host, Outcome, publish,
};
use forge_core::routing::TrustClass;
use forge_core::runner::{JobOutcome, JobStatus};
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_git::safe_git_command;
use forge_store::SqliteStore;
use serde_json::{Value, json};

use crate::runner::Options;
use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json};

const USAGE: &str = "Usage: sup runner report <target.json> (<result.json> | <job_id> <fence>) [--store PATH] [--json]";

pub(crate) fn run(options: Option<Options<'_>>, json: bool) -> ExitCode {
    let Some(Options {
        store,
        cost_micro_usd,
        net_micro_usd,
        log_url,
        positional,
    }) = options
    else {
        return usage(json);
    };
    if cost_micro_usd.is_some() || net_micro_usd.is_some() || log_url.is_some() {
        return usage(json);
    }
    let outcome = match positional.as_slice() {
        [target, result] => report_from_files(Path::new(target), Path::new(result), store),
        [target, job_id, fence] => {
            let Ok(fence) = fence.parse::<u64>() else {
                return usage(json);
            };
            report_from_job(Path::new(target), job_id, fence, store)
        }
        _ => return usage(json),
    };
    match outcome {
        Ok(outcome) => {
            let (status, message) = match outcome {
                Outcome::Delivered => ("delivered", "runner result delivered"),
                Outcome::AlreadyDelivered => {
                    ("already_delivered", "runner result already delivered")
                }
                Outcome::Superseded => {
                    ("superseded", "runner result superseded by a later attempt")
                }
            };
            if json {
                emit_json("runner", true, &json!({"outcome": status}).to_string());
            } else {
                println!("{message}");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            if json {
                let error = forge_server::views::redact_secrets(&error.to_string());
                emit_json("runner", false, &json!({"error": error}).to_string());
            } else {
                eprintln!("sup runner report: {error}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn usage(json: bool) -> ExitCode {
    if json {
        emit_json("runner", false, &json!({"error": USAGE}).to_string());
    } else {
        eprintln!("{USAGE}");
    }
    ExitCode::from(EXIT_USAGE)
}

struct TargetConfig {
    host: Host,
    destination: Destination,
    installation_id: u64,
    commit: String,
    tree: String,
    store_path: String,
    check: Option<String>,
    trust_class: Option<TrustClass>,
    job_id: Option<String>,
    fence: Option<u64>,
    log_url: Option<String>,
}

fn parse_target(
    target_path: &Path,
    store_override: Option<&str>,
) -> Result<TargetConfig, Box<dyn std::error::Error>> {
    let target = read(target_path, "reporting target")?;
    let host = match field(&target, "host")? {
        "github" => Host::GitHub,
        "gitlab" => Host::GitLab,
        "forgejo" | "gitea" => Host::Forgejo,
        _ => return Err("unknown runner result host".into()),
    };
    let trust_class = match target.get("trust_class") {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_str() {
            Some("untrusted") => Some(TrustClass::Untrusted),
            Some("trusted") => Some(TrustClass::Trusted),
            Some("protected") => Some(TrustClass::Protected),
            _ => return Err("unknown runner trust class".into()),
        },
    };
    let reference = field(&target, "current_ref")?;
    if !reference.starts_with("refs/") || reference.contains(['^', '~', ':', '@', '\n', '\r']) {
        return Err("current_ref must be a full Git ref".into());
    }
    let destination = Destination::new(
        host,
        field(&target, "origin")?,
        field(&target, "repository")?,
    )?;
    let destination = if let Some(source_ref) = target.get("source_ref") {
        destination.with_source_ref(source_ref.as_str().ok_or("invalid source_ref")?)?
    } else {
        destination
    };
    let repository = Path::new(field(&target, "git_dir")?);
    let commit = resolve(repository, &format!("{reference}^{{commit}}"))?;
    let tree = resolve(repository, &format!("{commit}^{{tree}}"))?;
    let store_path = match store_override {
        Some(path) => path.to_owned(),
        None => field(&target, "store")?.to_owned(),
    };
    let check = match target.get("check") {
        None | Some(Value::Null) => None,
        Some(value) => Some(value.as_str().ok_or("invalid check")?.to_owned()),
    };
    let job_id = match target.get("job_id") {
        None | Some(Value::Null) => None,
        Some(value) => Some(value.as_str().ok_or("invalid job_id")?.to_owned()),
    };
    let fence = match target.get("fence") {
        None | Some(Value::Null) => None,
        Some(value) => Some(value.as_u64().ok_or("invalid runner fence")?),
    };
    let log_url = match target.get("log_url") {
        None | Some(Value::Null) => None,
        Some(value) => Some(value.as_str().ok_or("invalid log_url")?.to_owned()),
    };
    Ok(TargetConfig {
        host,
        destination,
        installation_id: target["installation_id"].as_u64().unwrap_or_default(),
        commit,
        tree,
        store_path,
        check,
        trust_class,
        job_id,
        fence,
        log_url,
    })
}

fn report_from_files(
    target_path: &Path,
    result_path: &Path,
    store_override: Option<&str>,
) -> Result<Outcome, Box<dyn std::error::Error>> {
    let target = parse_target(target_path, store_override)?;
    let result = read(result_path, "runner result")?;
    let conclusion = match field(&result, "conclusion")? {
        "success" => Conclusion::Success,
        "failure" => Conclusion::Failure,
        "cancelled" => Conclusion::Cancelled,
        _ => return Err("unknown runner result conclusion".into()),
    };
    let attempt = result["attempt"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("invalid runner attempt")?;
    let tested_commit = field(&result, "commit")?;
    let tested_tree = field(&result, "tree")?;
    if tested_commit != target.commit || tested_tree != target.tree {
        return Err("tested commit or tree is not the current revision".into());
    }
    let job_id = match result.get("job_id") {
        Some(value) if !value.is_null() => value.as_str().ok_or("invalid job_id")?.to_owned(),
        _ => target.job_id.clone().ok_or("missing or invalid job_id")?,
    };
    let fence = match result.get("fence") {
        Some(value) if !value.is_null() => value.as_u64().ok_or("invalid runner fence")?,
        _ => target.fence.unwrap_or(u64::from(attempt)),
    };
    let log_url = field(&result, "log_url")?;

    let mut store = SqliteStore::open(&target.store_path)?;
    let job = store.get_runner_job(&job_id)?.ok_or("unknown runner job")?;
    if !matches!(job.status, JobStatus::Completed | JobStatus::Failed) {
        return Err("runner job is not finished".into());
    }
    if job.spec.commit_oid.is_none() || job.spec.tree_oid.is_none() {
        return Err("runner job lacks verified revision binding".into());
    }
    let verified_trust = job.spec.policy.effective.trust_class;
    if let Some(expected_trust) = target.trust_class
        && expected_trust != verified_trust
    {
        return Err("target trust_class does not match verified job policy".into());
    }
    let verified_check =
        resolve_verified_check(&job.spec.policy.effective.checks, target.check.as_deref())?;
    let report = RunnerReport::new(
        RunnerResult {
            tested: Revision {
                commit: tested_commit,
                tree: tested_tree,
            },
            check: verified_check,
            attempt,
            conclusion,
            log_url,
        },
        Revision {
            commit: &target.commit,
            tree: &target.tree,
        },
        verified_trust,
    )?;
    deliver(&mut store, &target, &report, &job_id, fence)
}

fn report_from_job(
    target_path: &Path,
    job_id: &str,
    fence: u64,
    store_override: Option<&str>,
) -> Result<Outcome, Box<dyn std::error::Error>> {
    let target = parse_target(target_path, store_override)?;
    let mut store = SqliteStore::open(&target.store_path)?;
    let job = store.get_runner_job(job_id)?.ok_or("unknown runner job")?;
    if !matches!(job.status, JobStatus::Completed | JobStatus::Failed) {
        return Err("runner job is not finished".into());
    }
    let (Some(commit_oid), Some(tree_oid)) =
        (job.spec.commit_oid.as_deref(), job.spec.tree_oid.as_deref())
    else {
        return Err("runner job lacks verified revision binding".into());
    };
    let submission = job
        .result
        .as_ref()
        .ok_or("runner job has no recorded result")?;
    let conclusion = match submission.outcome {
        JobOutcome::Passed => Conclusion::Success,
        JobOutcome::Failed | JobOutcome::Infrastructure | JobOutcome::Quota => Conclusion::Failure,
        JobOutcome::Canceled => Conclusion::Cancelled,
    };
    let log_url = submission
        .log_url
        .as_deref()
        .or(target.log_url.as_deref())
        .ok_or("runner job result is missing log_url")?;
    let attempt = u32::try_from(fence).map_err(|_| "invalid runner fence")?;
    let verified_trust = job.spec.policy.effective.trust_class;
    if let Some(expected_trust) = target.trust_class
        && expected_trust != verified_trust
    {
        return Err("target trust_class does not match verified job policy".into());
    }
    let verified_check =
        resolve_verified_check(&job.spec.policy.effective.checks, target.check.as_deref())?;
    let report = RunnerReport::new(
        RunnerResult {
            tested: Revision {
                commit: commit_oid,
                tree: tree_oid,
            },
            check: verified_check,
            attempt,
            conclusion,
            log_url,
        },
        Revision {
            commit: &target.commit,
            tree: &target.tree,
        },
        verified_trust,
    )?;
    deliver(&mut store, &target, &report, job_id, fence)
}

fn resolve_verified_check<'a>(
    policy_checks: &'a [String],
    requested: Option<&str>,
) -> Result<&'a str, Box<dyn std::error::Error>> {
    match requested {
        Some(requested) => policy_checks
            .iter()
            .find(|check| check.as_str() == requested)
            .map(String::as_str)
            .ok_or_else(|| "check is not authorized by verified job policy".into()),
        None => policy_checks
            .first()
            .map(String::as_str)
            .ok_or_else(|| "verified job policy has no checks".into()),
    }
}

fn deliver(
    store: &mut SqliteStore,
    target: &TargetConfig,
    report: &RunnerReport<'_>,
    job_id: &str,
    fence: u64,
) -> Result<Outcome, Box<dyn std::error::Error>> {
    let token = env::var(match target.host {
        Host::GitHub => "SUP_GITHUB_APP_JWT",
        Host::GitLab => "SUP_GITLAB_REPORT_TOKEN",
        Host::Forgejo => "SUP_FORGEJO_REPORT_TOKEN",
    })
    .unwrap_or_default();
    let auth = match target.host {
        Host::GitHub => Authorization::GitHubApp {
            installation_id: target.installation_id,
            jwt: &token,
        },
        Host::GitLab => Authorization::GitLabToken(&token),
        Host::Forgejo => Authorization::ForgejoToken(&token),
    };
    let now_ms = forge_server::claims::now_ms();
    let mut session = GitHubAppSession::new();
    let mut budget = RateBudget::default_at(now_ms);
    Ok(publish(
        store,
        &mut CurlTransport,
        &target.destination,
        auth,
        report,
        job_id,
        fence,
        &mut session,
        &mut budget,
        now_ms,
    )?)
}

fn resolve(repository: &Path, revision: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut cmd = safe_git_command(
        Some(repository),
        &[
            "--no-replace-objects",
            "rev-parse",
            "--verify",
            "--end-of-options",
            revision,
        ],
        None,
        false,
    );
    for (key, _) in env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            cmd.env_remove(key);
        }
    }
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let output = cmd
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()?;
    if !output.status.success() {
        return Err("could not resolve the current Git revision or tree".into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().into())
}

fn read(path: &Path, kind: &str) -> Result<Value, String> {
    let file = File::open(path).map_err(|error| format!("could not open {kind}: {error}"))?;
    serde_json::from_reader(BufReader::new(file)).map_err(|_| format!("invalid {kind} JSON"))
}

fn field<'a>(data: &'a Value, field: &str) -> Result<&'a str, String> {
    data[field]
        .as_str()
        .ok_or_else(|| format!("missing or invalid {field}"))
}
