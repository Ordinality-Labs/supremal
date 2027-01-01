use std::env;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::process::{Command, ExitCode};

use forge_connect::runner_report::{
    Authorization, CurlTransport, Destination, Host, Outcome, publish,
};
use forge_core::routing::TrustClass;
use forge_core::runner::{JobOutcome, JobStatus};
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::SqliteStore;
use serde_json::{Value, json};

use crate::runner::Options;
use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json};

const USAGE: &str = "Usage: sup runner report <target.json> <result.json> [--store PATH] [--json]";

enum ReportOutcome {
    Delivered,
    AlreadyDelivered,
    Superseded,
    Verified,
}

impl From<Outcome> for ReportOutcome {
    fn from(outcome: Outcome) -> Self {
        match outcome {
            Outcome::Delivered => Self::Delivered,
            Outcome::AlreadyDelivered => Self::AlreadyDelivered,
            Outcome::Superseded => Self::Superseded,
        }
    }
}

pub(crate) fn run(options: Option<Options<'_>>, json: bool) -> ExitCode {
    let Some(Options { store, positional }) = options else {
        return usage(json);
    };
    let [target, result] = positional.as_slice() else {
        return usage(json);
    };
    match report(Path::new(target), Path::new(result), store) {
        Ok(outcome) => {
            let (status, message) = match outcome {
                ReportOutcome::Delivered => ("delivered", "runner result delivered"),
                ReportOutcome::AlreadyDelivered => {
                    ("already_delivered", "runner result already delivered")
                }
                ReportOutcome::Superseded => {
                    ("superseded", "runner result superseded by a later attempt")
                }
                ReportOutcome::Verified => ("verified", "runner result verified"),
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

fn report(
    target: &Path,
    result: &Path,
    store_override: Option<&str>,
) -> Result<ReportOutcome, Box<dyn std::error::Error>> {
    let target = read(target, "reporting target")?;
    let result = read(result, "runner result")?;
    let has_job_id = target.get("job_id").is_some_and(|v| !v.is_null());
    let has_current_ref = target.get("current_ref").is_some_and(|v| !v.is_null());
    if has_job_id && has_current_ref {
        return Err("reporting target cannot specify both job_id and current_ref".into());
    }
    if has_job_id {
        return report_from_job(&target, &result, store_override);
    }
    report_from_ref(&target, &result, store_override)
}

fn report_from_job(
    target: &Value,
    result: &Value,
    store_override: Option<&str>,
) -> Result<ReportOutcome, Box<dyn std::error::Error>> {
    let job_id = field(target, "job_id")?;
    let conclusion = parse_conclusion(field(result, "conclusion")?)?;
    let attempt = parse_attempt(result)?;
    let store_path = match store_override {
        Some(path) => path,
        None => match target.get("store") {
            Some(Value::String(path)) if !path.is_empty() => path.as_str(),
            None | Some(Value::Null) => DEFAULT_STORE_PATH,
            _ => return Err("missing or invalid store".into()),
        },
    };
    let will_publish = target.get("host").is_some_and(|v| !v.is_null());
    let mut store = if will_publish {
        SqliteStore::open(store_path)?
    } else {
        SqliteStore::open_readonly(store_path)?
    };
    let job = store.get_runner_job(job_id)?.ok_or("unknown runner job")?;
    if !matches!(job.status, JobStatus::Completed | JobStatus::Failed) {
        return Err("runner job is not finished".into());
    }
    let recorded_result = job
        .result
        .as_ref()
        .ok_or("runner job has no recorded result")?;
    let candidate = job
        .spec
        .candidate
        .as_ref()
        .ok_or("runner job has no candidate binding")?;
    let authoritative_trust = job.spec.policy.effective.trust_class;
    if let Some(raw_trust) = target.get("trust_class").filter(|v| !v.is_null()) {
        let requested_trust =
            parse_trust_class(raw_trust.as_str().ok_or("missing or invalid trust_class")?)?;
        if requested_trust != authoritative_trust {
            return Err("trust_class does not match runner job".into());
        }
    }
    if let Some(raw_repo) = target.get("repository").filter(|v| !v.is_null()) {
        let requested_repo = raw_repo.as_str().ok_or("missing or invalid repository")?;
        if requested_repo != job.spec.repository {
            return Err("repository does not match runner job".into());
        }
    }
    let check = match target.get("check").filter(|v| !v.is_null()) {
        Some(raw) => raw.as_str().ok_or("missing or invalid check")?,
        None if job.spec.policy.effective.checks.len() == 1 => {
            job.spec.policy.effective.checks[0].as_str()
        }
        None => return Err("missing or invalid check".into()),
    };
    if !job
        .spec
        .policy
        .effective
        .checks
        .iter()
        .any(|configured| configured == check)
    {
        return Err("check is not part of the runner job".into());
    }
    let authoritative_attempt =
        u32::try_from(job.current_fence).map_err(|_| "invalid runner job fence")?;
    if authoritative_attempt == 0 || attempt != authoritative_attempt {
        return Err("attempt does not match runner job fence".into());
    }
    let expected_conclusion = match recorded_result.outcome {
        JobOutcome::Passed => Conclusion::Success,
        JobOutcome::Failed | JobOutcome::Infrastructure | JobOutcome::Quota => Conclusion::Failure,
        JobOutcome::Canceled => Conclusion::Cancelled,
    };
    if conclusion != expected_conclusion {
        return Err("conclusion does not match runner job outcome".into());
    }
    let report = RunnerReport::new(
        RunnerResult {
            tested: Revision {
                commit: field(result, "commit")?,
                tree: field(result, "tree")?,
            },
            check,
            attempt,
            conclusion,
            log_url: field(result, "log_url")?,
        },
        Revision {
            commit: &candidate.commit,
            tree: &candidate.tree,
        },
        authoritative_trust,
    )?;
    if !will_publish {
        return Ok(ReportOutcome::Verified);
    }
    publish_to_host(&mut store, target, &job.spec.repository, &report)
}

fn report_from_ref(
    target: &Value,
    result: &Value,
    store_override: Option<&str>,
) -> Result<ReportOutcome, Box<dyn std::error::Error>> {
    let trust_class = parse_trust_class(field(target, "trust_class")?)?;
    let conclusion = parse_conclusion(field(result, "conclusion")?)?;
    let reference = field(target, "current_ref")?;
    if !reference.starts_with("refs/") || reference.contains(['^', '~', ':', '@', '\n', '\r']) {
        return Err("current_ref must be a full Git ref".into());
    }
    let attempt = parse_attempt(result)?;
    let repository = Path::new(field(target, "git_dir")?);
    let commit = resolve(repository, &format!("{reference}^{{commit}}"))?;
    let tree = resolve(repository, &format!("{commit}^{{tree}}"))?;
    let report = RunnerReport::new(
        RunnerResult {
            tested: Revision {
                commit: field(result, "commit")?,
                tree: field(result, "tree")?,
            },
            check: field(target, "check")?,
            attempt,
            conclusion,
            log_url: field(result, "log_url")?,
        },
        Revision {
            commit: &commit,
            tree: &tree,
        },
        trust_class,
    )?;
    let repo_name = field(target, "repository")?;
    let store = match store_override {
        Some(path) => path,
        None => field(target, "store")?,
    };
    let mut store = SqliteStore::open(store)?;
    publish_to_host(&mut store, target, repo_name, &report)
}

fn publish_to_host(
    store: &mut SqliteStore,
    target: &Value,
    repository: &str,
    report: &RunnerReport<'_>,
) -> Result<ReportOutcome, Box<dyn std::error::Error>> {
    let host = match field(target, "host")? {
        "github" => Host::GitHub,
        "gitlab" => Host::GitLab,
        "forgejo" | "gitea" => Host::Forgejo,
        _ => return Err("unknown runner result host".into()),
    };
    let destination = Destination::new(host, field(target, "origin")?, repository)?;
    let destination = if let Some(source_ref) = target.get("source_ref") {
        destination.with_source_ref(source_ref.as_str().ok_or("invalid source_ref")?)?
    } else {
        destination
    };
    let token = env::var(match host {
        Host::GitHub => "SUP_GITHUB_APP_JWT",
        Host::GitLab => "SUP_GITLAB_REPORT_TOKEN",
        Host::Forgejo => "SUP_FORGEJO_REPORT_TOKEN",
    })
    .unwrap_or_default();
    let auth = match host {
        Host::GitHub => Authorization::GitHubApp {
            installation_id: target["installation_id"].as_u64().unwrap_or_default(),
            jwt: &token,
        },
        Host::GitLab => Authorization::GitLabToken(&token),
        Host::Forgejo => Authorization::ForgejoToken(&token),
    };
    Ok(publish(store, &mut CurlTransport, &destination, auth, report)?.into())
}

fn parse_trust_class(value: &str) -> Result<TrustClass, Box<dyn std::error::Error>> {
    match value {
        "untrusted" => Ok(TrustClass::Untrusted),
        "trusted" => Ok(TrustClass::Trusted),
        "protected" => Ok(TrustClass::Protected),
        _ => Err("unknown runner trust class".into()),
    }
}

fn parse_conclusion(value: &str) -> Result<Conclusion, Box<dyn std::error::Error>> {
    match value {
        "success" => Ok(Conclusion::Success),
        "failure" => Ok(Conclusion::Failure),
        "cancelled" => Ok(Conclusion::Cancelled),
        _ => Err("unknown runner result conclusion".into()),
    }
}

fn parse_attempt(result: &Value) -> Result<u32, Box<dyn std::error::Error>> {
    result["attempt"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| "invalid runner attempt".into())
}

fn resolve(repository: &Path, revision: &str) -> Result<String, Box<dyn std::error::Error>> {
    let output = Command::new("git")
        .current_dir(repository)
        .args([
            "--no-replace-objects",
            "rev-parse",
            "--verify",
            "--end-of-options",
            revision,
        ])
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
