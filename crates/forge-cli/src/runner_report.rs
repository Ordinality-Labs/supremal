use std::env;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::process::{Command, ExitCode};

use forge_connect::runner_report::{
    Authorization, CurlTransport, Destination, Host, Outcome, publish,
};
use forge_core::ci_evidence::CheckBinding;
use forge_core::routing::TrustClass;
use forge_core::runner::JobStatus;
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::SqliteStore;
use serde_json::{Value, json};

use crate::runner::Options;
use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json};

const USAGE: &str = "Usage: sup runner report <target.json> <result.json> [--store PATH] [--json]";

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

fn report(
    target: &Path,
    result: &Path,
    store_override: Option<&str>,
) -> Result<Outcome, Box<dyn std::error::Error>> {
    let target = read(target, "reporting target")?;
    let result = read(result, "runner result")?;
    let host = match field(&target, "host")? {
        "github" => Host::GitHub,
        "gitlab" => Host::GitLab,
        "forgejo" | "gitea" => Host::Forgejo,
        _ => return Err("unknown runner result host".into()),
    };
    let trust_class = match field(&target, "trust_class")? {
        "untrusted" => TrustClass::Untrusted,
        "trusted" => TrustClass::Trusted,
        "protected" => TrustClass::Protected,
        _ => return Err("unknown runner trust class".into()),
    };
    let conclusion = match field(&result, "conclusion")? {
        "success" => Conclusion::Success,
        "failure" => Conclusion::Failure,
        "cancelled" => Conclusion::Cancelled,
        _ => return Err("unknown runner result conclusion".into()),
    };
    let reference = field(&target, "current_ref")?;
    if !reference.starts_with("refs/") || reference.contains(['^', '~', ':', '@', '\n', '\r']) {
        return Err("current_ref must be a full Git ref".into());
    }
    let attempt = result["attempt"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("invalid runner attempt")?;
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
    let report = RunnerReport::new(
        RunnerResult {
            tested: Revision {
                commit: field(&result, "commit")?,
                tree: field(&result, "tree")?,
            },
            check: field(&target, "check")?,
            attempt,
            conclusion,
            log_url: field(&result, "log_url")?,
        },
        Revision {
            commit: &commit,
            tree: &tree,
        },
        trust_class,
    )?;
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
    let store_path = match store_override {
        Some(path) => path,
        None => field(&target, "store")?,
    };
    let mut store = SqliteStore::open(store_path)?;
    let job_id = target
        .get("job_id")
        .or_else(|| result.get("job_id"))
        .and_then(Value::as_str);
    let check_name = field(&target, "check")?;
    let repository_name = field(&target, "repository")?;
    let (verified_job, evidence) = store
        .find_verified_runner_evidence(forge_store::runner::VerifiedEvidenceQuery {
            job_id,
            repository: repository_name,
            commit: field(&result, "commit")?,
            tree: field(&result, "tree")?,
            check: check_name,
            attempt,
            trust_class,
        })?
        .ok_or("no verified runner job and trusted CI evidence found in store")?;
    let expected_binding = CheckBinding {
        tree: Some(verified_job.spec.binding.tree.clone()),
        commit: Some(verified_job.spec.binding.commit.clone()),
        base: Some(verified_job.spec.binding.base.clone()),
        check: Some(check_name.to_owned()),
        workflow_digest: Some(verified_job.spec.binding.workflow_digest.clone()),
        environment: Some(verified_job.spec.binding.environment.clone()),
        reporter: evidence.binding.reporter.clone(),
    };
    match conclusion {
        Conclusion::Success => {
            if verified_job.status != JobStatus::Completed
                || !report.satisfies(&evidence, &expected_binding, trust_class)
            {
                return Err(
                    "stored CI evidence does not satisfy runner report policy requirements".into(),
                );
            }
        }
        Conclusion::Failure | Conclusion::Cancelled => {
            if verified_job.status != JobStatus::Failed
                || evidence.conclusion.as_deref() != Some(conclusion.as_str())
                || evidence.binding != expected_binding
            {
                return Err(
                    "stored CI evidence does not match reported non-passing outcome".into(),
                );
            }
        }
    }
    Ok(publish(
        &mut store,
        &mut CurlTransport,
        &destination,
        auth,
        &report,
    )?)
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
