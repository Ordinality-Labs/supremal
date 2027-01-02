use std::env;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::process::ExitCode;

use forge_connect::runner_report::{
    Authorization, CurlTransport, Destination, Host, Outcome, publish,
};
use forge_core::ci_evidence::CheckBinding;
use forge_core::routing::TrustClass;
use forge_core::runner::{JobOutcome, JobStatus, RunnerStatus};
use forge_core::runner_report::{Conclusion, InvalidReport, Revision, RunnerReport, RunnerResult};
use forge_git::safe_git_command;
use forge_store::SqliteStore;
use forge_store::ci_evidence::CiScope;
use forge_store::runner::{RUNNER_CI_INSTANCE, RUNNER_CI_PROVIDER};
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
    let target_trust_class = optional_field(&target, "trust_class")?
        .map(parse_trust_class)
        .transpose()?;
    let target_check = optional_field(&target, "check")?;
    let result_conclusion = optional_field(&result, "conclusion")?
        .map(parse_conclusion)
        .transpose()?;
    let result_commit = optional_field(&result, "commit")?;
    let result_tree = optional_field(&result, "tree")?;
    let result_base = optional_field(&result, "base")?;
    let result_workflow = optional_field(&result, "workflow_digest")?;
    let result_attempt = match result.get("attempt") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n > 0)
                .ok_or("invalid runner attempt")?,
        ),
    };
    let log_url = field(&result, "log_url")?;
    let job_id = match (
        optional_field(&target, "job_id")?,
        optional_field(&result, "job_id")?,
    ) {
        (Some(from_target), Some(from_result)) if from_target != from_result => {
            return Err("target job_id does not match result job_id".into());
        }
        (Some(id), _) | (_, Some(id)) => id,
        (None, None) => return Err("missing or invalid job_id".into()),
    };
    let reference = field(&target, "current_ref")?;
    if !reference.starts_with("refs/") || reference.contains(['^', '~', ':', '@', '\n', '\r']) {
        return Err("current_ref must be a full Git ref".into());
    }
    let target_repo = field(&target, "repository")?;
    let destination = Destination::new(host, field(&target, "origin")?, target_repo)?;
    let destination = if let Some(source_ref) = target.get("source_ref") {
        destination.with_source_ref(source_ref.as_str().ok_or("invalid source_ref")?)?
    } else {
        destination
    };
    let repository = Path::new(field(&target, "git_dir")?);
    let commit = resolve(repository, &format!("{reference}^{{commit}}"))?;
    let tree = resolve(repository, &format!("{commit}^{{tree}}"))?;
    if result_commit.is_some_and(|claimed| claimed != commit)
        || result_tree.is_some_and(|claimed| claimed != tree)
    {
        return Err(InvalidReport::ReplacedRevision.into());
    }

    let store_path = match store_override {
        Some(path) => path,
        None => field(&target, "store")?,
    };
    if !Path::new(store_path).exists() {
        return Err("unknown runner job".into());
    }
    let mut store = SqliteStore::open(store_path)?;
    let job = store.get_runner_job(job_id)?.ok_or("unknown runner job")?;
    let repo_matches = if host == Host::GitHub {
        job.spec.repository.eq_ignore_ascii_case(target_repo)
    } else {
        job.spec.repository == target_repo
    };
    if !repo_matches {
        return Err("runner job repository does not match reporting target".into());
    }
    if !matches!(
        job.status,
        JobStatus::Completed
            | JobStatus::Failed
            | JobStatus::Infrastructure
            | JobStatus::Quota
            | JobStatus::Canceled
    ) {
        return Err("runner job is not finished".into());
    }
    let submission = job
        .result
        .as_ref()
        .ok_or("runner job has no recorded result")?;
    let runner_id = job
        .completed_runner_id
        .as_deref()
        .filter(|id| !id.is_empty())
        .ok_or("runner job has no verified executing runner")?;
    let completed_fence = job
        .completed_fence
        .ok_or("runner job has no verified completion fence")?;
    let attempt = u32::try_from(completed_fence)
        .ok()
        .filter(|n| *n > 0)
        .ok_or("invalid runner completion fence")?;
    if job.spec.commit_oid.is_empty()
        || job.spec.tree_oid.is_empty()
        || job.spec.base_oid.is_empty()
        || job.spec.workflow_digest.is_empty()
    {
        return Err("runner job is missing required revision or workflow bindings".into());
    }
    let runner = store
        .get_runner(runner_id)?
        .ok_or("unknown executing runner")?;
    if !matches!(
        runner.status,
        RunnerStatus::Approved | RunnerStatus::Draining
    ) {
        return Err("executing runner is not approved".into());
    }
    let verified_trust = job.spec.policy.effective.trust_class;
    if runner.trust_class != verified_trust {
        return Err("executing runner trust class does not match verified job".into());
    }
    if target_trust_class.is_some_and(|claimed| claimed != verified_trust) {
        return Err("target trust_class does not match verified job".into());
    }
    let check = match target_check {
        Some(requested) => {
            if !job
                .spec
                .policy
                .effective
                .checks
                .iter()
                .any(|allowed| allowed == requested)
            {
                return Err("target check does not match verified job".into());
            }
            requested
        }
        None => match job.spec.policy.effective.checks.as_slice() {
            [only] => only.as_str(),
            _ => return Err("missing or invalid check".into()),
        },
    };
    let conclusion = match submission.outcome {
        JobOutcome::Passed => Conclusion::Success,
        JobOutcome::Failed => Conclusion::Failure,
        JobOutcome::Canceled => Conclusion::Cancelled,
        JobOutcome::Infrastructure => Conclusion::Infrastructure,
        JobOutcome::Quota => Conclusion::Quota,
    };
    if result_conclusion.is_some_and(|claimed| claimed != conclusion) {
        return Err("result conclusion does not match verified job outcome".into());
    }
    if result_attempt.is_some_and(|claimed| claimed != attempt) {
        return Err("result attempt does not match verified job fence".into());
    }
    if result_commit.is_some_and(|claimed| claimed != job.spec.commit_oid)
        || result_tree.is_some_and(|claimed| claimed != job.spec.tree_oid)
        || result_base.is_some_and(|claimed| claimed != job.spec.base_oid)
        || result_workflow.is_some_and(|claimed| claimed != job.spec.workflow_digest)
    {
        return Err("result bindings do not match verified job".into());
    }
    let environment = job.spec.policy.effective.runner.environment_label();
    let expected = CheckBinding {
        tree: Some(job.spec.tree_oid.clone()),
        commit: Some(job.spec.commit_oid.clone()),
        base: Some(job.spec.base_oid.clone()),
        check: Some(check.into()),
        workflow_digest: Some(job.spec.workflow_digest.clone()),
        environment: Some(environment.clone()),
        reporter: Some(runner.id.clone()),
    };
    let evidence = store
        .list_ci_results(CiScope {
            provider: RUNNER_CI_PROVIDER,
            instance: RUNNER_CI_INSTANCE,
            repository: &job.spec.repository,
        })?
        .into_iter()
        .rev()
        .find(|item| {
            item.binding == expected
                && item.attempt == Some(attempt)
                && item.conclusion.as_deref() == Some(conclusion.as_str())
        })
        .ok_or("missing verified CI result for runner job")?;
    let report = RunnerReport::new(
        RunnerResult {
            tested: Revision {
                commit: &job.spec.commit_oid,
                tree: &job.spec.tree_oid,
            },
            base: &job.spec.base_oid,
            workflow_digest: &job.spec.workflow_digest,
            environment: &environment,
            reporter: &runner.id,
            check,
            attempt,
            conclusion,
            log_url,
        },
        Revision {
            commit: &commit,
            tree: &tree,
        },
        verified_trust,
    )?;
    if conclusion == Conclusion::Success {
        let live_expected = CheckBinding {
            tree: Some(tree.clone()),
            commit: Some(commit.clone()),
            ..expected
        };
        if !report.satisfies(&evidence, &live_expected, verified_trust) {
            return Err("runner report does not satisfy verified CI evidence".into());
        }
    }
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
    Ok(publish(
        &mut store,
        &mut CurlTransport,
        &destination,
        auth,
        &report,
    )?)
}

fn parse_trust_class(value: &str) -> Result<TrustClass, &'static str> {
    match value {
        "untrusted" => Ok(TrustClass::Untrusted),
        "trusted" => Ok(TrustClass::Trusted),
        "protected" => Ok(TrustClass::Protected),
        _ => Err("unknown runner trust class"),
    }
}

fn parse_conclusion(value: &str) -> Result<Conclusion, &'static str> {
    match value {
        "success" => Ok(Conclusion::Success),
        "failure" => Ok(Conclusion::Failure),
        "cancelled" => Ok(Conclusion::Cancelled),
        "infrastructure" => Ok(Conclusion::Infrastructure),
        "quota" => Ok(Conclusion::Quota),
        _ => Err("unknown runner result conclusion"),
    }
}

fn optional_field<'a>(data: &'a Value, name: &str) -> Result<Option<&'a str>, String> {
    match data.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_str()
            .filter(|s| !s.is_empty())
            .map(Some)
            .ok_or_else(|| format!("invalid {name}")),
    }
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
