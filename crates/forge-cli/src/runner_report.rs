use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_connect::SystemSecretStore;
use forge_connect::TransportError;
use forge_connect::azure_devops::{AzCliTokenProvider, AzureCredential, AzureTokenProvider};
use forge_connect::runner_report::{
    CurlTransport, Destination, Host, OwnedAuthorization, PipelineOutcome, PipelinePublishResult,
    RunnerReportTransport, publish_via_pipeline,
};
use forge_core::action::{ActionActors, ActionPreview};
use forge_core::routing::TrustClass;
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::SqliteStore;
use forge_store::roles::SecretStore;
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

const USAGE: &str = "Usage: sup runner report <target.json> <result.json> [--store PATH] [--grant GRANT_ID] [--actor ACTOR] [--account ACCOUNT] [--credential-key KEY] [--preview] [--confirm] [--json]";

struct ReportOptions<'a> {
    target: &'a str,
    result: &'a str,
    store: Option<&'a str>,
    grant: Option<&'a str>,
    actor: Option<&'a str>,
    account: Option<&'a str>,
    credential_key: Option<&'a str>,
    preview_only: bool,
}

fn parse_report_options(args: &[String]) -> Option<ReportOptions<'_>> {
    let mut store = None;
    let mut grant = None;
    let mut actor = None;
    let mut account = None;
    let mut credential_key = None;
    let mut preview_only = false;
    let mut confirm = false;
    let mut positional = Vec::new();
    let mut flags = true;
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        match arg {
            "--" if flags => flags = false,
            "--json" if flags => {}
            "--preview" if flags && !preview_only => preview_only = true,
            "--confirm" if flags && !confirm => confirm = true,
            "--store" if flags && store.is_none() => {
                store = Some(
                    iter.next()
                        .filter(|v| !v.is_empty() && !v.starts_with("--"))?,
                );
            }
            "--grant" if flags && grant.is_none() => {
                grant = Some(
                    iter.next()
                        .filter(|v| !v.is_empty() && !v.starts_with("--"))?,
                );
            }
            "--actor" if flags && actor.is_none() => {
                actor = Some(
                    iter.next()
                        .filter(|v| !v.is_empty() && !v.starts_with("--"))?,
                );
            }
            "--account" if flags && account.is_none() => {
                account = Some(
                    iter.next()
                        .filter(|v| !v.is_empty() && !v.starts_with("--"))?,
                );
            }
            "--credential-key" if flags && credential_key.is_none() => {
                credential_key = Some(
                    iter.next()
                        .filter(|v| !v.is_empty() && !v.starts_with("--"))?,
                );
            }
            arg if flags && arg.starts_with("--") => return None,
            value => positional.push(value),
        }
    }
    if preview_only && confirm {
        return None;
    }
    let [target, result] = positional.as_slice() else {
        return None;
    };
    Some(ReportOptions {
        target,
        result,
        store,
        grant,
        actor,
        account,
        credential_key,
        preview_only,
    })
}

pub(crate) fn run(args: &[String], json_mode: bool) -> ExitCode {
    let Some(options) = parse_report_options(args) else {
        return usage(json_mode);
    };
    match execute(&options, json_mode) {
        Ok(ReportRun::Preview(preview)) => {
            if json_mode {
                emit_json(
                    "runner",
                    true,
                    &json!({
                        "outcome": "preview",
                        "preview": preview_json(&preview),
                    })
                    .to_string(),
                );
            } else {
                print_preview(&preview);
            }
            ExitCode::from(EXIT_OK)
        }
        Ok(ReportRun::Executed(result)) => emit_result(*result, json_mode),
        Err(error) => {
            let error = redact_secrets(&error.to_string());
            if json_mode {
                emit_json("runner", false, &json!({"error": error}).to_string());
            } else {
                eprintln!("sup runner report: {error}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn emit_result(result: PipelinePublishResult, json_mode: bool) -> ExitCode {
    let action_id = result.action.as_ref().map(|a| a.id.as_str());
    match &result.outcome {
        PipelineOutcome::Delivered
        | PipelineOutcome::AlreadyDelivered
        | PipelineOutcome::Superseded => {
            let (status, message) = match &result.outcome {
                PipelineOutcome::Delivered => ("delivered", "runner result delivered"),
                PipelineOutcome::AlreadyDelivered => {
                    ("already_delivered", "runner result already delivered")
                }
                PipelineOutcome::Superseded => {
                    ("superseded", "runner result superseded by a later attempt")
                }
                _ => unreachable!(),
            };
            if json_mode {
                emit_json(
                    "runner",
                    true,
                    &json!({
                        "outcome": status,
                        "action_id": action_id,
                        "preview": preview_json(&result.preview),
                    })
                    .to_string(),
                );
            } else {
                println!("{message}");
            }
            ExitCode::from(EXIT_OK)
        }
        PipelineOutcome::Refused(reason)
        | PipelineOutcome::SupersededAction(reason)
        | PipelineOutcome::Unconfirmed(reason) => {
            let status = match &result.outcome {
                PipelineOutcome::Refused(_) => "refused",
                PipelineOutcome::SupersededAction(_) => "superseded",
                PipelineOutcome::Unconfirmed(_) => "unconfirmed",
                _ => unreachable!(),
            };
            let reason = redact_secrets(reason);
            if json_mode {
                emit_json(
                    "runner",
                    false,
                    &json!({
                        "outcome": status,
                        "action_id": action_id,
                        "preview": preview_json(&result.preview),
                        "error": reason,
                    })
                    .to_string(),
                );
            } else {
                eprintln!("sup runner report: {reason}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn preview_json(preview: &ActionPreview) -> Value {
    json!({
        "account": redact_secrets(&preview.account),
        "repository": redact_secrets(&preview.target.repository),
        "subject": redact_secrets(&preview.target.subject),
        "expected_revision": preview.expected_revision,
        "effect": redact_secrets(&preview.effect),
        "cost": preview.cost,
        "action_class": preview.action_class.as_str(),
        "action_kind": preview.action_kind.as_str(),
        "idempotency_key": preview.idempotency_key,
    })
}

fn print_preview(preview: &ActionPreview) {
    println!(
        "Preview [{} {}]: account={} target={}:{} revision={} effect={} cost={}",
        preview.action_class.as_str(),
        preview.action_kind.as_str(),
        redact_secrets(&preview.account),
        redact_secrets(&preview.target.repository),
        redact_secrets(&preview.target.subject),
        preview.expected_revision,
        redact_secrets(&preview.effect),
        preview.cost,
    );
}

fn usage(json_mode: bool) -> ExitCode {
    if json_mode {
        emit_json("runner", false, &json!({"error": USAGE}).to_string());
    } else {
        eprintln!("{USAGE}");
    }
    ExitCode::from(EXIT_USAGE)
}

enum ReportRun {
    Preview(ActionPreview),
    Executed(Box<PipelinePublishResult>),
}

fn execute(
    options: &ReportOptions<'_>,
    json_mode: bool,
) -> Result<ReportRun, Box<dyn std::error::Error>> {
    let target = read(Path::new(options.target), "reporting target")?;
    let result = read(Path::new(options.result), "runner result")?;
    let host = match field(&target, "host")? {
        "github" => Host::GitHub,
        "gitlab" => Host::GitLab,
        "forgejo" | "gitea" => Host::Forgejo,
        "azure-devops" | "azure_devops" => Host::AzureDevOps,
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
    let repository = PathBuf::from(field(&target, "git_dir")?);
    let commit = resolve(&repository, &format!("{reference}^{{commit}}"))?;
    let tree = resolve(&repository, &format!("{commit}^{{tree}}"))?;
    let reporter = optional_field(&result, "reporter")
        .or_else(|| optional_field(&target, "reporter"))
        .ok_or("missing or invalid reporter")?;
    let report = RunnerReport::new(
        RunnerResult {
            tested: Revision {
                commit: field(&result, "commit")?,
                tree: field(&result, "tree")?,
            },
            base: field(&result, "base")?,
            check: field(&target, "check")?,
            workflow_digest: field(&result, "workflow_digest")?,
            environment: field(&result, "environment")?,
            reporter,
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

    let account = options
        .account
        .or_else(|| optional_field(&target, "account"))
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{}:{}", destination.host().as_str(), destination.origin()));
    let actor = options
        .actor
        .or_else(|| optional_field(&target, "actor"))
        .unwrap_or("local operator")
        .to_owned();
    let agent = optional_field(&target, "agent").map(str::to_owned);
    let grant_id = options
        .grant
        .or_else(|| optional_field(&target, "grant_id"))
        .map(str::to_owned);
    let credential_key = options
        .credential_key
        .or_else(|| optional_field(&target, "credential_key"))
        .map(str::to_owned)
        .unwrap_or_else(|| {
            format!(
                "runner-report:{}:{}:{}",
                destination.host().as_str(),
                destination.origin(),
                destination.repository()
            )
        });
    let installation_id = target["installation_id"].as_u64().unwrap_or_default();

    let repo_for_recheck = repository.clone();
    let ref_for_recheck = reference.to_owned();
    let adapter = RunnerReportTransport::new(
        &destination,
        &report,
        account.clone(),
        CurlTransport,
        move || load_authorization(host, &credential_key, installation_id),
        move || {
            let live_commit = resolve(&repo_for_recheck, &format!("{ref_for_recheck}^{{commit}}"))
                .map_err(|err| TransportError::Failed(err.to_string()))?;
            let live_tree = resolve(&repo_for_recheck, &format!("{live_commit}^{{tree}}"))
                .map_err(|err| TransportError::Failed(err.to_string()))?;
            Ok(format!("{live_commit}:{live_tree}"))
        },
    );

    let preview = adapter.preview();
    if options.preview_only {
        return Ok(ReportRun::Preview(preview));
    }
    if !json_mode {
        print_preview(&preview);
    }

    let store_path = match options.store {
        Some(path) => path,
        None => field(&target, "store")?,
    };
    let mut store = SqliteStore::open(store_path)?;
    let actors = ActionActors {
        initiator: actor,
        agent,
        executor: "sup runner report".to_owned(),
        account,
    };
    let published = publish_via_pipeline(&mut store, &adapter, actors, grant_id, now_ms()?)?;
    Ok(ReportRun::Executed(Box::new(published)))
}

fn load_authorization(
    host: Host,
    credential_key: &str,
    installation_id: u64,
) -> Result<OwnedAuthorization, TransportError> {
    match host {
        Host::AzureDevOps => {
            let mut provider = AzCliTokenProvider;
            match provider.token()? {
                AzureCredential::Bearer(secret) => Ok(OwnedAuthorization::AzureDevOpsBearer(
                    secret.expose_secret().to_owned(),
                )),
                AzureCredential::Pat(_) => Err(TransportError::Failed(
                    "Azure DevOps reporting requires an Azure CLI bearer token".to_owned(),
                )),
            }
        }
        Host::GitHub | Host::GitLab | Host::Forgejo => {
            let secret_store =
                SystemSecretStore::new().map_err(|err| TransportError::Failed(err.to_string()))?;
            let token = secret_store
                .load_secret(credential_key)
                .map_err(|err| TransportError::Failed(err.to_string()))?
                .ok_or_else(|| {
                    TransportError::Failed(
                        "missing or invalid credentials for runner result host in system credential store"
                            .to_owned(),
                    )
                })?;
            Ok(match host {
                Host::GitHub => OwnedAuthorization::GitHubApp {
                    installation_id,
                    jwt: token,
                },
                Host::GitLab => OwnedAuthorization::GitLabToken(token),
                Host::Forgejo => OwnedAuthorization::ForgejoToken(token),
                Host::AzureDevOps => unreachable!(),
            })
        }
    }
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

fn optional_field<'a>(data: &'a Value, field: &str) -> Option<&'a str> {
    data.get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
}

#[expect(
    clippy::disallowed_methods,
    reason = "Wall clock adapter for action pipeline timestamps"
)]
fn now_ms() -> Result<i64, Box<dyn std::error::Error>> {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    Ok(i64::try_from(millis).unwrap_or(i64::MAX))
}
