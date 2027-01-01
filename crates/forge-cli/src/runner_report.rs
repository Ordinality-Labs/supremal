use std::env;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_connect::runner_report::{
    Authorization, CurlTransport, Destination, Host, Outcome, PublishContext, publish,
};
use forge_core::action::ActionActors;
use forge_core::routing::TrustClass;
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_git::safe_git_command;
use forge_store::SqliteStore;
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json};

const USAGE: &str = "Usage: sup runner report <target.json> <result.json> [--store PATH] [--initiator ID] [--agent ID] [--executor ID] [--account ID] [--grant-id ID] [--json]";

struct ReportOptions<'a> {
    store: Option<&'a str>,
    initiator: Option<&'a str>,
    agent: Option<&'a str>,
    executor: Option<&'a str>,
    account: Option<&'a str>,
    grant_id: Option<&'a str>,
    positional: Vec<&'a str>,
}

fn next_flag_value<'a>(
    slot: &mut Option<&'a str>,
    args: &mut impl Iterator<Item = &'a str>,
) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    let value = args
        .next()
        .filter(|value| !value.is_empty() && !value.starts_with("--"))?;
    *slot = Some(value);
    Some(())
}

fn parse_options<'a>(args: &'a [String]) -> Option<ReportOptions<'a>> {
    let mut store = None;
    let mut initiator = None;
    let mut agent = None;
    let mut executor = None;
    let mut account = None;
    let mut grant_id = None;
    let mut positional = Vec::new();
    let mut flags = true;
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        match arg {
            "--" if flags => flags = false,
            "--json" if flags => {}
            "--store" if flags => next_flag_value(&mut store, &mut args)?,
            "--initiator" if flags => next_flag_value(&mut initiator, &mut args)?,
            "--agent" if flags => next_flag_value(&mut agent, &mut args)?,
            "--executor" if flags => next_flag_value(&mut executor, &mut args)?,
            "--account" if flags => next_flag_value(&mut account, &mut args)?,
            "--grant-id" if flags => next_flag_value(&mut grant_id, &mut args)?,
            arg if flags && arg.starts_with("--") => return None,
            value => positional.push(value),
        }
    }
    Some(ReportOptions {
        store,
        initiator,
        agent,
        executor,
        account,
        grant_id,
        positional,
    })
}

pub(crate) fn run(args: &[String], json: bool) -> ExitCode {
    let Some(options) = parse_options(args) else {
        return usage(json);
    };
    let [target, result] = options.positional.as_slice() else {
        return usage(json);
    };
    match report(Path::new(target), Path::new(result), &options) {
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
    options: &ReportOptions<'_>,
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
    let initiator = match options.initiator {
        Some(value) => value.to_owned(),
        None => field(&target, "initiator")?.to_owned(),
    };
    let agent = match options.agent {
        Some(value) => Some(value.to_owned()),
        None => optional_field(&target, "agent")?,
    };
    let executor = match options.executor {
        Some(value) => value.to_owned(),
        None => field(&target, "executor")?.to_owned(),
    };
    let account = match options.account {
        Some(value) => value.to_owned(),
        None => field(&target, "account")?.to_owned(),
    };
    let grant_id = match options.grant_id {
        Some(value) => Some(value.to_owned()),
        None => optional_field(&target, "grant_id")?,
    };
    let context = PublishContext {
        actors: ActionActors {
            initiator,
            agent,
            executor,
            account,
        },
        grant_id,
        now_ms: now_ms(),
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
    let store = match options.store {
        Some(path) => path,
        None => field(&target, "store")?,
    };
    let mut store = SqliteStore::open(store)?;
    Ok(publish(
        &mut store,
        &mut CurlTransport,
        &destination,
        auth,
        &report,
        &context,
    )?)
}

fn optional_field(data: &Value, name: &str) -> Result<Option<String>, String> {
    match data.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(|s| Some(s.to_owned()))
            .ok_or_else(|| format!("invalid {name}")),
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "Wall clock adapter for runner report action timestamps"
)]
fn now_ms() -> i64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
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
