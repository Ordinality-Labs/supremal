use std::env;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::process::ExitCode;

use forge_connect::runner_report::{
    Authorization, CurlTransport, Destination, GitHubAppSession, Host, Outcome, publish,
};
use forge_connect::{RateBudget, SystemSecretStore};
use forge_core::account::AccountId;
use forge_core::routing::TrustClass;
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_git::safe_git_command;
use forge_store::SqliteStore;
use forge_store::profile::Profile;
use forge_store::roles::SecretStore;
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
            let error = redact_error(&error.to_string());
            if json {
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
    let origin = field(&target, "origin")?;
    let repository_name = field(&target, "repository")?;
    let destination = Destination::new(host, origin, repository_name)?;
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
    let store_path = match store_override {
        Some(path) => path,
        None => field(&target, "store")?,
    };
    let now_ms = forge_server::claims::now_ms();
    let mut store = SqliteStore::open(store_path)?;
    let (destination, token) = if Profile::from_database(Path::new(store_path)).is_some() {
        let host_account = profile_host_account(host, origin)?;
        let account = store.resolve_repository_account(&host_account, repository_name)?;
        let credential_key = store
            .account_credential_key(&account)?
            .ok_or("no Supremal credential for this account; connect it first")?;
        let secrets = SystemSecretStore::new()?;
        let token = secrets
            .load_secret(&credential_key)?
            .ok_or("no Supremal credential for this account; connect it first")?;
        (destination.with_account(account), token)
    } else {
        let token = env::var(match host {
            Host::GitHub => "SUP_GITHUB_APP_JWT",
            Host::GitLab => "SUP_GITLAB_REPORT_TOKEN",
            Host::Forgejo => "SUP_FORGEJO_REPORT_TOKEN",
        })
        .unwrap_or_default();
        (destination, token)
    };
    let auth = match host {
        Host::GitHub => Authorization::GitHubApp {
            installation_id: target["installation_id"].as_u64().unwrap_or_default(),
            jwt: &token,
        },
        Host::GitLab => Authorization::GitLabToken(&token),
        Host::Forgejo => Authorization::ForgejoToken(&token),
    };
    let mut session = GitHubAppSession::new();
    let mut budget = RateBudget::default_at(now_ms);
    Ok(publish(
        &mut store,
        &mut CurlTransport,
        &destination,
        auth,
        &report,
        &mut session,
        &mut budget,
        now_ms,
    )?)
}

fn redact_error(error: &str) -> String {
    forge_server::views::redact_secrets(error)
}

fn profile_host_account(host: Host, origin: &str) -> Result<AccountId, String> {
    let provider = match host {
        Host::GitHub => "github",
        Host::GitLab => "gitlab",
        Host::Forgejo => "forgejo",
    };
    let normalized = origin.trim_end_matches('/').to_ascii_lowercase();
    let authority = normalized
        .strip_prefix("https://")
        .ok_or_else(|| "invalid HTTPS reporting origin".to_owned())?;
    let hostname = authority.split(':').next().unwrap_or_default();
    let instance = if host == Host::GitHub && hostname == "api.github.com" {
        "github.com"
    } else {
        hostname
    };
    AccountId::new(provider, instance, "0")
        .ok_or_else(|| "invalid reporting host for profile account resolution".to_owned())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_host_account_maps_hosts_and_ports() {
        assert_eq!(
            profile_host_account(Host::GitHub, "https://api.github.com/").unwrap(),
            AccountId::new("github", "github.com", "0").unwrap()
        );
        assert_eq!(
            profile_host_account(Host::GitLab, "https://gitlab.example:8443/").unwrap(),
            AccountId::new("gitlab", "gitlab.example", "0").unwrap()
        );
        assert_eq!(
            profile_host_account(Host::Forgejo, "https://Forge.Example").unwrap(),
            AccountId::new("forgejo", "forge.example", "0").unwrap()
        );
    }

    #[test]
    fn redact_error_scrubs_bearer_and_url_credentials() {
        let synthetic = format!("{}_{}", "ghp", "1234567890abcdef1234567890abcdef1234");
        let raw =
            format!("delivery failed with Bearer {synthetic} at https://user:pass@forge.example");
        let redacted = redact_error(&raw);
        assert!(!redacted.contains(&synthetic), "{redacted}");
        assert!(!redacted.contains("pass"), "{redacted}");
        assert!(redacted.contains("[REDACTED]"), "{redacted}");
    }
}
