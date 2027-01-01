use std::env;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_connect::auth::SecretString;
use forge_connect::azure_devops::{AzureCredential, CurlAzureTransport};
use forge_connect::runner_report::{
    Authorization, CurlTransport, Destination, Outcome, publish_via_registry, register_connector,
};
use forge_connect::{
    AccountIdentity, AzureDevOpsConnector, ConnectorRegistry, CredentialStore, ForgeProvider,
    SystemSecretStore,
};
use forge_core::routing::TrustClass;
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_git::safe_git_command;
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
            let redacted = forge_server::views::redact_secrets(&error.to_string());
            if json {
                emit_json("runner", false, &json!({"error": redacted}).to_string());
            } else {
                eprintln!("sup runner report: {redacted}");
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AzureAuthKind {
    Bearer,
    Pat,
}

enum ResolvedCredential {
    GitHubApp {
        installation_id: u64,
        jwt: SecretString,
    },
    GitLabToken(SecretString),
    ForgejoToken(SecretString),
    AzureDevOps(AzureCredential),
}

fn resolve_credential(
    destination: &Destination,
    installation_id: u64,
    azure_auth_kind: Option<AzureAuthKind>,
    credential_store: Option<&dyn CredentialStore>,
    env_var: impl Fn(&str) -> Option<String>,
) -> ResolvedCredential {
    let identity = AccountIdentity::new(
        destination.host(),
        destination.instance(),
        destination.account(),
    );
    let stored = credential_store
        .and_then(|store| store.load(&identity.credential_ref()).ok().flatten())
        .map(|token| SecretString::new(token.expose().to_owned()));

    match destination.host() {
        ForgeProvider::GitHub => {
            let jwt = stored.unwrap_or_else(|| {
                SecretString::new(env_var("SUP_GITHUB_APP_JWT").unwrap_or_default())
            });
            ResolvedCredential::GitHubApp {
                installation_id,
                jwt,
            }
        }
        ForgeProvider::GitLab => {
            let token = stored.unwrap_or_else(|| {
                SecretString::new(env_var("SUP_GITLAB_REPORT_TOKEN").unwrap_or_default())
            });
            ResolvedCredential::GitLabToken(token)
        }
        ForgeProvider::Forgejo => {
            let token = stored.unwrap_or_else(|| {
                SecretString::new(env_var("SUP_FORGEJO_REPORT_TOKEN").unwrap_or_default())
            });
            ResolvedCredential::ForgejoToken(token)
        }
        ForgeProvider::AzureDevOps => {
            if let Some(secret) = stored {
                return ResolvedCredential::AzureDevOps(match azure_auth_kind {
                    Some(AzureAuthKind::Pat) => AzureCredential::Pat(secret),
                    Some(AzureAuthKind::Bearer) | None => AzureCredential::Bearer(secret),
                });
            }
            match azure_auth_kind {
                Some(AzureAuthKind::Pat) => ResolvedCredential::AzureDevOps(AzureCredential::Pat(
                    SecretString::new(env_var("SUP_AZURE_DEVOPS_PAT").unwrap_or_default()),
                )),
                Some(AzureAuthKind::Bearer) => {
                    ResolvedCredential::AzureDevOps(AzureCredential::Bearer(SecretString::new(
                        env_var("SUP_AZURE_DEVOPS_BEARER_TOKEN").unwrap_or_default(),
                    )))
                }
                None => {
                    if let Some(bearer) =
                        env_var("SUP_AZURE_DEVOPS_BEARER_TOKEN").filter(|v| !v.is_empty())
                    {
                        ResolvedCredential::AzureDevOps(AzureCredential::Bearer(SecretString::new(
                            bearer,
                        )))
                    } else if let Some(pat) =
                        env_var("SUP_AZURE_DEVOPS_PAT").filter(|v| !v.is_empty())
                    {
                        ResolvedCredential::AzureDevOps(AzureCredential::Pat(SecretString::new(
                            pat,
                        )))
                    } else {
                        ResolvedCredential::AzureDevOps(AzureCredential::Bearer(SecretString::new(
                            String::new(),
                        )))
                    }
                }
            }
        }
    }
}

fn report(
    target: &Path,
    result: &Path,
    store_override: Option<&str>,
) -> Result<Outcome, Box<dyn std::error::Error>> {
    let target = read(target, "reporting target")?;
    let result = read(result, "runner result")?;
    let host = match field(&target, "host")? {
        "github" => ForgeProvider::GitHub,
        "gitlab" => ForgeProvider::GitLab,
        "forgejo" | "gitea" => ForgeProvider::Forgejo,
        "azure-devops" | "azure_devops" => ForgeProvider::AzureDevOps,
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
    let destination = if let Some(account) = target.get("account") {
        destination.with_account(account.as_str().ok_or("invalid account")?)?
    } else {
        destination
    };
    let azure_auth_kind = match target.get("auth_kind") {
        None => None,
        Some(value) => match value.as_str() {
            Some("bearer") => Some(AzureAuthKind::Bearer),
            Some("pat") => Some(AzureAuthKind::Pat),
            _ => return Err("invalid auth_kind; expected \"bearer\" or \"pat\"".into()),
        },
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

    let secret_store = SystemSecretStore::new().ok();
    let credential_store: Option<&dyn CredentialStore> =
        secret_store.as_ref().map(|s| s as &dyn CredentialStore);
    let resolved = resolve_credential(
        &destination,
        target["installation_id"].as_u64().unwrap_or_default(),
        azure_auth_kind,
        credential_store,
        |name| env::var(name).ok(),
    );

    let store_path = match store_override {
        Some(path) => path,
        None => field(&target, "store")?,
    };
    let mut store = SqliteStore::open(store_path)?;
    let mut registry = ConnectorRegistry::default();
    match resolved {
        ResolvedCredential::GitHubApp {
            installation_id,
            jwt,
        } => {
            register_connector(
                &mut registry,
                &destination,
                Authorization::GitHubApp {
                    installation_id,
                    jwt: jwt.expose_secret(),
                },
                CurlTransport,
            )?;
        }
        ResolvedCredential::GitLabToken(token) => {
            register_connector(
                &mut registry,
                &destination,
                Authorization::GitLabToken(token.expose_secret()),
                CurlTransport,
            )?;
        }
        ResolvedCredential::ForgejoToken(token) => {
            register_connector(
                &mut registry,
                &destination,
                Authorization::ForgejoToken(token.expose_secret()),
                CurlTransport,
            )?;
        }
        ResolvedCredential::AzureDevOps(credential) => {
            let has_token = match &credential {
                AzureCredential::Bearer(secret) | AzureCredential::Pat(secret) => {
                    !secret.expose_secret().is_empty()
                }
            };
            if has_token {
                registry.register(AzureDevOpsConnector::new(CurlAzureTransport::new(
                    credential,
                )))?;
            } else {
                register_connector(
                    &mut registry,
                    &destination,
                    Authorization::AzureDevOps(credential),
                    CurlTransport,
                )?;
            }
        }
    }

    let now_ms = current_time_ms();
    Ok(publish_via_registry(
        &mut store,
        &mut registry,
        &destination,
        &report,
        now_ms,
    )?)
}

#[allow(
    clippy::disallowed_methods,
    reason = "CLI boundary supplies wall-clock time for rate-budget window accounting"
)]
fn current_time_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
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
    use forge_connect::{CredentialToken, InMemoryCredentialStore};

    use super::*;

    #[test]
    fn resolves_credentials_from_credential_store_first_with_env_fallback() {
        let store = InMemoryCredentialStore::new();
        let az_dest = Destination::new(
            ForgeProvider::AzureDevOps,
            "https://dev.azure.com",
            "acme/proj/repo",
        )
        .unwrap()
        .with_account("ci-bot")
        .unwrap();
        let id = AccountIdentity::new(ForgeProvider::AzureDevOps, "dev.azure.com", "ci-bot");
        let stored_val = format!("stored-bearer-{}", 101);
        store
            .store(&id.credential_ref(), &CredentialToken::new(&stored_val))
            .unwrap();

        let from_store = resolve_credential(&az_dest, 0, None, Some(&store), |_| {
            Some(format!("env-fallback-{}", 202))
        });
        assert!(matches!(
            from_store,
            ResolvedCredential::AzureDevOps(AzureCredential::Bearer(tok))
                if tok.expose_secret() == stored_val
        ));

        let pat_from_store =
            resolve_credential(&az_dest, 0, Some(AzureAuthKind::Pat), Some(&store), |_| {
                None
            });
        assert!(matches!(
            pat_from_store,
            ResolvedCredential::AzureDevOps(AzureCredential::Pat(tok))
                if tok.expose_secret() == stored_val
        ));

        let env_pat = format!("env-pat-{}", 303);
        let fallback_pat = resolve_credential(&az_dest, 0, None, None, |name| {
            (name == "SUP_AZURE_DEVOPS_PAT").then(|| env_pat.clone())
        });
        assert!(matches!(
            fallback_pat,
            ResolvedCredential::AzureDevOps(AzureCredential::Pat(tok))
                if tok.expose_secret() == env_pat
        ));

        let gh_dest = Destination::new(
            ForgeProvider::GitHub,
            "https://api.github.com",
            "owner/repo",
        )
        .unwrap();
        let env_jwt = format!("jwt.{}.sig", 404);
        let gh_fallback = resolve_credential(&gh_dest, 9, None, Some(&store), |name| {
            (name == "SUP_GITHUB_APP_JWT").then(|| env_jwt.clone())
        });
        assert!(matches!(
            gh_fallback,
            ResolvedCredential::GitHubApp {
                installation_id: 9,
                jwt
            } if jwt.expose_secret() == env_jwt
        ));
    }
}
