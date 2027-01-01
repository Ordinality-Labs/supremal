use std::{
    path::PathBuf,
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use forge_connect::auth::{
    AuthError, CurlOAuthTransport, OAuthClock, OAuthConfig, OsCredentialStore, SignInPrompt,
    ensure_valid_token, logout, sign_in,
};
use forge_core::auth::{CredentialRef, CredentialStatus, Provider, identity_scopes};
use forge_server::views::envelope;
use forge_store::SqliteStore;
use serde_json::{Value, json};

use crate::refusal::{CliRefusal, has_json_flag};
use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, redact_secrets};

struct Clock;

impl OAuthClock for Clock {
    #[allow(clippy::disallowed_methods)]
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| {
                duration.as_millis().try_into().unwrap_or(i64::MAX)
            })
    }

    #[allow(clippy::disallowed_methods)]
    fn wait(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

pub fn run(args: &[String]) -> ExitCode {
    let json_requested = has_json_flag(args);
    let Some((command, rest)) = args.split_first() else {
        return usage(json_requested);
    };
    let mut provider = None;
    let mut instance = None;
    let mut client_id = None;
    let mut reference = None;
    let mut store = None;
    let mut json = false;
    let mut iter = rest.iter();
    while let Some(flag) = iter.next() {
        if flag == "--json" && !json {
            json = true;
            continue;
        }
        let dest = match (command.as_str(), flag.as_str()) {
            ("login", "--provider") => &mut provider,
            ("login", "--instance") => &mut instance,
            ("login", "--client-id") => &mut client_id,
            ("status" | "logout", "--id") => &mut reference,
            ("login" | "status" | "logout", "--store") => &mut store,
            _ => return usage(json_requested),
        };
        let Some(value) = iter.next().map(String::as_str) else {
            return usage(json_requested);
        };
        let legacy_reference = flag == "--id"
            && value.len() == 43
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
        if value.is_empty()
            || (value.starts_with("--") && !legacy_reference)
            || dest.replace(value).is_some()
        {
            return usage(json_requested);
        }
    }
    if command == "logout" && reference.is_none() {
        return usage(json_requested);
    }
    let path = store
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("SUP_STORE_PATH").map(PathBuf::from))
        .unwrap_or_else(|| DEFAULT_STORE_PATH.into());
    let source = path.display().to_string();
    let label = format!("auth {command}");
    let mut secrets = OsCredentialStore;
    let mut http = CurlOAuthTransport;
    let result = match command.as_str() {
        "login" => {
            let Some(provider) = provider.and_then(Provider::parse) else {
                return usage(json_requested);
            };
            let Some(client_id) = client_id else {
                return usage(json_requested);
            };
            let instance = match (instance, provider) {
                (Some(instance), _) => instance,
                (None, Provider::GitHub) => "https://github.com",
                (None, Provider::GitLab) => "https://gitlab.com",
                (None, Provider::Forgejo) => return usage(json_requested),
            };
            OAuthConfig::new(provider, instance, client_id).and_then(|config| {
                if !json {
                    for permission in identity_scopes(provider) {
                        println!("{}", permission.explanation);
                    }
                }
                let row = sign_in(
                    &config,
                    &mut http,
                    &mut secrets,
                    &Clock,
                    || SqliteStore::open(&path),
                    |prompt| match prompt {
                        SignInPrompt::Device {
                            verification_url,
                            user_code,
                        } => {
                            if json {
                                eprintln!("Open {verification_url} and enter code {user_code}.");
                            } else {
                                println!("Open {verification_url} and enter code {user_code}.");
                            }
                        }
                        SignInPrompt::Browser { authorization_url } => {
                            if json {
                                eprintln!("Open {authorization_url} in a browser on this machine.");
                            } else {
                                println!("Open {authorization_url} in a browser on this machine.");
                            }
                        }
                    },
                )?;
                if json {
                    println!("{}", envelope(&label, true, credential_json(&row)));
                } else {
                    println!("{}", status_line(&row));
                }
                Ok(EXIT_OK)
            })
        }
        "status" => (|| {
            if !path.try_exists().map_err(forge_store::StoreError::from)? {
                return Ok(no_account(&label, &source, reference, json));
            }
            let mut db = SqliteStore::open(&path)?;
            let mut rows = if let Some(id) = reference {
                db.credential_ref(id)?.into_iter().collect()
            } else {
                db.credential_refs()?
            };
            if rows.is_empty() {
                return Ok(no_account(&label, &source, reference, json));
            }
            let mut exit = EXIT_OK;
            let mut accounts = Vec::with_capacity(rows.len());
            let mut errors = Vec::new();
            for row in &mut rows {
                if row.status == CredentialStatus::Active {
                    if let Err(err) = ensure_valid_token(row, &mut http, &mut secrets, &Clock) {
                        let msg = format!(
                            "could not verify account {}: {}",
                            redact_secrets(&row.id),
                            redact_secrets(&err.to_string())
                        );
                        if json {
                            errors.push(msg);
                        } else {
                            let _ = CliRefusal::new(
                                &label,
                                EXIT_FAILED,
                                msg,
                                &source,
                                "check network connectivity or run sup auth login to re-authenticate",
                            )
                            .emit(false);
                        }
                        exit = EXIT_FAILED;
                        continue;
                    }
                    db.update_credential_status(row)?;
                }
                if json {
                    accounts.push(credential_json(row));
                } else {
                    println!("{}", status_line(row));
                }
                if row.status != CredentialStatus::Active {
                    exit = EXIT_FAILED;
                }
            }
            if json {
                if exit == EXIT_OK {
                    println!(
                        "{}",
                        envelope(&label, true, json!({ "accounts": accounts }))
                    );
                } else {
                    let cause = if !errors.is_empty() {
                        errors.join("; ")
                    } else {
                        "one or more accounts are not active".to_owned()
                    };
                    let _ = CliRefusal::new(
                        &label,
                        EXIT_FAILED,
                        cause,
                        &source,
                        "run sup auth login to re-authenticate inactive accounts",
                    )
                    .with_extra("accounts", json!(accounts))
                    .emit(true);
                }
            }
            Ok(exit)
        })(),
        "logout" => (|| {
            let id = reference.ok_or(AuthError::InvalidConfiguration)?;
            if !path.try_exists().map_err(forge_store::StoreError::from)? {
                return Ok(no_account(&label, &source, reference, json));
            }
            let mut db = SqliteStore::open(&path)?;
            let Some(row) = db.credential_ref(id)? else {
                return Ok(no_account(&label, &source, reference, json));
            };
            logout(&mut db, &row, &mut secrets)?;
            if json {
                println!(
                    "{}",
                    envelope(
                        &label,
                        true,
                        json!({
                            "signed_out": true,
                            "id": redact_secrets(&row.id),
                            "note": "Signed out locally. To revoke access on the host, remove the app's authorization there.",
                        }),
                    )
                );
            } else {
                println!(
                    "Signed out locally. To revoke access on the host, remove the app's authorization there."
                );
            }
            Ok(EXIT_OK)
        })(),
        _ => return usage(json_requested),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(err) => failure(&label, &source, &err, json),
    }
}

fn failure(command: &str, source: &str, err: &AuthError, json: bool) -> ExitCode {
    CliRefusal::new(
        command,
        EXIT_FAILED,
        redact_secrets(&err.to_string())
            .escape_default()
            .to_string(),
        source,
        "check your auth flags, credential store, and network access, then retry",
    )
    .emit(json)
}

fn credential_json(row: &CredentialRef) -> Value {
    json!({
        "id": redact_secrets(&row.id),
        "provider": row.provider.as_str(),
        "instance": redact_secrets(&row.instance),
        "login": redact_secrets(&row.login),
        "status": row.status.as_str(),
        "message": row.status.message(),
    })
}

fn status_line(row: &CredentialRef) -> String {
    let message = row.status.message().unwrap_or_default();
    let account = format!(
        "{} {} {} ({})",
        row.provider.as_str(),
        row.instance,
        row.login,
        row.id
    );
    format!(
        "{}: {} {}",
        redact_secrets(&account).escape_default(),
        row.status.as_str(),
        message
    )
    .trim_end()
    .to_owned()
}

fn no_account(command: &str, source: &str, reference: Option<&str>, json: bool) -> u8 {
    if reference.is_some() {
        let _ = CliRefusal::new(
            command,
            EXIT_FAILED,
            "No such credential reference",
            source,
            "Run sup auth status to list accounts.",
        )
        .emit(json);
        EXIT_FAILED
    } else {
        if json {
            println!(
                "{}",
                envelope(
                    command,
                    true,
                    json!({
                        "accounts": [],
                        "message": "No direct sign-ins. Run sup auth login to add an account.",
                    }),
                )
            );
        } else {
            println!("No direct sign-ins. Run sup auth login to add an account.");
        }
        EXIT_OK
    }
}

fn usage(json: bool) -> ExitCode {
    CliRefusal::usage(
        "auth",
        "invalid arguments for sup auth",
        "Usage: sup auth login --provider github|gitlab|forgejo --client-id ID [--instance HTTPS_URL] [--store PATH] [--json] | sup auth status [--id ID] [--store PATH] [--json] | sup auth logout --id ID [--store PATH] [--json]",
    )
    .emit(json)
}
