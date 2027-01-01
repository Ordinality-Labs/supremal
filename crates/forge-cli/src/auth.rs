use std::{
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use forge_connect::auth::{
    AuthError, CurlOAuthTransport, OAuthClock, OAuthConfig, OsCredentialStore, SignInPrompt,
    ensure_valid_token, logout, sign_in,
};
use forge_core::auth::{CredentialRef, CredentialStatus, Provider, identity_scopes};
use forge_store::SqliteStore;
use serde_json::{Value, json};

use crate::cli::{AuthArgs, AuthCommand, GlobalContext};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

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

fn validate_reference(value: &str) -> bool {
    let legacy_reference = value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
    !value.is_empty() && (!value.starts_with("--") || legacy_reference)
}

pub fn run(args: &AuthArgs, global: &GlobalContext) -> ExitCode {
    let path = global.store_path();
    let json_mode = global.json;
    let mut secrets = OsCredentialStore;
    let mut http = CurlOAuthTransport;
    let (cmd_name, result) = match &args.command {
        AuthCommand::Login {
            provider,
            client_id,
            instance,
        } => {
            if client_id.is_empty()
                || client_id.starts_with("--")
                || instance
                    .as_deref()
                    .is_some_and(|v| v.is_empty() || v.starts_with("--"))
            {
                return usage();
            }
            let Some(provider) = Provider::parse(provider) else {
                return usage();
            };
            let instance = match (instance.as_deref(), provider) {
                (Some(instance), _) => instance,
                (None, Provider::GitHub) => "https://github.com",
                (None, Provider::GitLab) => "https://gitlab.com",
                (None, Provider::Forgejo) => return usage(),
            };
            let res = OAuthConfig::new(provider, instance, client_id).and_then(|config| {
                if !json_mode {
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
                            if json_mode {
                                eprintln!("Open {verification_url} and enter code {user_code}.");
                            } else {
                                println!("Open {verification_url} and enter code {user_code}.");
                            }
                        }
                        SignInPrompt::Browser { authorization_url } => {
                            if json_mode {
                                eprintln!("Open {authorization_url} in a browser on this machine.");
                            } else {
                                println!("Open {authorization_url} in a browser on this machine.");
                            }
                        }
                    },
                )?;
                if json_mode {
                    emit_json("auth login", true, &account_json(&row).to_string());
                } else {
                    println!("{}", status_line(&row));
                }
                Ok(EXIT_OK)
            });
            ("auth login", res)
        }
        AuthCommand::Status { id } => {
            if let Some(reference) = id.as_deref()
                && !validate_reference(reference)
            {
                return usage();
            }
            let reference = id.as_deref();
            let res = (|| {
                if !path.try_exists().map_err(forge_store::StoreError::from)? {
                    return Ok(no_account("auth status", reference, json_mode));
                }
                let mut db = SqliteStore::open(&path)?;
                let mut rows = if let Some(id) = reference {
                    db.credential_ref(id)?.into_iter().collect()
                } else {
                    db.credential_refs()?
                };
                if rows.is_empty() {
                    return Ok(no_account("auth status", reference, json_mode));
                }
                let mut exit = EXIT_OK;
                let mut accounts = Vec::new();
                for row in &mut rows {
                    if row.status == CredentialStatus::Active {
                        if let Err(err) = ensure_valid_token(row, &mut http, &mut secrets, &Clock) {
                            let err_msg = redact_secrets(&err.to_string());
                            if json_mode {
                                accounts.push(json!({
                                    "id": redact_secrets(&row.id),
                                    "provider": row.provider.as_str(),
                                    "instance": redact_secrets(&row.instance),
                                    "login": redact_secrets(&row.login),
                                    "status": "error",
                                    "error": err_msg,
                                }));
                            } else {
                                eprintln!(
                                    "Could not verify account {}: {}",
                                    redact_secrets(&row.id),
                                    err_msg
                                );
                            }
                            exit = EXIT_FAILED;
                            continue;
                        }
                        db.update_credential_status(row)?;
                    }
                    if json_mode {
                        accounts.push(account_json(row));
                    } else {
                        println!("{}", status_line(row));
                    }
                    if row.status != CredentialStatus::Active {
                        exit = EXIT_FAILED;
                    }
                }
                if json_mode {
                    emit_json(
                        "auth status",
                        exit == EXIT_OK,
                        &json!({ "accounts": accounts }).to_string(),
                    );
                }
                Ok(exit)
            })();
            ("auth status", res)
        }
        AuthCommand::Logout { id } => {
            if !validate_reference(id) {
                return usage();
            }
            let reference = Some(id.as_str());
            let res = (|| {
                if !path.try_exists().map_err(forge_store::StoreError::from)? {
                    return Ok(no_account("auth logout", reference, json_mode));
                }
                let mut db = SqliteStore::open(&path)?;
                let Some(row) = db.credential_ref(id)? else {
                    return Ok(no_account("auth logout", reference, json_mode));
                };
                logout(&mut db, &row, &mut secrets)?;
                if json_mode {
                    emit_json(
                        "auth logout",
                        true,
                        &json!({ "signed_out": true, "id": redact_secrets(id) }).to_string(),
                    );
                } else {
                    println!(
                        "Signed out locally. To revoke access on the host, remove the app's authorization there."
                    );
                }
                Ok(EXIT_OK)
            })();
            ("auth logout", res)
        }
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(err) => failure(cmd_name, json_mode, &err),
    }
}

fn failure(command: &str, json_mode: bool, err: &AuthError) -> ExitCode {
    let message = redact_secrets(&err.to_string())
        .escape_default()
        .to_string();
    if json_mode {
        emit_json(command, false, &json!({ "error": message }).to_string());
    } else {
        eprintln!("{message}");
    }
    ExitCode::from(EXIT_FAILED)
}

fn account_json(row: &CredentialRef) -> Value {
    json!({
        "provider": row.provider.as_str(),
        "instance": redact_secrets(&row.instance),
        "login": redact_secrets(&row.login),
        "id": redact_secrets(&row.id),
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

fn no_account(command: &str, reference: Option<&str>, json_mode: bool) -> u8 {
    if reference.is_some() {
        let msg = "No such credential reference. Run sup auth status to list accounts.";
        if json_mode {
            emit_json(command, false, &json!({ "error": msg }).to_string());
        } else {
            eprintln!("{msg}");
        }
        EXIT_FAILED
    } else {
        if json_mode {
            emit_json(command, true, &json!({ "accounts": [] }).to_string());
        } else {
            println!("No direct sign-ins. Run sup auth login to add an account.");
        }
        EXIT_OK
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup auth login --provider github|gitlab|forgejo --client-id ID [--instance HTTPS_URL] [--store PATH] [--json]\n       sup auth status [--id ID] [--store PATH] [--json]\n       sup auth logout --id ID [--store PATH] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
