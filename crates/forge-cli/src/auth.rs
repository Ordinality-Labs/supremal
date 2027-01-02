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
use forge_store::SqliteStore;
use serde_json::json;

use crate::output::{OutputMode, emit_error, emit_ok, emit_usage_error};
use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, emit_json, redact_secrets};

const USAGE: &str = "Usage: sup auth login --provider github|gitlab|forgejo --client-id ID [--instance HTTPS_URL] [--store PATH] [--json]\n       sup auth status [--id ID] [--store PATH] [--json]\n       sup auth logout --id ID [--store PATH] [--json]";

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
    let mode = OutputMode::from_args(args);
    let mut json_count = 0usize;
    let mut filtered = Vec::with_capacity(args.len());
    for arg in args {
        if arg == "--json" {
            json_count += 1;
        } else {
            filtered.push(arg.as_str());
        }
    }
    if json_count > 1 {
        return emit_usage_error("auth", mode, USAGE);
    }
    let Some((&command, rest)) = filtered.split_first() else {
        return emit_usage_error("auth", mode, USAGE);
    };
    let mut provider = None;
    let mut instance = None;
    let mut client_id = None;
    let mut reference = None;
    let mut store = None;
    let (pairs, remainder) = rest.as_chunks::<2>();
    for pair in pairs {
        let dest = match (command, pair[0]) {
            ("login", "--provider") => &mut provider,
            ("login", "--instance") => &mut instance,
            ("login", "--client-id") => &mut client_id,
            ("status" | "logout", "--id") => &mut reference,
            ("login" | "status" | "logout", "--store") => &mut store,
            _ => return emit_usage_error("auth", mode, USAGE),
        };
        let value = pair[1];
        let legacy_reference = pair[0] == "--id"
            && value.len() == 43
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
        if value.is_empty()
            || (value.starts_with("--") && !legacy_reference)
            || dest.replace(value).is_some()
        {
            return emit_usage_error("auth", mode, USAGE);
        }
    }
    if !remainder.is_empty() || (command == "logout" && reference.is_none()) {
        return emit_usage_error("auth", mode, USAGE);
    }
    let path = store
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("SUP_STORE_PATH").map(PathBuf::from))
        .unwrap_or_else(|| DEFAULT_STORE_PATH.into());
    let mut secrets = OsCredentialStore;
    let mut http = CurlOAuthTransport;
    let label = format!("auth {command}");
    let result = match command {
        "login" => {
            let Some(provider) = provider.and_then(Provider::parse) else {
                return emit_usage_error("auth", mode, USAGE);
            };
            let Some(client_id) = client_id else {
                return emit_usage_error("auth", mode, USAGE);
            };
            let instance = match (instance, provider) {
                (Some(instance), _) => instance,
                (None, Provider::GitHub) => "https://github.com",
                (None, Provider::GitLab) => "https://gitlab.com",
                (None, Provider::Forgejo) => return emit_usage_error("auth", mode, USAGE),
            };
            OAuthConfig::new(provider, instance, client_id).and_then(|config| {
                if !mode.is_json() {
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
                            if mode.is_json() {
                                eprintln!("Open {verification_url} and enter code {user_code}.");
                            } else {
                                println!("Open {verification_url} and enter code {user_code}.");
                            }
                        }
                        SignInPrompt::Browser { authorization_url } => {
                            if mode.is_json() {
                                eprintln!("Open {authorization_url} in a browser on this machine.");
                            } else {
                                println!("Open {authorization_url} in a browser on this machine.");
                            }
                        }
                    },
                )?;
                let data = json!({ "account": account_json(&row, None) });
                emit_ok(&label, mode, &data, || println!("{}", status_line(&row)));
                Ok(EXIT_OK)
            })
        }
        "status" => (|| {
            if !path.try_exists().map_err(forge_store::StoreError::from)? {
                return Ok(no_account(&label, mode, reference));
            }
            let mut db = SqliteStore::open(&path)?;
            let mut rows = if let Some(id) = reference {
                db.credential_ref(id)?.into_iter().collect()
            } else {
                db.credential_refs()?
            };
            if rows.is_empty() {
                return Ok(no_account(&label, mode, reference));
            }
            let mut exit = EXIT_OK;
            let mut accounts = Vec::with_capacity(rows.len());
            for row in &mut rows {
                let mut verify_error = None;
                if row.status == CredentialStatus::Active {
                    if let Err(err) = ensure_valid_token(row, &mut http, &mut secrets, &Clock) {
                        let msg = redact_secrets(&err.to_string());
                        if !mode.is_json() {
                            eprintln!(
                                "Could not verify account {}: {msg}",
                                redact_secrets(&row.id),
                            );
                        }
                        verify_error = Some(msg);
                        exit = EXIT_FAILED;
                        accounts.push(account_json(row, verify_error.as_deref()));
                        continue;
                    }
                    db.update_credential_status(row)?;
                }
                if !mode.is_json() {
                    println!("{}", status_line(row));
                }
                if row.status != CredentialStatus::Active {
                    exit = EXIT_FAILED;
                }
                accounts.push(account_json(row, verify_error.as_deref()));
            }
            if mode.is_json() {
                emit_json(
                    &label,
                    exit == EXIT_OK,
                    &json!({ "accounts": accounts }).to_string(),
                );
            }
            Ok(exit)
        })(),
        "logout" => (|| {
            let id = reference.ok_or(AuthError::InvalidConfiguration)?;
            if !path.try_exists().map_err(forge_store::StoreError::from)? {
                return Ok(no_account(&label, mode, reference));
            }
            let mut db = SqliteStore::open(&path)?;
            let Some(row) = db.credential_ref(id)? else {
                return Ok(no_account(&label, mode, reference));
            };
            logout(&mut db, &row, &mut secrets)?;
            let data = json!({
                "id": redact_secrets(&row.id),
                "signed_out": true,
            });
            emit_ok(&label, mode, &data, || {
                println!(
                    "Signed out locally. To revoke access on the host, remove the app's authorization there."
                );
            });
            Ok(EXIT_OK)
        })(),
        _ => return emit_usage_error("auth", mode, USAGE),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(err) => failure(&label, mode, &err),
    }
}

fn account_json(row: &CredentialRef, error: Option<&str>) -> serde_json::Value {
    json!({
        "id": redact_secrets(&row.id),
        "provider": row.provider.as_str(),
        "instance": redact_secrets(&row.instance),
        "login": redact_secrets(&row.login),
        "status": row.status.as_str(),
        "message": row.status.message(),
        "error": error,
    })
}

fn failure(label: &str, mode: OutputMode, err: &AuthError) -> ExitCode {
    if mode.is_json() {
        emit_error(label, mode, &err.to_string(), EXIT_FAILED)
    } else {
        eprintln!("{}", redact_secrets(&err.to_string()).escape_default());
        ExitCode::from(EXIT_FAILED)
    }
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

fn no_account(label: &str, mode: OutputMode, reference: Option<&str>) -> u8 {
    if reference.is_some() {
        let msg = "No such credential reference. Run sup auth status to list accounts.";
        if mode.is_json() {
            emit_json(label, false, &json!({ "error": msg }).to_string());
        } else {
            eprintln!("{msg}");
        }
        EXIT_FAILED
    } else {
        let data = json!({ "accounts": [] });
        emit_ok(label, mode, &data, || {
            println!("No direct sign-ins. Run sup auth login to add an account.");
        });
        EXIT_OK
    }
}
