use std::{
    path::PathBuf,
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use forge_connect::auth::{
    AuthError, CurlOAuthTransport, OAuthClock, OAuthConfig, OsCredentialStore, SignInPrompt,
    ensure_valid_token, logout, logout_with, sign_in, sign_in_with,
};
use forge_core::auth::{CredentialRef, CredentialStatus, Provider, identity_scopes};
use forge_store::{SqliteStore, StoreError};
use serde_json::json;

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_USAGE, redact_secrets};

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
    let Some((command, rest)) = args.split_first() else {
        return usage();
    };
    let mut provider = None;
    let mut instance = None;
    let mut client_id = None;
    let mut reference = None;
    let mut store = None;
    let (pairs, remainder) = rest.as_chunks::<2>();
    for pair in pairs {
        let dest = match (command.as_str(), pair[0].as_str()) {
            ("login", "--provider") => &mut provider,
            ("login", "--instance") => &mut instance,
            ("login", "--client-id") => &mut client_id,
            ("status" | "logout", "--id") => &mut reference,
            ("login" | "status" | "logout", "--store") => &mut store,
            _ => return usage(),
        };
        let value = pair[1].as_str();
        let legacy_reference = pair[0] == "--id"
            && value.len() == 43
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
        if value.is_empty()
            || (value.starts_with("--") && !legacy_reference)
            || dest.replace(value).is_some()
        {
            return usage();
        }
    }
    if !remainder.is_empty() || (command == "logout" && reference.is_none()) {
        return usage();
    }
    let path = store
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("SUP_STORE_PATH").map(PathBuf::from))
        .unwrap_or_else(|| DEFAULT_STORE_PATH.into());
    let mut secrets = OsCredentialStore;
    let mut http = CurlOAuthTransport;
    let result = match command.as_str() {
        "login" => {
            let Some(provider) = provider.and_then(Provider::parse) else {
                return usage();
            };
            let Some(client_id) = client_id else {
                return usage();
            };
            let instance = match (instance, provider) {
                (Some(instance), _) => instance,
                (None, Provider::GitHub) => "https://github.com",
                (None, Provider::GitLab) => "https://gitlab.com",
                (None, Provider::Forgejo) => return usage(),
            };
            OAuthConfig::new(provider, instance, client_id).and_then(|config| {
                for permission in identity_scopes(provider) {
                    println!("{}", permission.explanation);
                }
                let prompt_fn = |prompt: SignInPrompt<'_>| match prompt {
                    SignInPrompt::Device {
                        verification_url,
                        user_code,
                    } => {
                        println!("Open {verification_url} and enter code {user_code}.");
                    }
                    SignInPrompt::Browser { authorization_url } => {
                        println!("Open {authorization_url} in a browser on this machine.");
                    }
                };
                let row = if let Some(client) = crate::client::ServeClient::connect(&path) {
                    sign_in_with(
                        &config,
                        &mut http,
                        &mut secrets,
                        &Clock,
                        |provider, instance, user_id| {
                            if !path.try_exists()? {
                                return Ok(None);
                            }
                            SqliteStore::open_readonly(&path)?
                                .credential_ref_for_account(provider, instance, user_id)
                        },
                        |row| {
                            let resp = client
                                .post(
                                    "/api/v1/auth",
                                    &json!({
                                        "command": "save",
                                        "credential": credential_json(row),
                                    }),
                                )
                                .map_err(|err| StoreError::Io(std::io::Error::other(err)))?;
                            if resp.is_ok() {
                                Ok(())
                            } else {
                                Err(StoreError::Io(std::io::Error::other(resp.error_message())))
                            }
                        },
                        prompt_fn,
                    )?
                } else {
                    sign_in(
                        &config,
                        &mut http,
                        &mut secrets,
                        &Clock,
                        || SqliteStore::open(&path),
                        prompt_fn,
                    )?
                };
                println!("{}", status_line(&row));
                Ok(EXIT_OK)
            })
        }
        "status" => (|| {
            if !path.try_exists().map_err(forge_store::StoreError::from)? {
                return Ok(no_account(reference));
            }
            let remote = crate::client::ServeClient::connect(&path);
            let mut local_db = if remote.is_none() {
                Some(SqliteStore::open(&path)?)
            } else {
                None
            };
            let mut rows = if let Some(db) = local_db.as_ref() {
                if let Some(id) = reference {
                    db.credential_ref(id)?.into_iter().collect()
                } else {
                    db.credential_refs()?
                }
            } else {
                let reader = SqliteStore::open_readonly(&path)?;
                if let Some(id) = reference {
                    reader.credential_ref(id)?.into_iter().collect()
                } else {
                    reader.credential_refs()?
                }
            };
            if rows.is_empty() {
                return Ok(no_account(reference));
            }
            let mut exit = EXIT_OK;
            for row in &mut rows {
                if row.status == CredentialStatus::Active {
                    if let Err(err) = ensure_valid_token(row, &mut http, &mut secrets, &Clock) {
                        eprintln!(
                            "Could not verify account {}: {}",
                            redact_secrets(&row.id),
                            redact_secrets(&err.to_string())
                        );
                        exit = EXIT_FAILED;
                        continue;
                    }
                    if let Some(client) = remote.as_ref() {
                        let resp = client
                            .post(
                                "/api/v1/auth",
                                &json!({
                                    "command": "update-status",
                                    "credential": credential_json(row),
                                }),
                            )
                            .map_err(|err| StoreError::Io(std::io::Error::other(err)))?;
                        if !resp.is_ok() {
                            return Err(StoreError::Io(std::io::Error::other(
                                resp.error_message(),
                            ))
                            .into());
                        }
                    } else if let Some(db) = local_db.as_mut() {
                        db.update_credential_status(row)?;
                    }
                }
                println!("{}", status_line(row));
                if row.status != CredentialStatus::Active {
                    exit = EXIT_FAILED;
                }
            }
            Ok(exit)
        })(),
        "logout" => (|| {
            let id = reference.ok_or(AuthError::InvalidConfiguration)?;
            if !path.try_exists().map_err(forge_store::StoreError::from)? {
                return Ok(no_account(reference));
            }
            if let Some(client) = crate::client::ServeClient::connect(&path) {
                let Some(row) = SqliteStore::open_readonly(&path)?.credential_ref(id)? else {
                    return Ok(no_account(reference));
                };
                logout_with(&row, &mut secrets, |cred_id| {
                    let resp = client
                        .post(
                            "/api/v1/auth",
                            &json!({ "command": "delete", "id": cred_id }),
                        )
                        .map_err(|err| StoreError::Io(std::io::Error::other(err)))?;
                    if resp.is_ok() {
                        Ok(())
                    } else {
                        Err(StoreError::Io(std::io::Error::other(resp.error_message())))
                    }
                })?;
            } else {
                let mut db = SqliteStore::open(&path)?;
                let Some(row) = db.credential_ref(id)? else {
                    return Ok(no_account(reference));
                };
                logout(&mut db, &row, &mut secrets)?;
            }
            println!(
                "Signed out locally. To revoke access on the host, remove the app's authorization there."
            );
            Ok(EXIT_OK)
        })(),
        _ => return usage(),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(err) => failure(&err),
    }
}

fn credential_json(row: &CredentialRef) -> serde_json::Value {
    json!({
        "id": row.id,
        "provider": row.provider.as_str(),
        "instance": row.instance,
        "provider_user_id": row.provider_user_id,
        "login": row.login,
        "scopes": row.scopes,
        "store_backend": row.store_backend,
        "status": row.status.as_str(),
        "expires_at_ms": row.expires_at_ms,
        "created_at_ms": row.created_at_ms,
        "updated_at_ms": row.updated_at_ms,
    })
}

fn failure(err: &AuthError) -> ExitCode {
    eprintln!("{}", redact_secrets(&err.to_string()).escape_default());
    ExitCode::from(EXIT_FAILED)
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

fn no_account(reference: Option<&str>) -> u8 {
    if reference.is_some() {
        eprintln!("No such credential reference. Run sup auth status to list accounts.");
        EXIT_FAILED
    } else {
        println!("No direct sign-ins. Run sup auth login to add an account.");
        EXIT_OK
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup auth login --provider github|gitlab|forgejo --client-id ID [--instance HTTPS_URL] [--store PATH]\n       sup auth status [--id ID] [--store PATH]\n       sup auth logout --id ID [--store PATH]"
    );
    ExitCode::from(EXIT_USAGE)
}
