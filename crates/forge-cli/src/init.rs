use std::path::PathBuf;
use std::process::ExitCode;

use forge_core::hosted_repo::{RepoLimits, RepoVisibility, validate_owner, validate_repo_name};
use forge_store::SqliteStore;
use forge_store::hosted_repo::{HostedRepoError, NewHostedRepo};
use serde_json::json;

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

const USAGE: &str = "Usage: sup init [--store PATH] [--repo OWNER/NAME] [--json]";

struct Options<'a> {
    store: Option<&'a str>,
    repo: Option<(&'a str, &'a str)>,
    json: bool,
}

fn parse(args: &[String]) -> Option<Options<'_>> {
    let mut store = None;
    let mut repo = None;
    let mut json = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--store" if store.is_none() => {
                let value = iter
                    .next()
                    .filter(|val| !val.is_empty() && !val.starts_with('-'))?;
                store = Some(value.as_str());
            }
            "--repo" if repo.is_none() => {
                let value = iter
                    .next()
                    .filter(|val| !val.is_empty() && !val.starts_with('-'))?;
                let (owner, name) = value.split_once('/')?;
                if validate_owner(owner).is_err() || validate_repo_name(name).is_err() {
                    return None;
                }
                repo = Some((owner, name));
            }
            _ => return None,
        }
    }
    Some(Options { store, repo, json })
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let Some(options) = parse(args) else {
        if args.iter().any(|arg| arg == "--json") {
            emit_json("init", false, &json!({"error": USAGE}).to_string());
        } else {
            eprintln!("{USAGE}");
        }
        return ExitCode::from(EXIT_USAGE);
    };

    crate::warn_on_startup_pause();

    let path = options
        .store
        .map(PathBuf::from)
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));

    let outcome: Result<(bool, bool), HostedRepoError> = (|| {
        let existed = path.try_exists().map_err(forge_store::StoreError::from)?;
        let mut store = SqliteStore::open(&path)?;
        let mut repo_created = false;
        if let Some((owner, name)) = options.repo {
            match store.get_hosted_repo(owner, owner, name) {
                Ok(_) => {}
                Err(HostedRepoError::NotFound) => {
                    store.create_hosted_repo(
                        owner,
                        NewHostedRepo {
                            owner,
                            name,
                            visibility: RepoVisibility::default(),
                            description: "",
                        },
                        RepoLimits::default(),
                        forge_server::claims::now_ms(),
                    )?;
                    repo_created = true;
                }
                Err(err) => return Err(err),
            }
        }
        Ok((!existed, repo_created))
    })();

    match outcome {
        Ok((created, repo_created)) => {
            if options.json {
                let mut data = json!({
                    "status": "ready",
                    "store": "sqlite",
                    "path": path.display().to_string(),
                    "created": created,
                    "telemetry": false,
                });
                if let Some((owner, name)) = options.repo {
                    data["repository"] = json!(format!("{owner}/{name}"));
                }
                emit_json("init", true, &data.to_string());
            } else {
                if created {
                    println!(
                        "Supremal initialized at {} (local SQLite store, telemetry disabled).",
                        path.display()
                    );
                } else {
                    println!(
                        "Supremal store already initialized at {} (local SQLite store, telemetry disabled).",
                        path.display()
                    );
                }
                if let Some((owner, name)) = options.repo {
                    if repo_created {
                        println!("Registered local repository: {owner}/{name}");
                    } else {
                        println!("Local repository already registered: {owner}/{name}");
                    }
                }
                println!("Next steps: run `sup doctor` to verify workspace status.");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            let error = redact_secrets(&err.to_string());
            if options.json {
                emit_json("init", false, &json!({"error": error}).to_string());
            } else {
                eprintln!("init: {error}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}
