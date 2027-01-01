use std::collections::HashMap;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use forge_core::git_http::GitTransferLimits;
use forge_git::sandbox::{SandboxConfig, SandboxLimits, SandboxRuntime};
use forge_git::trunk_config::{
    DEFAULT_CHECK_DISK_BYTES, DEFAULT_CHECK_MEMORY_BYTES, DEFAULT_CHECK_PROCESSES,
};
use forge_server::api::{ActionIdentity, Server};
use forge_server::claims;
use forge_server::git_http::{
    GitHttpConfig, GitHttpServer, GitTokenStore, TlsConfig, jsonl_access_log, jsonl_access_writer,
};
use forge_server::trunk::{GitHubTrunkSource, TrunkMonitor, TrunkMonitorConfig};
use forge_server::views;
use forge_store::{SqliteStore, StorageConfig};
use serde_json::json;

use crate::{DEFAULT_STORE_PATH, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

pub fn run(args: &[String]) -> ExitCode {
    if args.iter().any(|arg| arg == "--git") {
        return run_git(args);
    }
    let mut bind = None;
    let mut db = None;
    let mut actor = None;
    let mut account = None;
    let mut repo = None;
    let mut branch = None;
    let mut poll_interval_secs = None;
    let mut sandbox_image = None;
    let mut sandbox_runtime = None;
    let mut github_repo = None;
    let mut gh_config_dir = None;
    let mut github_host = None;
    let mut once = false;
    let mut json = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--json" && !json {
            json = true;
            continue;
        }
        if arg == "--once" && !once {
            once = true;
            continue;
        }
        let slot = match arg.as_str() {
            "--bind" => &mut bind,
            "--db" => &mut db,
            "--actor" => &mut actor,
            "--account" => &mut account,
            "--repo" => &mut repo,
            "--branch" => &mut branch,
            "--poll-interval-secs" => &mut poll_interval_secs,
            "--sandbox-image" => &mut sandbox_image,
            "--sandbox-runtime" => &mut sandbox_runtime,
            "--github-repo" => &mut github_repo,
            "--gh-config-dir" => &mut gh_config_dir,
            "--github-host" => &mut github_host,
            _ => return usage(),
        };
        if slot.is_some() {
            return usage();
        }
        let Some(value) = args
            .next()
            .filter(|arg| !arg.trim().is_empty() && !arg.starts_with("--"))
        else {
            return usage();
        };
        *slot = Some(value);
    }
    let Ok(addr) = bind
        .map_or("127.0.0.1:0", String::as_str)
        .parse::<SocketAddr>()
    else {
        return usage();
    };
    let db = db
        .map(PathBuf::from)
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));

    let monitor_cfg = match build_monitor_config(
        &db,
        repo.map(String::as_str),
        branch.map(String::as_str),
        poll_interval_secs.map(String::as_str),
        sandbox_image.map(String::as_str),
        sandbox_runtime.map(String::as_str),
        github_repo.map(String::as_str),
        gh_config_dir.map(String::as_str),
        github_host.map(String::as_str),
    ) {
        Ok(cfg) => cfg,
        Err(()) => return usage(),
    };

    if once {
        let Some(cfg) = monitor_cfg else {
            return usage();
        };
        return run_monitor_once(&db, cfg, json);
    }

    let identity = match (actor, account) {
        (None, None) => None,
        (Some(actor), Some(account)) => Some(ActionIdentity {
            actor: actor.clone(),
            account: account.clone(),
        }),
        _ => return usage(),
    };

    let server = match (identity, monitor_cfg) {
        (None, None) => Server::bind(addr, &db),
        (Some(id), None) => Server::bind_with_actions(addr, &db, id),
        (id, Some(monitor)) => Server::bind_with_monitor(addr, &db, id, monitor),
    };
    let server = match server {
        Ok(server) => server,
        Err(error) => {
            if json {
                emit_json(
                    "serve",
                    false,
                    &json!({"error":error.to_string()}).to_string(),
                );
            } else {
                eprintln!("sup serve: {error}");
            }
            return ExitCode::from(EXIT_UNREADABLE);
        }
    };
    let address = server.local_addr();
    let token = server.session_token();
    if json {
        emit_json(
            "serve",
            true,
            &json!({"address":address.to_string(), "session_token":token}).to_string(),
        );
    } else {
        println!("Supremal API: http://{address}/api/v1\nSession token: {token}");
    }
    if let Err(error) = io::stdout().flush().and_then(|()| server.wait()) {
        eprintln!("sup serve: {error}");
        return ExitCode::from(EXIT_UNREADABLE);
    }
    ExitCode::from(EXIT_OK)
}

fn run_git(args: &[String]) -> ExitCode {
    let Some(options) = git_options(args) else {
        eprintln!(
            "Usage: sup serve --git --repos-dir PATH [--bind ADDR] [--tls-cert PATH --tls-key PATH] [--access-log PATH] [--token-file PATH] [--max-concurrent-per-user N] [--transfer-timeout-secs N] [--max-memory-mb N] [--json]"
        );
        return ExitCode::from(EXIT_USAGE);
    };
    let json = options.json;
    let https = options.tls.is_some();
    let result = options.start().and_then(|server| {
        let address = server.local_addr();
        let scheme = if https { "https" } else { "http" };
        if json {
            emit_json(
                "serve",
                true,
                &json!({"address": address.to_string(), "url": format!("{scheme}://{address}")})
                    .to_string(),
            );
        } else {
            println!("Supremal Git: {scheme}://{address}");
        }
        io::stdout().flush()?;
        server.wait()
    });
    if let Err(error) = result {
        if json {
            emit_json(
                "serve",
                false,
                &json!({"error": error.to_string()}).to_string(),
            );
        } else {
            eprintln!("sup serve: {error}");
        }
        return ExitCode::from(EXIT_UNREADABLE);
    }
    ExitCode::from(EXIT_OK)
}

struct GitOptions<'a> {
    bind: SocketAddr,
    root: &'a str,
    tls: Option<(&'a str, &'a str)>,
    access_log: Option<&'a str>,
    tokens: Option<&'a str>,
    limits: GitTransferLimits,
    json: bool,
}

impl GitOptions<'_> {
    fn start(self) -> io::Result<GitHttpServer> {
        let tls = self
            .tls
            .map(|(cert, key)| TlsConfig::from_pem(cert, key))
            .transpose()?;
        let tokens = self
            .tokens
            .map(GitTokenStore::from_file)
            .transpose()?
            .unwrap_or_default();
        let access_log = self
            .access_log
            .map(jsonl_access_log)
            .transpose()?
            .unwrap_or_else(|| jsonl_access_writer(io::stderr()));
        GitHttpServer::bind(GitHttpConfig {
            bind: self.bind,
            repos_root: self.root.into(),
            tls,
            limits: self.limits,
            tokens: Arc::new(tokens),
            access_log: Some(access_log),
        })
    }
}

fn git_options(args: &[String]) -> Option<GitOptions<'_>> {
    let mut values = HashMap::new();
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        let value = match arg {
            "--git" | "--json" => "",
            "--bind"
            | "--repos-dir"
            | "--tls-cert"
            | "--tls-key"
            | "--access-log"
            | "--token-file"
            | "--max-concurrent-per-user"
            | "--transfer-timeout-secs"
            | "--max-memory-mb" => args
                .next()
                .filter(|value| !value.trim().is_empty() && !value.starts_with("--"))?,
            _ => return None,
        };
        if values.insert(arg, value).is_some() {
            return None;
        }
    }
    let value = |key| values.get(key).copied();
    let tls = match (value("--tls-cert"), value("--tls-key")) {
        (Some(cert), Some(key)) => Some((cert, key)),
        (None, None) => None,
        _ => return None,
    };
    let mut limits = GitTransferLimits::default();
    if let Some(value) = value("--max-concurrent-per-user") {
        limits.max_concurrent_per_user = value.parse().ok().filter(|&value| value > 0)?;
    }
    if let Some(value) = value("--transfer-timeout-secs") {
        limits.max_transfer_duration_ms = scaled(value, 1000)?;
    }
    if let Some(value) = value("--max-memory-mb") {
        limits.max_memory_bytes = scaled(value, 1024 * 1024)?;
    }
    Some(GitOptions {
        bind: value("--bind").unwrap_or("127.0.0.1:0").parse().ok()?,
        root: value("--repos-dir")?,
        tls,
        access_log: value("--access-log"),
        tokens: value("--token-file"),
        limits,
        json: value("--json").is_some(),
    })
}

fn scaled(value: &str, factor: u64) -> Option<u64> {
    value
        .parse::<u64>()
        .ok()
        .filter(|&value| value > 0)?
        .checked_mul(factor)
}

#[allow(clippy::too_many_arguments)]
fn build_monitor_config(
    db: &std::path::Path,
    repo: Option<&str>,
    branch: Option<&str>,
    poll_interval_secs: Option<&str>,
    sandbox_image: Option<&str>,
    sandbox_runtime: Option<&str>,
    github_repo: Option<&str>,
    gh_config_dir: Option<&str>,
    github_host: Option<&str>,
) -> Result<Option<TrunkMonitorConfig>, ()> {
    if repo.is_none() && github_repo.is_none() {
        if branch.is_some()
            || poll_interval_secs.is_some()
            || sandbox_image.is_some()
            || sandbox_runtime.is_some()
            || gh_config_dir.is_some()
            || github_host.is_some()
        {
            return Err(());
        }
        return Ok(None);
    }

    let branch = branch.unwrap_or("main").to_owned();
    let poll_interval = match poll_interval_secs {
        Some(raw) => {
            let secs: u64 = raw.parse().map_err(|_| ())?;
            if secs == 0 {
                return Err(());
            }
            Duration::from_secs(secs)
        }
        None => Duration::from_secs(30),
    };

    let runtime = match sandbox_runtime {
        Some("auto") => SandboxRuntime::Auto,
        Some("docker") => SandboxRuntime::Docker,
        Some("podman") => SandboxRuntime::Podman,
        Some("disabled") => SandboxRuntime::Disabled,
        Some(_) => return Err(()),
        None => {
            if sandbox_image.is_some() {
                SandboxRuntime::Auto
            } else {
                SandboxRuntime::Disabled
            }
        }
    };
    let sandbox = if runtime != SandboxRuntime::Disabled {
        let image = sandbox_image.ok_or(())?.to_owned();
        Some(SandboxConfig {
            runtime,
            image,
            limits: SandboxLimits {
                memory_bytes: DEFAULT_CHECK_MEMORY_BYTES,
                disk_bytes: DEFAULT_CHECK_DISK_BYTES,
                processes: DEFAULT_CHECK_PROCESSES,
            },
        })
    } else {
        None
    };

    let github = match github_repo {
        Some(slug) => {
            let (owner, name) = slug.split_once('/').ok_or(())?;
            if owner.is_empty() || name.is_empty() || name.contains('/') {
                return Err(());
            }
            let config_dir = gh_config_dir
                .map(PathBuf::from)
                .unwrap_or_else(|| StorageConfig::data_root(Some(db)).join("gh"));
            Some(GitHubTrunkSource {
                owner: owner.to_owned(),
                repo: name.to_owned(),
                host: github_host.unwrap_or("github.com").to_owned(),
                gh_config_dir: config_dir,
            })
        }
        None => {
            if gh_config_dir.is_some() || github_host.is_some() {
                return Err(());
            }
            None
        }
    };

    let data_root = StorageConfig::data_root(Some(db));
    let mut cfg = if let Some(local_repo) = repo {
        TrunkMonitorConfig::local(PathBuf::from(local_repo), data_root, branch)
    } else {
        let gh = github.as_ref().expect("checked github_repo present");
        TrunkMonitorConfig {
            local_repo: None,
            mirror_data_dir: data_root,
            repo_id: format!("{}-{}", gh.owner, gh.repo),
            branch,
            poll_interval,
            sandbox: None,
            github: None,
        }
    };
    cfg.poll_interval = poll_interval;
    cfg.sandbox = sandbox;
    cfg.github = github;
    Ok(Some(cfg))
}

fn run_monitor_once(db: &std::path::Path, config: TrunkMonitorConfig, json: bool) -> ExitCode {
    let mut store = match SqliteStore::open(db) {
        Ok(store) => store,
        Err(error) => {
            if json {
                emit_json(
                    "serve",
                    false,
                    &json!({"error": error.to_string()}).to_string(),
                );
            } else {
                eprintln!("sup serve --once: {error}");
            }
            return ExitCode::from(EXIT_UNREADABLE);
        }
    };
    let mut monitor = TrunkMonitor::from_config(config);
    match monitor.poll_once(&mut store, claims::now_ms()) {
        Ok(snapshot) => {
            let view = views::trunk_from_snapshot(snapshot.as_ref());
            if json {
                println!("{view}");
            } else {
                let data = &view["data"];
                let health = data["health"].as_str().unwrap_or("unknown");
                let host_gate = data["host_gate"].as_str().unwrap_or("unknown");
                let reason = data["reason"].as_str().unwrap_or("no_observations");
                println!("Trunk: {health} (host gate: {host_gate}, reason: {reason})");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            if json {
                emit_json(
                    "serve",
                    false,
                    &json!({"error": error.to_string()}).to_string(),
                );
            } else {
                eprintln!("sup serve --once: {error}");
            }
            ExitCode::from(EXIT_UNREADABLE)
        }
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup serve [--bind 127.0.0.1:0] [--db PATH] [--actor NAME --account PROVIDER:HOST:USER-ID] [--repo PATH] [--github-repo OWNER/REPO [--gh-config-dir PATH] [--github-host HOST]] [--branch NAME] [--poll-interval-secs N] [--sandbox-image IMAGE [--sandbox-runtime auto|docker|podman|disabled]] [--once] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
