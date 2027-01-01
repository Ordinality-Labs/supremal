use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use forge_connect::{
    FetchOutcome, GhCliTransport, GitHubConnector, GraphQlTransport, RateBudget, RequestPriority,
};
use forge_core::account::AccountId;
use forge_core::next_step::{Actor, ChangeState, NextStep, NextStepEvidence, decide_next_step};
use forge_core::vcs::{
    DisagreementKind, GitBackendLoss, PairVerdict, RehearsalDisagreement, RehearsalOutcome,
    UnsupportedOperation, compare_rehearsal_outcomes, describe_git_backend_losses, track_changes,
};
use forge_git::jujutsu::JujutsuAdapter;
use forge_git::ordinality::OrdinalityAdapter;
use forge_git::vcs::{VcsAdapter, VcsError, detect_adapter, pair_verdict};
use forge_git::{
    CacheKey, Comparison, ManagedMirror, MergeKind, Rehearsal, RehearsalCache, RehearsalLimits,
    RemoteAuth, TrialMergeResult, safe_git_command,
};
use forge_store::profile::Profile;
use forge_store::{CachedMerge, RehearsalKey, RehearsalKind, SqliteStore};
use serde_json::{Value, json};

use crate::{
    EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json, redact_secrets,
    warn_on_startup_pause,
};

struct Options<'a> {
    json: bool,
    repo: &'a Path,
    trunk: Option<&'a str>,
    heads: Vec<&'a str>,
    prs: Vec<u64>,
    open_prs: bool,
    remote: Option<&'a str>,
    profile: Option<&'a str>,
    data_dir: Option<PathBuf>,
    limits: RehearsalLimits,
    db: Option<PathBuf>,
    landing_order: bool,
    output_limit: Option<usize>,
}

impl<'a> Options<'a> {
    fn parse(command: &str, args: &'a [String]) -> Result<Self, String> {
        let mut options = Self {
            json: false,
            repo: Path::new("."),
            trunk: None,
            heads: Vec::new(),
            prs: Vec::new(),
            open_prs: false,
            remote: None,
            profile: None,
            data_dir: None,
            limits: RehearsalLimits::default(),
            db: None,
            landing_order: false,
            output_limit: None,
        };
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            match arg {
                "--json" => options.json = true,
                "--open-prs" => options.open_prs = true,
                "--landing-order" if command == "rehearse" => options.landing_order = true,
                "--repo" | "--trunk" | "--head" | "--pr" | "--remote" | "--profile"
                | "--data-dir" | "--db" | "--max-heads" | "--timeout-secs" | "--limit" => {
                    let value = args
                        .next()
                        .filter(|value| !value.starts_with('-') && !value.is_empty())
                        .ok_or_else(|| format!("Missing value for {arg}"))?;
                    let invalid = || format!("Invalid value for {arg}");
                    match arg {
                        "--repo" => options.repo = Path::new(value),
                        "--trunk" => options.trunk = Some(value),
                        "--head" => options.heads.push(value),
                        "--pr" => {
                            let number = value
                                .parse::<u64>()
                                .ok()
                                .filter(|n| *n > 0)
                                .ok_or_else(invalid)?;
                            options.prs.push(number);
                        }
                        "--remote" => options.remote = Some(value),
                        "--profile" => options.profile = Some(value),
                        "--data-dir" => options.data_dir = Some(PathBuf::from(value)),
                        "--db" => options.db = Some(PathBuf::from(value)),
                        "--max-heads" => {
                            options.limits.max_heads = value.parse().map_err(|_| invalid())?
                        }
                        "--timeout-secs" => {
                            options.limits.max_duration =
                                Duration::from_secs(value.parse().map_err(|_| invalid())?);
                        }
                        "--limit" if command == "next" => {
                            options.output_limit = Some(
                                value
                                    .parse::<usize>()
                                    .ok()
                                    .filter(|n| *n > 0)
                                    .ok_or_else(invalid)?,
                            );
                        }
                        _ => return Err(format!("Unsupported option {arg}")),
                    }
                }
                _ => return Err(format!("Unsupported option {}", redact_secrets(arg))),
            }
        }
        if options.open_prs && options.profile.is_none() {
            return Err("--open-prs requires --profile <name>".into());
        }
        Ok(options)
    }

    fn is_remote_pr_mode(&self) -> bool {
        !self.prs.is_empty() || self.open_prs
    }
}

pub fn run(command: &str, args: &[String]) -> ExitCode {
    let options = match Options::parse(command, args) {
        Ok(options) => options,
        Err(error) => {
            return failure(
                command,
                args.iter().any(|a| a == "--json"),
                EXIT_USAGE,
                &error,
            );
        }
    };
    warn_on_startup_pause();
    let ord = std::env::var_os("SUP_ORD_BIN").map_or_else(OrdinalityAdapter::new, |bin| {
        OrdinalityAdapter::with_command(bin, [] as [&str; 0])
    });
    run_local(command, options, JujutsuAdapter::new(), ord)
}

fn run_local(
    command: &str,
    options: Options<'_>,
    jj: JujutsuAdapter,
    ord: OrdinalityAdapter,
) -> ExitCode {
    let started = Instant::now();
    let remaining = || {
        options
            .limits
            .max_duration
            .saturating_sub(started.elapsed())
    };
    let jj = jj.with_timeout(remaining());
    let discovered = if options.limits.max_duration.is_zero() {
        Ok(None)
    } else {
        JujutsuGitBackend::discover(options.repo, &jj)
    };
    let backend = match discovered {
        Ok(jj) => jj,
        Err(error) => return discovery_failure(command, options.json, &error),
    };
    let git_repo = backend
        .as_ref()
        .map_or(options.repo, |jj| jj.directory.as_path());
    let default_trunk = if backend.is_some() && options.trunk.is_none() {
        match jujutsu_default_trunk(git_repo, options.repo, &jj) {
            Ok(trunk) => trunk,
            Err(error) => return discovery_failure(command, options.json, &error),
        }
    } else {
        None
    };
    let remote_mode = options.is_remote_pr_mode();
    let (mirror, trunk, heads, labels, missing_prs) = if remote_mode {
        match prepare_remote_rehearsal(git_repo, &options, default_trunk.as_deref()) {
            Ok(prepared) => (
                Some(prepared.mirror),
                prepared.trunk,
                prepared.heads,
                prepared.labels,
                prepared.missing_prs,
            ),
            Err(error) => return failure(command, options.json, EXIT_FAILED, &error),
        }
    } else {
        match inputs(git_repo, &options, default_trunk.as_deref()) {
            Ok((trunk, heads, labels)) => (None, trunk, heads, labels, Vec::new()),
            Err(error) => {
                return failure(command, options.json, EXIT_UNREADABLE, &error.to_string());
            }
        }
    };
    let rehearsal_repo = mirror
        .as_ref()
        .map_or(git_repo, |mirror| mirror.mirror_dir());
    let mut cache = match options.db.as_ref().map(SqliteStore::open).transpose() {
        Ok(store) => store.map(PersistentCache::new),
        Err(error) => return failure(command, options.json, EXIT_FAILED, &error.to_string()),
    };
    let limits = RehearsalLimits {
        max_duration: remaining(),
        ..options.limits
    };
    let result = forge_git::rehearse(
        rehearsal_repo,
        &trunk,
        &heads,
        limits,
        cache.as_mut().map(|cache| cache as &mut dyn RehearsalCache),
        options.landing_order,
    );
    let report = match result {
        Ok(report) => report,
        Err(error) => return failure(command, options.json, EXIT_FAILED, &error.to_string()),
    };
    if let Some(cache) = cache
        && let Err(error) = cache.flush()
    {
        return failure(command, options.json, EXIT_FAILED, &error.to_string());
    }
    if command == "next" {
        return output_next(
            &options,
            &heads,
            &labels,
            &report,
            &missing_prs,
            remote_mode,
            backend.as_ref(),
        );
    }
    let ord_repo = if remote_mode {
        rehearsal_repo
    } else {
        options.repo
    };
    let ord = match ord_rehearsal(ord_repo, &trunk, &heads, &report, ord, remaining()) {
        Ok(ord) => ord,
        Err(error) => return failure(command, options.json, EXIT_FAILED, &error.to_string()),
    };
    output_rehearsal(
        options.json,
        &trunk,
        &labels,
        &report,
        &missing_prs,
        remote_mode,
        ord.as_ref(),
        backend.as_ref(),
    )
}

fn discovery_failure(command: &str, json: bool, error: &VcsError) -> ExitCode {
    let code = if matches!(error, VcsError::Io(error) if error.kind() == io::ErrorKind::TimedOut) {
        EXIT_INCOMPLETE
    } else {
        EXIT_UNREADABLE
    };
    failure(command, json, code, &error.to_string())
}

struct JujutsuGitBackend {
    directory: PathBuf,
    losses: Vec<GitBackendLoss>,
    unsupported: Vec<UnsupportedOperation>,
}

impl JujutsuGitBackend {
    fn discover(repo: &Path, jj: &JujutsuAdapter) -> Result<Option<Self>, VcsError> {
        let Some(workspace) = jj.workspace_root(repo)? else {
            return Ok(None);
        };
        if let Some(git) = git_worktree_root(repo).map_err(VcsError::Io)? {
            let workspace = workspace.canonicalize().map_err(VcsError::Io)?;
            if git != workspace && git.starts_with(workspace) {
                return Ok(None);
            }
        }
        let directory = jj.git_backend_dir(repo)?;
        let standalone = directory.ends_with(".jj/repo/store/git");
        let changes = track_changes(&jj.list_revisions(repo)?);
        Ok(Some(Self {
            directory,
            losses: describe_git_backend_losses(&changes, standalone),
            unsupported: jj.unsupported_operations(),
        }))
    }

    fn json(&self) -> Value {
        json!({
            "losses": self.losses.iter().map(|loss| json!({
                "kind": loss.kind, "message": loss.message,
            })).collect::<Vec<_>>(),
            "unsupported_operations": self.unsupported.iter().map(|item| json!({
                "operation": item.operation, "reason": item.reason,
            })).collect::<Vec<_>>(),
        })
    }

    fn print(&self) {
        println!("Using the Jujutsu Git backend.");
        for loss in &self.losses {
            println!("  {}", loss.message);
        }
        for item in &self.unsupported {
            println!("  Unsupported ({}): {}", item.operation, item.reason);
        }
    }
}

fn git_worktree_root(repo: &Path) -> io::Result<Option<PathBuf>> {
    let out =
        safe_git_command(Some(repo), &["rev-parse", "--show-toplevel"], None, false).output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let path = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
    #[cfg(unix)]
    let path = {
        use std::os::unix::ffi::OsStrExt;
        Path::new(std::ffi::OsStr::from_bytes(path))
    };
    #[cfg(not(unix))]
    let path = Path::new(
        std::str::from_utf8(path.strip_suffix(b"\r").unwrap_or(path)).map_err(io::Error::other)?,
    );
    path.canonicalize().map(Some)
}

fn jujutsu_default_trunk(
    git: &Path,
    workspace: &Path,
    jj: &JujutsuAdapter,
) -> Result<Option<String>, VcsError> {
    let branches = forge_git::local_heads(git, None).map_err(VcsError::Git)?;
    if branches.iter().any(|(name, _)| name == "refs/heads/main") {
        Ok(Some("refs/heads/main".to_owned()))
    } else {
        jj.trunk_commit(workspace)
    }
}

struct OrdRehearsal {
    pairs: Vec<PairVerdict>,
    disagreements: Vec<RehearsalDisagreement>,
    complete: bool,
    incomplete_reason: Option<&'static str>,
}

impl OrdRehearsal {
    fn timed_out() -> Self {
        Self {
            pairs: Vec::new(),
            disagreements: Vec::new(),
            complete: false,
            incomplete_reason: Some("Ordinality rehearsal time limit reached"),
        }
    }
}

fn ord_rehearsal(
    repo: &Path,
    trunk: &str,
    heads: &[String],
    report: &Rehearsal,
    ord: OrdinalityAdapter,
    remaining: Duration,
) -> Result<Option<OrdRehearsal>, VcsError> {
    if heads.is_empty() || report.coverage.hit_time_limit {
        return Ok(None);
    }
    if remaining.is_zero() {
        return Ok(Some(OrdRehearsal::timed_out()));
    }
    let ord = ord.with_timeout(remaining);
    match compare_ordinality_rehearsal(repo, trunk, &report.pairs, &ord) {
        Err(VcsError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut => {
            Ok(Some(OrdRehearsal::timed_out()))
        }
        result => result,
    }
}

fn compare_ordinality_rehearsal(
    repo: &Path,
    trunk: &str,
    pairs: &[Comparison],
    ord: &OrdinalityAdapter,
) -> Result<Option<OrdRehearsal>, VcsError> {
    let adapter = detect_adapter(repo, ord)?;
    let mut seen = HashSet::new();
    let heads = pairs
        .iter()
        .flat_map(|pair| [&pair.left_commit, &pair.right_commit])
        .filter(|&head| seen.insert(head))
        .cloned()
        .collect::<Vec<_>>();
    let Some(mut ord_pairs) = adapter.rehearse_pairs(repo, trunk, &heads)? else {
        return Ok(None);
    };
    let git = pairs.iter().map(pair_verdict).collect::<Vec<_>>();
    let disagreements = compare_rehearsal_outcomes(&git, "ord", &ord_pairs);
    let git_pairs: HashSet<_> = git.iter().map(PairVerdict::unordered_key).collect();
    ord_pairs.retain(|pair| git_pairs.contains(&pair.unordered_key()));
    let complete = ord_pairs
        .iter()
        .all(|pair| !matches!(pair.outcome, RehearsalOutcome::Error { .. }));
    Ok(Some(OrdRehearsal {
        pairs: ord_pairs,
        disagreements,
        complete,
        incomplete_reason: None,
    }))
}

type Labels = HashMap<String, String>;
type Inputs = (String, Vec<String>, Labels);

struct RemoteRehearsalInputs {
    mirror: ManagedMirror,
    trunk: String,
    heads: Vec<String>,
    labels: Labels,
    missing_prs: Vec<u64>,
}

fn resolve_data_root(data_dir: Option<&Path>, db: Option<&Path>) -> PathBuf {
    if let Some(dir) = data_dir {
        return dir.to_path_buf();
    }
    if let Some(dir) = std::env::var_os("SUP_DATA_DIR").filter(|value| !value.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(parent) = db
        .and_then(Path::parent)
        .filter(|path| !path.as_os_str().is_empty())
    {
        return parent.to_path_buf();
    }
    PathBuf::from(".supremal")
}

fn mirror_repo_id(repo: &Path) -> String {
    let canonical = repo
        .canonicalize()
        .or_else(|_| std::path::absolute(repo))
        .unwrap_or_else(|_| repo.to_path_buf());
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in canonical.to_string_lossy().as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("rehearse-{hash:016x}")
}

fn is_url_or_scp_remote(raw: &str) -> bool {
    if raw.contains("://") {
        return true;
    }
    if let Some((prefix, rest)) = raw.split_once(':') {
        let is_windows_drive = prefix.len() == 1
            && prefix.as_bytes()[0].is_ascii_alphabetic()
            && rest.starts_with(['/', '\\']);
        if !is_windows_drive && !prefix.is_empty() && !prefix.contains(['/', '\\']) {
            return true;
        }
    }
    false
}

fn git_remote_url(repo: &Path, name: &str) -> Result<Option<String>, String> {
    let out = safe_git_command(Some(repo), &["remote", "get-url", "--", name], None, false)
        .output()
        .map_err(|err| format!("failed to inspect git remote '{name}': {err}"))?;
    if !out.status.success() {
        return Ok(None);
    }
    let url = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if url.is_empty() {
        return Ok(None);
    }
    Ok(Some(url))
}

fn absolutize_local_remote(base_dir: Option<&Path>, raw: &str) -> String {
    if is_url_or_scp_remote(raw) {
        return raw.to_owned();
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return raw.to_owned();
    }
    let joined = match base_dir {
        Some(base) => base.join(path),
        None => path.to_path_buf(),
    };
    std::path::absolute(&joined)
        .unwrap_or(joined)
        .to_string_lossy()
        .into_owned()
}

fn resolve_remote_target(git_repo: &Path, requested: Option<&str>) -> Result<String, String> {
    let remote = requested.unwrap_or("origin");
    if let Some(url) = git_remote_url(git_repo, remote)? {
        return Ok(absolutize_local_remote(Some(git_repo), &url));
    }
    let looks_like_direct_target = is_url_or_scp_remote(remote)
        || remote.contains(['/', '\\'])
        || remote.ends_with(".git")
        || Path::new(remote).exists();
    if requested.is_some() && looks_like_direct_target {
        return Ok(absolutize_local_remote(None, remote));
    }
    Err(format!(
        "remote '{}' is not configured in {}",
        redact_secrets(remote),
        git_repo.display()
    ))
}

fn parse_github_remote(raw: &str) -> Option<(String, String, String)> {
    let raw = raw.trim();
    if raw.is_empty() || raw.starts_with("file://") {
        return None;
    }
    let (host_part, path_part) = if let Some((_, rest)) = raw.split_once("://") {
        let (authority, path) = rest.split_once('/')?;
        let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let host = host_port
            .split_once(':')
            .map_or(host_port, |(h, _)| h)
            .trim();
        (host, path)
    } else if is_url_or_scp_remote(raw) {
        let (host_part, path) = raw.split_once(':')?;
        let host = host_part.rsplit_once('@').map_or(host_part, |(_, h)| h);
        (host.trim(), path)
    } else {
        return None;
    };
    if host_part.is_empty()
        || !host_part.contains('.')
        || host_part.contains(['/', '\\', ' ', '\t'])
    {
        return None;
    }
    let path = path_part.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let mut parts = path.split('/');
    let owner = parts.next()?.trim();
    let repo = parts.next()?.trim();
    if owner.is_empty() || repo.is_empty() || parts.next().is_some() {
        return None;
    }
    Some((
        host_part.to_ascii_lowercase(),
        owner.to_owned(),
        repo.to_owned(),
    ))
}

fn resolve_github_coordinates(
    git_repo: &Path,
    fetch_remote: &str,
) -> Option<(String, String, String)> {
    if let Some(coords) = parse_github_remote(fetch_remote) {
        return Some(coords);
    }
    git_remote_url(git_repo, "origin")
        .ok()
        .flatten()
        .and_then(|url| parse_github_remote(&url))
}

fn discover_open_pr_numbers<T: GraphQlTransport>(
    connector: &mut GitHubConnector<T>,
    owner: &str,
    repo: &str,
    now_ms: i64,
) -> Result<Vec<u64>, String> {
    match connector.fetch_open_changes_with_priority(
        owner,
        repo,
        RequestPriority::Foreground,
        now_ms,
    ) {
        FetchOutcome::Complete { value, .. } => Ok(value.into_iter().map(|pr| pr.number).collect()),
        FetchOutcome::Empty { .. } => Ok(Vec::new()),
        FetchOutcome::Partial { reason, .. } => Err(format!(
            "incomplete open pull request list from GitHub: {reason}"
        )),
        FetchOutcome::Denied { message, .. } => Err(format!(
            "GitHub open pull request discovery denied: {message}"
        )),
        FetchOutcome::Deleted {
            target, message, ..
        } => Err(format!("GitHub repository {target} unavailable: {message}")),
        FetchOutcome::RateLimited { message, .. } => Err(format!(
            "GitHub open pull request discovery rate limited: {message}"
        )),
        FetchOutcome::Stale { reason, .. } => Err(format!(
            "GitHub open pull request discovery returned stale data: {reason}"
        )),
    }
}

fn select_remote_auth(profile_config_dir: Option<PathBuf>, has_profile: bool) -> RemoteAuth {
    if has_profile {
        return RemoteAuth::GhCli {
            config_dir: profile_config_dir,
        };
    }
    const AMBIENT_AUTH_VARS: [&str; 5] = [
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "SSH_AUTH_SOCK",
    ];
    if AMBIENT_AUTH_VARS
        .iter()
        .any(|var| std::env::var_os(var).is_some_and(|value| !value.is_empty()))
    {
        RemoteAuth::InheritEnv
    } else {
        RemoteAuth::Anonymous
    }
}

fn prepare_remote_rehearsal(
    git_repo: &Path,
    options: &Options<'_>,
    default_trunk: Option<&str>,
) -> Result<RemoteRehearsalInputs, String> {
    let data_root = resolve_data_root(options.data_dir.as_deref(), options.db.as_deref());
    let fetch_remote = resolve_remote_target(git_repo, options.remote)?;
    let github_coords = resolve_github_coordinates(git_repo, &fetch_remote);

    let mut pr_numbers = Vec::new();
    let mut seen_prs = HashSet::new();
    let mut profile_config_dir = None;

    if let Some(profile_name) = options.profile {
        let profile = Profile::new(&data_root, profile_name)
            .map_err(|err| format!("invalid profile '{profile_name}': {err}"))?;
        if options.open_prs {
            let (host, owner, repo) = github_coords.ok_or_else(|| {
                "could not determine GitHub owner/repo from remote URL for --open-prs".to_owned()
            })?;
            let host_id = AccountId::new("github", &host, "0")
                .ok_or_else(|| format!("invalid GitHub host '{host}'"))?;
            let repo_slug = format!("{owner}/{repo}");
            let account = SqliteStore::open_readonly(profile.database())
                .map_err(|err| format!("could not open profile '{profile_name}': {err}"))?
                .resolve_repository_account(&host_id, &repo_slug)
                .map_err(|err| format!("could not resolve account for {repo_slug}: {err}"))?;
            profile_config_dir = Some(profile.gh_config(&account));
            let transport = GhCliTransport::new(profile, account)
                .map_err(|err| format!("could not initialize GitHub transport: {err}"))?;
            let now_ms = cache_timestamp_ms().unwrap_or(0);
            let mut connector = GitHubConnector::new(transport, RateBudget::default_at(now_ms));
            for pr in discover_open_pr_numbers(&mut connector, &owner, &repo, now_ms)? {
                if seen_prs.insert(pr) {
                    pr_numbers.push(pr);
                }
            }
        } else if let Some((host, owner, repo)) = &github_coords
            && let Some(host_id) = AccountId::new("github", host, "0")
            && let Ok(store) = SqliteStore::open_readonly(profile.database())
            && let Ok(account) =
                store.resolve_repository_account(&host_id, &format!("{owner}/{repo}"))
        {
            profile_config_dir = Some(profile.gh_config(&account));
        }
    }

    for &pr in &options.prs {
        if seen_prs.insert(pr) {
            pr_numbers.push(pr);
        }
    }

    let auth = select_remote_auth(profile_config_dir, options.profile.is_some());
    let repo_id = mirror_repo_id(git_repo);
    let mirror = ManagedMirror::ensure_from_local(&data_root, &repo_id, git_repo)
        .map_err(|err| format!("could not prepare managed mirror: {err}"))?;
    let fetch_result = mirror
        .fetch_remote_pr_heads(&fetch_remote, &pr_numbers, &auth)
        .map_err(|err| format!("could not fetch remote pull request heads: {err}"))?;

    let mirror_dir = mirror.mirror_dir();
    let trunk_ref = resolve_trunk_ref(mirror_dir, options.trunk, default_trunk)
        .map_err(|err| err.to_string())?;
    let mut revs = vec![trunk_ref];
    revs.extend(&options.heads);
    let commits = forge_git::resolve_commits(mirror_dir, &revs).map_err(|err| err.to_string())?;
    let mut commits = commits.into_iter();
    let trunk = commits.next().expect("trunk");

    let mut candidates: Vec<(String, String)> = options
        .heads
        .iter()
        .map(|head| (*head).to_owned())
        .zip(commits)
        .collect();
    for pr in &pr_numbers {
        if let Some(oid) = fetch_result.fetched.get(pr) {
            candidates.push((format!("pr#{pr}"), oid.clone()));
        }
    }

    let mut heads = Vec::new();
    let mut labels = HashMap::new();
    for (label, oid) in candidates {
        if let std::collections::hash_map::Entry::Vacant(entry) = labels.entry(oid) {
            heads.push(entry.key().clone());
            entry.insert(redact_secrets(&label));
        }
    }

    Ok(RemoteRehearsalInputs {
        mirror,
        trunk,
        heads,
        labels,
        missing_prs: fetch_result.missing,
    })
}

fn resolve_trunk_ref<'a>(
    repo: &Path,
    explicit: Option<&'a str>,
    default_trunk: Option<&'a str>,
) -> Result<&'a str, forge_git::GitError> {
    if let Some(trunk) = explicit.or(default_trunk) {
        return Ok(trunk);
    }
    let branches = forge_git::local_heads(repo, None)?;
    if branches.iter().any(|(name, _)| name == "refs/heads/main") {
        Ok("refs/heads/main")
    } else {
        Ok("HEAD")
    }
}

fn inputs(
    repo: &Path,
    options: &Options<'_>,
    default_trunk: Option<&str>,
) -> Result<Inputs, forge_git::GitError> {
    let trunk_ref = resolve_trunk_ref(repo, options.trunk, default_trunk)?;
    let mut revs = vec![trunk_ref];
    revs.extend(&options.heads);
    let commits = forge_git::resolve_commits(repo, &revs)?;
    let mut commits = commits.into_iter();
    let trunk = commits.next().expect("trunk");
    let candidates: Vec<_> = if options.heads.is_empty() {
        let mut discovered = Vec::new();
        for (name, oid) in forge_git::local_heads(repo, Some(&trunk))? {
            if forge_git::share_history(repo, &trunk, &oid)? {
                discovered.push((name.trim_start_matches("refs/heads/").to_owned(), oid));
            }
        }
        discovered
    } else {
        options
            .heads
            .iter()
            .map(|head| (*head).to_owned())
            .zip(commits)
            .collect()
    };
    let mut heads = Vec::new();
    let mut labels = HashMap::new();
    for (label, oid) in candidates {
        if let std::collections::hash_map::Entry::Vacant(entry) = labels.entry(oid) {
            heads.push(entry.key().clone());
            entry.insert(redact_secrets(&label));
        }
    }
    Ok((trunk, heads, labels))
}

fn failure(command: &str, json: bool, code: u8, error: &str) -> ExitCode {
    let error = redact_secrets(error);
    if json {
        let data = if command == "next" {
            json!({ "error": error, "items": [], "total": 0, "shown": 0, "partial": true })
        } else {
            json!({ "error": error })
        };
        emit_json(command, false, &data.to_string());
    } else {
        eprintln!("{error}");
    }
    ExitCode::from(code)
}

#[allow(clippy::too_many_arguments)]
fn output_rehearsal(
    json: bool,
    trunk: &str,
    labels: &Labels,
    report: &Rehearsal,
    missing_prs: &[u64],
    remote_mode: bool,
    ord: Option<&OrdRehearsal>,
    jj: Option<&JujutsuGitBackend>,
) -> ExitCode {
    let coverage = &report.coverage;
    let coverage_complete = coverage.complete() && missing_prs.is_empty();
    let complete = coverage_complete && ord.is_none_or(|ord| ord.complete);
    let conflicts = report
        .trunk
        .iter()
        .chain(&report.pairs)
        .filter(|row| !row.result.clean)
        .count();
    let ord_conflicts = ord.is_some_and(|ord| {
        ord.pairs
            .iter()
            .any(|pair| matches!(pair.outcome, RehearsalOutcome::Conflict { .. }))
    });
    let disagreements = ord.is_some_and(|ord| !ord.disagreements.is_empty());
    let (status, description) = if !complete {
        ("incomplete", "incomplete")
    } else if conflicts == 0 && ord_conflicts {
        (
            "conflicts",
            "Git clean text merge, Ordinality reported conflicts",
        )
    } else if disagreements {
        ("conflicts", "conflicts; Git and Ordinality disagree")
    } else if conflicts > 0 {
        ("conflicts", "conflicts")
    } else {
        ("clean_text_merge", "clean text merge")
    };
    if json {
        let mut data = json!({
            "status": status,
            "trunk_commit": trunk,
            "coverage": {
                "heads_total": coverage.heads_total, "heads_checked": coverage.heads_checked,
                "pairs_total": coverage.pairs_total, "pairs_checked": coverage.pairs_checked,
                "hit_head_limit": coverage.hit_head_limit, "hit_time_limit": coverage.hit_time_limit,
                "complete": coverage_complete,
            },
            "trunk": report.trunk.iter().map(|row| comparison(row, None, Some(&labels[&row.right_commit]))).collect::<Vec<_>>(),
            "pairs": report.pairs.iter().map(|row| comparison(row, Some(&labels[&row.left_commit]), Some(&labels[&row.right_commit]))).collect::<Vec<_>>(),
        });
        if remote_mode || !missing_prs.is_empty() {
            data["missing_prs"] = json!(missing_prs);
        }
        if let Some(landing) = &report.landing_order {
            data["landing_order"] = json!({
                "direct_conflicts": landing.direct_conflicts,
                "landing_order_conflicts": landing.landing_order_conflicts,
                "only_in_landing_order": landing.only_in_landing_order,
                "only_in_direct": landing.only_in_direct,
            });
        }
        if let Some(ord) = ord {
            if let Some(reason) = ord.incomplete_reason {
                data["ord_rehearsal_incomplete_reason"] = json!(reason);
            }
            data["ord_rehearsal"] = json!(
                ord.pairs
                    .iter()
                    .map(|pair| json!({
                        "left_commit": pair.left,
                        "right_commit": pair.right,
                        "left": labels[&pair.left],
                        "right": labels[&pair.right],
                        "outcome": outcome_json(&pair.outcome),
                    }))
                    .collect::<Vec<_>>()
            );
            data["disagreements"] = json!(
                ord.disagreements
                    .iter()
                    .map(|row| json!({
                        "left_commit": row.left,
                        "right_commit": row.right,
                        "left": labels[&row.left],
                        "right": labels[&row.right],
                        "engine": row.vcs_engine,
                        "kind": disagreement_code(row.kind),
                        "git": outcome_json(&row.git),
                        "ord": outcome_json(&row.vcs),
                    }))
                    .collect::<Vec<_>>()
            );
        }
        if let Some(jj) = jj {
            data["jujutsu_git_backend"] = jj.json();
        }
        emit_json("rehearse", complete, &data.to_string());
    } else {
        if let Some(jj) = jj {
            jj.print();
        }
        println!(
            "Rehearsal: {description}. Checked {}/{} heads and {}/{} eligible pairs.",
            coverage.heads_checked,
            coverage.heads_total,
            coverage.pairs_checked,
            coverage.pairs_total
        );
        if coverage.hit_head_limit {
            println!("Head limit reached.");
        }
        if coverage.hit_time_limit {
            println!("Time limit reached.");
        }
        if !missing_prs.is_empty() {
            println!(
                "Missing pull request refs: {}.",
                format_missing_prs(missing_prs)
            );
        }
        for row in report.trunk.iter().filter(|row| !row.result.clean) {
            println!("Trunk vs {}: {}", labels[&row.right_commit], paths(row));
        }
        for row in report.pairs.iter().filter(|row| !row.result.clean) {
            println!(
                "{} vs {}: {}",
                labels[&row.left_commit],
                labels[&row.right_commit],
                paths(row)
            );
        }
        if let Some(landing) = &report.landing_order {
            println!(
                "Landing order: {} direct, {} sequential, {} only sequential, {} only direct.",
                landing.direct_conflicts,
                landing.landing_order_conflicts,
                landing.only_in_landing_order,
                landing.only_in_direct
            );
        }
        if let Some(ord) = ord {
            if let Some(reason) = ord.incomplete_reason {
                println!("{reason}.");
            }
            println!("Ordinality rehearsal: {} pair(s).", ord.pairs.len());
            for pair in &ord.pairs {
                println!(
                    "  {} vs {}: {}",
                    labels[&pair.left],
                    labels[&pair.right],
                    outcome_text(&pair.outcome),
                );
            }
            for row in &ord.disagreements {
                println!(
                    "Disagreement, {} vs {}: Git {}; ord {}.",
                    labels[&row.left],
                    labels[&row.right],
                    outcome_text(&row.git),
                    outcome_text(&row.vcs),
                );
            }
        }
    }
    ExitCode::from(if complete { EXIT_OK } else { EXIT_INCOMPLETE })
}

fn disagreement_code(kind: DisagreementKind) -> &'static str {
    match kind {
        DisagreementKind::GitCleanVcsConflict => "git_clean_vcs_conflict",
        DisagreementKind::GitConflictVcsClean => "git_conflict_vcs_clean",
        DisagreementKind::ConflictPathsDiffer => "conflict_paths_differ",
        DisagreementKind::EngineError => "engine_error",
    }
}

fn outcome_json(outcome: &RehearsalOutcome) -> Value {
    match outcome {
        RehearsalOutcome::Clean => json!({ "status": "clean" }),
        RehearsalOutcome::Conflict { paths } => json!({
            "status": "conflict",
            "paths": paths.iter().map(|path| redact_secrets(path)).collect::<Vec<_>>(),
        }),
        RehearsalOutcome::Error { message } => json!({
            "status": "error",
            "message": redact_secrets(message),
        }),
    }
}

fn outcome_text(outcome: &RehearsalOutcome) -> String {
    match outcome {
        RehearsalOutcome::Clean => "clean".into(),
        RehearsalOutcome::Conflict { paths } if paths.is_empty() => "conflict".into(),
        RehearsalOutcome::Conflict { paths } => {
            format!("conflict ({})", redact_secrets(&paths.join(", ")))
        }
        RehearsalOutcome::Error { message } => format!("error ({})", redact_secrets(message)),
    }
}

fn paths(row: &Comparison) -> String {
    let paths = row.result.conflict_paths.join(", ");
    if paths.is_empty() {
        "conflict".into()
    } else {
        redact_secrets(&paths)
    }
}

fn comparison(row: &Comparison, left: Option<&String>, right: Option<&String>) -> Value {
    json!({
        "left_commit": row.left_commit, "right_commit": row.right_commit,
        "left": left, "right": right,
        "clean": row.result.clean, "tree_oid": row.result.tree_oid,
        "conflict_paths": row.result.conflict_paths.iter().map(|path| redact_secrets(path)).collect::<Vec<_>>(),
    })
}

fn evidence_json(evidence: NextStepEvidence<'_>) -> Value {
    match evidence {
        NextStepEvidence::MissingOrStale { source, since } => json!({
            "kind": "missing_or_stale",
            "source": source,
            "since": since,
        }),
        NextStepEvidence::OwnCheckFailed {
            job,
            failure,
            repro_command,
        } => json!({
            "kind": "own_check_failed",
            "job": job,
            "failure": failure,
            "repro_command": repro_command,
        }),
        NextStepEvidence::ConflictsWithTrunk { paths, landing } => json!({
            "kind": "conflicts_with_trunk",
            "paths": paths,
            "landing": landing,
        }),
        NextStepEvidence::RepairsOpenIncident { incident_id } => json!({
            "kind": "repairs_open_incident",
            "incident_id": incident_id,
        }),
        NextStepEvidence::OpenIncident { incident_id } => json!({
            "kind": "open_incident",
            "incident_id": incident_id,
        }),
        NextStepEvidence::NeedsDecision { decision_owner } => json!({
            "kind": "needs_decision",
            "decision_owner": decision_owner,
        }),
        NextStepEvidence::QueuedSiblingConflict {
            blocking_change,
            paths,
            repair_needed_when,
        } => json!({
            "kind": "queued_sibling_conflict",
            "blocking_change": blocking_change,
            "paths": paths,
            "repair_needed_when": repair_needed_when,
        }),
        NextStepEvidence::QueuedOrRunning {
            queue_position,
            normal_duration_ms,
        } => json!({
            "kind": "queued_or_running",
            "queue_position": queue_position,
            "normal_duration_ms": normal_duration_ms,
        }),
    }
}

fn format_missing_prs(missing_prs: &[u64]) -> String {
    missing_prs
        .iter()
        .map(|pr| format!("pr#{pr}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn output_next(
    options: &Options<'_>,
    heads: &[String],
    labels: &Labels,
    report: &Rehearsal,
    missing_prs: &[u64],
    remote_mode: bool,
    jj: Option<&JujutsuGitBackend>,
) -> ExitCode {
    if !options.json
        && let Some(jj) = jj
    {
        jj.print();
    }
    let mut earlier_conflict: HashMap<usize, (usize, Vec<String>)> = HashMap::new();
    let indices: HashMap<_, _> = heads
        .iter()
        .enumerate()
        .map(|(i, head)| (head, i))
        .collect();
    for row in report.pairs.iter().filter(|row| !row.result.clean) {
        let left = indices[&row.left_commit];
        let right = indices[&row.right_commit];
        let (earlier, later) = if left < right {
            (left, right)
        } else {
            (right, left)
        };
        let redacted: Vec<String> = row
            .result
            .conflict_paths
            .iter()
            .map(|path| redact_secrets(path))
            .collect();
        earlier_conflict
            .entry(later)
            .and_modify(|existing| {
                if earlier < existing.0 {
                    *existing = (earlier, redacted.clone());
                }
            })
            .or_insert((earlier, redacted));
    }
    let trunk: HashMap<_, _> = report
        .trunk
        .iter()
        .map(|row| {
            let redacted: Vec<String> = row
                .result
                .conflict_paths
                .iter()
                .map(|path| redact_secrets(path))
                .collect();
            (&row.right_commit, (row.result.clean, redacted))
        })
        .collect();
    let shown = options.output_limit.unwrap_or(heads.len()).min(heads.len());
    let coverage_complete = report.coverage.complete() && missing_prs.is_empty();
    let partial = shown < heads.len() || !coverage_complete;
    let items: Vec<_> = heads
        .iter()
        .take(shown)
        .enumerate()
        .map(|(i, head)| {
            let trunk_entry = trunk.get(head);
            let conflicts_with_trunk = matches!(trunk_entry, Some((false, _)));
            let trunk_paths: Vec<&str> = trunk_entry
                .map(|(_, paths)| paths.iter().map(String::as_str).collect())
                .unwrap_or_default();
            let sibling_entry = earlier_conflict.get(&i);
            let conflicts_with_change_ahead = sibling_entry.is_some();
            let blocking_change =
                sibling_entry.map(|(earlier, _)| labels[&heads[*earlier]].as_str());
            let sibling_paths: Vec<&str> = sibling_entry
                .map(|(_, paths)| paths.iter().map(String::as_str).collect())
                .unwrap_or_default();
            let data_missing_or_stale =
                !coverage_complete && !conflicts_with_trunk && !conflicts_with_change_ahead;
            let decision = decide_next_step(&ChangeState {
                data_missing_or_stale,
                missing_source: data_missing_or_stale.then_some("rehearsal"),
                conflicts_with_trunk,
                trunk_conflict_paths: &trunk_paths,
                conflicts_with_change_ahead,
                blocking_change,
                sibling_conflict_paths: &sibling_paths,
                queued: true,
                queue_position: u32::try_from(i + 1).ok(),
                evidence_age_ms: 0,
                ..ChangeState::EMPTY
            });
            if !options.json {
                println!("{}: {}", labels[head], decision.message);
            }
            json!({
                "change": labels[head],
                "commit": head,
                "rule_order": decision.rule_order,
                "step": match decision.step {
                    NextStep::Wait => "wait", NextStep::Repair => "repair", NextStep::Decide => "decide",
                    NextStep::Unknown => "unknown",
                },
                "actor": match decision.actor {
                    Actor::Agent => "agent", Actor::Maintainer => "maintainer", Actor::None => "none",
                },
                "reason_code": decision.reason_code,
                "message": decision.message,
                "do_not_push": decision.do_not_push,
                "evidence_age_ms": decision.evidence_age_ms,
                "evidence": evidence_json(decision.evidence),
            })
        })
        .collect();
    if options.json {
        let mut data = json!({
            "items": items, "total": heads.len(), "shown": shown, "partial": partial,
        });
        if remote_mode || !missing_prs.is_empty() {
            data["missing_prs"] = json!(missing_prs);
        }
        if let Some(jj) = jj {
            data["jujutsu_git_backend"] = jj.json();
        }
        emit_json("next", !partial, &data.to_string());
    } else {
        if !missing_prs.is_empty() {
            println!(
                "Missing pull request refs: {}.",
                format_missing_prs(missing_prs)
            );
        }
        println!(
            "Next steps: {shown} of {} open changes (partial: {partial}).",
            heads.len()
        );
    }
    ExitCode::from(if partial { EXIT_INCOMPLETE } else { EXIT_OK })
}

struct PersistentCache {
    store: SqliteStore,
    pending: Vec<PendingMerge>,
}

struct PendingMerge {
    kind: MergeKind,
    left: String,
    right: String,
    attributes: String,
    result: CachedMerge,
}

fn store_key(key: CacheKey<'_>) -> RehearsalKey<'_> {
    RehearsalKey {
        kind: match key.kind {
            MergeKind::Trunk => RehearsalKind::Trunk,
            MergeKind::Pair => RehearsalKind::Pair,
        },
        left_commit: key.left_commit,
        right_commit: key.right_commit,
        attributes: key.attributes,
    }
}

impl PersistentCache {
    fn new(store: SqliteStore) -> Self {
        Self {
            store,
            pending: Vec::new(),
        }
    }

    fn flush(mut self) -> Result<(), forge_store::StoreError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let pending = self.pending;
        self.store.put_rehearsal_batch(pending.iter().map(|entry| {
            (
                store_key(CacheKey {
                    kind: entry.kind,
                    left_commit: &entry.left,
                    right_commit: &entry.right,
                    attributes: &entry.attributes,
                }),
                &entry.result,
            )
        }))
    }
}

#[allow(clippy::disallowed_methods)]
fn cache_timestamp_ms() -> Result<i64, Box<dyn std::error::Error>> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

impl RehearsalCache for PersistentCache {
    fn get(
        &self,
        key: CacheKey<'_>,
    ) -> Result<Option<TrialMergeResult>, Box<dyn std::error::Error>> {
        Ok(self
            .store
            .get_rehearsal(store_key(key))?
            .map(|entry| TrialMergeResult {
                clean: entry.clean,
                tree_oid: entry.tree_oid,
                conflict_paths: entry.conflict_paths,
            }))
    }

    fn put(
        &mut self,
        key: CacheKey<'_>,
        result: &TrialMergeResult,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.pending.push(PendingMerge {
            kind: key.kind,
            left: key.left_commit.to_owned(),
            right: key.right_commit.to_owned(),
            attributes: key.attributes.to_owned(),
            result: CachedMerge {
                clean: result.clean,
                tree_oid: result.tree_oid.clone(),
                conflict_paths: result.conflict_paths.clone(),
                computed_at_ms: cache_timestamp_ms()?,
            },
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Repo(PathBuf);

    impl Repo {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "sup-rehearse-jj-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            let repo = Self(path);
            Self::init(&repo.0);
            repo
        }

        fn init(path: &Path) {
            Self::git(path, &["init", "-b", "main"]);
            Self::git(path, &["config", "user.name", "Test"]);
            Self::git(path, &["config", "user.email", "test@example.invalid"]);
            Self::git(path, &["commit", "--allow-empty", "-m", "base"]);
        }

        fn git(path: &Path, args: &[&str]) -> String {
            let out = safe_git_command(Some(path), args, None, false)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        }

        fn pair(&self) -> [String; 3] {
            let base = Self::git(&self.0, &["rev-parse", "HEAD"]);
            let branch = |name: &str| {
                Self::git(&self.0, &["checkout", "-b", name, "main"]);
                fs::write(self.0.join(name), name).unwrap();
                Self::git(&self.0, &["add", name]);
                Self::git(&self.0, &["commit", "-m", name]);
                Self::git(&self.0, &["rev-parse", "HEAD"])
            };
            let ids = [base, branch("first"), branch("second")];
            fs::write(
                self.0.join("jj-fixture.json"),
                serde_json::to_vec(&ids).unwrap(),
            )
            .unwrap();
            ids
        }
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn python() -> &'static str {
        ["python3", "python"]
            .into_iter()
            .find(|program| {
                Command::new(program)
                    .arg("--version")
                    .output()
                    .is_ok_and(|out| out.status.success())
            })
            .expect("Python is required for adapter tests")
    }

    fn mock(script: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../forge-git/tests")
            .join(script)
    }

    fn jj(scenario: &str) -> JujutsuAdapter {
        JujutsuAdapter::with_command(
            python(),
            [mock("mock_jj.py").as_os_str(), scenario.as_ref()],
        )
    }

    fn ord(scenario: &str) -> OrdinalityAdapter {
        OrdinalityAdapter::with_command(
            python(),
            [mock("mock_ord.py").as_os_str(), scenario.as_ref()],
        )
    }

    fn options(repo: &Path, max_duration: Duration) -> Options<'_> {
        Options {
            json: true,
            repo,
            trunk: None,
            heads: Vec::new(),
            prs: Vec::new(),
            open_prs: false,
            remote: None,
            profile: None,
            data_dir: None,
            limits: RehearsalLimits {
                max_duration,
                ..RehearsalLimits::default()
            },
            db: None,
            landing_order: false,
            output_limit: None,
        }
    }

    #[test]
    fn nested_git_worktree_is_not_replaced_by_enclosing_jujutsu_workspace() {
        let repo = Repo::new();
        repo.pair();
        let child = repo.0.join("child");
        let nested = repo.0.join("nested");
        fs::create_dir(&child).unwrap();
        fs::create_dir(&nested).unwrap();
        Repo::init(&nested);
        let adapter = jj("colocated");
        assert!(
            JujutsuGitBackend::discover(&child, &adapter)
                .unwrap()
                .is_some()
        );
        assert!(
            JujutsuGitBackend::discover(&nested, &adapter)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn standalone_rehearsal_uses_jujutsu_trunk_when_git_head_is_unborn() {
        let repo = Repo::new();
        let [base, ..] = repo.pair();
        let git = ".jj/repo/store/git";
        Repo::git(&repo.0, &["init", "--bare", git]);
        Repo::git(&repo.0, &["push", git, "main:refs/remotes/origin/main"]);
        fs::remove_dir_all(repo.0.join(".git")).unwrap();
        let backend = repo.0.join(git);
        assert!(forge_git::resolve_commits(&backend, &["HEAD", "refs/heads/main"]).is_err());
        let adapter = jj("standalone");
        assert_eq!(
            jujutsu_default_trunk(&backend, &repo.0, &adapter).unwrap(),
            Some(base)
        );
        assert_eq!(
            run_local(
                "rehearse",
                options(&repo.0, Duration::from_secs(20)),
                adapter,
                ord("plain")
            ),
            ExitCode::from(EXIT_OK)
        );
    }

    #[test]
    fn missing_jujutsu_trunk_falls_back_to_git_head() {
        let repo = Repo::new();
        repo.pair();
        Repo::git(&repo.0, &["branch", "-m", "main", "base"]);
        for command in ["rehearse", "next"] {
            assert_eq!(
                run_local(
                    command,
                    options(&repo.0, Duration::from_secs(20)),
                    jj("missing-trunk"),
                    ord("plain"),
                ),
                ExitCode::from(EXIT_OK)
            );
        }
    }

    #[test]
    fn colocated_jujutsu_still_reports_ordinality_verdicts() {
        let repo = Repo::new();
        repo.pair();
        assert_eq!(
            run_local(
                "rehearse",
                options(&repo.0, Duration::from_secs(20)),
                jj("colocated"),
                ord("pair-incomplete")
            ),
            ExitCode::from(EXIT_INCOMPLETE)
        );
    }

    #[test]
    fn jujutsu_discovery_cannot_exceed_the_requested_rehearsal_budget() {
        let repo = Repo::new();
        let start = Instant::now();
        assert_eq!(
            run_local(
                "rehearse",
                options(&repo.0, Duration::from_secs(1)),
                jj("slow"),
                ord("plain")
            ),
            ExitCode::from(EXIT_INCOMPLETE)
        );
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn parse_accepts_remote_pr_flags_and_rejects_invalid_combinations() {
        let args: Vec<String> = [
            "--repo",
            "/tmp/repo",
            "--pr",
            "12",
            "--pr",
            "15",
            "--open-prs",
            "--remote",
            "origin",
            "--profile",
            "work",
            "--data-dir",
            "/tmp/data",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = Options::parse("rehearse", &args).unwrap();
        assert!(parsed.json);
        assert_eq!(parsed.repo, Path::new("/tmp/repo"));
        assert_eq!(parsed.prs, vec![12, 15]);
        assert!(parsed.open_prs);
        assert_eq!(parsed.remote, Some("origin"));
        assert_eq!(parsed.profile, Some("work"));
        assert_eq!(parsed.data_dir, Some(PathBuf::from("/tmp/data")));
        assert!(parsed.is_remote_pr_mode());

        // --open-prs without --profile fails with a clear usage error.
        let missing_profile: Vec<String> = ["--open-prs"].into_iter().map(String::from).collect();
        assert!(
            Options::parse("rehearse", &missing_profile)
                .err()
                .unwrap()
                .contains("--profile")
        );

        // --pr 0 and non-numeric --pr fail.
        for bad in ["0", "abc"] {
            let bad_args = vec!["--pr".to_owned(), bad.to_owned()];
            assert!(Options::parse("rehearse", &bad_args).is_err());
        }
    }

    #[test]
    fn parse_github_remote_handles_https_ssh_scp_and_non_github_paths() {
        assert_eq!(
            parse_github_remote("https://github.com/Ordinality-Labs/supremal.git"),
            Some((
                "github.com".to_owned(),
                "Ordinality-Labs".to_owned(),
                "supremal".to_owned()
            ))
        );
        assert_eq!(
            parse_github_remote("git@github.com:Ordinality-Labs/supremal.git"),
            Some((
                "github.com".to_owned(),
                "Ordinality-Labs".to_owned(),
                "supremal".to_owned()
            ))
        );
        assert_eq!(
            parse_github_remote("ssh://git@GHE.Example.com:22/org/repo"),
            Some((
                "ghe.example.com".to_owned(),
                "org".to_owned(),
                "repo".to_owned()
            ))
        );
        assert_eq!(parse_github_remote("/tmp/remote.git"), None);
        assert_eq!(parse_github_remote("file:///tmp/remote.git"), None);
        assert_eq!(parse_github_remote("https://github.com/only-owner"), None);
    }

    #[test]
    fn select_remote_auth_uses_gh_cli_when_profile_is_configured() {
        let dir = PathBuf::from("/tmp/gh-profile-config");
        assert_eq!(
            select_remote_auth(Some(dir.clone()), true),
            RemoteAuth::GhCli {
                config_dir: Some(dir),
            }
        );
        assert_eq!(
            select_remote_auth(None, true),
            RemoteAuth::GhCli { config_dir: None }
        );
    }

    struct StubGraphQl(Vec<Result<String, forge_connect::TransportError>>);

    impl GraphQlTransport for StubGraphQl {
        fn execute(&mut self, _query: &str) -> Result<String, forge_connect::TransportError> {
            self.0.remove(0)
        }
    }

    #[test]
    fn discover_open_pr_numbers_maps_graphql_outcomes() {
        let response = json!({
            "data": {
                "rateLimit": { "cost": 1, "remaining": 4999, "limit": 5000, "resetAt": "2027-01-01T12:00:00Z" },
                "repository": {
                    "pullRequests": {
                        "pageInfo": { "hasNextPage": false, "endCursor": null },
                        "nodes": [
                            {
                                "id": "PR_1",
                                "number": 12,
                                "title": "First",
                                "state": "OPEN",
                                "url": "https://github.com/example/repo/pull/12",
                                "baseRefName": "main",
                                "updatedAt": "2027-01-01T00:00:00Z",
                                "headRefOid": "1111111111111111111111111111111111111111",
                                "commits": { "nodes": [] }
                            },
                            {
                                "id": "PR_2",
                                "number": 15,
                                "title": "Second",
                                "state": "OPEN",
                                "url": "https://github.com/example/repo/pull/15",
                                "baseRefName": "main",
                                "updatedAt": "2027-01-01T00:00:00Z",
                                "headRefOid": "2222222222222222222222222222222222222222",
                                "commits": { "nodes": [] }
                            }
                        ]
                    }
                }
            }
        });
        let mut connector = GitHubConnector::new(
            StubGraphQl(vec![Ok(response.to_string())]),
            RateBudget::default_at(0),
        );
        assert_eq!(
            discover_open_pr_numbers(&mut connector, "example", "repo", 0).unwrap(),
            vec![12, 15]
        );

        let denied = StubGraphQl(vec![Err(forge_connect::TransportError::Failed(
            "bad credentials".into(),
        ))]);
        let mut connector = GitHubConnector::new(denied, RateBudget::default_at(0));
        assert!(
            discover_open_pr_numbers(&mut connector, "example", "repo", 0)
                .err()
                .unwrap()
                .contains("denied")
        );
    }
}
