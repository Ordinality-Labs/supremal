//! GitHub GraphQL connector using an isolated `gh` CLI environment.
//!
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use forge_core::account::AccountId;
use forge_core::action::ActionKind;
use forge_store::profile::Profile;
use forge_store::{SqliteStore, StoreError};
use serde_json::Value;

use crate::account::{AccountIdentity, ForgeProvider};
use crate::action::Dispatch;
use crate::ci_evidence::{CommitObject, ReportedCheck, TestedCandidate, is_oid};
use crate::contract::{
    ActionResult, CapabilityEntry, CapabilityKind, CapabilityReport, CapabilitySupport,
    ChangedPage, Connector, ConnectorAction, ConnectorIdentity, ConnectorRecord, ConnectorScope,
    ListChangedRequest, RecordRef, denied_read, repository_parts, unsupported_action,
    valid_identifier,
};
use crate::credentials::{CredentialStore, SystemSecretStore, transport_error};
use crate::model::{
    CheckEntry, FetchOutcome, GraphQlTransport, ProposalRecord, RateBudget, RateBudgetKey,
    RateBudgetState, RateBudgetStore, RateLimitSnapshot, RequestPriority, RevisionRecord,
    TransportError, TrunkTip, format_rfc3339_from_epoch_secs,
};
use crate::rate_budget_store::SqliteRateBudgetStore;

/// Resolve a GitHub `pull_request` test merge from the run's checkout
/// SHA and its original event, not the check suite SHA or the current merge ref.
pub fn resolve_pull_request_test_merge(
    event: &Value,
    checkout_ref: &str,
    checkout_sha: &str,
    object: Option<&CommitObject>,
) -> TestedCandidate {
    let Some(number) = event["number"].as_u64() else {
        return TestedCandidate::default();
    };
    if checkout_ref != format!("refs/pull/{number}/merge") {
        return TestedCandidate::default();
    }
    let base = event["pull_request"]["base"]["sha"].as_str();
    let head = event["pull_request"]["head"]["sha"].as_str();
    if head == Some(checkout_sha) {
        return TestedCandidate::default();
    }
    let Some(object) = object else {
        return TestedCandidate::resolve(Some(checkout_sha), None, None);
    };
    if object.oid != checkout_sha {
        return TestedCandidate::resolve(Some(checkout_sha), None, None);
    }
    match object.parents.as_slice() {
        [] => TestedCandidate::resolve(Some(checkout_sha), None, Some(object)),
        [first, second]
            if base.is_none_or(|base| base == first)
                && head.is_none_or(|head| head == second)
                && is_oid(second) =>
        {
            TestedCandidate::resolve(Some(checkout_sha), Some(first), Some(object))
        }
        _ => TestedCandidate::default(),
    }
}

/// Resolve the candidate identified by a GitHub `merge_group` event.
pub fn resolve_merge_group(
    event: &Value,
    checkout_sha: &str,
    object: Option<&CommitObject>,
) -> TestedCandidate {
    let group = &event["merge_group"];
    if group["head_sha"].as_str() != Some(checkout_sha) {
        return TestedCandidate::default();
    }
    TestedCandidate::resolve(Some(checkout_sha), group["base_sha"].as_str(), object)
}

/// Verified checkout and metadata for one specific check run. A check run's
/// own head SHA is not necessarily the SHA that its job checked out.
pub struct VerifiedRun<'a> {
    pub check_run_id: u64,
    pub checkout_sha: &'a str,
    pub workflow_digest: Option<&'a str>,
    pub environment: Option<&'a str>,
    pub attempt: Option<u32>,
}

/// Bind a native check run using metadata from the same verified run only.
/// In particular, neither the check suite SHA nor the check name proves where
/// the job ran or which workflow it executed.
pub fn bind_check_run(
    candidate: TestedCandidate,
    run: &Value,
    verified: Option<&VerifiedRun<'_>>,
    reporter_trust: forge_core::ci_evidence::ReporterTrust,
) -> forge_core::ci_evidence::CiResult {
    let verified = verified.filter(|proof| {
        proof.check_run_id != 0
            && run["id"].as_u64() == Some(proof.check_run_id)
            && is_oid(proof.checkout_sha)
    });
    let candidate =
        if verified.is_some_and(|proof| candidate.commit.as_deref() == Some(proof.checkout_sha)) {
            candidate
        } else {
            TestedCandidate::default()
        };
    candidate.bind(reported_check_run(run, verified, reporter_trust))
}

fn reported_check_run(
    run: &Value,
    verified: Option<&VerifiedRun<'_>>,
    reporter_trust: forge_core::ci_evidence::ReporterTrust,
) -> ReportedCheck {
    ReportedCheck {
        name: run["name"].as_str().map(str::to_owned),
        reporter: run["app"]["id"]
            .as_u64()
            .filter(|id| *id != 0)
            .map(|id| format!("github-app:{id}")),
        conclusion: run["conclusion"].as_str().map(str::to_owned),
        workflow_digest: verified
            .and_then(|proof| proof.workflow_digest)
            .map(str::to_owned),
        environment: verified
            .and_then(|proof| proof.environment)
            .map(str::to_owned),
        attempt: verified.and_then(|proof| proof.attempt),
        reporter_trust,
    }
}

/// Default GitHub host when targeting github.com.
pub const DEFAULT_GITHUB_HOST: &str = "github.com";

/// Ambient token environment variables removed from every child `gh` process
/// so shell overrides never hijack an account-scoped session.
pub const SCRUBBED_GH_ENV_VARS: [&str; 4] = [
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
];

/// Per-account configuration for [`GhCliConfigTransport`].
///
/// Each account owns an isolated `GH_CONFIG_DIR` directory and targets an
/// explicit GitHub instance hostname (such as `github.com` or a GitHub
/// Enterprise Server host).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhCliAccountConfig {
    hostname: String,
    config_dir: PathBuf,
}

impl GhCliAccountConfig {
    /// Create a per-account `gh` CLI configuration for `hostname` and `config_dir`.
    pub fn new(hostname: impl Into<String>, config_dir: impl Into<PathBuf>) -> Self {
        Self {
            hostname: hostname.into().trim().to_ascii_lowercase(),
            config_dir: config_dir.into(),
        }
    }

    /// Create a per-account `gh` CLI configuration targeting `github.com`.
    pub fn github_com(config_dir: impl Into<PathBuf>) -> Self {
        Self::new(DEFAULT_GITHUB_HOST, config_dir)
    }

    /// Target GitHub instance hostname passed to `gh --hostname`.
    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    /// Isolated `GH_CONFIG_DIR` path owned by this account.
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }
}

/// Executes GraphQL queries through an account-isolated `gh` CLI invocation
/// backed solely by a [`GhCliAccountConfig`] directory.
///
/// The account's isolated `GH_CONFIG_DIR` owns authentication; ambient token
/// environment variables are scrubbed from every child `gh` process.
#[derive(Debug, Clone)]
pub struct GhCliConfigTransport {
    config: GhCliAccountConfig,
    gh_bin: PathBuf,
}

impl GhCliConfigTransport {
    /// Construct a `gh` transport bound to a single account's hostname and `GH_CONFIG_DIR`.
    pub fn new(config: GhCliAccountConfig) -> Self {
        Self {
            config,
            gh_bin: PathBuf::from("gh"),
        }
    }

    /// Override the `gh` executable path (useful for custom installations or tests).
    pub fn with_gh_bin(mut self, gh_bin: impl Into<PathBuf>) -> Self {
        self.gh_bin = gh_bin.into();
        self
    }

    /// Return the bound account configuration.
    pub fn config(&self) -> &GhCliAccountConfig {
        &self.config
    }

    fn validate_config(&self) -> Result<(), TransportError> {
        if self.config.hostname.is_empty() {
            return Err(TransportError::Failed(
                "gh transport hostname must be non-empty".to_owned(),
            ));
        }
        if self.config.config_dir.as_os_str().is_empty() {
            return Err(TransportError::Failed(
                "gh transport GH_CONFIG_DIR must be non-empty".to_owned(),
            ));
        }
        Ok(())
    }

    fn base_command(&self) -> Command {
        let mut cmd = Command::new(&self.gh_bin);
        for var in SCRUBBED_GH_ENV_VARS {
            cmd.env_remove(var);
        }
        cmd.env("GH_CONFIG_DIR", &self.config.config_dir);
        cmd
    }

    /// Build the isolated `gh api graphql` command with `--hostname`,
    /// `GH_CONFIG_DIR`, and scrubbed ambient token variables.
    pub fn build_command(&self) -> Command {
        let mut cmd = self.base_command();
        cmd.args([
            "api",
            "graphql",
            "--hostname",
            &self.config.hostname,
            "--input",
            "-",
        ]);
        cmd
    }
}

impl GraphQlTransport for GhCliConfigTransport {
    fn execute(&mut self, query: &str) -> Result<String, TransportError> {
        self.validate_config()?;

        let body = serde_json::json!({ "query": query }).to_string();
        let mut child = self
            .build_command()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| TransportError::Offline(format!("could not invoke gh: {err}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(body.as_bytes())
                .map_err(|err| TransportError::Failed(format!("could not write query: {err}")))?;
        }

        let output = child
            .wait_with_output()
            .map_err(|err| TransportError::Failed(format!("could not wait for gh: {err}")))?;

        if output.stdout.is_empty() && !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            if is_offline_message(&stderr) {
                return Err(TransportError::Offline(
                    "gh could not connect to GitHub".into(),
                ));
            }
            return Err(TransportError::Failed("gh GraphQL request failed".into()));
        }

        // `gh` prints GraphQL JSON (including `errors`) on stdout even when exiting non-zero.
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// Uses the profile's OS keyring credential, not the active `gh` account.
pub struct GhCliTransport {
    profile: Profile,
    account: AccountId,
    executable: PathBuf,
    credentials: Arc<dyn CredentialStore>,
    budget: Mutex<Option<RateBudget>>,
    #[cfg(all(test, unix))]
    clock: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
}

impl GhCliTransport {
    pub fn new(profile: Profile, account: AccountId) -> Result<Self, TransportError> {
        if account.provider() != "github"
            || account
                .user_id()
                .parse::<u64>()
                .ok()
                .filter(|id| *id != 0)
                .is_none_or(|id| id.to_string() != account.user_id())
        {
            return Err(TransportError::Failed(
                "expected a permanent numeric GitHub user ID".into(),
            ));
        }
        Ok(Self {
            profile,
            account,
            executable: "gh".into(),
            credentials: Arc::new(SystemSecretStore::new().map_err(transport_error)?),
            budget: Mutex::new(None),
            #[cfg(all(test, unix))]
            clock: None,
        })
    }

    pub(crate) fn account(&self) -> &AccountId {
        &self.account
    }

    #[cfg(all(test, unix))]
    pub(crate) fn with_test_backend(
        mut self,
        executable: PathBuf,
        credentials: Arc<dyn CredentialStore>,
    ) -> Self {
        self.executable = executable;
        self.credentials = credentials;
        self
    }

    #[cfg(all(test, unix))]
    pub(crate) fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = Some(clock);
        self
    }

    fn now_ms(&self) -> i64 {
        #[cfg(all(test, unix))]
        if let Some(ref clock) = self.clock {
            return clock();
        }
        current_time_ms()
    }

    fn budget_key(&self) -> RateBudgetKey {
        RateBudgetKey::for_account(&self.account)
    }

    fn load_disk_budget(&self, key: &RateBudgetKey, now_ms: i64) -> Option<RateBudget> {
        let store = SqliteRateBudgetStore::new(self.profile.database());
        match store.load_budget(key) {
            Ok(Some(state)) => {
                let mut budget = RateBudget::from_state(state);
                budget.maybe_reset_window(now_ms);
                Some(budget)
            }
            Ok(None) | Err(_) => None,
        }
    }

    fn check_rest_budget(
        &self,
        priority: RequestPriority,
        now_ms: i64,
    ) -> Result<(), TransportError> {
        let key = self.budget_key();
        let mut guard = self
            .budget
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let disk = self.load_disk_budget(&key, now_ms);
        let mut budget = merge_rate_budgets(guard.take(), disk, now_ms);
        let allowed = budget.can_spend_for(1, priority, now_ms);
        *guard = Some(budget);
        if !allowed {
            return Err(TransportError::Failed(
                "GitHub REST rate budget exhausted".into(),
            ));
        }
        Ok(())
    }

    fn record_rest_budget(&self, headers: &RestRateHeaders, rate_limited: bool, now_ms: i64) {
        let key = self.budget_key();
        let mut guard = self
            .budget
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let disk = self.load_disk_budget(&key, now_ms);
        let mut budget = merge_rate_budgets(guard.take(), disk, now_ms);

        if rate_limited {
            let reset_at = rate_limit_reset_at(headers, now_ms);
            budget.record_remote_exhausted(0, Some(&reset_at), now_ms);
        } else if let Some(remaining) = headers.remaining {
            let snapshot = RateLimitSnapshot {
                cost: 1,
                remaining,
                limit: headers
                    .limit
                    .unwrap_or_else(|| budget.remote_limit().unwrap_or(5_000)),
                reset_at: headers.reset_epoch_secs.map(format_rfc3339_from_epoch_secs),
            };
            budget.record(&snapshot, now_ms);
        } else {
            budget.record_local_spend(1, now_ms);
        }

        // Best-effort persistence: never panic or abort on read-only/busy SQLite.
        let mut store = SqliteRateBudgetStore::new(self.profile.database());
        let _ = budget.persist(&mut store, &key, now_ms);
        *guard = Some(budget);
    }

    fn rest_command(
        &self,
        method: &str,
        endpoint: &str,
        extra_args: &[&str],
    ) -> Result<Command, TransportError> {
        let mut args = vec!["api", "--hostname", self.account.instance(), endpoint, "-i"];
        if !method.eq_ignore_ascii_case("GET") {
            args.push("--method");
            args.push(method);
        }
        args.extend_from_slice(extra_args);
        let mut command = self.command(&args)?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Ok(command)
    }

    fn finish_rest_response(
        &self,
        status: ExitStatus,
        stdout: &[u8],
        stderr: &[u8],
        parse_json: bool,
        failure_message: &str,
    ) -> Result<Value, TransportError> {
        let now_ms = self.now_ms();
        let (headers, body) = parse_http_response(stdout);
        let stderr_text = String::from_utf8_lossy(stderr);
        let body_text = String::from_utf8_lossy(body);
        let rate_limited = is_rate_limit_response(&headers, &body_text, &stderr_text);

        self.record_rest_budget(&headers, rate_limited, now_ms);

        if rate_limited {
            return Err(TransportError::Failed(
                "GitHub REST rate limit exceeded".into(),
            ));
        }

        if !status.success() {
            if is_offline_message(&stderr_text) {
                return Err(TransportError::Offline(
                    "gh could not connect to GitHub".into(),
                ));
            }
            return Err(TransportError::Failed(failure_message.to_owned()));
        }

        if !parse_json {
            return Ok(Value::Null);
        }

        serde_json::from_slice(body)
            .map_err(|_| TransportError::Failed("invalid JSON from gh api".into()))
    }

    pub(crate) fn rest_request(
        &self,
        method: &str,
        endpoint: &str,
        extra_args: &[&str],
        priority: RequestPriority,
    ) -> Result<Value, TransportError> {
        let now_ms = self.now_ms();
        self.check_rest_budget(priority, now_ms)?;
        let mut command = self.rest_command(method, endpoint, extra_args)?;
        let output = self.run_read(&mut command, None)?;
        self.finish_rest_response(
            output.status,
            &output.stdout,
            &output.stderr,
            true,
            "gh api request failed",
        )
    }

    pub(crate) fn rest_request_dispatched(
        &self,
        method: &str,
        endpoint: &str,
        extra_args: &[&str],
        priority: RequestPriority,
        dispatch: Dispatch<'_>,
    ) -> Result<Value, TransportError> {
        let now_ms = self.now_ms();
        self.check_rest_budget(priority, now_ms)?;
        let mut command = self.rest_command(method, endpoint, extra_args)?;
        let child = dispatch.start(|| {
            command
                .spawn()
                .map_err(|error| TransportError::Offline(format!("could not invoke gh: {error}")))
        })?;
        let (status, stdout, stderr) = dispatch.wait_for_child_with_stderr(child)?;
        self.finish_rest_response(status, &stdout, &stderr, true, "gh api request failed")
    }

    fn rest_request_dispatched_status(
        &self,
        method: &str,
        endpoint: &str,
        extra_args: &[&str],
        priority: RequestPriority,
        dispatch: Dispatch<'_>,
        failure_message: &str,
    ) -> Result<(), TransportError> {
        let now_ms = self.now_ms();
        self.check_rest_budget(priority, now_ms)?;
        let mut command = self.rest_command(method, endpoint, extra_args)?;
        let child = dispatch.start(|| {
            command
                .spawn()
                .map_err(|error| TransportError::Offline(format!("could not invoke gh: {error}")))
        })?;
        let (status, stdout, stderr) = dispatch.wait_for_child_with_stderr(child)?;
        self.finish_rest_response(status, &stdout, &stderr, false, failure_message)?;
        Ok(())
    }

    pub(crate) fn command(&self, args: &[&str]) -> Result<Command, TransportError> {
        let mut command = Command::new(&self.executable);
        command.args(args);
        self.configure(&mut command)?;
        Ok(command)
    }

    pub(crate) fn configure(&self, command: &mut Command) -> Result<(), TransportError> {
        let token = self.token()?;
        self.configure_token(command, &token);
        Ok(())
    }

    fn scrub_environment(command: &mut Command) {
        for var in [
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "GH_ENTERPRISE_TOKEN",
            "GITHUB_ENTERPRISE_TOKEN",
            "GH_REPO",
            "GH_DEBUG",
        ] {
            command.env_remove(var);
        }
        command.env("GH_PROMPT_DISABLED", "1");
    }

    fn configure_token(&self, command: &mut Command, token: &str) {
        Self::scrub_environment(command);
        command
            .env("GH_CONFIG_DIR", self.profile.gh_config(&self.account))
            .env("GH_HOST", self.account.instance())
            .env("GH_TOKEN", token);
        if self.account.instance() != "github.com" {
            command.env("GH_ENTERPRISE_TOKEN", token);
        }
    }

    fn credential_key(&self) -> Result<String, TransportError> {
        self.store()?
            .account_credential_key(&self.account)
            .map_err(account_store_error)?
            .ok_or_else(|| {
                TransportError::Failed(
                    "no Supremal credential for this account; connect it first".into(),
                )
            })
    }

    fn token(&self) -> Result<String, TransportError> {
        let token = self.credentials.get(&self.credential_key()?)?;
        if valid_token(&token) {
            Ok(token)
        } else {
            Err(TransportError::Failed("invalid Supremal credential".into()))
        }
    }

    fn store(&self) -> Result<SqliteStore, TransportError> {
        SqliteStore::open_readonly(self.profile.database())
            .map_err(|_| TransportError::Failed("could not read account profile".into()))
    }

    pub(crate) fn require_store(&self, store: &SqliteStore) -> Result<(), TransportError> {
        if std::path::absolute(store.path())
            .ok()
            .is_none_or(|path| path != self.profile.database())
        {
            return Err(TransportError::Failed(
                "action store is outside the selected profile".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn require_repository(&self, repo: &str) -> Result<(), TransportError> {
        let account = self
            .store()?
            .resolve_repository_account(&self.account, repo)
            .map_err(|err| TransportError::Failed(err.to_string()))?;
        if account != self.account {
            return Err(TransportError::Failed(
                "repository is bound to a different account".into(),
            ));
        }
        Ok(())
    }

    fn require_active(&self) -> Result<(), TransportError> {
        if !self
            .store()?
            .is_account_active(&self.account)
            .map_err(|_| TransportError::Failed("could not read account state".into()))?
        {
            return Err(TransportError::Failed("account is disconnected".into()));
        }
        Ok(())
    }

    pub fn connect_account(
        &self,
        store: &mut SqliteStore,
        login: Option<&str>,
    ) -> Result<(), TransportError> {
        self.require_store(store)?;
        let token = self.import_token(login)?;
        self.verify_token(&token)?;
        let key = store
            .prepare_account_credential(&self.account)
            .map_err(account_store_error)?;
        self.credentials.set(&key, &token)?;
        store
            .activate_account(&self.account)
            .map_err(account_store_error)
    }

    pub fn disconnect_account(&self, store: &mut SqliteStore) -> Result<(), TransportError> {
        self.require_store(store)?;
        store
            .disconnect_account(&self.account)
            .map_err(account_store_error)?;
        if let Some(key) = store
            .account_credential_key(&self.account)
            .map_err(account_store_error)?
        {
            self.credentials.delete(&key)?;
            store
                .clear_account_credential(&self.account)
                .map_err(account_store_error)?;
        }
        Ok(())
    }

    fn import_token(&self, login: Option<&str>) -> Result<String, TransportError> {
        let output = self
            .import_command(login)
            .output()
            .map_err(|_| TransportError::Offline("could not invoke gh".into()))?;
        if output.status.success()
            && let Ok(mut token) = String::from_utf8(output.stdout)
        {
            token.truncate(token.trim_end_matches(['\r', '\n']).len());
            if valid_token(&token) {
                return Ok(token);
            }
        }
        Err(TransportError::Failed(
            "could not import a credential from the selected gh login (requires gh 2.103 or later)"
                .into(),
        ))
    }

    fn import_command(&self, login: Option<&str>) -> Command {
        let mut command = Command::new(&self.executable);
        Self::scrub_environment(&mut command);
        command.env_remove("GH_HOST").args([
            "auth",
            "token",
            "--no-refresh",
            "--hostname",
            self.account.instance(),
        ]);
        if let Some(login) = login {
            command.arg(format!("--user={login}"));
        }
        command.stdin(Stdio::null()).stderr(Stdio::null());
        command
    }

    pub(crate) fn verify_login(&self) -> Result<(), TransportError> {
        self.verify_token(&self.token()?)
    }

    fn verify_token(&self, token: &str) -> Result<(), TransportError> {
        let mut command = Command::new(&self.executable);
        command.args(["api", "--hostname", self.account.instance(), "user"]);
        self.configure_token(&mut command, token);
        let output = command
            .stdin(Stdio::null())
            .output()
            .map_err(|_| TransportError::Offline("could not invoke gh".into()))?;
        let user = parse_api_response(output)?;
        if user["id"]
            .as_u64()
            .is_none_or(|id| id.to_string() != self.account.user_id())
        {
            return Err(TransportError::Failed(
                "isolated gh login does not match the selected permanent GitHub user ID".into(),
            ));
        }
        Ok(())
    }

    pub fn read_repository(&self, repository: &str) -> Result<Value, TransportError> {
        self.require_repository(repository)?;
        self.verify_login()?;
        let value = self.rest_request(
            "GET",
            &format!("repos/{repository}"),
            &[],
            RequestPriority::Foreground,
        )?;
        self.require_repository(repository)?;
        Ok(value)
    }

    fn run_read(
        &self,
        command: &mut Command,
        body: Option<&[u8]>,
    ) -> Result<std::process::Output, TransportError> {
        self.require_active()?;
        let mut child = command
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| TransportError::Offline("could not invoke gh".into()))?;
        std::thread::scope(|scope| {
            let stdin = child
                .stdin
                .take()
                .zip(body)
                .map(|(mut stream, body)| scope.spawn(move || stream.write_all(body)));
            let stdout = scope.spawn(read_pipe(child.stdout.take()));
            let stderr = scope.spawn(read_pipe(child.stderr.take()));
            let status = loop {
                if let Err(err) = self.require_active() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(err);
                }
                match child.try_wait() {
                    Ok(Some(status)) => break status,
                    Ok(None) => std::thread::park_timeout(Duration::from_millis(50)),
                    Err(_) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(TransportError::Failed("could not wait for gh".into()));
                    }
                }
            };
            if let Some(stdin) = stdin {
                stdin
                    .join()
                    .expect("gh stdin worker panicked")
                    .map_err(|_| TransportError::Failed("could not write gh request".into()))?;
            }
            let output = std::process::Output {
                status,
                stdout: stdout.join().expect("gh stdout worker panicked")?,
                stderr: stderr.join().expect("gh stderr worker panicked")?,
            };
            self.require_active()?;
            Ok(output)
        })
    }
}

fn account_store_error(error: StoreError) -> TransportError {
    TransportError::Failed(error.to_string())
}

fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.len() < 8192 && token.bytes().all(|byte| byte.is_ascii_graphic())
}

#[allow(clippy::disallowed_methods)]
fn current_time_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct RestRateHeaders {
    pub(crate) status: Option<u16>,
    pub(crate) remaining: Option<u32>,
    pub(crate) limit: Option<u32>,
    pub(crate) reset_epoch_secs: Option<i64>,
    pub(crate) retry_after_secs: Option<i64>,
}

fn find_header_end(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i + 1 < bytes.len() {
        if i + 3 < bytes.len() && &bytes[i..i + 4] == b"\r\n\r\n" {
            return Some((i, 4));
        }
        if &bytes[i..i + 2] == b"\n\n" {
            return Some((i, 2));
        }
        i += 1;
    }
    None
}

/// Parse `gh api -i` stdout into HTTP status/rate-limit headers and body bytes.
///
/// Handles multiple HTTP header blocks (such as `100 Continue` or redirects)
/// and falls back cleanly to raw body bytes when no `HTTP/` header block is
/// present.
pub(crate) fn parse_http_response(stdout: &[u8]) -> (RestRateHeaders, &[u8]) {
    let mut rest = stdout;
    let mut headers = RestRateHeaders::default();

    while rest.starts_with(b"HTTP/") {
        let (header_bytes, next_rest) = match find_header_end(rest) {
            Some((end, sep_len)) => (&rest[..end], &rest[end + sep_len..]),
            None => (rest, &[][..]),
        };

        let mut block = RestRateHeaders::default();
        let header_str = String::from_utf8_lossy(header_bytes);
        let mut lines = header_str.lines();
        if let Some(status_line) = lines.next() {
            block.status = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|code| code.parse::<u16>().ok());
        }
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let key = name.trim();
            let val = value.trim();
            if key.eq_ignore_ascii_case("x-ratelimit-remaining") {
                block.remaining = val.parse::<u32>().ok();
            } else if key.eq_ignore_ascii_case("x-ratelimit-limit") {
                block.limit = val.parse::<u32>().ok();
            } else if key.eq_ignore_ascii_case("x-ratelimit-reset") {
                block.reset_epoch_secs = val.parse::<i64>().ok();
            } else if key.eq_ignore_ascii_case("retry-after") {
                block.retry_after_secs = val.parse::<i64>().ok().filter(|secs| *secs >= 0);
            }
        }

        headers = block;
        rest = next_rest;

        // Only continue parsing another header block if this was an
        // informational (1xx) or redirect (3xx) response followed by another
        // HTTP status line.
        let is_intermediate = headers
            .status
            .is_some_and(|code| (100..200).contains(&code) || (300..400).contains(&code));
        if !is_intermediate {
            break;
        }
    }

    (headers, rest)
}

fn is_rate_limit_response(headers: &RestRateHeaders, body: &str, stderr: &str) -> bool {
    if headers.status == Some(429) {
        return true;
    }
    let body_lower = body.to_ascii_lowercase();
    let stderr_lower = stderr.to_ascii_lowercase();
    let mentions_rate_limit = body_lower.contains("rate limit")
        || body_lower.contains("abuse detection")
        || stderr_lower.contains("rate limit")
        || stderr_lower.contains("abuse detection")
        || stderr_lower.contains("too many requests");

    if headers.status == Some(403) {
        return headers.remaining == Some(0)
            || headers.retry_after_secs.is_some()
            || mentions_rate_limit;
    }

    if headers.status.is_none() {
        return stderr_lower.contains("http 429")
            || stderr_lower.contains("429 too many requests")
            || ((stderr_lower.contains("http 403") || stderr_lower.contains("403 forbidden"))
                && mentions_rate_limit);
    }

    false
}

fn rate_limit_reset_at(headers: &RestRateHeaders, now_ms: i64) -> String {
    let now_secs = now_ms.div_euclid(1_000);
    let from_retry_after = headers
        .retry_after_secs
        .map(|secs| now_secs.saturating_add(secs.max(1)));
    let from_reset = headers.reset_epoch_secs.filter(|secs| *secs > now_secs);
    let reset_secs = match (from_retry_after, from_reset) {
        (Some(a), Some(b)) => a.max(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => now_secs.saturating_add(60),
    };
    format_rfc3339_from_epoch_secs(reset_secs)
}

fn merge_rate_budgets(
    in_mem: Option<RateBudget>,
    disk: Option<RateBudget>,
    now_ms: i64,
) -> RateBudget {
    let mut in_mem = in_mem.map(|mut b| {
        b.maybe_reset_window(now_ms);
        b
    });
    let mut disk = disk.map(|mut b| {
        b.maybe_reset_window(now_ms);
        b
    });
    match (in_mem.take(), disk.take()) {
        (None, None) => RateBudget::default_at(now_ms),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (Some(a), Some(b)) => {
            let last_remaining = match (a.last_remaining(), b.last_remaining()) {
                (Some(x), Some(y)) => Some(x.min(y)),
                (x, y) => x.or(y),
            };
            let (reset_at_ms, reset_at_raw) = match (a.reset_at_ms(), b.reset_at_ms()) {
                (Some(x), Some(y)) if y >= x => (Some(y), b.reset_at_raw().map(str::to_owned)),
                (Some(x), Some(_)) => (Some(x), a.reset_at_raw().map(str::to_owned)),
                (Some(x), None) => (Some(x), a.reset_at_raw().map(str::to_owned)),
                (None, Some(y)) => (Some(y), b.reset_at_raw().map(str::to_owned)),
                (None, None) => (
                    None,
                    b.reset_at_raw()
                        .or_else(|| a.reset_at_raw())
                        .map(str::to_owned),
                ),
            };
            let mut merged = RateBudget::from_state(RateBudgetState {
                hourly_limit: a.hourly_limit().min(b.hourly_limit()),
                window_start_ms: a.window_start_ms().max(b.window_start_ms()),
                spent: a.spent().max(b.spent()),
                last_remaining,
                remote_limit: b.remote_limit().or_else(|| a.remote_limit()),
                reset_at_ms,
                reset_at_raw,
            });
            merged.maybe_reset_window(now_ms);
            merged
        }
    }
}

fn parse_api_response(output: std::process::Output) -> Result<Value, TransportError> {
    if !output.status.success() {
        if is_offline_message(&String::from_utf8_lossy(&output.stderr)) {
            return Err(TransportError::Offline(
                "gh could not connect to GitHub".into(),
            ));
        }
        return Err(TransportError::Failed("gh api request failed".into()));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|_| TransportError::Failed("invalid JSON from gh api".into()))
}

fn read_pipe(pipe: Option<impl Read>) -> impl FnOnce() -> Result<Vec<u8>, TransportError> {
    move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            pipe.read_to_end(&mut bytes)
                .map_err(|_| TransportError::Failed("could not read gh response".into()))?;
        }
        Ok(bytes)
    }
}

/// Write access for the repair label is separate from the read connector.
pub trait GitHubPrLabelTransport {
    fn account(&self) -> String;

    fn authorize_for_store(
        &self,
        _store: &SqliteStore,
        _repository: &str,
    ) -> Result<(), TransportError> {
        Ok(())
    }

    fn add_label(
        &mut self,
        repository: &str,
        pull_request: u64,
        label: &str,
        dispatch: Dispatch<'_>,
    ) -> Result<(), TransportError>;
}

impl GitHubPrLabelTransport for GhCliTransport {
    fn account(&self) -> String {
        self.account.to_string()
    }

    fn authorize_for_store(
        &self,
        store: &SqliteStore,
        repository: &str,
    ) -> Result<(), TransportError> {
        self.require_store(store)?;
        self.require_repository(repository)
    }

    fn add_label(
        &mut self,
        repository: &str,
        pull_request: u64,
        label: &str,
        dispatch: Dispatch<'_>,
    ) -> Result<(), TransportError> {
        self.require_repository(repository)?;
        self.verify_login()?;
        let endpoint = format!("repos/{repository}/issues/{pull_request}/labels");
        let label_arg = format!("labels[]={label}");
        self.rest_request_dispatched_status(
            "POST",
            &endpoint,
            &["--raw-field", &label_arg],
            RequestPriority::Background,
            dispatch,
            "GitHub did not confirm the repair label",
        )
    }
}

impl GraphQlTransport for GhCliTransport {
    fn account_id(&self) -> Option<&AccountId> {
        Some(&self.account)
    }

    fn authorize_repository(&self, owner: &str, repo: &str) -> Result<(), TransportError> {
        self.require_repository(&format!("{owner}/{repo}"))
    }

    fn execute(&mut self, query: &str) -> Result<String, TransportError> {
        let body = serde_json::json!({ "query": query }).to_string();
        self.require_active()?;
        self.verify_login()?;
        let mut command = self.command(&[
            "api",
            "graphql",
            "--hostname",
            self.account.instance(),
            "--input",
            "-",
        ])?;
        command.stdin(Stdio::piped()).stderr(Stdio::piped());
        let output = self.run_read(&mut command, Some(body.as_bytes()))?;

        if output.stdout.is_empty() && !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            if is_offline_message(&stderr) {
                return Err(TransportError::Offline(
                    "gh could not connect to GitHub".into(),
                ));
            }
            return Err(TransportError::Failed("gh GraphQL request failed".into()));
        }

        // `gh` prints GraphQL JSON (including `errors`) on stdout even when exiting non-zero.
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn execute_for_host(&mut self, host: &str, query: &str) -> Result<String, TransportError> {
        if !host.eq_ignore_ascii_case(self.account.instance()) {
            return Err(TransportError::Failed(
                "GitHub request host is outside the selected account".into(),
            ));
        }
        self.execute(query)
    }
}

fn is_offline_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("no such host")
        || lower.contains("failed to connect")
        || lower.contains("error connecting to ")
        || lower.contains("network is unreachable")
        || lower.contains("timed out")
        || lower.contains("temporary failure in name resolution")
}

/// Permanent GitHub `viewer` user identity returned by GraphQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubViewerIdentity {
    /// Permanent numeric GitHub user ID (`viewer.databaseId`).
    pub database_id: u64,
    /// Permanent GitHub GraphQL node ID (`viewer.id`).
    pub node_id: String,
    /// Optional login handle for display/diagnostics only (never used for matching).
    pub login: Option<String>,
}

impl GitHubViewerIdentity {
    /// Returns true if `expected` matches either the permanent numeric
    /// `databaseId` or the permanent GraphQL node `id`.
    pub fn matches_permanent_user_id(&self, expected: &str) -> bool {
        let expected = expected.trim();
        !expected.is_empty()
            && (self.database_id.to_string() == expected || self.node_id == expected)
    }
}

/// Read-only GitHub GraphQL connector with pagination, outcome classification,
/// raw status preservation, permanent viewer identity verification, and
/// rate-budget enforcement.
pub struct GitHubConnector<T: GraphQlTransport> {
    transport: T,
    pub budget: RateBudget,
    expected_account: Option<AccountIdentity>,
    verified_viewer: Option<GitHubViewerIdentity>,
}

impl<T: GraphQlTransport> GitHubConnector<T> {
    pub fn new(transport: T, budget: RateBudget) -> Self {
        Self {
            transport,
            budget,
            expected_account: None,
            verified_viewer: None,
        }
    }

    /// Construct a connector bound to a specific [`AccountIdentity`].
    ///
    /// Before returning repository data, the connector queries `viewer` and
    /// verifies that the authenticated permanent GitHub user ID matches
    /// `account.permanent_user_id`.
    pub fn for_account(transport: T, budget: RateBudget, account: AccountIdentity) -> Self {
        Self {
            transport,
            budget,
            expected_account: Some(account),
            verified_viewer: None,
        }
    }

    /// Bind this connector to a specific [`AccountIdentity`], clearing any
    /// previously verified viewer state.
    pub fn with_account(mut self, account: AccountIdentity) -> Self {
        self.expected_account = Some(account);
        self.verified_viewer = None;
        self
    }

    /// Bound account identity, if configured.
    pub fn account(&self) -> Option<&AccountIdentity> {
        self.expected_account.as_ref()
    }

    /// Verified GitHub `viewer` identity for this session, if verified.
    pub fn verified_viewer(&self) -> Option<&GitHubViewerIdentity> {
        self.verified_viewer.as_ref()
    }

    pub fn into_inner(self) -> T {
        self.transport
    }

    /// Query GitHub's `viewer` permanent user identity (`databaseId` and `id`)
    /// and verify it against the bound [`AccountIdentity`], if one is set.
    pub fn verify_viewer_identity(&mut self, now_ms: i64) -> FetchOutcome<GitHubViewerIdentity> {
        self.verify_viewer_identity_with_priority(RequestPriority::Background, now_ms)
    }

    fn verify_viewer_identity_with_priority(
        &mut self,
        priority: RequestPriority,
        now_ms: i64,
    ) -> FetchOutcome<GitHubViewerIdentity> {
        if let Some(ref account) = self.expected_account {
            if account.provider != ForgeProvider::GitHub {
                return FetchOutcome::Denied {
                    message: format!(
                        "bound account provider '{}' is not GitHub",
                        account.provider
                    ),
                    fetched_at_ms: now_ms,
                };
            }
            if account.permanent_user_id.trim().is_empty() {
                return FetchOutcome::Denied {
                    message: "bound GitHub account permanent_user_id is empty".to_owned(),
                    fetched_at_ms: now_ms,
                };
            }
        }

        if !self.budget.can_spend_for(1, priority, now_ms) {
            return self.budget_rate_limited(priority, now_ms);
        }

        let query = viewer_query();
        let envelope = match self.transport.execute(&query) {
            Ok(raw) => parse_envelope(&raw, "viewer", now_ms),
            Err(err) => ParsedEnvelope::Terminal(outcome_from_transport(err, now_ms)),
        };

        let (data, rate) = match envelope {
            ParsedEnvelope::Ok { data, rate } => (data, rate),
            ParsedEnvelope::PartialWithError { rate, reason, .. } => {
                if let Some(ref snapshot) = rate {
                    self.budget.record(snapshot, now_ms);
                }
                return FetchOutcome::Denied {
                    message: format!("failed to verify GitHub viewer identity: {reason}"),
                    fetched_at_ms: now_ms,
                };
            }
            ParsedEnvelope::Terminal(outcome) => {
                return self.handle_terminal_outcome(outcome, now_ms);
            }
        };

        if let Some(ref snapshot) = rate {
            self.budget.record(snapshot, now_ms);
        }

        let Some(viewer) = parse_viewer(&data) else {
            return FetchOutcome::Denied {
                message: "GitHub viewer response missing permanent identity fields (databaseId/id)"
                    .to_owned(),
                fetched_at_ms: now_ms,
            };
        };

        if let Some(ref account) = self.expected_account
            && !viewer.matches_permanent_user_id(&account.permanent_user_id)
        {
            self.verified_viewer = None;
            return FetchOutcome::Denied {
                message: format!(
                    "authenticated GitHub viewer (databaseId={}, id={}) does not match bound account permanent user ID '{}'",
                    viewer.database_id, viewer.node_id, account.permanent_user_id
                ),
                fetched_at_ms: now_ms,
            };
        }

        self.verified_viewer = Some(viewer.clone());
        FetchOutcome::Complete {
            value: viewer,
            fetched_at_ms: now_ms,
        }
    }

    fn ensure_account_verified<R>(
        &mut self,
        priority: RequestPriority,
        now_ms: i64,
    ) -> Result<(), FetchOutcome<R>> {
        if self.expected_account.is_none() || self.verified_viewer.is_some() {
            return Ok(());
        }
        match self.verify_viewer_identity_with_priority(priority, now_ms) {
            FetchOutcome::Complete { .. } => Ok(()),
            FetchOutcome::Denied {
                message,
                fetched_at_ms,
            } => Err(FetchOutcome::Denied {
                message,
                fetched_at_ms,
            }),
            FetchOutcome::RateLimited {
                remaining,
                reset_at,
                message,
                fetched_at_ms,
            } => Err(FetchOutcome::RateLimited {
                remaining,
                reset_at,
                message,
                fetched_at_ms,
            }),
            other => Err(FetchOutcome::Denied {
                message: format!(
                    "unable to verify GitHub viewer identity: {}",
                    terminal_reason(other)
                ),
                fetched_at_ms: now_ms,
            }),
        }
    }

    fn budget_rate_limited<U>(&self, priority: RequestPriority, now_ms: i64) -> FetchOutcome<U> {
        let remaining =
            if self.budget.remaining_budget() == 0 || !self.budget.is_remote_gated(1, priority) {
                self.budget.remaining_budget()
            } else {
                self.budget.last_remaining().unwrap_or(0)
            };
        FetchOutcome::RateLimited {
            remaining,
            reset_at: self.budget.reset_at_raw().map(ToOwned::to_owned),
            message: self.budget_denied_message(priority, None),
            fetched_at_ms: now_ms,
        }
    }

    fn handle_terminal_outcome<U>(
        &mut self,
        outcome: FetchOutcome<U>,
        now_ms: i64,
    ) -> FetchOutcome<U> {
        match outcome {
            FetchOutcome::RateLimited {
                remaining,
                reset_at,
                message,
                fetched_at_ms,
            } => {
                self.budget
                    .record_remote_exhausted(remaining, reset_at.as_deref(), now_ms);
                FetchOutcome::RateLimited {
                    remaining,
                    reset_at: reset_at
                        .or_else(|| self.budget.reset_at_raw().map(ToOwned::to_owned)),
                    message,
                    fetched_at_ms,
                }
            }
            other => other,
        }
    }

    /// Look up a pinned checkout SHA, never a symbolic or moving ref.
    pub fn fetch_ci_commit(
        &mut self,
        scope: &ConnectorScope,
        oid: &str,
        now_ms: i64,
    ) -> FetchOutcome<CommitObject> {
        let Some((owner, repo)) = repository_parts(scope) else {
            return denied_read("invalid GitHub repository scope", now_ms);
        };
        if !is_oid(oid) {
            return denied_read("invalid CI checkout commit OID", now_ms);
        }
        let query = format!(
            "query{{{CONTRACT_RATE_FIELDS} {CONTRACT_VIEWER_FIELDS} repository(owner:\"{}\",name:\"{}\"){{object(expression:\"{oid}\"){{... on Commit{{oid tree{{oid}} parents(first:3){{nodes{{oid}}}}}}}}}}}}",
            escape_gql(owner),
            escape_gql(repo),
        );
        let data = match self.contract_query(scope, &query, now_ms) {
            Ok(data) => data,
            Err(outcome) => return outcome,
        };
        let object = &data.payload["repository"]["object"];
        if object.is_null() && data.reason.is_none() && !data.payload["repository"].is_null() {
            return FetchOutcome::Empty {
                fetched_at_ms: now_ms,
            };
        }
        if object["oid"].as_str() != Some(oid) {
            return denied_read(
                "GitHub did not return the requested CI checkout commit",
                now_ms,
            );
        }
        let value = CommitObject {
            oid: oid.to_owned(),
            tree: object["tree"]["oid"]
                .as_str()
                .filter(|oid| is_oid(oid))
                .map(str::to_owned),
            parents: object["parents"]["nodes"]
                .as_array()
                .and_then(|nodes| {
                    nodes
                        .iter()
                        .map(|node| {
                            node["oid"]
                                .as_str()
                                .filter(|oid| is_oid(oid))
                                .map(str::to_owned)
                        })
                        .collect::<Option<Vec<_>>>()
                })
                .unwrap_or_default(),
        };
        match data.reason.or_else(|| {
            (value.tree.is_none() || value.parents.is_empty())
                .then(|| "missing CI checkout tree or parents".to_owned())
        }) {
            Some(reason) => FetchOutcome::Partial {
                value,
                reason,
                fetched_at_ms: now_ms,
            },
            None => FetchOutcome::Complete {
                value,
                fetched_at_ms: now_ms,
            },
        }
    }

    /// Read the trunk branch tip commit and all its check runs using background
    /// polling priority.
    pub fn fetch_trunk_tip(
        &mut self,
        owner: &str,
        repo: &str,
        branch: &str,
        now_ms: i64,
    ) -> FetchOutcome<TrunkTip> {
        self.fetch_trunk_tip_with_priority(owner, repo, branch, RequestPriority::Background, now_ms)
    }

    /// Read the trunk branch tip commit and all its check runs with an explicit
    /// [`RequestPriority`].
    pub fn fetch_trunk_tip_with_priority(
        &mut self,
        owner: &str,
        repo: &str,
        branch: &str,
        priority: RequestPriority,
        now_ms: i64,
    ) -> FetchOutcome<TrunkTip> {
        if let Err(err) = self.transport.authorize_repository(owner, repo) {
            return outcome_from_transport(err, now_ms);
        }
        if let Err(outcome) = self.ensure_account_verified(priority, now_ms) {
            return outcome;
        }
        let outcome = self.fetch_trunk_tip_inner(owner, repo, branch, priority, now_ms);
        match self.transport.authorize_repository(owner, repo) {
            Ok(()) => outcome,
            Err(err) => outcome_from_transport(err, now_ms),
        }
    }

    fn fetch_trunk_tip_inner(
        &mut self,
        owner: &str,
        repo: &str,
        branch: &str,
        priority: RequestPriority,
        now_ms: i64,
    ) -> FetchOutcome<TrunkTip> {
        let mut cursor: Option<String> = None;
        let mut checks = Vec::new();
        let mut oid: Option<String> = None;
        let mut committed_at: Option<String> = None;
        let mut complete = true;
        let mut partial_reason: Option<String> = None;

        loop {
            if !self.budget.can_spend_for(1, priority, now_ms) {
                return if let Some(oid) = oid {
                    FetchOutcome::Partial {
                        value: TrunkTip {
                            account: self.transport.account_id().cloned(),
                            branch: branch.to_owned(),
                            oid,
                            committed_at,
                            checks,
                            checks_complete: false,
                        },
                        reason: self.budget_denied_message(priority, Some("trunk check pages")),
                        fetched_at_ms: now_ms,
                    }
                } else {
                    self.budget_rate_limited(priority, now_ms)
                };
            }

            let query = match (oid.as_deref(), cursor.as_deref()) {
                (Some(oid), Some(cursor)) => checks_page_query(owner, repo, oid, cursor),
                _ => trunk_query(owner, repo, branch),
            };
            let envelope = match self.transport.execute(&query) {
                Ok(raw) => parse_envelope(&raw, &format!("{owner}/{repo}"), now_ms),
                Err(err) => ParsedEnvelope::Terminal(outcome_from_transport(err, now_ms)),
            };

            let (data, rate) = match envelope {
                ParsedEnvelope::Ok { data, rate } => (data, rate),
                ParsedEnvelope::PartialWithError { data, rate, reason } => {
                    complete = false;
                    partial_reason = Some(reason);
                    (data, rate)
                }
                ParsedEnvelope::Terminal(outcome) if oid.is_some() => {
                    let outcome = self.handle_terminal_outcome(outcome, now_ms);
                    complete = false;
                    partial_reason = Some(terminal_reason(outcome));
                    break;
                }
                ParsedEnvelope::Terminal(outcome) => {
                    return self.handle_terminal_outcome(outcome, now_ms);
                }
            };

            if let Some(ref snapshot) = rate {
                self.budget.record(snapshot, now_ms);
            }

            let repo_val = &data["repository"];
            if cursor.is_some()
                && repo_val["object"]["statusCheckRollup"]["contexts"]["nodes"].is_null()
            {
                complete = false;
                partial_reason.get_or_insert_with(|| "missing trunk check page".to_owned());
                break;
            }
            if repo_val.is_null() {
                return FetchOutcome::Deleted {
                    target: format!("{owner}/{repo}"),
                    message: "repository not found".to_owned(),
                    fetched_at_ms: now_ms,
                };
            }

            let target = if cursor.is_some() {
                &repo_val["object"]
            } else {
                &repo_val["ref"]["target"]
            };
            if target.is_null() {
                return FetchOutcome::Empty {
                    fetched_at_ms: now_ms,
                };
            }

            if oid.is_none() {
                oid = target["oid"].as_str().map(ToOwned::to_owned);
                committed_at = target["committedDate"].as_str().map(ToOwned::to_owned);
            }

            let contexts = &target["statusCheckRollup"]["contexts"];
            if !contexts.is_null() {
                if let Some(reason) = extend_checks(contexts, &mut checks) {
                    complete = false;
                    partial_reason.get_or_insert_with(|| reason.to_owned());
                }
                let has_next = contexts["pageInfo"]["hasNextPage"]
                    .as_bool()
                    .unwrap_or(false);
                if has_next {
                    cursor = contexts["pageInfo"]["endCursor"]
                        .as_str()
                        .map(ToOwned::to_owned);
                    if cursor.is_some() {
                        continue;
                    }
                    complete = false;
                    partial_reason = Some("missing endCursor for next check page".to_owned());
                }
            }
            break;
        }

        let Some(oid) = oid else {
            return FetchOutcome::Empty {
                fetched_at_ms: now_ms,
            };
        };

        let tip = TrunkTip {
            account: self.transport.account_id().cloned(),
            branch: branch.to_owned(),
            oid,
            committed_at,
            checks,
            checks_complete: complete,
        };
        if complete {
            FetchOutcome::Complete {
                value: tip,
                fetched_at_ms: now_ms,
            }
        } else {
            FetchOutcome::Partial {
                value: tip,
                reason: partial_reason.unwrap_or_else(|| "incomplete response".to_owned()),
                fetched_at_ms: now_ms,
            }
        }
    }

    /// Read open pull requests with all check pages (including >100 checks) using
    /// background polling priority.
    pub fn fetch_open_changes(
        &mut self,
        owner: &str,
        repo: &str,
        now_ms: i64,
    ) -> FetchOutcome<Vec<ProposalRecord>> {
        self.fetch_open_changes_with_priority(owner, repo, RequestPriority::Background, now_ms)
    }

    /// Read open pull requests with all check pages (including >100 checks) using
    /// an explicit [`RequestPriority`].
    pub fn fetch_open_changes_with_priority(
        &mut self,
        owner: &str,
        repo: &str,
        priority: RequestPriority,
        now_ms: i64,
    ) -> FetchOutcome<Vec<ProposalRecord>> {
        self.fetch_changes_by_state(owner, repo, "OPEN", None, priority, now_ms)
    }

    /// Read closed or merged pull requests on demand at `RequestPriority::History`.
    pub fn fetch_closed_history(
        &mut self,
        owner: &str,
        repo: &str,
        max_items: usize,
        now_ms: i64,
    ) -> FetchOutcome<Vec<ProposalRecord>> {
        self.fetch_closed_history_with_priority(
            owner,
            repo,
            max_items,
            RequestPriority::History,
            now_ms,
        )
    }

    /// Read closed or merged pull requests on demand with an explicit
    /// [`RequestPriority`].
    pub fn fetch_closed_history_with_priority(
        &mut self,
        owner: &str,
        repo: &str,
        max_items: usize,
        priority: RequestPriority,
        now_ms: i64,
    ) -> FetchOutcome<Vec<ProposalRecord>> {
        self.fetch_changes_by_state(
            owner,
            repo,
            "CLOSED, MERGED",
            Some(max_items),
            priority,
            now_ms,
        )
    }

    fn fetch_changes_by_state(
        &mut self,
        owner: &str,
        repo: &str,
        states: &str,
        max_items: Option<usize>,
        priority: RequestPriority,
        now_ms: i64,
    ) -> FetchOutcome<Vec<ProposalRecord>> {
        if let Err(err) = self.transport.authorize_repository(owner, repo) {
            return outcome_from_transport(err, now_ms);
        }
        if let Err(outcome) = self.ensure_account_verified(priority, now_ms) {
            return outcome;
        }
        let outcome =
            self.fetch_changes_by_state_inner(owner, repo, states, max_items, priority, now_ms);
        match self.transport.authorize_repository(owner, repo) {
            Ok(()) => outcome,
            Err(err) => outcome_from_transport(err, now_ms),
        }
    }

    fn fetch_changes_by_state_inner(
        &mut self,
        owner: &str,
        repo: &str,
        states: &str,
        max_items: Option<usize>,
        priority: RequestPriority,
        now_ms: i64,
    ) -> FetchOutcome<Vec<ProposalRecord>> {
        let mut cursor: Option<String> = None;
        let mut proposals = Vec::new();
        let mut partial_reasons = Vec::new();

        loop {
            if !self.budget.can_spend_for(1, priority, now_ms) {
                return if proposals.is_empty() {
                    self.budget_rate_limited(priority, now_ms)
                } else {
                    FetchOutcome::Partial {
                        value: proposals,
                        reason: self.budget_denied_message(priority, Some("PR pages")),
                        fetched_at_ms: now_ms,
                    }
                };
            }

            let page_size = max_items
                .map(|limit| limit.saturating_sub(proposals.len()).clamp(1, 50))
                .unwrap_or(50);
            let query = prs_query(owner, repo, states, page_size, cursor.as_deref());
            let envelope = match self.transport.execute(&query) {
                Ok(raw) => parse_envelope(&raw, &format!("{owner}/{repo}"), now_ms),
                Err(err) => ParsedEnvelope::Terminal(outcome_from_transport(err, now_ms)),
            };

            let page_has_errors = matches!(&envelope, ParsedEnvelope::PartialWithError { .. });
            let (data, rate) = match envelope {
                ParsedEnvelope::Ok { data, rate } => (data, rate),
                ParsedEnvelope::PartialWithError { data, rate, reason } => {
                    partial_reasons.push(reason);
                    (data, rate)
                }
                ParsedEnvelope::Terminal(outcome) if !proposals.is_empty() => {
                    let outcome = self.handle_terminal_outcome(outcome, now_ms);
                    partial_reasons.push(terminal_reason(outcome));
                    break;
                }
                ParsedEnvelope::Terminal(outcome) => {
                    return self.handle_terminal_outcome(outcome, now_ms);
                }
            };

            if let Some(ref snapshot) = rate {
                self.budget.record(snapshot, now_ms);
            }

            let repo_val = &data["repository"];
            let pr_conn = &repo_val["pullRequests"];
            if cursor.is_some() && pr_conn["nodes"].is_null() && !proposals.is_empty() {
                partial_reasons.push("missing pull request page".to_owned());
                break;
            }
            if repo_val.is_null() {
                return FetchOutcome::Deleted {
                    target: format!("{owner}/{repo}"),
                    message: "repository not found".to_owned(),
                    fetched_at_ms: now_ms,
                };
            }

            if let Some(nodes) = pr_conn["nodes"].as_array() {
                const INVALID_PR_REASON: &str = "GitHub page contains an invalid pull request";
                for node in nodes {
                    if let Some(parsed) = parse_proposal(node, page_has_errors) {
                        let mut pr = parsed.proposal;
                        pr.account = self.transport.account_id().cloned();
                        if let Some(reason) = parsed.dropped_checks_reason {
                            partial_reasons.push(format!("PR #{}: {reason}", pr.number));
                        }
                        let page1_checks_complete =
                            !page_has_errors && parsed.dropped_checks_reason.is_none();
                        // Follow remaining check pages when a commit has >100 checks.
                        if parsed.has_next_checks {
                            if let Some(ref head_oid) = pr.head_oid.clone() {
                                let contexts = &node["commits"]["nodes"][0]["commit"]["statusCheckRollup"]
                                    ["contexts"];
                                let (more, reason) = match contexts["pageInfo"]["endCursor"]
                                    .as_str()
                                {
                                    Some(cursor) => self.fetch_remaining_checks(
                                        owner,
                                        repo,
                                        head_oid,
                                        cursor.to_owned(),
                                        priority,
                                        now_ms,
                                    ),
                                    None => (
                                        Vec::new(),
                                        Some("missing endCursor for next check page".to_owned()),
                                    ),
                                };
                                pr.checks.extend(more);
                                pr.checks_complete = page1_checks_complete && reason.is_none();
                                if let Some(rev) =
                                    pr.revisions.iter_mut().find(|r| r.oid == *head_oid)
                                {
                                    rev.checks = pr.checks.clone();
                                    rev.checks_complete = pr.checks_complete;
                                }
                                if let Some(reason) = reason {
                                    partial_reasons.push(format!("PR #{}: {reason}", pr.number));
                                }
                            } else {
                                partial_reasons.push(format!(
                                    "PR #{}: missing head commit OID for next check page",
                                    pr.number
                                ));
                            }
                        }
                        proposals.push(pr);
                        if max_items.is_some_and(|limit| proposals.len() >= limit) {
                            break;
                        }
                    } else if !partial_reasons.iter().any(|r| r == INVALID_PR_REASON) {
                        partial_reasons.push(INVALID_PR_REASON.to_owned());
                    }
                }
            }

            if max_items.is_some_and(|limit| proposals.len() >= limit) {
                break;
            }
            let has_next = pr_conn["pageInfo"]["hasNextPage"]
                .as_bool()
                .unwrap_or(false);
            if has_next {
                cursor = pr_conn["pageInfo"]["endCursor"]
                    .as_str()
                    .map(ToOwned::to_owned);
                if cursor.is_some() {
                    continue;
                }
                partial_reasons.push("missing endCursor for next pull request page".to_owned());
            }
            break;
        }

        if proposals.is_empty() && partial_reasons.is_empty() {
            return FetchOutcome::Empty {
                fetched_at_ms: now_ms,
            };
        }
        if partial_reasons.is_empty() {
            FetchOutcome::Complete {
                value: proposals,
                fetched_at_ms: now_ms,
            }
        } else {
            FetchOutcome::Partial {
                value: proposals,
                reason: partial_reasons.join("; "),
                fetched_at_ms: now_ms,
            }
        }
    }

    fn fetch_remaining_checks(
        &mut self,
        owner: &str,
        repo: &str,
        oid: &str,
        cursor: String,
        priority: RequestPriority,
        now_ms: i64,
    ) -> (Vec<CheckEntry>, Option<String>) {
        let mut collected = Vec::new();
        let mut cursor = Some(cursor);
        let mut partial_reason: Option<String> = None;
        while let Some(cur) = cursor.take() {
            if !self.budget.can_spend_for(1, priority, now_ms) {
                return (
                    collected,
                    Some(self.budget_denied_message(priority, Some("check pages"))),
                );
            }
            let query = checks_page_query(owner, repo, oid, &cur);
            let raw = match self.transport.execute(&query) {
                Ok(raw) => raw,
                Err(err) => return (collected, Some(err.to_string())),
            };
            let (data, rate) = match parse_envelope::<()>(&raw, &format!("{owner}/{repo}"), now_ms)
            {
                ParsedEnvelope::Ok { data, rate } => (data, rate),
                ParsedEnvelope::PartialWithError { data, rate, reason } => {
                    if let Some(ref snap) = rate {
                        self.budget.record(snap, now_ms);
                    }
                    let contexts = &data["repository"]["object"]["statusCheckRollup"]["contexts"];
                    let _ = extend_checks(contexts, &mut collected);
                    return (collected, Some(reason));
                }
                ParsedEnvelope::Terminal(outcome) => {
                    return (collected, Some(terminal_reason(outcome)));
                }
            };
            if let Some(ref snap) = rate {
                self.budget.record(snap, now_ms);
            }
            let contexts = &data["repository"]["object"]["statusCheckRollup"]["contexts"];
            if contexts["nodes"].is_null() {
                return (
                    collected,
                    Some("missing pull request check page".to_owned()),
                );
            }
            if let Some(reason) = extend_checks(contexts, &mut collected) {
                partial_reason.get_or_insert_with(|| reason.to_owned());
            }
            let has_next = contexts["pageInfo"]["hasNextPage"]
                .as_bool()
                .unwrap_or(false);
            if has_next {
                cursor = contexts["pageInfo"]["endCursor"]
                    .as_str()
                    .map(ToOwned::to_owned);
                if cursor.is_none() {
                    return (
                        collected,
                        Some(
                            partial_reason.unwrap_or_else(|| {
                                "missing endCursor for next check page".to_owned()
                            }),
                        ),
                    );
                }
            }
        }
        (collected, partial_reason)
    }

    fn budget_denied_message(&self, priority: RequestPriority, stage: Option<&str>) -> String {
        if self.budget.remaining_budget() == 0 {
            return match stage {
                Some(stage) => format!("hourly API budget exhausted before finishing {stage}"),
                None => "local hourly API budget exhausted".to_owned(),
            };
        }
        if self.budget.is_remote_gated(1, priority) {
            if priority != RequestPriority::Foreground {
                return match stage {
                    Some(stage) => format!(
                        "GitHub remaining API allowance is low; budget reserved for higher-priority requests before finishing {stage}"
                    ),
                    None => "GitHub remaining API allowance is low; budget reserved for higher-priority requests".to_owned(),
                };
            }
            let floor = self.budget.remote_floor_for(priority);
            return match stage {
                Some(stage) => format!(
                    "shared GitHub API remaining quota at or below safety floor ({floor} points) before finishing {stage}"
                ),
                None => format!(
                    "shared GitHub API remaining quota at or below safety floor ({floor} points)"
                ),
            };
        }
        if priority != RequestPriority::Foreground {
            return match stage {
                Some(stage) => format!(
                    "local hourly API budget reserved for higher-priority requests before finishing {stage}"
                ),
                None => "local hourly API budget reserved for higher-priority requests".to_owned(),
            };
        }
        match stage {
            Some(stage) => format!("hourly API budget exhausted before finishing {stage}"),
            None => "local hourly API budget exhausted".to_owned(),
        }
    }
}

/// Convert a network failure into a `Stale` outcome carrying the cached value
/// and its age when cached data exists.
pub fn with_offline_fallback<T>(
    outcome: FetchOutcome<T>,
    cached: Option<(T, i64)>,
    now_ms: i64,
) -> FetchOutcome<T> {
    if let Some((value, cached_at_ms)) = cached {
        let reason = match &outcome {
            FetchOutcome::Stale { reason, .. } => Some(reason.as_str()),
            FetchOutcome::Denied { message, .. } if message.starts_with(OFFLINE_PREFIX) => {
                Some(message.as_str())
            }
            _ => None,
        };
        if let Some(reason) = reason {
            return stale_from_cache(value, cached_at_ms, now_ms, reason);
        }
    }
    outcome
}

/// Wrap cached data as `Stale` when the transport is offline.
pub fn stale_from_cache<T>(
    value: T,
    cached_at_ms: i64,
    now_ms: i64,
    reason: &str,
) -> FetchOutcome<T> {
    FetchOutcome::Stale {
        value,
        age_ms: now_ms.saturating_sub(cached_at_ms),
        reason: reason.to_owned(),
    }
}

enum ParsedEnvelope<T> {
    Ok {
        data: Value,
        rate: Option<RateLimitSnapshot>,
    },
    PartialWithError {
        data: Value,
        rate: Option<RateLimitSnapshot>,
        reason: String,
    },
    Terminal(FetchOutcome<T>),
}

fn parse_envelope<T>(raw: &str, target: &str, now_ms: i64) -> ParsedEnvelope<T> {
    let Ok(root) = serde_json::from_str::<Value>(raw) else {
        return ParsedEnvelope::Terminal(FetchOutcome::Denied {
            message: "invalid JSON response from GitHub GraphQL".to_owned(),
            fetched_at_ms: now_ms,
        });
    };
    parse_envelope_root(&root, target, now_ms, false)
}

fn parse_envelope_root<T>(
    root: &Value,
    target: &str,
    now_ms: i64,
    contract: bool,
) -> ParsedEnvelope<T> {
    let data = root.get("data").cloned().unwrap_or(Value::Null);
    if data.is_null()
        && let Some(message) = root["message"].as_str()
        && root["errors"].as_array().is_none_or(Vec::is_empty)
    {
        let outcome = if message.to_ascii_lowercase().contains("rate limit") {
            FetchOutcome::RateLimited {
                remaining: 0,
                reset_at: None,
                message: message.to_owned(),
                fetched_at_ms: now_ms,
            }
        } else {
            FetchOutcome::Denied {
                message: message.to_owned(),
                fetched_at_ms: now_ms,
            }
        };
        return ParsedEnvelope::Terminal(outcome);
    }
    let rate = data.get("rateLimit").and_then(|rl| {
        Some(RateLimitSnapshot {
            cost: u32::try_from(rl.get("cost")?.as_u64()?).ok()?,
            remaining: u32::try_from(rl.get("remaining")?.as_u64()?).ok()?,
            limit: u32::try_from(rl.get("limit")?.as_u64()?).ok()?,
            reset_at: rl
                .get("resetAt")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        })
    });

    if let Some(errors) = root.get("errors").and_then(Value::as_array)
        && !errors.is_empty()
    {
        let mut rate_limited: Option<String> = None;
        let mut denied: Option<String> = None;
        let mut deleted: Option<String> = None;
        let mut messages = Vec::with_capacity(errors.len());

        for error in errors {
            let err_type = error.get("type").and_then(Value::as_str).unwrap_or("");
            let message = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("GraphQL error")
                .to_owned();
            let lower = message.to_ascii_lowercase();

            if err_type == "RATE_LIMITED" || lower.contains("rate limit") {
                rate_limited.get_or_insert_with(|| message.clone());
            } else if err_type == "FORBIDDEN"
                || err_type == "INSUFFICIENT_SCOPES"
                || lower.contains("forbidden")
                || lower.contains("not accessible")
                || lower.contains("bad credentials")
            {
                denied.get_or_insert_with(|| message.clone());
            } else if err_type == "NOT_FOUND"
                && data["repository"].is_null()
                && (!contract || error["path"][0] == "repository")
            {
                deleted.get_or_insert_with(|| message.clone());
            }
            messages.push(message);
        }

        if let Some(message) = rate_limited {
            return ParsedEnvelope::Terminal(FetchOutcome::RateLimited {
                remaining: rate.as_ref().map_or(0, |r| r.remaining),
                reset_at: rate.and_then(|r| r.reset_at),
                message,
                fetched_at_ms: now_ms,
            });
        }
        if let Some(message) = denied {
            return ParsedEnvelope::Terminal(FetchOutcome::Denied {
                message,
                fetched_at_ms: now_ms,
            });
        }
        if let Some(message) = deleted {
            return ParsedEnvelope::Terminal(FetchOutcome::Deleted {
                target: target.to_owned(),
                message,
                fetched_at_ms: now_ms,
            });
        }
        let message = messages.join("; ");
        if !data.is_null() && (contract || !data["repository"].is_null()) {
            return ParsedEnvelope::PartialWithError {
                data,
                rate,
                reason: message,
            };
        }
        return ParsedEnvelope::Terminal(FetchOutcome::Denied {
            message,
            fetched_at_ms: now_ms,
        });
    }

    if let Some(ref r) = rate
        && r.remaining == 0
        && data["repository"].is_null()
        && data["viewer"].is_null()
    {
        return ParsedEnvelope::Terminal(FetchOutcome::RateLimited {
            remaining: 0,
            reset_at: r.reset_at.clone(),
            message: "GitHub API rate limit exhausted".to_owned(),
            fetched_at_ms: now_ms,
        });
    }

    ParsedEnvelope::Ok { data, rate }
}

const OFFLINE_PREFIX: &str = "offline: ";

const CONTRACT_RATE_FIELDS: &str = "rateLimit { cost remaining limit resetAt }";
const CONTRACT_VIEWER_FIELDS: &str = "viewer { id databaseId login }";
const CONTRACT_PR_FIELDS: &str =
    "id number title state url baseRefName headRefOid updatedAt repository { id nameWithOwner }";

impl<T: GraphQlTransport> Connector for GitHubConnector<T> {
    fn id(&self) -> &str {
        "github"
    }

    fn identify(&mut self, scope: &ConnectorScope, now_ms: i64) -> FetchOutcome<ConnectorIdentity> {
        let query = format!("query {{ {CONTRACT_RATE_FIELDS} {CONTRACT_VIEWER_FIELDS} }}");
        let data = match self.contract_query(scope, &query, now_ms) {
            Ok(value) => value,
            Err(outcome) => return outcome,
        };
        let viewer = data.payload["viewer"].clone();
        let Some(id) = provider_str(&viewer, "id").filter(|id| valid_identifier(id)) else {
            return denied_read("GitHub did not return a valid viewer identity", now_ms);
        };
        let provider_id = self
            .transport
            .account_id()
            .map_or(id, |account| account.user_id().to_owned());
        observed(
            ConnectorIdentity {
                provider_id,
                name: provider_str(&viewer, "login"),
                raw_provider: viewer,
            },
            data.reason,
            now_ms,
        )
    }

    fn list_changed(
        &mut self,
        scope: &ConnectorScope,
        request: &ListChangedRequest,
        now_ms: i64,
    ) -> FetchOutcome<ChangedPage> {
        let query = match contract_list_query(scope, request) {
            Ok(query) => query,
            Err(error) => return denied_read(error, now_ms),
        };
        let mut data = match self.contract_query(scope, &query, now_ms) {
            Ok(value) => value,
            Err(outcome) => return outcome,
        };
        if data.payload.get("repository") == Some(&Value::Null) && data.reason.is_none() {
            return FetchOutcome::Deleted {
                target: scope.repository.clone().unwrap_or_default(),
                message: "GitHub repository not found".to_owned(),
                fetched_at_ms: now_ms,
            };
        }
        let parent = &data.payload["repository"];
        let connection = &parent["pullRequests"];
        let mut records = Vec::new();
        if let Some(nodes) = connection["nodes"].as_array() {
            for node in nodes {
                if let Some(record) = contract_pr(node.clone(), parent, scope) {
                    records.push(record);
                } else {
                    data.reason.get_or_insert_with(|| {
                        "GitHub page contains an invalid pull request".to_owned()
                    });
                }
            }
        } else {
            data.reason
                .get_or_insert_with(|| "GitHub pull request page is missing".to_owned());
        }

        let page_info = &connection["pageInfo"];
        let next_cursor = match page_info["hasNextPage"].as_bool() {
            Some(false) => None,
            Some(true) => {
                let cursor = provider_str(page_info, "endCursor").filter(|cursor| {
                    valid_identifier(cursor) && Some(cursor) != request.cursor.as_ref()
                });
                if cursor.is_none() {
                    data.reason.get_or_insert_with(|| {
                        "GitHub reported another page without an advancing cursor".to_owned()
                    });
                }
                cursor
            }
            None => {
                data.reason.get_or_insert_with(|| {
                    "GitHub page has no valid pagination metadata".to_owned()
                });
                None
            }
        };
        observed(
            ChangedPage {
                complete: data.reason.is_none() && next_cursor.is_none(),
                records,
                next_cursor,
            },
            data.reason,
            now_ms,
        )
    }

    fn read_one(
        &mut self,
        scope: &ConnectorScope,
        target: &RecordRef,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorRecord> {
        let Some(repo) = contract_repository(scope) else {
            return denied_read(
                "GitHub record reads require an owner/repository scope",
                now_ms,
            );
        };
        if !valid_identifier(&target.provider_id) {
            return denied_read("invalid GitHub provider ID", now_ms);
        }
        let id = escape_gql(&target.provider_id);
        let query = format!(
            "query {{ {CONTRACT_RATE_FIELDS} {CONTRACT_VIEWER_FIELDS} {repo} {{ id nameWithOwner }} node(id:\"{id}\") {{ __typename ... on PullRequest {{ {CONTRACT_PR_FIELDS} }} }} }}"
        );
        let data = match self.contract_query(scope, &query, now_ms) {
            Ok(value) => value,
            Err(FetchOutcome::Deleted { message, .. }) => {
                return denied_read(
                    format!(
                        "GitHub could not verify the pull request in the scoped repository: {message}"
                    ),
                    now_ms,
                );
            }
            Err(outcome) => return outcome,
        };
        let node = &data.payload["node"];
        if data.payload.get("node") == Some(&Value::Null) {
            if let Some(message) = data.node_not_found {
                return FetchOutcome::Deleted {
                    target: target.provider_id.clone(),
                    message,
                    fetched_at_ms: now_ms,
                };
            }
            if data.reason.is_none() && data.payload["repository"].is_object() {
                return FetchOutcome::Empty {
                    fetched_at_ms: now_ms,
                };
            }
        }
        let parent = &data.payload["repository"];
        let same_repo = match (parent["id"].as_str(), node["repository"]["id"].as_str()) {
            (Some(expected), Some(actual)) => expected == actual,
            _ => node["repository"]["nameWithOwner"]
                .as_str()
                .zip(scope.repository.as_deref())
                .is_some_and(|(actual, expected)| actual.eq_ignore_ascii_case(expected)),
        };
        if !same_repo {
            return denied_read(
                data.reason.as_deref().unwrap_or(
                    "GitHub did not confirm the pull request belongs to the scoped repository",
                ),
                now_ms,
            );
        }
        match contract_pr(node.clone(), parent, scope) {
            Some(record) if record.provider_id == target.provider_id => {
                observed(record, data.reason, now_ms)
            }
            _ => denied_read(
                data.reason
                    .as_deref()
                    .unwrap_or("GitHub did not return the requested pull request"),
                now_ms,
            ),
        }
    }

    fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport {
        use CapabilityKind::{
            Act, Checks, DiffAndEdit, InlineComments, MergeQueue, ReadChanges, Reviews,
        };
        use CapabilitySupport::{LinkOnly, Native, Unsupported};
        let available = valid_github_host(&scope.host) && repository_parts(scope).is_some();
        CapabilityReport {
            scope: scope.clone(),
            entries: [
                (
                    ReadChanges,
                    Native,
                    "GitHub GraphQL pull request reads",
                    &[][..],
                ),
                (Checks, Native, "GitHub commit status and checks", &[]),
                (
                    Reviews,
                    LinkOnly,
                    "open the pull request on GitHub to review",
                    &[],
                ),
                (
                    InlineComments,
                    LinkOnly,
                    "open the pull request on GitHub to comment",
                    &[],
                ),
                (
                    DiffAndEdit,
                    LinkOnly,
                    "open the pull request on GitHub to view or edit the diff",
                    &[],
                ),
                (
                    MergeQueue,
                    Unsupported,
                    "GitHub's native merge queue is not wired into this connector",
                    &[],
                ),
                (
                    Act(ActionKind::AddLabel),
                    Unsupported,
                    "the read connector does not hold the separate action transport",
                    &["issues: write or pull requests: write"],
                ),
            ]
            .into_iter()
            .map(|(capability, support, reason, missing)| CapabilityEntry {
                capability,
                support: if available { support } else { Unsupported },
                reason: if available {
                    reason
                } else {
                    "a valid GitHub host and repository scope is required"
                }
                .to_owned(),
                missing_permissions: if available {
                    missing
                        .iter()
                        .map(|permission| (*permission).to_owned())
                        .collect()
                } else {
                    vec![]
                },
            })
            .collect(),
        }
    }

    fn act(&mut self, scope: &ConnectorScope, action: &ConnectorAction) -> ActionResult {
        unsupported_action(&self.capabilities(scope), action)
    }
}

struct ContractData {
    payload: Value,
    reason: Option<String>,
    node_not_found: Option<String>,
}

impl<T: GraphQlTransport> GitHubConnector<T> {
    fn contract_query<R>(
        &mut self,
        scope: &ConnectorScope,
        query: &str,
        now_ms: i64,
    ) -> Result<ContractData, FetchOutcome<R>> {
        if !valid_github_host(&scope.host) {
            return Err(denied_read("invalid GitHub host", now_ms));
        }
        if !self.budget.can_spend(1, now_ms) {
            return Err(FetchOutcome::RateLimited {
                remaining: self.budget.remaining_budget(),
                reset_at: None,
                message: "local hourly API budget exhausted".to_owned(),
                fetched_at_ms: now_ms,
            });
        }
        let raw = execute_scoped_graphql(&mut self.transport, scope, query)
            .map_err(|error| outcome_from_transport(error, now_ms))?;
        let root = serde_json::from_str::<Value>(&raw)
            .map_err(|_| denied_read("invalid JSON response from GitHub GraphQL", now_ms))?;
        let target = scope.repository.as_deref().unwrap_or(&scope.host);
        let (payload, rate, reason) = match parse_envelope_root(&root, target, now_ms, true) {
            ParsedEnvelope::Ok { data, rate } => (data, rate, None),
            ParsedEnvelope::PartialWithError { data, rate, reason } => (data, rate, Some(reason)),
            ParsedEnvelope::Terminal(outcome) => return Err(outcome),
        };
        if let Some(rate) = rate {
            self.budget.record(&rate, now_ms);
        }
        if self.transport.account_id().is_none()
            && let Some(account) = &scope.account
            && !viewer_matches_account(&payload["viewer"], account)
        {
            return Err(denied_read(
                "authenticated GitHub account does not match the selected account",
                now_ms,
            ));
        }
        let node_not_found = root["errors"].as_array().and_then(|errors| {
            errors.iter().find_map(|error| {
                if error["type"] == "NOT_FOUND" && error["path"][0] == "node" {
                    provider_str(error, "message")
                } else {
                    None
                }
            })
        });
        Ok(ContractData {
            payload,
            reason,
            node_not_found,
        })
    }
}

pub(crate) fn execute_scoped_graphql(
    transport: &mut impl GraphQlTransport,
    scope: &ConnectorScope,
    query: &str,
) -> Result<String, TransportError> {
    if let Some(account) = transport.account_id()
        && (account.provider() != "github"
            || !scope.host.eq_ignore_ascii_case(account.instance())
            || scope
                .account
                .as_deref()
                .is_some_and(|selected| selected != account.user_id()))
    {
        return Err(TransportError::Failed(
            "GitHub request is outside the selected account".into(),
        ));
    }
    let repository = if scope.repository.is_some() {
        Some(
            repository_parts(scope)
                .ok_or_else(|| TransportError::Failed("invalid GitHub repository scope".into()))?,
        )
    } else {
        None
    };
    if let Some((owner, repo)) = repository {
        transport.authorize_repository(owner, repo)?;
    }
    let result = transport.execute_for_host(&scope.host, query);
    if let Some((owner, repo)) = repository {
        transport.authorize_repository(owner, repo)?;
    }
    result
}

pub(crate) fn valid_github_host(host: &str) -> bool {
    !host.is_empty()
        && host.split('.').all(|part| {
            !part.is_empty()
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn contract_repository(scope: &ConnectorScope) -> Option<String> {
    let (owner, name) = repository_parts(scope)?;
    Some(format!(
        "repository(owner:\"{owner}\",name:\"{name}\",followRenames:true)"
    ))
}

pub(crate) fn contract_list_query(
    scope: &ConnectorScope,
    request: &ListChangedRequest,
) -> Result<String, &'static str> {
    let repo = contract_repository(scope)
        .ok_or("GitHub change listing requires an owner/repository scope")?;
    if request
        .cursor
        .as_deref()
        .is_some_and(|cursor| !valid_identifier(cursor))
    {
        return Err("invalid GitHub page cursor");
    }
    let after = after_clause(request.cursor.as_deref());
    Ok(format!(
        "query {{ {CONTRACT_RATE_FIELDS} {CONTRACT_VIEWER_FIELDS} {repo} {{ id nameWithOwner pullRequests(first:50, orderBy:{{field:UPDATED_AT,direction:DESC}}{after}) {{ pageInfo {{ hasNextPage endCursor }} nodes {{ {CONTRACT_PR_FIELDS} }} }} }} }}"
    ))
}

pub(crate) fn viewer_matches_account(viewer: &Value, account: &str) -> bool {
    viewer["id"].as_str() == Some(account)
        || viewer["databaseId"]
            .as_u64()
            .is_some_and(|id| id.to_string() == account)
}

fn provider_str(value: &Value, key: &str) -> Option<String> {
    value[key].as_str().map(ToOwned::to_owned)
}

fn contract_pr(node: Value, parent: &Value, scope: &ConnectorScope) -> Option<ConnectorRecord> {
    let provider_id = provider_str(&node, "id").filter(|id| valid_identifier(id))?;
    let number = node["number"].as_u64().filter(|number| *number > 0)?;
    let repository = provider_str(&node["repository"], "nameWithOwner")
        .or_else(|| provider_str(parent, "nameWithOwner"));
    let mut renamed_from = None;
    let mut transferred_from = None;
    if let (Some(_), Some(previous), Some(current)) = (
        parent["id"].as_str(),
        scope.repository.as_deref(),
        repository.as_deref(),
    ) && !current.eq_ignore_ascii_case(previous)
    {
        let moved_owner = previous
            .split_once('/')
            .zip(current.split_once('/'))
            .is_some_and(|((old, _), (new, _))| !old.eq_ignore_ascii_case(new));
        if moved_owner {
            transferred_from = Some(previous.to_owned());
        } else {
            renamed_from = Some(previous.to_owned());
        }
    }
    Some(ConnectorRecord {
        provider_id,
        kind: "pull_request".to_owned(),
        number: Some(number),
        title: provider_str(&node, "title"),
        state: provider_str(&node, "state"),
        url: provider_str(&node, "url"),
        updated_at: provider_str(&node, "updatedAt"),
        repository,
        renamed_from,
        transferred_from,
        raw_provider: node,
    })
}

fn observed<T>(value: T, reason: Option<String>, now_ms: i64) -> FetchOutcome<T> {
    match reason {
        Some(reason) => FetchOutcome::Partial {
            value,
            reason,
            fetched_at_ms: now_ms,
        },
        None => FetchOutcome::Complete {
            value,
            fetched_at_ms: now_ms,
        },
    }
}

fn terminal_reason<T>(outcome: FetchOutcome<T>) -> String {
    match outcome {
        FetchOutcome::Denied { message, .. }
        | FetchOutcome::Deleted { message, .. }
        | FetchOutcome::RateLimited { message, .. } => message,
        outcome => outcome.kind().to_owned(),
    }
}

pub(crate) fn outcome_from_transport<T>(err: TransportError, now_ms: i64) -> FetchOutcome<T> {
    match err {
        TransportError::Offline(msg) => FetchOutcome::Denied {
            message: format!("{OFFLINE_PREFIX}{msg}"),
            fetched_at_ms: now_ms,
        },
        TransportError::Failed(msg) => FetchOutcome::Denied {
            message: msg,
            fetched_at_ms: now_ms,
        },
    }
}

fn extend_checks(contexts: &Value, out: &mut Vec<CheckEntry>) -> Option<&'static str> {
    let Some(nodes) = contexts.get("nodes").and_then(Value::as_array) else {
        return Some("missing check nodes");
    };
    let mut dropped = false;
    for node in nodes {
        // Support both CheckRun (`name`, `status`, `conclusion`) and StatusContext (`context`, `state`).
        let name = node
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| node.get("context").and_then(Value::as_str));
        let Some(name) = name else {
            dropped = true;
            continue;
        };
        let status = node
            .get("status")
            .or_else(|| node.get("state"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let conclusion = node
            .get("conclusion")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        out.push(CheckEntry {
            name: name.to_owned(),
            title: node
                .get("title")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            status,
            conclusion,
            started_at: node
                .get("startedAt")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            completed_at: node
                .get("completedAt")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        });
    }
    dropped.then_some("dropped malformed check node")
}

struct ParsedProposal {
    proposal: ProposalRecord,
    has_next_checks: bool,
    dropped_checks_reason: Option<&'static str>,
}

fn parse_proposal(node: &Value, page_has_errors: bool) -> Option<ParsedProposal> {
    let number = node.get("number")?.as_u64()?;
    let provider_id = node
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let title = node
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let state = node
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let url = node
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let base_ref = node
        .get("baseRefName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let updated_at = node
        .get("updatedAt")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    let commit = &node["commits"]["nodes"][0]["commit"];
    let head_oid = commit
        .get("oid")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let committed_at = commit
        .get("committedDate")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let contexts = &commit["statusCheckRollup"]["contexts"];
    let mut checks = Vec::new();
    let mut has_next_checks = false;
    let mut dropped_checks_reason = None;
    let mut checks_complete = !page_has_errors;
    if !contexts.is_null() {
        dropped_checks_reason = extend_checks(contexts, &mut checks);
        if dropped_checks_reason.is_some() {
            checks_complete = false;
        }
        has_next_checks = contexts["pageInfo"]["hasNextPage"]
            .as_bool()
            .unwrap_or(false);
        if has_next_checks {
            checks_complete = false;
        }
    }

    let revisions = head_oid
        .as_ref()
        .map(|oid| {
            vec![RevisionRecord {
                oid: oid.clone(),
                committed_at,
                replaced_by: None,
                checks: checks.clone(),
                checks_complete,
            }]
        })
        .unwrap_or_default();

    Some(ParsedProposal {
        proposal: ProposalRecord {
            account: None,
            provider_id,
            number,
            title,
            state,
            url,
            head_oid,
            base_ref,
            updated_at,
            checks,
            checks_complete,
            revisions,
        },
        has_next_checks,
        dropped_checks_reason,
    })
}

fn after_clause(cursor: Option<&str>) -> String {
    match cursor {
        Some(c) => format!(",after:\"{}\"", escape_gql(c)),
        None => String::new(),
    }
}

fn escape_gql(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

const CONTEXT_FIELDS: &str = "pageInfo{hasNextPage endCursor} nodes{__typename ... on CheckRun{name title status conclusion startedAt completedAt} ... on StatusContext{context state}}";

fn trunk_query(owner: &str, repo: &str, branch: &str) -> String {
    format!(
        "query{{rateLimit{{cost remaining limit resetAt}} repository(owner:\"{}\",name:\"{}\"){{ref(qualifiedName:\"refs/heads/{}\"){{target{{... on Commit{{oid committedDate statusCheckRollup{{contexts(first:100){{{CONTEXT_FIELDS}}}}}}}}}}}}}}}",
        escape_gql(owner),
        escape_gql(repo),
        escape_gql(branch),
    )
}

fn prs_query(
    owner: &str,
    repo: &str,
    states: &str,
    page_size: usize,
    cursor: Option<&str>,
) -> String {
    format!(
        "query{{rateLimit{{cost remaining limit resetAt}} repository(owner:\"{}\",name:\"{}\"){{pullRequests(first:{page_size},states:[{states}],orderBy:{{field:UPDATED_AT,direction:DESC}}{}){{pageInfo{{hasNextPage endCursor}} nodes{{id number title state url baseRefName updatedAt commits(last:1){{nodes{{commit{{oid committedDate statusCheckRollup{{contexts(first:100){{{CONTEXT_FIELDS}}}}}}}}}}}}}}}}}}}",
        escape_gql(owner),
        escape_gql(repo),
        after_clause(cursor),
    )
}

fn parse_viewer(data: &Value) -> Option<GitHubViewerIdentity> {
    let viewer = data.get("viewer")?;
    let database_id = viewer.get("databaseId")?.as_u64()?;
    let node_id = viewer
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.trim().is_empty())?
        .to_owned();
    let login = viewer
        .get("login")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    Some(GitHubViewerIdentity {
        database_id,
        node_id,
        login,
    })
}

fn viewer_query() -> String {
    "query{rateLimit{cost remaining limit resetAt} viewer{databaseId id}}".to_owned()
}

fn checks_page_query(owner: &str, repo: &str, oid: &str, cursor: &str) -> String {
    format!(
        "query{{rateLimit{{cost remaining limit resetAt}} repository(owner:\"{}\",name:\"{}\"){{object(expression:\"{}\"){{... on Commit{{statusCheckRollup{{contexts(first:100,after:\"{}\"){{{CONTEXT_FIELDS}}}}}}}}}}}}}",
        escape_gql(owner),
        escape_gql(repo),
        escape_gql(oid),
        escape_gql(cursor),
    )
}

#[cfg(test)]
mod profile_tests {
    use std::collections::BTreeMap;
    use std::ffi::OsStr;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct MemoryCredentials(Mutex<BTreeMap<String, String>>);

    impl CredentialStore for MemoryCredentials {
        fn get(&self, key: &str) -> Result<String, TransportError> {
            self.0
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| TransportError::Failed("no test credential".into()))
        }

        fn set(&self, key: &str, token: &str) -> Result<(), TransportError> {
            self.0.lock().unwrap().insert(key.into(), token.into());
            Ok(())
        }

        fn delete(&self, key: &str) -> Result<(), TransportError> {
            self.0.lock().unwrap().remove(key);
            Ok(())
        }
    }

    #[test]
    fn disconnect_deletes_only_this_profiles_credential_and_never_falls_back_to_gh() {
        let root =
            std::env::temp_dir().join(format!("sup-credential-scope-{}", std::process::id()));
        let work = Profile::new(&root, "work").unwrap();
        let home = Profile::new(&root, "home").unwrap();
        let account = AccountId::new("github", "github.com", "1").unwrap();
        let credentials = Arc::new(MemoryCredentials::default());
        let make = |profile: &Profile, token| {
            let mut store = SqliteStore::open(profile.database()).unwrap();
            let key = store.prepare_account_credential(&account).unwrap();
            store.activate_account(&account).unwrap();
            let mut transport = GhCliTransport::new(profile.clone(), account.clone()).unwrap();
            transport.credentials = credentials.clone();
            credentials.set(&key, token).unwrap();
            (store, transport)
        };
        let (store, transport) = make(&work, "fixture-work");
        let work_key = transport.credential_key().unwrap();
        let (other_store, other) = make(&home, "fixture-home");
        let import = transport.import_command(Some("user"));
        assert!(import.get_envs().all(|(name, _)| name != "GH_CONFIG_DIR"));
        assert_eq!(
            import.get_args().collect::<Vec<_>>(),
            [
                "auth",
                "token",
                "--no-refresh",
                "--hostname",
                "github.com",
                "--user=user"
            ]
        );
        let command = transport.command(&["api", "user"]).unwrap();
        let environment = command.get_envs().collect::<BTreeMap<_, _>>();
        assert!(environment[OsStr::new("GH_TOKEN")] == Some(OsStr::new("fixture-work")));
        assert_eq!(
            environment[OsStr::new("GH_CONFIG_DIR")],
            Some(work.gh_config(&account).as_os_str())
        );
        assert_eq!(environment[OsStr::new("GITHUB_TOKEN")], None);
        assert_eq!(environment[OsStr::new("GH_ENTERPRISE_TOKEN")], None);
        drop(store);
        let moved = Profile::new(&root, "moved").unwrap();
        fs::rename(
            work.database().parent().unwrap(),
            moved.database().parent().unwrap(),
        )
        .unwrap();
        let (replacement_store, replacement) = make(&work, "fixture-replacement");
        assert_ne!(replacement.credential_key().unwrap(), work_key);
        let mut store = SqliteStore::open(moved.database()).unwrap();
        let mut transport = GhCliTransport::new(moved, account.clone()).unwrap();
        transport.credentials = credentials.clone();
        assert_eq!(transport.credential_key().unwrap(), work_key);
        assert!(transport.token().is_ok_and(|value| value == "fixture-work"));
        transport.disconnect_account(&mut store).unwrap();
        transport.disconnect_account(&mut store).unwrap();
        assert!(!store.is_account_active(&account).unwrap());
        assert_eq!(store.account_credential_key(&account).unwrap(), None);
        assert!(credentials.get(&work_key).is_err());
        assert!(transport.command(&["api", "user"]).is_err());
        assert!(other.token().is_ok_and(|value| value == "fixture-home"));
        assert!(
            replacement
                .token()
                .is_ok_and(|value| value == "fixture-replacement")
        );
        drop(store);
        drop(other_store);
        drop(replacement_store);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn two_gh_accounts_remain_isolated_and_verify_the_permanent_id() {
        let root = std::env::temp_dir().join(format!("sup-gh-profiles-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let executable = root.join("fake-gh");
        let original_config = root.join("hosts.yml");
        fs::write(&original_config, "first\n").unwrap();
        fs::write(
            &executable,
            r#"#!/bin/sh
set -eu
if [ "$1" = auth ]; then
  test "$2 $3 $4 $5" = 'token --no-refresh --hostname github.com'
  test "${GH_TOKEN-unset}" = unset
  test "$(cat "${0%/*}/hosts.yml")" = first
  case "${6-}" in
    --user=second) printf 'fixture-2\n';;
    '') printf 'fixture-1\n';;
    *) exit 1;;
  esac
  exit 0
fi
test "$1 $2 $3" = 'api --hostname github.com'
test "${GITHUB_TOKEN-unset}" = unset
test "${GH_ENTERPRISE_TOKEN-unset}" = unset
test "${GITHUB_ENTERPRISE_TOKEN-unset}" = unset
case "${GH_TOKEN-unset}" in
  fixture-1) id=1;;
  fixture-2) id=2;;
  *) exit 1;;
esac
test "$(cat "$GH_CONFIG_DIR/id")" = "$id"
case "$4" in
  user)
    if [ -f "${0%/*}/user-error" ]; then
      cat "${0%/*}/user-error" >&2
      exit 1
    fi
    printf '{"id":%s,"login":"same-display-name"}' "$id";;
  repos/org/*) printf '{"from_account":%s}' "$id";;
  *) exit 1;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let ambient = std::env::var_os("GH_CONFIG_DIR");
        let profile = Profile::new(&root, "work").unwrap();
        let mut store = SqliteStore::open(profile.database()).unwrap();
        let credentials = Arc::new(MemoryCredentials::default());
        let build = |store: &mut SqliteStore, id: &str, repository: &str, login| {
            let account = AccountId::new("github", "github.com", id).unwrap();
            let path = profile.gh_config(&account);
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("id"), id).unwrap();
            let mut transport = GhCliTransport::new(profile.clone(), account).unwrap();
            transport.executable = executable.clone();
            transport.credentials = credentials.clone();
            transport.connect_account(store, login).unwrap();
            store
                .bind_repository(repository, transport.account())
                .unwrap();
            transport
        };
        let first = build(&mut store, "1", "org/one", None);
        let second = build(&mut store, "2", "org/two", Some("second"));
        std::thread::scope(|scope| {
            let one = scope.spawn(|| first.read_repository("org/one").unwrap());
            let two = scope.spawn(|| second.read_repository("org/two").unwrap());
            assert_eq!(one.join().unwrap()["from_account"], 1);
            assert_eq!(two.join().unwrap()["from_account"], 2);
        });
        assert_eq!(std::env::var_os("GH_CONFIG_DIR"), ambient);
        assert!(first.read_repository("org/two").is_err());
        assert!(second.connect_account(&mut store, None).is_err());
        assert_eq!(
            second.read_repository("org/two").unwrap()["from_account"],
            2
        );
        let first_key = first.credential_key().unwrap();
        first.disconnect_account(&mut store).unwrap();
        assert!(credentials.get(&first_key).is_err());
        assert!(first.read_repository("org/one").is_err());
        assert_eq!(
            second.read_repository("org/two").unwrap()["from_account"],
            2
        );
        assert_eq!(fs::read_to_string(&original_config).unwrap(), "first\n");
        assert!(
            first
                .import_token(None)
                .is_ok_and(|token| token == "fixture-1")
        );
        let user_error = root.join("user-error");
        let mut connector = GitHubConnector::new(second, RateBudget::default_at(0));
        fs::write(
            &user_error,
            "dial tcp: lookup api.github.com: no such host\n",
        )
        .unwrap();
        let outcome = connector.fetch_open_changes("org", "two", 1_000);
        assert_eq!(
            with_offline_fallback(outcome, Some((Vec::new(), 400)), 1_000),
            FetchOutcome::Stale {
                value: Vec::new(),
                age_ms: 600,
                reason: "offline: gh could not connect to GitHub".into(),
            }
        );
        fs::write(&user_error, "gh: Bad credentials (HTTP 401)\n").unwrap();
        let outcome = connector.fetch_open_changes("org", "two", 1_000);
        assert_eq!(
            with_offline_fallback(outcome, Some((Vec::new(), 400)), 1_000).kind(),
            "denied"
        );
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn parse_http_response_handles_headers_intermediate_blocks_and_raw_json() {
        let raw = b"HTTP/2.0 200 OK\r\nX-RateLimit-Limit: 5000\r\nX-RateLimit-Remaining: 4912\r\nX-RateLimit-Reset: 1700003600\r\n\r\n{\"ok\":true}";
        let (headers, body) = parse_http_response(raw);
        assert_eq!(headers.status, Some(200));
        assert_eq!(headers.limit, Some(5000));
        assert_eq!(headers.remaining, Some(4912));
        assert_eq!(headers.reset_epoch_secs, Some(1_700_003_600));
        assert_eq!(headers.retry_after_secs, None);
        assert_eq!(body, b"{\"ok\":true}");

        let multi = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 429 Too Many Requests\r\nRetry-After: 45\r\nx-ratelimit-remaining: 0\r\n\r\n{\"message\":\"secondary rate limit\"}";
        let (headers, body) = parse_http_response(multi);
        assert_eq!(headers.status, Some(429));
        assert_eq!(headers.retry_after_secs, Some(45));
        assert_eq!(headers.remaining, Some(0));
        assert!(is_rate_limit_response(
            &headers,
            &String::from_utf8_lossy(body),
            ""
        ));

        let plain = b"{\"plain\":1}";
        let (headers, body) = parse_http_response(plain);
        assert_eq!(headers, RestRateHeaders::default());
        assert_eq!(body, plain);

        let formatted = format_rfc3339_from_epoch_secs(1_700_003_600);
        assert_eq!(
            crate::model::parse_rfc3339_ms(&formatted),
            Some(1_700_003_600_000)
        );
    }

    #[cfg(unix)]
    #[test]
    fn rest_helper_tracks_headers_enforces_403_429_backoff_and_persists_across_transports() {
        use std::sync::atomic::{AtomicI64, Ordering};

        let root = std::env::temp_dir().join(format!("sup-gh-rest-budget-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let log_file = root.join("gh.log");
        let mode_file = root.join("mode");
        let executable = root.join("fake-gh");
        fs::write(&mode_file, "ok").unwrap();
        fs::write(
            &executable,
            format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> '{}'
case "$4" in
  user)
    printf '{{"id":1,"login":"octo"}}'
    exit 0
    ;;
  repos/org/one*)
    mode="$(cat '{}')"
    case "$mode" in
      ok)
        printf 'HTTP/2.0 200 OK\r\nX-RateLimit-Limit: 5000\r\nX-RateLimit-Remaining: 4990\r\nX-RateLimit-Reset: 1700003600\r\n\r\n{{"full_name":"org/one"}}'
        exit 0
        ;;
      low_bg)
        printf 'HTTP/2.0 200 OK\r\nX-RateLimit-Limit: 5000\r\nX-RateLimit-Remaining: 400\r\nX-RateLimit-Reset: 1700003600\r\n\r\n{{"full_name":"org/one"}}'
        exit 0
        ;;
      403_rl)
        printf 'HTTP/2.0 403 Forbidden\r\nX-RateLimit-Limit: 5000\r\nX-RateLimit-Remaining: 0\r\nX-RateLimit-Reset: 1700000120\r\n\r\n{{"message":"API rate limit exceeded"}}'
        printf 'gh: API rate limit exceeded (HTTP 403)\n' >&2
        exit 1
        ;;
      429_rl)
        printf 'HTTP/2.0 429 Too Many Requests\r\nRetry-After: 90\r\nX-RateLimit-Remaining: 4800\r\n\r\n{{"message":"You have exceeded a secondary rate limit"}}'
        printf 'gh: Too Many Requests (HTTP 429)\n' >&2
        exit 1
        ;;
      *)
        exit 1
        ;;
    esac
    ;;
  *)
    exit 1
    ;;
esac
"#,
                log_file.display(),
                mode_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();

        let profile = Profile::new(&root, "work").unwrap();
        let account = AccountId::new("github", "github.com", "1").unwrap();
        let mut store = SqliteStore::open(profile.database()).unwrap();
        let key = store.prepare_account_credential(&account).unwrap();
        store.activate_account(&account).unwrap();
        store.bind_repository("org/one", &account).unwrap();

        let credentials = Arc::new(MemoryCredentials::default());
        let tok = format!("fixture-rest-{}", std::process::id());
        credentials.set(&key, &tok).unwrap();

        let clock_ms = Arc::new(AtomicI64::new(1_700_000_000_000));
        let make_transport = || {
            let clock = clock_ms.clone();
            GhCliTransport::new(profile.clone(), account.clone())
                .unwrap()
                .with_test_backend(executable.clone(), credentials.clone())
                .with_clock(Arc::new(move || clock.load(Ordering::SeqCst)))
        };

        // 1. Foreground read_repository passes -i and persists X-RateLimit-* to SQLite.
        let t1 = make_transport();
        let repo = t1.read_repository("org/one").unwrap();
        assert_eq!(repo["full_name"], "org/one");
        let persisted = store
            .load_rate_budget("github", "github.com", "1")
            .unwrap()
            .expect("budget row persisted");
        assert_eq!(persisted.spent, 1);
        assert_eq!(persisted.last_remaining, Some(4990));
        assert_eq!(persisted.remote_limit, Some(5000));
        assert_eq!(persisted.reset_at_ms, Some(1_700_003_600_000));
        let logged = fs::read_to_string(&log_file).unwrap();
        assert!(
            logged.contains("repos/org/one -i"),
            "expected -i flag: {logged}"
        );

        // 2. Background GitHubPrLabelTransport::add_label is blocked when remote
        //    remaining drops below DEFAULT_BACKGROUND_REMOTE_FLOOR (500), while
        //    foreground read_repository still proceeds.
        fs::write(&mode_file, "low_bg").unwrap();
        assert_eq!(
            t1.read_repository("org/one").unwrap()["full_name"],
            "org/one"
        );
        let mut t2 = make_transport();
        fs::write(&log_file, "").unwrap();
        let generation = store.automation_generation().unwrap();
        let err = t2
            .add_label(
                "org/one",
                7,
                "supremal:trunk-fix",
                Dispatch::new(&store, generation),
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("rate budget exhausted"),
            "expected budget exhaustion for background label write, got: {err}"
        );
        // Should not have invoked gh for the label endpoint (only verify_login's `user` call).
        let after_bg = fs::read_to_string(&log_file).unwrap();
        assert!(
            !after_bg.contains("issues/7/labels"),
            "background label write should be gated before spawning gh: {after_bg}"
        );

        // 3. HTTP 403 rate limit records remote exhaustion and blocks a fresh transport
        //    until reset_at passes.
        fs::write(&mode_file, "403_rl").unwrap();
        let err = t1.read_repository("org/one").unwrap_err();
        assert!(err.to_string().contains("rate limit exceeded"));
        let persisted = store
            .load_rate_budget("github", "github.com", "1")
            .unwrap()
            .unwrap();
        assert_eq!(persisted.last_remaining, Some(0));
        assert_eq!(persisted.reset_at_ms, Some(1_700_000_120_000));

        // Fresh transport (simulating another process) sees exhausted state and blocks.
        let t3 = make_transport();
        fs::write(&log_file, "").unwrap();
        let blocked = t3.read_repository("org/one").unwrap_err();
        assert!(blocked.to_string().contains("rate budget exhausted"));
        assert!(
            !fs::read_to_string(&log_file)
                .unwrap()
                .contains("repos/org/one")
        );

        // Advance past reset_at (1_700_000_120s) -> request succeeds again.
        clock_ms.store(1_700_000_121_000, Ordering::SeqCst);
        fs::write(&mode_file, "ok").unwrap();
        assert_eq!(
            t3.read_repository("org/one").unwrap()["full_name"],
            "org/one"
        );

        // 4. HTTP 429 with Retry-After: 90 records remote exhaustion and blocks until +90s.
        fs::write(&mode_file, "429_rl").unwrap();
        let err = t3.read_repository("org/one").unwrap_err();
        assert!(err.to_string().contains("rate limit exceeded"));
        let persisted = store
            .load_rate_budget("github", "github.com", "1")
            .unwrap()
            .unwrap();
        assert_eq!(persisted.last_remaining, Some(0));
        assert_eq!(persisted.reset_at_ms, Some(1_700_000_211_000));

        let blocked = t3.read_repository("org/one").unwrap_err();
        assert!(blocked.to_string().contains("rate budget exhausted"));

        // Advance past Retry-After -> resumes cleanly.
        clock_ms.store(1_700_000_212_000, Ordering::SeqCst);
        fs::write(&mode_file, "ok").unwrap();
        assert_eq!(
            t3.read_repository("org/one").unwrap()["full_name"],
            "org/one"
        );

        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
}
