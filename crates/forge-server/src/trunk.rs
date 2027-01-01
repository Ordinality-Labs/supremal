//! Store-backed trunk monitor, observation projector, and verdict reader (Design §4, R1.1–R1.3).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use forge_connect::github::{GhCliAccountConfig, GhCliConfigTransport, GitHubConnector};
use forge_connect::model::{CheckEntry, FetchOutcome, GraphQlTransport, RateBudget, TrunkTip};
use forge_core::check_class::CheckClass;
use forge_core::trunk::{
    CheckJudgmentInput, CheckVerdict, EvaluationRun, HostGateStatus, NotEvaluatedReason,
    ObservedConclusion, ObservedRun, TrunkHealth, TrunkStatus, VerdictBasis, VerdictDecision,
    classify_trunk, judge_check,
};
use forge_git::sandbox::SandboxConfig;
use forge_git::trunk_config::TrunkConfig;
use forge_git::{GitError, ManagedMirror, TrunkCheckExecution};
use forge_store::{
    DerivedRecord, Observation, ObservationInput, RecordKind, SqliteStore, StoreError, ViewMeta,
    sha256_hex,
};
use serde_json::{Value, json};

/// Version of the derived trunk check/verdict projection.
pub const TRUNK_VIEW_VERSION: u32 = 1;

const OBSERVATION_KIND: &str = "trunk_observation";
const DEFAULT_BRANCH: &str = "main";
const DEFAULT_LOCAL_POLL_SECS: u64 = 30;

/// Error returned by the trunk monitor worker.
#[derive(Debug)]
pub enum TrunkMonitorError {
    Git(GitError),
    Store(StoreError),
    Config(String),
}

impl fmt::Display for TrunkMonitorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Git(err) => write!(f, "trunk monitor git error: {err}"),
            Self::Store(err) => write!(f, "trunk monitor store error: {err}"),
            Self::Config(msg) => write!(f, "trunk monitor configuration error: {msg}"),
        }
    }
}

impl std::error::Error for TrunkMonitorError {}

impl From<GitError> for TrunkMonitorError {
    fn from(err: GitError) -> Self {
        Self::Git(err)
    }
}

impl From<StoreError> for TrunkMonitorError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

/// Host check observation stored in the append-only observation log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCheckObservation {
    pub name: String,
    pub status: Option<String>,
    pub conclusion: Option<String>,
    pub trusted_reporter: bool,
}

impl HostCheckObservation {
    fn from_entry(entry: &CheckEntry) -> Self {
        Self {
            name: entry.name.clone(),
            status: entry.status.clone(),
            conclusion: entry.conclusion.clone(),
            trusted_reporter: true,
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "status": self.status,
            "conclusion": self.conclusion,
            "trusted_reporter": self.trusted_reporter,
        })
    }

    fn from_json(value: &Value) -> Option<Self> {
        Some(Self {
            name: value.get("name")?.as_str()?.to_owned(),
            status: value
                .get("status")
                .and_then(Value::as_str)
                .map(str::to_owned),
            conclusion: value
                .get("conclusion")
                .and_then(Value::as_str)
                .map(str::to_owned),
            trusted_reporter: value
                .get("trusted_reporter")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        })
    }
}

/// Configured check metadata captured alongside a trunk observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredCheckMeta {
    pub name: String,
    pub class: CheckClass,
    pub declares_inputs: bool,
    pub inputs_unchanged: bool,
    pub change_edits_checker: bool,
}

impl ConfiguredCheckMeta {
    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "class": self.class.as_str(),
            "declares_inputs": self.declares_inputs,
            "inputs_unchanged": self.inputs_unchanged,
            "change_edits_checker": self.change_edits_checker,
        })
    }

    fn from_json(value: &Value) -> Option<Self> {
        Some(Self {
            name: value.get("name")?.as_str()?.to_owned(),
            class: value
                .get("class")
                .and_then(Value::as_str)
                .and_then(CheckClass::parse)
                .unwrap_or(CheckClass::WholeTree),
            declares_inputs: value
                .get("declares_inputs")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            inputs_unchanged: value
                .get("inputs_unchanged")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            change_edits_checker: value
                .get("change_edits_checker")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }
}

/// Sandboxed/trusted local evaluation result recorded in a trunk observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationObservation {
    pub name: String,
    pub run: EvaluationRun,
    pub diagnostic: Option<String>,
}

impl EvaluationObservation {
    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "passed": self.run.passed,
            "used_trusted_tool": self.run.used_trusted_tool,
            "hit_timeout": self.run.hit_timeout,
            "hit_memory_limit": self.run.hit_memory_limit,
            "hit_network_block": self.run.hit_network_block,
            "hit_disk_limit": self.run.hit_disk_limit,
            "hit_process_limit": self.run.hit_process_limit,
            "sandbox_unavailable": self.run.sandbox_unavailable,
            "ran_in_sandbox": self.run.ran_in_sandbox,
            "diagnostic": self.diagnostic,
        })
    }

    fn from_json(value: &Value) -> Option<Self> {
        Some(Self {
            name: value.get("name")?.as_str()?.to_owned(),
            run: EvaluationRun {
                passed: value
                    .get("passed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                used_trusted_tool: value
                    .get("used_trusted_tool")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                hit_timeout: value
                    .get("hit_timeout")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                hit_memory_limit: value
                    .get("hit_memory_limit")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                hit_network_block: value
                    .get("hit_network_block")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                hit_disk_limit: value
                    .get("hit_disk_limit")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                hit_process_limit: value
                    .get("hit_process_limit")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                sandbox_unavailable: value
                    .get("sandbox_unavailable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                ran_in_sandbox: value
                    .get("ran_in_sandbox")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            },
            diagnostic: value
                .get("diagnostic")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }
}

/// Raw trunk observation payload appended to `SqliteStore::append_observation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrunkObservationPayload {
    pub repo: String,
    pub branch: String,
    pub commit: String,
    pub committed_at: Option<String>,
    pub observed_at_ms: i64,
    pub source: String,
    pub host_gate: HostGateStatus,
    pub required_checks: Vec<String>,
    pub host_checks: Vec<HostCheckObservation>,
    pub configured_checks: Vec<ConfiguredCheckMeta>,
    pub evaluations: Vec<EvaluationObservation>,
}

impl TrunkObservationPayload {
    pub fn to_json_string(&self) -> String {
        json!({
            "kind": OBSERVATION_KIND,
            "repo": self.repo,
            "branch": self.branch,
            "commit": self.commit,
            "committed_at": self.committed_at,
            "observed_at_ms": self.observed_at_ms,
            "source": self.source,
            "host_gate": host_gate_str(self.host_gate),
            "required_checks": self.required_checks,
            "host_checks": self.host_checks.iter().map(HostCheckObservation::to_json).collect::<Vec<_>>(),
            "configured_checks": self.configured_checks.iter().map(ConfiguredCheckMeta::to_json).collect::<Vec<_>>(),
            "evaluations": self.evaluations.iter().map(EvaluationObservation::to_json).collect::<Vec<_>>(),
        })
        .to_string()
    }

    pub fn from_json_str(raw: &str) -> Option<Self> {
        let value: Value = serde_json::from_str(raw).ok()?;
        if value.get("kind").and_then(Value::as_str) != Some(OBSERVATION_KIND) {
            return None;
        }
        Some(Self {
            repo: value.get("repo")?.as_str()?.to_owned(),
            branch: value.get("branch")?.as_str()?.to_owned(),
            commit: value.get("commit")?.as_str()?.to_owned(),
            committed_at: value
                .get("committed_at")
                .and_then(Value::as_str)
                .map(str::to_owned),
            observed_at_ms: value
                .get("observed_at_ms")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            source: value
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("local")
                .to_owned(),
            host_gate: parse_host_gate(
                value
                    .get("host_gate")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown"),
            ),
            required_checks: value
                .get("required_checks")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
            host_checks: value
                .get("host_checks")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(HostCheckObservation::from_json)
                        .collect()
                })
                .unwrap_or_default(),
            configured_checks: value
                .get("configured_checks")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(ConfiguredCheckMeta::from_json)
                        .collect()
                })
                .unwrap_or_default(),
            evaluations: value
                .get("evaluations")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(EvaluationObservation::from_json)
                        .collect()
                })
                .unwrap_or_default(),
        })
    }
}

/// Persisted verdict for one check on the latest trunk commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedCheckVerdict {
    pub name: String,
    pub decision: VerdictDecision,
    pub diagnostic: Option<String>,
}

/// Latest persisted trunk status reconstructed from `RecordKind::Verdict` rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedTrunkSnapshot {
    pub repo: String,
    pub branch: String,
    pub commit: String,
    pub observed_at_ms: i64,
    pub status: TrunkStatus,
    pub checks: Vec<PersistedCheckVerdict>,
    pub reason: String,
}

/// Map a host check conclusion string (case-insensitive) to [`ObservedConclusion`].
pub fn map_observed_conclusion(conclusion: Option<&str>) -> ObservedConclusion {
    let Some(raw) = conclusion else {
        return ObservedConclusion::Other;
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "success" => ObservedConclusion::Success,
        "failure" | "error" | "action_required" | "startup_failure" => ObservedConclusion::Failure,
        "skipped" => ObservedConclusion::Skipped,
        "neutral" => ObservedConclusion::Neutral,
        "cancelled" | "canceled" => ObservedConclusion::Cancelled,
        "timed_out" | "timeout" => ObservedConclusion::TimedOut,
        _ => ObservedConclusion::Other,
    }
}

/// Compute the host's own required gate status from host check runs.
///
/// Mirrors GitHub's gate behavior: skipped and neutral checks do not turn the
/// host gate red, while any failed/cancelled/timed-out check turns it red.
pub fn host_gate_from_checks(checks: &[HostCheckObservation]) -> HostGateStatus {
    if checks.is_empty() {
        return HostGateStatus::Unknown;
    }
    let mut has_terminal_non_failure = false;
    let mut has_pending = false;
    for check in checks {
        let status = check
            .status
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase());
        if matches!(
            status.as_deref(),
            Some("queued" | "in_progress" | "pending" | "waiting" | "requested")
        ) && check.conclusion.is_none()
        {
            has_pending = true;
            continue;
        }
        match map_observed_conclusion(check.conclusion.as_deref()) {
            ObservedConclusion::Failure
            | ObservedConclusion::Cancelled
            | ObservedConclusion::TimedOut => return HostGateStatus::Red,
            ObservedConclusion::Success
            | ObservedConclusion::Skipped
            | ObservedConclusion::Neutral => has_terminal_non_failure = true,
            ObservedConclusion::Other => has_pending = true,
        }
    }
    if has_pending || !has_terminal_non_failure {
        HostGateStatus::Unknown
    } else {
        HostGateStatus::Green
    }
}

/// Stateful projector that replays trunk observations in `seq ASC` order,
/// carries forward prior verdicts across consecutive commits, and emits
/// `RecordKind::Check` and `RecordKind::Verdict` rows.
#[derive(Default)]
pub struct TrunkProjector {
    previous_verdicts: BTreeMap<(String, String), CheckVerdict>,
}

impl TrunkProjector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn project(&mut self, obs: &Observation) -> Vec<DerivedRecord> {
        let Some(payload) = TrunkObservationPayload::from_json_str(&obs.payload) else {
            return Vec::new();
        };

        let host_by_name: BTreeMap<&str, &HostCheckObservation> = payload
            .host_checks
            .iter()
            .map(|c| (c.name.as_str(), c))
            .collect();
        let config_by_name: BTreeMap<&str, &ConfiguredCheckMeta> = payload
            .configured_checks
            .iter()
            .map(|c| (c.name.as_str(), c))
            .collect();
        let eval_by_name: BTreeMap<&str, &EvaluationObservation> = payload
            .evaluations
            .iter()
            .map(|e| (e.name.as_str(), e))
            .collect();

        let mut all_names: BTreeSet<String> = BTreeSet::new();
        for name in &payload.required_checks {
            all_names.insert(name.clone());
        }
        for c in &payload.host_checks {
            all_names.insert(c.name.clone());
        }
        for c in &payload.configured_checks {
            all_names.insert(c.name.clone());
        }
        for e in &payload.evaluations {
            all_names.insert(e.name.clone());
        }

        let mut records = Vec::with_capacity(all_names.len() * 2);

        for name in all_names {
            let host = host_by_name.get(name.as_str()).copied();
            let cfg = config_by_name.get(name.as_str()).copied();
            let eval = eval_by_name.get(name.as_str()).copied();

            let key = (payload.repo.clone(), name.clone());
            let previous_verdict = self.previous_verdicts.get(&key).copied();

            let observed = host.map(|h| ObservedRun {
                conclusion: map_observed_conclusion(h.conclusion.as_deref()),
                trusted_reporter: h.trusted_reporter,
            });

            let input = CheckJudgmentInput {
                observed,
                evaluated: eval.map(|e| e.run),
                previous_verdict,
                declares_inputs: cfg.is_some_and(|c| c.declares_inputs),
                inputs_unchanged: cfg.is_some_and(|c| c.inputs_unchanged),
                change_edits_checker: cfg.is_some_and(|c| c.change_edits_checker),
            };
            let decision = judge_check(&input);
            self.previous_verdicts.insert(key, decision.verdict);

            let check_payload = json!({
                "repo": payload.repo,
                "name": name,
                "class": cfg.map_or(CheckClass::WholeTree, |c| c.class).as_str(),
                "declares_inputs": input.declares_inputs,
                "source": payload.source,
            })
            .to_string();
            records.push(DerivedRecord {
                kind: RecordKind::Check,
                id: format!("{}:{name}", payload.repo),
                source_seq: obs.seq,
                payload: check_payload,
            });

            let verdict_payload = json!({
                "repo": payload.repo,
                "branch": payload.branch,
                "commit": payload.commit,
                "observed_at_ms": payload.observed_at_ms,
                "host_gate": host_gate_str(payload.host_gate),
                "check": name,
                "verdict": verdict_str(decision.verdict),
                "basis": basis_str(decision.basis),
                "reason": decision.reason.map(reason_str),
                "ran_in_sandbox": decision.ran_in_sandbox,
                "diagnostic": eval.and_then(|e| e.diagnostic.clone()),
            })
            .to_string();
            records.push(DerivedRecord {
                kind: RecordKind::Verdict,
                id: format!(
                    "trunk:{}:{}:{}:{name}",
                    payload.repo, payload.branch, payload.commit
                ),
                source_seq: obs.seq,
                payload: verdict_payload,
            });
        }

        records
    }
}

/// Rebuild derived `Check` and `Verdict` views from the observation log.
pub fn rebuild_trunk_views(store: &mut SqliteStore) -> Result<ViewMeta, StoreError> {
    let projector = RefCell::new(TrunkProjector::new());
    store.rebuild_views(TRUNK_VIEW_VERSION, |obs| {
        projector.borrow_mut().project(obs)
    })
}

/// Append a trunk observation to `store` and rebuild derived views.
pub fn record_trunk_observation(
    store: &mut SqliteStore,
    provider: &str,
    instance: &str,
    account: &str,
    payload: &TrunkObservationPayload,
) -> Result<Option<PersistedTrunkSnapshot>, StoreError> {
    let raw = payload.to_json_string();
    let digest = sha256_hex(raw.as_bytes());
    let native_id = format!(
        "trunk:{}:{}:{}",
        payload.repo, payload.branch, payload.commit
    );
    let input = ObservationInput {
        provider: provider.to_owned(),
        instance: instance.to_owned(),
        account: account.to_owned(),
        native_id,
        observed_at_ms: payload.observed_at_ms,
        occurred_at_ms: payload.observed_at_ms,
        payload_digest: digest,
        payload: raw,
    };
    let _ = store.append_observation(&input)?;
    let _ = rebuild_trunk_views(store)?;
    read_latest_trunk_snapshot(store)
}

/// Read the latest persisted trunk snapshot from a read-only (or read-write) `SqliteStore`.
pub fn read_latest_trunk_snapshot(
    store: &SqliteStore,
) -> Result<Option<PersistedTrunkSnapshot>, StoreError> {
    let records = store.list_view_records(RecordKind::Verdict)?;
    let Some(latest_seq) = records.iter().map(|r| r.source_seq).max() else {
        return Ok(None);
    };

    let mut repo = String::new();
    let mut branch = String::new();
    let mut commit = String::new();
    let mut observed_at_ms = 0_i64;
    let mut host_gate = HostGateStatus::Unknown;
    let mut checks = Vec::new();
    let mut decisions = Vec::new();

    for rec in records.into_iter().filter(|r| r.source_seq == latest_seq) {
        let Ok(val) = serde_json::from_str::<Value>(&rec.payload) else {
            continue;
        };
        if repo.is_empty() {
            repo = val
                .get("repo")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            branch = val
                .get("branch")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_BRANCH)
                .to_owned();
            commit = val
                .get("commit")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            observed_at_ms = val
                .get("observed_at_ms")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            host_gate = parse_host_gate(
                val.get("host_gate")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown"),
            );
        }
        let Some(name) = val.get("check").and_then(Value::as_str) else {
            continue;
        };
        let decision = VerdictDecision {
            verdict: parse_verdict(
                val.get("verdict")
                    .and_then(Value::as_str)
                    .unwrap_or("not_evaluated"),
            ),
            basis: parse_basis(
                val.get("basis")
                    .and_then(Value::as_str)
                    .unwrap_or("not_evaluated"),
            ),
            reason: val
                .get("reason")
                .and_then(Value::as_str)
                .and_then(parse_reason),
            ran_in_sandbox: val
                .get("ran_in_sandbox")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        decisions.push(decision);
        checks.push(PersistedCheckVerdict {
            name: name.to_owned(),
            decision,
            diagnostic: val
                .get("diagnostic")
                .and_then(Value::as_str)
                .map(str::to_owned),
        });
    }

    checks.sort_by(|a, b| a.name.cmp(&b.name));
    let status = classify_trunk(&decisions, host_gate);
    let reason = summarize_reason(status.health, &checks);

    Ok(Some(PersistedTrunkSnapshot {
        repo,
        branch,
        commit,
        observed_at_ms,
        status,
        checks,
        reason,
    }))
}

fn summarize_reason(health: TrunkHealth, checks: &[PersistedCheckVerdict]) -> String {
    match health {
        TrunkHealth::Working => "all_checks_passed".to_owned(),
        TrunkHealth::Broken => {
            let failing: Vec<&str> = checks
                .iter()
                .filter(|c| c.decision.verdict == CheckVerdict::Fail)
                .map(|c| c.name.as_str())
                .collect();
            if failing.is_empty() {
                "checks_failed".to_owned()
            } else {
                format!("failing checks: {}", failing.join(", "))
            }
        }
        TrunkHealth::Unknown => {
            let unknown: Vec<String> = checks
                .iter()
                .filter(|c| c.decision.verdict == CheckVerdict::NotEvaluated)
                .map(|c| match c.decision.reason {
                    Some(reason) => format!("{} ({})", c.name, reason_str(reason)),
                    None => c.name.clone(),
                })
                .collect();
            if unknown.is_empty() {
                "no_observations".to_owned()
            } else {
                format!("unevaluated checks: {}", unknown.join(", "))
            }
        }
    }
}

/// Optional GitHub polling source configuration for [`TrunkMonitor`].
#[derive(Debug, Clone)]
pub struct GitHubTrunkSource {
    pub owner: String,
    pub repo: String,
    pub host: String,
    pub gh_config_dir: PathBuf,
}

/// Configuration for the background trunk monitor in `sup serve`.
#[derive(Debug, Clone)]
pub struct TrunkMonitorConfig {
    pub local_repo: Option<PathBuf>,
    pub mirror_data_dir: PathBuf,
    pub repo_id: String,
    pub branch: String,
    pub poll_interval: Duration,
    pub sandbox: Option<SandboxConfig>,
    pub github: Option<GitHubTrunkSource>,
}

impl TrunkMonitorConfig {
    /// Create an offline local-only trunk monitor configuration for a plain Git clone.
    pub fn local(local_repo: PathBuf, mirror_data_dir: PathBuf, branch: impl Into<String>) -> Self {
        let repo_id = local_repo
            .file_name()
            .and_then(|n| n.to_str())
            .map(sanitize_repo_id)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "local-repo".to_owned());
        Self {
            local_repo: Some(local_repo),
            mirror_data_dir,
            repo_id,
            branch: branch.into(),
            poll_interval: Duration::from_secs(DEFAULT_LOCAL_POLL_SECS),
            sandbox: None,
            github: None,
        }
    }
}

fn sanitize_repo_id(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Background trunk monitor that polls GitHub and/or a local Git mirror, runs
/// configured fast checks, and persists verdicts into `SqliteStore`.
pub struct TrunkMonitor<T: GraphQlTransport = GhCliConfigTransport> {
    config: TrunkMonitorConfig,
    connector: Option<GitHubConnector<T>>,
    trusted_tool_commit: Option<String>,
    last_commit: Option<String>,
}

impl TrunkMonitor<GhCliConfigTransport> {
    /// Build a monitor from [`TrunkMonitorConfig`], initializing `GitHubConnector`
    /// only when GitHub polling is configured.
    pub fn from_config(config: TrunkMonitorConfig) -> Self {
        let connector = config.github.as_ref().map(|gh| {
            let acct = GhCliAccountConfig::new(&gh.host, &gh.gh_config_dir);
            GitHubConnector::new(
                GhCliConfigTransport::new(acct),
                RateBudget::default_at(crate::claims::now_ms()),
            )
        });
        Self {
            config,
            connector,
            trusted_tool_commit: None,
            last_commit: None,
        }
    }
}

impl<T: GraphQlTransport> TrunkMonitor<T> {
    /// Build a monitor with a custom [`GitHubConnector`] (for tests or custom transports).
    pub fn with_connector(config: TrunkMonitorConfig, connector: GitHubConnector<T>) -> Self {
        Self {
            config,
            connector: Some(connector),
            trusted_tool_commit: None,
            last_commit: None,
        }
    }

    /// Recommended wait interval before the next poll, respecting `RateBudget`.
    pub fn next_poll_interval(&self) -> Duration {
        if let Some(connector) = &self.connector {
            let budget_ms = connector.budget.next_trunk_poll_ms();
            let configured_ms =
                u64::try_from(self.config.poll_interval.as_millis()).unwrap_or(u64::MAX);
            Duration::from_millis(configured_ms.max(budget_ms))
        } else {
            self.config.poll_interval
        }
    }

    /// Execute one trunk poll, run configured fast checks on the trunk tip,
    /// append the observation to `store`, and rebuild derived views.
    pub fn poll_once(
        &mut self,
        store: &mut SqliteStore,
        now_ms: i64,
    ) -> Result<Option<PersistedTrunkSnapshot>, TrunkMonitorError> {
        let mirror = match &self.config.local_repo {
            Some(local_repo) => Some(ManagedMirror::ensure_from_local(
                &self.config.mirror_data_dir,
                &self.config.repo_id,
                local_repo,
            )?),
            None => None,
        };

        let (provider, instance, account, repo_label, tip) = if let (Some(gh), Some(connector)) =
            (&self.config.github, self.connector.as_mut())
        {
            let outcome =
                connector.fetch_trunk_tip(&gh.owner, &gh.repo, &self.config.branch, now_ms);
            let tip = match outcome {
                FetchOutcome::Complete { value, .. } | FetchOutcome::Partial { value, .. } => value,
                FetchOutcome::Stale { value, .. } => value,
                FetchOutcome::Empty { .. }
                | FetchOutcome::Denied { .. }
                | FetchOutcome::Deleted { .. }
                | FetchOutcome::RateLimited { .. } => {
                    return read_latest_trunk_snapshot(store).map_err(TrunkMonitorError::from);
                }
            };
            let account = tip
                .account
                .as_ref()
                .map_or_else(|| "github".to_owned(), ToString::to_string);
            (
                "github",
                gh.host.clone(),
                account,
                format!("{}/{}", gh.owner, gh.repo),
                tip,
            )
        } else if let Some(ref mirror) = mirror {
            let commit_oid = resolve_branch_tip(mirror, &self.config.branch)?;
            let tip = TrunkTip {
                account: None,
                branch: self.config.branch.clone(),
                oid: commit_oid,
                committed_at: None,
                checks: Vec::new(),
                checks_complete: true,
            };
            (
                "local",
                "local".to_owned(),
                "local".to_owned(),
                self.config.repo_id.clone(),
                tip,
            )
        } else {
            return Err(TrunkMonitorError::Config(
                "trunk monitor requires either a local repository or GitHub source".to_owned(),
            ));
        };

        let host_checks: Vec<HostCheckObservation> = tip
            .checks
            .iter()
            .map(HostCheckObservation::from_entry)
            .collect();
        let host_gate = host_gate_from_checks(&host_checks);

        let mut required_checks = Vec::new();
        let mut configured_checks = Vec::new();
        let mut evaluations = Vec::new();

        if let Some(ref mirror) = mirror {
            // Only evaluate locally if the target commit exists in the mirror.
            if mirror.rev_parse(&tip.oid).is_ok() {
                let trusted_commit = self
                    .trusted_tool_commit
                    .clone()
                    .unwrap_or_else(|| tip.oid.clone());
                let trunk_cfg: TrunkConfig = mirror.load_trunk_config(&trusted_commit)?;
                required_checks = trunk_cfg.required_checks.clone();

                let executions: Vec<TrunkCheckExecution> = mirror.evaluate_trunk_checks(
                    &trusted_commit,
                    &tip.oid,
                    self.last_commit.as_deref(),
                    &trunk_cfg.trunk_checks,
                    self.config.sandbox.as_ref(),
                )?;

                let class_by_name: BTreeMap<&str, CheckClass> = trunk_cfg
                    .trunk_checks
                    .iter()
                    .map(|c| (c.name.as_str(), c.class))
                    .collect();

                for exec in executions {
                    let class = class_by_name
                        .get(exec.name.as_str())
                        .copied()
                        .unwrap_or(CheckClass::WholeTree);
                    configured_checks.push(ConfiguredCheckMeta {
                        name: exec.name.clone(),
                        class,
                        declares_inputs: exec.declares_inputs,
                        inputs_unchanged: exec.inputs_unchanged,
                        change_edits_checker: exec.change_edits_checker,
                    });
                    evaluations.push(EvaluationObservation {
                        name: exec.name,
                        run: exec.evaluation,
                        diagnostic: exec.diagnostic,
                    });
                }

                // Pin trusted_tool_commit on first observation.
                if self.trusted_tool_commit.is_none() {
                    self.trusted_tool_commit = Some(tip.oid.clone());
                }
            }
        }

        self.last_commit = Some(tip.oid.clone());

        let payload = TrunkObservationPayload {
            repo: repo_label,
            branch: tip.branch,
            commit: tip.oid,
            committed_at: tip.committed_at,
            observed_at_ms: now_ms,
            source: provider.to_owned(),
            host_gate,
            required_checks,
            host_checks,
            configured_checks,
            evaluations,
        };

        record_trunk_observation(store, provider, &instance, &account, &payload)
            .map_err(TrunkMonitorError::from)
    }
}

fn resolve_branch_tip(mirror: &ManagedMirror, branch: &str) -> Result<String, GitError> {
    let ref_name = format!("refs/heads/{branch}");
    mirror
        .rev_parse(&ref_name)
        .or_else(|_| mirror.rev_parse(branch))
        .or_else(|_| mirror.rev_parse("HEAD"))
}

pub const fn health_str(health: TrunkHealth) -> &'static str {
    match health {
        TrunkHealth::Working => "working",
        TrunkHealth::Broken => "broken",
        TrunkHealth::Unknown => "unknown",
    }
}

pub const fn host_gate_str(gate: HostGateStatus) -> &'static str {
    match gate {
        HostGateStatus::Green => "green",
        HostGateStatus::Red => "red",
        HostGateStatus::Unknown => "unknown",
    }
}

fn parse_host_gate(raw: &str) -> HostGateStatus {
    match raw {
        "green" => HostGateStatus::Green,
        "red" => HostGateStatus::Red,
        _ => HostGateStatus::Unknown,
    }
}

pub const fn verdict_str(verdict: CheckVerdict) -> &'static str {
    match verdict {
        CheckVerdict::Pass => "pass",
        CheckVerdict::Fail => "fail",
        CheckVerdict::NotEvaluated => "not_evaluated",
    }
}

fn parse_verdict(raw: &str) -> CheckVerdict {
    match raw {
        "pass" => CheckVerdict::Pass,
        "fail" => CheckVerdict::Fail,
        _ => CheckVerdict::NotEvaluated,
    }
}

pub const fn basis_str(basis: VerdictBasis) -> &'static str {
    match basis {
        VerdictBasis::Observed => "observed",
        VerdictBasis::Evaluated => "evaluated",
        VerdictBasis::Carried => "carried",
        VerdictBasis::NotEvaluated => "not_evaluated",
    }
}

fn parse_basis(raw: &str) -> VerdictBasis {
    match raw {
        "observed" => VerdictBasis::Observed,
        "evaluated" => VerdictBasis::Evaluated,
        "carried" => VerdictBasis::Carried,
        _ => VerdictBasis::NotEvaluated,
    }
}

pub const fn reason_str(reason: NotEvaluatedReason) -> &'static str {
    match reason {
        NotEvaluatedReason::Skipped => "skipped",
        NotEvaluatedReason::Neutral => "neutral",
        NotEvaluatedReason::Cancelled => "cancelled",
        NotEvaluatedReason::Absent => "absent",
        NotEvaluatedReason::TimedOut => "timed_out",
        NotEvaluatedReason::MemoryLimit => "memory_limit",
        NotEvaluatedReason::DiskLimit => "disk_limit",
        NotEvaluatedReason::ProcessLimit => "process_limit",
        NotEvaluatedReason::NetworkBlocked => "network_blocked",
        NotEvaluatedReason::SandboxUnavailable => "sandbox_unavailable",
        NotEvaluatedReason::CheckerModifiedByChange => "checker_modified_by_change",
        NotEvaluatedReason::UntrustedTool => "untrusted_tool",
        NotEvaluatedReason::InputsChanged => "inputs_changed",
        NotEvaluatedReason::UntrustedReporter => "untrusted_reporter",
        NotEvaluatedReason::UnknownConclusion => "unknown_conclusion",
    }
}

fn parse_reason(raw: &str) -> Option<NotEvaluatedReason> {
    Some(match raw {
        "skipped" => NotEvaluatedReason::Skipped,
        "neutral" => NotEvaluatedReason::Neutral,
        "cancelled" => NotEvaluatedReason::Cancelled,
        "absent" => NotEvaluatedReason::Absent,
        "timed_out" => NotEvaluatedReason::TimedOut,
        "memory_limit" => NotEvaluatedReason::MemoryLimit,
        "disk_limit" => NotEvaluatedReason::DiskLimit,
        "process_limit" => NotEvaluatedReason::ProcessLimit,
        "network_blocked" => NotEvaluatedReason::NetworkBlocked,
        "sandbox_unavailable" => NotEvaluatedReason::SandboxUnavailable,
        "checker_modified_by_change" => NotEvaluatedReason::CheckerModifiedByChange,
        "untrusted_tool" => NotEvaluatedReason::UntrustedTool,
        "inputs_changed" => NotEvaluatedReason::InputsChanged,
        "untrusted_reporter" => NotEvaluatedReason::UntrustedReporter,
        "unknown_conclusion" => NotEvaluatedReason::UnknownConclusion,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_connect::model::TransportError;

    struct FakeTransport {
        responses: std::collections::VecDeque<String>,
    }

    impl GraphQlTransport for FakeTransport {
        fn execute(&mut self, _query: &str) -> Result<String, TransportError> {
            self.responses
                .pop_front()
                .ok_or_else(|| TransportError::Failed("no fake response".to_owned()))
        }
    }

    #[test]
    fn carried_failure_keeps_trunk_broken_when_host_gate_is_green() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sup.db");
        let mut store = SqliteStore::open(&db).unwrap();

        let commit1 = TrunkObservationPayload {
            repo: "Ordinality-Labs/ordinality".to_owned(),
            branch: "main".to_owned(),
            commit: "1111111111111111111111111111111111111111".to_owned(),
            committed_at: None,
            observed_at_ms: 1_000,
            source: "github".to_owned(),
            host_gate: HostGateStatus::Red,
            required_checks: vec!["file-size-ratchet".to_owned()],
            host_checks: vec![HostCheckObservation {
                name: "file-size-ratchet".to_owned(),
                status: Some("COMPLETED".to_owned()),
                conclusion: Some("FAILURE".to_owned()),
                trusted_reporter: true,
            }],
            configured_checks: Vec::new(),
            evaluations: Vec::new(),
        };
        let snap1 = record_trunk_observation(&mut store, "github", "github.com", "acct", &commit1)
            .unwrap()
            .unwrap();
        assert_eq!(snap1.status.health, TrunkHealth::Broken);
        assert_eq!(snap1.status.host_gate, HostGateStatus::Red);

        let commit2 = TrunkObservationPayload {
            repo: "Ordinality-Labs/ordinality".to_owned(),
            branch: "main".to_owned(),
            commit: "2222222222222222222222222222222222222222".to_owned(),
            committed_at: None,
            observed_at_ms: 2_000,
            source: "github".to_owned(),
            host_gate: HostGateStatus::Green,
            required_checks: vec!["file-size-ratchet".to_owned()],
            host_checks: vec![
                HostCheckObservation {
                    name: "build".to_owned(),
                    status: Some("COMPLETED".to_owned()),
                    conclusion: Some("SUCCESS".to_owned()),
                    trusted_reporter: true,
                },
                HostCheckObservation {
                    name: "file-size-ratchet".to_owned(),
                    status: Some("COMPLETED".to_owned()),
                    conclusion: Some("SKIPPED".to_owned()),
                    trusted_reporter: true,
                },
            ],
            configured_checks: Vec::new(),
            evaluations: Vec::new(),
        };
        let snap2 = record_trunk_observation(&mut store, "github", "github.com", "acct", &commit2)
            .unwrap()
            .unwrap();
        assert_eq!(snap2.status.health, TrunkHealth::Broken);
        assert_eq!(snap2.status.host_gate, HostGateStatus::Green);
        let ratchet = snap2
            .checks
            .iter()
            .find(|c| c.name == "file-size-ratchet")
            .unwrap();
        assert_eq!(ratchet.decision.verdict, CheckVerdict::Fail);
        assert_eq!(ratchet.decision.basis, VerdictBasis::Carried);
    }

    #[test]
    fn github_monitor_polls_fetch_trunk_tip_and_persists_verdicts() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sup.db");
        let mut store = SqliteStore::open(&db).unwrap();

        let response = json!({
            "data": {
                "rateLimit": {
                    "cost": 1,
                    "remaining": 4999,
                    "limit": 5000,
                    "resetAt": "2027-01-01T12:00:00Z"
                },
                "repository": {
                    "ref": {
                        "target": {
                            "oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            "committedDate": "2027-01-01T11:00:00Z",
                            "statusCheckRollup": {
                                "contexts": {
                                    "pageInfo": { "hasNextPage": false, "endCursor": null },
                                    "nodes": [
                                        {
                                            "__typename": "CheckRun",
                                            "name": "ci/build",
                                            "status": "COMPLETED",
                                            "conclusion": "SUCCESS"
                                        },
                                        {
                                            "__typename": "CheckRun",
                                            "name": "file-size-ratchet",
                                            "status": "COMPLETED",
                                            "conclusion": "SKIPPED"
                                        }
                                    ]
                                }
                            }
                        }
                    }
                }
            }
        })
        .to_string();

        let transport = FakeTransport {
            responses: std::collections::VecDeque::from([response]),
        };
        let connector = GitHubConnector::new(transport, RateBudget::default_at(10_000));
        let config = TrunkMonitorConfig {
            local_repo: None,
            mirror_data_dir: dir.path().join("mirrors"),
            repo_id: "ordinality".to_owned(),
            branch: "main".to_owned(),
            poll_interval: Duration::from_secs(30),
            sandbox: None,
            github: Some(GitHubTrunkSource {
                owner: "Ordinality-Labs".to_owned(),
                repo: "ordinality".to_owned(),
                host: "github.com".to_owned(),
                gh_config_dir: dir.path().join("gh"),
            }),
        };
        let mut monitor = TrunkMonitor::with_connector(config, connector);
        let snap = monitor.poll_once(&mut store, 10_000).unwrap().unwrap();
        assert_eq!(snap.status.host_gate, HostGateStatus::Green);
        // Skipped check is NotEvaluated -> trunk health is Unknown (never Working).
        assert_eq!(snap.status.health, TrunkHealth::Unknown);
        let ratchet = snap
            .checks
            .iter()
            .find(|c| c.name == "file-size-ratchet")
            .unwrap();
        assert_eq!(ratchet.decision.verdict, CheckVerdict::NotEvaluated);
        assert_eq!(ratchet.decision.reason, Some(NotEvaluatedReason::Skipped));

        // Verify read-only reader sees the exact same persisted verdicts while writer is open.
        let ro = SqliteStore::open_readonly(&db).unwrap();
        let read_snap = read_latest_trunk_snapshot(&ro).unwrap().unwrap();
        assert_eq!(read_snap, snap);
    }
}
