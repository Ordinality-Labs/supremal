//! Authenticated publishing of revision-bound runner results.

use std::fmt;

use forge_core::action::{ActionClass, ActionKind, ActionPreview, ActionTarget};
use forge_core::runner_report::{Conclusion, RunnerReport};
use forge_store::{
    RateBudgetRecord, SqliteStore, StoreError, runner_report::StartDelivery, sha256_hex,
};
use serde_json::{Value, json};

use crate::account::ForgeProvider;
use crate::auth::SecretString;
use crate::azure_devops::{
    AzureCredential, AzureDevOpsConnector, AzureHttpResponse, AzureHttpTransport, Locator,
};
use crate::contract::{
    ActionResult, CapabilityDenial, CapabilityEntry, CapabilityKind, CapabilityReport,
    CapabilitySupport, ChangedPage, Connector, ConnectorAction, ConnectorError, ConnectorIdentity,
    ConnectorRecord, ConnectorRegistry, ConnectorScope, ListChangedRequest, RecordRef, denied_read,
    unsupported_action,
};
use crate::https::{self, CurlAuth, HardenedHttpRequest};
use crate::model::{FetchOutcome, RateBudget, RateBudgetKey, RateBudgetState, RequestPriority};
use crate::{ForgejoHttpResponse, TransportError};

pub const DEFAULT_REPORT_ACCOUNT: &str = "runner-reporter";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    host: ForgeProvider,
    origin: String,
    repository: String,
    source_ref: Option<String>,
    account: String,
}

/// Credentials supplied for publishing a runner result.
///
/// For GitHub, this must be a short-lived JWT supplied by the operator's GitHub
/// App signer, never a personal access token.
pub enum Authorization<'a> {
    GitHubApp { installation_id: u64, jwt: &'a str },
    GitLabToken(&'a str),
    ForgejoToken(&'a str),
    AzureDevOps(AzureCredential),
}

pub trait Transport {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        authorization: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError>;
}

pub struct CurlTransport;

impl Transport for CurlTransport {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        authorization: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        let response = https::request(HardenedHttpRequest {
            method,
            url,
            auth: CurlAuth::AuthorizationHeader(authorization),
            extra_headers: &[],
            body,
        })?;
        Ok(ForgejoHttpResponse {
            status: response.status,
            total_count: response
                .header("x-total-count")
                .and_then(|value| value.parse().ok()),
            body: response.body,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Delivered,
    AlreadyDelivered,
    Superseded,
}

#[derive(Debug)]
pub enum ReportError {
    InvalidPayload(&'static str),
    CapabilityDenied(CapabilityDenial),
    RateLimited(String),
    Connector(ConnectorError),
    Store(StoreError),
    Delivery(TransportError),
    DeliveryAndStore(TransportError, StoreError),
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPayload(error) => f.write_str(error),
            Self::CapabilityDenied(denial) => {
                if denial.missing_permissions.is_empty() {
                    write!(f, "{}", denial.reason)
                } else {
                    write!(
                        f,
                        "{} (missing permissions: {})",
                        denial.reason,
                        denial.missing_permissions.join(", ")
                    )
                }
            }
            Self::RateLimited(message) => f.write_str(message),
            Self::Connector(error) => write!(f, "{error}"),
            Self::Store(error) => write!(f, "{error}"),
            Self::Delivery(error) => write!(f, "{error}"),
            Self::DeliveryAndStore(delivery, store) => {
                write!(f, "{delivery}; could not record failed delivery: {store}")
            }
        }
    }
}

impl std::error::Error for ReportError {}

impl Destination {
    pub fn new(
        host: ForgeProvider,
        origin: &str,
        repository: &str,
    ) -> Result<Self, TransportError> {
        let origin = origin.trim_end_matches('/');
        if host == ForgeProvider::AzureDevOps {
            if !origin.starts_with("https://") {
                return Err(failed("invalid HTTPS reporting origin"));
            }
            let scope = ConnectorScope {
                host: origin.to_owned(),
                account: None,
                repository: Some(repository.to_owned()),
            };
            if Locator::parse(&scope)
                .and_then(|locator| locator.repo_url())
                .is_none()
            {
                return Err(failed("invalid Azure DevOps reporting destination"));
            }
            return Ok(Self {
                host,
                origin: origin.to_ascii_lowercase(),
                repository: repository.to_owned(),
                source_ref: None,
                account: DEFAULT_REPORT_ACCOUNT.to_owned(),
            });
        }

        let authority = origin.strip_prefix("https://").unwrap_or_default();
        if authority.is_empty()
            || !authority
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
            || !authority.as_bytes()[0].is_ascii_alphanumeric()
            || (host == ForgeProvider::GitHub
                && !origin.eq_ignore_ascii_case("https://api.github.com"))
        {
            return Err(failed("invalid HTTPS reporting origin"));
        }
        let path = repository.split('/');
        let segments = path.clone().count();
        if (host != ForgeProvider::GitLab && segments != 2)
            || !path.clone().all(|part| {
                !matches!(part, "" | "." | "..")
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
            || (host == ForgeProvider::GitLab
                && segments == 1
                && !repository.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(failed("invalid reporting repository"));
        }
        Ok(Self {
            host,
            origin: origin.to_ascii_lowercase(),
            repository: if host == ForgeProvider::GitHub {
                repository.to_ascii_lowercase()
            } else {
                repository.into()
            },
            source_ref: None,
            account: DEFAULT_REPORT_ACCOUNT.to_owned(),
        })
    }

    pub fn with_source_ref(mut self, source_ref: &str) -> Result<Self, TransportError> {
        if self.host != ForgeProvider::GitLab
            || source_ref.is_empty()
            || source_ref
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(failed("invalid GitLab reporting source ref"));
        }
        self.source_ref = Some(source_ref.into());
        Ok(self)
    }

    pub fn with_account(mut self, account: &str) -> Result<Self, TransportError> {
        let trimmed = account.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(failed("invalid reporting account"));
        }
        self.account = trimmed.to_owned();
        Ok(self)
    }

    pub fn host(&self) -> ForgeProvider {
        self.host
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn repository(&self) -> &str {
        &self.repository
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    pub fn instance(&self) -> &str {
        let without_scheme = self.origin.strip_prefix("https://").unwrap_or(&self.origin);
        without_scheme.split('/').next().unwrap_or(without_scheme)
    }

    pub fn connector_id(&self) -> &'static str {
        match self.host {
            ForgeProvider::GitHub => "github",
            ForgeProvider::GitLab => "gitlab",
            ForgeProvider::Forgejo => "forgejo",
            ForgeProvider::AzureDevOps => "azure-devops",
        }
    }

    pub fn scope(&self) -> ConnectorScope {
        ConnectorScope {
            host: self.origin.clone(),
            account: Some(self.account.clone()),
            repository: Some(self.repository.clone()),
        }
    }

    pub fn rate_budget_key(&self) -> RateBudgetKey {
        RateBudgetKey::new(self.host.as_str(), self.instance(), self.account())
    }

    pub fn stream_id(&self, report: &RunnerReport<'_>) -> String {
        let tested = report.result().tested;
        fingerprint(&[
            self.host.as_str(),
            &self.origin,
            &self.repository,
            tested.commit,
            tested.tree,
            report.name(),
        ])
    }
}

/// Build the provider-neutral [`ConnectorAction`] for publishing a runner report.
pub fn build_report_action(
    destination: &Destination,
    report: &RunnerReport<'_>,
) -> ConnectorAction {
    let result = report.result();
    let stream = destination.stream_id(report);
    let description = format!(
        "tree={} trust={} attempt={}",
        result.tested.tree,
        report.trust_label(),
        result.attempt
    );
    let effect = json!({
        "stream_id": stream,
        "conclusion": result.conclusion.as_str(),
        "description": description,
        "target_url": result.log_url,
        "source_ref": destination.source_ref,
    })
    .to_string();
    ActionPreview {
        account: destination.account.clone(),
        target: ActionTarget {
            repository: destination.repository.clone(),
            subject: report.name().to_owned(),
        },
        expected_revision: result.tested.commit.to_owned(),
        effect,
        cost: "1".to_owned(),
        action_class: ActionClass::A1,
        action_kind: ActionKind::ReportRunnerResult,
        idempotency_key: format!("{stream}:{}", result.attempt),
    }
}

/// Register the appropriate runner-reporting [`Connector`] for `destination` in `registry`.
pub fn register_connector<T: Transport + 'static>(
    registry: &mut ConnectorRegistry,
    destination: &Destination,
    authorization: Authorization<'_>,
    transport: T,
) -> Result<(), ConnectorError> {
    match destination.host {
        ForgeProvider::GitHub => {
            let (installation_id, jwt) = match authorization {
                Authorization::GitHubApp {
                    installation_id,
                    jwt,
                } => (
                    Some(installation_id),
                    Some(SecretString::new(jwt.to_owned())),
                ),
                _ => (None, None),
            };
            registry.register(GitHubReportConnector {
                transport,
                installation_id,
                jwt,
            })
        }
        ForgeProvider::GitLab => {
            let token = match authorization {
                Authorization::GitLabToken(token) => Some(SecretString::new(token.to_owned())),
                _ => None,
            };
            registry.register(GitLabReportConnector { transport, token })
        }
        ForgeProvider::Forgejo => {
            let token = match authorization {
                Authorization::ForgejoToken(token) => Some(SecretString::new(token.to_owned())),
                _ => None,
            };
            registry.register(ForgejoReportConnector { transport, token })
        }
        ForgeProvider::AzureDevOps => match authorization {
            Authorization::AzureDevOps(credential) => {
                let valid = match &credential {
                    AzureCredential::Bearer(secret) | AzureCredential::Pat(secret) => {
                        https::valid_token(secret.expose_secret())
                    }
                };
                if valid {
                    let adapter = AzureReportTransport {
                        transport,
                        credential,
                    };
                    registry.register(AzureDevOpsConnector::new(adapter))
                } else {
                    registry.register(UnauthorizedReportConnector {
                        id: "azure-devops",
                        missing_permission: "vso.code_status",
                    })
                }
            }
            _ => registry.register(UnauthorizedReportConnector {
                id: "azure-devops",
                missing_permission: "vso.code_status",
            }),
        },
    }
}

/// Publish a revision-bound runner report through a [`ConnectorRegistry`] with
/// `CapabilityReport::preflight_action` and `RateBudget` enforcement.
pub fn publish_via_registry(
    store: &mut SqliteStore,
    registry: &mut ConnectorRegistry,
    destination: &Destination,
    report: &RunnerReport<'_>,
    now_ms: i64,
) -> Result<Outcome, ReportError> {
    let result = report.result();
    if destination.host == ForgeProvider::GitLab && result.log_url.len() > 255 {
        return Err(ReportError::InvalidPayload(
            "GitLab runner log URL exceeds the 255-character target_url limit",
        ));
    }
    let stream = destination.stream_id(report);
    let payload = fingerprint(&[
        &stream,
        &result.attempt.to_string(),
        result.conclusion.as_str(),
        result.log_url,
    ]);
    match store
        .start_runner_delivery(&stream, result.attempt, &payload)
        .map_err(ReportError::Store)?
    {
        StartDelivery::AlreadyDelivered => return Ok(Outcome::AlreadyDelivered),
        StartDelivery::Superseded => return Ok(Outcome::Superseded),
        StartDelivery::Send => {}
    }

    let budget_key = destination.rate_budget_key();
    let mut budget = load_rate_budget(store, &budget_key, now_ms).map_err(ReportError::Store)?;
    if !budget.can_spend_for(1, RequestPriority::Foreground, now_ms) {
        let message = format!(
            "rate budget exhausted for {} ({}); deferring runner report",
            destination.host.as_str(),
            destination.instance()
        );
        let _ = store.finish_runner_delivery(&stream, result.attempt, Some(&message));
        return Err(ReportError::RateLimited(message));
    }

    let scope = destination.scope();
    let action = build_report_action(destination, report);
    let dispatch = registry.act(destination.connector_id(), &scope, &action);

    match dispatch {
        Ok(ActionResult::Confirmed { .. }) => {
            budget.record_local_spend(1, now_ms);
            save_rate_budget(store, &budget_key, &budget, now_ms).map_err(ReportError::Store)?;
            store
                .finish_runner_delivery(&stream, result.attempt, None)
                .map_err(ReportError::Store)?;
            Ok(Outcome::Delivered)
        }
        Ok(ActionResult::Denied(denial)) => {
            let err = ReportError::CapabilityDenied(denial);
            let message = err.to_string();
            store
                .finish_runner_delivery(&stream, result.attempt, Some(&message))
                .map_err(ReportError::Store)?;
            Err(err)
        }
        Ok(ActionResult::Unconfirmed { reason }) => {
            budget.record_local_spend(1, now_ms);
            let _ = save_rate_budget(store, &budget_key, &budget, now_ms);
            let delivery_err = failed(&reason);
            let recorded = store.finish_runner_delivery(
                &stream,
                result.attempt,
                Some(&delivery_err.to_string()),
            );
            match recorded {
                Ok(()) => Err(ReportError::Delivery(delivery_err)),
                Err(store_err) => Err(ReportError::DeliveryAndStore(delivery_err, store_err)),
            }
        }
        Err(connector_err) => {
            let message = connector_err.to_string();
            store
                .finish_runner_delivery(&stream, result.attempt, Some(&message))
                .map_err(ReportError::Store)?;
            Err(ReportError::Connector(connector_err))
        }
    }
}

/// Publish a revision-bound runner report using the given transport, routing through
/// [`ConnectorRegistry`], [`CapabilityReport::preflight_action`], and [`RateBudget`].
pub fn publish<T: Transport + 'static>(
    store: &mut SqliteStore,
    transport: T,
    destination: &Destination,
    authorization: Authorization<'_>,
    report: &RunnerReport<'_>,
    now_ms: i64,
) -> Result<Outcome, ReportError> {
    let mut registry = ConnectorRegistry::default();
    register_connector(&mut registry, destination, authorization, transport)
        .map_err(ReportError::Connector)?;
    publish_via_registry(store, &mut registry, destination, report, now_ms)
}

fn load_rate_budget(
    store: &SqliteStore,
    key: &RateBudgetKey,
    now_ms: i64,
) -> Result<RateBudget, StoreError> {
    let mut budget = match store.load_rate_budget(&key.provider, &key.instance, &key.account)? {
        Some(record) => RateBudget::from_state(RateBudgetState {
            hourly_limit: record.hourly_limit,
            window_start_ms: record.window_start_ms,
            spent: record.spent,
            last_remaining: record.last_remaining,
            remote_limit: record.remote_limit,
            reset_at_ms: record.reset_at_ms,
            reset_at_raw: record.reset_at_raw,
        }),
        None => RateBudget::default_at(now_ms),
    };
    // Ensure expired windows roll over before checking spend.
    let _ = budget.can_spend_for(0, RequestPriority::Foreground, now_ms);
    Ok(budget)
}

fn save_rate_budget(
    store: &mut SqliteStore,
    key: &RateBudgetKey,
    budget: &RateBudget,
    now_ms: i64,
) -> Result<(), StoreError> {
    let state = budget.to_state();
    store.upsert_rate_budget(&RateBudgetRecord {
        provider: key.provider.clone(),
        instance: key.instance.clone(),
        account: key.account.clone(),
        hourly_limit: state.hourly_limit,
        window_start_ms: state.window_start_ms,
        spent: state.spent,
        last_remaining: state.last_remaining,
        remote_limit: state.remote_limit,
        reset_at_ms: state.reset_at_ms,
        reset_at_raw: state.reset_at_raw,
        updated_at_ms: now_ms,
    })
}

struct ParsedReportEffect {
    stream_id: String,
    conclusion: Conclusion,
    description: String,
    target_url: String,
    source_ref: Option<String>,
}

fn parse_effect(action: &ConnectorAction) -> Result<ParsedReportEffect, TransportError> {
    let value: Value = serde_json::from_str(&action.effect)
        .map_err(|_| failed("invalid runner report action payload"))?;
    let stream_id = value["stream_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| failed("missing runner report stream_id"))?
        .to_owned();
    let conclusion = match value["conclusion"].as_str() {
        Some("success") => Conclusion::Success,
        Some("failure") => Conclusion::Failure,
        Some("cancelled") => Conclusion::Cancelled,
        _ => return Err(failed("unknown runner report conclusion")),
    };
    let description = value["description"]
        .as_str()
        .ok_or_else(|| failed("missing runner report description"))?
        .to_owned();
    let target_url = value["target_url"]
        .as_str()
        .ok_or_else(|| failed("missing runner report target_url"))?
        .to_owned();
    let source_ref = value["source_ref"].as_str().map(str::to_owned);
    Ok(ParsedReportEffect {
        stream_id,
        conclusion,
        description,
        target_url,
        source_ref,
    })
}

struct UnauthorizedReportConnector {
    id: &'static str,
    missing_permission: &'static str,
}

impl Connector for UnauthorizedReportConnector {
    fn id(&self) -> &str {
        self.id
    }

    fn identify(
        &mut self,
        _scope: &ConnectorScope,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorIdentity> {
        denied_read(
            "runner reporting connector does not support identify",
            now_ms,
        )
    }

    fn list_changed(
        &mut self,
        _scope: &ConnectorScope,
        _request: &ListChangedRequest,
        now_ms: i64,
    ) -> FetchOutcome<ChangedPage> {
        denied_read(
            "runner reporting connector does not support list_changed",
            now_ms,
        )
    }

    fn read_one(
        &mut self,
        _scope: &ConnectorScope,
        _target: &RecordRef,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorRecord> {
        denied_read(
            "runner reporting connector does not support read_one",
            now_ms,
        )
    }

    fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport {
        CapabilityReport {
            scope: scope.clone(),
            entries: vec![CapabilityEntry {
                capability: CapabilityKind::Act(ActionKind::ReportRunnerResult),
                support: CapabilitySupport::Unsupported,
                reason: "missing or invalid credentials for runner result host".to_owned(),
                missing_permissions: vec![self.missing_permission.to_owned()],
            }],
        }
    }

    fn act(&mut self, scope: &ConnectorScope, action: &ConnectorAction) -> ActionResult {
        unsupported_action(&self.capabilities(scope), action)
    }
}

struct GitHubReportConnector<T> {
    transport: T,
    installation_id: Option<u64>,
    jwt: Option<SecretString>,
}

impl<T: Transport> Connector for GitHubReportConnector<T> {
    fn id(&self) -> &str {
        "github"
    }

    fn identify(
        &mut self,
        _scope: &ConnectorScope,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorIdentity> {
        denied_read(
            "runner reporting connector does not support identify",
            now_ms,
        )
    }

    fn list_changed(
        &mut self,
        _scope: &ConnectorScope,
        _request: &ListChangedRequest,
        now_ms: i64,
    ) -> FetchOutcome<ChangedPage> {
        denied_read(
            "runner reporting connector does not support list_changed",
            now_ms,
        )
    }

    fn read_one(
        &mut self,
        _scope: &ConnectorScope,
        _target: &RecordRef,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorRecord> {
        denied_read(
            "runner reporting connector does not support read_one",
            now_ms,
        )
    }

    fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport {
        let has_valid_creds = self.installation_id.is_some_and(|id| id > 0)
            && self
                .jwt
                .as_ref()
                .is_some_and(|jwt| valid_token(jwt.expose_secret()));
        let entry = if has_valid_creds {
            CapabilityEntry {
                capability: CapabilityKind::Act(ActionKind::ReportRunnerResult),
                support: CapabilitySupport::Native,
                reason: "GitHub App Check Runs API".to_owned(),
                missing_permissions: vec![],
            }
        } else {
            CapabilityEntry {
                capability: CapabilityKind::Act(ActionKind::ReportRunnerResult),
                support: CapabilitySupport::Unsupported,
                reason: "missing or invalid credentials for runner result host".to_owned(),
                missing_permissions: vec!["checks:write".to_owned()],
            }
        };
        CapabilityReport {
            scope: scope.clone(),
            entries: vec![entry],
        }
    }

    fn act(&mut self, scope: &ConnectorScope, action: &ConnectorAction) -> ActionResult {
        if action.action_kind != ActionKind::ReportRunnerResult {
            return unsupported_action(&self.capabilities(scope), action);
        }
        if let Err(denial) = self.capabilities(scope).preflight_action(action) {
            return ActionResult::Denied(denial);
        }
        let Some(installation_id) = self.installation_id else {
            return unsupported_action(&self.capabilities(scope), action);
        };
        let Some(jwt) = self.jwt.as_ref().map(SecretString::expose_secret) else {
            return unsupported_action(&self.capabilities(scope), action);
        };
        match send_github(&mut self.transport, scope, action, installation_id, jwt) {
            Ok(confirmation) => ActionResult::Confirmed {
                provider_confirmation: confirmation,
            },
            Err(error) => ActionResult::Unconfirmed {
                reason: error.to_string(),
            },
        }
    }
}

struct GitLabReportConnector<T> {
    transport: T,
    token: Option<SecretString>,
}

impl<T: Transport> Connector for GitLabReportConnector<T> {
    fn id(&self) -> &str {
        "gitlab"
    }

    fn identify(
        &mut self,
        _scope: &ConnectorScope,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorIdentity> {
        denied_read(
            "runner reporting connector does not support identify",
            now_ms,
        )
    }

    fn list_changed(
        &mut self,
        _scope: &ConnectorScope,
        _request: &ListChangedRequest,
        now_ms: i64,
    ) -> FetchOutcome<ChangedPage> {
        denied_read(
            "runner reporting connector does not support list_changed",
            now_ms,
        )
    }

    fn read_one(
        &mut self,
        _scope: &ConnectorScope,
        _target: &RecordRef,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorRecord> {
        denied_read(
            "runner reporting connector does not support read_one",
            now_ms,
        )
    }

    fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport {
        let has_valid_creds = self
            .token
            .as_ref()
            .is_some_and(|token| valid_token(token.expose_secret()));
        let entry = if has_valid_creds {
            CapabilityEntry {
                capability: CapabilityKind::Act(ActionKind::ReportRunnerResult),
                support: CapabilitySupport::Native,
                reason: "GitLab Commit Statuses API".to_owned(),
                missing_permissions: vec![],
            }
        } else {
            CapabilityEntry {
                capability: CapabilityKind::Act(ActionKind::ReportRunnerResult),
                support: CapabilitySupport::Unsupported,
                reason: "missing or invalid credentials for runner result host".to_owned(),
                missing_permissions: vec!["api:commit_status".to_owned()],
            }
        };
        CapabilityReport {
            scope: scope.clone(),
            entries: vec![entry],
        }
    }

    fn act(&mut self, scope: &ConnectorScope, action: &ConnectorAction) -> ActionResult {
        if action.action_kind != ActionKind::ReportRunnerResult {
            return unsupported_action(&self.capabilities(scope), action);
        }
        if let Err(denial) = self.capabilities(scope).preflight_action(action) {
            return ActionResult::Denied(denial);
        }
        let Some(token) = self.token.as_ref().map(SecretString::expose_secret) else {
            return unsupported_action(&self.capabilities(scope), action);
        };
        match send_gitlab(&mut self.transport, scope, action, token) {
            Ok(confirmation) => ActionResult::Confirmed {
                provider_confirmation: confirmation,
            },
            Err(error) => ActionResult::Unconfirmed {
                reason: error.to_string(),
            },
        }
    }
}

struct ForgejoReportConnector<T> {
    transport: T,
    token: Option<SecretString>,
}

impl<T: Transport> Connector for ForgejoReportConnector<T> {
    fn id(&self) -> &str {
        "forgejo"
    }

    fn identify(
        &mut self,
        _scope: &ConnectorScope,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorIdentity> {
        denied_read(
            "runner reporting connector does not support identify",
            now_ms,
        )
    }

    fn list_changed(
        &mut self,
        _scope: &ConnectorScope,
        _request: &ListChangedRequest,
        now_ms: i64,
    ) -> FetchOutcome<ChangedPage> {
        denied_read(
            "runner reporting connector does not support list_changed",
            now_ms,
        )
    }

    fn read_one(
        &mut self,
        _scope: &ConnectorScope,
        _target: &RecordRef,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorRecord> {
        denied_read(
            "runner reporting connector does not support read_one",
            now_ms,
        )
    }

    fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport {
        let has_valid_creds = self
            .token
            .as_ref()
            .is_some_and(|token| valid_token(token.expose_secret()));
        let entry = if has_valid_creds {
            CapabilityEntry {
                capability: CapabilityKind::Act(ActionKind::ReportRunnerResult),
                support: CapabilitySupport::Native,
                reason: "Forgejo/Gitea Commit Statuses API".to_owned(),
                missing_permissions: vec![],
            }
        } else {
            CapabilityEntry {
                capability: CapabilityKind::Act(ActionKind::ReportRunnerResult),
                support: CapabilitySupport::Unsupported,
                reason: "missing or invalid credentials for runner result host".to_owned(),
                missing_permissions: vec!["write:repository".to_owned()],
            }
        };
        CapabilityReport {
            scope: scope.clone(),
            entries: vec![entry],
        }
    }

    fn act(&mut self, scope: &ConnectorScope, action: &ConnectorAction) -> ActionResult {
        if action.action_kind != ActionKind::ReportRunnerResult {
            return unsupported_action(&self.capabilities(scope), action);
        }
        if let Err(denial) = self.capabilities(scope).preflight_action(action) {
            return ActionResult::Denied(denial);
        }
        let Some(token) = self.token.as_ref().map(SecretString::expose_secret) else {
            return unsupported_action(&self.capabilities(scope), action);
        };
        match send_forgejo(&mut self.transport, scope, action, token) {
            Ok(confirmation) => ActionResult::Confirmed {
                provider_confirmation: confirmation,
            },
            Err(error) => ActionResult::Unconfirmed {
                reason: error.to_string(),
            },
        }
    }
}

struct AzureReportTransport<T> {
    transport: T,
    credential: AzureCredential,
}

impl<T: Transport> AzureReportTransport<T> {
    fn auth_header(&self) -> Result<String, TransportError> {
        match &self.credential {
            AzureCredential::Bearer(token) => {
                if !https::valid_token(token.expose_secret()) {
                    return Err(failed("invalid Azure DevOps token"));
                }
                Ok(format!("Bearer {}", token.expose_secret()))
            }
            AzureCredential::Pat(pat) => {
                if !https::valid_token(pat.expose_secret()) {
                    return Err(failed("invalid Azure DevOps token"));
                }
                Ok(format!(
                    "Basic {}",
                    base64_encode(format!(":{}", pat.expose_secret()).as_bytes())
                ))
            }
        }
    }
}

impl<T: Transport> AzureHttpTransport for AzureReportTransport<T> {
    fn get(&mut self, url: &str) -> Result<AzureHttpResponse, TransportError> {
        let auth = self.auth_header()?;
        let response = self.transport.request("GET", url, &auth, None)?;
        Ok(AzureHttpResponse {
            status: response.status,
            body: response.body,
            continuation: None,
            retry_after_seconds: None,
        })
    }

    fn post(&mut self, url: &str, body: &Value) -> Result<AzureHttpResponse, TransportError> {
        let auth = self.auth_header()?;
        let response = self.transport.request("POST", url, &auth, Some(body))?;
        Ok(AzureHttpResponse {
            status: response.status,
            body: response.body,
            continuation: None,
            retry_after_seconds: None,
        })
    }
}

fn send_github(
    transport: &mut impl Transport,
    scope: &ConnectorScope,
    action: &ConnectorAction,
    installation_id: u64,
    jwt: &str,
) -> Result<String, TransportError> {
    let effect = parse_effect(action)?;
    let origin = scope.host.as_str();
    let repository = action.target.repository.as_str();
    let check_name = action.target.subject.as_str();
    let commit = action.expected_revision.as_str();

    let bearer = format!("Bearer {jwt}");
    let app = request(transport, "GET", &format!("{origin}/app"), &bearer, None)?;
    let app_id = app["id"]
        .as_u64()
        .filter(|id| *id != 0)
        .ok_or_else(|| failed("GitHub App identity has no ID"))?;
    let repo = repository
        .split_once('/')
        .ok_or_else(|| failed("invalid reporting repository"))?
        .1;
    let minted = request(
        transport,
        "POST",
        &format!("{origin}/app/installations/{installation_id}/access_tokens"),
        &bearer,
        Some(&json!({"repositories": [repo], "permissions": {"checks": "write"}})),
    )?;
    let token = minted["token"]
        .as_str()
        .filter(|value| valid_token(value))
        .ok_or_else(|| failed("GitHub App did not return an installation token"))?;
    let auth = format!("Bearer {token}");
    let base = format!("{origin}/repos/{repository}");
    for page in 1.. {
        let response = request(
            transport,
            "GET",
            &format!(
                "{base}/commits/{commit}/check-runs?filter=all&check_name={}&per_page=100&page={page}",
                check_name.replace('/', "%2F")
            ),
            &auth,
            None,
        )?;
        let runs = array(&response["check_runs"])?;
        if let Some(run) = runs.iter().find(|run| {
            run["external_id"].as_str() == Some(effect.stream_id.as_str())
                && run["app"]["id"].as_u64() == Some(app_id)
        }) {
            let id = run["id"]
                .as_u64()
                .filter(|id| *id != 0)
                .ok_or_else(|| failed("matched GitHub check run has no ID"))?;
            let fields = json!({
                "name": check_name,
                "status": "completed",
                "conclusion": effect.conclusion.as_str(),
                "details_url": effect.target_url,
                "output": {"title": "Supremal runner result", "summary": effect.description},
            });
            if run["status"] == fields["status"]
                && run["conclusion"] == fields["conclusion"]
                && run["details_url"] == fields["details_url"]
                && run["output"]["summary"] == fields["output"]["summary"]
            {
                return Ok(format!("github:check-run:{id}"));
            }
            request(
                transport,
                "PATCH",
                &format!("{base}/check-runs/{id}"),
                &auth,
                Some(&fields),
            )?;
            return Ok(format!("github:check-run:{id}"));
        }
        if runs.len() < 100 {
            break;
        }
    }
    let fields = json!({
        "name": check_name,
        "head_sha": commit,
        "external_id": effect.stream_id,
        "status": "completed",
        "conclusion": effect.conclusion.as_str(),
        "details_url": effect.target_url,
        "output": {"title": "Supremal runner result", "summary": effect.description},
    });
    let created = request(
        transport,
        "POST",
        &format!("{base}/check-runs"),
        &auth,
        Some(&fields),
    )?;
    let id = created["id"]
        .as_u64()
        .map(|id| id.to_string())
        .unwrap_or_else(|| "created".to_owned());
    Ok(format!("github:check-run:{id}"))
}

fn send_gitlab(
    transport: &mut impl Transport,
    scope: &ConnectorScope,
    action: &ConnectorAction,
    token: &str,
) -> Result<String, TransportError> {
    let effect = parse_effect(action)?;
    let origin = scope.host.as_str();
    let repository = action.target.repository.as_str();
    let check_name = action.target.subject.as_str();
    let sha = action.expected_revision.as_str();

    let auth = format!("Bearer {token}");
    let repo = repository.replace('/', "%2F");
    let base = format!("{origin}/api/v4/projects/{repo}");
    let mut wanted = json!({
        "name": check_name,
        "state": match effect.conclusion {
            Conclusion::Success => "success",
            Conclusion::Failure => "failed",
            Conclusion::Cancelled => "canceled",
        },
        "description": effect.description,
        "target_url": effect.target_url,
    });
    let mut list = format!(
        "{base}/repository/commits/{sha}/statuses?name={}&order_by=id&sort=desc",
        check_name.replace('/', "%2F")
    );
    if let Some(source_ref) = &effect.source_ref {
        wanted["ref"] = json!(source_ref);
        list.push_str("&ref=");
        list.push_str(&crate::gitlab::segment(source_ref));
    }
    let statuses = request(transport, "GET", &list, &auth, None)?;
    if let Some(status) = array(&statuses)?.iter().find(|status| {
        status["name"] == wanted["name"]
            && (effect.source_ref.is_none() || status["ref"] == wanted["ref"])
    }) && status["status"] == wanted["state"]
        && same_details(status, &wanted)
    {
        return Ok(format!("gitlab:status:{sha}"));
    }
    request(
        transport,
        "POST",
        &format!("{base}/statuses/{sha}"),
        &auth,
        Some(&wanted),
    )?;
    Ok(format!("gitlab:status:{sha}"))
}

fn send_forgejo(
    transport: &mut impl Transport,
    scope: &ConnectorScope,
    action: &ConnectorAction,
    token: &str,
) -> Result<String, TransportError> {
    let effect = parse_effect(action)?;
    let origin = scope.host.as_str();
    let repository = action.target.repository.as_str();
    let check_name = action.target.subject.as_str();
    let sha = action.expected_revision.as_str();

    let auth = format!("token {token}");
    let base = format!("{origin}/api/v1/repos/{repository}");
    let wanted = json!({
        "context": check_name,
        "state": match effect.conclusion {
            Conclusion::Success => "success",
            Conclusion::Failure => "failure",
            Conclusion::Cancelled => "error",
        },
        "description": effect.description,
        "target_url": effect.target_url,
    });
    for page in 1.. {
        let statuses = request(
            transport,
            "GET",
            &format!("{base}/commits/{sha}/statuses?sort=highestindex&limit=50&page={page}"),
            &auth,
            None,
        )?;
        let statuses = array(&statuses)?;
        if let Some(status) = statuses
            .iter()
            .find(|status| status["context"] == wanted["context"])
        {
            if status["status"] == wanted["state"] && same_details(status, &wanted) {
                return Ok(format!("forgejo:status:{sha}"));
            }
            break;
        }
        if statuses.len() < 50 {
            break;
        }
    }
    request(
        transport,
        "POST",
        &format!("{base}/statuses/{sha}"),
        &auth,
        Some(&wanted),
    )?;
    Ok(format!("forgejo:status:{sha}"))
}

fn same_details(status: &Value, wanted: &Value) -> bool {
    status["description"] == wanted["description"] && status["target_url"] == wanted["target_url"]
}

fn request(
    transport: &mut impl Transport,
    method: &str,
    url: &str,
    auth: &str,
    body: Option<&Value>,
) -> Result<Value, TransportError> {
    let response = transport.request(method, url, auth, body)?;
    if !(200..300).contains(&response.status) {
        return Err(failed(&format!(
            "{method} runner reporting API returned HTTP {}",
            response.status
        )));
    }
    serde_json::from_str(&response.body)
        .map_err(|_| failed("invalid runner reporting API response"))
}

fn array(value: &Value) -> Result<&[Value], TransportError> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| failed("runner reporting API response did not contain a list"))
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn fingerprint(fields: &[&str]) -> String {
    let mut bytes = Vec::new();
    for field in fields {
        bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
        bytes.extend_from_slice(field.as_bytes());
    }
    sha256_hex(&bytes)
}

fn failed(reason: &str) -> TransportError {
    TransportError::Failed(reason.into())
}
