//! Authenticated publishing of revision-bound runner results.

use std::cell::RefCell;
use std::fmt;

use forge_core::action::{ActionActors, ActionKind, ActionPreview, ActionState, ActionTarget};
use forge_core::packet::redact_secrets;
use forge_core::runner_report::{Conclusion, RunnerReport};
use forge_store::{
    ActionRecord, SqliteStore, StoreError, runner_report::StartDelivery, sha256_hex,
};
use serde_json::{Value, json};

use crate::action::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, ActionTransport, Dispatch,
};
use crate::{ForgejoHttpResponse, TransportError, forgejo::http};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host {
    GitHub,
    GitLab,
    Forgejo,
    AzureDevOps,
}

impl Host {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
            Self::Forgejo => "forgejo",
            Self::AzureDevOps => "azure-devops",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    host: Host,
    origin: String,
    repository: String,
    source_ref: Option<String>,
}

/// A short-lived JWT supplied by the operator's GitHub App signer, not a PAT.
#[derive(Clone, Copy)]
pub enum Authorization<'a> {
    GitHubApp { installation_id: u64, jwt: &'a str },
    GitLabToken(&'a str),
    ForgejoToken(&'a str),
    AzureDevOpsBearer(&'a str),
}

pub enum OwnedAuthorization {
    GitHubApp { installation_id: u64, jwt: String },
    GitLabToken(String),
    ForgejoToken(String),
    AzureDevOpsBearer(String),
}

impl OwnedAuthorization {
    pub fn as_ref(&self) -> Authorization<'_> {
        match self {
            Self::GitHubApp {
                installation_id,
                jwt,
            } => Authorization::GitHubApp {
                installation_id: *installation_id,
                jwt,
            },
            Self::GitLabToken(token) => Authorization::GitLabToken(token),
            Self::ForgejoToken(token) => Authorization::ForgejoToken(token),
            Self::AzureDevOpsBearer(token) => Authorization::AzureDevOpsBearer(token),
        }
    }
}

impl fmt::Debug for OwnedAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GitHubApp {
                installation_id, ..
            } => f
                .debug_struct("GitHubApp")
                .field("installation_id", installation_id)
                .field("jwt", &"[REDACTED]")
                .finish(),
            Self::GitLabToken(_) => f.write_str("GitLabToken([REDACTED])"),
            Self::ForgejoToken(_) => f.write_str("ForgejoToken([REDACTED])"),
            Self::AzureDevOpsBearer(_) => f.write_str("AzureDevOpsBearer([REDACTED])"),
        }
    }
}

pub trait Transport {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        authorization: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError>;

    fn request_dispatched(
        &mut self,
        method: &str,
        url: &str,
        authorization: &str,
        body: Option<&Value>,
        dispatch: &Dispatch<'_>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        dispatch.start(|| self.request(method, url, authorization, body))
    }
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
        http::request(method, url, body, Some(authorization))
    }

    fn request_dispatched(
        &mut self,
        method: &str,
        url: &str,
        authorization: &str,
        body: Option<&Value>,
        dispatch: &Dispatch<'_>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        http::request_dispatched(method, url, body, Some(authorization), dispatch)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Delivered,
    AlreadyDelivered,
    Superseded,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PipelineOutcome {
    Delivered,
    AlreadyDelivered,
    Superseded,
    Refused(String),
    SupersededAction(String),
    Unconfirmed(String),
}

#[derive(Debug)]
pub struct PipelinePublishResult {
    pub outcome: PipelineOutcome,
    pub preview: ActionPreview,
    pub action: Option<ActionRecord>,
}

#[derive(Debug)]
pub enum ReportError {
    InvalidPayload(&'static str),
    Store(StoreError),
    Delivery(TransportError),
    DeliveryAndStore(TransportError, StoreError),
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPayload(error) => f.write_str(error),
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
    pub fn new(host: Host, origin: &str, repository: &str) -> Result<Self, TransportError> {
        let origin_trimmed = origin.trim_end_matches('/');
        let normalized_origin = normalize_origin(host, origin_trimmed)?;
        let path = repository.split('/');
        let segments = path.clone().count();
        let valid_segments = path.clone().all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        });
        let valid_repo = valid_segments
            && match host {
                Host::GitHub | Host::Forgejo => segments == 2,
                Host::GitLab => {
                    segments >= 2
                        || (segments == 1 && repository.bytes().all(|b| b.is_ascii_digit()))
                }
                Host::AzureDevOps => segments == 3,
            };
        if !valid_repo {
            return Err(failed("invalid reporting repository"));
        }
        Ok(Self {
            host,
            origin: normalized_origin,
            repository: if host == Host::GitHub {
                repository.to_ascii_lowercase()
            } else {
                repository.into()
            },
            source_ref: None,
        })
    }

    pub fn host(&self) -> Host {
        self.host
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn repository(&self) -> &str {
        &self.repository
    }

    pub fn with_source_ref(mut self, source_ref: &str) -> Result<Self, TransportError> {
        if self.host != Host::GitLab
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

pub fn idempotency_key(destination: &Destination, report: &RunnerReport<'_>) -> String {
    format!(
        "runner-report:{}:{}",
        destination.stream_id(report),
        report.result().attempt
    )
}

pub fn payload_id(destination: &Destination, report: &RunnerReport<'_>) -> String {
    let result = report.result();
    let stream = destination.stream_id(report);
    fingerprint(&[
        &stream,
        &result.attempt.to_string(),
        result.conclusion.as_str(),
        result.log_url,
        result.base,
        result.workflow_digest,
        result.environment,
        result.reporter,
    ])
}

pub struct RunnerReportTransport<'a, T, A, R> {
    destination: &'a Destination,
    report: &'a RunnerReport<'a>,
    account: String,
    transport: RefCell<T>,
    load_auth: A,
    read_revision: R,
}

impl<'a, T, A, R> RunnerReportTransport<'a, T, A, R>
where
    T: Transport,
    A: Fn() -> Result<OwnedAuthorization, TransportError>,
    R: Fn() -> Result<String, TransportError>,
{
    pub fn new(
        destination: &'a Destination,
        report: &'a RunnerReport<'a>,
        account: impl Into<String>,
        transport: T,
        load_auth: A,
        read_revision: R,
    ) -> Self {
        Self {
            destination,
            report,
            account: account.into(),
            transport: RefCell::new(transport),
            load_auth,
            read_revision,
        }
    }

    pub fn preview(&self) -> ActionPreview {
        let result = self.report.result();
        ActionPreview {
            account: self.account.clone(),
            target: ActionTarget {
                repository: self.destination.repository.clone(),
                subject: format!("{}:{}", self.report.name(), result.tested.commit),
            },
            expected_revision: format!("{}:{}", result.tested.commit, result.tested.tree),
            effect: format!(
                "report {} {} (attempt {}) to {} ({}) [{}]",
                self.report.name(),
                result.conclusion.as_str(),
                result.attempt,
                self.destination.host.as_str(),
                self.destination.origin,
                self.report.summary(),
            ),
            cost: "no monetary cost".to_owned(),
            action_class: ActionKind::ReportRunnerResult.class(),
            action_kind: ActionKind::ReportRunnerResult,
            idempotency_key: idempotency_key(self.destination, self.report),
        }
    }

    fn validate_preview(&self, preview: &ActionPreview) -> Result<(), TransportError> {
        if preview.is_complete() && *preview == self.preview() {
            Ok(())
        } else {
            Err(failed("preview does not match the runner report"))
        }
    }
}

impl<T, A, R> ActionTransport for RunnerReportTransport<'_, T, A, R>
where
    T: Transport,
    A: Fn() -> Result<OwnedAuthorization, TransportError>,
    R: Fn() -> Result<String, TransportError>,
{
    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError> {
        let expected_subject = format!(
            "{}:{}",
            self.report.name(),
            self.report.result().tested.commit
        );
        if repository != self.destination.repository || target != expected_subject {
            return Err(failed("unexpected runner report target"));
        }
        (self.read_revision)()
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        self.validate_preview(preview)?;
        let auth = (self.load_auth)().map_err(redact_transport_error)?;
        let stream = self.destination.stream_id(self.report);
        let mut transport = self.transport.borrow_mut();
        is_applied(
            &mut *transport,
            self.destination,
            auth.as_ref(),
            self.report,
            &stream,
        )
        .map_err(redact_transport_error)
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        self.validate_preview(preview)?;
        let auth = (self.load_auth)().map_err(redact_transport_error)?;
        let stream = self.destination.stream_id(self.report);
        let mut transport = self.transport.borrow_mut();
        send_with_dispatch(
            &mut *transport,
            self.destination,
            auth.as_ref(),
            self.report,
            &stream,
            Some(&dispatch),
        )
        .map_err(redact_transport_error)?;
        Ok(format!(
            "runner result {} delivered to {}",
            self.report.name(),
            self.destination.host.as_str()
        ))
    }
}

pub fn publish_via_pipeline<T, A, R>(
    store: &mut SqliteStore,
    adapter: &RunnerReportTransport<'_, T, A, R>,
    actors: ActionActors,
    grant_id: Option<String>,
    now_ms: i64,
) -> Result<PipelinePublishResult, ActionError>
where
    T: Transport,
    A: Fn() -> Result<OwnedAuthorization, TransportError>,
    R: Fn() -> Result<String, TransportError>,
{
    let result = adapter.report.result();
    let preview = adapter.preview();
    if adapter.destination.host == Host::GitLab && result.log_url.len() > 255 {
        return Err(ActionError::Invalid(
            "GitLab runner log URL exceeds the 255-character target_url limit",
        ));
    }
    if store.is_automation_stopped()? {
        return Err(StoreError::AutomationStopped.into());
    }
    let stream = adapter.destination.stream_id(adapter.report);
    let payload = payload_id(adapter.destination, adapter.report);
    if let Some(latest) = store.latest_runner_delivery(&stream)? {
        if latest.attempt > result.attempt {
            return Ok(PipelinePublishResult {
                outcome: PipelineOutcome::Superseded,
                preview,
                action: None,
            });
        }
        if latest.attempt == result.attempt {
            if latest.payload_id != payload {
                return Err(StoreError::InvalidInput(
                    "runner attempt already has a different result".into(),
                )
                .into());
            }
            if latest.delivered {
                return Ok(PipelinePublishResult {
                    outcome: PipelineOutcome::AlreadyDelivered,
                    preview,
                    action: None,
                });
            }
        }
    }

    let request = ActionRequest {
        id: preview.idempotency_key.clone(),
        preview: preview.clone(),
        actors,
        grant_id,
        approval: None,
    };
    let action = ActionPipeline::new(store, adapter).execute(&request, |_| {
        Ok(ActionConditions {
            now_ms,
            permission_allowed: true,
            policy_allowed: true,
        })
    })?;
    let outcome = match ActionState::parse(&action.state) {
        Some(ActionState::Confirmed) => {
            if let StartDelivery::Send =
                store.start_runner_delivery(&stream, result.attempt, &payload)?
            {
                store.finish_runner_delivery(&stream, result.attempt, None)?;
            }
            PipelineOutcome::Delivered
        }
        Some(ActionState::Refused) => PipelineOutcome::Refused(redact_secrets(
            action.outcome.as_deref().unwrap_or("action refused"),
        )),
        Some(ActionState::Superseded) => PipelineOutcome::SupersededAction(redact_secrets(
            action.outcome.as_deref().unwrap_or("action superseded"),
        )),
        _ => {
            let reason = redact_secrets(
                action
                    .outcome
                    .as_deref()
                    .unwrap_or("runner report outcome unconfirmed"),
            );
            if !store.is_automation_stopped()?
                && let Ok(StartDelivery::Send) =
                    store.start_runner_delivery(&stream, result.attempt, &payload)
            {
                let _ = store.finish_runner_delivery(&stream, result.attempt, Some(&reason));
            }
            PipelineOutcome::Unconfirmed(reason)
        }
    };
    Ok(PipelinePublishResult {
        outcome,
        preview,
        action: Some(action),
    })
}

pub fn publish(
    store: &mut SqliteStore,
    transport: &mut impl Transport,
    destination: &Destination,
    authorization: Authorization<'_>,
    report: &RunnerReport<'_>,
) -> Result<Outcome, ReportError> {
    let result = report.result();
    if destination.host == Host::GitLab && result.log_url.len() > 255 {
        return Err(ReportError::InvalidPayload(
            "GitLab runner log URL exceeds the 255-character target_url limit",
        ));
    }
    let stream = destination.stream_id(report);
    let payload = payload_id(destination, report);
    match store
        .start_runner_delivery(&stream, result.attempt, &payload)
        .map_err(ReportError::Store)?
    {
        StartDelivery::AlreadyDelivered => return Ok(Outcome::AlreadyDelivered),
        StartDelivery::Superseded => return Ok(Outcome::Superseded),
        StartDelivery::Send => {}
    }
    let generation = store.automation_generation().map_err(ReportError::Store)?;
    let delivery = {
        let dispatch = Dispatch::new(store, generation);
        send_with_dispatch(
            transport,
            destination,
            authorization,
            report,
            &stream,
            Some(&dispatch),
        )
        .map_err(redact_transport_error)
    };
    let error_text = delivery.as_ref().err().map(ToString::to_string);
    let recorded = store.finish_runner_delivery(&stream, result.attempt, error_text.as_deref());
    match (delivery, recorded) {
        (Ok(()), Ok(())) => Ok(Outcome::Delivered),
        (Ok(()), Err(error)) => Err(ReportError::Store(error)),
        (Err(error), Ok(())) => Err(ReportError::Delivery(error)),
        (Err(delivery), Err(store)) => Err(ReportError::DeliveryAndStore(delivery, store)),
    }
}

fn normalize_origin(host: Host, origin: &str) -> Result<String, TransportError> {
    let Some(rest) = origin.strip_prefix("https://") else {
        return Err(failed("invalid HTTPS reporting origin"));
    };
    let (authority, ghes_api_v3) = if host == Host::GitHub {
        if let Some(authority) = rest.strip_suffix("/api/v3") {
            (authority, true)
        } else {
            (rest, false)
        }
    } else {
        (rest, false)
    };
    if authority.is_empty()
        || !authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
        || !authority.as_bytes()[0].is_ascii_alphanumeric()
    {
        return Err(failed("invalid HTTPS reporting origin"));
    }
    let authority_lower = authority.to_ascii_lowercase();
    if host == Host::GitHub {
        if authority_lower == "api.github.com" {
            if ghes_api_v3 {
                return Err(failed("invalid HTTPS reporting origin"));
            }
            return Ok("https://api.github.com".to_owned());
        }
        return Ok(format!("https://{authority_lower}/api/v3"));
    }
    Ok(format!("https://{authority_lower}"))
}

fn forgejo_description(summary: &str, conclusion: Conclusion) -> String {
    match conclusion {
        Conclusion::Cancelled => format!("{summary} conclusion=cancelled"),
        Conclusion::Success | Conclusion::Failure => summary.to_owned(),
    }
}

fn forgejo_state(conclusion: Conclusion) -> &'static str {
    match conclusion {
        Conclusion::Success => "success",
        Conclusion::Failure => "failure",
        Conclusion::Cancelled => "warning",
    }
}

fn azure_state(conclusion: Conclusion) -> &'static str {
    match conclusion {
        Conclusion::Success => "succeeded",
        Conclusion::Failure => "failed",
        Conclusion::Cancelled => "notApplicable",
    }
}

fn is_applied(
    transport: &mut impl Transport,
    dest: &Destination,
    auth: Authorization<'_>,
    report: &RunnerReport<'_>,
    stream: &str,
) -> Result<bool, TransportError> {
    let result = report.result();
    let summary = report.summary();
    match (dest.host, auth) {
        (
            Host::GitHub,
            Authorization::GitHubApp {
                installation_id,
                jwt,
            },
        ) if installation_id > 0 && valid_token(jwt) => {
            let (app_id, token) = mint_github_token(transport, dest, installation_id, jwt, None)?;
            let auth = format!("Bearer {token}");
            let base = format!("{}/repos/{}", dest.origin, dest.repository);
            let fields = json!({
                "name": report.name(), "status": "completed", "conclusion": result.conclusion.as_str(),
                "details_url": result.log_url, "output": {"title": "Supremal runner result", "summary": summary},
            });
            for page in 1.. {
                let response = request(
                    transport,
                    "GET",
                    &format!(
                        "{base}/commits/{}/check-runs?filter=all&check_name={}&per_page=100&page={page}",
                        result.tested.commit,
                        report.name().replace('/', "%2F")
                    ),
                    &auth,
                    None,
                    None,
                )?;
                let runs = array(&response["check_runs"])?;
                if let Some(run) = runs.iter().find(|run| {
                    run["external_id"].as_str() == Some(stream)
                        && run["app"]["id"].as_u64() == Some(app_id)
                }) {
                    return Ok(run["status"] == fields["status"]
                        && run["conclusion"] == fields["conclusion"]
                        && run["details_url"] == fields["details_url"]
                        && run["output"]["summary"] == fields["output"]["summary"]);
                }
                if runs.len() < 100 {
                    break;
                }
            }
            Ok(false)
        }
        (Host::GitLab, Authorization::GitLabToken(token)) if valid_token(token) => {
            let auth = format!("Bearer {token}");
            let sha = result.tested.commit;
            let repo = dest.repository.replace('/', "%2F");
            let base = format!("{}/api/v4/projects/{repo}", dest.origin);
            let mut wanted = json!({
                "name": report.name(),
                "state": match result.conclusion {
                    Conclusion::Success => "success",
                    Conclusion::Failure => "failed",
                    Conclusion::Cancelled => "canceled",
                },
                "description": summary,
                "target_url": result.log_url,
            });
            let mut list = format!(
                "{base}/repository/commits/{sha}/statuses?name={}&order_by=id&sort=desc",
                report.name().replace('/', "%2F")
            );
            if let Some(source_ref) = &dest.source_ref {
                wanted["ref"] = json!(source_ref);
                list.push_str("&ref=");
                list.push_str(&crate::gitlab::segment(source_ref));
            }
            let statuses = request(transport, "GET", &list, &auth, None, None)?;
            Ok(array(&statuses)?.iter().any(|status| {
                status["name"] == wanted["name"]
                    && (dest.source_ref.is_none() || status["ref"] == wanted["ref"])
                    && status["status"] == wanted["state"]
                    && same_details(status, &wanted)
            }))
        }
        (Host::Forgejo, Authorization::ForgejoToken(token)) if valid_token(token) => {
            let auth = format!("token {token}");
            let sha = result.tested.commit;
            let base = format!("{}/api/v1/repos/{}", dest.origin, dest.repository);
            let wanted = json!({
                "context": report.name(),
                "state": forgejo_state(result.conclusion),
                "description": forgejo_description(&summary, result.conclusion),
                "target_url": result.log_url,
            });
            for page in 1.. {
                let statuses = request(
                    transport,
                    "GET",
                    &format!(
                        "{base}/commits/{sha}/statuses?sort=highestindex&limit=50&page={page}"
                    ),
                    &auth,
                    None,
                    None,
                )?;
                let statuses = array(&statuses)?;
                if let Some(status) = statuses
                    .iter()
                    .find(|status| status["context"] == wanted["context"])
                {
                    return Ok(status["status"] == wanted["state"] && same_details(status, &wanted));
                }
                if statuses.len() < 50 {
                    break;
                }
            }
            Ok(false)
        }
        (Host::AzureDevOps, Authorization::AzureDevOpsBearer(token))
            if valid_azure_token(token) =>
        {
            let auth = format!("Bearer {token}");
            let url = azure_statuses_url(dest, result.tested.commit);
            let wanted_state = azure_state(result.conclusion);
            let statuses = request(transport, "GET", &url, &auth, None, None)?;
            Ok(array(&statuses["value"])?.iter().any(|status| {
                status["context"]["name"].as_str() == Some(report.name())
                    && status["context"]["genre"].as_str() == Some("supremal")
                    && status["state"].as_str() == Some(wanted_state)
                    && status["description"].as_str() == Some(summary.as_str())
                    && status["targetUrl"].as_str() == Some(result.log_url)
            }))
        }
        _ => Err(failed(
            "missing or invalid credentials for runner result host",
        )),
    }
}

fn mint_github_token(
    transport: &mut impl Transport,
    dest: &Destination,
    installation_id: u64,
    jwt: &str,
    dispatch: Option<&Dispatch<'_>>,
) -> Result<(u64, String), TransportError> {
    let bearer = format!("Bearer {jwt}");
    let app = request(
        transport,
        "GET",
        &format!("{}/app", dest.origin),
        &bearer,
        None,
        dispatch,
    )?;
    let app_id = app["id"]
        .as_u64()
        .filter(|id| *id != 0)
        .ok_or_else(|| failed("GitHub App identity has no ID"))?;
    let repo = dest
        .repository
        .split_once('/')
        .expect("validated repository")
        .1;
    let minted = request(
        transport,
        "POST",
        &format!(
            "{}/app/installations/{installation_id}/access_tokens",
            dest.origin
        ),
        &bearer,
        Some(&json!({"repositories": [repo], "permissions": {"checks": "write"}})),
        dispatch,
    )?;
    let token = minted["token"]
        .as_str()
        .filter(|value| valid_token(value))
        .ok_or_else(|| failed("GitHub App did not return an installation token"))?
        .to_owned();
    Ok((app_id, token))
}

fn azure_statuses_url(dest: &Destination, sha: &str) -> String {
    let mut parts = dest.repository.split('/');
    let org = parts.next().expect("validated org");
    let project = parts.next().expect("validated project");
    let repo = parts.next().expect("validated repo");
    format!(
        "{}/{org}/{project}/_apis/git/repositories/{repo}/commits/{sha}/statuses?api-version=7.1",
        dest.origin
    )
}

fn send_with_dispatch(
    transport: &mut impl Transport,
    dest: &Destination,
    auth: Authorization<'_>,
    report: &RunnerReport<'_>,
    stream: &str,
    dispatch: Option<&Dispatch<'_>>,
) -> Result<(), TransportError> {
    let result = report.result();
    let summary = report.summary();
    match (dest.host, auth) {
        (
            Host::GitHub,
            Authorization::GitHubApp {
                installation_id,
                jwt,
            },
        ) if installation_id > 0 && valid_token(jwt) => {
            let (app_id, token) =
                mint_github_token(transport, dest, installation_id, jwt, dispatch)?;
            let auth = format!("Bearer {token}");
            let base = format!("{}/repos/{}", dest.origin, dest.repository);
            for page in 1.. {
                let response = request(
                    transport,
                    "GET",
                    &format!(
                        "{base}/commits/{}/check-runs?filter=all&check_name={}&per_page=100&page={page}",
                        result.tested.commit,
                        report.name().replace('/', "%2F")
                    ),
                    &auth,
                    None,
                    dispatch,
                )?;
                let runs = array(&response["check_runs"])?;
                if let Some(run) = runs.iter().find(|run| {
                    run["external_id"].as_str() == Some(stream)
                        && run["app"]["id"].as_u64() == Some(app_id)
                }) {
                    let id = run["id"]
                        .as_u64()
                        .filter(|id| *id != 0)
                        .ok_or_else(|| failed("matched GitHub check run has no ID"))?;
                    let fields = json!({
                        "name": report.name(), "status": "completed", "conclusion": result.conclusion.as_str(),
                        "details_url": result.log_url, "output": {"title": "Supremal runner result", "summary": summary},
                    });
                    if run["status"] == fields["status"]
                        && run["conclusion"] == fields["conclusion"]
                        && run["details_url"] == fields["details_url"]
                        && run["output"]["summary"] == fields["output"]["summary"]
                    {
                        return Ok(());
                    }
                    request(
                        transport,
                        "PATCH",
                        &format!("{base}/check-runs/{id}"),
                        &auth,
                        Some(&fields),
                        dispatch,
                    )?;
                    return Ok(());
                }
                if runs.len() < 100 {
                    break;
                }
            }
            let fields = json!({
                "name": report.name(), "head_sha": result.tested.commit, "external_id": stream,
                "status": "completed", "conclusion": result.conclusion.as_str(),
                "details_url": result.log_url, "output": {"title": "Supremal runner result", "summary": summary},
            });
            request(
                transport,
                "POST",
                &format!("{base}/check-runs"),
                &auth,
                Some(&fields),
                dispatch,
            )?;
        }
        (Host::GitLab, Authorization::GitLabToken(token)) if valid_token(token) => {
            let auth = format!("Bearer {token}");
            let sha = result.tested.commit;
            let repo = dest.repository.replace('/', "%2F");
            let base = format!("{}/api/v4/projects/{repo}", dest.origin);
            let mut wanted = json!({
                "name": report.name(),
                "state": match result.conclusion {
                    Conclusion::Success => "success",
                    Conclusion::Failure => "failed",
                    Conclusion::Cancelled => "canceled",
                },
                "description": summary,
                "target_url": result.log_url,
            });
            let mut list = format!(
                "{base}/repository/commits/{sha}/statuses?name={}&order_by=id&sort=desc",
                report.name().replace('/', "%2F")
            );
            if let Some(source_ref) = &dest.source_ref {
                wanted["ref"] = json!(source_ref);
                list.push_str("&ref=");
                list.push_str(&crate::gitlab::segment(source_ref));
            }
            let statuses = request(transport, "GET", &list, &auth, None, dispatch)?;
            if let Some(status) = array(&statuses)?.iter().find(|status| {
                status["name"] == wanted["name"]
                    && (dest.source_ref.is_none() || status["ref"] == wanted["ref"])
            }) && status["status"] == wanted["state"]
                && same_details(status, &wanted)
            {
                return Ok(());
            }
            request(
                transport,
                "POST",
                &format!("{base}/statuses/{sha}"),
                &auth,
                Some(&wanted),
                dispatch,
            )?;
        }
        (Host::Forgejo, Authorization::ForgejoToken(token)) if valid_token(token) => {
            let auth = format!("token {token}");
            let sha = result.tested.commit;
            let base = format!("{}/api/v1/repos/{}", dest.origin, dest.repository);
            let wanted = json!({
                "context": report.name(),
                "state": forgejo_state(result.conclusion),
                "description": forgejo_description(&summary, result.conclusion),
                "target_url": result.log_url,
            });
            for page in 1.. {
                let statuses = request(
                    transport,
                    "GET",
                    &format!(
                        "{base}/commits/{sha}/statuses?sort=highestindex&limit=50&page={page}"
                    ),
                    &auth,
                    None,
                    dispatch,
                )?;
                let statuses = array(&statuses)?;
                if let Some(status) = statuses
                    .iter()
                    .find(|status| status["context"] == wanted["context"])
                {
                    if status["status"] == wanted["state"] && same_details(status, &wanted) {
                        return Ok(());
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
                dispatch,
            )?;
        }
        (Host::AzureDevOps, Authorization::AzureDevOpsBearer(token))
            if valid_azure_token(token) =>
        {
            let auth = format!("Bearer {token}");
            let url = azure_statuses_url(dest, result.tested.commit);
            let wanted_state = azure_state(result.conclusion);
            let wanted = json!({
                "state": wanted_state,
                "description": summary,
                "targetUrl": result.log_url,
                "context": {
                    "name": report.name(),
                    "genre": "supremal",
                },
            });
            let statuses = request(transport, "GET", &url, &auth, None, dispatch)?;
            if array(&statuses["value"])?.iter().any(|status| {
                status["context"]["name"].as_str() == Some(report.name())
                    && status["context"]["genre"].as_str() == Some("supremal")
                    && status["state"].as_str() == Some(wanted_state)
                    && status["description"].as_str() == Some(summary.as_str())
                    && status["targetUrl"].as_str() == Some(result.log_url)
            }) {
                return Ok(());
            }
            request(transport, "POST", &url, &auth, Some(&wanted), dispatch)?;
        }
        _ => {
            return Err(failed(
                "missing or invalid credentials for runner result host",
            ));
        }
    }
    Ok(())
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
    dispatch: Option<&Dispatch<'_>>,
) -> Result<Value, TransportError> {
    let response = match dispatch {
        Some(dispatch) => transport.request_dispatched(method, url, auth, body, dispatch)?,
        None => transport.request(method, url, auth, body)?,
    };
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

fn valid_azure_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
}

fn redact_transport_error(error: TransportError) -> TransportError {
    match error {
        TransportError::Offline(msg) => TransportError::Offline(redact_secrets(&msg)),
        TransportError::Failed(msg) => TransportError::Failed(redact_secrets(&msg)),
    }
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
