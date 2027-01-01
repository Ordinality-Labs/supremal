//! Authenticated publishing of revision-bound runner results.

use std::cell::{Cell, RefCell};
use std::env;
use std::fmt;

use forge_core::action::{ActionActors, ActionKind, ActionPreview, ActionState, ActionTarget};
use forge_core::runner_report::{Conclusion, RunnerReport};
use forge_store::{SqliteStore, StoreError, runner_report::StartDelivery, sha256_hex};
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
}

impl Host {
    const fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
            Self::Forgejo => "forgejo",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "github" => Some(Self::GitHub),
            "gitlab" => Some(Self::GitLab),
            "forgejo" => Some(Self::Forgejo),
            _ => None,
        }
    }
}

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
}

/// Actor, grant, and timestamp metadata required to execute a status report
/// through [`ActionPipeline`].
#[derive(Debug, Clone)]
pub struct PublishContext {
    pub actors: ActionActors,
    pub grant_id: Option<String>,
    pub now_ms: i64,
}

pub trait Transport {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        authorization: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError>;

    /// Execute a mutating host request using `dispatch` so the automation fence
    /// is held only across local handoff and never across remote HTTP waits.
    fn dispatch_request(
        &mut self,
        method: &str,
        url: &str,
        authorization: &str,
        body: Option<&Value>,
        dispatch: &Dispatch<'_>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        dispatch.start(|| Ok(()))?;
        self.request(method, url, authorization, body)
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

    fn dispatch_request(
        &mut self,
        method: &str,
        url: &str,
        authorization: &str,
        body: Option<&Value>,
        dispatch: &Dispatch<'_>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        http::request_with_dispatch(method, url, body, Some(authorization), dispatch)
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
    Store(StoreError),
    Action(ActionError),
    Refused(String),
    Delivery(TransportError),
    DeliveryAndStore(TransportError, StoreError),
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPayload(error) => f.write_str(error),
            Self::Store(error) => write!(f, "{error}"),
            Self::Action(error) => write!(f, "{error}"),
            Self::Refused(reason) => write!(f, "runner report action refused: {reason}"),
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
        let origin = origin.trim_end_matches('/');
        let authority = origin.strip_prefix("https://").unwrap_or_default();
        if authority.is_empty()
            || !authority
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
            || !authority.as_bytes()[0].is_ascii_alphanumeric()
            || (host == Host::GitHub && !origin.eq_ignore_ascii_case("https://api.github.com"))
        {
            return Err(failed("invalid HTTPS reporting origin"));
        }
        let path = repository.split('/');
        let segments = path.clone().count();
        if (host != Host::GitLab && segments != 2)
            || !path.clone().all(|part| {
                !matches!(part, "" | "." | "..")
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
            || (host == Host::GitLab
                && segments == 1
                && !repository.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(failed("invalid reporting repository"));
        }
        Ok(Self {
            host,
            origin: origin.to_ascii_lowercase(),
            repository: if host == Host::GitHub {
                repository.to_ascii_lowercase()
            } else {
                repository.into()
            },
            source_ref: None,
        })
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

struct ReportEffect {
    destination: Destination,
    commit: String,
    tree: String,
    name: String,
    trust: String,
    attempt: u32,
    conclusion: Conclusion,
    log_url: String,
    stream_id: String,
    installation_id: Option<u64>,
}

impl ReportEffect {
    fn from_report(
        destination: &Destination,
        authorization: Authorization<'_>,
        report: &RunnerReport<'_>,
        stream_id: &str,
    ) -> Value {
        let result = report.result();
        json!({
            "host": destination.host.as_str(),
            "origin": destination.origin,
            "commit": result.tested.commit,
            "tree": result.tested.tree,
            "name": report.name(),
            "trust": report.trust_label(),
            "attempt": result.attempt,
            "conclusion": result.conclusion.as_str(),
            "log_url": result.log_url,
            "stream_id": stream_id,
            "source_ref": destination.source_ref,
            "installation_id": match authorization {
                Authorization::GitHubApp { installation_id, .. } => Some(installation_id),
                _ => None,
            },
        })
    }

    fn parse(preview: &ActionPreview) -> Result<Self, TransportError> {
        if preview.action_kind != ActionKind::ReportStatus || !preview.is_complete() {
            return Err(failed("unsupported runner report preview"));
        }
        let value: Value = serde_json::from_str(&preview.effect)
            .map_err(|_| failed("invalid runner report effect payload"))?;
        let text = |key: &str| {
            value[key]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| failed("missing runner report effect field"))
        };
        let host = Host::parse(&text("host")?).ok_or_else(|| failed("unknown runner host"))?;
        let origin = text("origin")?;
        let mut destination = Destination::new(host, &origin, &preview.target.repository)?;
        if let Some(source_ref) = value.get("source_ref").and_then(Value::as_str) {
            destination = destination.with_source_ref(source_ref)?;
        }
        let commit = text("commit")?;
        let tree = text("tree")?;
        let name = text("name")?;
        let trust = text("trust")?;
        let attempt = value["attempt"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n > 0)
            .ok_or_else(|| failed("invalid runner report attempt"))?;
        let conclusion = match text("conclusion")?.as_str() {
            "success" => Conclusion::Success,
            "failure" => Conclusion::Failure,
            "cancelled" => Conclusion::Cancelled,
            _ => return Err(failed("invalid runner report conclusion")),
        };
        let log_url = text("log_url")?;
        let stream_id = fingerprint(&[
            destination.host.as_str(),
            &destination.origin,
            &destination.repository,
            &commit,
            &tree,
            &name,
        ]);
        if let Some(recorded) = value.get("stream_id").and_then(Value::as_str)
            && recorded != stream_id
        {
            return Err(failed("runner report stream_id mismatch"));
        }
        let installation_id = value.get("installation_id").and_then(Value::as_u64);
        Ok(Self {
            destination,
            commit,
            tree,
            name,
            trust,
            attempt,
            conclusion,
            log_url,
            stream_id,
            installation_id,
        })
    }

    fn summary(&self) -> String {
        format!(
            "tree={} trust={} attempt={}",
            self.tree, self.trust, self.attempt
        )
    }
}

struct RunnerReportActionTransport<'a, T: Transport> {
    transport: RefCell<&'a mut T>,
    destination: &'a Destination,
    authorization: Authorization<'a>,
    report: &'a RunnerReport<'a>,
    stream: &'a str,
    expected_revision: String,
    send_attempted: Cell<bool>,
}

impl<T: Transport> ActionTransport for RunnerReportActionTransport<'_, T> {
    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError> {
        let expected_subject = format!(
            "commit/{}/check/{}",
            self.report.result().tested.commit,
            self.report.name()
        );
        if repository != self.destination.repository || target != expected_subject {
            return Err(failed("unexpected runner report target"));
        }
        Ok(self.expected_revision.clone())
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        if self.send_attempted.get() {
            return Err(failed(
                "runner report read-back deferred until retry or stop read-back",
            ));
        }
        let mut transport = self.transport.borrow_mut();
        read_status_applied(*transport, preview, self.authorization)
    }

    fn send(
        &self,
        _preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        self.send_attempted.set(true);
        let mut transport = self.transport.borrow_mut();
        send(
            *transport,
            self.destination,
            self.authorization,
            self.report,
            self.stream,
            &dispatch,
        )?;
        Ok(format!(
            "reported {} ({})",
            self.report.name(),
            self.report.result().conclusion.as_str()
        ))
    }
}

pub fn publish(
    store: &mut SqliteStore,
    transport: &mut impl Transport,
    destination: &Destination,
    authorization: Authorization<'_>,
    report: &RunnerReport<'_>,
    context: &PublishContext,
) -> Result<Outcome, ReportError> {
    let result = report.result();
    if destination.host == Host::GitLab && result.log_url.len() > 255 {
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

    let expected_revision = format!("{}:{}", result.tested.commit, result.tested.tree);
    let idempotency_key = format!(
        "runner_report:{payload}:{}",
        context.grant_id.as_deref().unwrap_or("none")
    );
    let action_id = match store
        .get_action_by_idempotency_key(&idempotency_key)
        .map_err(ReportError::Store)?
    {
        Some(existing) => existing.id,
        None => store.new_action_id().map_err(ReportError::Store)?,
    };
    let preview = ActionPreview {
        account: context.actors.account.clone(),
        target: ActionTarget {
            repository: destination.repository.clone(),
            subject: format!("commit/{}/check/{}", result.tested.commit, report.name()),
        },
        expected_revision: expected_revision.clone(),
        effect: ReportEffect::from_report(destination, authorization, report, &stream).to_string(),
        cost: "no monetary cost".to_owned(),
        action_class: ActionKind::ReportStatus.class(),
        action_kind: ActionKind::ReportStatus,
        idempotency_key,
    };
    let request = ActionRequest {
        id: action_id,
        preview,
        actors: context.actors.clone(),
        grant_id: context.grant_id.clone(),
        approval: None,
    };
    let adapter = RunnerReportActionTransport {
        transport: RefCell::new(transport),
        destination,
        authorization,
        report,
        stream: &stream,
        expected_revision,
        send_attempted: Cell::new(false),
    };
    let now_ms = context.now_ms;
    let execution = ActionPipeline::new(store, &adapter).execute(&request, |_| {
        Ok(ActionConditions {
            now_ms,
            permission_allowed: true,
            policy_allowed: true,
        })
    });

    let delivery = match execution {
        Ok(record) => match ActionState::parse(&record.state) {
            Some(ActionState::Confirmed) => Ok(()),
            Some(ActionState::Refused | ActionState::Superseded) => {
                let reason = record
                    .outcome
                    .unwrap_or_else(|| "runner report action refused".to_owned());
                let recorded = store.finish_runner_delivery(&stream, result.attempt, Some(&reason));
                return match recorded {
                    Ok(()) => Err(ReportError::Refused(reason)),
                    Err(error) => Err(ReportError::Store(error)),
                };
            }
            _ => {
                if store.is_automation_stopped().map_err(ReportError::Store)? {
                    let _ = store.finish_runner_delivery(
                        &stream,
                        result.attempt,
                        Some(&StoreError::AutomationStopped.to_string()),
                    );
                    return Err(ReportError::Store(StoreError::AutomationStopped));
                }
                let reason = record
                    .outcome
                    .unwrap_or_else(|| "runner report delivery unconfirmed".to_owned());
                Err(TransportError::Failed(reason))
            }
        },
        Err(ActionError::Store(error)) => {
            let _ = store.finish_runner_delivery(&stream, result.attempt, Some(&error.to_string()));
            return Err(ReportError::Store(error));
        }
        Err(ActionError::Transport(error)) => Err(error),
        Err(error) => {
            let _ = store.finish_runner_delivery(&stream, result.attempt, Some(&error.to_string()));
            return Err(ReportError::Action(error));
        }
    };

    let recorded = store.finish_runner_delivery(
        &stream,
        result.attempt,
        delivery.as_ref().err().map(ToString::to_string).as_deref(),
    );
    match (delivery, recorded) {
        (Ok(()), Ok(())) => Ok(Outcome::Delivered),
        (Ok(()), Err(error)) => Err(ReportError::Store(error)),
        (Err(error), Ok(())) => Err(ReportError::Delivery(error)),
        (Err(delivery), Err(store)) => Err(ReportError::DeliveryAndStore(delivery, store)),
    }
}

/// Confirm via host read-back whether a `ReportStatus` action preview's status
/// or check run is present on GitHub, GitLab, or Forgejo.
pub fn read_status_applied(
    transport: &mut impl Transport,
    preview: &ActionPreview,
    authorization: Authorization<'_>,
) -> Result<bool, TransportError> {
    let spec = ReportEffect::parse(preview)?;
    status_applied(transport, &spec, authorization)
}

pub(crate) fn read_configured_status_applied(
    preview: &ActionPreview,
) -> Result<bool, TransportError> {
    let spec = ReportEffect::parse(preview)?;
    let token = env::var(match spec.destination.host {
        Host::GitHub => "SUP_GITHUB_APP_JWT",
        Host::GitLab => "SUP_GITLAB_REPORT_TOKEN",
        Host::Forgejo => "SUP_FORGEJO_REPORT_TOKEN",
    })
    .unwrap_or_default();
    let auth = match spec.destination.host {
        Host::GitHub => Authorization::GitHubApp {
            installation_id: spec.installation_id.unwrap_or_default(),
            jwt: &token,
        },
        Host::GitLab => Authorization::GitLabToken(&token),
        Host::Forgejo => Authorization::ForgejoToken(&token),
    };
    status_applied(&mut CurlTransport, &spec, auth)
}

fn status_applied(
    transport: &mut impl Transport,
    spec: &ReportEffect,
    auth: Authorization<'_>,
) -> Result<bool, TransportError> {
    let dest = &spec.destination;
    let summary = spec.summary();
    match (dest.host, auth) {
        (
            Host::GitHub,
            Authorization::GitHubApp {
                installation_id,
                jwt,
            },
        ) if installation_id > 0 && valid_token(jwt) => {
            let bearer = format!("Bearer {jwt}");
            let app = request(
                transport,
                "GET",
                &format!("{}/app", dest.origin),
                &bearer,
                None,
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
            )?;
            let token = minted["token"]
                .as_str()
                .filter(|value| valid_token(value))
                .ok_or_else(|| failed("GitHub App did not return an installation token"))?;
            let auth = format!("Bearer {token}");
            let base = format!("{}/repos/{}", dest.origin, dest.repository);
            let expected_fields = json!({
                "status": "completed",
                "conclusion": spec.conclusion.as_str(),
                "details_url": spec.log_url,
                "output": {"summary": summary},
            });
            for page in 1.. {
                let response = request(
                    transport,
                    "GET",
                    &format!(
                        "{base}/commits/{}/check-runs?filter=all&check_name={}&per_page=100&page={page}",
                        spec.commit,
                        spec.name.replace('/', "%2F")
                    ),
                    &auth,
                    None,
                )?;
                let runs = array(&response["check_runs"])?;
                if let Some(run) = runs.iter().find(|run| {
                    run["external_id"].as_str() == Some(&spec.stream_id)
                        && run["app"]["id"].as_u64() == Some(app_id)
                }) {
                    return Ok(run["status"] == expected_fields["status"]
                        && run["conclusion"] == expected_fields["conclusion"]
                        && run["details_url"] == expected_fields["details_url"]
                        && run["output"]["summary"] == expected_fields["output"]["summary"]);
                }
                if runs.len() < 100 {
                    break;
                }
            }
            Ok(false)
        }
        (Host::GitLab, Authorization::GitLabToken(token)) if valid_token(token) => {
            let auth = format!("Bearer {token}");
            let sha = &spec.commit;
            let repo = dest.repository.replace('/', "%2F");
            let base = format!("{}/api/v4/projects/{repo}", dest.origin);
            let mut wanted = json!({
                "name": spec.name,
                "state": match spec.conclusion {
                    Conclusion::Success => "success",
                    Conclusion::Failure => "failed",
                    Conclusion::Cancelled => "canceled",
                },
                "description": summary,
                "target_url": spec.log_url,
            });
            let mut list = format!(
                "{base}/repository/commits/{sha}/statuses?name={}&order_by=id&sort=desc",
                spec.name.replace('/', "%2F")
            );
            if let Some(source_ref) = &dest.source_ref {
                wanted["ref"] = json!(source_ref);
                list.push_str("&ref=");
                list.push_str(&crate::gitlab::segment(source_ref));
            }
            let statuses = request(transport, "GET", &list, &auth, None)?;
            Ok(array(&statuses)?
                .iter()
                .find(|status| {
                    status["name"] == wanted["name"]
                        && (dest.source_ref.is_none() || status["ref"] == wanted["ref"])
                })
                .is_some_and(|status| {
                    status["status"] == wanted["state"] && same_details(status, &wanted)
                }))
        }
        (Host::Forgejo, Authorization::ForgejoToken(token)) if valid_token(token) => {
            let auth = format!("token {token}");
            let sha = &spec.commit;
            let base = format!("{}/api/v1/repos/{}", dest.origin, dest.repository);
            let wanted = json!({
                "context": spec.name,
                "state": match spec.conclusion {
                    Conclusion::Success => "success",
                    Conclusion::Failure => "failure",
                    Conclusion::Cancelled => "error",
                },
                "description": summary,
                "target_url": spec.log_url,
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
        _ => Err(failed(
            "missing or invalid credentials for runner result host",
        )),
    }
}

fn send(
    transport: &mut impl Transport,
    dest: &Destination,
    auth: Authorization<'_>,
    report: &RunnerReport<'_>,
    stream: &str,
    dispatch: &Dispatch<'_>,
) -> Result<(), TransportError> {
    let result = report.result();
    let summary = format!(
        "tree={} trust={} attempt={}",
        result.tested.tree,
        report.trust_label(),
        result.attempt
    );
    match (dest.host, auth) {
        (
            Host::GitHub,
            Authorization::GitHubApp {
                installation_id,
                jwt,
            },
        ) if installation_id > 0 && valid_token(jwt) => {
            let bearer = format!("Bearer {jwt}");
            let app = request(
                transport,
                "GET",
                &format!("{}/app", dest.origin),
                &bearer,
                None,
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
            let minted = dispatch_request(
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
                .ok_or_else(|| failed("GitHub App did not return an installation token"))?;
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
                    dispatch_request(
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
            dispatch_request(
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
            let statuses = request(transport, "GET", &list, &auth, None)?;
            if let Some(status) = array(&statuses)?.iter().find(|status| {
                status["name"] == wanted["name"]
                    && (dest.source_ref.is_none() || status["ref"] == wanted["ref"])
            }) && status["status"] == wanted["state"]
                && same_details(status, &wanted)
            {
                return Ok(());
            }
            dispatch_request(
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
                "state": match result.conclusion {
                    Conclusion::Success => "success",
                    Conclusion::Failure => "failure",
                    Conclusion::Cancelled => "error",
                },
                "description": summary,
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
            dispatch_request(
                transport,
                "POST",
                &format!("{base}/statuses/{sha}"),
                &auth,
                Some(&wanted),
                dispatch,
            )?;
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
) -> Result<Value, TransportError> {
    parse_api_response(method, transport.request(method, url, auth, body)?)
}

fn dispatch_request(
    transport: &mut impl Transport,
    method: &str,
    url: &str,
    auth: &str,
    body: Option<&Value>,
    dispatch: &Dispatch<'_>,
) -> Result<Value, TransportError> {
    parse_api_response(
        method,
        transport.dispatch_request(method, url, auth, body, dispatch)?,
    )
}

fn parse_api_response(
    method: &str,
    response: ForgejoHttpResponse,
) -> Result<Value, TransportError> {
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
