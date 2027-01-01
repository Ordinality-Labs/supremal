//! Authenticated publishing of revision-bound runner results.

use std::fmt;

use forge_core::ci_evidence::ReporterTrust;
use forge_core::runner::{JobOutcome, JobStatus};
use forge_core::runner_report::{Conclusion, RunnerReport};
use forge_store::ci_evidence::{CiScope, NATIVE_RUNNER_CI_INSTANCE, NATIVE_RUNNER_CI_PROVIDER};
use forge_store::runner::RunnerStoreError;
use forge_store::{SqliteStore, StoreError, runner_report::StartDelivery, sha256_hex};
use serde_json::{Value, json};

use crate::{ForgejoHttpResponse, TransportError, forgejo::http};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host {
    GitHub,
    GitLab,
    Forgejo,
}

pub struct Destination {
    host: Host,
    origin: String,
    repository: String,
    source_ref: Option<String>,
}

/// A short-lived JWT supplied by the operator's GitHub App signer, not a PAT.
pub enum Authorization<'a> {
    GitHubApp { installation_id: u64, jwt: &'a str },
    GitLabToken(&'a str),
    ForgejoToken(&'a str),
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
        http::request(method, url, body, Some(authorization))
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
    UnverifiedJob(String),
    Store(StoreError),
    Delivery(TransportError),
    DeliveryAndStore(TransportError, StoreError),
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPayload(error) => f.write_str(error),
            Self::UnverifiedJob(error) => f.write_str(error),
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
        let host = match self.host {
            Host::GitHub => "github",
            Host::GitLab => "gitlab",
            Host::Forgejo => "forgejo",
        };
        fingerprint(&[
            host,
            &self.origin,
            &self.repository,
            tested.commit,
            tested.tree,
            report.name(),
        ])
    }
}

pub fn publish(
    store: &mut SqliteStore,
    transport: &mut impl Transport,
    destination: &Destination,
    authorization: Authorization<'_>,
    report: &RunnerReport<'_>,
    job_id: &str,
    fence: u64,
) -> Result<Outcome, ReportError> {
    verify_finished_job(store, report, job_id, fence)?;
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
    let delivery = send(transport, destination, authorization, report, &stream);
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

fn verify_finished_job(
    store: &SqliteStore,
    report: &RunnerReport<'_>,
    job_id: &str,
    fence: u64,
) -> Result<(), ReportError> {
    if job_id.trim().is_empty() {
        return Err(ReportError::UnverifiedJob("missing runner job_id".into()));
    }
    let job = store
        .get_runner_job(job_id)
        .map_err(|err| match err {
            RunnerStoreError::Store(error) => ReportError::Store(error),
            RunnerStoreError::Domain(error) => ReportError::UnverifiedJob(error.to_string()),
        })?
        .ok_or_else(|| ReportError::UnverifiedJob("unknown runner job".into()))?;
    if !matches!(job.status, JobStatus::Completed | JobStatus::Failed)
        || job.lease.is_some()
        || job.completed_runner_id.is_none()
    {
        return Err(ReportError::UnverifiedJob(
            "runner job is not finished".into(),
        ));
    }
    if fence == 0 || job.current_fence != fence {
        return Err(ReportError::UnverifiedJob(
            "runner job fence does not match".into(),
        ));
    }
    let result = report.result();
    if u32::try_from(fence).ok() != Some(result.attempt) {
        return Err(ReportError::UnverifiedJob(
            "runner report attempt does not match job fence".into(),
        ));
    }
    let (Some(commit_oid), Some(tree_oid)) =
        (job.spec.commit_oid.as_deref(), job.spec.tree_oid.as_deref())
    else {
        return Err(ReportError::UnverifiedJob(
            "runner job lacks verified revision binding".into(),
        ));
    };
    if commit_oid != result.tested.commit || tree_oid != result.tested.tree {
        return Err(ReportError::UnverifiedJob(
            "runner job revision does not match report".into(),
        ));
    }
    if job.spec.policy.effective.trust_class != report.trust_class() {
        return Err(ReportError::UnverifiedJob(
            "runner report trust class does not match verified job policy".into(),
        ));
    }
    if !job
        .spec
        .policy
        .effective
        .checks
        .iter()
        .any(|check| check == result.check)
    {
        return Err(ReportError::UnverifiedJob(
            "runner report check name is not authorized by job policy".into(),
        ));
    }
    let submission = job
        .result
        .as_ref()
        .ok_or_else(|| ReportError::UnverifiedJob("runner job has no recorded result".into()))?;
    let expected_conclusion = match submission.outcome {
        JobOutcome::Passed => Conclusion::Success,
        JobOutcome::Failed | JobOutcome::Infrastructure | JobOutcome::Quota => Conclusion::Failure,
        JobOutcome::Canceled => Conclusion::Cancelled,
    };
    if expected_conclusion != result.conclusion {
        return Err(ReportError::UnverifiedJob(
            "runner report conclusion does not match recorded job outcome".into(),
        ));
    }
    if let Some(recorded_url) = submission.log_url.as_deref()
        && recorded_url != result.log_url
    {
        return Err(ReportError::UnverifiedJob(
            "runner report log_url does not match recorded job result".into(),
        ));
    }
    let evidence = store
        .list_ci_results(CiScope {
            provider: NATIVE_RUNNER_CI_PROVIDER,
            instance: NATIVE_RUNNER_CI_INSTANCE,
            repository: &job.spec.repository,
        })
        .map_err(ReportError::Store)?;
    let expected_ci_conclusion = match submission.outcome {
        JobOutcome::Passed => "success",
        JobOutcome::Failed => "failure",
        JobOutcome::Canceled => "cancelled",
        JobOutcome::Infrastructure => "infrastructure",
        JobOutcome::Quota => "quota",
    };
    let has_bound_evidence = evidence.iter().any(|item| {
        item.reporter_trust == ReporterTrust::Trusted
            && item.binding.commit.as_deref() == Some(commit_oid)
            && item.binding.tree.as_deref() == Some(tree_oid)
            && item.binding.check.as_deref() == Some(result.check)
            && item.attempt == Some(result.attempt)
            && item.conclusion.as_deref() == Some(expected_ci_conclusion)
    });
    if !has_bound_evidence {
        return Err(ReportError::UnverifiedJob(
            "runner job has no matching bound CI evidence record".into(),
        ));
    }
    Ok(())
}

fn send(
    transport: &mut impl Transport,
    dest: &Destination,
    auth: Authorization<'_>,
    report: &RunnerReport<'_>,
    stream: &str,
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
                    request(
                        transport,
                        "PATCH",
                        &format!("{base}/check-runs/{id}"),
                        &auth,
                        Some(&fields),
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
            request(
                transport,
                "POST",
                &format!("{base}/statuses/{sha}"),
                &auth,
                Some(&wanted),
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
            request(
                transport,
                "POST",
                &format!("{base}/statuses/{sha}"),
                &auth,
                Some(&wanted),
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
