//! Authenticated publishing of revision-bound runner results through `ActionPipeline`.

use std::cell::RefCell;
use std::fmt;

use forge_core::action::{ActionActors, ActionKind, ActionPreview, ActionState, ActionTarget};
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

pub trait Transport {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        authorization: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError>;
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        authorization: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        (**self).request(method, url, authorization, body)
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
    Unconfirmed(String),
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPayload(error) => f.write_str(error),
            Self::Store(error) => write!(f, "{error}"),
            Self::Action(error) => write!(f, "{error}"),
            Self::Refused(reason) => write!(f, "runner report refused: {reason}"),
            Self::Unconfirmed(reason) => write!(f, "runner report unconfirmed: {reason}"),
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

    pub fn host(&self) -> Host {
        self.host
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn repository(&self) -> &str {
        &self.repository
    }

    pub fn source_ref(&self) -> Option<&str> {
        self.source_ref.as_deref()
    }

    pub fn stream_id(&self, report: &RunnerReport<'_>) -> String {
        let tested = report.result().tested;
        let host = host_label(self.host);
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

pub struct RunnerReportAction<'a> {
    destination: &'a Destination,
    report: &'a RunnerReport<'a>,
    target_ref: String,
    stream_id: String,
    payload_id: String,
}

impl<'a> RunnerReportAction<'a> {
    pub fn new(
        destination: &'a Destination,
        report: &'a RunnerReport<'a>,
        target_ref: &str,
    ) -> Result<Self, ReportError> {
        let result = report.result();
        if destination.host == Host::GitLab && result.log_url.len() > 255 {
            return Err(ReportError::InvalidPayload(
                "GitLab runner log URL exceeds the 255-character target_url limit",
            ));
        }
        if target_ref.is_empty()
            || target_ref
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(ReportError::InvalidPayload(
                "invalid runner reporting target ref",
            ));
        }
        let stream_id = destination.stream_id(report);
        let payload_id = fingerprint(&[
            &stream_id,
            &result.attempt.to_string(),
            result.conclusion.as_str(),
            result.log_url,
        ]);
        Ok(Self {
            destination,
            report,
            target_ref: target_ref.to_owned(),
            stream_id,
            payload_id,
        })
    }

    pub fn destination(&self) -> &Destination {
        self.destination
    }

    pub fn report(&self) -> &RunnerReport<'_> {
        self.report
    }

    pub fn target_ref(&self) -> &str {
        &self.target_ref
    }

    pub fn stream_id(&self) -> &str {
        &self.stream_id
    }

    pub fn payload_id(&self) -> &str {
        &self.payload_id
    }

    pub fn action_id(&self) -> String {
        format!(
            "runner-report:{}:{}",
            self.stream_id,
            self.report.result().attempt
        )
    }

    pub fn idempotency_key(&self) -> String {
        self.action_id()
    }

    pub fn default_account(&self, authorization: Authorization<'_>) -> String {
        let host = host_label(self.destination.host);
        let authority = self
            .destination
            .origin
            .strip_prefix("https://")
            .unwrap_or(&self.destination.origin);
        match (self.destination.host, authorization) {
            (
                Host::GitHub,
                Authorization::GitHubApp {
                    installation_id, ..
                },
            ) => {
                format!("{host}:{authority}:installation/{installation_id}")
            }
            _ => format!("{host}:{authority}:token"),
        }
    }

    pub fn preview(&self, account: &str) -> ActionPreview {
        let result = self.report.result();
        ActionPreview {
            account: account.to_owned(),
            target: ActionTarget {
                repository: self.destination.repository.clone(),
                subject: self.target_ref.clone(),
            },
            expected_revision: result.tested.commit.to_owned(),
            effect: format!(
                "report {} ({}) tree={} attempt={} log={}",
                self.report.name(),
                result.conclusion.as_str(),
                result.tested.tree,
                result.attempt,
                result.log_url,
            ),
            cost: "no monetary cost".to_owned(),
            action_class: ActionKind::ReportRunnerStatus.class(),
            action_kind: ActionKind::ReportRunnerStatus,
            idempotency_key: self.idempotency_key(),
        }
    }

    pub fn request(
        &self,
        actors: ActionActors,
        grant_id: &str,
    ) -> Result<ActionRequest, ReportError> {
        if actors.initiator.trim().is_empty()
            || actors.executor.trim().is_empty()
            || actors.account.trim().is_empty()
            || actors.requesting_actor().trim().is_empty()
        {
            return Err(ReportError::InvalidPayload(
                "runner report requires complete actor identity",
            ));
        }
        if grant_id.trim().is_empty() {
            return Err(ReportError::InvalidPayload(
                "runner report requires a grant identifier",
            ));
        }
        let preview = self.preview(&actors.account);
        Ok(ActionRequest {
            id: self.action_id(),
            preview,
            actors,
            grant_id: Some(grant_id.to_owned()),
            approval: None,
        })
    }
}

struct GitHubSession {
    app_id: u64,
    token: String,
}

/// Multi-host `ActionTransport` for publishing runner check-runs and commit statuses.
pub struct RunnerReportTransport<'a, T> {
    transport: RefCell<T>,
    action: &'a RunnerReportAction<'a>,
    authorization: Authorization<'a>,
    account: String,
    github_session: RefCell<Option<GitHubSession>>,
}

impl<'a, T: Transport> RunnerReportTransport<'a, T> {
    pub fn new(
        transport: T,
        action: &'a RunnerReportAction<'a>,
        authorization: Authorization<'a>,
        account: &str,
    ) -> Self {
        Self {
            transport: RefCell::new(transport),
            action,
            authorization,
            account: account.to_owned(),
            github_session: RefCell::new(None),
        }
    }

    fn validate_preview(&self, preview: &ActionPreview) -> Result<(), TransportError> {
        if preview.is_complete() && preview == &self.action.preview(&self.account) {
            Ok(())
        } else {
            Err(failed("preview does not match the runner report action"))
        }
    }

    fn summary(&self) -> String {
        let result = self.action.report.result();
        format!(
            "tree={} trust={} attempt={}",
            result.tested.tree,
            self.action.report.trust_label(),
            result.attempt
        )
    }

    fn raw_request(
        &self,
        method: &str,
        url: &str,
        auth: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        self.transport.borrow_mut().request(method, url, auth, body)
    }

    fn request(
        &self,
        method: &str,
        url: &str,
        auth: &str,
        body: Option<&Value>,
    ) -> Result<Value, TransportError> {
        let response = self.raw_request(method, url, auth, body)?;
        if !(200..300).contains(&response.status) {
            return Err(failed(&format!(
                "{method} runner reporting API returned HTTP {}",
                response.status
            )));
        }
        serde_json::from_str(&response.body)
            .map_err(|_| failed("invalid runner reporting API response"))
    }

    fn github_credentials(&self) -> Result<(u64, &'a str), TransportError> {
        match (self.action.destination.host, self.authorization) {
            (
                Host::GitHub,
                Authorization::GitHubApp {
                    installation_id,
                    jwt,
                },
            ) if installation_id > 0 && valid_token(jwt) => Ok((installation_id, jwt)),
            _ => Err(failed(
                "missing or invalid credentials for runner result host",
            )),
        }
    }

    fn gitlab_auth(&self) -> Result<String, TransportError> {
        match (self.action.destination.host, self.authorization) {
            (Host::GitLab, Authorization::GitLabToken(token)) if valid_token(token) => {
                Ok(format!("Bearer {token}"))
            }
            _ => Err(failed(
                "missing or invalid credentials for runner result host",
            )),
        }
    }

    fn forgejo_auth(&self) -> Result<String, TransportError> {
        match (self.action.destination.host, self.authorization) {
            (Host::Forgejo, Authorization::ForgejoToken(token)) if valid_token(token) => {
                Ok(format!("token {token}"))
            }
            _ => Err(failed(
                "missing or invalid credentials for runner result host",
            )),
        }
    }

    /// Mints a fresh GitHub App installation token scoped to `checks: write`.
    /// Returns `Ok(None)` when the host rejects permissions (HTTP 401/403/404/422)
    /// or omits `checks: write` in a returned permissions block.
    fn mint_github_session(&self) -> Result<Option<GitHubSession>, TransportError> {
        let (installation_id, jwt) = self.github_credentials()?;
        let dest = self.action.destination;
        let bearer = format!("Bearer {jwt}");
        let app_resp = self.raw_request("GET", &format!("{}/app", dest.origin), &bearer, None)?;
        if matches!(app_resp.status, 401 | 403 | 404) {
            return Ok(None);
        }
        if !(200..300).contains(&app_resp.status) {
            return Err(failed(&format!(
                "GET runner reporting API returned HTTP {}",
                app_resp.status
            )));
        }
        let app: Value = serde_json::from_str(&app_resp.body)
            .map_err(|_| failed("invalid runner reporting API response"))?;
        let app_id = app["id"]
            .as_u64()
            .filter(|id| *id != 0)
            .ok_or_else(|| failed("GitHub App identity has no ID"))?;
        let repo = dest
            .repository
            .split_once('/')
            .expect("validated repository")
            .1;
        let mint_resp = self.raw_request(
            "POST",
            &format!(
                "{}/app/installations/{installation_id}/access_tokens",
                dest.origin
            ),
            &bearer,
            Some(&json!({"repositories": [repo], "permissions": {"checks": "write"}})),
        )?;
        if matches!(mint_resp.status, 401 | 403 | 404 | 422) {
            return Ok(None);
        }
        if !(200..300).contains(&mint_resp.status) {
            return Err(failed(&format!(
                "POST runner reporting API returned HTTP {}",
                mint_resp.status
            )));
        }
        let minted: Value = serde_json::from_str(&mint_resp.body)
            .map_err(|_| failed("invalid runner reporting API response"))?;
        if let Some(perms) = minted.get("permissions")
            && perms["checks"].as_str() != Some("write")
        {
            return Ok(None);
        }
        let token = minted["token"]
            .as_str()
            .filter(|value| valid_token(value))
            .ok_or_else(|| failed("GitHub App did not return an installation token"))?
            .to_owned();
        Ok(Some(GitHubSession { app_id, token }))
    }

    fn ensure_github_session(&self) -> Result<(u64, String), TransportError> {
        if let Some(session) = self.github_session.borrow().as_ref() {
            return Ok((session.app_id, session.token.clone()));
        }
        let session = self
            .mint_github_session()?
            .ok_or_else(|| failed("GitHub App checks:write permission denied"))?;
        let result = (session.app_id, session.token.clone());
        *self.github_session.borrow_mut() = Some(session);
        Ok(result)
    }

    fn find_github_check_run(
        &self,
        app_id: u64,
        auth: &str,
    ) -> Result<Option<(u64, Value)>, TransportError> {
        let dest = self.action.destination;
        let report = self.action.report;
        let result = report.result();
        let stream = self.action.stream_id();
        let base = format!("{}/repos/{}", dest.origin, dest.repository);
        for page in 1.. {
            let response = self.request(
                "GET",
                &format!(
                    "{base}/commits/{}/check-runs?filter=all&check_name={}&per_page=100&page={page}",
                    result.tested.commit,
                    report.name().replace('/', "%2F")
                ),
                auth,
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
                return Ok(Some((id, run.clone())));
            }
            if runs.len() < 100 {
                break;
            }
        }
        Ok(None)
    }

    fn github_check_run_fields(&self) -> Value {
        let report = self.action.report;
        let result = report.result();
        json!({
            "name": report.name(),
            "status": "completed",
            "conclusion": result.conclusion.as_str(),
            "details_url": result.log_url,
            "output": {"title": "Supremal runner result", "summary": self.summary()},
        })
    }

    fn gitlab_wanted(&self) -> Value {
        let report = self.action.report;
        let result = report.result();
        let mut wanted = json!({
            "name": report.name(),
            "state": match result.conclusion {
                Conclusion::Success => "success",
                Conclusion::Failure => "failed",
                Conclusion::Cancelled => "canceled",
            },
            "description": self.summary(),
            "target_url": result.log_url,
        });
        if let Some(source_ref) = &self.action.destination.source_ref {
            wanted["ref"] = json!(source_ref);
        }
        wanted
    }

    fn gitlab_status_applied(&self, auth: &str) -> Result<bool, TransportError> {
        let dest = self.action.destination;
        let report = self.action.report;
        let sha = report.result().tested.commit;
        let repo = dest.repository.replace('/', "%2F");
        let base = format!("{}/api/v4/projects/{repo}", dest.origin);
        let wanted = self.gitlab_wanted();
        let mut list = format!(
            "{base}/repository/commits/{sha}/statuses?name={}&order_by=id&sort=desc",
            report.name().replace('/', "%2F")
        );
        if let Some(source_ref) = &dest.source_ref {
            list.push_str("&ref=");
            list.push_str(&crate::gitlab::segment(source_ref));
        }
        for page in 1.. {
            let url = format!("{list}&per_page=100&page={page}");
            let statuses = self.request("GET", &url, auth, None)?;
            let statuses = array(&statuses)?;
            if let Some(status) = statuses.iter().find(|status| {
                status["name"] == wanted["name"]
                    && (dest.source_ref.is_none() || status["ref"] == wanted["ref"])
            }) {
                return Ok(status["status"] == wanted["state"] && same_details(status, &wanted));
            }
            if statuses.len() < 100 {
                break;
            }
        }
        Ok(false)
    }

    fn forgejo_wanted(&self) -> Value {
        let report = self.action.report;
        let result = report.result();
        json!({
            "context": report.name(),
            "state": match result.conclusion {
                Conclusion::Success => "success",
                Conclusion::Failure => "failure",
                Conclusion::Cancelled => "error",
            },
            "description": self.summary(),
            "target_url": result.log_url,
        })
    }

    fn forgejo_status_applied(&self, auth: &str) -> Result<bool, TransportError> {
        let dest = self.action.destination;
        let sha = self.action.report.result().tested.commit;
        let base = format!("{}/api/v1/repos/{}", dest.origin, dest.repository);
        let wanted = self.forgejo_wanted();
        for page in 1.. {
            let statuses = self.request(
                "GET",
                &format!("{base}/commits/{sha}/statuses?sort=highestindex&limit=50&page={page}"),
                auth,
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
}

impl<T: Transport> ActionTransport for RunnerReportTransport<'_, T> {
    fn permission_allowed(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        self.validate_preview(preview)?;
        let dest = self.action.destination;
        match dest.host {
            Host::GitHub => match self.mint_github_session()? {
                Some(session) => {
                    *self.github_session.borrow_mut() = Some(session);
                    Ok(true)
                }
                None => {
                    *self.github_session.borrow_mut() = None;
                    Ok(false)
                }
            },
            Host::GitLab => {
                let auth = self.gitlab_auth()?;
                let repo = dest.repository.replace('/', "%2F");
                let url = format!("{}/api/v4/projects/{repo}", dest.origin);
                let resp = self.raw_request("GET", &url, &auth, None)?;
                if matches!(resp.status, 401 | 403 | 404) {
                    return Ok(false);
                }
                if !(200..300).contains(&resp.status) {
                    return Err(failed(&format!(
                        "GET runner reporting API returned HTTP {}",
                        resp.status
                    )));
                }
                let project: Value = serde_json::from_str(&resp.body)
                    .map_err(|_| failed("invalid runner reporting API response"))?;
                let project_level = project["permissions"]["project_access"]["access_level"]
                    .as_u64()
                    .unwrap_or(0);
                let group_level = project["permissions"]["group_access"]["access_level"]
                    .as_u64()
                    .unwrap_or(0);
                Ok(project_level >= 30 || group_level >= 30)
            }
            Host::Forgejo => {
                let auth = self.forgejo_auth()?;
                let url = format!("{}/api/v1/repos/{}", dest.origin, dest.repository);
                let resp = self.raw_request("GET", &url, &auth, None)?;
                if matches!(resp.status, 401 | 403 | 404) {
                    return Ok(false);
                }
                if !(200..300).contains(&resp.status) {
                    return Err(failed(&format!(
                        "GET runner reporting API returned HTTP {}",
                        resp.status
                    )));
                }
                let repo: Value = serde_json::from_str(&resp.body)
                    .map_err(|_| failed("invalid runner reporting API response"))?;
                Ok(repo["permissions"]["push"].as_bool() == Some(true)
                    || repo["permissions"]["admin"].as_bool() == Some(true))
            }
        }
    }

    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError> {
        let dest = self.action.destination;
        if repository != dest.repository || target != self.action.target_ref {
            return Err(failed("unexpected runner reporting target"));
        }
        match dest.host {
            Host::GitHub => {
                let (_, token) = self.ensure_github_session()?;
                let auth = format!("Bearer {token}");
                let ref_path = github_ref_path(target);
                let url = format!(
                    "{}/repos/{}/git/ref/{ref_path}",
                    dest.origin, dest.repository
                );
                let response = self.request("GET", &url, &auth, None)?;
                response["object"]["sha"]
                    .as_str()
                    .filter(|sha| !sha.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| failed("GitHub did not return a target revision"))
            }
            Host::GitLab => {
                let auth = self.gitlab_auth()?;
                let repo = dest.repository.replace('/', "%2F");
                let ref_name = dest
                    .source_ref
                    .as_deref()
                    .unwrap_or_else(|| strip_branch_ref(target));
                let url = format!(
                    "{}/api/v4/projects/{repo}/repository/commits/{}",
                    dest.origin,
                    crate::gitlab::segment(ref_name)
                );
                let response = self.request("GET", &url, &auth, None)?;
                response["id"]
                    .as_str()
                    .filter(|sha| !sha.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| failed("GitLab did not return a target revision"))
            }
            Host::Forgejo => {
                let auth = self.forgejo_auth()?;
                let ref_name = strip_branch_ref(target);
                let url = format!(
                    "{}/api/v1/repos/{}/git/commits/{}",
                    dest.origin,
                    dest.repository,
                    crate::gitlab::segment(ref_name)
                );
                let response = self.request("GET", &url, &auth, None)?;
                response["sha"]
                    .as_str()
                    .filter(|sha| !sha.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| failed("Forgejo did not return a target revision"))
            }
        }
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        self.validate_preview(preview)?;
        match self.action.destination.host {
            Host::GitHub => {
                let (app_id, token) = self.ensure_github_session()?;
                let auth = format!("Bearer {token}");
                let Some((_, run)) = self.find_github_check_run(app_id, &auth)? else {
                    return Ok(false);
                };
                let fields = self.github_check_run_fields();
                Ok(github_run_matches(&run, &fields))
            }
            Host::GitLab => {
                let auth = self.gitlab_auth()?;
                self.gitlab_status_applied(&auth)
            }
            Host::Forgejo => {
                let auth = self.forgejo_auth()?;
                self.forgejo_status_applied(&auth)
            }
        }
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        self.validate_preview(preview)?;
        let dest = self.action.destination;
        let report = self.action.report;
        let result = report.result();
        match dest.host {
            Host::GitHub => {
                let (app_id, token) = self.ensure_github_session()?;
                let auth = format!("Bearer {token}");
                let base = format!("{}/repos/{}", dest.origin, dest.repository);
                let fields = self.github_check_run_fields();
                if let Some((id, run)) = self.find_github_check_run(app_id, &auth)? {
                    if github_run_matches(&run, &fields) {
                        return Ok("GitHub check run already up to date".to_owned());
                    }
                    let url = format!("{base}/check-runs/{id}");
                    dispatch.start(|| self.request("PATCH", &url, &auth, Some(&fields)))?;
                    return Ok(format!("updated GitHub check run {id}"));
                }
                let mut create_fields = fields;
                create_fields["head_sha"] = json!(result.tested.commit);
                create_fields["external_id"] = json!(self.action.stream_id());
                let url = format!("{base}/check-runs");
                dispatch.start(|| self.request("POST", &url, &auth, Some(&create_fields)))?;
                Ok(format!("created GitHub check run {}", report.name()))
            }
            Host::GitLab => {
                let auth = self.gitlab_auth()?;
                if self.gitlab_status_applied(&auth)? {
                    return Ok("GitLab commit status already up to date".to_owned());
                }
                let sha = result.tested.commit;
                let repo = dest.repository.replace('/', "%2F");
                let url = format!("{}/api/v4/projects/{repo}/statuses/{sha}", dest.origin);
                let wanted = self.gitlab_wanted();
                dispatch.start(|| self.request("POST", &url, &auth, Some(&wanted)))?;
                Ok(format!("published GitLab commit status {}", report.name()))
            }
            Host::Forgejo => {
                let auth = self.forgejo_auth()?;
                if self.forgejo_status_applied(&auth)? {
                    return Ok("Forgejo commit status already up to date".to_owned());
                }
                let sha = result.tested.commit;
                let url = format!(
                    "{}/api/v1/repos/{}/statuses/{sha}",
                    dest.origin, dest.repository
                );
                let wanted = self.forgejo_wanted();
                dispatch.start(|| self.request("POST", &url, &auth, Some(&wanted)))?;
                Ok(format!("published Forgejo commit status {}", report.name()))
            }
        }
    }
}

pub fn finalize_delivery(
    store: &mut SqliteStore,
    action: &RunnerReportAction<'_>,
    record: &ActionRecord,
) -> Result<Outcome, ReportError> {
    let stream = action.stream_id();
    let attempt = action.report().result().attempt;
    let payload = action.payload_id();
    match ActionState::parse(&record.state) {
        Some(ActionState::Confirmed) => {
            store
                .record_runner_delivery_action(stream, attempt, payload, &record.id)
                .map_err(ReportError::Store)?;
            Ok(Outcome::Delivered)
        }
        Some(ActionState::Superseded) => Ok(Outcome::Superseded),
        Some(ActionState::Refused) => {
            Err(ReportError::Refused(record.outcome.clone().unwrap_or_else(
                || "runner report action refused".to_owned(),
            )))
        }
        Some(ActionState::Unconfirmed | ActionState::NotSent) => {
            store
                .record_runner_delivery_action(stream, attempt, payload, &record.id)
                .map_err(ReportError::Store)?;
            Err(ReportError::Unconfirmed(
                record
                    .outcome
                    .clone()
                    .unwrap_or_else(|| "runner report delivery unconfirmed".to_owned()),
            ))
        }
        _ => Err(ReportError::Action(ActionError::Store(
            StoreError::AutomationStopped,
        ))),
    }
}

pub fn publish<T: Transport>(
    store: &mut SqliteStore,
    transport: T,
    action: &RunnerReportAction<'_>,
    authorization: Authorization<'_>,
    request: &ActionRequest,
    conditions: impl FnMut(&ActionPreview) -> Result<ActionConditions, TransportError>,
) -> Result<Outcome, ReportError> {
    match store
        .check_runner_delivery_attempt(
            action.stream_id(),
            action.report().result().attempt,
            action.payload_id(),
        )
        .map_err(ReportError::Store)?
    {
        StartDelivery::AlreadyDelivered => return Ok(Outcome::AlreadyDelivered),
        StartDelivery::Superseded => return Ok(Outcome::Superseded),
        StartDelivery::Send => {}
    }
    let report_transport =
        RunnerReportTransport::new(transport, action, authorization, &request.preview.account);
    let record = ActionPipeline::new(store, &report_transport)
        .execute(request, conditions)
        .map_err(ReportError::Action)?;
    finalize_delivery(store, action, &record)
}

fn host_label(host: Host) -> &'static str {
    match host {
        Host::GitHub => "github",
        Host::GitLab => "gitlab",
        Host::Forgejo => "forgejo",
    }
}

fn github_ref_path(target: &str) -> String {
    let stripped = if let Some(rest) = target.strip_prefix("refs/remotes/") {
        if let Some((_, branch)) = rest.split_once('/') {
            format!("heads/{branch}")
        } else {
            format!("heads/{rest}")
        }
    } else if let Some(rest) = target.strip_prefix("refs/") {
        rest.to_owned()
    } else {
        format!("heads/{target}")
    };
    stripped
        .split('/')
        .map(crate::gitlab::segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn strip_branch_ref(target: &str) -> &str {
    if let Some(rest) = target.strip_prefix("refs/remotes/") {
        rest.split_once('/').map_or(rest, |(_, branch)| branch)
    } else if let Some(rest) = target.strip_prefix("refs/heads/") {
        rest
    } else {
        target
    }
}

fn github_run_matches(run: &Value, fields: &Value) -> bool {
    run["status"] == fields["status"]
        && run["conclusion"] == fields["conclusion"]
        && run["details_url"] == fields["details_url"]
        && run["output"]["summary"] == fields["output"]["summary"]
}

fn same_details(status: &Value, wanted: &Value) -> bool {
    status["description"] == wanted["description"] && status["target_url"] == wanted["target_url"]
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
