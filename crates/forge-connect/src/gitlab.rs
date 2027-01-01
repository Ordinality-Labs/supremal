//! GitLab REST observations. Provider decisions remain in forge-core.

#[path = "gitlab_http.rs"]
mod http;

use std::collections::{BTreeMap, BTreeSet};

use forge_core::account::AccountId;
use forge_core::action::ActionKind;
use serde_json::Value;

use crate::contract::{
    ActionResult, CapabilityEntry, CapabilityKind, CapabilityReport, CapabilitySupport,
    ChangedPage, Connector, ConnectorAction, ConnectorIdentity, ConnectorRecord, ConnectorScope,
    ListChangedRequest, RecordRef, unsupported_action, valid_identifier,
};
use crate::github::outcome_from_transport;
use crate::{
    CheckEntry, FetchOutcome, ProposalRecord, QueueAttemptRecord, RevisionRecord, TransportError,
    TrunkTip, merge_revisions,
};

pub use http::{CurlGitLabTransport, GitLabHttpResponse, GitLabHttpTransport};

const PAGE_SIZE: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitLabMergeRequest {
    pub proposal: ProposalRecord,
    pub raw_provider: Value,
    pub versions: Vec<Value>,
    /// GitLab discussion objects, including general notes and diff note positions.
    pub discussions: Vec<Value>,
    pub approvals: Option<Value>,
    pub pipelines: Vec<GitLabPipeline>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitLabPipeline {
    pub raw_provider: Value,
    pub jobs: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitLabTrainAttempt {
    pub attempt: QueueAttemptRecord,
    pub raw_provider: Value,
}

pub struct GitLabConnector<T> {
    transport: T,
    base_url: String,
    account: Option<String>,
}

impl<T: GitLabHttpTransport> GitLabConnector<T> {
    pub fn new(
        transport: T,
        base_url: &str,
        account: Option<String>,
    ) -> Result<Self, TransportError> {
        let base_url = base_url.trim_end_matches('/');
        if authority(base_url).is_none()
            || base_url.contains(['?', '#', '\\'])
            || base_url
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            || account.as_deref().is_some_and(|id| !valid_identifier(id))
        {
            return Err(TransportError::Failed(
                "invalid GitLab connector binding".into(),
            ));
        }
        Ok(Self {
            transport,
            base_url: base_url.into(),
            account,
        })
    }

    fn check_scope(&self, scope: &ConnectorScope) -> Result<(), ReadError> {
        let host = scope.host.trim_end_matches('/');
        if (host == self.base_url
            || self
                .base_url
                .split_once("://")
                .is_some_and(|(_, instance)| host == instance))
            && scope.account == self.account
        {
            Ok(())
        } else {
            Err(ReadError::Invalid(
                "scope does not match the configured host and account",
            ))
        }
    }

    fn project_path(&self, scope: &ConnectorScope) -> Result<String, ReadError> {
        self.check_scope(scope)?;
        let project = scope
            .repository
            .as_deref()
            .filter(|project| valid_project(project))
            .ok_or(ReadError::Invalid(
                "select a valid project path or numeric project ID",
            ))?;
        Ok(format!("/projects/{}", segment(project)))
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v4{path}", self.base_url)
    }

    fn response(&mut self, path: &str) -> Result<GitLabHttpResponse, ReadError> {
        self.transport
            .get(&self.url(path))
            .map_err(ReadError::Transport)
    }

    fn object(&mut self, path: &str) -> Result<Value, ReadError> {
        decode_object(self.response(path)?)
    }

    fn project(&mut self, scope: &ConnectorScope) -> Result<(String, Value), ReadError> {
        let mut path = self.project_path(scope)?;
        let mut response = self.response(&path)?;
        if matches!(response.status, 301 | 302 | 307 | 308) {
            let id = response
                .location
                .as_deref()
                .and_then(|location| location.strip_prefix(&self.url("/projects/")))
                .or_else(|| {
                    response
                        .location
                        .as_deref()
                        .and_then(|location| location.strip_prefix("/api/v4/projects/"))
                })
                .and_then(positive_number)
                .ok_or(ReadError::Invalid(
                    "project redirect is not a same-instance numeric project",
                ))?;
            path = format!("/projects/{id}");
            response = self.response(&path)?;
            let project = decode_object(response)?;
            if project["id"].as_u64() != Some(id) {
                return Err(ReadError::Invalid("redirected project ID does not match"));
            }
            return Ok((path, project));
        }
        Ok((path, decode_object(response)?))
    }

    pub fn read_project(&mut self, scope: &ConnectorScope, now_ms: i64) -> FetchOutcome<Value> {
        from_result(self.project(scope).map(|(_, project)| project), now_ms)
    }

    fn page(&mut self, path: &str, page: u64, size: usize) -> Result<Page, ReadError> {
        let separator = if path.contains('?') { '&' } else { '?' };
        let response = self.response(&format!("{path}{separator}per_page={size}&page={page}"))?;
        let values = match decode(&response)? {
            Value::Array(values) => values,
            _ => return Err(ReadError::Invalid("paginated response is not an array")),
        };
        let (next, invalid_cursor) = match response.next_page.as_deref() {
            Some("") => (None, false),
            Some(next) => match positive_number(next).filter(|n| Some(*n) == page.checked_add(1)) {
                Some(next) => (Some(next), false),
                None => (None, true),
            },
            None if values.len() >= size => (page.checked_add(1), page == u64::MAX),
            None => (None, false),
        };
        Ok(Page {
            values,
            next,
            invalid_cursor,
        })
    }

    fn all(
        &mut self,
        path: &str,
        label: &str,
        issues: &mut Vec<String>,
    ) -> Result<Vec<Value>, ReadError> {
        let mut values = Vec::new();
        let mut number = 1;
        loop {
            let page = match self.page(path, number, PAGE_SIZE) {
                Ok(page) => page,
                Err(error) if number == 1 => return Err(error),
                Err(error) => {
                    issues.push(format!("{label}: {}", error.message()));
                    break;
                }
            };
            for value in page.values {
                if value.is_object() {
                    values.push(value);
                } else {
                    issues.push(format!("{label}: invalid row"));
                }
            }
            if page.invalid_cursor {
                issues.push(format!("{label}: invalid next page"));
            }
            let Some(next) = page.next else { break };
            number = next;
        }
        Ok(values)
    }

    fn related(&mut self, path: &str, label: &str, issues: &mut Vec<String>) -> Vec<Value> {
        self.all(path, label, issues).unwrap_or_else(|error| {
            issues.push(format!("{label}: {}", error.message()));
            Vec::new()
        })
    }

    fn pipelines(
        &mut self,
        project: &str,
        project_id: Option<u64>,
        source_project_id: Option<u64>,
        path: &str,
        head_pipeline: Option<&Value>,
        issues: &mut Vec<String>,
    ) -> Vec<GitLabPipeline> {
        let mut rows = self.related(path, "pipelines", issues);
        if let Some(head) = head_pipeline
            && let Some(id) = head["id"].as_u64()
            && !rows.iter().any(|row| row["id"].as_u64() == Some(id))
        {
            rows.push(head.clone());
        }
        rows.into_iter()
            .map(|raw_provider| {
                let owner = raw_provider["project_id"].as_u64();
                let jobs = if let Some(id) = raw_provider["id"].as_u64() {
                    let jobs_project = match owner {
                        Some(owner)
                            if Some(owner) != project_id && Some(owner) == source_project_id =>
                        {
                            Some(format!("/projects/{owner}"))
                        }
                        Some(owner) if project_id.is_some_and(|target| target != owner) => None,
                        _ => Some(project.to_owned()),
                    };
                    match jobs_project {
                        Some(path) => {
                            self.related(&format!("{path}/pipelines/{id}/jobs"), "jobs", issues)
                        }
                        None => {
                            issues.push(
                                "pipeline is outside the selected and source projects".into(),
                            );
                            Vec::new()
                        }
                    }
                } else {
                    issues.push("pipeline is missing its ID".into());
                    Vec::new()
                };
                GitLabPipeline { raw_provider, jobs }
            })
            .collect()
    }

    pub fn read_merge_request(
        &mut self,
        scope: &ConnectorScope,
        iid: u64,
        now_ms: i64,
    ) -> FetchOutcome<GitLabMergeRequest> {
        let (project, raw_provider, data) = match self.merge_request(scope, iid) {
            Ok(value) => value,
            Err(error) => return error.outcome(now_ms),
        };
        let Some(mut proposal) = proposal(&raw_provider) else {
            return ReadError::Invalid("invalid merge request summary").outcome(now_ms);
        };
        proposal.account = self.account.as_deref().and_then(AccountId::parse);
        let mut issues = Vec::new();
        let path = format!("{project}/merge_requests/{iid}");
        let versions = self.related(&format!("{path}/versions"), "versions", &mut issues);
        let discussions = self.related(&format!("{path}/discussions"), "discussions", &mut issues);
        let approvals = match self.object(&format!("{path}/approvals")) {
            Ok(approvals) => Some(approvals),
            Err(error) => {
                issues.push(format!("approvals: {}", error.feature_message("approvals")));
                None
            }
        };
        let before_checks = issues.len();
        let head_pipeline = raw_provider.get("head_pipeline");
        let head_pipeline_id = head_pipeline.and_then(|head| head["id"].as_u64());
        let pipelines = self.pipelines(
            &project,
            data["id"].as_u64(),
            raw_provider["source_project_id"].as_u64(),
            &format!("{path}/pipelines"),
            head_pipeline,
            &mut issues,
        );
        let latest = latest_pipelines(&pipelines, true, head_pipeline_id, &mut issues);
        let head_pipeline_sha = head_pipeline_id.and_then(|id| {
            pipelines
                .iter()
                .map(|pipeline| &pipeline.raw_provider)
                .find(|row| row["id"].as_u64() == Some(id))
                .and_then(|row| field(row, "sha"))
        });
        let checks_complete = before_checks == issues.len();
        let mut ordered_versions: Vec<_> = versions.iter().collect();
        ordered_versions.sort_by_key(|version| version["id"].as_u64());
        for version in ordered_versions {
            if let Some(oid) = field(version, "head_commit_sha") {
                if proposal.head_oid.as_deref() == Some(oid) {
                    continue;
                }
                merge_revisions(
                    &mut proposal.revisions,
                    RevisionRecord {
                        checks: latest.get(oid).cloned().unwrap_or_default(),
                        checks_complete: false,
                        oid: oid.to_owned(),
                        committed_at: None,
                        replaced_by: None,
                    },
                );
            } else {
                issues.push("version is missing its head SHA".into());
            }
        }
        if let Some(oid) = proposal.head_oid.clone() {
            proposal.checks = latest
                .get(head_pipeline_sha.unwrap_or(oid.as_str()))
                .cloned()
                .unwrap_or_default();
            proposal.checks_complete = checks_complete;
            merge_revisions(
                &mut proposal.revisions,
                RevisionRecord {
                    oid,
                    committed_at: None,
                    replaced_by: None,
                    checks: proposal.checks.clone(),
                    checks_complete: proposal.checks_complete,
                },
            );
        }
        finish(
            GitLabMergeRequest {
                proposal,
                raw_provider,
                versions,
                discussions,
                approvals,
                pipelines,
            },
            issues,
            now_ms,
        )
    }

    pub fn read_trunk_tip(
        &mut self,
        scope: &ConnectorScope,
        branch: &str,
        now_ms: i64,
    ) -> FetchOutcome<TrunkTip> {
        if !valid_identifier(branch) || matches!(branch, "." | "..") {
            return ReadError::Invalid("invalid trunk branch").outcome(now_ms);
        }
        let (project, data) = match self.project(scope) {
            Ok(value) => value,
            Err(error) => return error.outcome(now_ms),
        };
        let path = format!("{project}/repository/branches/{}", segment(branch));
        let value = match self.object(&path) {
            Ok(value) => value,
            Err(error) => return error.outcome(now_ms),
        };
        let Some(oid) = field(&value["commit"], "id") else {
            return ReadError::Invalid("branch response is missing its commit ID").outcome(now_ms);
        };
        let mut issues = Vec::new();
        let path = format!(
            "{project}/pipelines?sha={}&ref={}",
            segment(oid),
            segment(branch)
        );
        let pipelines = self.pipelines(
            &project,
            data["id"].as_u64(),
            None,
            &path,
            None,
            &mut issues,
        );
        let checks = latest_pipelines(&pipelines, false, None, &mut issues)
            .remove(oid)
            .unwrap_or_default();
        finish(
            TrunkTip {
                account: self.account.as_deref().and_then(AccountId::parse),
                branch: branch.into(),
                oid: oid.into(),
                committed_at: owned_field(&value["commit"], "committed_date"),
                checks,
                checks_complete: issues.is_empty(),
            },
            issues,
            now_ms,
        )
    }

    fn train_path(&mut self, scope: &ConnectorScope) -> Result<String, ReadError> {
        let (project, data) = self.project(scope)?;
        if data["merge_trains_enabled"] == false {
            return Err(ReadError::Invalid(
                "merge trains are disabled for this project",
            ));
        }
        Ok(format!("{project}/merge_trains"))
    }

    pub fn list_merge_trains(
        &mut self,
        scope: &ConnectorScope,
        now_ms: i64,
    ) -> FetchOutcome<Vec<GitLabTrainAttempt>> {
        let path = match self.train_path(scope) {
            Ok(path) => path,
            Err(error) => return error.outcome(now_ms),
        };
        let mut issues = Vec::new();
        let mut attempts = Vec::new();
        for state in ["active", "complete"] {
            let path = format!("{path}?scope={state}");
            let rows = match self.all(&path, "merge trains", &mut issues) {
                Ok(rows) => rows,
                Err(error) if state == "active" => {
                    return error.feature_outcome("merge trains", now_ms);
                }
                Err(error) => {
                    issues.push(error.feature_message("completed merge trains"));
                    continue;
                }
            };
            for value in rows {
                match train_attempt(value) {
                    Some(attempt) => attempts.push(attempt),
                    None => issues.push("invalid merge train attempt".into()),
                }
            }
        }
        if attempts.is_empty() && issues.is_empty() {
            FetchOutcome::Empty {
                fetched_at_ms: now_ms,
            }
        } else {
            finish(attempts, issues, now_ms)
        }
    }

    pub fn read_merge_train(
        &mut self,
        scope: &ConnectorScope,
        iid: u64,
        now_ms: i64,
    ) -> FetchOutcome<GitLabTrainAttempt> {
        if iid == 0 {
            return ReadError::Invalid("invalid merge request IID").outcome(now_ms);
        }
        let path = match self.train_path(scope) {
            Ok(path) => path,
            Err(error) => return error.feature_outcome("merge trains", now_ms),
        };
        let result = self
            .object(&format!("{path}/merge_requests/{iid}"))
            .and_then(|value| {
                train_attempt(value)
                    .filter(|entry| entry.attempt.pr_number == iid)
                    .ok_or(ReadError::Invalid("invalid merge train attempt"))
            });
        match result {
            Ok(value) => finish(value, Vec::new(), now_ms),
            Err(ReadError::Http(404)) => match self.page(&format!("{path}?scope=active"), 1, 1) {
                Ok(_) => FetchOutcome::Empty {
                    fetched_at_ms: now_ms,
                },
                Err(error) => error.feature_outcome("merge trains", now_ms),
            },
            Err(error) => error.feature_outcome("merge trains", now_ms),
        }
    }

    fn merge_request(
        &mut self,
        scope: &ConnectorScope,
        iid: u64,
    ) -> Result<(String, Value, Value), ReadError> {
        if iid == 0 {
            return Err(ReadError::Invalid("invalid merge request IID"));
        }
        let (project, data) = self.project(scope)?;
        let raw = match self.object(&format!("{project}/merge_requests/{iid}")) {
            Err(ReadError::Http(404))
                if self
                    .page(&format!("{project}/merge_requests"), 1, 1)
                    .is_ok() =>
            {
                return Err(ReadError::Deleted(iid.to_string()));
            }
            result => result?,
        };
        if raw["iid"].as_u64() != Some(iid)
            || raw["target_project_id"]
                .as_u64()
                .zip(data["id"].as_u64())
                .is_some_and(|(target, expected)| target != expected)
        {
            return Err(ReadError::Invalid(
                "merge request is outside the selected project or IID",
            ));
        }
        Ok((project, raw, data))
    }

    /// Submit a batch merge request review using GitLab draft notes + `bulk_publish`,
    /// falling back deterministically to individual discussions/notes when draft notes
    /// are unavailable on the instance.
    pub fn submit_batch_review(
        &mut self,
        scope: &ConnectorScope,
        iid: u64,
        verdict: forge_core::review::ReviewVerdict,
        body: &str,
        comments: &[forge_core::review::ReviewDraftComment],
        expected_head_sha: Option<&str>,
    ) -> Result<Value, TransportError> {
        if iid == 0 {
            return Err(TransportError::Failed("invalid merge request IID".into()));
        }
        let project = self
            .project_path(scope)
            .map_err(|_| TransportError::Failed("invalid GitLab project scope".into()))?;
        let base_mr = format!("{project}/merge_requests/{iid}");
        let mut used_fallback = false;

        if !comments.is_empty() {
            let mut batch_ok = true;
            for item in comments {
                let mut note_payload = serde_json::json!({
                    "note": gitlab_comment_body(item),
                });
                if let Some(line) = item.line {
                    let mut position = serde_json::json!({
                        "position_type": "text",
                        "new_path": item.path,
                        "old_path": item.path,
                    });
                    if let Some(sha) = expected_head_sha {
                        position["head_sha"] = serde_json::json!(sha);
                    }
                    match item.side.unwrap_or(forge_core::diff::CommentSide::New) {
                        forge_core::diff::CommentSide::Old => {
                            position["old_line"] = serde_json::json!(line);
                        }
                        forge_core::diff::CommentSide::New => {
                            position["new_line"] = serde_json::json!(line);
                        }
                    }
                    note_payload["position"] = position;
                }
                let url = self.url(&format!("{base_mr}/draft_notes"));
                let resp = self.transport.post(&url, &note_payload.to_string())?;
                if matches!(resp.status, 404 | 405 | 501) {
                    batch_ok = false;
                    used_fallback = true;
                    break;
                }
                if !(200..300).contains(&resp.status) {
                    return Err(TransportError::Failed(format!(
                        "GitLab draft note failed with HTTP {}",
                        resp.status
                    )));
                }
            }

            if batch_ok {
                let publish_url = self.url(&format!("{base_mr}/draft_notes/bulk_publish"));
                let resp = self.transport.post(&publish_url, "{}")?;
                if matches!(resp.status, 404 | 405 | 501) {
                    used_fallback = true;
                } else if !(200..300).contains(&resp.status) {
                    return Err(TransportError::Failed(format!(
                        "GitLab bulk_publish failed with HTTP {}",
                        resp.status
                    )));
                }
            }

            if used_fallback {
                for item in comments {
                    let disc_url = self.url(&format!("{base_mr}/discussions"));
                    let disc_payload = serde_json::json!({ "body": gitlab_comment_body(item) });
                    let resp = self.transport.post(&disc_url, &disc_payload.to_string())?;
                    if !(200..300).contains(&resp.status) {
                        return Err(TransportError::Failed(format!(
                            "GitLab fallback discussion failed with HTTP {}",
                            resp.status
                        )));
                    }
                }
            }
        }

        if !body.trim().is_empty() {
            let note_url = self.url(&format!("{base_mr}/notes"));
            let resp = self
                .transport
                .post(&note_url, &serde_json::json!({ "body": body }).to_string())?;
            if !(200..300).contains(&resp.status) {
                return Err(TransportError::Failed(format!(
                    "GitLab review note failed with HTTP {}",
                    resp.status
                )));
            }
        }

        if verdict == forge_core::review::ReviewVerdict::Approve {
            let approve_url = self.url(&format!("{base_mr}/approve"));
            let mut approve_payload = serde_json::json!({});
            if let Some(sha) = expected_head_sha {
                approve_payload["sha"] = serde_json::json!(sha);
            }
            let resp = self
                .transport
                .post(&approve_url, &approve_payload.to_string())?;
            if !(200..300).contains(&resp.status) {
                return Err(TransportError::Failed(format!(
                    "GitLab approve failed with HTTP {}",
                    resp.status
                )));
            }
        }

        Ok(serde_json::json!({
            "iid": iid,
            "verdict": verdict.as_str(),
            "comments_submitted": comments.len(),
            "fallback": used_fallback,
        }))
    }
}

fn gitlab_comment_body(item: &forge_core::review::ReviewDraftComment) -> String {
    match (item.start_line, item.line) {
        (Some(start), Some(end)) if start < end => {
            format!("[{}:{start}-{end}]\n{}", item.path, item.body)
        }
        (None, Some(line)) => format!("[{}:{line}]\n{}", item.path, item.body),
        _ => format!("[file: {}]\n{}", item.path, item.body),
    }
}

impl<T: GitLabHttpTransport> Connector for GitLabConnector<T> {
    fn id(&self) -> &str {
        "gitlab"
    }

    fn identify(&mut self, scope: &ConnectorScope, now_ms: i64) -> FetchOutcome<ConnectorIdentity> {
        let result = self.check_scope(scope).and_then(|()| {
            let raw_provider = self.object("/user")?;
            let provider_id = raw_provider["id"]
                .as_u64()
                .filter(|id| *id != 0)
                .ok_or(ReadError::Invalid("user response is missing its ID"))?
                .to_string();
            if self
                .account
                .as_deref()
                .and_then(AccountId::parse)
                .is_some_and(|account| {
                    account.provider() != "gitlab" || account.user_id() != provider_id
                })
            {
                return Err(ReadError::Invalid(
                    "user response does not match the bound account",
                ));
            }
            Ok(ConnectorIdentity {
                provider_id,
                name: owned_field(&raw_provider, "username"),
                raw_provider,
            })
        });
        from_result(result, now_ms)
    }

    fn list_changed(
        &mut self,
        scope: &ConnectorScope,
        request: &ListChangedRequest,
        now_ms: i64,
    ) -> FetchOutcome<ChangedPage> {
        let number = match request.cursor.as_deref() {
            None => 1,
            Some(cursor) => match positive_number(cursor).filter(|n| *n > 1) {
                Some(number) => number,
                None => return ReadError::Invalid("invalid page cursor").outcome(now_ms),
            },
        };
        let (project, data) = match self.project(scope) {
            Ok(value) => value,
            Err(error) => return error.outcome(now_ms),
        };
        let path = format!("{project}/merge_requests?scope=all&order_by=updated_at&sort=desc");
        let page = match self.page(&path, number, PAGE_SIZE) {
            Ok(page) => page,
            Err(error) => return error.outcome(now_ms),
        };
        let mut seen = BTreeSet::new();
        let mut issues = Vec::new();
        let mut records = Vec::new();
        for value in page.values {
            if value["target_project_id"]
                .as_u64()
                .zip(data["id"].as_u64())
                .is_some_and(|(target, expected)| target != expected)
            {
                issues.push("merge request is outside the selected project".into());
                continue;
            }
            match connector_record(value, &data, scope) {
                Some(record) if seen.insert(record.number) => records.push(record),
                _ => issues.push("invalid or duplicate merge request".into()),
            }
        }
        if page.invalid_cursor {
            issues.push("invalid next page".into());
        }
        finish(
            ChangedPage {
                records,
                complete: issues.is_empty() && page.next.is_none(),
                next_cursor: page.next.map(|n| n.to_string()),
            },
            issues,
            now_ms,
        )
    }

    fn read_one(
        &mut self,
        scope: &ConnectorScope,
        target: &RecordRef,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorRecord> {
        let result = positive_number(&target.provider_id)
            .ok_or(ReadError::Invalid("invalid merge request IID"))
            .and_then(|iid| self.merge_request(scope, iid))
            .and_then(|(_, value, project)| {
                connector_record(value, &project, scope)
                    .ok_or(ReadError::Invalid("invalid merge request"))
            });
        from_result(result, now_ms)
    }

    fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport {
        let project = self.project(scope);
        let mut entries = action_entries();
        match project {
            Ok((project, data)) => {
                let related = self
                    .page(&format!("{project}/merge_requests?scope=all"), 1, 1)
                    .and_then(|page| {
                        if page.invalid_cursor {
                            return Err(ReadError::Invalid("invalid merge request pagination"));
                        }
                        match page.values.first() {
                            Some(row) => row["iid"]
                                .as_u64()
                                .filter(|id| *id != 0)
                                .map(Some)
                                .ok_or(ReadError::Invalid("invalid merge request IID")),
                            None => Ok(None),
                        }
                    });
                entries.push(feature(
                    CapabilityKind::ReadChanges,
                    "merge requests",
                    related.as_ref().map(|_| ()).map_err(ReadError::message),
                ));
                let mr = related.map_err(|error| error.message()).and_then(|iid| {
                    iid.map(|iid| format!("{project}/merge_requests/{iid}"))
                        .ok_or_else(|| "no merge request is visible to verify this endpoint".into())
                });
                let reviews = mr.as_ref().map_err(Clone::clone).and_then(|mr| {
                    self.object(&format!("{mr}/approvals"))
                        .map(|_| ())
                        .map_err(|err| err.feature_message("approvals"))
                });
                entries.push(feature(CapabilityKind::Reviews, "approvals", reviews));
                let comments = mr.as_ref().map_err(Clone::clone).and_then(|mr| {
                    self.page(&format!("{mr}/discussions"), 1, 1)
                        .map(|_| ())
                        .map_err(|err| err.feature_message("discussions"))
                });
                entries.push(feature(
                    CapabilityKind::InlineComments,
                    "discussions",
                    comments,
                ));
                let checks = self
                    .page(&format!("{project}/pipelines"), 1, 1)
                    .and_then(|page| match page.values.first() {
                        Some(row) => {
                            let id = row["id"]
                                .as_u64()
                                .ok_or(ReadError::Invalid("pipeline is missing its ID"))?;
                            self.page(&format!("{project}/pipelines/{id}/jobs"), 1, 1)
                                .map(|_| ())
                        }
                        None => Ok(()),
                    })
                    .map_err(|err| err.feature_message("pipelines and jobs"));
                entries.push(feature(
                    CapabilityKind::Checks,
                    "pipelines and jobs",
                    checks,
                ));
                let queue = if data["merge_trains_enabled"] == false {
                    Err("merge trains are disabled for this project".into())
                } else {
                    self.page(&format!("{project}/merge_trains?scope=active"), 1, 1)
                        .map(|_| ())
                        .map_err(|err| err.feature_message("merge trains"))
                };
                entries.push(feature(CapabilityKind::MergeQueue, "merge trains", queue));
                entries.push(CapabilityEntry {
                    capability: CapabilityKind::DiffAndEdit,
                    support: CapabilitySupport::LinkOnly,
                    reason: "use the GitLab merge request page to view or edit changes".into(),
                    missing_permissions: Vec::new(),
                });
            }
            Err(error) => {
                for (kind, name) in [
                    (CapabilityKind::ReadChanges, "merge requests"),
                    (CapabilityKind::Reviews, "approvals"),
                    (CapabilityKind::InlineComments, "discussions"),
                    (CapabilityKind::Checks, "pipelines and jobs"),
                    (CapabilityKind::MergeQueue, "merge trains"),
                    (CapabilityKind::DiffAndEdit, "diff and edit"),
                ] {
                    entries.push(feature(kind, name, Err(error.message())));
                }
            }
        }
        CapabilityReport {
            scope: scope.clone(),
            entries,
        }
    }

    fn act(&mut self, scope: &ConnectorScope, action: &ConnectorAction) -> ActionResult {
        unsupported_action(
            &CapabilityReport {
                scope: scope.clone(),
                entries: action_entries(),
            },
            action,
        )
    }
}

fn action_entries() -> Vec<CapabilityEntry> {
    [
        ActionKind::AddLabel,
        ActionKind::Comment,
        ActionKind::ReplyReview,
        ActionKind::ResolveThread,
        ActionKind::ApproveReview,
        ActionKind::RequestChanges,
        ActionKind::PauseQueue,
        ActionKind::ResumeQueue,
        ActionKind::ChangePriority,
        ActionKind::RerunJob,
        ActionKind::PushBranch,
        ActionKind::OpenOrEditPr,
        ActionKind::Merge,
        ActionKind::Publish,
        ActionKind::Spend,
        ActionKind::ChangePolicy,
        ActionKind::Delete,
        ActionKind::SwitchAuthority,
    ]
    .into_iter()
    .map(|kind| CapabilityEntry {
        capability: CapabilityKind::Act(kind),
        support: CapabilitySupport::Unsupported,
        reason: "the GitLab connector does not dispatch writes".into(),
        missing_permissions: Vec::new(),
    })
    .collect()
}

fn feature(kind: CapabilityKind, feature: &str, result: Result<(), String>) -> CapabilityEntry {
    let (support, reason) = match result {
        Ok(()) => (
            CapabilitySupport::Native,
            format!("GitLab {feature} API is available"),
        ),
        Err(reason) => (CapabilitySupport::Unsupported, reason),
    };
    CapabilityEntry {
        capability: kind,
        support,
        reason,
        missing_permissions: Vec::new(),
    }
}

struct Page {
    values: Vec<Value>,
    next: Option<u64>,
    invalid_cursor: bool,
}

enum ReadError {
    Transport(TransportError),
    Http(u16),
    Invalid(&'static str),
    Deleted(String),
}

impl ReadError {
    fn message(&self) -> String {
        match self {
            Self::Http(status) => format!("GitLab API returned HTTP {status}"),
            Self::Transport(error) => error.to_string(),
            Self::Invalid(reason) => reason.to_string(),
            Self::Deleted(_) => "merge request is no longer visible in the selected project".into(),
        }
    }

    fn feature_message(&self, feature: &str) -> String {
        match self {
            Self::Http(403 | 404 | 405 | 501) => format!(
                "GitLab {feature} API is unavailable for this instance, project, or account ({})",
                self.message()
            ),
            _ => self.message(),
        }
    }

    fn outcome<T>(self, now_ms: i64) -> FetchOutcome<T> {
        let message = self.message();
        self.into_outcome(message, now_ms)
    }

    fn feature_outcome<T>(self, feature: &str, now_ms: i64) -> FetchOutcome<T> {
        let message = self.feature_message(feature);
        self.into_outcome(message, now_ms)
    }

    fn into_outcome<T>(self, message: String, fetched_at_ms: i64) -> FetchOutcome<T> {
        match self {
            Self::Transport(error) => outcome_from_transport(error, fetched_at_ms),
            Self::Http(429) => FetchOutcome::RateLimited {
                remaining: 0,
                reset_at: None,
                message,
                fetched_at_ms,
            },
            Self::Deleted(target) => FetchOutcome::Deleted {
                target,
                message,
                fetched_at_ms,
            },
            _ => FetchOutcome::Denied {
                message,
                fetched_at_ms,
            },
        }
    }
}

fn decode(response: &GitLabHttpResponse) -> Result<Value, ReadError> {
    if !(200..300).contains(&response.status) {
        return Err(ReadError::Http(response.status));
    }
    serde_json::from_str(&response.body).map_err(|_| ReadError::Invalid("invalid GitLab JSON"))
}

fn decode_object(response: GitLabHttpResponse) -> Result<Value, ReadError> {
    let value = decode(&response)?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(ReadError::Invalid("GitLab response is not an object"))
    }
}

fn from_result<T>(result: Result<T, ReadError>, now_ms: i64) -> FetchOutcome<T> {
    match result {
        Ok(value) => finish(value, Vec::new(), now_ms),
        Err(error) => error.outcome(now_ms),
    }
}

fn finish<T>(value: T, issues: Vec<String>, fetched_at_ms: i64) -> FetchOutcome<T> {
    if issues.is_empty() {
        FetchOutcome::Complete {
            value,
            fetched_at_ms,
        }
    } else {
        FetchOutcome::Partial {
            value,
            reason: issues.join("; "),
            fetched_at_ms,
        }
    }
}

fn authority(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split('/').next()?;
    (matches!(scheme, "http" | "https") && !authority.is_empty() && !authority.contains('@'))
        .then_some(authority)
}

fn positive_number(value: &str) -> Option<u64> {
    let parsed = value.parse::<u64>().ok()?;
    (parsed > 0 && value == parsed.to_string()).then_some(parsed)
}

fn valid_project(project: &str) -> bool {
    positive_number(project).is_some()
        || project.contains('/')
            && project.split('/').all(|part| {
                !matches!(part, "" | "." | "..")
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
}

pub(crate) fn segment(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value[key].as_str().filter(|field| !field.is_empty())
}

fn owned_field(value: &Value, key: &str) -> Option<String> {
    field(value, key).map(str::to_owned)
}

fn connector_record(
    raw_provider: Value,
    project: &Value,
    scope: &ConnectorScope,
) -> Option<ConnectorRecord> {
    let number = raw_provider["iid"].as_u64().filter(|iid| *iid != 0)?;
    let selected = scope.repository.as_deref()?;
    let repository = field(project, "path_with_namespace")
        .filter(|path| valid_project(path))
        .unwrap_or(selected);
    let moved = selected.contains('/') && !selected.eq_ignore_ascii_case(repository);
    let transferred = moved
        && match (selected.rsplit_once('/'), repository.rsplit_once('/')) {
            (Some((old, _)), Some((new, _))) => !old.eq_ignore_ascii_case(new),
            _ => true,
        };
    Some(ConnectorRecord {
        provider_id: number.to_string(),
        kind: "merge_request".into(),
        number: Some(number),
        title: owned_field(&raw_provider, "title"),
        state: owned_field(&raw_provider, "state"),
        url: owned_field(&raw_provider, "web_url"),
        updated_at: owned_field(&raw_provider, "updated_at"),
        repository: Some(repository.into()),
        renamed_from: (moved && !transferred).then(|| selected.to_owned()),
        transferred_from: transferred.then(|| selected.to_owned()),
        raw_provider,
    })
}

fn proposal(raw: &Value) -> Option<ProposalRecord> {
    let number = raw["iid"].as_u64()?;
    Some(ProposalRecord {
        account: None,
        provider_id: number.to_string(),
        number,
        title: field(raw, "title")?.into(),
        state: field(raw, "state")?.into(),
        url: field(raw, "web_url")?.into(),
        base_ref: field(raw, "target_branch")?.into(),
        updated_at: field(raw, "updated_at")?.into(),
        head_oid: owned_field(raw, "sha").or_else(|| owned_field(&raw["diff_refs"], "head_sha")),
        checks: Vec::new(),
        checks_complete: false,
        revisions: Vec::new(),
    })
}

fn latest_pipelines<'a>(
    pipelines: &'a [GitLabPipeline],
    prefer_merge_requests: bool,
    head_pipeline_id: Option<u64>,
    issues: &mut Vec<String>,
) -> BTreeMap<&'a str, Vec<CheckEntry>> {
    let mut latest = BTreeMap::new();
    for pipeline in pipelines {
        let raw = &pipeline.raw_provider;
        let Some((oid, id)) = field(raw, "sha").zip(raw["id"].as_u64()) else {
            issues.push("pipeline is missing its SHA or ID".into());
            continue;
        };
        let priority = if Some(id) == head_pipeline_id {
            2
        } else if prefer_merge_requests
            && (raw["source"] == "merge_request_event"
                || field(raw, "ref").is_some_and(|r| r.starts_with("refs/merge-requests/")))
        {
            1
        } else {
            0
        };
        let rank = (priority, id);
        let best = latest.entry(oid).or_insert((rank, pipeline));
        if rank > best.0 {
            *best = (rank, pipeline);
        }
    }
    latest
        .into_iter()
        .map(|(oid, (_, pipeline))| {
            let mut checks = Vec::new();
            if let Some(check) = check(&pipeline.raw_provider, Some("pipeline")) {
                checks.push(check);
            } else {
                issues.push("pipeline is missing its status".into());
            }
            for job in &pipeline.jobs {
                match check(job, None) {
                    Some(check) => checks.push(check),
                    None => issues.push("job is missing its name or status".into()),
                }
            }
            (oid, checks)
        })
        .collect()
}

fn check(raw: &Value, fallback_name: Option<&str>) -> Option<CheckEntry> {
    let name = field(raw, "name").or(fallback_name)?;
    let state = field(raw, "status")?;
    let (status, conclusion) = match state {
        "success" => ("COMPLETED", Some("SUCCESS")),
        "failed" => ("COMPLETED", Some("FAILURE")),
        "canceled" => ("COMPLETED", Some("CANCELLED")),
        "skipped" => ("COMPLETED", Some("SKIPPED")),
        "running" => ("IN_PROGRESS", None),
        "created" | "waiting_for_resource" | "preparing" | "pending" | "scheduled" => {
            ("QUEUED", None)
        }
        _ => (state, None),
    };
    // An optional failed job is not evidence that the pipeline failed.
    let conclusion = if state == "failed" && raw["allow_failure"] == true {
        Some("NEUTRAL")
    } else {
        conclusion
    };
    Some(CheckEntry {
        name: name.into(),
        title: None,
        status: Some(status.into()),
        conclusion: conclusion.map(str::to_owned),
        started_at: owned_field(raw, "started_at"),
        completed_at: owned_field(raw, "finished_at"),
    })
}

fn train_attempt(raw_provider: Value) -> Option<GitLabTrainAttempt> {
    let pr_number = raw_provider["merge_request"]["iid"]
        .as_u64()
        .filter(|iid| *iid > 0)?;
    let attempt = QueueAttemptRecord {
        pr_number,
        entered_at: owned_field(&raw_provider, "created_at"),
        left_at: owned_field(&raw_provider, "merged_at"),
        reason_raw: field(&raw_provider, "status")?.into(),
        batch_number: raw_provider["id"].as_u64(),
    };
    Some(GitLabTrainAttempt {
        attempt,
        raw_provider,
    })
}
