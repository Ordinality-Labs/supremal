//! GitLab `ReviewInboxSource` and `ReviewTransport` implementations.

use std::sync::Mutex;

use forge_core::action::{ActionKind, ActionPreview};
use forge_core::review::{
    AllowedNow, FourFacts, HostSays, ProofVerifies, ReviewAccount, ReviewInboxItem, ReviewItemKind,
    ReviewTarget, SupremalSaw,
};
use serde_json::{Value, json};

use crate::action::Dispatch;
use crate::gitlab::{GitLabHttpResponse, GitLabHttpTransport};
use crate::model::{FetchOutcome, TransportError};

use super::{ReviewAction, ReviewInboxSource, ReviewTransport};

pub struct GitLabReviewInboxSource<T> {
    account: ReviewAccount,
    base_url: String,
    transport: T,
    now_ms: i64,
}

impl<T: GitLabHttpTransport> GitLabReviewInboxSource<T> {
    pub fn new(
        account: ReviewAccount,
        base_url: impl Into<String>,
        transport: T,
        now_ms: i64,
    ) -> Self {
        Self {
            account,
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            transport,
            now_ms,
        }
    }
}

impl<T: GitLabHttpTransport> ReviewInboxSource for GitLabReviewInboxSource<T> {
    fn account(&self) -> &ReviewAccount {
        &self.account
    }

    fn review_inbox(&mut self) -> FetchOutcome<Vec<ReviewInboxItem>> {
        let now_ms = self.now_ms;
        if !self.account.is_complete() {
            return FetchOutcome::Denied {
                message: "incomplete GitLab review account".to_owned(),
                fetched_at_ms: now_ms,
            };
        }
        let url = format!(
            "{}/api/v4/merge_requests?state=opened&scope=all&reviewer_username={}&per_page=50",
            self.base_url,
            encode_segment(&self.account.account),
        );
        let response = match self.transport.get(&url) {
            Ok(resp) => resp,
            Err(err) => return crate::github::outcome_from_transport(err, now_ms),
        };
        if !(200..300).contains(&response.status) {
            return FetchOutcome::Denied {
                message: format!("GitLab review inbox HTTP {}", response.status),
                fetched_at_ms: now_ms,
            };
        }
        let value: Value = match serde_json::from_str(&response.body) {
            Ok(v) => v,
            Err(_) => {
                return FetchOutcome::Denied {
                    message: "invalid JSON from GitLab merge requests".to_owned(),
                    fetched_at_ms: now_ms,
                };
            }
        };
        let Some(rows) = value.as_array() else {
            return FetchOutcome::Denied {
                message: "expected JSON array from GitLab merge requests".to_owned(),
                fetched_at_ms: now_ms,
            };
        };
        let mut items = Vec::new();
        let mut malformed = 0usize;
        for row in rows {
            if let Some(item) = parse_mr_inbox_item(&self.account, row, now_ms) {
                items.push(item);
            } else {
                malformed += 1;
            }
        }
        if malformed > 0 {
            return FetchOutcome::Partial {
                value: items,
                reason: format!("skipped {malformed} malformed GitLab merge request(s)"),
                fetched_at_ms: now_ms,
            };
        }
        if items.is_empty() {
            FetchOutcome::Empty {
                fetched_at_ms: now_ms,
            }
        } else {
            FetchOutcome::Complete {
                value: items,
                fetched_at_ms: now_ms,
            }
        }
    }
}

fn parse_mr_inbox_item(
    account: &ReviewAccount,
    row: &Value,
    now_ms: i64,
) -> Option<ReviewInboxItem> {
    let iid = row["iid"].as_u64().filter(|n| *n > 0)?;
    let title = row["title"].as_str()?.trim().to_owned();
    let repository = row["references"]["full"]
        .as_str()
        .and_then(|r| r.split_once('!').map(|(repo, _)| repo))
        .or_else(|| row["path_with_namespace"].as_str())
        .or_else(|| row["project_path"].as_str())?
        .trim()
        .to_owned();
    let revision = row["sha"]
        .as_str()
        .or_else(|| row["diff_refs"]["head_sha"].as_str())?
        .trim()
        .to_owned();
    if title.is_empty() || repository.is_empty() || revision.is_empty() {
        return None;
    }
    let trunk = row["diff_refs"]["base_sha"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned);
    let change = format!("mr/{iid}");
    let blocking_discussions = row["blocking_discussions_resolved"].as_bool() == Some(false);
    Some(ReviewInboxItem {
        id: format!("{repository}#{change}"),
        kind: if blocking_discussions {
            ReviewItemKind::OpenThread
        } else {
            ReviewItemKind::ReviewRequest
        },
        target: ReviewTarget {
            source: account.clone(),
            repository,
            change,
        },
        title,
        facts: FourFacts {
            host_says: HostSays {
                approval_state: row["detailed_merge_status"].as_str().map(ToOwned::to_owned),
                approval_rules: Some("gitlab_approval_rules".to_owned()),
            },
            supremal_saw: SupremalSaw {
                revision,
                trunk,
                rehearsal: None,
                observed_at_ms: now_ms,
            },
            proof_verifies: ProofVerifies::NotRequired,
            allowed_now: AllowedNow {
                actions: vec![
                    ActionKind::Comment,
                    ActionKind::ReplyReview,
                    ActionKind::ResolveThread,
                    ActionKind::ApproveReview,
                    ActionKind::RequestChanges,
                ],
            },
        },
        approvals: Vec::new(),
    })
}

pub struct GitLabReviewTransport<T> {
    account: ReviewAccount,
    base_url: String,
    transport: Mutex<T>,
}

impl<T: GitLabHttpTransport + Send> GitLabReviewTransport<T> {
    pub fn new(account: ReviewAccount, base_url: impl Into<String>, transport: T) -> Self {
        Self {
            account,
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            transport: Mutex::new(transport),
        }
    }

    fn get_json(&self, path: &str) -> Result<Value, TransportError> {
        let url = format!("{}/api/v4{path}", self.base_url);
        let response = self
            .transport
            .lock()
            .map_err(|_| TransportError::Failed("GitLab transport lock poisoned".into()))?
            .get(&url)?;
        parse_http_json(response)
    }

    fn write_json(
        &self,
        method: &str,
        path: &str,
        payload: &Value,
        dispatch: Dispatch<'_>,
    ) -> Result<Value, TransportError> {
        let url = format!("{}/api/v4{path}", self.base_url);
        let body = payload.to_string();
        let response = dispatch.start(|| {
            let mut transport = self
                .transport
                .lock()
                .map_err(|_| TransportError::Failed("GitLab transport lock poisoned".into()))?;
            match method {
                "POST" => transport.post(&url, &body),
                "PUT" => transport.put(&url, &body),
                _ => Err(TransportError::Failed("unsupported HTTP method".into())),
            }
        })?;
        parse_http_json(response)
    }
}

fn parse_http_json(response: GitLabHttpResponse) -> Result<Value, TransportError> {
    if !(200..300).contains(&response.status) {
        return Err(TransportError::Failed(format!(
            "GitLab API HTTP {}",
            response.status
        )));
    }
    serde_json::from_str(&response.body)
        .map_err(|_| TransportError::Failed("invalid JSON from GitLab API".into()))
}

fn parse_gitlab_target(target: &ReviewTarget) -> Result<(String, u64), TransportError> {
    if target.repository.trim().is_empty() {
        return Err(TransportError::Failed("missing GitLab project path".into()));
    }
    let iid = target
        .change
        .strip_prefix("mr/")
        .or_else(|| target.change.strip_prefix('!'))
        .and_then(|n| n.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .ok_or_else(|| TransportError::Failed("expected an mr/<iid> change target".into()))?;
    Ok((encode_segment(&target.repository), iid))
}

fn encode_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl<T: GitLabHttpTransport + Send> ReviewTransport for GitLabReviewTransport<T> {
    fn account(&self) -> &ReviewAccount {
        &self.account
    }

    fn read_revision(&self, target: &ReviewTarget) -> Result<String, TransportError> {
        let (project, iid) = parse_gitlab_target(target)?;
        let mr = self.get_json(&format!("/projects/{project}/merge_requests/{iid}"))?;
        mr["sha"]
            .as_str()
            .or_else(|| mr["diff_refs"]["head_sha"].as_str())
            .filter(|sha| !sha.trim().is_empty())
            .map(ToOwned::to_owned)
            .ok_or_else(|| TransportError::Failed("GitLab MR missing head sha".into()))
    }

    fn permission_allowed(
        &self,
        target: &ReviewTarget,
        _action: &ReviewAction,
    ) -> Result<bool, TransportError> {
        if target.source != self.account {
            return Ok(false);
        }
        let (project, _) = parse_gitlab_target(target)?;
        let info = self.get_json(&format!("/projects/{project}"))?;
        let access = info["permissions"]["project_access"]["access_level"]
            .as_u64()
            .or_else(|| info["permissions"]["group_access"]["access_level"].as_u64())
            .unwrap_or(0);
        Ok(access >= 20)
    }

    fn read_effect_applied(
        &self,
        target: &ReviewTarget,
        action: &ReviewAction,
        preview: &ActionPreview,
    ) -> Result<bool, TransportError> {
        let (project, iid) = parse_gitlab_target(target)?;
        match action {
            ReviewAction::Comment { body } | ReviewAction::RequestChanges { body } => {
                let notes =
                    self.get_json(&format!("/projects/{project}/merge_requests/{iid}/notes"))?;
                let list = notes
                    .as_array()
                    .ok_or_else(|| TransportError::Failed("invalid GitLab notes list".into()))?;
                Ok(list.iter().any(|n| n["body"].as_str() == Some(body)))
            }
            ReviewAction::Reply { thread, body } => {
                let discussion = self.get_json(&format!(
                    "/projects/{project}/merge_requests/{iid}/discussions/{}",
                    encode_segment(thread)
                ))?;
                let notes = discussion["notes"].as_array().ok_or_else(|| {
                    TransportError::Failed("invalid GitLab discussion notes".into())
                })?;
                Ok(notes.iter().any(|n| n["body"].as_str() == Some(body)))
            }
            ReviewAction::ResolveThread { thread } => {
                let discussion = self.get_json(&format!(
                    "/projects/{project}/merge_requests/{iid}/discussions/{}",
                    encode_segment(thread)
                ))?;
                Ok(discussion["notes"].as_array().is_some_and(|notes| {
                    !notes.is_empty() && notes.iter().all(|n| n["resolved"].as_bool() == Some(true))
                }))
            }
            ReviewAction::Approve => {
                let approvals = self.get_json(&format!(
                    "/projects/{project}/merge_requests/{iid}/approvals"
                ))?;
                let sha_matches = approvals["sha"]
                    .as_str()
                    .is_none_or(|sha| sha == preview.expected_revision);
                Ok(sha_matches
                    && approvals["approved_by"].as_array().is_some_and(|users| {
                        users.iter().any(|u| {
                            u["user"]["username"].as_str() == Some(self.account.account.as_str())
                        })
                    }))
            }
        }
    }

    fn send(
        &self,
        target: &ReviewTarget,
        action: &ReviewAction,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        let (project, iid) = parse_gitlab_target(target)?;
        match action {
            ReviewAction::Comment { body } => {
                self.write_json(
                    "POST",
                    &format!("/projects/{project}/merge_requests/{iid}/notes"),
                    &json!({"body": body}),
                    dispatch,
                )?;
                Ok("comment posted on GitLab".to_owned())
            }
            ReviewAction::Reply { thread, body } => {
                self.write_json(
                    "POST",
                    &format!(
                        "/projects/{project}/merge_requests/{iid}/discussions/{}/notes",
                        encode_segment(thread)
                    ),
                    &json!({"body": body}),
                    dispatch,
                )?;
                Ok(format!("reply posted to GitLab discussion {thread}"))
            }
            ReviewAction::ResolveThread { thread } => {
                self.write_json(
                    "PUT",
                    &format!(
                        "/projects/{project}/merge_requests/{iid}/discussions/{}",
                        encode_segment(thread)
                    ),
                    &json!({"resolved": true}),
                    dispatch,
                )?;
                Ok(format!("resolved GitLab discussion {thread}"))
            }
            ReviewAction::Approve => {
                self.write_json(
                    "POST",
                    &format!("/projects/{project}/merge_requests/{iid}/approve"),
                    &json!({"sha": preview.expected_revision}),
                    dispatch,
                )?;
                Ok("merge request approved on GitLab".to_owned())
            }
            ReviewAction::RequestChanges { body } => {
                self.write_json(
                    "POST",
                    &format!("/projects/{project}/merge_requests/{iid}/discussions"),
                    &json!({"body": body}),
                    dispatch,
                )?;
                Ok("changes requested on GitLab".to_owned())
            }
        }
    }
}
