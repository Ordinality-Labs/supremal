//! Forgejo / Gitea `ReviewInboxSource` and `ReviewTransport` implementations.

use std::sync::Mutex;

use forge_core::action::{ActionKind, ActionPreview};
use forge_core::review::{
    AllowedNow, FourFacts, HostSays, ProofVerifies, ReviewAccount, ReviewInboxItem, ReviewItemKind,
    ReviewTarget, SupremalSaw,
};
use serde_json::{Value, json};

use crate::action::Dispatch;
use crate::forgejo::{ForgejoHttpResponse, ForgejoHttpTransport};
use crate::model::{FetchOutcome, TransportError};

use super::{ReviewAction, ReviewInboxSource, ReviewTransport};

pub struct ForgejoReviewInboxSource<T> {
    account: ReviewAccount,
    base_url: String,
    transport: T,
    now_ms: i64,
}

impl<T: ForgejoHttpTransport> ForgejoReviewInboxSource<T> {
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

impl<T: ForgejoHttpTransport> ReviewInboxSource for ForgejoReviewInboxSource<T> {
    fn account(&self) -> &ReviewAccount {
        &self.account
    }

    fn review_inbox(&mut self) -> FetchOutcome<Vec<ReviewInboxItem>> {
        let now_ms = self.now_ms;
        if !self.account.is_complete() {
            return FetchOutcome::Denied {
                message: "incomplete Forgejo review account".to_owned(),
                fetched_at_ms: now_ms,
            };
        }
        let url = format!(
            "{}/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&limit=50",
            self.base_url
        );
        let response = match self.transport.request("GET", &url, None) {
            Ok(resp) => resp,
            Err(err) => return crate::github::outcome_from_transport(err, now_ms),
        };
        if !(200..300).contains(&response.status) {
            return FetchOutcome::Denied {
                message: format!("Forgejo review inbox HTTP {}", response.status),
                fetched_at_ms: now_ms,
            };
        }
        let value: Value = match serde_json::from_str(&response.body) {
            Ok(v) => v,
            Err(_) => {
                return FetchOutcome::Denied {
                    message: "invalid JSON from Forgejo pull request search".to_owned(),
                    fetched_at_ms: now_ms,
                };
            }
        };
        let Some(rows) = value.as_array() else {
            return FetchOutcome::Denied {
                message: "expected JSON array from Forgejo pull request search".to_owned(),
                fetched_at_ms: now_ms,
            };
        };
        let mut items = Vec::new();
        let mut malformed = 0usize;
        for row in rows {
            if let Some(item) = parse_forgejo_inbox_item(&self.account, row, now_ms) {
                items.push(item);
            } else {
                malformed += 1;
            }
        }
        if malformed > 0 {
            return FetchOutcome::Partial {
                value: items,
                reason: format!("skipped {malformed} malformed Forgejo pull request(s)"),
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

fn parse_forgejo_inbox_item(
    account: &ReviewAccount,
    row: &Value,
    now_ms: i64,
) -> Option<ReviewInboxItem> {
    let number = row["number"].as_u64().filter(|n| *n > 0)?;
    let title = row["title"].as_str()?.trim().to_owned();
    let repository = row["repository"]["full_name"]
        .as_str()
        .or_else(|| row["base"]["repo"]["full_name"].as_str())?
        .trim()
        .to_owned();
    let revision = row["head"]["sha"]
        .as_str()
        .or_else(|| row["pull_request"]["head_sha"].as_str())
        .or_else(|| row["updated_at"].as_str())?
        .trim()
        .to_owned();
    if title.is_empty() || repository.is_empty() || revision.is_empty() {
        return None;
    }
    let trunk = row["base"]["sha"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned);
    let change = format!("pull/{number}");
    Some(ReviewInboxItem {
        id: format!("{repository}#{change}"),
        kind: ReviewItemKind::ReviewRequest,
        target: ReviewTarget {
            source: account.clone(),
            repository,
            change,
        },
        title,
        facts: FourFacts {
            host_says: HostSays {
                approval_state: row["state"].as_str().map(ToOwned::to_owned),
                approval_rules: Some("forgejo_branch_protection".to_owned()),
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

pub struct ForgejoReviewTransport<T> {
    account: ReviewAccount,
    base_url: String,
    transport: Mutex<T>,
}

impl<T: ForgejoHttpTransport + Send> ForgejoReviewTransport<T> {
    pub fn new(account: ReviewAccount, base_url: impl Into<String>, transport: T) -> Self {
        Self {
            account,
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            transport: Mutex::new(transport),
        }
    }

    fn get_json(&self, path: &str) -> Result<Value, TransportError> {
        let url = format!("{}/api/v1{path}", self.base_url);
        let response = self
            .transport
            .lock()
            .map_err(|_| TransportError::Failed("Forgejo transport lock poisoned".into()))?
            .request("GET", &url, None)?;
        parse_http_json(response)
    }

    fn write_json(
        &self,
        method: &str,
        path: &str,
        payload: &Value,
        dispatch: Dispatch<'_>,
    ) -> Result<Value, TransportError> {
        let url = format!("{}/api/v1{path}", self.base_url);
        let response = dispatch.start(|| {
            self.transport
                .lock()
                .map_err(|_| TransportError::Failed("Forgejo transport lock poisoned".into()))?
                .request(method, &url, Some(payload))
        })?;
        parse_http_json(response)
    }
}

fn parse_http_json(response: ForgejoHttpResponse) -> Result<Value, TransportError> {
    if !(200..300).contains(&response.status) {
        return Err(TransportError::Failed(format!(
            "Forgejo API HTTP {}",
            response.status
        )));
    }
    if response.body.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&response.body)
        .map_err(|_| TransportError::Failed("invalid JSON from Forgejo API".into()))
}

fn parse_forgejo_target(target: &ReviewTarget) -> Result<(&str, &str, u64), TransportError> {
    let valid_segment = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    let (owner, repo) = target
        .repository
        .split_once('/')
        .filter(|(o, r)| valid_segment(o) && valid_segment(r))
        .ok_or_else(|| TransportError::Failed("expected a Forgejo owner/repository".into()))?;
    let number = target
        .change
        .strip_prefix("pull/")
        .and_then(|n| n.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .ok_or_else(|| TransportError::Failed("expected a pull/<number> change target".into()))?;
    Ok((owner, repo, number))
}

impl<T: ForgejoHttpTransport + Send> ReviewTransport for ForgejoReviewTransport<T> {
    fn account(&self) -> &ReviewAccount {
        &self.account
    }

    fn read_revision(&self, target: &ReviewTarget) -> Result<String, TransportError> {
        let (owner, repo, number) = parse_forgejo_target(target)?;
        let pull = self.get_json(&format!("/repos/{owner}/{repo}/pulls/{number}"))?;
        pull["head"]["sha"]
            .as_str()
            .filter(|sha| !sha.trim().is_empty())
            .map(ToOwned::to_owned)
            .ok_or_else(|| TransportError::Failed("Forgejo pull request missing head sha".into()))
    }

    fn permission_allowed(
        &self,
        target: &ReviewTarget,
        _action: &ReviewAction,
    ) -> Result<bool, TransportError> {
        if target.source != self.account {
            return Ok(false);
        }
        let (owner, repo, _) = parse_forgejo_target(target)?;
        let info = self.get_json(&format!("/repos/{owner}/{repo}"))?;
        let permissions = &info["permissions"];
        Ok(["pull", "push", "admin"]
            .iter()
            .any(|key| permissions[key].as_bool() == Some(true)))
    }

    fn read_effect_applied(
        &self,
        target: &ReviewTarget,
        action: &ReviewAction,
        preview: &ActionPreview,
    ) -> Result<bool, TransportError> {
        let (owner, repo, number) = parse_forgejo_target(target)?;
        match action {
            ReviewAction::Comment { body } | ReviewAction::Reply { body, .. } => {
                let comments =
                    self.get_json(&format!("/repos/{owner}/{repo}/issues/{number}/comments"))?;
                let list = comments.as_array().ok_or_else(|| {
                    TransportError::Failed("invalid Forgejo comments list".into())
                })?;
                Ok(list.iter().any(|c| c["body"].as_str() == Some(body)))
            }
            ReviewAction::ResolveThread { thread } => {
                let review_id = thread
                    .parse::<u64>()
                    .map_err(|_| TransportError::Failed("invalid Forgejo review ID".into()))?;
                let review = self.get_json(&format!(
                    "/repos/{owner}/{repo}/pulls/{number}/reviews/{review_id}"
                ))?;
                Ok(review["dismissed"].as_bool() == Some(true))
            }
            ReviewAction::Approve => {
                let reviews =
                    self.get_json(&format!("/repos/{owner}/{repo}/pulls/{number}/reviews"))?;
                let list = reviews
                    .as_array()
                    .ok_or_else(|| TransportError::Failed("invalid Forgejo reviews list".into()))?;
                Ok(list.iter().any(|r| {
                    r["state"].as_str() == Some("APPROVED")
                        && r["commit_id"].as_str() == Some(preview.expected_revision.as_str())
                }))
            }
            ReviewAction::RequestChanges { body } => {
                let reviews =
                    self.get_json(&format!("/repos/{owner}/{repo}/pulls/{number}/reviews"))?;
                let list = reviews
                    .as_array()
                    .ok_or_else(|| TransportError::Failed("invalid Forgejo reviews list".into()))?;
                Ok(list.iter().any(|r| {
                    r["state"].as_str() == Some("REQUEST_CHANGES")
                        && r["commit_id"].as_str() == Some(preview.expected_revision.as_str())
                        && r["body"].as_str() == Some(body)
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
        let (owner, repo, number) = parse_forgejo_target(target)?;
        match action {
            ReviewAction::Comment { body } => {
                self.write_json(
                    "POST",
                    &format!("/repos/{owner}/{repo}/issues/{number}/comments"),
                    &json!({"body": body}),
                    dispatch,
                )?;
                Ok("comment posted on Forgejo".to_owned())
            }
            ReviewAction::Reply { thread, body } => {
                self.write_json(
                    "POST",
                    &format!("/repos/{owner}/{repo}/issues/{number}/comments"),
                    &json!({"body": body, "reply_to": thread}),
                    dispatch,
                )?;
                Ok(format!("reply posted to Forgejo thread {thread}"))
            }
            ReviewAction::ResolveThread { thread } => {
                let review_id = thread
                    .parse::<u64>()
                    .map_err(|_| TransportError::Failed("invalid Forgejo review ID".into()))?;
                self.write_json(
                    "POST",
                    &format!("/repos/{owner}/{repo}/pulls/{number}/reviews/{review_id}/dismissals"),
                    &json!({"message": "resolved"}),
                    dispatch,
                )?;
                Ok(format!("resolved Forgejo review thread {review_id}"))
            }
            ReviewAction::Approve => {
                self.write_json(
                    "POST",
                    &format!("/repos/{owner}/{repo}/pulls/{number}/reviews"),
                    &json!({
                        "event": "APPROVED",
                        "body": "",
                        "commit_id": preview.expected_revision
                    }),
                    dispatch,
                )?;
                Ok("pull request approved on Forgejo".to_owned())
            }
            ReviewAction::RequestChanges { body } => {
                self.write_json(
                    "POST",
                    &format!("/repos/{owner}/{repo}/pulls/{number}/reviews"),
                    &json!({
                        "event": "REQUEST_CHANGES",
                        "body": body,
                        "commit_id": preview.expected_revision
                    }),
                    dispatch,
                )?;
                Ok("changes requested on Forgejo".to_owned())
            }
        }
    }
}
