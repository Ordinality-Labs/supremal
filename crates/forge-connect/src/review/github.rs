//! GitHub `ReviewInboxSource` and `ReviewTransport` implementations.

use std::io::Write;
use std::process::{Command, Stdio};

use forge_core::action::{ActionKind, ActionPreview};
use forge_core::review::{
    AllowedNow, FourFacts, HostApproval, HostSays, ProofVerifies, ReviewAccount, ReviewInboxItem,
    ReviewItemKind, ReviewTarget, SupremalSaw,
};
use serde_json::{Value, json};

use crate::action::Dispatch;
use crate::github::GhCliTransport;
use crate::model::{
    FetchOutcome, GraphQlTransport, RateBudget, RateLimitSnapshot, RequestPriority, TransportError,
};

use super::{ReviewAction, ReviewInboxSource, ReviewTransport};

const REVIEW_INBOX_QUERY: &str = r#"
query {
  search(query: "is:pr is:open review-requested:@me", type: ISSUE, first: 50) {
    nodes {
      ... on PullRequest {
        number
        title
        headRefOid
        baseRefOid
        reviewDecision
        repository { nameWithOwner }
        reviews(last: 20) {
          nodes {
            author { login }
            state
          }
        }
        reviewThreads(first: 20) {
          nodes { isResolved }
        }
      }
    }
  }
  rateLimit {
    remaining
    limit
    resetAt
    cost
  }
}
"#;

pub struct GitHubReviewInboxSource<T> {
    account: ReviewAccount,
    transport: T,
    budget: RateBudget,
    now_ms: i64,
}

impl<T: GraphQlTransport> GitHubReviewInboxSource<T> {
    pub fn new(account: ReviewAccount, transport: T, budget: RateBudget, now_ms: i64) -> Self {
        Self {
            account,
            transport,
            budget,
            now_ms,
        }
    }

    pub fn with_now_ms(mut self, now_ms: i64) -> Self {
        self.now_ms = now_ms;
        self
    }

    pub fn into_inner(self) -> T {
        self.transport
    }
}

impl<T: GraphQlTransport> ReviewInboxSource for GitHubReviewInboxSource<T> {
    fn account(&self) -> &ReviewAccount {
        &self.account
    }

    fn review_inbox(&mut self) -> FetchOutcome<Vec<ReviewInboxItem>> {
        let now_ms = self.now_ms;
        if !self.account.is_complete() {
            return FetchOutcome::Denied {
                message: "incomplete GitHub review account".to_owned(),
                fetched_at_ms: now_ms,
            };
        }
        if !self
            .budget
            .can_spend_for(1, RequestPriority::Foreground, now_ms)
        {
            return FetchOutcome::RateLimited {
                remaining: self.budget.last_remaining().unwrap_or(0),
                reset_at: self.budget.reset_at_ms().map(|ms| ms.to_string()),
                message: "GitHub API rate budget exhausted".to_owned(),
                fetched_at_ms: now_ms,
            };
        }
        let raw = match self.transport.execute(REVIEW_INBOX_QUERY) {
            Ok(raw) => raw,
            Err(err) => return crate::github::outcome_from_transport(err, now_ms),
        };
        let value: Value = match serde_json::from_str(&raw) {
            Ok(value) => value,
            Err(_) => {
                return FetchOutcome::Denied {
                    message: "invalid JSON from GitHub review inbox query".to_owned(),
                    fetched_at_ms: now_ms,
                };
            }
        };
        if let Some(rl) = value["data"]["rateLimit"].as_object() {
            let snap = RateLimitSnapshot {
                remaining: rl.get("remaining").and_then(Value::as_u64).unwrap_or(0) as u32,
                limit: rl.get("limit").and_then(Value::as_u64).unwrap_or(0) as u32,
                cost: rl.get("cost").and_then(Value::as_u64).unwrap_or(1) as u32,
                reset_at: rl
                    .get("resetAt")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            };
            self.budget.record(&snap, now_ms);
        }
        if let Some(errors) = value["errors"].as_array()
            && !errors.is_empty()
        {
            let reason = errors
                .iter()
                .filter_map(|e| e["message"].as_str())
                .collect::<Vec<_>>()
                .join("; ");
            return FetchOutcome::Denied {
                message: if reason.is_empty() {
                    "GitHub GraphQL error".to_owned()
                } else {
                    reason
                },
                fetched_at_ms: now_ms,
            };
        }
        let Some(nodes) = value["data"]["search"]["nodes"].as_array() else {
            return FetchOutcome::Denied {
                message: "GitHub review inbox response missing search nodes".to_owned(),
                fetched_at_ms: now_ms,
            };
        };
        let mut items = Vec::new();
        let mut malformed = 0usize;
        for node in nodes {
            if let Some(item) = parse_pr_inbox_item(&self.account, node, now_ms) {
                items.push(item);
            } else {
                malformed += 1;
            }
        }
        if malformed > 0 {
            return FetchOutcome::Partial {
                value: items,
                reason: format!("skipped {malformed} malformed GitHub review item(s)"),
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

fn parse_pr_inbox_item(
    account: &ReviewAccount,
    node: &Value,
    now_ms: i64,
) -> Option<ReviewInboxItem> {
    let number = node["number"].as_u64().filter(|n| *n > 0)?;
    let title = node["title"].as_str()?.trim().to_owned();
    let repository = node["repository"]["nameWithOwner"]
        .as_str()?
        .trim()
        .to_owned();
    let revision = node["headRefOid"].as_str()?.trim().to_owned();
    if title.is_empty() || repository.is_empty() || revision.is_empty() {
        return None;
    }
    let trunk = node["baseRefOid"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned);
    let approval_state = node["reviewDecision"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_ascii_lowercase());
    let has_open_thread = node["reviewThreads"]["nodes"]
        .as_array()
        .is_some_and(|threads| {
            threads
                .iter()
                .any(|t| t["isResolved"].as_bool() == Some(false))
        });
    let kind = if has_open_thread {
        ReviewItemKind::OpenThread
    } else {
        ReviewItemKind::ReviewRequest
    };
    let change = format!("pull/{number}");
    let approvals = node["reviews"]["nodes"]
        .as_array()
        .map(|reviews| {
            reviews
                .iter()
                .filter_map(|review| {
                    let reviewer = review["author"]["login"].as_str()?.trim().to_owned();
                    let decision = review["state"].as_str()?.trim().to_ascii_lowercase();
                    if reviewer.is_empty() || decision.is_empty() {
                        return None;
                    }
                    Some(HostApproval {
                        provider: account.provider.clone(),
                        instance: account.instance.clone(),
                        repository: repository.clone(),
                        change: change.clone(),
                        reviewer,
                        decision,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Some(ReviewInboxItem {
        id: format!("{repository}#{change}"),
        kind,
        target: ReviewTarget {
            source: account.clone(),
            repository,
            change,
        },
        title,
        facts: FourFacts {
            host_says: HostSays {
                approval_state,
                approval_rules: Some("github_branch_protection".to_owned()),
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
        approvals,
    })
}

/// Low-level GitHub REST + GraphQL interface for [`GitHubReviewTransport`].
pub trait GitHubReviewApi: Send + Sync {
    fn get(&self, endpoint: &str) -> Result<Value, TransportError>;
    fn post(
        &self,
        endpoint: &str,
        payload: &Value,
        dispatch: Option<Dispatch<'_>>,
    ) -> Result<Value, TransportError>;
    fn graphql(
        &self,
        query: &str,
        variables: &Value,
        dispatch: Option<Dispatch<'_>>,
    ) -> Result<Value, TransportError>;
}

/// Production [`GitHubReviewApi`] backed by an isolated `gh` CLI transport.
pub struct GhCliReviewApi {
    transport: GhCliTransport,
}

impl GhCliReviewApi {
    pub fn new(transport: GhCliTransport) -> Self {
        Self { transport }
    }

    fn command(&self, method: &str, endpoint: &str) -> Result<Command, TransportError> {
        let mut command = self.transport.command(&[
            "api",
            "--hostname",
            self.transport.account().instance(),
            "--method",
            method,
            endpoint,
        ])?;
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        Ok(command)
    }

    fn run_with_body(
        &self,
        method: &str,
        endpoint: &str,
        body: Option<&Value>,
        dispatch: Option<Dispatch<'_>>,
    ) -> Result<Value, TransportError> {
        self.transport.verify_login()?;
        let mut command = self.command(method, endpoint)?;
        if body.is_some() {
            command.args(["--input", "-"]);
        } else {
            command.stdin(Stdio::null());
        }
        let spawn = |cmd: &mut Command| -> Result<std::process::Child, TransportError> {
            cmd.spawn()
                .map_err(|err| TransportError::Offline(format!("could not invoke gh: {err}")))
        };
        let mut child = match &dispatch {
            Some(d) => d.start(|| spawn(&mut command))?,
            None => spawn(&mut command)?,
        };
        if let Some(payload) = body
            && let Some(mut stdin) = child.stdin.take()
        {
            let encoded = serde_json::to_vec(payload)
                .map_err(|_| TransportError::Failed("could not serialize JSON payload".into()))?;
            stdin
                .write_all(&encoded)
                .map_err(|_| TransportError::Failed("could not write gh stdin".into()))?;
        }
        let (status, stdout) = match dispatch {
            Some(d) => d.wait_for_child(child)?,
            None => {
                let output = child
                    .wait_with_output()
                    .map_err(|_| TransportError::Failed("could not wait for gh".into()))?;
                (output.status, output.stdout)
            }
        };
        if !status.success() {
            return Err(TransportError::Failed("gh api request failed".into()));
        }
        serde_json::from_slice(&stdout)
            .map_err(|_| TransportError::Failed("invalid JSON from gh api".into()))
    }
}

impl GitHubReviewApi for GhCliReviewApi {
    fn get(&self, endpoint: &str) -> Result<Value, TransportError> {
        self.run_with_body("GET", endpoint, None, None)
    }

    fn post(
        &self,
        endpoint: &str,
        payload: &Value,
        dispatch: Option<Dispatch<'_>>,
    ) -> Result<Value, TransportError> {
        self.run_with_body("POST", endpoint, Some(payload), dispatch)
    }

    fn graphql(
        &self,
        query: &str,
        variables: &Value,
        dispatch: Option<Dispatch<'_>>,
    ) -> Result<Value, TransportError> {
        self.run_with_body(
            "POST",
            "graphql",
            Some(&json!({"query": query, "variables": variables})),
            dispatch,
        )
    }
}

pub struct GitHubReviewTransport<A> {
    account: ReviewAccount,
    api: A,
}

impl<A: GitHubReviewApi> GitHubReviewTransport<A> {
    pub fn new(account: ReviewAccount, api: A) -> Self {
        Self { account, api }
    }
}

impl GitHubReviewTransport<GhCliReviewApi> {
    pub fn from_gh_cli(transport: GhCliTransport) -> Self {
        let account_id = transport.account();
        let account = ReviewAccount {
            provider: account_id.provider().to_owned(),
            instance: account_id.instance().to_owned(),
            account: account_id.to_string(),
        };
        Self {
            account,
            api: GhCliReviewApi::new(transport),
        }
    }
}

fn parse_github_target(target: &ReviewTarget) -> Result<(&str, u64), TransportError> {
    let valid_segment = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    if !target
        .repository
        .split_once('/')
        .is_some_and(|(owner, repo)| valid_segment(owner) && valid_segment(repo))
    {
        return Err(TransportError::Failed(
            "expected a GitHub owner/repository".into(),
        ));
    }
    let number = target
        .change
        .strip_prefix("pull/")
        .and_then(|n| n.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .ok_or_else(|| TransportError::Failed("expected a pull/<number> change target".into()))?;
    Ok((&target.repository, number))
}

impl<A: GitHubReviewApi> ReviewTransport for GitHubReviewTransport<A> {
    fn account(&self) -> &ReviewAccount {
        &self.account
    }

    fn read_revision(&self, target: &ReviewTarget) -> Result<String, TransportError> {
        let (repo, number) = parse_github_target(target)?;
        let pull = self.api.get(&format!("repos/{repo}/pulls/{number}"))?;
        pull["head"]["sha"]
            .as_str()
            .filter(|sha| !sha.trim().is_empty())
            .map(ToOwned::to_owned)
            .ok_or_else(|| TransportError::Failed("GitHub pull request missing head sha".into()))
    }

    fn permission_allowed(
        &self,
        target: &ReviewTarget,
        _action: &ReviewAction,
    ) -> Result<bool, TransportError> {
        if target.source != self.account {
            return Ok(false);
        }
        let (repo, _) = parse_github_target(target)?;
        let info = self.api.get(&format!("repos/{repo}"))?;
        let permissions = &info["permissions"];
        Ok(["pull", "triage", "push", "maintain", "admin"]
            .iter()
            .any(|key| permissions[key].as_bool() == Some(true)))
    }

    fn read_effect_applied(
        &self,
        target: &ReviewTarget,
        action: &ReviewAction,
        preview: &ActionPreview,
    ) -> Result<bool, TransportError> {
        let (repo, number) = parse_github_target(target)?;
        match action {
            ReviewAction::Comment { body } => {
                let comments = self
                    .api
                    .get(&format!("repos/{repo}/issues/{number}/comments"))?;
                let list = comments
                    .as_array()
                    .ok_or_else(|| TransportError::Failed("invalid GitHub comments list".into()))?;
                Ok(list.iter().any(|c| c["body"].as_str() == Some(body)))
            }
            ReviewAction::Reply { thread, body } => {
                let comments = self
                    .api
                    .get(&format!("repos/{repo}/pulls/{number}/comments"))?;
                let list = comments.as_array().ok_or_else(|| {
                    TransportError::Failed("invalid GitHub pull comments list".into())
                })?;
                Ok(list.iter().any(|c| {
                    c["body"].as_str() == Some(body)
                        && c["in_reply_to_id"]
                            .as_u64()
                            .map(|id| id.to_string())
                            .or_else(|| c["in_reply_to_id"].as_str().map(ToOwned::to_owned))
                            .as_deref()
                            == Some(thread.as_str())
                }))
            }
            ReviewAction::ResolveThread { thread } => {
                let response = self.api.graphql(
                    "query($id: ID!) { node(id: $id) { ... on PullRequestReviewThread { isResolved } } }",
                    &json!({"id": thread}),
                    None,
                )?;
                Ok(response["data"]["node"]["isResolved"].as_bool() == Some(true))
            }
            ReviewAction::Approve => {
                let reviews = self
                    .api
                    .get(&format!("repos/{repo}/pulls/{number}/reviews"))?;
                let list = reviews
                    .as_array()
                    .ok_or_else(|| TransportError::Failed("invalid GitHub reviews list".into()))?;
                Ok(list.iter().any(|r| {
                    r["state"].as_str() == Some("APPROVED")
                        && r["commit_id"].as_str() == Some(preview.expected_revision.as_str())
                }))
            }
            ReviewAction::RequestChanges { body } => {
                let reviews = self
                    .api
                    .get(&format!("repos/{repo}/pulls/{number}/reviews"))?;
                let list = reviews
                    .as_array()
                    .ok_or_else(|| TransportError::Failed("invalid GitHub reviews list".into()))?;
                Ok(list.iter().any(|r| {
                    r["state"].as_str() == Some("CHANGES_REQUESTED")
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
        let (repo, number) = parse_github_target(target)?;
        match action {
            ReviewAction::Comment { body } => {
                self.api.post(
                    &format!("repos/{repo}/issues/{number}/comments"),
                    &json!({"body": body}),
                    Some(dispatch),
                )?;
                Ok("comment posted on GitHub".to_owned())
            }
            ReviewAction::Reply { thread, body } => {
                let thread_id = thread.parse::<u64>().map_err(|_| {
                    TransportError::Failed("invalid GitHub comment thread ID".into())
                })?;
                self.api.post(
                    &format!("repos/{repo}/pulls/{number}/comments/{thread_id}/replies"),
                    &json!({"body": body}),
                    Some(dispatch),
                )?;
                Ok(format!("reply posted to thread {thread_id}"))
            }
            ReviewAction::ResolveThread { thread } => {
                let response = self.api.graphql(
                    "mutation($id: ID!) { resolveReviewThread(input: { threadId: $id }) { thread { id isResolved } } }",
                    &json!({"id": thread}),
                    Some(dispatch),
                )?;
                if response["data"]["resolveReviewThread"]["thread"]["isResolved"].as_bool()
                    != Some(true)
                {
                    return Err(TransportError::Failed(
                        "GitHub did not confirm thread resolution".into(),
                    ));
                }
                Ok(format!("resolved review thread {thread}"))
            }
            ReviewAction::Approve => {
                self.api.post(
                    &format!("repos/{repo}/pulls/{number}/reviews"),
                    &json!({"event": "APPROVE", "commit_id": preview.expected_revision}),
                    Some(dispatch),
                )?;
                Ok("pull request approved on GitHub".to_owned())
            }
            ReviewAction::RequestChanges { body } => {
                self.api.post(
                    &format!("repos/{repo}/pulls/{number}/reviews"),
                    &json!({
                        "event": "REQUEST_CHANGES",
                        "body": body,
                        "commit_id": preview.expected_revision
                    }),
                    Some(dispatch),
                )?;
                Ok("changes requested on GitHub".to_owned())
            }
        }
    }
}
