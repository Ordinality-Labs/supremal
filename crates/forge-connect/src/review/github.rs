//! Production GitHub review inbox and review action transport via `GhCliTransport`.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_core::action::{ActionKind, ActionPreview};
use forge_core::review::{
    AllowedNow, FourFacts, HostApproval, HostSays, ProofVerifies, ReviewAccount, ReviewInboxItem,
    ReviewItemKind, ReviewTarget, SupremalSaw, build_review_inbox,
};
use serde_json::{Value, json};

use crate::action::Dispatch;
use crate::github::{GhCliTransport, parse_api_response};
use crate::review::{ReviewAction, ReviewInboxSource, ReviewTransport};
use crate::{FetchOutcome, TransportError};

const MAX_INBOX_PAGES: usize = 5;

const REVIEW_SEARCH_QUERY: &str = r#"
query($q: String!, $cursor: String) {
  search(query: $q, type: ISSUE, first: 50, after: $cursor) {
    pageInfo { hasNextPage endCursor }
    nodes {
      ... on PullRequest {
        number
        title
        headRefOid
        baseRefOid
        reviewDecision
        repository { nameWithOwner }
        latestOpinionatedReviews(first: 20) {
          nodes {
            state
            author { login }
          }
        }
        reviewThreads(first: 50) {
          pageInfo { hasNextPage }
          nodes {
            id
            isResolved
          }
        }
      }
    }
  }
}
"#;

const ADD_THREAD_REPLY_MUTATION: &str = r#"
mutation($threadId: ID!, $body: String!) {
  addPullRequestReviewThreadReply(input: { pullRequestReviewThreadId: $threadId, body: $body }) {
    comment { id }
  }
}
"#;

const RESOLVE_THREAD_MUTATION: &str = r#"
mutation($threadId: ID!) {
  resolveReviewThread(input: { threadId: $threadId }) {
    thread { id isResolved }
  }
}
"#;

const READ_THREAD_QUERY: &str = r#"
query($threadId: ID!) {
  node(id: $threadId) {
    ... on PullRequestReviewThread {
      id
      isResolved
      comments(last: 100) {
        nodes {
          body
          author { login }
        }
      }
    }
  }
}
"#;

fn review_account(transport: &GhCliTransport) -> ReviewAccount {
    let account = transport.account();
    ReviewAccount {
        provider: account.provider().to_owned(),
        instance: account.instance().to_owned(),
        account: account.user_id().to_owned(),
    }
}

#[allow(clippy::disallowed_methods)]
fn wall_clock_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Fetches GitHub review requests, open review threads, and mentions for one bound account.
pub struct GhCliReviewInboxSource {
    account: ReviewAccount,
    transport: GhCliTransport,
}

impl GhCliReviewInboxSource {
    pub fn new(transport: GhCliTransport) -> Self {
        Self {
            account: review_account(&transport),
            transport,
        }
    }

    fn graphql(&self, query: &str, variables: Value) -> Result<Value, TransportError> {
        let mut command = self.transport.command(&[
            "api",
            "graphql",
            "--hostname",
            self.transport.account().instance(),
            "--input",
            "-",
        ])?;
        command.stdin(Stdio::piped()).stderr(Stdio::piped());
        let body = json!({ "query": query, "variables": variables }).to_string();
        let output = self
            .transport
            .run_read(&mut command, Some(body.as_bytes()))?;
        let response = parse_api_response(output)?;
        check_graphql_errors(&response)?;
        Ok(response)
    }

    fn fetch_search_pages(
        &self,
        query_text: &str,
    ) -> Result<(Vec<Value>, Option<String>), TransportError> {
        let mut nodes = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_INBOX_PAGES {
            let response = self.graphql(
                REVIEW_SEARCH_QUERY,
                json!({ "q": query_text, "cursor": cursor }),
            )?;
            let search = response
                .get("data")
                .and_then(|d| d.get("search"))
                .ok_or_else(|| failed("missing search data in GitHub GraphQL response"))?;
            let page_nodes = search
                .get("nodes")
                .and_then(Value::as_array)
                .ok_or_else(|| failed("missing search nodes in GitHub GraphQL response"))?;
            nodes.extend(page_nodes.iter().cloned());
            let page_info = &search["pageInfo"];
            let has_next = page_info["hasNextPage"].as_bool().unwrap_or(false);
            if !has_next {
                return Ok((nodes, None));
            }
            let next_cursor = page_info["endCursor"]
                .as_str()
                .filter(|c| !c.is_empty())
                .map(str::to_owned);
            let Some(next_cursor) = next_cursor else {
                return Ok((
                    nodes,
                    Some("GitHub search pagination cursor missing".to_owned()),
                ));
            };
            cursor = Some(next_cursor);
        }
        Ok((
            nodes,
            Some("GitHub review inbox exceeded pagination limit".to_owned()),
        ))
    }
}

impl ReviewInboxSource for GhCliReviewInboxSource {
    fn account(&self) -> &ReviewAccount {
        &self.account
    }

    fn review_inbox(&mut self) -> FetchOutcome<Vec<ReviewInboxItem>> {
        let now_ms = wall_clock_ms();
        if let Err(err) = self.transport.verified_user_login() {
            return outcome_from_error(err, Vec::new(), now_ms);
        }

        let mut items: BTreeMap<String, ReviewInboxItem> = BTreeMap::new();
        let mut partial_reason: Option<String> = None;

        for (query_text, mode) in [
            (
                "is:pr is:open review-requested:@me",
                SearchMode::ReviewRequests,
            ),
            ("is:pr is:open involves:@me", SearchMode::OpenThreads),
            ("is:pr is:open mentions:@me", SearchMode::Mentions),
        ] {
            let (nodes, truncated) = match self.fetch_search_pages(query_text) {
                Ok(result) => result,
                Err(err) => {
                    return outcome_from_error(
                        err,
                        build_review_inbox(items.into_values().collect()),
                        now_ms,
                    );
                }
            };
            if let Some(reason) = truncated {
                partial_reason.get_or_insert(reason);
            }
            for node in &nodes {
                match parse_pull_request_items(&self.account, node, mode, now_ms) {
                    Ok((parsed, threads_truncated)) => {
                        if threads_truncated {
                            partial_reason.get_or_insert_with(|| {
                                "pull request review threads were truncated".to_owned()
                            });
                        }
                        for item in parsed {
                            items.entry(item.id.clone()).or_insert(item);
                        }
                    }
                    Err(err) => {
                        return outcome_from_error(
                            err,
                            build_review_inbox(items.into_values().collect()),
                            now_ms,
                        );
                    }
                }
            }
        }

        let sorted = build_review_inbox(items.into_values().collect());
        if let Some(reason) = partial_reason {
            return FetchOutcome::Partial {
                value: sorted,
                reason,
                fetched_at_ms: now_ms,
            };
        }
        if sorted.is_empty() {
            FetchOutcome::Empty {
                fetched_at_ms: now_ms,
            }
        } else {
            FetchOutcome::Complete {
                value: sorted,
                fetched_at_ms: now_ms,
            }
        }
    }
}

#[derive(Clone, Copy)]
enum SearchMode {
    ReviewRequests,
    OpenThreads,
    Mentions,
}

fn outcome_from_error(
    error: TransportError,
    partial_items: Vec<ReviewInboxItem>,
    fetched_at_ms: i64,
) -> FetchOutcome<Vec<ReviewInboxItem>> {
    match error {
        TransportError::Offline(reason) => FetchOutcome::Partial {
            value: partial_items,
            reason,
            fetched_at_ms,
        },
        TransportError::Failed(message) => {
            if message.to_ascii_lowercase().contains("rate limit") {
                FetchOutcome::RateLimited {
                    remaining: 0,
                    reset_at: None,
                    message,
                    fetched_at_ms,
                }
            } else if message.contains("permanent GitHub user ID")
                || message.contains("credential")
                || message.contains("disconnected")
            {
                FetchOutcome::Denied {
                    message,
                    fetched_at_ms,
                }
            } else {
                FetchOutcome::Partial {
                    value: partial_items,
                    reason: message,
                    fetched_at_ms,
                }
            }
        }
    }
}

fn parse_pull_request_items(
    account: &ReviewAccount,
    node: &Value,
    mode: SearchMode,
    observed_at_ms: i64,
) -> Result<(Vec<ReviewInboxItem>, bool), TransportError> {
    if node.is_null() {
        return Ok((Vec::new(), false));
    }
    let Some(number) = node["number"].as_u64().filter(|n| *n > 0) else {
        return Err(failed(
            "missing pull request number in GitHub search result",
        ));
    };
    let repository = node["repository"]["nameWithOwner"]
        .as_str()
        .filter(|repo| !repo.trim().is_empty())
        .ok_or_else(|| failed("missing repository name in GitHub search result"))?;
    let title = node["title"]
        .as_str()
        .ok_or_else(|| failed("missing pull request title in GitHub search result"))?;
    let revision = node["headRefOid"]
        .as_str()
        .filter(|oid| !oid.trim().is_empty())
        .ok_or_else(|| failed("missing pull request headRefOid in GitHub search result"))?;
    let trunk = node["baseRefOid"]
        .as_str()
        .filter(|oid| !oid.trim().is_empty())
        .map(str::to_owned);
    let approval_state = node["reviewDecision"]
        .as_str()
        .filter(|state| !state.trim().is_empty())
        .map(|state| state.to_ascii_lowercase());

    let change = number.to_string();
    let target = ReviewTarget {
        source: account.clone(),
        repository: repository.to_owned(),
        change: change.clone(),
    };

    let approvals = node["latestOpinionatedReviews"]["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|review| {
            let reviewer = review["author"]["login"].as_str()?;
            let decision = review["state"].as_str()?;
            Some(HostApproval {
                provider: account.provider.clone(),
                instance: account.instance.clone(),
                repository: repository.to_owned(),
                change: change.clone(),
                reviewer: reviewer.to_owned(),
                decision: decision.to_ascii_lowercase(),
            })
        })
        .collect::<Vec<_>>();

    let make_facts = |actions: Vec<ActionKind>| FourFacts {
        host_says: HostSays {
            approval_state: approval_state.clone(),
            approval_rules: None,
        },
        supremal_saw: SupremalSaw {
            revision: revision.to_owned(),
            trunk: trunk.clone(),
            rehearsal: None,
            observed_at_ms,
        },
        proof_verifies: ProofVerifies::Unknown,
        allowed_now: AllowedNow { actions },
    };

    let mut out = Vec::new();
    let mut threads_truncated = false;
    match mode {
        SearchMode::ReviewRequests => {
            out.push(ReviewInboxItem {
                id: format!("review-request:{repository}#{number}"),
                kind: ReviewItemKind::ReviewRequest,
                target,
                title: title.to_owned(),
                facts: make_facts(vec![
                    ActionKind::Comment,
                    ActionKind::ApproveReview,
                    ActionKind::RequestChanges,
                ]),
                approvals,
            });
        }
        SearchMode::Mentions => {
            out.push(ReviewInboxItem {
                id: format!("mention:{repository}#{number}"),
                kind: ReviewItemKind::Mention,
                target,
                title: title.to_owned(),
                facts: make_facts(vec![ActionKind::Comment]),
                approvals,
            });
        }
        SearchMode::OpenThreads => {
            threads_truncated = node["reviewThreads"]["pageInfo"]["hasNextPage"]
                .as_bool()
                .unwrap_or(false);
            if let Some(threads) = node["reviewThreads"]["nodes"].as_array() {
                for thread in threads {
                    if thread["isResolved"].as_bool() == Some(false)
                        && let Some(thread_id) =
                            thread["id"].as_str().filter(|id| !id.trim().is_empty())
                    {
                        out.push(ReviewInboxItem {
                            id: format!("open-thread:{repository}#{number}:{thread_id}"),
                            kind: ReviewItemKind::OpenThread,
                            target: target.clone(),
                            title: title.to_owned(),
                            facts: make_facts(vec![
                                ActionKind::ReplyReview,
                                ActionKind::ResolveThread,
                            ]),
                            approvals: approvals.clone(),
                        });
                    }
                }
            }
        }
    }
    Ok((out, threads_truncated))
}

/// GitHub `ReviewTransport` bound to one profile and permanent account identity.
pub struct GhCliReviewTransport {
    account: ReviewAccount,
    transport: GhCliTransport,
}

impl GhCliReviewTransport {
    pub fn new(transport: GhCliTransport) -> Self {
        Self {
            account: review_account(&transport),
            transport,
        }
    }

    fn validate_target<'a>(
        &self,
        target: &'a ReviewTarget,
    ) -> Result<(&'a str, u64), TransportError> {
        if target.source != self.account {
            return Err(failed("review target account does not match transport"));
        }
        let repo = repository(&target.repository)?;
        let number = pull_number(&target.change)?;
        self.transport.require_repository(repo)?;
        Ok((repo, number))
    }

    fn api_get(&self, endpoint: &str, paginate: bool) -> Result<Value, TransportError> {
        let mut command = self.api_command("GET", endpoint)?;
        if paginate {
            command.args(["--paginate", "--slurp"]);
        }
        parse_api_response(self.transport.run_read(&mut command, None)?)
    }

    fn graphql_read(&self, query: &str, variables: Value) -> Result<Value, TransportError> {
        let mut command = self.transport.command(&[
            "api",
            "graphql",
            "--hostname",
            self.transport.account().instance(),
            "--input",
            "-",
        ])?;
        command.stdin(Stdio::piped()).stderr(Stdio::piped());
        let body = json!({ "query": query, "variables": variables }).to_string();
        let response = parse_api_response(
            self.transport
                .run_read(&mut command, Some(body.as_bytes()))?,
        )?;
        check_graphql_errors(&response)?;
        Ok(response)
    }

    fn api_command(&self, method: &str, endpoint: &str) -> Result<Command, TransportError> {
        let mut command = self.transport.command(&[
            "api",
            "--hostname",
            self.transport.account().instance(),
            "--method",
            method,
            endpoint,
        ])?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Ok(command)
    }

    fn dispatch_json(
        &self,
        mut command: Command,
        payload: &Value,
        dispatch: Dispatch<'_>,
    ) -> Result<Value, TransportError> {
        let body = payload.to_string();
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let child = dispatch.start(|| {
            let mut child = command.spawn().map_err(|error| {
                TransportError::Offline(format!("could not invoke gh: {error}"))
            })?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(body.as_bytes())
                    .map_err(|_| failed("could not write gh request body"))?;
            }
            Ok(child)
        })?;
        let (status, stdout) = dispatch.wait_for_child(child)?;
        if !status.success() {
            return Err(failed("gh api request failed"));
        }
        serde_json::from_slice(&stdout).map_err(|_| failed("invalid JSON from gh api"))
    }
}

impl ReviewTransport for GhCliReviewTransport {
    fn account(&self) -> &ReviewAccount {
        &self.account
    }

    fn read_revision(&self, target: &ReviewTarget) -> Result<String, TransportError> {
        let (repo, number) = self.validate_target(target)?;
        self.transport.verify_login()?;
        let pull = self.api_get(&format!("repos/{repo}/pulls/{number}"), false)?;
        pull["head"]["sha"]
            .as_str()
            .filter(|sha| !sha.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| failed("GitHub did not return a pull request head SHA"))
    }

    fn permission_allowed(
        &self,
        target: &ReviewTarget,
        action: &ReviewAction,
    ) -> Result<bool, TransportError> {
        if target.source != self.account {
            return Ok(false);
        }
        let (repo, _) = self.validate_target(target)?;
        self.transport.verify_login()?;
        let metadata = self.api_get(&format!("repos/{repo}"), false)?;
        if metadata["archived"].as_bool() == Some(true) {
            return Ok(false);
        }
        let permissions = &metadata["permissions"];
        let required: &[&str] = match action {
            ReviewAction::ResolveThread { .. } => &["triage", "push", "maintain", "admin"],
            ReviewAction::Comment { .. }
            | ReviewAction::Reply { .. }
            | ReviewAction::Approve
            | ReviewAction::RequestChanges { .. } => {
                &["pull", "triage", "push", "maintain", "admin"]
            }
        };
        Ok(required
            .iter()
            .any(|key| permissions[key].as_bool() == Some(true)))
    }

    fn read_effect_applied(
        &self,
        target: &ReviewTarget,
        action: &ReviewAction,
        preview: &ActionPreview,
    ) -> Result<bool, TransportError> {
        let (repo, number) = self.validate_target(target)?;
        let expected = action
            .preview(target, &preview.expected_revision, &preview.idempotency_key)
            .map_err(|_| failed("invalid review action preview"))?;
        if preview != &expected {
            return Err(failed("review action preview mismatch"));
        }
        let login = self.transport.verified_user_login()?;
        let user_id = self.transport.account().user_id();

        match action {
            ReviewAction::Comment { body } => {
                let response =
                    self.api_get(&format!("repos/{repo}/issues/{number}/comments"), true)?;
                let pages = response
                    .as_array()
                    .ok_or_else(|| failed("invalid GitHub comments response"))?;
                pages_match(pages, |comment| {
                    let text = comment["body"]
                        .as_str()
                        .ok_or_else(|| failed("missing comment body"))?;
                    Ok(user_matches(&comment["user"], user_id, &login) && text == body)
                })
            }
            ReviewAction::Reply { thread, body } => {
                if let Some(comment_id) = numeric_id(thread) {
                    let response =
                        self.api_get(&format!("repos/{repo}/pulls/{number}/comments"), true)?;
                    let pages = response
                        .as_array()
                        .ok_or_else(|| failed("invalid GitHub review comments response"))?;
                    pages_match(pages, |comment| {
                        let text = comment["body"]
                            .as_str()
                            .ok_or_else(|| failed("missing review comment body"))?;
                        let in_reply_to = comment["in_reply_to_id"].as_u64();
                        Ok(in_reply_to == Some(comment_id)
                            && user_matches(&comment["user"], user_id, &login)
                            && text == body)
                    })
                } else {
                    let response =
                        self.graphql_read(READ_THREAD_QUERY, json!({ "threadId": thread }))?;
                    let comments = response["data"]["node"]["comments"]["nodes"]
                        .as_array()
                        .ok_or_else(|| failed("missing review thread comments"))?;
                    for comment in comments {
                        let text = comment["body"]
                            .as_str()
                            .ok_or_else(|| failed("missing thread comment body"))?;
                        let author = comment["author"]["login"].as_str().unwrap_or_default();
                        if !login.is_empty() && author.eq_ignore_ascii_case(&login) && text == body
                        {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                }
            }
            ReviewAction::ResolveThread { thread } => {
                let response =
                    self.graphql_read(READ_THREAD_QUERY, json!({ "threadId": thread }))?;
                response["data"]["node"]["isResolved"]
                    .as_bool()
                    .ok_or_else(|| failed("missing review thread resolution state"))
            }
            ReviewAction::Approve => {
                let response =
                    self.api_get(&format!("repos/{repo}/pulls/{number}/reviews"), true)?;
                let pages = response
                    .as_array()
                    .ok_or_else(|| failed("invalid GitHub reviews response"))?;
                pages_match(pages, |review| {
                    let state = review["state"]
                        .as_str()
                        .ok_or_else(|| failed("missing review state"))?;
                    let commit_id = review["commit_id"].as_str().unwrap_or_default();
                    Ok(user_matches(&review["user"], user_id, &login)
                        && commit_id == preview.expected_revision
                        && state.eq_ignore_ascii_case("APPROVED"))
                })
            }
            ReviewAction::RequestChanges { body } => {
                let response =
                    self.api_get(&format!("repos/{repo}/pulls/{number}/reviews"), true)?;
                let pages = response
                    .as_array()
                    .ok_or_else(|| failed("invalid GitHub reviews response"))?;
                pages_match(pages, |review| {
                    let state = review["state"]
                        .as_str()
                        .ok_or_else(|| failed("missing review state"))?;
                    let commit_id = review["commit_id"].as_str().unwrap_or_default();
                    let text = review["body"].as_str().unwrap_or_default();
                    Ok(user_matches(&review["user"], user_id, &login)
                        && commit_id == preview.expected_revision
                        && state.eq_ignore_ascii_case("CHANGES_REQUESTED")
                        && text == body)
                })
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
        let (repo, number) = self.validate_target(target)?;
        let expected = action
            .preview(target, &preview.expected_revision, &preview.idempotency_key)
            .map_err(|_| failed("invalid review action preview"))?;
        if preview != &expected {
            return Err(failed("review action preview mismatch"));
        }
        self.transport.verify_login()?;

        match action {
            ReviewAction::Comment { body } => {
                let mut command =
                    self.api_command("POST", &format!("repos/{repo}/issues/{number}/comments"))?;
                command.args(["--input", "-"]);
                let response = self.dispatch_json(command, &json!({ "body": body }), dispatch)?;
                if response["id"].as_u64().is_none() {
                    return Err(failed("GitHub did not confirm the review comment"));
                }
                Ok("review comment posted".to_owned())
            }
            ReviewAction::Reply { thread, body } => {
                if let Some(comment_id) = numeric_id(thread) {
                    let mut command = self.api_command(
                        "POST",
                        &format!("repos/{repo}/pulls/{number}/comments/{comment_id}/replies"),
                    )?;
                    command.args(["--input", "-"]);
                    let response =
                        self.dispatch_json(command, &json!({ "body": body }), dispatch)?;
                    if response["id"].as_u64().is_none() {
                        return Err(failed("GitHub did not confirm the review reply"));
                    }
                } else {
                    let command = self.transport.command(&[
                        "api",
                        "graphql",
                        "--hostname",
                        self.transport.account().instance(),
                        "--input",
                        "-",
                    ])?;
                    let response = self.dispatch_json(
                        command,
                        &json!({
                            "query": ADD_THREAD_REPLY_MUTATION,
                            "variables": { "threadId": thread, "body": body }
                        }),
                        dispatch,
                    )?;
                    check_graphql_errors(&response)?;
                    if response["data"]["addPullRequestReviewThreadReply"]["comment"]["id"]
                        .as_str()
                        .is_none_or(str::is_empty)
                    {
                        return Err(failed("GitHub did not confirm the review thread reply"));
                    }
                }
                Ok(format!("review reply posted on thread {thread}"))
            }
            ReviewAction::ResolveThread { thread } => {
                let command = self.transport.command(&[
                    "api",
                    "graphql",
                    "--hostname",
                    self.transport.account().instance(),
                    "--input",
                    "-",
                ])?;
                let response = self.dispatch_json(
                    command,
                    &json!({
                        "query": RESOLVE_THREAD_MUTATION,
                        "variables": { "threadId": thread }
                    }),
                    dispatch,
                )?;
                check_graphql_errors(&response)?;
                if response["data"]["resolveReviewThread"]["thread"]["isResolved"].as_bool()
                    != Some(true)
                {
                    return Err(failed("GitHub did not confirm thread resolution"));
                }
                Ok(format!("review thread resolved: {thread}"))
            }
            ReviewAction::Approve => {
                let mut command =
                    self.api_command("POST", &format!("repos/{repo}/pulls/{number}/reviews"))?;
                command.args(["--input", "-"]);
                let response = self.dispatch_json(
                    command,
                    &json!({
                        "commit_id": preview.expected_revision,
                        "event": "APPROVE"
                    }),
                    dispatch,
                )?;
                if response["id"].as_u64().is_none()
                    && !response["state"]
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("APPROVED"))
                {
                    return Err(failed("GitHub did not confirm the approval"));
                }
                Ok("pull request approved".to_owned())
            }
            ReviewAction::RequestChanges { body } => {
                let mut command =
                    self.api_command("POST", &format!("repos/{repo}/pulls/{number}/reviews"))?;
                command.args(["--input", "-"]);
                let response = self.dispatch_json(
                    command,
                    &json!({
                        "commit_id": preview.expected_revision,
                        "event": "REQUEST_CHANGES",
                        "body": body
                    }),
                    dispatch,
                )?;
                if response["id"].as_u64().is_none()
                    && !response["state"]
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("CHANGES_REQUESTED"))
                {
                    return Err(failed("GitHub did not confirm requested changes"));
                }
                Ok("changes requested".to_owned())
            }
        }
    }
}

fn check_graphql_errors(response: &Value) -> Result<(), TransportError> {
    if let Some(errors) = response.get("errors").and_then(Value::as_array)
        && !errors.is_empty()
    {
        let first = errors[0]["message"]
            .as_str()
            .unwrap_or("GitHub GraphQL error");
        return Err(failed(first));
    }
    Ok(())
}

fn user_matches(user: &Value, expected_id: &str, expected_login: &str) -> bool {
    if let Some(id) = user["id"].as_u64() {
        return id.to_string() == expected_id;
    }
    !expected_login.is_empty()
        && user["login"]
            .as_str()
            .is_some_and(|login| login.eq_ignore_ascii_case(expected_login))
}

fn pages_match(
    pages: &[Value],
    mut predicate: impl FnMut(&Value) -> Result<bool, TransportError>,
) -> Result<bool, TransportError> {
    if pages.is_empty() {
        return Err(failed("missing GitHub response page"));
    }
    for page in pages {
        let items = page
            .as_array()
            .ok_or_else(|| failed("invalid GitHub response page"))?;
        for item in items {
            if predicate(item)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn repository(value: &str) -> Result<&str, TransportError> {
    fn valid(segment: &str) -> bool {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    }
    if !value
        .split_once('/')
        .is_some_and(|(owner, repo)| valid(owner) && valid(repo))
    {
        return Err(failed("expected a GitHub owner/repository"));
    }
    Ok(value)
}

fn pull_number(change: &str) -> Result<u64, TransportError> {
    let raw = change.strip_prefix("pull/").unwrap_or(change);
    raw.parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .filter(|n| n.to_string() == raw)
        .ok_or_else(|| failed("expected a positive GitHub pull request number"))
}

fn numeric_id(value: &str) -> Option<u64> {
    value
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == value)
}

fn failed(reason: &str) -> TransportError {
    TransportError::Failed(reason.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_review_requests_open_threads_and_mentions_from_graphql_node() {
        let account = ReviewAccount {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "42".into(),
        };
        let node = json!({
            "number": 7,
            "title": "Add review sync",
            "headRefOid": "sha-head",
            "baseRefOid": "sha-base",
            "reviewDecision": "REVIEW_REQUIRED",
            "repository": { "nameWithOwner": "owner/repo" },
            "latestOpinionatedReviews": {
                "nodes": [{ "state": "APPROVED", "author": { "login": "alice" } }]
            },
            "reviewThreads": {
                "pageInfo": { "hasNextPage": false },
                "nodes": [
                    { "id": "PRRT_open", "isResolved": false },
                    { "id": "PRRT_done", "isResolved": true }
                ]
            }
        });
        let (requests, trunc) =
            parse_pull_request_items(&account, &node, SearchMode::ReviewRequests, 100).unwrap();
        assert!(!trunc);
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].kind, ReviewItemKind::ReviewRequest);
        assert_eq!(requests[0].facts.supremal_saw.revision, "sha-head");
        assert_eq!(requests[0].approvals.len(), 1);

        let (threads, trunc) =
            parse_pull_request_items(&account, &node, SearchMode::OpenThreads, 100).unwrap();
        assert!(!trunc);
        assert_eq!(threads.len(), 1);
        assert_eq!(threads[0].kind, ReviewItemKind::OpenThread);
        assert_eq!(threads[0].id, "open-thread:owner/repo#7:PRRT_open");

        let (mentions, _) =
            parse_pull_request_items(&account, &node, SearchMode::Mentions, 100).unwrap();
        assert_eq!(mentions.len(), 1);
        assert_eq!(mentions[0].kind, ReviewItemKind::Mention);
    }

    #[cfg(unix)]
    mod unix_tests {
        use std::collections::BTreeMap;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        use forge_core::account::AccountId;
        use forge_core::action::{ActionActors, ActionClass, ActionState, ActorRole, Grant};
        use forge_core::review::ReviewDraft;
        use forge_store::SqliteStore;
        use forge_store::profile::Profile;

        use super::*;
        use crate::action::{ActionConditions, ActionPipeline, ActionRequest, ActionTransport};
        use crate::credentials::CredentialStore;
        use crate::review::{ReviewExecution, sync_review_inbox};

        #[derive(Default)]
        struct MemoryCredentials(Mutex<BTreeMap<String, String>>);

        impl CredentialStore for MemoryCredentials {
            fn get(&self, key: &str) -> Result<String, TransportError> {
                self.0
                    .lock()
                    .unwrap()
                    .get(key)
                    .cloned()
                    .ok_or_else(|| TransportError::Failed("no test credential".into()))
            }

            fn set(&self, key: &str, token: &str) -> Result<(), TransportError> {
                self.0.lock().unwrap().insert(key.into(), token.into());
                Ok(())
            }

            fn delete(&self, key: &str) -> Result<(), TransportError> {
                self.0.lock().unwrap().remove(key);
                Ok(())
            }
        }

        struct GrantOnlyTransport;

        impl ActionTransport for GrantOnlyTransport {
            fn read_revision(&self, _: &str, _: &str) -> Result<String, TransportError> {
                unreachable!()
            }

            fn read_effect_applied(&self, _: &ActionPreview) -> Result<bool, TransportError> {
                unreachable!()
            }

            fn send(&self, _: &ActionPreview, _: Dispatch<'_>) -> Result<String, TransportError> {
                unreachable!()
            }
        }

        struct Fixture {
            root: PathBuf,
            profile: Profile,
            account: AccountId,
            gh_bin: PathBuf,
            credentials: Arc<MemoryCredentials>,
        }

        impl Fixture {
            fn new(script: &str) -> Self {
                static INDEX: AtomicUsize = AtomicUsize::new(0);
                let root = std::env::temp_dir().join(format!(
                    "sup-gh-review-{}-{}",
                    std::process::id(),
                    INDEX.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir_all(&root).unwrap();
                let profile = Profile::new(&root, "work").unwrap();
                let account = AccountId::new("github", "github.com", "42").unwrap();
                let mut store = SqliteStore::open(profile.database()).unwrap();
                let key = store.prepare_account_credential(&account).unwrap();
                store.activate_account(&account).unwrap();
                store.bind_repository("owner/repo", &account).unwrap();
                let credentials = Arc::new(MemoryCredentials::default());
                credentials.set(&key, "fixture-token").unwrap();
                let gh_bin = root.join("fake-gh");
                fs::write(&gh_bin, script).unwrap();
                fs::set_permissions(&gh_bin, fs::Permissions::from_mode(0o755)).unwrap();
                Self {
                    root,
                    profile,
                    account,
                    gh_bin,
                    credentials,
                }
            }

            fn transport(&self) -> GhCliTransport {
                GhCliTransport::new(self.profile.clone(), self.account.clone())
                    .unwrap()
                    .with_test_backend(self.gh_bin.clone(), self.credentials.clone())
            }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.root);
            }
        }

        #[test]
        fn syncs_github_inbox_and_preserves_items_on_partial_fetch() {
            let script = r#"#!/bin/sh
if [ "$1" = "api" ] && [ "$2" = "--hostname" ] && [ "$4" = "user" ]; then
  echo '{"id":42,"login":"octocat"}'
  exit 0
fi
body="$(cat)"
case "$body" in
  *"review-requested:@me"*)
    echo '{"data":{"search":{"pageInfo":{"hasNextPage":false,"endCursor":null},"nodes":[{"number":11,"title":"Fix queue","headRefOid":"rev11","baseRefOid":"base1","reviewDecision":"REVIEW_REQUIRED","repository":{"nameWithOwner":"owner/repo"},"latestOpinionatedReviews":{"nodes":[]},"reviewThreads":{"pageInfo":{"hasNextPage":false},"nodes":[]}}]}}}'
    ;;
  *"involves:@me"*)
    echo '{"data":{"search":{"pageInfo":{"hasNextPage":false,"endCursor":null},"nodes":[{"number":11,"title":"Fix queue","headRefOid":"rev11","baseRefOid":"base1","reviewDecision":"REVIEW_REQUIRED","repository":{"nameWithOwner":"owner/repo"},"latestOpinionatedReviews":{"nodes":[]},"reviewThreads":{"pageInfo":{"hasNextPage":false},"nodes":[{"id":"PRRT_1","isResolved":false}]}}]}}}'
    ;;
  *"mentions:@me"*)
    echo '{"data":{"search":{"pageInfo":{"hasNextPage":false,"endCursor":null},"nodes":[{"number":12,"title":"Mention PR","headRefOid":"rev12","baseRefOid":"base1","reviewDecision":null,"repository":{"nameWithOwner":"owner/repo"},"latestOpinionatedReviews":{"nodes":[]},"reviewThreads":{"pageInfo":{"hasNextPage":false},"nodes":[]}}]}}}'
    ;;
  *)
    exit 1
    ;;
esac
"#;
            let fixture = Fixture::new(script);
            let mut store = SqliteStore::open(fixture.profile.database()).unwrap();
            let mut source = GhCliReviewInboxSource::new(fixture.transport());
            let outcome = sync_review_inbox(&mut store, &mut source).unwrap();
            assert_eq!(outcome.kind(), "complete");
            let items = store.list_review_items().unwrap();
            assert_eq!(items.len(), 3);
            assert_eq!(items[0].kind, ReviewItemKind::ReviewRequest);
            assert_eq!(items[1].kind, ReviewItemKind::OpenThread);
            assert_eq!(items[2].kind, ReviewItemKind::Mention);

            // Now simulate a failing GraphQL fetch; existing items must NOT be deleted.
            let failing_script = r#"#!/bin/sh
if [ "$1" = "api" ] && [ "$2" = "--hostname" ] && [ "$4" = "user" ]; then
  echo '{"id":42,"login":"octocat"}'
  exit 0
fi
exit 1
"#;
            fs::write(&fixture.gh_bin, failing_script).unwrap();
            let outcome = sync_review_inbox(&mut store, &mut source).unwrap();
            assert_eq!(outcome.kind(), "partial");
            assert_eq!(store.list_review_items().unwrap().len(), 3);
        }

        #[test]
        fn executes_all_five_review_actions_blocks_stale_draft_and_recovers_unconfirmed() {
            let state_dir =
                std::env::temp_dir().join(format!("sup-gh-review-state-{}", std::process::id()));
            let _ = fs::remove_dir_all(&state_dir);
            fs::create_dir_all(&state_dir).unwrap();
            let script = format!(
                r#"#!/bin/sh
STATE="{state}"
if [ "$1" = "api" ] && [ "$2" = "--hostname" ] && [ "$4" = "user" ]; then
  echo '{{"id":42,"login":"octocat"}}'
  exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "graphql" ]; then
  body="$(cat)"
  case "$body" in
    *"addPullRequestReviewThreadReply"*)
      echo "reply" >> "$STATE/calls.log"
      echo '{{"data":{{"addPullRequestReviewThreadReply":{{"comment":{{"id":"PRRC_1"}}}}}}}}'
      exit 0
      ;;
    *"resolveReviewThread"*)
      echo "resolve" >> "$STATE/calls.log"
      echo '{{"data":{{"resolveReviewThread":{{"thread":{{"id":"PRRT_1","isResolved":true}}}}}}}}'
      exit 0
      ;;
    *"PullRequestReviewThread"*)
      echo '{{"data":{{"node":{{"id":"PRRT_1","isResolved":true,"comments":{{"nodes":[{{"body":"reply text","author":{{"login":"octocat"}}}}]}}}}}}}}'
      exit 0
      ;;
  esac
fi
METHOD=""
ENDPOINT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --method) METHOD="$2"; shift 2 ;;
    --hostname) shift 2 ;;
    --paginate|--slurp) shift 1 ;;
    --input) shift 2 ;;
    api) shift 1 ;;
    *) ENDPOINT="$1"; shift 1 ;;
  esac
done
if [ "$METHOD" = "GET" ] && [ "$ENDPOINT" = "repos/owner/repo/pulls/42" ]; then
  echo '{{"head":{{"sha":"sha-current"}}}}'
  exit 0
fi
if [ "$METHOD" = "GET" ] && [ "$ENDPOINT" = "repos/owner/repo" ]; then
  echo '{{"archived":false,"permissions":{{"pull":true,"push":true}}}}'
  exit 0
fi
if [ "$METHOD" = "POST" ] && [ "$ENDPOINT" = "repos/owner/repo/issues/42/comments" ]; then
  cat >/dev/null
  echo "comment" >> "$STATE/calls.log"
  if [ -f "$STATE/drop_first_comment" ]; then
    rm -f "$STATE/drop_first_comment"
    touch "$STATE/comment_applied"
    exit 1
  fi
  touch "$STATE/comment_applied"
  echo '{{"id":101}}'
  exit 0
fi
if [ "$METHOD" = "GET" ] && [ "$ENDPOINT" = "repos/owner/repo/issues/42/comments" ]; then
  if [ -f "$STATE/comment_applied" ]; then
    echo '[[{{"id":101,"body":"hello review","user":{{"id":42,"login":"octocat"}}}}]]'
  else
    echo '[[]]'
  fi
  exit 0
fi
if [ "$METHOD" = "POST" ] && [ "$ENDPOINT" = "repos/owner/repo/pulls/42/reviews" ]; then
  body="$(cat)"
  echo "review" >> "$STATE/calls.log"
  case "$body" in
    *"REQUEST_CHANGES"*)
      echo '{{"id":202,"state":"CHANGES_REQUESTED"}}'
      ;;
    *)
      echo '{{"id":201,"state":"APPROVED"}}'
      ;;
  esac
  exit 0
fi
if [ "$METHOD" = "GET" ] && [ "$ENDPOINT" = "repos/owner/repo/pulls/42/reviews" ]; then
  echo '[[]]'
  exit 0
fi
exit 1
"#,
                state = state_dir.display()
            );
            let fixture = Fixture::new(&script);
            let transport = GhCliReviewTransport::new(fixture.transport());
            let target = ReviewTarget {
                source: transport.account().clone(),
                repository: "owner/repo".into(),
                change: "42".into(),
            };
            let mut store = SqliteStore::open(fixture.profile.database()).unwrap();
            let all_actions = [
                ReviewAction::Comment {
                    body: "hello review".into(),
                },
                ReviewAction::Reply {
                    thread: "PRRT_1".into(),
                    body: "reply text".into(),
                },
                ReviewAction::ResolveThread {
                    thread: "PRRT_1".into(),
                },
                ReviewAction::Approve,
                ReviewAction::RequestChanges {
                    body: "please fix".into(),
                },
            ];
            let grant_preview = all_actions[0]
                .preview(&target, "sha-current", "grant-seed")
                .unwrap();
            ActionPipeline::new(&mut store, &GrantOnlyTransport)
                .create_grant(
                    &Grant {
                        id: "g1".into(),
                        actor: "human".into(),
                        repository: grant_preview.target.repository.clone(),
                        max_class: ActionClass::A1,
                        kinds: all_actions.iter().map(ReviewAction::kind).collect(),
                        expires_at_ms: 1000,
                        rate_limit_count: 20,
                        rate_limit_window_ms: 1000,
                        issued_by: "human".into(),
                        issued_by_role: ActorRole::Human,
                    },
                    10,
                )
                .unwrap();

            let conditions = |_: &ActionPreview| {
                Ok(ActionConditions {
                    now_ms: 10,
                    permission_allowed: true,
                    policy_allowed: true,
                })
            };
            let make_req = |preview: ActionPreview| ActionRequest {
                id: preview.idempotency_key.clone(),
                actors: ActionActors {
                    initiator: "human".into(),
                    executor: "test".into(),
                    agent: None,
                    account: preview.account.clone(),
                },
                preview,
                grant_id: Some("g1".into()),
                approval: None,
            };

            // 1. Interrupted comment send -> Unconfirmed -> read-back confirms without duplicate post.
            fs::write(state_dir.join("drop_first_comment"), b"1").unwrap();
            let comment_req = make_req(
                all_actions[0]
                    .preview(&target, "sha-current", "k-comment")
                    .unwrap(),
            );
            let comment_exec = ReviewExecution {
                target: &target,
                action: &all_actions[0],
                draft_id: None,
            };
            let record = comment_exec
                .execute(&mut store, &transport, &comment_req, conditions)
                .unwrap();
            assert_eq!(record.state, ActionState::Confirmed.as_str());

            // 2. Execute remaining 4 review actions.
            for (idx, action) in all_actions.iter().enumerate().skip(1) {
                let req = make_req(
                    action
                        .preview(&target, "sha-current", &format!("k-{idx}"))
                        .unwrap(),
                );
                let record = ReviewExecution {
                    target: &target,
                    action,
                    draft_id: None,
                }
                .execute(&mut store, &transport, &req, conditions)
                .unwrap();
                assert_eq!(record.state, ActionState::Confirmed.as_str());
            }

            // 3. Stale draft is rejected before sending.
            let stale_draft = ReviewDraft {
                id: "d-stale".into(),
                target: target.clone(),
                revision: "sha-old".into(),
                body: "hello review".into(),
            };
            store.save_review_draft(&stale_draft).unwrap();
            let stale_req = make_req(
                all_actions[0]
                    .preview_draft(&stale_draft, "k-stale")
                    .unwrap(),
            );
            let err = ReviewExecution {
                target: &target,
                action: &all_actions[0],
                draft_id: Some("d-stale"),
            }
            .execute(&mut store, &transport, &stale_req, conditions)
            .unwrap_err();
            assert!(err.to_string().contains("stale review draft"));

            // Verify each of the 5 actions only called POST/mutation once (no duplicates!).
            let calls = fs::read_to_string(state_dir.join("calls.log")).unwrap();
            assert_eq!(calls.lines().count(), 5);
            let _ = fs::remove_dir_all(&state_dir);
        }
    }
}
