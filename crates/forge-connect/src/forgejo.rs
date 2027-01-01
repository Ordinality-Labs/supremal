//! Forgejo and Gitea REST connector.

pub(crate) mod http;

use std::collections::BTreeSet;

use forge_core::account::AccountId;
use forge_core::action::ActionKind;
use serde_json::{Value, json};

use crate::contract::{
    ActionResult, CapabilityEntry, CapabilityKind, CapabilityReport, CapabilitySupport,
    ChangedPage, Connector, ConnectorAction, ConnectorIdentity, ConnectorRecord, ConnectorScope,
    ListChangedRequest, RecordRef, denied_read, repository_parts, unsupported_action,
    valid_identifier,
};
use crate::github::outcome_from_transport;
use crate::model::{
    CheckEntry, FetchOutcome, ProposalRecord, RevisionRecord, TransportError, TrunkTip,
    merge_revisions,
};

pub use http::{CurlForgejoTransport, ForgejoHttpResponse, ForgejoHttpTransport};

const PAGE_LIMIT: u32 = 50;
const MAX_PAGES: u32 = 20;
const NO_QUEUE: &str = "Forgejo and Gitea do not provide a native merge queue; Supremal can still rehearse and judge the trunk locally";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgeFlavor {
    Forgejo,
    Gitea,
}

pub fn detect_flavor(version: &str) -> ForgeFlavor {
    branded_flavor(version).unwrap_or(ForgeFlavor::Gitea)
}

fn branded_flavor(version: &str) -> Option<ForgeFlavor> {
    let version = version.to_ascii_lowercase();
    if version.contains("forgejo") || version.contains("+gitea-") {
        Some(ForgeFlavor::Forgejo)
    } else if version.contains("gitea") {
        Some(ForgeFlavor::Gitea)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostIdentity {
    pub flavor: ForgeFlavor,
    pub version: String,
    pub base_url: String,
    pub user_id: Option<u64>,
    pub login: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryRecord {
    pub provider_id: String,
    pub full_name: String,
    pub owner: String,
    pub name: String,
    pub default_branch: String,
    pub html_url: String,
    pub clone_url: String,
    pub private: bool,
    pub archived: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewRecord {
    pub id: u64,
    pub author: Option<String>,
    pub state: String,
    pub body: String,
    pub commit_id: Option<String>,
    pub submitted_at: Option<String>,
    pub dismissed: Option<bool>,
    pub stale: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommentRecord {
    pub id: u64,
    pub author: Option<String>,
    pub body: String,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub path: Option<String>,
    pub line: Option<u64>,
    pub side: Option<CommentSide>,
    pub commit_id: Option<String>,
    pub is_inline: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentSide {
    Old,
    New,
}

type PageKey = (ConnectorScope, ListChangedRequest);
type PullKey = (ConnectorScope, u64);
type RepoKey = (String, String);
type TrunkKey = (String, String, String);
type PullListKey = (String, String, String, u32, u32);
type RepoPullKey = (String, String, u64);

pub struct ForgejoConnector<T> {
    transport: T,
    base_url: String,
    authenticated: bool,
    flavor: ForgeFlavor,
    account: Option<String>,
    host_identity_cache: Cache<(), HostIdentity>,
    repository_cache: Cache<RepoKey, RepositoryRecord>,
    trunk_cache: Cache<TrunkKey, TrunkTip>,
    pulls_cache: Cache<PullListKey, Vec<ProposalRecord>>,
    pull_cache: Cache<RepoPullKey, ProposalRecord>,
    identity_cache: Cache<ConnectorScope, ConnectorIdentity>,
    changes_cache: Cache<PageKey, ChangedPage>,
    record_cache: Cache<PullKey, ConnectorRecord>,
}

impl<T: ForgejoHttpTransport> ForgejoConnector<T> {
    /// Set the expected flavor before identification (also used for unbranded versions).
    pub fn new(
        transport: T,
        base_url: &str,
        flavor: ForgeFlavor,
        authenticated: bool,
    ) -> Result<Self, TransportError> {
        let base_url = base_url.trim_end_matches('/');
        let valid_authority = base_url.split_once("://").is_some_and(|(scheme, rest)| {
            matches!(scheme, "http" | "https")
                && rest
                    .split('/')
                    .next()
                    .is_some_and(|host| !host.is_empty() && !host.contains('@'))
        });
        if !valid_authority
            || base_url.contains(['?', '#', '\\'])
            || base_url
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(TransportError::Failed(
                "invalid Forgejo/Gitea base URL".to_owned(),
            ));
        }
        Ok(Self {
            transport,
            base_url: base_url.to_owned(),
            authenticated,
            flavor,
            account: None,
            host_identity_cache: Cache::default(),
            repository_cache: Cache::default(),
            trunk_cache: Cache::default(),
            pulls_cache: Cache::default(),
            pull_cache: Cache::default(),
            identity_cache: Cache::default(),
            changes_cache: Cache::default(),
            record_cache: Cache::default(),
        })
    }

    pub fn with_account(mut self, account: Option<String>) -> Result<Self, TransportError> {
        if account.as_deref().is_some_and(|id| !valid_identifier(id)) {
            return Err(TransportError::Failed(
                "invalid Forgejo/Gitea account binding".to_owned(),
            ));
        }
        self.account = account;
        Ok(self)
    }

    pub fn flavor(&self) -> ForgeFlavor {
        self.flavor
    }

    fn account_id(&self) -> Option<AccountId> {
        let bound = self.account.as_deref()?;
        AccountId::parse(bound).or_else(|| {
            let provider = match self.flavor {
                ForgeFlavor::Forgejo => "forgejo",
                ForgeFlavor::Gitea => "gitea",
            };
            let host = self
                .base_url
                .split_once("://")?
                .1
                .split('/')
                .next()?
                .split(':')
                .next()?;
            AccountId::new(provider, host, bound)
        })
    }

    pub fn identify(&mut self, now_ms: i64) -> FetchOutcome<HostIdentity> {
        let version = match self.read("/version").and_then(|(v, _)| {
            field(&v, "version")
                .filter(|s| !s.is_empty())
                .ok_or(ReadError::Invalid("version"))
        }) {
            Ok(version) => version,
            Err(err) => return self.host_identity_cache.finish_err(&(), err, now_ms),
        };
        if let Some(flavor) = branded_flavor(&version) {
            self.flavor = flavor;
        }
        let mut identity = HostIdentity {
            flavor: self.flavor,
            version,
            base_url: self.base_url.clone(),
            user_id: None,
            login: None,
        };
        if self.authenticated {
            let account = self.read("/user").and_then(|(v, _)| {
                v["id"]
                    .as_u64()
                    .zip(field(&v, "login"))
                    .ok_or(ReadError::Invalid("account"))
            });
            match account {
                Ok((id, login)) => {
                    identity.user_id = Some(id);
                    identity.login = Some(login);
                }
                Err(err) => return self.host_identity_cache.finish_err(&(), err, now_ms),
            }
        }
        self.host_identity_cache.store((), identity.clone(), now_ms);
        complete(identity, now_ms)
    }

    pub fn get_repository(
        &mut self,
        owner: &str,
        repo: &str,
        now_ms: i64,
    ) -> FetchOutcome<RepositoryRecord> {
        let path = repository_path(owner, repo);
        let key = (owner.to_owned(), repo.to_owned());
        match self
            .read(&path)
            .and_then(|(v, _)| repository(&v).ok_or(ReadError::Invalid("record")))
        {
            Ok(value) => {
                self.repository_cache.store(key, value.clone(), now_ms);
                complete(value, now_ms)
            }
            Err(ReadError::Http(404)) => {
                self.repository_cache
                    .finish_err(&key, ReadError::Deleted(path), now_ms)
            }
            Err(err) => self.repository_cache.finish_err(&key, err, now_ms),
        }
    }

    pub fn get_trunk_tip(
        &mut self,
        owner: &str,
        repo: &str,
        branch: &str,
        now_ms: i64,
    ) -> FetchOutcome<TrunkTip> {
        let path = format!(
            "{}/branches/{}",
            repository_path(owner, repo),
            segment(branch)
        );
        let key = (owner.to_owned(), repo.to_owned(), branch.to_owned());
        let account = self.account_id();
        let tip = self.read(&path).and_then(|(v, _)| {
            let commit = &v["commit"];
            let oid = field(commit, "id").ok_or(ReadError::Invalid("branch commit"))?;
            Ok(TrunkTip {
                account,
                branch: branch.to_owned(),
                oid,
                committed_at: field(commit, "timestamp"),
                checks: Vec::new(),
                checks_complete: false,
            })
        });
        let mut tip = match tip {
            Ok(tip) => tip,
            Err(err) => return self.trunk_cache.finish_err(&key, err, now_ms),
        };
        let (checks, reason) =
            checks_with_completeness(self.get_commit_statuses(owner, repo, &tip.oid, now_ms));
        tip.checks = checks;
        tip.checks_complete = reason.is_none();
        if reason.is_none() {
            self.trunk_cache.store(key, tip.clone(), now_ms);
        }
        finish(tip, reason, now_ms)
    }

    pub fn list_pull_requests(
        &mut self,
        owner: &str,
        repo: &str,
        state: &str,
        page: u32,
        limit: u32,
        now_ms: i64,
    ) -> FetchOutcome<Vec<ProposalRecord>> {
        let path = format!(
            "{}/pulls?state={}&page={page}&limit={limit}",
            repository_path(owner, repo),
            segment(state)
        );
        if page == 0 || limit == 0 {
            return ReadError::Invalid("pagination (page and limit must be positive)")
                .outcome(now_ms);
        }
        let key = (
            owner.to_owned(),
            repo.to_owned(),
            state.to_owned(),
            page,
            limit,
        );
        let account = self.account_id();
        match self.read_page(&path, |v| proposal(v, account.clone())) {
            Ok(mut batch) => {
                if (page > 1 && batch.read != 0)
                    || batch
                        .total
                        .map_or(batch.read >= u64::from(limit), |total| batch.read < total)
                {
                    add_reason(&mut batch.reason, "pull request list is paginated");
                }
                if batch.reason.is_none() && !batch.items.is_empty() {
                    self.pulls_cache.store(key, batch.items.clone(), now_ms);
                }
                finish_list(batch.items, batch.reason, now_ms)
            }
            Err(err) => self.pulls_cache.finish_err(&key, err, now_ms),
        }
    }

    pub fn get_pull_request(
        &mut self,
        owner: &str,
        repo: &str,
        number: u64,
        now_ms: i64,
    ) -> FetchOutcome<ProposalRecord> {
        let path = pull_path(owner, repo, number);
        let key = (owner.to_owned(), repo.to_owned(), number);
        let account = self.account_id();
        let mut proposal = match self
            .read(&path)
            .and_then(|(v, _)| proposal(&v, account).ok_or(ReadError::Invalid("pull request")))
        {
            Ok(proposal) => proposal,
            Err(ReadError::Http(404)) => {
                let err = self.check_pull_404(owner, repo, path);
                return self.pull_cache.finish_err(&key, err, now_ms);
            }
            Err(err) => return self.pull_cache.finish_err(&key, err, now_ms),
        };
        let Some(oid) = &proposal.head_oid else {
            return finish(
                proposal,
                Some("pull request head is missing".to_owned()),
                now_ms,
            );
        };
        let (checks, reason) =
            checks_with_completeness(self.get_commit_statuses(owner, repo, oid, now_ms));
        proposal.checks_complete = reason.is_none();
        proposal.revisions.push(RevisionRecord {
            oid: oid.clone(),
            committed_at: None,
            replaced_by: None,
            checks: checks.clone(),
            checks_complete: proposal.checks_complete,
        });
        proposal.checks = checks;
        if reason.is_none() {
            self.pull_cache.store(key, proposal.clone(), now_ms);
        }
        finish(proposal, reason, now_ms)
    }

    pub fn list_pull_request_revisions(
        &mut self,
        owner: &str,
        repo: &str,
        number: u64,
        existing: &[RevisionRecord],
        now_ms: i64,
    ) -> FetchOutcome<Vec<RevisionRecord>> {
        let pull = pull_path(owner, repo, number);
        let path = format!("{pull}/commits");
        let (commits, mut reason) = match self.read_pages(&path, revision, PageCount::Exact) {
            Ok(result) => result,
            Err(err) => return err.outcome(now_ms),
        };
        if commits.is_empty() && reason.is_none() {
            return finish_list(commits, None, now_ms);
        }

        // Do not use the order of the commit list to choose the proposal's head.
        let head = match self.read(&pull) {
            Ok((v, _)) => field(&v["head"], "sha").filter(|oid| !oid.is_empty()),
            Err(err) => {
                add_reason(&mut reason, &err.message());
                None
            }
        };
        let mut revisions = existing.to_vec();
        if let Some(oid) = head {
            let head_commit = commits.iter().find(|commit| commit.oid == oid);
            if head_commit.is_none() {
                add_reason(
                    &mut reason,
                    "pull request head is missing from the commit list",
                );
            }
            let commits_complete = reason.is_none();
            let (checks, checks_reason) =
                checks_with_completeness(self.get_commit_statuses(owner, repo, &oid, now_ms));
            let incoming = RevisionRecord {
                oid,
                committed_at: head_commit.and_then(|commit| commit.committed_at.clone()),
                replaced_by: None,
                checks,
                checks_complete: checks_reason.is_none(),
            };
            if let Some(checks_reason) = checks_reason {
                add_reason(&mut reason, &checks_reason);
            }

            let mut heads = Vec::new();
            if commits_complete
                && let Some(old) = revisions.last()
                && !commits.iter().any(|commit| commit.oid == old.oid)
            {
                // The PR list excludes commits already in its base. Compare the old head
                // against the new one directly before treating its absence as a rewrite.
                match self.has_commits_beyond(owner, repo, &incoming.oid, &old.oid) {
                    Ok(true) => heads.extend(revisions.pop()),
                    Ok(false) => {}
                    Err(err) => add_reason(&mut reason, &err.message()),
                }
            }
            revisions.retain(|commit| commit.oid != incoming.oid);
            extend_revisions(
                &mut revisions,
                commits
                    .into_iter()
                    .filter(|commit| commit.oid != incoming.oid),
            );
            merge_revisions(&mut heads, incoming);
            revisions.extend(heads);
        } else {
            add_reason(&mut reason, "pull request head is missing");
            let previous_head_index = revisions.len().checked_sub(1);
            extend_revisions(&mut revisions, commits);
            if let Some(index) = previous_head_index {
                revisions[index..].rotate_left(1);
            }
        }
        finish_list(revisions, reason, now_ms)
    }

    fn has_commits_beyond(
        &mut self,
        owner: &str,
        repo: &str,
        base: &str,
        head: &str,
    ) -> Result<bool, ReadError> {
        let path = format!(
            "{}/compare/{}...{}?verification=false&files=false",
            repository_path(owner, repo),
            segment(base),
            segment(head)
        );
        let (result, _) = self.read(&path)?;
        result["total_commits"]
            .as_u64()
            .map(|total| total > 0)
            .ok_or(ReadError::Invalid("commit comparison"))
    }

    pub fn get_commit_statuses(
        &mut self,
        owner: &str,
        repo: &str,
        sha: &str,
        now_ms: i64,
    ) -> FetchOutcome<Vec<CheckEntry>> {
        let path = format!(
            "{}/commits/{}/status",
            repository_path(owner, repo),
            segment(sha)
        );
        self.list(&path, check, PageCount::Exact, now_ms)
    }

    pub fn list_reviews(
        &mut self,
        owner: &str,
        repo: &str,
        number: u64,
        now_ms: i64,
    ) -> FetchOutcome<Vec<ReviewRecord>> {
        self.list(
            &format!("{}/reviews", pull_path(owner, repo, number)),
            review,
            PageCount::IncludesHiddenReviews,
            now_ms,
        )
    }

    pub fn list_comments(
        &mut self,
        owner: &str,
        repo: &str,
        number: u64,
        now_ms: i64,
    ) -> FetchOutcome<Vec<CommentRecord>> {
        let path = issue_comments_path(owner, repo, number);
        let (mut comments, mut reason) =
            match self.read_pages(&path, |v| comment(v, false), PageCount::Exact) {
                Ok(result) => result,
                Err(err) => return err.outcome(now_ms),
            };
        let reviews_path = format!("{}/reviews", pull_path(owner, repo, number));
        match self.read_pages(&reviews_path, review, PageCount::IncludesHiddenReviews) {
            Ok((reviews, review_reason)) => {
                if let Some(review_reason) = review_reason {
                    add_reason(&mut reason, &review_reason);
                }
                for review in reviews {
                    let path = format!("{reviews_path}/{}/comments", review.id);
                    match self.read_pages(&path, |v| comment(v, true), PageCount::Exact) {
                        Ok((inline, inline_reason)) => {
                            comments.extend(inline);
                            if let Some(inline_reason) = inline_reason {
                                add_reason(&mut reason, &inline_reason);
                            }
                        }
                        Err(err) => add_reason(&mut reason, &err.message()),
                    }
                }
            }
            Err(err) => add_reason(&mut reason, &err.message()),
        }
        finish_list(comments, reason, now_ms)
    }

    pub fn create_commit_status(
        &mut self,
        owner: &str,
        repo: &str,
        sha: &str,
        context: &str,
        state: &str,
        description: &str,
    ) -> Result<CheckEntry, TransportError> {
        let path = format!("{}/statuses/{}", repository_path(owner, repo), segment(sha));
        self.write_record(
            &path,
            &json!({"context": context, "state": state, "description": description}),
            check,
        )
    }

    pub fn create_comment(
        &mut self,
        owner: &str,
        repo: &str,
        number: u64,
        body: &str,
    ) -> Result<CommentRecord, TransportError> {
        self.write_record(
            &issue_comments_path(owner, repo, number),
            &json!({"body": body}),
            |v| comment(v, false),
        )
    }

    pub fn submit_review(
        &mut self,
        owner: &str,
        repo: &str,
        number: u64,
        event: &str,
        body: &str,
        expected_head_sha: Option<&str>,
    ) -> Result<ReviewRecord, TransportError> {
        let mut payload = json!({"event": event, "body": body});
        if let Some(sha) = expected_head_sha {
            payload["commit_id"] = json!(sha);
        }
        self.write_record(
            &format!("{}/reviews", pull_path(owner, repo, number)),
            &payload,
            review,
        )
    }

    pub fn merge_pull_request(
        &mut self,
        owner: &str,
        repo: &str,
        number: u64,
        method: &str,
        expected_head_sha: Option<&str>,
    ) -> Result<(), TransportError> {
        let mut payload = json!({"Do": method});
        if let Some(sha) = expected_head_sha {
            payload["head_commit_id"] = json!(sha);
        }
        self.post(
            &format!("{}/merge", pull_path(owner, repo, number)),
            &payload,
        )
        .map(|_| ())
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

    fn check_pull_404(&mut self, owner: &str, repo: &str, target: String) -> ReadError {
        match self.read(&repository_path(owner, repo)) {
            Ok((value, _)) if value.is_object() => ReadError::Deleted(target),
            Ok(_) => ReadError::Invalid("repository"),
            Err(err) => err,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v1{path}", self.base_url)
    }

    fn read(&mut self, path: &str) -> Result<(Value, Option<u64>), ReadError> {
        let response = self
            .transport
            .request("GET", &self.url(path), None)
            .map_err(ReadError::Transport)?;
        if !(200..300).contains(&response.status) {
            return Err(ReadError::Http(response.status));
        }
        let value = serde_json::from_str(&response.body).map_err(|_| ReadError::Invalid("JSON"))?;
        Ok((value, response.total_count))
    }

    fn read_page<V>(
        &mut self,
        path: &str,
        parse: impl Fn(&Value) -> Option<V>,
    ) -> Result<Page<V>, ReadError> {
        let (value, header_total) = self.read(path)?;
        let statuses = value.get("statuses");
        let array = if let Some(v) = statuses {
            if v.is_null() && value["total_count"].as_u64() == Some(0) {
                &[]
            } else {
                v.as_array()
                    .map(Vec::as_slice)
                    .ok_or(ReadError::Invalid("status list"))?
            }
        } else {
            value
                .as_array()
                .map(Vec::as_slice)
                .ok_or(ReadError::Invalid("list"))?
        };
        let items: Vec<_> = array.iter().filter_map(parse).collect();
        let reason =
            (items.len() < array.len()).then(|| "response contained malformed records".to_owned());
        Ok(Page {
            items,
            read: array.len() as u64,
            total: header_total.or_else(|| value["total_count"].as_u64()),
            reason,
        })
    }

    fn read_pages<V: PartialEq>(
        &mut self,
        path: &str,
        parse: impl Fn(&Value) -> Option<V>,
        page_count: PageCount,
    ) -> Result<(Vec<V>, Option<String>), ReadError> {
        let mut items = Vec::new();
        let mut reason = None;
        let mut read = 0;
        let mut total = None;
        let mut last_page_len = 0;
        for page in 1..=MAX_PAGES {
            let paged_path = format!("{path}?page={page}&limit={PAGE_LIMIT}");
            let batch = match self.read_page(&paged_path, &parse) {
                Ok(batch) => batch,
                Err(err) if page == 1 => return Err(err),
                Err(err) => {
                    add_reason(&mut reason, &err.message());
                    return Ok((items, reason));
                }
            };
            if total
                .zip(batch.total)
                .is_some_and(|(old, current)| old != current)
            {
                add_reason(
                    &mut reason,
                    "provider result count changed during pagination",
                );
            }
            total = batch.total.or(total);
            if total.is_none()
                && last_page_len > 0
                && !batch.items.is_empty()
                && batch.items.as_slice() == &items[items.len() - last_page_len..]
            {
                return Ok((items, reason));
            }
            read += batch.read;
            last_page_len = batch.items.len();
            items.extend(batch.items);
            if let Some(malformed) = batch.reason {
                add_reason(&mut reason, &malformed);
            }
            if total.is_some_and(|total| read >= total) {
                return Ok((items, reason));
            }
            if total.is_none() && batch.read != u64::from(PAGE_LIMIT) {
                return Ok((items, reason));
            }
            if batch.read == 0 {
                match page_count {
                    PageCount::Exact if total.is_some_and(|total| read < total) => {
                        add_reason(&mut reason, "provider returned fewer records than reported");
                    }
                    PageCount::IncludesHiddenReviews
                        if total.is_some_and(|total| u64::from(page * PAGE_LIMIT) < total) =>
                    {
                        // Visibility is applied after pagination, so an entire page can be hidden.
                        continue;
                    }
                    _ => {}
                }
                return Ok((items, reason));
            }
        }
        add_reason(&mut reason, "pagination safety limit reached");
        Ok((items, reason))
    }

    fn list<V: PartialEq>(
        &mut self,
        path: &str,
        parse: impl Fn(&Value) -> Option<V>,
        page_count: PageCount,
        now_ms: i64,
    ) -> FetchOutcome<Vec<V>> {
        match self.read_pages(path, parse, page_count) {
            Ok((items, reason)) => finish_list(items, reason, now_ms),
            Err(err) => err.outcome(now_ms),
        }
    }

    fn post(&mut self, path: &str, body: &Value) -> Result<String, TransportError> {
        let response = self
            .transport
            .request("POST", &self.url(path), Some(body))?;
        if !(200..300).contains(&response.status) {
            return Err(TransportError::Failed(
                ReadError::Http(response.status).message(),
            ));
        }
        Ok(response.body)
    }

    fn write_record<V>(
        &mut self,
        path: &str,
        body: &Value,
        parse: impl FnOnce(&Value) -> Option<V>,
    ) -> Result<V, TransportError> {
        let response = self.post(path, body)?;
        serde_json::from_str(&response)
            .ok()
            .and_then(|v| parse(&v))
            .ok_or_else(|| {
                TransportError::Failed("invalid Forgejo/Gitea response record".to_owned())
            })
    }
}

impl<T: ForgejoHttpTransport> Connector for ForgejoConnector<T> {
    fn id(&self) -> &str {
        "forgejo"
    }

    fn identify(&mut self, scope: &ConnectorScope, now_ms: i64) -> FetchOutcome<ConnectorIdentity> {
        if let Err(err) = self.check_scope(scope) {
            return err.outcome(now_ms);
        }
        let result = if self.authenticated {
            self.read("/user").and_then(|(raw_provider, _)| {
                if !raw_provider.is_object() {
                    return Err(ReadError::Invalid("user response is not an object"));
                }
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
                        !matches!(account.provider(), "forgejo" | "gitea")
                            || account.user_id() != provider_id
                    })
                {
                    return Err(ReadError::Invalid(
                        "user response does not match the bound account",
                    ));
                }
                Ok(ConnectorIdentity {
                    provider_id,
                    name: field(&raw_provider, "login").filter(|s| !s.is_empty()),
                    raw_provider,
                })
            })
        } else {
            self.read("/version").and_then(|(raw_provider, _)| {
                if !raw_provider.is_object() {
                    return Err(ReadError::Invalid("version response is not an object"));
                }
                let version = field(&raw_provider, "version")
                    .filter(|s| !s.is_empty())
                    .ok_or(ReadError::Invalid("version"))?;
                if let Some(flavor) = branded_flavor(&version) {
                    self.flavor = flavor;
                }
                Ok(ConnectorIdentity {
                    provider_id: self.base_url.clone(),
                    name: Some(version),
                    raw_provider,
                })
            })
        };
        match result {
            Ok(identity) => {
                self.identity_cache
                    .store(scope.clone(), identity.clone(), now_ms);
                complete(identity, now_ms)
            }
            Err(err) => self.identity_cache.finish_err(scope, err, now_ms),
        }
    }

    fn list_changed(
        &mut self,
        scope: &ConnectorScope,
        request: &ListChangedRequest,
        now_ms: i64,
    ) -> FetchOutcome<ChangedPage> {
        if let Err(err) = self.check_scope(scope) {
            return err.outcome(now_ms);
        }
        let Some((owner, repo)) = repository_parts(scope) else {
            return denied_read(
                "Forgejo/Gitea reads require an owner/repository scope",
                now_ms,
            );
        };
        let page = match request.cursor.as_deref() {
            None => 1u32,
            Some(cursor) => match positive_u32(cursor).filter(|n| *n > 1) {
                Some(number) => number,
                None => return denied_read("invalid Forgejo/Gitea page cursor", now_ms),
            },
        };
        let key = (scope.clone(), request.clone());
        let path = format!(
            "{}/pulls?state=all&sort=recentupdate&page={page}&limit={PAGE_LIMIT}",
            repository_path(owner, repo)
        );
        let (value, total_count) = match self.read(&path) {
            Ok(result) => result,
            Err(err) => return self.changes_cache.finish_err(&key, err, now_ms),
        };
        let Value::Array(rows) = value else {
            return self
                .changes_cache
                .finish_err(&key, ReadError::Invalid("list"), now_ms);
        };
        let raw_len = rows.len();
        let mut records = Vec::new();
        let mut seen = BTreeSet::new();
        let mut reason = None;
        for row in rows {
            match connector_record(row, scope) {
                Some(record) if seen.insert(record.provider_id.clone()) => records.push(record),
                _ => add_reason(
                    &mut reason,
                    "Forgejo/Gitea page contained invalid or duplicate pull requests",
                ),
            }
        }
        let next_cursor = match total_count {
            Some(total) => {
                let seen_so_far = u64::from(page - 1)
                    .saturating_mul(u64::from(PAGE_LIMIT))
                    .saturating_add(raw_len as u64);
                if raw_len > 0 && seen_so_far < total {
                    match page.checked_add(1) {
                        Some(next) => Some(next.to_string()),
                        None => {
                            add_reason(&mut reason, "pagination cursor overflow");
                            None
                        }
                    }
                } else {
                    None
                }
            }
            None if raw_len >= PAGE_LIMIT as usize => match page.checked_add(1) {
                Some(next) => Some(next.to_string()),
                None => {
                    add_reason(&mut reason, "pagination cursor overflow");
                    None
                }
            },
            None => None,
        };
        let page_value = ChangedPage {
            records,
            complete: reason.is_none() && next_cursor.is_none(),
            next_cursor,
        };
        if reason.is_none() {
            self.changes_cache.store(key, page_value.clone(), now_ms);
        }
        finish(page_value, reason, now_ms)
    }

    fn read_one(
        &mut self,
        scope: &ConnectorScope,
        target: &RecordRef,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorRecord> {
        if let Err(err) = self.check_scope(scope) {
            return err.outcome(now_ms);
        }
        let Some((owner, repo)) = repository_parts(scope) else {
            return denied_read(
                "Forgejo/Gitea reads require an owner/repository scope",
                now_ms,
            );
        };
        let Some(number) = positive_u64(&target.provider_id) else {
            return denied_read("invalid Forgejo/Gitea pull request number", now_ms);
        };
        let key = (scope.clone(), number);
        let path = pull_path(owner, repo, number);
        let raw_provider = match self.read(&path) {
            Ok((value, _)) => value,
            Err(ReadError::Http(404)) => {
                let err = self.check_pull_404(owner, repo, target.provider_id.clone());
                return self.record_cache.finish_err(&key, err, now_ms);
            }
            Err(err) => return self.record_cache.finish_err(&key, err, now_ms),
        };
        match connector_record(raw_provider, scope) {
            Some(record) if record.provider_id == target.provider_id => {
                self.record_cache.store(key, record.clone(), now_ms);
                complete(record, now_ms)
            }
            _ => self
                .record_cache
                .finish_err(&key, ReadError::Invalid("pull request"), now_ms),
        }
    }

    fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport {
        use CapabilityKind::{
            Act, Checks, DiffAndEdit, InlineComments, MergeQueue, ReadChanges, Reviews,
        };
        use CapabilitySupport::{LinkOnly, Native, Unsupported};

        let available = self.check_scope(scope).is_ok() && repository_parts(scope).is_some();
        let scope_reason =
            "scope does not match the configured Forgejo/Gitea host, account, and repository";

        let entry = |capability, support, reason: &str, missing_permissions: Vec<String>| {
            if available {
                CapabilityEntry {
                    capability,
                    support,
                    reason: reason.to_owned(),
                    missing_permissions,
                }
            } else {
                CapabilityEntry {
                    capability,
                    support: Unsupported,
                    reason: scope_reason.to_owned(),
                    missing_permissions: Vec::new(),
                }
            }
        };

        let write_entry = |kind: ActionKind, native_reason: &str| {
            if !available {
                CapabilityEntry {
                    capability: Act(kind),
                    support: Unsupported,
                    reason: scope_reason.to_owned(),
                    missing_permissions: Vec::new(),
                }
            } else if self.authenticated {
                CapabilityEntry {
                    capability: Act(kind),
                    support: Native,
                    reason: native_reason.to_owned(),
                    missing_permissions: Vec::new(),
                }
            } else {
                CapabilityEntry {
                    capability: Act(kind),
                    support: Unsupported,
                    reason: "Forgejo/Gitea write actions require an authenticated token".to_owned(),
                    missing_permissions: vec!["authenticated_token".to_owned()],
                }
            }
        };

        let mut entries = vec![
            entry(
                ReadChanges,
                Native,
                "Forgejo/Gitea pull request and repository REST API",
                Vec::new(),
            ),
            entry(
                Checks,
                Native,
                "Forgejo/Gitea commit status REST API",
                Vec::new(),
            ),
            entry(
                Reviews,
                Native,
                "Forgejo/Gitea pull request review REST API",
                Vec::new(),
            ),
            entry(
                InlineComments,
                Native,
                "Forgejo/Gitea review comment REST API",
                Vec::new(),
            ),
            entry(
                DiffAndEdit,
                LinkOnly,
                "use the Forgejo/Gitea pull request page to view diffs or edit changes",
                Vec::new(),
            ),
            entry(MergeQueue, Unsupported, NO_QUEUE, Vec::new()),
            write_entry(
                ActionKind::Comment,
                "Forgejo/Gitea issue comment REST API is available when authenticated",
            ),
            write_entry(
                ActionKind::ApproveReview,
                "Forgejo/Gitea pull request review REST API is available when authenticated",
            ),
            write_entry(
                ActionKind::RequestChanges,
                "Forgejo/Gitea pull request review REST API is available when authenticated",
            ),
            write_entry(
                ActionKind::Merge,
                "Forgejo/Gitea direct pull request merge REST API is available when authenticated",
            ),
            entry(
                Act(ActionKind::OpenOrEditPr),
                LinkOnly,
                "use the Forgejo/Gitea web interface to open or edit pull requests",
                Vec::new(),
            ),
            entry(
                Act(ActionKind::AddLabel),
                Unsupported,
                "Forgejo/Gitea label writes are not implemented in this connector",
                Vec::new(),
            ),
            entry(
                Act(ActionKind::PauseQueue),
                Unsupported,
                NO_QUEUE,
                Vec::new(),
            ),
            entry(
                Act(ActionKind::ResumeQueue),
                Unsupported,
                NO_QUEUE,
                Vec::new(),
            ),
            entry(
                Act(ActionKind::ChangePriority),
                Unsupported,
                NO_QUEUE,
                Vec::new(),
            ),
        ];

        for kind in [
            ActionKind::ReplyReview,
            ActionKind::ResolveThread,
            ActionKind::RerunJob,
            ActionKind::DispatchJob,
            ActionKind::CancelJob,
            ActionKind::PushBranch,
            ActionKind::Publish,
            ActionKind::Spend,
            ActionKind::ChangePolicy,
            ActionKind::Delete,
            ActionKind::SwitchAuthority,
        ] {
            entries.push(entry(
                Act(kind),
                Unsupported,
                "Forgejo/Gitea connector does not support this action",
                Vec::new(),
            ));
        }

        CapabilityReport {
            scope: scope.clone(),
            entries,
        }
    }

    fn act(&mut self, scope: &ConnectorScope, action: &ConnectorAction) -> ActionResult {
        unsupported_action(&self.capabilities(scope), action)
    }
}

struct Cache<K, V>(Option<(K, V, i64)>);

impl<K, V> Default for Cache<K, V> {
    fn default() -> Self {
        Self(None)
    }
}

impl<K: Eq, V: Clone> Cache<K, V> {
    fn get(&self, key: &K) -> Option<(&V, i64)> {
        self.0
            .as_ref()
            .filter(|(stored, _, _)| stored == key)
            .map(|(_, value, fetched)| (value, *fetched))
    }

    fn store(&mut self, key: K, value: V, fetched_at_ms: i64) {
        self.0 = Some((key, value, fetched_at_ms));
    }

    fn remove(&mut self, key: &K) {
        if self.get(key).is_some() {
            self.0 = None;
        }
    }

    fn finish_err(&mut self, key: &K, err: ReadError, now_ms: i64) -> FetchOutcome<V> {
        match err {
            ReadError::Deleted(_) => {
                self.remove(key);
                err.outcome(now_ms)
            }
            ReadError::Transport(TransportError::Offline(ref detail)) => match self.get(key) {
                Some((value, fetched)) => FetchOutcome::Stale {
                    value: value.clone(),
                    age_ms: now_ms.saturating_sub(fetched).max(0),
                    reason: format!("offline: {detail}"),
                },
                None => err.outcome(now_ms),
            },
            other => other.outcome(now_ms),
        }
    }
}

#[derive(Clone, Copy)]
enum PageCount {
    Exact,
    IncludesHiddenReviews,
}

struct Page<T> {
    items: Vec<T>,
    read: u64,
    total: Option<u64>,
    reason: Option<String>,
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
            Self::Transport(err) => err.to_string(),
            Self::Http(status) => format!("Forgejo/Gitea API returned HTTP {status}"),
            Self::Invalid(kind) => format!("invalid Forgejo/Gitea response: {kind}"),
            Self::Deleted(_) => {
                "target is no longer visible in the selected Forgejo/Gitea scope".to_owned()
            }
        }
    }

    fn outcome<T>(self, fetched_at_ms: i64) -> FetchOutcome<T> {
        let message = self.message();
        match self {
            Self::Transport(err) => outcome_from_transport(err, fetched_at_ms),
            Self::Deleted(target) => FetchOutcome::Deleted {
                target,
                message,
                fetched_at_ms,
            },
            Self::Http(429) => FetchOutcome::RateLimited {
                remaining: 0,
                reset_at: None,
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

fn complete<T>(value: T, fetched_at_ms: i64) -> FetchOutcome<T> {
    FetchOutcome::Complete {
        value,
        fetched_at_ms,
    }
}

fn finish<T>(value: T, reason: Option<String>, fetched_at_ms: i64) -> FetchOutcome<T> {
    match reason {
        Some(reason) => FetchOutcome::Partial {
            value,
            reason,
            fetched_at_ms,
        },
        None => complete(value, fetched_at_ms),
    }
}

fn finish_list<T>(
    value: Vec<T>,
    reason: Option<String>,
    fetched_at_ms: i64,
) -> FetchOutcome<Vec<T>> {
    if value.is_empty() && reason.is_none() {
        FetchOutcome::Empty { fetched_at_ms }
    } else {
        finish(value, reason, fetched_at_ms)
    }
}

fn checks_with_completeness(
    outcome: FetchOutcome<Vec<CheckEntry>>,
) -> (Vec<CheckEntry>, Option<String>) {
    match outcome {
        FetchOutcome::Complete { value, .. } => (value, None),
        FetchOutcome::Empty { .. } => (Vec::new(), None),
        FetchOutcome::Partial { value, reason, .. } | FetchOutcome::Stale { value, reason, .. } => {
            (value, Some(reason))
        }
        FetchOutcome::Denied { message, .. }
        | FetchOutcome::Deleted { message, .. }
        | FetchOutcome::RateLimited { message, .. } => (Vec::new(), Some(message)),
    }
}

fn add_reason(reason: &mut Option<String>, detail: &str) {
    if let Some(reason) = reason {
        reason.push_str("; ");
        reason.push_str(detail);
    } else {
        *reason = Some(detail.to_owned());
    }
}

fn segment(value: &str) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'~')
            || (byte == b'.' && !matches!(value, "." | ".."))
        {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn repository_path(owner: &str, repo: &str) -> String {
    format!("/repos/{}/{}", segment(owner), segment(repo))
}

fn pull_path(owner: &str, repo: &str, number: u64) -> String {
    format!("{}/pulls/{number}", repository_path(owner, repo))
}

fn issue_comments_path(owner: &str, repo: &str, number: u64) -> String {
    format!("{}/issues/{number}/comments", repository_path(owner, repo))
}

fn field(v: &Value, name: &str) -> Option<String> {
    v[name].as_str().map(ToOwned::to_owned)
}

fn repository(v: &Value) -> Option<RepositoryRecord> {
    Some(RepositoryRecord {
        provider_id: v["id"].as_u64()?.to_string(),
        full_name: field(v, "full_name")?,
        owner: field(&v["owner"], "login")?,
        name: field(v, "name")?,
        default_branch: field(v, "default_branch")?,
        html_url: field(v, "html_url")?,
        clone_url: field(v, "clone_url")?,
        private: v["private"].as_bool()?,
        archived: v["archived"].as_bool()?,
    })
}

fn positive_u32(value: &str) -> Option<u32> {
    let parsed = value.parse::<u32>().ok()?;
    (parsed > 0 && value == parsed.to_string()).then_some(parsed)
}

fn positive_u64(value: &str) -> Option<u64> {
    let parsed = value.parse::<u64>().ok()?;
    (parsed > 0 && value == parsed.to_string()).then_some(parsed)
}

fn connector_record(raw_provider: Value, scope: &ConnectorScope) -> Option<ConnectorRecord> {
    if !raw_provider.is_object() {
        return None;
    }
    let number = raw_provider["number"].as_u64().filter(|n| *n != 0)?;
    let state = field(&raw_provider, "state")
        .filter(|s| !s.is_empty())
        .map(|state| {
            if state == "closed" && raw_provider["merged"].as_bool() == Some(true) {
                "merged".to_owned()
            } else {
                state
            }
        });
    let selected = scope.repository.as_deref()?;
    let observed_repo = field(&raw_provider["base"]["repo"], "full_name")
        .filter(|name| !name.is_empty() && name.contains('/'));
    let repository = observed_repo.as_deref().unwrap_or(selected);
    let moved = !selected.eq_ignore_ascii_case(repository);
    let transferred = moved
        && match (selected.split_once('/'), repository.split_once('/')) {
            (Some((old_owner, _)), Some((new_owner, _))) => {
                !old_owner.eq_ignore_ascii_case(new_owner)
            }
            _ => true,
        };
    Some(ConnectorRecord {
        provider_id: number.to_string(),
        kind: "pull_request".to_owned(),
        number: Some(number),
        title: field(&raw_provider, "title").filter(|s| !s.is_empty()),
        state,
        url: field(&raw_provider, "html_url").filter(|s| !s.is_empty()),
        updated_at: field(&raw_provider, "updated_at").filter(|s| !s.is_empty()),
        repository: Some(repository.to_owned()),
        renamed_from: (moved && !transferred).then(|| selected.to_owned()),
        transferred_from: transferred.then(|| selected.to_owned()),
        raw_provider,
    })
}

fn proposal(v: &Value, account: Option<AccountId>) -> Option<ProposalRecord> {
    let state = field(v, "state")?;
    let state = if state == "closed" && v["merged"].as_bool() == Some(true) {
        "merged".to_owned()
    } else {
        state
    };
    Some(ProposalRecord {
        account,
        provider_id: v["id"].as_u64()?.to_string(),
        number: v["number"].as_u64()?,
        title: field(v, "title")?,
        state,
        url: field(v, "html_url")?,
        head_oid: field(&v["head"], "sha").filter(|s| !s.is_empty()),
        base_ref: field(&v["base"], "ref")?,
        updated_at: field(v, "updated_at")?,
        checks: Vec::new(),
        checks_complete: false,
        revisions: Vec::new(),
    })
}

fn revision(v: &Value) -> Option<RevisionRecord> {
    Some(RevisionRecord {
        oid: field(v, "sha")?,
        committed_at: field(&v["commit"]["committer"], "date"),
        replaced_by: None,
        checks: Vec::new(),
        checks_complete: false,
    })
}

fn extend_revisions(
    revisions: &mut Vec<RevisionRecord>,
    incoming: impl IntoIterator<Item = RevisionRecord>,
) {
    for revision in incoming {
        if let Some(old) = revisions.iter_mut().find(|old| old.oid == revision.oid) {
            if revision.committed_at.is_some() {
                old.committed_at = revision.committed_at;
            }
        } else {
            revisions.push(revision);
        }
    }
}

fn check(v: &Value) -> Option<CheckEntry> {
    Some(CheckEntry {
        name: field(v, "context")?,
        title: field(v, "description"),
        status: Some(field(v, "status")?),
        conclusion: None,
        started_at: field(v, "created_at"),
        completed_at: None,
    })
}

fn review(v: &Value) -> Option<ReviewRecord> {
    Some(ReviewRecord {
        id: v["id"].as_u64()?,
        author: field(&v["user"], "login"),
        state: field(v, "state")?,
        body: field(v, "body")?,
        commit_id: field(v, "commit_id").filter(|s| !s.is_empty()),
        submitted_at: field(v, "submitted_at"),
        dismissed: v["dismissed"].as_bool(),
        stale: v["stale"].as_bool(),
    })
}

fn comment(v: &Value, is_inline: bool) -> Option<CommentRecord> {
    let location = is_inline
        .then(|| {
            v["position"]
                .as_u64()
                .filter(|line| *line > 0)
                .map(|line| (line, CommentSide::New))
                .or_else(|| {
                    v["original_position"]
                        .as_u64()
                        .filter(|line| *line > 0)
                        .map(|line| (line, CommentSide::Old))
                })
        })
        .flatten();
    Some(CommentRecord {
        id: v["id"].as_u64()?,
        author: field(&v["user"], "login"),
        body: field(v, "body")?,
        created_at: field(v, "created_at"),
        updated_at: field(v, "updated_at"),
        path: is_inline.then(|| field(v, "path")).flatten(),
        line: location.map(|(line, _)| line),
        side: location.map(|(_, side)| side),
        commit_id: is_inline.then(|| field(v, "commit_id")).flatten(),
        is_inline,
    })
}
