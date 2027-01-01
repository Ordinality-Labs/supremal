//! ActionPipeline transport for Forgejo and Gitea host writes.

use std::sync::Mutex;

use forge_core::action::{ActionKind, ActionPreview, ActionTarget};
use serde_json::{Value, json};

use crate::forgejo::{
    ForgeFlavor, ForgejoConnector, ForgejoHttpTransport, HostIdentity, pull_path, repository_path,
    segment,
};
use crate::model::{FetchOutcome, TransportError};

use super::{ActionTransport, Dispatch};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgejoSubject {
    PullRequest(u64),
    Issue(u64),
    Commit(String),
}

impl ForgejoSubject {
    pub fn as_target_string(&self) -> String {
        match self {
            Self::PullRequest(number) => format!("pull/{number}"),
            Self::Issue(number) => format!("issue/{number}"),
            Self::Commit(sha) => format!("commit/{sha}"),
        }
    }

    pub fn parse(target: &str) -> Result<Self, TransportError> {
        let (kind, value) = target
            .split_once('/')
            .ok_or_else(|| failed("invalid Forgejo/Gitea subject"))?;
        match kind {
            "pull" => Ok(Self::PullRequest(parse_number(value)?)),
            "issue" => Ok(Self::Issue(parse_number(value)?)),
            "commit" => {
                let sha = validate_commit_sha(value)?;
                Ok(Self::Commit(sha.to_owned()))
            }
            _ => Err(failed(
                "expected a Forgejo/Gitea pull request, issue, or commit subject",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgejoAction {
    CreateCommitStatus {
        context: String,
        state: String,
        description: String,
    },
    Comment {
        body: String,
    },
    ReviewComment {
        body: String,
    },
    ApproveReview {
        body: String,
    },
    RequestChanges {
        body: String,
    },
    Merge {
        method: String,
    },
}

impl ForgejoAction {
    pub const fn kind(&self) -> ActionKind {
        match self {
            Self::CreateCommitStatus { .. } => ActionKind::CreateCommitStatus,
            Self::Comment { .. } | Self::ReviewComment { .. } => ActionKind::Comment,
            Self::ApproveReview { .. } => ActionKind::ApproveReview,
            Self::RequestChanges { .. } => ActionKind::RequestChanges,
            Self::Merge { .. } => ActionKind::Merge,
        }
    }

    pub fn preview(
        &self,
        account: &str,
        repository: &str,
        subject: &ForgejoSubject,
        expected_revision: &str,
        idempotency_key: &str,
    ) -> Result<ActionPreview, TransportError> {
        let (owner, repo) = parse_repository(repository)?;
        let expected_revision = expected_revision.trim();
        if expected_revision.is_empty() {
            return Err(failed("Forgejo/Gitea preview requires expected_revision"));
        }
        self.validate_fields()?;
        validate_subject_for_action(self, subject, expected_revision)?;

        let kind = self.kind();
        let preview = ActionPreview {
            account: account.to_owned(),
            target: ActionTarget {
                repository: format!("{owner}/{repo}"),
                subject: subject.as_target_string(),
            },
            expected_revision: expected_revision.to_owned(),
            effect: self.encode_effect().to_string(),
            cost: self.cost_summary().to_owned(),
            action_class: kind.class(),
            action_kind: kind,
            idempotency_key: idempotency_key.to_owned(),
        };
        if !preview.is_complete() {
            return Err(failed("incomplete Forgejo/Gitea action preview"));
        }
        Ok(preview)
    }

    fn validate_fields(&self) -> Result<(), TransportError> {
        match self {
            Self::CreateCommitStatus { context, state, .. } => {
                if context.trim().is_empty() || state.trim().is_empty() {
                    return Err(failed("commit status requires non-empty context and state"));
                }
            }
            Self::Comment { body }
            | Self::ReviewComment { body }
            | Self::RequestChanges { body } => {
                if body.trim().is_empty() {
                    return Err(failed("comment or review action requires non-empty body"));
                }
            }
            Self::ApproveReview { .. } => {}
            Self::Merge { method } => {
                if method.trim().is_empty() {
                    return Err(failed("merge action requires non-empty merge method"));
                }
            }
        }
        Ok(())
    }

    fn encode_effect(&self) -> Value {
        match self {
            Self::CreateCommitStatus {
                context,
                state,
                description,
            } => json!({
                "kind": "create_commit_status",
                "context": context,
                "state": state,
                "description": description,
            }),
            Self::Comment { body } => json!({
                "kind": "comment",
                "body": body,
            }),
            Self::ReviewComment { body } => json!({
                "kind": "review_comment",
                "body": body,
            }),
            Self::ApproveReview { body } => json!({
                "kind": "approve_review",
                "body": body,
            }),
            Self::RequestChanges { body } => json!({
                "kind": "request_changes",
                "body": body,
            }),
            Self::Merge { method } => json!({
                "kind": "merge",
                "method": method,
            }),
        }
    }

    const fn cost_summary(&self) -> &'static str {
        match self {
            Self::CreateCommitStatus { .. } => "one host commit status update",
            Self::Comment { .. } => "one host comment",
            Self::ReviewComment { .. }
            | Self::ApproveReview { .. }
            | Self::RequestChanges { .. } => "one host review submission",
            Self::Merge { .. } => "merges pull request into target branch",
        }
    }

    fn decode_effect(kind: ActionKind, effect: &str) -> Result<Self, TransportError> {
        let value: Value = serde_json::from_str(effect)
            .map_err(|_| failed("invalid Forgejo/Gitea preview effect JSON"))?;
        let effect_kind = value["kind"]
            .as_str()
            .ok_or_else(|| failed("missing Forgejo/Gitea preview effect kind"))?;
        let action = match (kind, effect_kind) {
            (ActionKind::CreateCommitStatus, "create_commit_status") => Self::CreateCommitStatus {
                context: required_str(&value, "context")?.to_owned(),
                state: required_str(&value, "state")?.to_owned(),
                description: required_str(&value, "description")?.to_owned(),
            },
            (ActionKind::Comment, "comment") => Self::Comment {
                body: required_str(&value, "body")?.to_owned(),
            },
            (ActionKind::Comment, "review_comment") => Self::ReviewComment {
                body: required_str(&value, "body")?.to_owned(),
            },
            (ActionKind::ApproveReview, "approve_review") => Self::ApproveReview {
                body: required_str(&value, "body")?.to_owned(),
            },
            (ActionKind::RequestChanges, "request_changes") => Self::RequestChanges {
                body: required_str(&value, "body")?.to_owned(),
            },
            (ActionKind::Merge, "merge") => Self::Merge {
                method: required_str(&value, "method")?.to_owned(),
            },
            _ => return Err(failed("unsupported Forgejo/Gitea action kind or effect")),
        };
        action.validate_fields()?;
        Ok(action)
    }
}

/// ActionPipeline transport bound to a verified Forgejo or Gitea host identity and account.
pub struct ForgejoActionTransport<T> {
    account: String,
    identity: HostIdentity,
    connector: Mutex<ForgejoConnector<T>>,
}

impl<T: ForgejoHttpTransport> ForgejoActionTransport<T> {
    pub fn new(
        connector: ForgejoConnector<T>,
        identity: HostIdentity,
    ) -> Result<Self, TransportError> {
        if !connector.is_authenticated() {
            return Err(failed(
                "ForgejoActionTransport requires an authenticated ForgejoConnector",
            ));
        }
        if identity.base_url != connector.base_url() || identity.flavor != connector.flavor() {
            return Err(failed(
                "HostIdentity does not match the ForgejoConnector base URL or flavor",
            ));
        }
        let user_id = identity.user_id.ok_or_else(|| {
            failed("ForgejoActionTransport requires a verified permanent user_id")
        })?;
        if !identity
            .login
            .as_deref()
            .is_some_and(|login| !login.trim().is_empty())
        {
            return Err(failed(
                "ForgejoActionTransport requires a verified account login",
            ));
        }
        let account = account_id_for_identity(&identity, user_id)?;
        Ok(Self {
            account,
            identity,
            connector: Mutex::new(connector),
        })
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    pub fn identity(&self) -> &HostIdentity {
        &self.identity
    }

    pub fn with_connector<R>(
        &self,
        f: impl FnOnce(&mut ForgejoConnector<T>) -> R,
    ) -> Result<R, TransportError> {
        let mut connector = self.lock_connector()?;
        Ok(f(&mut connector))
    }

    pub fn into_connector(self) -> Result<ForgejoConnector<T>, TransportError> {
        self.connector
            .into_inner()
            .map_err(|_| failed("Forgejo transport lock poisoned"))
    }

    fn lock_connector(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, ForgejoConnector<T>>, TransportError> {
        self.connector
            .lock()
            .map_err(|_| failed("Forgejo transport lock poisoned"))
    }

    fn verify_account(&self, connector: &mut ForgejoConnector<T>) -> Result<(), TransportError> {
        let user = connector.read_json("/user")?;
        let live_id = user["id"].as_u64();
        let live_login = user["login"].as_str();
        if live_id != self.identity.user_id || live_login != self.identity.login.as_deref() {
            return Err(failed(
                "Forgejo/Gitea token account does not match the bound host identity",
            ));
        }
        Ok(())
    }

    fn parse_preview(&self, preview: &ActionPreview) -> Result<ParsedPreview, TransportError> {
        if preview.account != self.account || !preview.is_complete() {
            return Err(failed("unsupported Forgejo/Gitea action or account"));
        }
        let (owner, repo) = parse_repository(&preview.target.repository)?;
        let subject = ForgejoSubject::parse(&preview.target.subject)?;
        let action = ForgejoAction::decode_effect(preview.action_kind, &preview.effect)?;
        validate_subject_for_action(&action, &subject, &preview.expected_revision)?;
        Ok(ParsedPreview {
            owner: owner.to_owned(),
            repo: repo.to_owned(),
            subject,
            action,
            expected_revision: preview.expected_revision.clone(),
        })
    }
}

struct ParsedPreview {
    owner: String,
    repo: String,
    subject: ForgejoSubject,
    action: ForgejoAction,
    expected_revision: String,
}

impl<T: ForgejoHttpTransport> ActionTransport for ForgejoActionTransport<T> {
    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError> {
        let (owner, repo) = parse_repository(repository)?;
        let subject = ForgejoSubject::parse(target)?;
        let mut connector = self.lock_connector()?;
        self.verify_account(&mut connector)?;
        match subject {
            ForgejoSubject::PullRequest(number) => {
                let pull = connector.read_json(&pull_path(owner, repo, number))?;
                pull["head"]["sha"]
                    .as_str()
                    .filter(|sha| !sha.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| failed("Forgejo/Gitea did not return a pull request head SHA"))
            }
            ForgejoSubject::Issue(number) => {
                let issue = connector
                    .read_json(&format!("{}/issues/{number}", repository_path(owner, repo)))?;
                if issue
                    .get("pull_request")
                    .is_some_and(|value| !value.is_null())
                {
                    return Err(failed("the subject is a pull request, not an issue"));
                }
                issue["updated_at"]
                    .as_str()
                    .filter(|ts| !ts.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| failed("Forgejo/Gitea did not return an issue revision"))
            }
            ForgejoSubject::Commit(sha) => {
                let commit = connector.read_json(&format!(
                    "{}/git/commits/{}",
                    repository_path(owner, repo),
                    segment(&sha)
                ))?;
                commit["sha"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| failed("Forgejo/Gitea did not return a commit SHA"))
            }
        }
    }

    fn permission_allowed(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        if preview.account != self.account {
            return Ok(false);
        }
        let parsed = self.parse_preview(preview)?;
        let mut connector = self.lock_connector()?;
        self.verify_account(&mut connector)?;
        if matches!(parsed.action, ForgejoAction::Merge { .. })
            && connector
                .check_action_supported("merge_pull_request")
                .is_err()
        {
            return Ok(false);
        }
        let repo = connector.read_json(&repository_path(&parsed.owner, &parsed.repo))?;
        if repo["archived"].as_bool() == Some(true) {
            return Ok(false);
        }
        let permissions = &repo["permissions"];
        let allowed = match parsed.action {
            ForgejoAction::CreateCommitStatus { .. } | ForgejoAction::Merge { .. } => {
                permissions["push"].as_bool() == Some(true)
                    || permissions["admin"].as_bool() == Some(true)
            }
            ForgejoAction::Comment { .. }
            | ForgejoAction::ReviewComment { .. }
            | ForgejoAction::ApproveReview { .. }
            | ForgejoAction::RequestChanges { .. } => {
                permissions["pull"].as_bool() == Some(true)
                    || permissions["push"].as_bool() == Some(true)
                    || permissions["admin"].as_bool() == Some(true)
            }
        };
        Ok(allowed)
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        let parsed = self.parse_preview(preview)?;
        let mut connector = self.lock_connector()?;
        self.verify_account(&mut connector)?;
        match parsed.action {
            ForgejoAction::CreateCommitStatus {
                context,
                state,
                description,
            } => {
                let outcome = connector.get_commit_statuses(
                    &parsed.owner,
                    &parsed.repo,
                    &parsed.expected_revision,
                    0,
                );
                let matches_status = |entries: &[crate::CheckEntry]| {
                    entries.iter().any(|entry| {
                        entry.name == context
                            && entry.status.as_deref() == Some(state.as_str())
                            && entry.title.as_deref().unwrap_or("") == description
                    })
                };
                match outcome {
                    FetchOutcome::Complete { value, .. } => Ok(matches_status(&value)),
                    FetchOutcome::Empty { .. } => Ok(false),
                    FetchOutcome::Partial { value, reason, .. } => {
                        if matches_status(&value) {
                            Ok(true)
                        } else {
                            Err(failed(&format!(
                                "commit status read-back incomplete: {reason}"
                            )))
                        }
                    }
                    FetchOutcome::Denied { message, .. }
                    | FetchOutcome::Deleted { message, .. }
                    | FetchOutcome::RateLimited { message, .. } => Err(failed(&format!(
                        "commit status read-back failed: {message}"
                    ))),
                    FetchOutcome::Stale { reason, .. } => {
                        Err(failed(&format!("commit status read-back stale: {reason}")))
                    }
                }
            }
            ForgejoAction::Comment { body } => {
                let number = match parsed.subject {
                    ForgejoSubject::PullRequest(n) | ForgejoSubject::Issue(n) => n,
                    ForgejoSubject::Commit(_) => {
                        return Err(failed("comment requires a pull request or issue subject"));
                    }
                };
                let (comments, reason) =
                    connector.read_issue_comments_complete(&parsed.owner, &parsed.repo, number)?;
                let found = comments.iter().any(|comment| {
                    comment.body == body
                        && comment.author.as_deref() == self.identity.login.as_deref()
                });
                if found {
                    Ok(true)
                } else if let Some(reason) = reason {
                    Err(failed(&format!("comment read-back incomplete: {reason}")))
                } else {
                    Ok(false)
                }
            }
            ForgejoAction::ReviewComment { body }
            | ForgejoAction::ApproveReview { body }
            | ForgejoAction::RequestChanges { body } => {
                let number = match parsed.subject {
                    ForgejoSubject::PullRequest(n) => n,
                    _ => return Err(failed("review requires a pull request subject")),
                };
                let expected_state = match preview.action_kind {
                    ActionKind::Comment => "COMMENT",
                    ActionKind::ApproveReview => "APPROVED",
                    ActionKind::RequestChanges => "REQUEST_CHANGES",
                    _ => return Err(failed("unexpected review action kind")),
                };
                let outcome = connector.list_reviews(&parsed.owner, &parsed.repo, number, 0);
                let matches_review = |reviews: &[crate::ReviewRecord]| {
                    reviews.iter().any(|review| {
                        review.author.as_deref() == self.identity.login.as_deref()
                            && review.state == expected_state
                            && review.body == body
                            && review.commit_id.as_deref()
                                == Some(parsed.expected_revision.as_str())
                    })
                };
                match outcome {
                    FetchOutcome::Complete { value, .. } => Ok(matches_review(&value)),
                    FetchOutcome::Empty { .. } => Ok(false),
                    FetchOutcome::Partial { value, reason, .. } => {
                        if matches_review(&value) {
                            Ok(true)
                        } else {
                            Err(failed(&format!("review read-back incomplete: {reason}")))
                        }
                    }
                    FetchOutcome::Denied { message, .. }
                    | FetchOutcome::Deleted { message, .. }
                    | FetchOutcome::RateLimited { message, .. } => {
                        Err(failed(&format!("review read-back failed: {message}")))
                    }
                    FetchOutcome::Stale { reason, .. } => {
                        Err(failed(&format!("review read-back stale: {reason}")))
                    }
                }
            }
            ForgejoAction::Merge { .. } => {
                let number = match parsed.subject {
                    ForgejoSubject::PullRequest(n) => n,
                    _ => return Err(failed("merge requires a pull request subject")),
                };
                let pull = connector.read_json(&pull_path(&parsed.owner, &parsed.repo, number))?;
                match pull["merged"].as_bool() {
                    Some(true) => {
                        if pull["head"]["sha"].as_str() == Some(parsed.expected_revision.as_str()) {
                            Ok(true)
                        } else {
                            Err(failed(
                                "pull request was merged at a different head revision",
                            ))
                        }
                    }
                    Some(false) => {
                        if pull["state"].as_str() == Some("open") {
                            Ok(false)
                        } else {
                            Err(failed(
                                "pull request is not open; merge read-back cannot prove absence",
                            ))
                        }
                    }
                    None => Err(failed("pull request response missing merged flag")),
                }
            }
        }
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        let parsed = self.parse_preview(preview)?;
        let mut connector = self.lock_connector()?;
        self.verify_account(&mut connector)?;
        match parsed.action {
            ForgejoAction::CreateCommitStatus {
                context,
                state,
                description,
            } => {
                let entry = connector.create_commit_status(
                    &parsed.owner,
                    &parsed.repo,
                    &parsed.expected_revision,
                    &context,
                    &state,
                    &description,
                    dispatch,
                )?;
                Ok(format!(
                    "commit status created: {}={}",
                    entry.name,
                    entry.status.as_deref().unwrap_or(&state)
                ))
            }
            ForgejoAction::Comment { body } => {
                let number = match parsed.subject {
                    ForgejoSubject::PullRequest(n) | ForgejoSubject::Issue(n) => n,
                    ForgejoSubject::Commit(_) => {
                        return Err(failed("comment requires a pull request or issue subject"));
                    }
                };
                let record = connector.create_comment(
                    &parsed.owner,
                    &parsed.repo,
                    number,
                    &body,
                    dispatch,
                )?;
                Ok(format!("comment created: {}", record.id))
            }
            ForgejoAction::ReviewComment { body } => {
                let number = match parsed.subject {
                    ForgejoSubject::PullRequest(n) => n,
                    _ => return Err(failed("review requires a pull request subject")),
                };
                let record = connector.submit_review(
                    &parsed.owner,
                    &parsed.repo,
                    number,
                    "COMMENT",
                    &body,
                    &parsed.expected_revision,
                    dispatch,
                )?;
                Ok(format!(
                    "review submitted: {} ({})",
                    record.id, record.state
                ))
            }
            ForgejoAction::ApproveReview { body } => {
                let number = match parsed.subject {
                    ForgejoSubject::PullRequest(n) => n,
                    _ => return Err(failed("review requires a pull request subject")),
                };
                let record = connector.submit_review(
                    &parsed.owner,
                    &parsed.repo,
                    number,
                    "APPROVED",
                    &body,
                    &parsed.expected_revision,
                    dispatch,
                )?;
                Ok(format!(
                    "review submitted: {} ({})",
                    record.id, record.state
                ))
            }
            ForgejoAction::RequestChanges { body } => {
                let number = match parsed.subject {
                    ForgejoSubject::PullRequest(n) => n,
                    _ => return Err(failed("review requires a pull request subject")),
                };
                let record = connector.submit_review(
                    &parsed.owner,
                    &parsed.repo,
                    number,
                    "REQUEST_CHANGES",
                    &body,
                    &parsed.expected_revision,
                    dispatch,
                )?;
                Ok(format!(
                    "review submitted: {} ({})",
                    record.id, record.state
                ))
            }
            ForgejoAction::Merge { method } => {
                let number = match parsed.subject {
                    ForgejoSubject::PullRequest(n) => n,
                    _ => return Err(failed("merge requires a pull request subject")),
                };
                connector.merge_pull_request(
                    &parsed.owner,
                    &parsed.repo,
                    number,
                    &method,
                    &parsed.expected_revision,
                    dispatch,
                )?;
                Ok(format!("pull request #{number} merged ({method})"))
            }
        }
    }
}

fn account_id_for_identity(
    identity: &HostIdentity,
    user_id: u64,
) -> Result<String, TransportError> {
    let provider = match identity.flavor {
        ForgeFlavor::Forgejo => "forgejo",
        ForgeFlavor::Gitea => "gitea",
    };
    let authority = identity
        .base_url
        .split_once("://")
        .and_then(|(_, rest)| rest.split('/').next())
        .filter(|authority| !authority.is_empty())
        .ok_or_else(|| failed("invalid Forgejo/Gitea host base URL"))?
        .to_ascii_lowercase();
    Ok(format!("{provider}:{authority}:{user_id}"))
}

fn parse_repository(value: &str) -> Result<(&str, &str), TransportError> {
    fn valid(segment: &str) -> bool {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    }
    let (owner, repo) = value
        .split_once('/')
        .ok_or_else(|| failed("expected a Forgejo/Gitea owner/repository"))?;
    if !valid(owner) || !valid(repo) {
        return Err(failed("expected a Forgejo/Gitea owner/repository"));
    }
    Ok((owner, repo))
}

fn parse_number(value: &str) -> Result<u64, TransportError> {
    value
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| failed("invalid Forgejo/Gitea subject number"))
}

fn validate_commit_sha(value: &str) -> Result<&str, TransportError> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(failed("invalid Forgejo/Gitea commit SHA"));
    }
    Ok(value)
}

fn validate_subject_for_action(
    action: &ForgejoAction,
    subject: &ForgejoSubject,
    expected_revision: &str,
) -> Result<(), TransportError> {
    match action {
        ForgejoAction::CreateCommitStatus { .. } => match subject {
            ForgejoSubject::PullRequest(_) => Ok(()),
            ForgejoSubject::Commit(sha) if sha == expected_revision => Ok(()),
            ForgejoSubject::Commit(_) => Err(failed(
                "commit status subject SHA must match expected_revision",
            )),
            ForgejoSubject::Issue(_) => Err(failed(
                "commit status requires a pull request or commit subject",
            )),
        },
        ForgejoAction::Comment { .. } => match subject {
            ForgejoSubject::PullRequest(_) | ForgejoSubject::Issue(_) => Ok(()),
            ForgejoSubject::Commit(_) => {
                Err(failed("comment requires a pull request or issue subject"))
            }
        },
        ForgejoAction::ReviewComment { .. }
        | ForgejoAction::ApproveReview { .. }
        | ForgejoAction::RequestChanges { .. }
        | ForgejoAction::Merge { .. } => match subject {
            ForgejoSubject::PullRequest(_) => Ok(()),
            _ => Err(failed(
                "review and merge actions require a pull request subject",
            )),
        },
    }
}

fn required_str<'a>(value: &'a Value, key: &str) -> Result<&'a str, TransportError> {
    value[key]
        .as_str()
        .ok_or_else(|| failed("missing required Forgejo/Gitea effect field"))
}

fn failed(reason: &str) -> TransportError {
    TransportError::Failed(reason.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_subjects_repositories_and_revisions() {
        assert!(parse_repository("owner/repo").is_ok());
        assert!(parse_repository("owner/../repo").is_err());
        assert!(parse_repository("owner").is_err());
        assert_eq!(
            ForgejoSubject::parse("pull/7").unwrap(),
            ForgejoSubject::PullRequest(7)
        );
        assert_eq!(
            ForgejoSubject::parse("issue/12").unwrap(),
            ForgejoSubject::Issue(12)
        );
        assert_eq!(
            ForgejoSubject::parse("commit/abc123").unwrap(),
            ForgejoSubject::Commit("abc123".to_owned())
        );
        assert!(ForgejoSubject::parse("pull/0").is_err());
        assert!(ForgejoSubject::parse("branch/main").is_err());

        let action = ForgejoAction::Merge {
            method: "merge".to_owned(),
        };
        assert!(
            action
                .preview(
                    "forgejo:forge.example:3",
                    "owner/repo",
                    &ForgejoSubject::PullRequest(7),
                    "",
                    "key-1",
                )
                .is_err()
        );
        let preview = action
            .preview(
                "forgejo:forge.example:3",
                "owner/repo",
                &ForgejoSubject::PullRequest(7),
                "head-sha",
                "key-1",
            )
            .unwrap();
        assert_eq!(preview.action_kind, ActionKind::Merge);
        assert_eq!(preview.action_class, ActionKind::Merge.class());
        assert_eq!(preview.expected_revision, "head-sha");
    }
}
