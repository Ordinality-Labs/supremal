use std::process::{Command, Stdio};

use forge_core::action::{ActionKind, ActionPreview, ActionTarget};
use forge_git::refresh::RehearsedRefresh;
use forge_git::safe_git_command;
use forge_store::{ActionRecord, SqliteStore};
use serde_json::Value;

use crate::TransportError;
use crate::github::GhCliTransport;

use super::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, ActionTransport, Dispatch,
};

pub struct GitHubRefresh<'a> {
    github: GhCliActionTransport,
    rehearsal: &'a RehearsedRefresh,
    target: ActionTarget,
    branch: String,
}

impl<'a> GitHubRefresh<'a> {
    pub fn new(
        transport: GhCliTransport,
        repo: &str,
        pull: u64,
        branch: &str,
        rehearsal: &'a RehearsedRefresh,
    ) -> Result<Self, TransportError> {
        repository(repo)?;
        if pull == 0 || !branch.starts_with("refs/heads/") {
            return Err(failed("expected a pull request and full branch ref"));
        }
        let output = safe_git_command(None, &["check-ref-format", branch], None, false)
            .output()
            .map_err(|_| failed("could not validate branch ref"))?;
        if !output.status.success() {
            return Err(failed("invalid branch ref"));
        }
        Ok(Self {
            github: GhCliActionTransport::new(transport),
            rehearsal,
            target: ActionTarget {
                repository: repo.to_owned(),
                subject: format!("pull/{pull}"),
            },
            branch: branch.to_owned(),
        })
    }

    pub fn preview(&self, idempotency_key: &str) -> ActionPreview {
        ActionPreview {
            account: self.github.account.clone(),
            target: self.target.clone(),
            expected_revision: self.rehearsal.head().to_owned(),
            effect: format!(
                "{} <- {} (resolve rehearsal conflict against {})",
                self.branch,
                self.rehearsal.candidate(),
                self.rehearsal.trunk()
            ),
            cost: "restarts branch checks and may lose its queue position".to_owned(),
            action_class: ActionKind::PushBranch.class(),
            action_kind: ActionKind::PushBranch,
            idempotency_key: idempotency_key.to_owned(),
        }
    }

    pub fn execute(
        &self,
        store: &mut SqliteStore,
        request: &ActionRequest,
        conditions: impl FnMut(&ActionPreview) -> Result<ActionConditions, TransportError>,
    ) -> Result<ActionRecord, ActionError> {
        self.github.transport.require_store(store)?;
        self.validate_preview(&request.preview)?;
        ActionPipeline::new(store, &RefreshTransport(self)).execute(request, conditions)
    }

    fn validate_preview(&self, preview: &ActionPreview) -> Result<(), TransportError> {
        if preview.is_complete() && preview == &self.preview(&preview.idempotency_key) {
            Ok(())
        } else {
            Err(failed("preview does not match the rehearsed refresh"))
        }
    }

    fn pull(&self) -> Result<Value, TransportError> {
        let (_, number) = subject(&self.target.subject)?;
        self.github.require_account(&self.target.repository)?;
        self.github.api(
            &format!("repos/{}/pulls/{number}", self.target.repository),
            false,
        )
    }

    fn eligible_target(&self, pull: &Value) -> bool {
        let repo_matches = |actual: &Value| {
            actual
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(&self.target.repository))
        };
        repo_matches(&pull["head"]["repo"]["full_name"])
            && repo_matches(&pull["base"]["repo"]["full_name"])
            && pull["state"].as_str() == Some("open")
            && pull["head"]["ref"].as_str() == self.branch.strip_prefix("refs/heads/")
            && pull["head"]["ref"] != pull["base"]["ref"]
            && pull["head"]["ref"] != pull["base"]["repo"]["default_branch"]
            && pull["base"]["sha"].as_str() == Some(self.rehearsal.trunk())
    }
}

struct RefreshTransport<'a>(&'a GitHubRefresh<'a>);

impl<'a> std::ops::Deref for RefreshTransport<'a> {
    type Target = GitHubRefresh<'a>;

    fn deref(&self) -> &Self::Target {
        self.0
    }
}

impl ActionTransport for RefreshTransport<'_> {
    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError> {
        if repository != self.target.repository || target != self.target.subject {
            return Err(failed("unexpected refresh target"));
        }
        self.github.read_revision(repository, target)
    }

    fn permission_allowed(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        self.validate_preview(preview)?;
        if !self.eligible_target(&self.pull()?) {
            return Ok(false);
        }
        let repo = self
            .github
            .api(&format!("repos/{}", self.target.repository), false)?;
        Ok(repo["permissions"]["push"].as_bool() == Some(true))
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        self.validate_preview(preview)?;
        let pull = self.pull()?;
        if pull["head"]["ref"].as_str() != self.branch.strip_prefix("refs/heads/")
            || !pull["head"]["repo"]["full_name"]
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(&self.target.repository))
        {
            return Err(failed("unable to verify the rehearsed branch"));
        }
        Ok(pull["head"]["sha"]
            .as_str()
            .ok_or_else(|| failed("missing pull head"))?
            == self.rehearsal.candidate())
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        self.validate_preview(preview)?;
        let pull = self.pull()?;
        if !self.eligible_target(&pull)
            || pull["head"]["sha"].as_str() != Some(self.rehearsal.head())
        {
            return Err(failed("pull request changed since rehearsal"));
        }
        let host = self.github.transport.account().instance();
        let url = format!("https://{host}/{}.git", self.target.repository);
        let credential_helper = format!("credential.https://{host}.helper=!gh auth git-credential");
        let lease = format!(
            "--force-with-lease={}:{}",
            self.branch,
            self.rehearsal.head()
        );
        let refspec = format!("{}:{}", self.rehearsal.candidate(), self.branch);
        let args = [
            "-c",
            &credential_helper,
            "push",
            "--porcelain",
            &lease,
            "--",
            &url,
            &refspec,
        ];
        let mut command = safe_git_command(Some(self.rehearsal.mirror()), &args, None, true);
        self.github.transport.configure(&mut command)?;
        command
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env_remove("GIT_ASKPASS")
            .env_remove("SSH_ASKPASS")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = dispatch.start(|| {
            command
                .spawn()
                .map_err(|_| failed("could not run refresh push"))
        })?;
        let (status, _) = dispatch.wait_for_child(child)?;
        if !status.success() {
            return Err(failed("refresh push was not confirmed"));
        }
        Ok("branch refreshed to resolve rehearsal conflict".to_owned())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitHubSubject {
    PullRequest(u64),
    Issue(u64),
}

pub struct AddLabelAction {
    pub repository: String,
    pub subject: GitHubSubject,
    pub label: String,
}

impl AddLabelAction {
    pub fn preview(
        &self,
        account: &str,
        expected_revision: &str,
        idempotency_key: &str,
    ) -> ActionPreview {
        let subject = match self.subject {
            GitHubSubject::PullRequest(number) => format!("pull/{number}"),
            GitHubSubject::Issue(number) => format!("issue/{number}"),
        };
        ActionPreview {
            account: account.to_owned(),
            target: ActionTarget {
                repository: self.repository.clone(),
                subject,
            },
            expected_revision: expected_revision.to_owned(),
            effect: self.label.clone(),
            cost: "no monetary cost".to_owned(),
            action_class: ActionKind::AddLabel.class(),
            action_kind: ActionKind::AddLabel,
            idempotency_key: idempotency_key.to_owned(),
        }
    }
}

pub struct RequestReviewersAction {
    pub repository: String,
    pub pull_number: u64,
    pub reviewers: Vec<String>,
}

impl RequestReviewersAction {
    pub fn preview(
        &self,
        account: &str,
        expected_revision: &str,
        idempotency_key: &str,
    ) -> Result<ActionPreview, ActionError> {
        let (users, teams) = split_reviewers(&self.reviewers)?;
        if self.pull_number == 0 || (users.is_empty() && teams.is_empty()) {
            return Err(ActionError::Invalid("incomplete reviewer request action"));
        }
        let effect = serde_json::json!({
            "reviewers": users,
            "team_reviewers": teams,
        })
        .to_string();
        let preview = ActionPreview {
            account: account.to_owned(),
            target: ActionTarget {
                repository: self.repository.clone(),
                subject: format!("pull/{}", self.pull_number),
            },
            expected_revision: expected_revision.to_owned(),
            effect,
            cost: "one GitHub reviewer request".to_owned(),
            action_class: ActionKind::RequestReviewers.class(),
            action_kind: ActionKind::RequestReviewers,
            idempotency_key: idempotency_key.to_owned(),
        };
        if !preview.is_complete() {
            return Err(ActionError::Invalid("incomplete reviewer request action"));
        }
        Ok(preview)
    }
}

/// GitHub transport restricted to a profile and permanent account identity.
pub struct GhCliActionTransport {
    account: String,
    transport: GhCliTransport,
}

impl GhCliActionTransport {
    pub fn new(transport: GhCliTransport) -> Self {
        Self {
            account: transport.account().to_string(),
            transport,
        }
    }

    fn require_account(&self, repository: &str) -> Result<(), TransportError> {
        self.transport.require_repository(repository)?;
        self.transport.verify_login()
    }

    fn label_endpoint(&self, preview: &ActionPreview) -> Result<String, TransportError> {
        if preview.action_kind != ActionKind::AddLabel
            || preview.account != self.account
            || !preview.is_complete()
        {
            return Err(failed("unsupported action or account"));
        }
        let (_, number) = subject(&preview.target.subject)?;
        let repo = repository(&preview.target.repository)?;
        Ok(format!("repos/{repo}/issues/{number}/labels"))
    }

    fn reviewers_endpoint(&self, preview: &ActionPreview) -> Result<String, TransportError> {
        if preview.action_kind != ActionKind::RequestReviewers
            || preview.account != self.account
            || !preview.is_complete()
        {
            return Err(failed("unsupported action or account"));
        }
        let (is_pull, number) = subject(&preview.target.subject)?;
        if !is_pull {
            return Err(failed("reviewer requests require a pull request subject"));
        }
        let repo = repository(&preview.target.repository)?;
        Ok(format!("repos/{repo}/pulls/{number}/requested_reviewers"))
    }

    fn api(&self, endpoint: &str, paginate: bool) -> Result<Value, TransportError> {
        let mut command = self.command("GET", endpoint)?;
        if paginate {
            command.args(["--paginate", "--slurp"]);
        }
        gh_response(spawn(&mut command)?)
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
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        Ok(command)
    }
}

impl ActionTransport for GhCliActionTransport {
    fn read_revision(&self, repo: &str, target: &str) -> Result<String, TransportError> {
        let repo = repository(repo)?;
        let (is_pull, number) = subject(target)?;
        let collection = if is_pull { "pulls" } else { "issues" };
        self.require_account(repo)?;
        let value = self.api(&format!("repos/{repo}/{collection}/{number}"), false)?;
        let revision = if is_pull {
            &value["head"]["sha"]
        } else if value.get("pull_request").is_some() {
            return Err(failed("the subject is a pull request, not an issue"));
        } else {
            &value["updated_at"]
        };
        revision
            .as_str()
            .filter(|revision| !revision.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| failed("GitHub did not return a target revision"))
    }

    fn permission_allowed(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        if preview.account != self.account {
            return Ok(false);
        }
        match preview.action_kind {
            ActionKind::AddLabel => {
                self.label_endpoint(preview)?;
            }
            ActionKind::RequestReviewers => {
                self.reviewers_endpoint(preview)?;
            }
            _ => return Err(failed("unsupported action or account")),
        }
        self.require_account(&preview.target.repository)?;
        let repo = self.api(&format!("repos/{}", preview.target.repository), false)?;
        let permissions = &repo["permissions"];
        Ok(["push", "triage", "maintain", "admin"]
            .iter()
            .any(|key| permissions[key].as_bool() == Some(true)))
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        match preview.action_kind {
            ActionKind::AddLabel => {
                let endpoint = self.label_endpoint(preview)?;
                self.require_account(&preview.target.repository)?;
                let response = self.api(&endpoint, true)?;
                let pages = response
                    .as_array()
                    .ok_or_else(|| failed("invalid GitHub labels response"))?;
                labels_contain(pages, &preview.effect)
            }
            ActionKind::RequestReviewers => {
                let endpoint = self.reviewers_endpoint(preview)?;
                let (users, teams) = parse_reviewers_effect(&preview.effect)?;
                self.require_account(&preview.target.repository)?;
                let response = self.api(&endpoint, false)?;
                requested_reviewers_contain(&response, &users, &teams)
            }
            _ => Err(failed("unsupported action or account")),
        }
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        match preview.action_kind {
            ActionKind::AddLabel => {
                let endpoint = self.label_endpoint(preview)?;
                self.require_account(&preview.target.repository)?;
                let mut command = self.command("POST", &endpoint)?;
                command.args(["--raw-field", &format!("labels[]={}", preview.effect)]);
                let child = dispatch.start(|| spawn(&mut command))?;
                let (status, stdout) = dispatch.wait_for_child(child)?;
                let result = parse_response(status, &stdout)?;
                let labels = result
                    .as_array()
                    .ok_or_else(|| failed("invalid GitHub labels response"))?;
                if !labels.iter().any(|label| {
                    label["name"]
                        .as_str()
                        .is_some_and(|name| name.eq_ignore_ascii_case(&preview.effect))
                }) {
                    return Err(failed("GitHub did not confirm the requested label"));
                }
                Ok(format!("label added: {}", preview.effect))
            }
            ActionKind::RequestReviewers => {
                let endpoint = self.reviewers_endpoint(preview)?;
                let (users, teams) = parse_reviewers_effect(&preview.effect)?;
                self.require_account(&preview.target.repository)?;
                let mut command = self.command("POST", &endpoint)?;
                for user in &users {
                    command.args(["--raw-field", &format!("reviewers[]={user}")]);
                }
                for team in &teams {
                    command.args(["--raw-field", &format!("team_reviewers[]={team}")]);
                }
                let child = dispatch.start(|| spawn(&mut command))?;
                let (status, stdout) = dispatch.wait_for_child(child)?;
                let _ = parse_response(status, &stdout)?;
                Ok(format!(
                    "reviewers requested: {}",
                    users
                        .iter()
                        .chain(teams.iter())
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            }
            _ => Err(failed("unsupported action or account")),
        }
    }
}

fn split_reviewers(raw: &[String]) -> Result<(Vec<String>, Vec<String>), ActionError> {
    let mut users = Vec::new();
    let mut teams = Vec::new();
    for entry in raw {
        let trimmed = entry.trim();
        let stripped = trimmed.strip_prefix('@').unwrap_or(trimmed);
        if stripped.is_empty() || stripped.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(ActionError::Invalid("invalid reviewer identifier"));
        }
        if let Some((org, slug)) = stripped.split_once('/') {
            if org.is_empty() || slug.is_empty() || slug.contains('/') {
                return Err(ActionError::Invalid("invalid team reviewer identifier"));
            }
            if !teams
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(slug))
            {
                teams.push(slug.to_owned());
            }
        } else if !users
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(stripped))
        {
            users.push(stripped.to_owned());
        }
    }
    Ok((users, teams))
}

fn parse_reviewers_effect(effect: &str) -> Result<(Vec<String>, Vec<String>), TransportError> {
    let value: Value =
        serde_json::from_str(effect).map_err(|_| failed("invalid reviewer request payload"))?;
    let parse_list = |key: &str| -> Result<Vec<String>, TransportError> {
        let Some(arr) = value.get(key).and_then(Value::as_array) else {
            return Err(failed("missing reviewer list in action payload"));
        };
        arr.iter()
            .map(|item| {
                item.as_str()
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| failed("invalid reviewer entry in action payload"))
            })
            .collect()
    };
    let users = parse_list("reviewers")?;
    let teams = parse_list("team_reviewers")?;
    if users.is_empty() && teams.is_empty() {
        return Err(failed("empty reviewer request payload"));
    }
    Ok((users, teams))
}

fn requested_reviewers_contain(
    response: &Value,
    expected_users: &[String],
    expected_teams: &[String],
) -> Result<bool, TransportError> {
    let users = response
        .get("users")
        .and_then(Value::as_array)
        .ok_or_else(|| failed("invalid GitHub requested_reviewers response"))?;
    let teams = response
        .get("teams")
        .and_then(Value::as_array)
        .ok_or_else(|| failed("invalid GitHub requested_reviewers response"))?;
    let all_users = expected_users.iter().all(|expected| {
        users.iter().any(|user| {
            user["login"]
                .as_str()
                .is_some_and(|login| login.eq_ignore_ascii_case(expected))
        })
    });
    let all_teams = expected_teams.iter().all(|expected| {
        teams.iter().any(|team| {
            team["slug"]
                .as_str()
                .is_some_and(|slug| slug.eq_ignore_ascii_case(expected))
        })
    });
    Ok(all_users && all_teams)
}

fn labels_contain(pages: &[Value], expected: &str) -> Result<bool, TransportError> {
    if pages.is_empty() {
        return Err(failed("missing GitHub labels page"));
    }
    for page in pages {
        let labels = page
            .as_array()
            .ok_or_else(|| failed("invalid GitHub labels page"))?;
        for label in labels {
            let name = label["name"]
                .as_str()
                .ok_or_else(|| failed("missing GitHub label name"))?;
            if name.eq_ignore_ascii_case(expected) {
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

fn subject(target: &str) -> Result<(bool, u64), TransportError> {
    let (kind, number) = target
        .split_once('/')
        .ok_or_else(|| failed("invalid GitHub subject"))?;
    let number = number
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| failed("invalid GitHub subject number"))?;
    match kind {
        "pull" => Ok((true, number)),
        "issue" => Ok((false, number)),
        _ => Err(failed("expected a GitHub issue or pull request")),
    }
}

fn spawn(command: &mut Command) -> Result<std::process::Child, TransportError> {
    command
        .spawn()
        .map_err(|error| TransportError::Offline(format!("could not invoke gh: {error}")))
}

fn gh_response(child: std::process::Child) -> Result<Value, TransportError> {
    let result = child
        .wait_with_output()
        .map_err(|_| failed("could not wait for gh"))?;
    parse_response(result.status, &result.stdout)
}

fn parse_response(
    status: std::process::ExitStatus,
    stdout: &[u8],
) -> Result<Value, TransportError> {
    if !status.success() {
        return Err(failed("gh api request failed"));
    }
    serde_json::from_slice(stdout).map_err(|_| failed("invalid JSON from gh api"))
}

fn failed(reason: &str) -> TransportError {
    TransportError::Failed(reason.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_all_pages_and_does_not_treat_malformed_results_as_absence() {
        assert!(labels_contain(&[json!([]), json!([{"name":"Ready"}])], "ready").unwrap());
        assert!(!labels_contain(&[json!([])], "ready").unwrap());
        assert!(labels_contain(&[], "ready").is_err());
        assert!(labels_contain(&[json!([{}])], "ready").is_err());
    }

    #[test]
    fn restricts_the_write_endpoint_to_the_previewed_label_and_account() {
        let profile =
            forge_store::profile::Profile::new(std::path::Path::new("."), "test").unwrap();
        let account = forge_core::account::AccountId::new("github", "github.com", "1").unwrap();
        let transport = GhCliActionTransport::new(GhCliTransport::new(profile, account).unwrap());
        let mut preview = AddLabelAction {
            repository: "owner/repo".to_owned(),
            subject: GitHubSubject::PullRequest(1),
            label: "ready".to_owned(),
        }
        .preview("github:github.com:1", "sha", "key");
        assert_eq!(
            transport.label_endpoint(&preview).unwrap(),
            "repos/owner/repo/issues/1/labels"
        );
        preview.account = "another".to_owned();
        assert!(transport.label_endpoint(&preview).is_err());
        assert!(repository("owner/../user").is_err());
        assert!(subject("issue/0").is_err());
    }

    #[test]
    fn request_reviewers_action_validates_and_checks_existing_requests() {
        let profile =
            forge_store::profile::Profile::new(std::path::Path::new("."), "test").unwrap();
        let account = forge_core::account::AccountId::new("github", "github.com", "1").unwrap();
        let transport = GhCliActionTransport::new(GhCliTransport::new(profile, account).unwrap());

        assert!(
            RequestReviewersAction {
                repository: "owner/repo".to_owned(),
                pull_number: 12,
                reviewers: vec![],
            }
            .preview("github:github.com:1", "sha", "key")
            .is_err()
        );

        let preview = RequestReviewersAction {
            repository: "owner/repo".to_owned(),
            pull_number: 12,
            reviewers: vec!["@alice".to_owned(), "@owner/core-team".to_owned()],
        }
        .preview("github:github.com:1", "sha", "key")
        .unwrap();
        assert_eq!(preview.action_kind, ActionKind::RequestReviewers);
        assert_eq!(
            transport.reviewers_endpoint(&preview).unwrap(),
            "repos/owner/repo/pulls/12/requested_reviewers"
        );

        let (users, teams) = parse_reviewers_effect(&preview.effect).unwrap();
        assert_eq!(users, vec!["alice"]);
        assert_eq!(teams, vec!["core-team"]);

        let already_requested = json!({
            "users": [{"login": "Alice"}],
            "teams": [{"slug": "core-team"}]
        });
        assert!(requested_reviewers_contain(&already_requested, &users, &teams).unwrap());

        let partially_requested = json!({
            "users": [{"login": "Alice"}],
            "teams": []
        });
        assert!(!requested_reviewers_contain(&partially_requested, &users, &teams).unwrap());
    }
}
