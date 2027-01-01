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

pub struct EnqueuePullRequestAction {
    pub repository: String,
    pub pull_request: u64,
    pub jump: bool,
}

impl EnqueuePullRequestAction {
    pub fn preview(
        &self,
        account: &str,
        expected_head_oid: &str,
        idempotency_key: &str,
    ) -> ActionPreview {
        ActionPreview {
            account: account.to_owned(),
            target: ActionTarget {
                repository: self.repository.clone(),
                subject: format!("pull/{}", self.pull_request),
            },
            expected_revision: expected_head_oid.to_owned(),
            effect: if self.jump { "jump" } else { "enqueue" }.to_owned(),
            cost: "queues pull request and may trigger merge_group checks".to_owned(),
            action_class: ActionKind::EnqueuePullRequest.class(),
            action_kind: ActionKind::EnqueuePullRequest,
            idempotency_key: idempotency_key.to_owned(),
        }
    }
}

pub struct DequeuePullRequestAction {
    pub repository: String,
    pub pull_request: u64,
}

impl DequeuePullRequestAction {
    pub fn preview(
        &self,
        account: &str,
        expected_head_oid: &str,
        idempotency_key: &str,
    ) -> ActionPreview {
        ActionPreview {
            account: account.to_owned(),
            target: ActionTarget {
                repository: self.repository.clone(),
                subject: format!("pull/{}", self.pull_request),
            },
            expected_revision: expected_head_oid.to_owned(),
            effect: "dequeue".to_owned(),
            cost: "removes pull request from merge queue".to_owned(),
            action_class: ActionKind::DequeuePullRequest.class(),
            action_kind: ActionKind::DequeuePullRequest,
            idempotency_key: idempotency_key.to_owned(),
        }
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

    fn queue_target<'a>(
        &self,
        preview: &'a ActionPreview,
    ) -> Result<(&'a str, &'a str, u64), TransportError> {
        if preview.account != self.account || !preview.is_complete() {
            return Err(failed("unsupported action or account"));
        }
        match preview.action_kind {
            ActionKind::EnqueuePullRequest => {
                if !matches!(preview.effect.as_str(), "enqueue" | "jump") {
                    return Err(failed("invalid enqueue pull request effect"));
                }
            }
            ActionKind::DequeuePullRequest => {
                if preview.effect != "dequeue" {
                    return Err(failed("invalid dequeue pull request effect"));
                }
            }
            _ => return Err(failed("unsupported action or account")),
        }
        let (is_pull, number) = subject(&preview.target.subject)?;
        if !is_pull {
            return Err(failed("merge queue actions require a pull request subject"));
        }
        let repo = repository(&preview.target.repository)?;
        let (owner, name) = repo
            .split_once('/')
            .ok_or_else(|| failed("expected a GitHub owner/repository"))?;
        Ok((owner, name, number))
    }

    fn graphql_command(&self, query: &str) -> Result<Command, TransportError> {
        let mut command = self.transport.command(&[
            "api",
            "--hostname",
            self.transport.account().instance(),
            "graphql",
            "-f",
            &format!("query={query}"),
        ])?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        Ok(command)
    }

    fn read_pull_queue_state(
        &self,
        owner: &str,
        name: &str,
        number: u64,
    ) -> Result<PullQueueState, TransportError> {
        let mut command = self.graphql_command(PULL_QUEUE_STATE_QUERY)?;
        command.args([
            "-f",
            &format!("owner={owner}"),
            "-f",
            &format!("repo={name}"),
            "-F",
            &format!("number={number}"),
        ]);
        let response = gh_response(spawn(&mut command)?)?;
        check_graphql_errors(&response)?;
        let pull = &response["data"]["repository"]["pullRequest"];
        if !pull.is_object() {
            return Err(failed("GitHub did not return pull request queue state"));
        }
        let node_id = pull["id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| failed("missing GitHub pull request node ID"))?
            .to_owned();
        let head_oid = pull["headRefOid"]
            .as_str()
            .filter(|oid| !oid.is_empty())
            .ok_or_else(|| failed("missing GitHub pull request head OID"))?
            .to_owned();
        let is_in_merge_queue = pull["isInMergeQueue"]
            .as_bool()
            .ok_or_else(|| failed("missing GitHub isInMergeQueue field"))?;
        let entry_id = pull["mergeQueueEntry"]["id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .map(str::to_owned);
        Ok(PullQueueState {
            node_id,
            head_oid,
            is_in_merge_queue,
            entry_id,
        })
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
                self.require_account(&preview.target.repository)?;
                let repo = self.api(&format!("repos/{}", preview.target.repository), false)?;
                let permissions = &repo["permissions"];
                Ok(["push", "triage", "maintain", "admin"]
                    .iter()
                    .any(|key| permissions[key].as_bool() == Some(true)))
            }
            ActionKind::EnqueuePullRequest | ActionKind::DequeuePullRequest => {
                self.queue_target(preview)?;
                self.require_account(&preview.target.repository)?;
                let repo = self.api(&format!("repos/{}", preview.target.repository), false)?;
                let permissions = &repo["permissions"];
                Ok(["push", "maintain", "admin"]
                    .iter()
                    .any(|key| permissions[key].as_bool() == Some(true)))
            }
            _ => Err(failed("unsupported action or account")),
        }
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
            ActionKind::EnqueuePullRequest => {
                let (owner, name, number) = self.queue_target(preview)?;
                self.require_account(&preview.target.repository)?;
                let state = self.read_pull_queue_state(owner, name, number)?;
                Ok(state.is_in_merge_queue && state.entry_id.is_some())
            }
            ActionKind::DequeuePullRequest => {
                let (owner, name, number) = self.queue_target(preview)?;
                self.require_account(&preview.target.repository)?;
                let state = self.read_pull_queue_state(owner, name, number)?;
                Ok(!state.is_in_merge_queue && state.entry_id.is_none())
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
            ActionKind::EnqueuePullRequest => {
                let (owner, name, number) = self.queue_target(preview)?;
                self.require_account(&preview.target.repository)?;
                let current = self.read_pull_queue_state(owner, name, number)?;
                if current.head_oid != preview.expected_revision {
                    return Err(failed("pull request head OID changed before enqueue"));
                }
                let jump = preview.effect == "jump";
                let mut command = self.graphql_command(ENQUEUE_PULL_REQUEST_MUTATION)?;
                command.args([
                    "-f",
                    &format!("pullRequestId={}", current.node_id),
                    "-f",
                    &format!("expectedHeadOid={}", preview.expected_revision),
                    "-F",
                    &format!("jump={jump}"),
                ]);
                let child = dispatch.start(|| spawn(&mut command))?;
                let (status, stdout) = dispatch.wait_for_child(child)?;
                let result = parse_response(status, &stdout)?;
                check_graphql_errors(&result)?;
                let entry = &result["data"]["enqueuePullRequest"]["mergeQueueEntry"];
                let entry_id = entry["id"]
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .ok_or_else(|| failed("GitHub did not confirm merge queue entry"))?;
                if !self.read_effect_applied(preview)? {
                    return Err(failed(
                        "GitHub merge queue read-back did not confirm pull request is queued",
                    ));
                }
                Ok(format!(
                    "pull request #{number} enqueued (entry {entry_id}, jump={jump})"
                ))
            }
            ActionKind::DequeuePullRequest => {
                let (owner, name, number) = self.queue_target(preview)?;
                self.require_account(&preview.target.repository)?;
                let current = self.read_pull_queue_state(owner, name, number)?;
                if current.head_oid != preview.expected_revision {
                    return Err(failed("pull request head OID changed before dequeue"));
                }
                let mut command = self.graphql_command(DEQUEUE_PULL_REQUEST_MUTATION)?;
                command.args(["-f", &format!("id={}", current.node_id)]);
                let child = dispatch.start(|| spawn(&mut command))?;
                let (status, stdout) = dispatch.wait_for_child(child)?;
                let result = parse_response(status, &stdout)?;
                check_graphql_errors(&result)?;
                if !self.read_effect_applied(preview)? {
                    return Err(failed(
                        "GitHub merge queue read-back did not confirm pull request was dequeued",
                    ));
                }
                Ok(format!("pull request #{number} dequeued"))
            }
            _ => Err(failed("unsupported action or account")),
        }
    }
}

const PULL_QUEUE_STATE_QUERY: &str = "query($owner:String!,$repo:String!,$number:Int!){repository(owner:$owner,name:$repo){pullRequest(number:$number){id headRefOid isInMergeQueue mergeQueueEntry{id position state jump headCommit{oid}}}}}";

const ENQUEUE_PULL_REQUEST_MUTATION: &str = "mutation($pullRequestId:ID!,$expectedHeadOid:GitObjectID!,$jump:Boolean!){enqueuePullRequest(input:{pullRequestId:$pullRequestId,expectedHeadOid:$expectedHeadOid,jump:$jump}){mergeQueueEntry{id position state jump headCommit{oid}}}}";

const DEQUEUE_PULL_REQUEST_MUTATION: &str =
    "mutation($id:ID!){dequeuePullRequest(input:{id:$id}){mergeQueueEntry{id}}}";

struct PullQueueState {
    node_id: String,
    head_oid: String,
    is_in_merge_queue: bool,
    entry_id: Option<String>,
}

fn check_graphql_errors(response: &Value) -> Result<(), TransportError> {
    if let Some(errors) = response["errors"].as_array()
        && !errors.is_empty()
    {
        let message = errors
            .iter()
            .filter_map(|err| err["message"].as_str())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(failed(if message.is_empty() {
            "GitHub GraphQL mutation failed"
        } else {
            &message
        }));
    }
    Ok(())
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

    #[cfg(unix)]
    #[test]
    fn enqueue_jump_and_dequeue_mutations_check_permissions_head_oid_stop_and_read_back() {
        use std::collections::BTreeMap;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{Arc, Mutex};

        use crate::credentials::CredentialStore;
        use forge_core::account::AccountId;
        use forge_core::action::{ActionActors, ActorRole, Grant};
        use forge_store::profile::Profile;

        #[derive(Default)]
        struct TestCredentials(Mutex<BTreeMap<String, String>>);

        impl CredentialStore for TestCredentials {
            fn get(&self, key: &str) -> Result<String, TransportError> {
                self.0
                    .lock()
                    .unwrap()
                    .get(key)
                    .cloned()
                    .ok_or_else(|| TransportError::Failed("missing test credential".into()))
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

        let root =
            std::env::temp_dir().join(format!("supremal-gh-mq-action-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let state_dir = root.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        fs::write(
            state_dir.join("head_oid"),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap();
        fs::write(state_dir.join("queued"), "false").unwrap();
        fs::write(state_dir.join("push_perm"), "true").unwrap();

        let fake_gh = root.join("fake-gh");
        fs::write(
            &fake_gh,
            format!(
                r#"#!/bin/sh
set -eu
STATE="{state}"
HEAD_OID="$(cat "$STATE/head_oid")"
QUEUED="$(cat "$STATE/queued")"
PUSH_PERM="$(cat "$STATE/push_perm")"
args="$*"
case "$args" in
  *" user"*)
    printf '{{"id":7,"login":"operator"}}'
    exit 0
    ;;
  *"repos/org/repo/pulls/27"*)
    printf '{{"head":{{"sha":"%s"}}}}' "$HEAD_OID"
    exit 0
    ;;
  *"repos/org/repo"*)
    printf '{{"permissions":{{"push":%s,"triage":true,"maintain":false,"admin":false}}}}' "$PUSH_PERM"
    exit 0
    ;;
  *"graphql"*"enqueuePullRequest"*)
    printf 'enqueue:%s\n' "$args" >> "$STATE/mutations.log"
    case "$args" in
      *"expectedHeadOid=$HEAD_OID"*)
        printf 'true' > "$STATE/queued"
        printf '{{"data":{{"enqueuePullRequest":{{"mergeQueueEntry":{{"id":"MQE_27","position":1,"state":"QUEUED","jump":true,"headCommit":{{"oid":"%s"}}}}}}}}}}' "$HEAD_OID"
        exit 0
        ;;
      *)
        printf '{{"errors":[{{"message":"expectedHeadOid mismatch"}}]}}'
        exit 0
        ;;
    esac
    ;;
  *"graphql"*"dequeuePullRequest"*)
    printf 'dequeue:%s\n' "$args" >> "$STATE/mutations.log"
    printf 'false' > "$STATE/queued"
    printf '{{"data":{{"dequeuePullRequest":{{"mergeQueueEntry":{{"id":"MQE_27"}}}}}}}}'
    exit 0
    ;;
  *"graphql"*"isInMergeQueue"*)
    if [ "$QUEUED" = "true" ]; then
      printf '{{"data":{{"repository":{{"pullRequest":{{"id":"PR_NODE_27","headRefOid":"%s","isInMergeQueue":true,"mergeQueueEntry":{{"id":"MQE_27","position":1,"state":"QUEUED","jump":true,"headCommit":{{"oid":"%s"}}}}}}}}}}}}' "$HEAD_OID" "$HEAD_OID"
    else
      printf '{{"data":{{"repository":{{"pullRequest":{{"id":"PR_NODE_27","headRefOid":"%s","isInMergeQueue":false,"mergeQueueEntry":null}}}}}}}}' "$HEAD_OID"
    fi
    exit 0
    ;;
  *)
    exit 1
    ;;
esac
"#,
                state = state_dir.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o700)).unwrap();

        let profile = Profile::new(&root, "work").unwrap();
        let account = AccountId::new("github", "github.com", "7").unwrap();
        let mut store = SqliteStore::open(profile.database()).unwrap();
        let key = store.prepare_account_credential(&account).unwrap();
        store.activate_account(&account).unwrap();
        store.bind_repository("org/repo", &account).unwrap();

        let creds = Arc::new(TestCredentials::default());
        let credential_ref = format!("synthetic-cred-{}", std::process::id());
        creds.set(&key, &credential_ref).unwrap();

        let mut gh_transport = GhCliTransport::new(profile, account.clone()).unwrap();
        gh_transport.set_test_harness(fake_gh, creds);
        let transport = GhCliActionTransport::new(gh_transport);

        let now = 100_i64;
        let grant_record = Grant {
            id: "mq-grant".to_owned(),
            actor: "agent".to_owned(),
            repository: "org/repo".to_owned(),
            max_class: ActionKind::EnqueuePullRequest.class(),
            kinds: vec![
                ActionKind::EnqueuePullRequest,
                ActionKind::DequeuePullRequest,
            ],
            expires_at_ms: now + 1_000,
            rate_limit_count: 10,
            rate_limit_window_ms: 1_000,
            issued_by: "person".to_owned(),
            issued_by_role: ActorRole::Human,
        };
        ActionPipeline::new(&mut store, &transport)
            .create_grant(&grant_record, now)
            .unwrap();

        let conditions = |_: &ActionPreview| {
            Ok(ActionConditions {
                now_ms: now,
                permission_allowed: true,
                policy_allowed: true,
            })
        };
        let make_req = |id: &str, preview: ActionPreview| ActionRequest {
            id: id.to_owned(),
            preview,
            actors: ActionActors {
                initiator: "person".to_owned(),
                agent: Some("agent".to_owned()),
                executor: "supremal".to_owned(),
                account: account.to_string(),
            },
            grant_id: Some("mq-grant".to_owned()),
            approval: None,
        };

        // 1. Permission denied (triage only, push=false) supersedes without mutating.
        fs::write(state_dir.join("push_perm"), "false").unwrap();
        let denied_preview = EnqueuePullRequestAction {
            repository: "org/repo".to_owned(),
            pull_request: 27,
            jump: true,
        }
        .preview(
            &account.to_string(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "enqueue-denied",
        );
        let record = ActionPipeline::new(&mut store, &transport)
            .execute(&make_req("enqueue-denied", denied_preview), conditions)
            .unwrap();
        assert_eq!(record.state, "superseded");
        assert!(!state_dir.join("mutations.log").exists());

        // 2. Mismatched expectedHeadOid supersedes without mutating.
        fs::write(state_dir.join("push_perm"), "true").unwrap();
        let stale_preview = EnqueuePullRequestAction {
            repository: "org/repo".to_owned(),
            pull_request: 27,
            jump: true,
        }
        .preview(
            &account.to_string(),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "enqueue-stale",
        );
        let record = ActionPipeline::new(&mut store, &transport)
            .execute(&make_req("enqueue-stale", stale_preview), conditions)
            .unwrap();
        assert_eq!(record.state, "superseded");
        assert!(!state_dir.join("mutations.log").exists());

        // 3. Enqueue with jump=true succeeds and confirms via read-back.
        let enqueue_preview = EnqueuePullRequestAction {
            repository: "org/repo".to_owned(),
            pull_request: 27,
            jump: true,
        }
        .preview(
            &account.to_string(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "enqueue-jump-27",
        );
        let record = ActionPipeline::new(&mut store, &transport)
            .execute(&make_req("enqueue-jump-27", enqueue_preview), conditions)
            .unwrap();
        assert_eq!(record.state, "confirmed");
        assert_eq!(
            fs::read_to_string(state_dir.join("queued")).unwrap(),
            "true"
        );

        // 4. Dequeue succeeds and confirms via isInMergeQueue == false read-back.
        let dequeue_preview = DequeuePullRequestAction {
            repository: "org/repo".to_owned(),
            pull_request: 27,
        }
        .preview(
            &account.to_string(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "dequeue-27",
        );
        let record = ActionPipeline::new(&mut store, &transport)
            .execute(&make_req("dequeue-27", dequeue_preview), conditions)
            .unwrap();
        assert_eq!(record.state, "confirmed");
        assert_eq!(
            fs::read_to_string(state_dir.join("queued")).unwrap(),
            "false"
        );

        let log = fs::read_to_string(state_dir.join("mutations.log")).unwrap();
        assert!(log.contains("enqueue:") && log.contains("jump=true"));
        assert!(log.contains("dequeue:"));

        // 5. Automation stop fence blocks further mutations.
        let db_path = store.path().to_owned();
        drop(store);
        SqliteStore::stop_at_path(&db_path, now + 5, "person", "emergency stop")
            .unwrap()
            .unwrap();
        let mut store = SqliteStore::open(&db_path).unwrap();
        let blocked_preview = EnqueuePullRequestAction {
            repository: "org/repo".to_owned(),
            pull_request: 27,
            jump: false,
        }
        .preview(
            &account.to_string(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "enqueue-stopped",
        );
        assert!(
            ActionPipeline::new(&mut store, &transport)
                .execute(&make_req("enqueue-stopped", blocked_preview), conditions)
                .is_err()
        );

        drop(store);
        let _ = fs::remove_dir_all(root);
    }
}
