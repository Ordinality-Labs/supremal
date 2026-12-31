use std::process::{Command, Stdio};

use forge_core::action::{ActionKind, ActionPreview, ActionTarget};
use serde_json::Value;

use crate::TransportError;

use super::{ActionTransport, Dispatch};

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

/// GitHub.com transport using the active `gh` login, never reading its token.
pub struct GhCliActionTransport {
    account: String,
}

impl GhCliActionTransport {
    pub fn new(account: &str) -> Self {
        Self {
            account: account.to_owned(),
        }
    }

    fn is_active_account(&self) -> Result<bool, TransportError> {
        let user = gh_api("user", false)?;
        let login = user["login"]
            .as_str()
            .ok_or_else(|| failed("missing GitHub login"))?;
        Ok(!self.account.is_empty() && login.eq_ignore_ascii_case(&self.account))
    }

    fn require_account(&self) -> Result<(), TransportError> {
        if !self.is_active_account()? {
            return Err(failed(
                "the active gh login does not match the selected account",
            ));
        }
        Ok(())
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

    pub(crate) fn read_effect_with_active_login(
        preview: &ActionPreview,
    ) -> Result<bool, TransportError> {
        let endpoint = Self::new(&preview.account).label_endpoint(preview)?;
        read_labels(&endpoint, &preview.effect)
    }
}

impl ActionTransport for GhCliActionTransport {
    fn read_revision(&self, repo: &str, target: &str) -> Result<String, TransportError> {
        let repo = repository(repo)?;
        let (is_pull, number) = subject(target)?;
        let collection = if is_pull { "pulls" } else { "issues" };
        self.require_account()?;
        let value = gh_api(&format!("repos/{repo}/{collection}/{number}"), false)?;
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
        self.label_endpoint(preview)?;
        if !self.is_active_account()? {
            return Ok(false);
        }
        let repo = gh_api(&format!("repos/{}", preview.target.repository), false)?;
        let permissions = &repo["permissions"];
        Ok(["push", "triage", "maintain", "admin"]
            .iter()
            .any(|key| permissions[key].as_bool() == Some(true)))
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        let endpoint = self.label_endpoint(preview)?;
        self.require_account()?;
        read_labels(&endpoint, &preview.effect)
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        let endpoint = self.label_endpoint(preview)?;
        self.require_account()?;
        let mut command = gh_command("POST", &endpoint);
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
}

fn read_labels(endpoint: &str, label: &str) -> Result<bool, TransportError> {
    let response = gh_api(endpoint, true)?;
    let pages = response
        .as_array()
        .ok_or_else(|| failed("invalid GitHub labels response"))?;
    labels_contain(pages, label)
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

fn gh_api(endpoint: &str, paginate: bool) -> Result<Value, TransportError> {
    let mut command = gh_command("GET", endpoint);
    if paginate {
        command.args(["--paginate", "--slurp"]);
    }
    gh_response(spawn(&mut command)?)
}

fn gh_command(method: &str, endpoint: &str) -> Command {
    let mut command = Command::new("gh");
    command
        .args([
            "api",
            "--hostname",
            "github.com",
            "--method",
            method,
            endpoint,
        ])
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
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
        let transport = GhCliActionTransport::new("bot");
        let mut preview = AddLabelAction {
            repository: "owner/repo".to_owned(),
            subject: GitHubSubject::PullRequest(1),
            label: "ready".to_owned(),
        }
        .preview("bot", "sha", "key");
        assert_eq!(
            transport.label_endpoint(&preview).unwrap(),
            "repos/owner/repo/issues/1/labels"
        );
        preview.account = "another".to_owned();
        assert!(transport.label_endpoint(&preview).is_err());
        assert!(repository("owner/../user").is_err());
        assert!(subject("issue/0").is_err());
    }
}
