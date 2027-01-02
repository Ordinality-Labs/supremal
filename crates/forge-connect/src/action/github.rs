use std::cell::RefCell;
use std::process::Stdio;

use forge_core::action::{ActionKind, ActionPreview, ActionTarget};
use forge_git::refresh::RehearsedRefresh;
use forge_git::safe_git_command;
use forge_store::{ActionRecord, SqliteStore};
use serde_json::Value;

use crate::TransportError;
use crate::github::GhCliTransport;
use crate::model::RequestPriority;

use super::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, ActionTransport, Dispatch,
};

const LABEL_PAGE_SIZE: usize = 100;
const MAX_LABEL_PAGES: usize = 5;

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
        ActionPipeline::new(
            store,
            &RefreshTransport {
                refresh: self,
                cached_pull: RefCell::new(None),
            },
        )
        .execute(request, conditions)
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
        self.github
            .api(&format!("repos/{}/pulls/{number}", self.target.repository))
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

struct RefreshTransport<'a> {
    refresh: &'a GitHubRefresh<'a>,
    cached_pull: RefCell<Option<Value>>,
}

impl<'a> RefreshTransport<'a> {
    fn cached_pull(&self) -> Result<Value, TransportError> {
        if let Some(pull) = self.cached_pull.borrow().as_ref() {
            return Ok(pull.clone());
        }
        let pull = self.refresh.pull()?;
        *self.cached_pull.borrow_mut() = Some(pull.clone());
        Ok(pull)
    }
}

impl<'a> std::ops::Deref for RefreshTransport<'a> {
    type Target = GitHubRefresh<'a>;

    fn deref(&self) -> &Self::Target {
        self.refresh
    }
}

impl ActionTransport for RefreshTransport<'_> {
    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError> {
        if repository != self.target.repository || target != self.target.subject {
            return Err(failed("unexpected refresh target"));
        }
        let pull = self.cached_pull()?;
        pull["head"]["sha"]
            .as_str()
            .filter(|revision| !revision.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| failed("GitHub did not return a target revision"))
    }

    fn permission_allowed(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        self.validate_preview(preview)?;
        let pull = self.cached_pull()?;
        if !self.eligible_target(&pull) {
            return Ok(false);
        }
        let repo = self
            .github
            .api(&format!("repos/{}", self.target.repository))?;
        Ok(repo["permissions"]["push"].as_bool() == Some(true))
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        self.validate_preview(preview)?;
        // Recovery verification always performs an uncached pull request read.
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
        let pull = self.cached_pull()?;
        if !self.eligible_target(&pull)
            || pull["head"]["sha"].as_str() != Some(self.rehearsal.head())
        {
            return Err(failed("pull request changed since rehearsal"));
        }
        self.cached_pull.borrow_mut().take();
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

    fn api(&self, endpoint: &str) -> Result<Value, TransportError> {
        self.transport
            .rest_request("GET", endpoint, &[], RequestPriority::Foreground)
    }
}

impl ActionTransport for GhCliActionTransport {
    fn read_revision(&self, repo: &str, target: &str) -> Result<String, TransportError> {
        let repo = repository(repo)?;
        let (is_pull, number) = subject(target)?;
        let collection = if is_pull { "pulls" } else { "issues" };
        self.require_account(repo)?;
        let value = self.api(&format!("repos/{repo}/{collection}/{number}"))?;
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
        self.require_account(&preview.target.repository)?;
        let repo = self.api(&format!("repos/{}", preview.target.repository))?;
        let permissions = &repo["permissions"];
        Ok(["push", "triage", "maintain", "admin"]
            .iter()
            .any(|key| permissions[key].as_bool() == Some(true)))
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        let endpoint = self.label_endpoint(preview)?;
        self.require_account(&preview.target.repository)?;
        for page in 1..=MAX_LABEL_PAGES {
            let paged_endpoint = format!("{endpoint}?per_page={LABEL_PAGE_SIZE}&page={page}");
            let response = self.api(&paged_endpoint)?;
            let labels = response
                .as_array()
                .ok_or_else(|| failed("invalid GitHub labels page"))?;
            if labels_page_contains(labels, &preview.effect)? {
                return Ok(true);
            }
            if labels.len() < LABEL_PAGE_SIZE {
                return Ok(false);
            }
        }
        Err(failed(
            "GitHub labels pagination reached page cap without finding label",
        ))
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        let endpoint = self.label_endpoint(preview)?;
        self.require_account(&preview.target.repository)?;
        let label_arg = format!("labels[]={}", preview.effect);
        let result = self.transport.rest_request_dispatched(
            "POST",
            &endpoint,
            &["--raw-field", &label_arg],
            RequestPriority::Foreground,
            dispatch,
        )?;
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

fn labels_page_contains(labels: &[Value], expected: &str) -> Result<bool, TransportError> {
    for label in labels {
        let name = label["name"]
            .as_str()
            .ok_or_else(|| failed("missing GitHub label name"))?;
        if name.eq_ignore_ascii_case(expected) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
fn labels_contain(pages: &[Value], expected: &str) -> Result<bool, TransportError> {
    if pages.is_empty() {
        return Err(failed("missing GitHub labels page"));
    }
    for page in pages {
        let labels = page
            .as_array()
            .ok_or_else(|| failed("invalid GitHub labels page"))?;
        if labels_page_contains(labels, expected)? {
            return Ok(true);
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
    fn label_read_back_uses_per_page_100_exits_early_and_errors_on_page_cap_or_rate_limit() {
        use std::collections::BTreeMap;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{Arc, Mutex};

        use forge_core::account::AccountId;
        use forge_store::profile::Profile;

        use crate::credentials::CredentialStore;

        #[derive(Default)]
        struct MemCreds(Mutex<BTreeMap<String, String>>);
        impl CredentialStore for MemCreds {
            fn get(&self, key: &str) -> Result<String, TransportError> {
                self.0
                    .lock()
                    .unwrap()
                    .get(key)
                    .cloned()
                    .ok_or_else(|| TransportError::Failed("missing test cred".into()))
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
            std::env::temp_dir().join(format!("sup-label-pagination-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let log_file = root.join("gh.log");
        let mode_file = root.join("mode");
        let full_page = Value::Array(
            (0..100)
                .map(|i| json!({ "name": format!("other-{i}") }))
                .collect(),
        )
        .to_string();
        let full_page_file = root.join("full_page.json");
        fs::write(&full_page_file, &full_page).unwrap();

        let executable = root.join("fake-gh");
        fs::write(
            &executable,
            format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> '{}'
case "$4" in
  user)
    printf '{{"id":1,"login":"octo"}}'
    exit 0
    ;;
  repos/org/repo/issues/1/labels*)
    mode="$(cat '{}')"
    case "$mode" in
      page1_hit)
        printf 'HTTP/2.0 200 OK\r\nX-RateLimit-Limit: 5000\r\nX-RateLimit-Remaining: 4999\r\n\r\n[{{"name":"ready"}}]'
        ;;
      page2_hit)
        case "$4" in
          *"&page=1")
            printf 'HTTP/2.0 200 OK\r\nX-RateLimit-Limit: 5000\r\nX-RateLimit-Remaining: 4998\r\n\r\n'
            cat '{}'
            ;;
          *"&page=2")
            printf 'HTTP/2.0 200 OK\r\nX-RateLimit-Limit: 5000\r\nX-RateLimit-Remaining: 4997\r\n\r\n[{{"name":"ready"}}]'
            ;;
          *) exit 1 ;;
        esac
        ;;
      short_miss)
        printf 'HTTP/2.0 200 OK\r\nX-RateLimit-Limit: 5000\r\nX-RateLimit-Remaining: 4996\r\n\r\n[{{"name":"other"}}]'
        ;;
      always_full)
        printf 'HTTP/2.0 200 OK\r\nX-RateLimit-Limit: 5000\r\nX-RateLimit-Remaining: 4995\r\n\r\n'
        cat '{}'
        ;;
      rate_limited)
        printf 'HTTP/2.0 429 Too Many Requests\r\nRetry-After: 60\r\n\r\n{{"message":"rate limit"}}'
        printf 'gh: Too Many Requests (HTTP 429)\n' >&2
        exit 1
        ;;
      *) exit 1 ;;
    esac
    ;;
  *) exit 1 ;;
esac
"#,
                log_file.display(),
                mode_file.display(),
                full_page_file.display(),
                full_page_file.display(),
            ),
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();

        let profile = Profile::new(&root, "work").unwrap();
        let account = AccountId::new("github", "github.com", "1").unwrap();
        let mut store = SqliteStore::open(profile.database()).unwrap();
        let key = store.prepare_account_credential(&account).unwrap();
        store.activate_account(&account).unwrap();
        store.bind_repository("org/repo", &account).unwrap();

        let credentials = Arc::new(MemCreds::default());
        let tok = format!("fixture-label-{}", std::process::id());
        credentials.set(&key, &tok).unwrap();

        let transport = GhCliActionTransport::new(
            GhCliTransport::new(profile.clone(), account.clone())
                .unwrap()
                .with_test_backend(executable.clone(), credentials.clone()),
        );
        let preview = AddLabelAction {
            repository: "org/repo".to_owned(),
            subject: GitHubSubject::PullRequest(1),
            label: "ready".to_owned(),
        }
        .preview("github:github.com:1", "sha", "key-1");

        // Early exit on page 1 with per_page=100 (never uses --paginate/--slurp).
        fs::write(&mode_file, "page1_hit").unwrap();
        fs::write(&log_file, "").unwrap();
        assert!(transport.read_effect_applied(&preview).unwrap());
        let calls = fs::read_to_string(&log_file).unwrap();
        let label_calls: Vec<&str> = calls.lines().filter(|l| l.contains("/labels")).collect();
        assert_eq!(label_calls.len(), 1);
        assert!(label_calls[0].contains("per_page=100&page=1"));
        assert!(!label_calls[0].contains("--paginate"));
        assert!(!label_calls[0].contains("--slurp"));

        // Early exit on page 2 after full page 1.
        fs::write(&mode_file, "page2_hit").unwrap();
        fs::write(&log_file, "").unwrap();
        assert!(transport.read_effect_applied(&preview).unwrap());
        let calls = fs::read_to_string(&log_file).unwrap();
        let label_calls: Vec<&str> = calls.lines().filter(|l| l.contains("/labels")).collect();
        assert_eq!(label_calls.len(), 2);
        assert!(label_calls[0].contains("per_page=100&page=1"));
        assert!(label_calls[1].contains("per_page=100&page=2"));

        // Short final page without target returns Ok(false).
        fs::write(&mode_file, "short_miss").unwrap();
        assert!(!transport.read_effect_applied(&preview).unwrap());

        // Hitting MAX_LABEL_PAGES without finding label returns Err, never Ok(false).
        fs::write(&mode_file, "always_full").unwrap();
        fs::write(&log_file, "").unwrap();
        assert!(transport.read_effect_applied(&preview).is_err());
        let calls = fs::read_to_string(&log_file).unwrap();
        let label_calls: Vec<&str> = calls.lines().filter(|l| l.contains("/labels")).collect();
        assert_eq!(label_calls.len(), MAX_LABEL_PAGES);

        // Rate-limited label read returns Err, never Ok(false), and persists exhaustion.
        fs::write(&mode_file, "rate_limited").unwrap();
        assert!(transport.read_effect_applied(&preview).is_err());
        let persisted = store
            .load_rate_budget("github", "github.com", "1")
            .unwrap()
            .unwrap();
        assert_eq!(persisted.last_remaining, Some(0));

        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn github_refresh_deduplicates_pr_fetches_and_keeps_recovery_uncached() {
        use std::collections::BTreeMap;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{Arc, Mutex};

        use forge_core::account::AccountId;
        use forge_core::refresh::RefreshContext;
        use forge_git::ManagedMirror;
        use forge_git::refresh::RefreshPreparation;
        use forge_store::profile::Profile;

        use crate::credentials::CredentialStore;

        #[derive(Default)]
        struct MemCreds(Mutex<BTreeMap<String, String>>);
        impl CredentialStore for MemCreds {
            fn get(&self, key: &str) -> Result<String, TransportError> {
                self.0
                    .lock()
                    .unwrap()
                    .get(key)
                    .cloned()
                    .ok_or_else(|| TransportError::Failed("missing test cred".into()))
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

        let root = std::env::temp_dir().join(format!("sup-refresh-dedup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let repo_dir = root.join("repo");
        fs::create_dir_all(&repo_dir).unwrap();
        let git = |args: &[&str]| -> String {
            let out = safe_git_command(Some(&repo_dir), args, None, false)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        git(&["init", "-b", "main"]);
        let config = json!({
            "derived_files": [{
                "path": "ratchet.json",
                "rule": "add_differences",
                "format": "file_size_ratchet",
                "check": ["sh", "{tool}/check.sh", "{tree}", "{path}"]
            }]
        });
        fs::write(repo_dir.join(".supremal.json"), config.to_string()).unwrap();
        fs::write(repo_dir.join("check.sh"), "#!/bin/sh\nexit 0\n").unwrap();
        fs::write(
            repo_dir.join("ratchet.json"),
            r#"{"max_lines":10,"allowlist":{"a.txt":100}}"#,
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        git(&["switch", "-c", "feature"]);
        fs::write(
            repo_dir.join("ratchet.json"),
            r#"{"max_lines":10,"allowlist":{"a.txt":102}}"#,
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "head"]);
        let head = git(&["rev-parse", "HEAD"]);
        git(&["switch", "main"]);
        fs::write(
            repo_dir.join("ratchet.json"),
            r#"{"max_lines":10,"allowlist":{"a.txt":101}}"#,
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "trunk"]);
        let trunk = git(&["rev-parse", "HEAD"]);

        let mirror =
            ManagedMirror::ensure_from_local(root.join("mirror"), "org-repo", &repo_dir).unwrap();
        let RefreshPreparation::Ready(rehearsal) = mirror
            .prepare_refresh(
                &trunk,
                &head,
                RefreshContext {
                    near_landing: true,
                    incident_open: false,
                },
                &[],
            )
            .unwrap()
        else {
            panic!("expected rehearsal to succeed");
        };

        let log_file = root.join("gh.log");
        let executable = root.join("fake-gh");
        let pull_json = json!({
            "state": "open",
            "head": {
                "ref": "feature",
                "sha": rehearsal.head(),
                "repo": { "full_name": "org/repo" }
            },
            "base": {
                "ref": "main",
                "sha": rehearsal.trunk(),
                "repo": { "full_name": "org/repo", "default_branch": "main" }
            }
        });
        let repo_json = json!({ "permissions": { "push": true } });
        fs::write(
            &executable,
            format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> '{}'
case "$4" in
  user) printf '{{"id":1,"login":"octo"}}' ;;
  repos/org/repo/pulls/42) printf 'HTTP/2.0 200 OK\r\nX-RateLimit-Limit: 5000\r\nX-RateLimit-Remaining: 4990\r\n\r\n%s' '{}' ;;
  repos/org/repo) printf 'HTTP/2.0 200 OK\r\nX-RateLimit-Limit: 5000\r\nX-RateLimit-Remaining: 4989\r\n\r\n%s' '{}' ;;
  *) exit 1 ;;
esac
"#,
                log_file.display(),
                pull_json,
                repo_json
            ),
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();

        let profile = Profile::new(&root, "work").unwrap();
        let account = AccountId::new("github", "github.com", "1").unwrap();
        let mut store = SqliteStore::open(profile.database()).unwrap();
        let key = store.prepare_account_credential(&account).unwrap();
        store.activate_account(&account).unwrap();
        store.bind_repository("org/repo", &account).unwrap();

        let credentials = Arc::new(MemCreds::default());
        let tok = format!("fixture-refresh-{}", std::process::id());
        credentials.set(&key, &tok).unwrap();

        let transport = GhCliTransport::new(profile.clone(), account.clone())
            .unwrap()
            .with_test_backend(executable.clone(), credentials.clone());
        let refresh =
            GitHubRefresh::new(transport, "org/repo", 42, "refs/heads/feature", &rehearsal)
                .unwrap();
        let preview = refresh.preview("idem-1");
        let rt = RefreshTransport {
            refresh: &refresh,
            cached_pull: RefCell::new(None),
        };

        assert!(rt.permission_allowed(&preview).unwrap());
        assert_eq!(
            rt.read_revision("org/repo", "pull/42").unwrap(),
            rehearsal.head()
        );
        assert_eq!(
            rt.cached_pull().unwrap()["head"]["sha"].as_str(),
            Some(rehearsal.head())
        );

        let calls: Vec<String> = fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let pr_calls = calls
            .iter()
            .filter(|l| l.contains("repos/org/repo/pulls/42"))
            .count();
        let repo_calls = calls
            .iter()
            .filter(|l| l.contains("repos/org/repo ") || l.ends_with("repos/org/repo -i"))
            .count();
        assert_eq!(pr_calls, 1, "expected 1 PR fetch: {calls:?}");
        assert_eq!(repo_calls, 1, "expected 1 repo fetch: {calls:?}");

        // Recovery verification must perform a fresh uncached PR fetch.
        assert!(!rt.read_effect_applied(&preview).unwrap());
        let after_recovery: Vec<String> = fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            after_recovery
                .iter()
                .filter(|l| l.contains("repos/org/repo/pulls/42"))
                .count(),
            2
        );

        // Budget spend was persisted to SQLite (1 PR + 1 repo + 1 recovery PR = 3).
        let persisted = store
            .load_rate_budget("github", "github.com", "1")
            .unwrap()
            .expect("refresh budget persisted");
        assert_eq!(persisted.spent, 3);

        drop((refresh, store, mirror));
        fs::remove_dir_all(root).unwrap();
    }
}
