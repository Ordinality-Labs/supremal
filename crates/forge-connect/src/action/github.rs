use std::cell::RefCell;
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
            .api(&format!("repos/{}", self.target.repository), false)?;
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

    fn api(&self, endpoint: &str, paginate: bool) -> Result<Value, TransportError> {
        let mut command = self.command("GET", endpoint)?;
        if paginate {
            command.args(["--paginate", "--slurp"]);
        }
        let output = spawn(&mut command)?
            .wait_with_output()
            .map_err(|_| failed("could not wait for gh"))?;
        if !output.status.success() {
            self.transport.invalidate_if_auth_error(&output.stderr);
        }
        parse_response(output.status, &output.stdout)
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
            .stderr(Stdio::piped());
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
        self.label_endpoint(preview)?;
        self.require_account(&preview.target.repository)?;
        let repo = self.api(&format!("repos/{}", preview.target.repository), false)?;
        let permissions = &repo["permissions"];
        Ok(["push", "triage", "maintain", "admin"]
            .iter()
            .any(|key| permissions[key].as_bool() == Some(true)))
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        let endpoint = self.label_endpoint(preview)?;
        self.require_account(&preview.target.repository)?;
        let response = self.api(&endpoint, true)?;
        let pages = response
            .as_array()
            .ok_or_else(|| failed("invalid GitHub labels response"))?;
        labels_contain(pages, &preview.effect)
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        let endpoint = self.label_endpoint(preview)?;
        self.require_account(&preview.target.repository)?;
        let mut command = self.command("POST", &endpoint)?;
        command.args(["--raw-field", &format!("labels[]={}", preview.effect)]);
        let child = dispatch.start(|| spawn(&mut command))?;
        let (status, stdout, stderr) = dispatch.wait_for_child_with_stderr(child)?;
        if !status.success() {
            self.transport.invalidate_if_auth_error(&stderr);
        }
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
    fn github_refresh_deduplicates_pr_fetches_and_caches_verify_login() {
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

        // Build a minimal git repo with a derived-file conflict so prepare_refresh succeeds.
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
case "$*" in
  *" user"*) printf '{{"id":1,"login":"octo"}}' ;;
  *" repos/org/repo/pulls/42"*) printf '%s' '{}' ;;
  *" repos/org/repo"*) printf '%s' '{}' ;;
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

        let make_refresh = || {
            let transport = GhCliTransport::new(profile.clone(), account.clone())
                .unwrap()
                .with_test_backend(executable.clone(), credentials.clone());
            GitHubRefresh::new(transport, "org/repo", 42, "refs/heads/feature", &rehearsal).unwrap()
        };

        // Cold transport: permission_allowed + read_revision + send (before git push).
        let refresh = make_refresh();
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
        // `cached_pull` is still populated for `send`, so reading it again hits the cache.
        assert_eq!(
            rt.cached_pull().unwrap()["head"]["sha"].as_str(),
            Some(rehearsal.head())
        );
        let cold_calls: Vec<String> = fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let user_calls = cold_calls.iter().filter(|l| l.ends_with(" user")).count();
        let pr_calls = cold_calls
            .iter()
            .filter(|l| l.contains("repos/org/repo/pulls/42"))
            .count();
        assert_eq!(
            user_calls, 1,
            "expected 1 gh api user on cold: {cold_calls:?}"
        );
        assert_eq!(
            pr_calls, 1,
            "expected 1 PR fetch before push: {cold_calls:?}"
        );
        assert!(
            cold_calls.len() <= 3,
            "expected at most 3 gh api calls on cold refresh: {cold_calls:?}"
        );

        // read_effect_applied MUST bypass the cache for recovery verification.
        assert!(!rt.read_effect_applied(&preview).unwrap());
        let after_recovery: Vec<String> = fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let pr_calls_after = after_recovery
            .iter()
            .filter(|l| l.contains("repos/org/repo/pulls/42"))
            .count();
        assert_eq!(
            pr_calls_after, 2,
            "expected uncached PR fetch in read_effect_applied: {after_recovery:?}"
        );
        drop(refresh);

        // Warm transport: 0 gh api user calls and 1 PR fetch.
        fs::write(&log_file, "").unwrap();
        let warm_refresh = make_refresh();
        let warm_rt = RefreshTransport {
            refresh: &warm_refresh,
            cached_pull: RefCell::new(None),
        };
        assert!(warm_rt.permission_allowed(&preview).unwrap());
        assert_eq!(
            warm_rt.read_revision("org/repo", "pull/42").unwrap(),
            rehearsal.head()
        );
        let warm_calls: Vec<String> = fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            warm_calls.iter().filter(|l| l.ends_with(" user")).count(),
            0,
            "expected 0 gh api user on warm transport: {warm_calls:?}"
        );
        assert_eq!(
            warm_calls
                .iter()
                .filter(|l| l.contains("repos/org/repo/pulls/42"))
                .count(),
            1,
            "expected 1 PR fetch on warm transport: {warm_calls:?}"
        );

        drop((warm_refresh, store, mirror));
        fs::remove_dir_all(root).unwrap();
    }
}
