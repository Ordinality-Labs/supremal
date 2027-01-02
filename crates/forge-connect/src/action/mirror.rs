use std::path::PathBuf;
use std::process::Stdio;

use forge_core::account::AccountId;
use forge_core::action::{ActionKind, ActionPreview, ActionTarget};
use forge_core::mirror::Refs;
use forge_core::packet::redact_secrets;
use forge_git::RemoteAuth;
use forge_git::mirror::{
    OutgoingPlan, build_push_command, is_local_remote, lock_outgoing_mirror,
    read_outgoing_remote_refs,
};
use forge_store::profile::Profile;

use crate::TransportError;
use crate::github::GhCliTransport;

use super::{ActionTransport, Dispatch};

const EFFECT_DIGEST_MARKER: &str = "refs_sha256=";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedNetworkRemote {
    pub scheme: String,
    pub host: String,
    pub repository: String,
}

pub fn parse_network_remote(remote: &str) -> Result<ParsedNetworkRemote, TransportError> {
    if is_local_remote(remote) {
        return Err(failed("expected a network mirror remote"));
    }
    let (scheme, host, raw_path) = if let Some((scheme, rest)) = remote.split_once("://") {
        let (authority, path) = rest
            .split_once('/')
            .ok_or_else(|| failed("network mirror remote must include host and owner/repo"))?;
        let host = if scheme == "ssh" {
            authority.rsplit_once('@').map_or(authority, |(_, h)| h)
        } else {
            if authority.contains('@') {
                return Err(failed("embedded credentials in mirror URL are not allowed"));
            }
            authority
        };
        (scheme.to_ascii_lowercase(), host.to_ascii_lowercase(), path)
    } else {
        let without_user = remote.rsplit_once('@').map_or(remote, |(_, rest)| rest);
        let (host, path) = without_user
            .split_once(':')
            .ok_or_else(|| failed("network mirror remote must include host and owner/repo"))?;
        ("ssh".to_owned(), host.to_ascii_lowercase(), path)
    };
    if host.is_empty() || host.contains(['/', '?', '#', '@']) {
        return Err(failed("invalid network mirror remote host"));
    }
    let trimmed = raw_path.trim_start_matches('/').trim_end_matches('/');
    let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return Err(failed(
            "network mirror remote must identify an owner/repository path",
        ));
    };
    let valid_segment = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    if !valid_segment(owner) || !valid_segment(repo) {
        return Err(failed(
            "network mirror remote must identify an owner/repository path",
        ));
    }
    Ok(ParsedNetworkRemote {
        scheme,
        host,
        repository: format!(
            "{}/{}",
            owner.to_ascii_lowercase(),
            repo.to_ascii_lowercase()
        ),
    })
}

pub fn resolve_mirror_remote_auth(
    remote: &str,
    profile: Option<&Profile>,
    account: Option<&AccountId>,
) -> Result<RemoteAuth, TransportError> {
    if is_local_remote(remote) {
        return Ok(RemoteAuth::Anonymous);
    }
    let parsed = parse_network_remote(remote)?;
    let Some(account) = account else {
        return Err(failed(
            "network mirror has no bound account; explicitly bind an active account",
        ));
    };
    if parsed.scheme != "https" || account.provider() != "github" {
        return Err(failed(
            "unsupported network mirror remote; only GitHub HTTPS remotes have a configured credential provider",
        ));
    }
    if parsed.host != account.instance() {
        return Err(failed(
            "mirror remote host does not match the bound account instance",
        ));
    }
    let Some(profile) = profile else {
        return Err(failed(
            "network mirror requires a Supremal profile database",
        ));
    };
    GhCliTransport::new(profile.clone(), account.clone())?.git_remote_auth()
}

pub fn refs_digest(refs: &Refs) -> String {
    let mut canonical = String::new();
    for (name, oid) in refs {
        canonical.push_str(name);
        canonical.push('\0');
        canonical.push_str(oid);
        canonical.push('\n');
    }
    forge_store::sha256_hex(canonical.as_bytes())
}

pub fn parse_effect_desired_digest(effect: &str) -> Option<&str> {
    let rest = effect.split(EFFECT_DIGEST_MARKER).nth(1)?;
    let digest = rest.split([')', ' ', '\n']).next()?;
    (digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())).then_some(digest)
}

/// Fenced `ActionTransport` for outgoing repository mirror pushes.
pub struct MirrorActionTransport {
    repo_id: String,
    local_path: PathBuf,
    account: String,
    expected_refs: Refs,
    plan: OutgoingPlan,
    auth: RemoteAuth,
}

impl MirrorActionTransport {
    pub fn new(
        repo_id: impl Into<String>,
        local_path: impl Into<PathBuf>,
        account: impl Into<String>,
        expected_refs: Refs,
        plan: OutgoingPlan,
        auth: RemoteAuth,
    ) -> Self {
        Self {
            repo_id: repo_id.into(),
            local_path: local_path.into(),
            account: account.into(),
            expected_refs,
            plan,
            auth,
        }
    }

    pub fn plan(&self) -> &OutgoingPlan {
        &self.plan
    }

    pub fn into_plan(self) -> OutgoingPlan {
        self.plan
    }

    pub fn expected_revision(&self) -> String {
        if self.plan.conflicts().is_empty() {
            refs_digest(self.plan.actual_refs())
        } else {
            refs_digest(&self.expected_refs)
        }
    }

    pub fn desired_digest(&self) -> String {
        refs_digest(self.plan.desired_refs())
    }

    pub fn default_idempotency_key(
        &self,
        requesting_actor: &str,
        grant_id: Option<&str>,
    ) -> String {
        let material = format!(
            "push-mirror\0{}\0{}\0{}\0{}\0{}\0{}",
            self.repo_id,
            self.expected_revision(),
            self.desired_digest(),
            self.account,
            requesting_actor,
            grant_id.unwrap_or("")
        );
        format!(
            "push-mirror:{}",
            forge_store::sha256_hex(material.as_bytes())
        )
    }

    pub fn action_id_for_key(idempotency_key: &str) -> String {
        format!(
            "push-mirror-{}",
            &forge_store::sha256_hex(idempotency_key.as_bytes())[..24]
        )
    }

    pub fn preview(&self, idempotency_key: &str) -> ActionPreview {
        let redacted_remote = redact_secrets(self.plan.remote());
        ActionPreview {
            account: self.account.clone(),
            target: ActionTarget {
                repository: self.repo_id.clone(),
                subject: format!("mirror:{redacted_remote}"),
            },
            expected_revision: self.expected_revision(),
            effect: format!(
                "push {} refs to {} ({EFFECT_DIGEST_MARKER}{})",
                self.plan.updated_refs(),
                redacted_remote,
                self.desired_digest()
            ),
            cost: "remote mirror ref update (no monetary cost)".to_owned(),
            action_class: ActionKind::PushMirror.class(),
            action_kind: ActionKind::PushMirror,
            idempotency_key: idempotency_key.to_owned(),
        }
    }

    fn validate_preview(&self, preview: &ActionPreview) -> Result<(), TransportError> {
        if preview.is_complete() && preview == &self.preview(&preview.idempotency_key) {
            Ok(())
        } else {
            Err(failed("preview does not match the planned mirror push"))
        }
    }
}

impl ActionTransport for MirrorActionTransport {
    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError> {
        let expected_subject = format!("mirror:{}", redact_secrets(self.plan.remote()));
        if repository != self.repo_id || target != expected_subject {
            return Err(failed("unexpected mirror push target"));
        }
        let actual = read_outgoing_remote_refs(&self.local_path, self.plan.remote(), &self.auth)
            .map_err(|error| TransportError::Failed(error.reason))?;
        Ok(refs_digest(&actual))
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        self.validate_preview(preview)?;
        let actual = read_outgoing_remote_refs(&self.local_path, self.plan.remote(), &self.auth)
            .map_err(|error| TransportError::Failed(error.reason))?;
        let live_digest = refs_digest(&actual);
        if live_digest == self.desired_digest() {
            Ok(true)
        } else if live_digest == preview.expected_revision {
            Ok(false)
        } else {
            Err(failed(
                "remote mirror refs match neither pre-push nor desired state",
            ))
        }
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        self.validate_preview(preview)?;
        let _lock = lock_outgoing_mirror(&self.local_path)
            .map_err(|error| TransportError::Failed(error.reason))?;
        if self.plan.is_noop() {
            dispatch.start(|| Ok(()))?;
            return Ok("mirror already up to date (0 refs updated)".to_owned());
        }
        for batch in [self.plan.unblock_refs(), self.plan.remaining_refs()] {
            if batch.is_empty() {
                continue;
            }
            let mut command = build_push_command(
                &self.local_path,
                self.plan.remote(),
                self.plan.actual_refs(),
                self.plan.desired_refs(),
                batch,
                &self.auth,
            );
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let child = dispatch.start(|| {
                command.spawn().map_err(|error| {
                    TransportError::Failed(redact_secrets(&format!(
                        "could not run mirror push: {error}"
                    )))
                })
            })?;
            let (status, _) = dispatch.wait_for_child(child)?;
            if !status.success() {
                return Err(TransportError::Failed(format!(
                    "destination push failed ({status})"
                )));
            }
        }
        Ok(format!(
            "pushed {} refs to {}",
            self.plan.updated_refs(),
            redact_secrets(self.plan.remote())
        ))
    }
}

fn failed(reason: &str) -> TransportError {
    TransportError::Failed(reason.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_desired_digest_from_effect() {
        let refs = Refs::from([("refs/heads/main".to_owned(), "a".repeat(40))]);
        let digest = refs_digest(&refs);
        let effect = format!("push 1 refs to /tmp/dest.git (refs_sha256={digest})");
        assert_eq!(parse_effect_desired_digest(&effect), Some(digest.as_str()));
        assert_eq!(parse_effect_desired_digest("no digest here"), None);
        assert_eq!(parse_effect_desired_digest("refs_sha256=not-hex"), None);
    }

    #[test]
    fn parses_network_remotes_and_rejects_unsupported_protocols() {
        let https = parse_network_remote("https://GitHub.com/Org/Repo.git").unwrap();
        assert_eq!(https.scheme, "https");
        assert_eq!(https.host, "github.com");
        assert_eq!(https.repository, "org/repo");

        let ssh = parse_network_remote("git@github.com:org/repo.git").unwrap();
        assert_eq!(ssh.scheme, "ssh");
        assert_eq!(ssh.host, "github.com");
        assert_eq!(ssh.repository, "org/repo");

        assert!(parse_network_remote("/tmp/local.git").is_err());
        assert!(parse_network_remote("file:///tmp/local.git").is_err());

        let account = AccountId::new("github", "github.com", "1").unwrap();
        assert_eq!(
            resolve_mirror_remote_auth("/tmp/local.git", None, None).unwrap(),
            RemoteAuth::Anonymous
        );
        assert_eq!(
            resolve_mirror_remote_auth("file:///tmp/local.git", None, None).unwrap(),
            RemoteAuth::Anonymous
        );
        assert!(
            resolve_mirror_remote_auth("https://github.com/org/repo.git", None, None)
                .unwrap_err()
                .to_string()
                .contains("no bound account")
        );
        assert!(
            resolve_mirror_remote_auth("ssh://git@github.com/org/repo.git", None, Some(&account))
                .unwrap_err()
                .to_string()
                .contains("unsupported network mirror remote")
        );
        let gitlab = AccountId::new("gitlab", "gitlab.com", "1").unwrap();
        assert!(
            resolve_mirror_remote_auth("https://gitlab.com/org/repo.git", None, Some(&gitlab))
                .unwrap_err()
                .to_string()
                .contains("unsupported network mirror remote")
        );
        assert!(
            resolve_mirror_remote_auth("https://other.example/org/repo.git", None, Some(&account))
                .unwrap_err()
                .to_string()
                .contains("does not match")
        );
    }
}
