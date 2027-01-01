//! Pure SSH Git command parsing, key authorization, and host-key rotation policy (ORD-72).
//!
//! Only `git-upload-pack` and `git-receive-pack` are accepted. Interactive shells,
//! forwarding, subsystems, and arbitrary commands are refused and produce audit events.

use core::fmt;

use crate::git_http::{GitAction, validate_repo_path};
use crate::refusal::RefusalContext;

/// Owner category for an SSH public key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SshKeyOwnerKind {
    Person,
    Machine,
}

/// Scoped SSH key record checked on authentication and active-session revalidation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SshKey<'a> {
    pub id: &'a str,
    pub owner: &'a str,
    pub owner_kind: SshKeyOwnerKind,
    pub fingerprint: &'a str,
    pub allowed_repos: &'a [&'a str],
    pub allowed_action: GitAction,
    pub expires_at_ms: Option<u64>,
    pub revoked_at_ms: Option<u64>,
    pub last_used_at_ms: Option<u64>,
}

/// Allowed Git SSH transfer request parsed from an SSH `exec` channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GitSshCommand<'a> {
    pub action: GitAction,
    pub repo: &'a str,
}

/// Reason an SSH session or command was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SshRefusal {
    ShellDisallowed,
    ForwardingDisallowed,
    SubsystemDisallowed,
    CommandDisallowed,
    InvalidRepositoryPath,
    KeyUnknown,
    KeyRevoked { revoked_age_ms: u64 },
    KeyExpired { expired_age_ms: u64 },
    ForbiddenRepository,
    ForbiddenAction,
}

impl SshRefusal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ShellDisallowed => "interactive shell is disabled",
            Self::ForwardingDisallowed => "port and agent forwarding are disabled",
            Self::SubsystemDisallowed => "non-git SSH subsystems are disabled",
            Self::CommandDisallowed => "only git-upload-pack and git-receive-pack are allowed",
            Self::InvalidRepositoryPath => "invalid repository path",
            Self::KeyUnknown => "unknown SSH key",
            Self::KeyRevoked { .. } => "SSH key has been revoked",
            Self::KeyExpired { .. } => "SSH key has expired",
            Self::ForbiddenRepository => "SSH key does not grant access to this repository",
            Self::ForbiddenAction => "SSH key does not permit this action",
        }
    }

    pub const fn refusal(self) -> RefusalContext<'static> {
        let (code, age_ms, next_step) = match self {
            Self::ShellDisallowed => (
                "ssh_shell_disallowed",
                None,
                "run a Git clone, fetch, or push command instead of an interactive shell",
            ),
            Self::ForwardingDisallowed => (
                "ssh_forwarding_disallowed",
                None,
                "disable SSH port and agent forwarding and retry",
            ),
            Self::SubsystemDisallowed => (
                "ssh_subsystem_disallowed",
                None,
                "use git-upload-pack or git-receive-pack over SSH instead of subsystems",
            ),
            Self::CommandDisallowed => (
                "ssh_command_disallowed",
                None,
                "invoke only git-upload-pack or git-receive-pack with a single repository path",
            ),
            Self::InvalidRepositoryPath => (
                "ssh_invalid_repository_path",
                None,
                "pass a valid owner/repo.git path without traversal or control characters",
            ),
            Self::KeyUnknown => (
                "ssh_key_unknown",
                None,
                "register your SSH public key with your account and retry",
            ),
            Self::KeyRevoked { revoked_age_ms } => (
                "ssh_key_revoked",
                Some(revoked_age_ms),
                "generate and register a new SSH key to replace the revoked key",
            ),
            Self::KeyExpired { expired_age_ms } => (
                "ssh_key_expired",
                Some(expired_age_ms),
                "rotate or renew the expired SSH key and retry",
            ),
            Self::ForbiddenRepository => (
                "ssh_forbidden_repository",
                None,
                "use an SSH key scoped to this repository or request repository access",
            ),
            Self::ForbiddenAction => (
                "ssh_forbidden_action",
                None,
                "use an SSH key granted write permission for this repository",
            ),
        };
        RefusalContext::borrowed(code, self.as_str(), "git_ssh", age_ms, next_step)
    }
}

impl fmt::Display for SshRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.refusal().fmt(f)
    }
}

/// Non-git SSH channel request rejected unconditionally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SshChannelRequest<'a> {
    Exec(&'a str),
    Shell,
    Forwarding,
    Subsystem(&'a str),
}

/// Audit event emitted for every SSH request decision (never contains raw key material).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SshAuditEvent<'a> {
    pub key_id: Option<&'a str>,
    pub actor: Option<&'a str>,
    pub repo: Option<&'a str>,
    pub action: Option<GitAction>,
    pub allowed: bool,
    pub refusal: Option<SshRefusal>,
}

/// Parse an SSH `exec` command into a strictly validated Git transfer command.
///
/// Rejects shell metacharacters, extra arguments, options, and any command other
/// than `git-upload-pack` or `git-receive-pack` with a single repository argument.
pub fn parse_git_ssh_command(raw: &str) -> Result<GitSshCommand<'_>, SshRefusal> {
    let trimmed = raw.trim();
    let (cmd, rest) = trimmed
        .split_once(char::is_whitespace)
        .ok_or(SshRefusal::CommandDisallowed)?;

    let action = match cmd {
        "git-upload-pack" => GitAction::Read,
        "git-receive-pack" => GitAction::Write,
        _ => return Err(SshRefusal::CommandDisallowed),
    };

    let arg = rest.trim();
    // Reject extra arguments, subshells, chaining, or redirection.
    if arg.is_empty()
        || arg.bytes().any(|b| {
            matches!(
                b,
                b';' | b'|' | b'&' | b'$' | b'`' | b'>' | b'<' | b'\n' | b'\r'
            )
        })
    {
        return Err(SshRefusal::CommandDisallowed);
    }

    let unquoted = strip_matching_quotes(arg).ok_or(SshRefusal::CommandDisallowed)?;
    if unquoted.chars().any(char::is_whitespace) {
        return Err(SshRefusal::CommandDisallowed);
    }
    let path = unquoted.strip_prefix('/').unwrap_or(unquoted);
    let repo = validate_repo_path(path).ok_or(SshRefusal::InvalidRepositoryPath)?;
    Ok(GitSshCommand { action, repo })
}

fn strip_matching_quotes(arg: &str) -> Option<&str> {
    if let Some(inner) = arg.strip_prefix('\'') {
        return inner.strip_suffix('\'');
    }
    if let Some(inner) = arg.strip_prefix('"') {
        return inner.strip_suffix('"');
    }
    if arg.contains(['\'', '"']) {
        return None;
    }
    Some(arg)
}

/// Validate an SSH channel request against an authenticated key (or absence of one).
///
/// Re-checking [`SshKey::revoked_at_ms`] on active connections ensures revoked keys
/// stop working immediately, even for already-open sessions.
pub fn authorize_ssh_request<'a>(
    key: Option<&SshKey<'a>>,
    request: SshChannelRequest<'a>,
    now_ms: u64,
) -> (Result<GitSshCommand<'a>, SshRefusal>, SshAuditEvent<'a>) {
    let key_id = key.map(|k| k.id);
    let actor = key.map(|k| k.owner);

    let command = match request {
        SshChannelRequest::Shell => {
            return refuse(key_id, actor, None, None, SshRefusal::ShellDisallowed);
        }
        SshChannelRequest::Forwarding => {
            return refuse(key_id, actor, None, None, SshRefusal::ForwardingDisallowed);
        }
        SshChannelRequest::Subsystem(_) => {
            return refuse(key_id, actor, None, None, SshRefusal::SubsystemDisallowed);
        }
        SshChannelRequest::Exec(raw) => match parse_git_ssh_command(raw) {
            Ok(cmd) => cmd,
            Err(reason) => return refuse(key_id, actor, None, None, reason),
        },
    };

    let Some(key) = key else {
        return refuse(
            None,
            None,
            Some(command.repo),
            Some(command.action),
            SshRefusal::KeyUnknown,
        );
    };

    if let Err(reason) = check_key_active(key, command.repo, command.action, now_ms) {
        return refuse(
            Some(key.id),
            Some(key.owner),
            Some(command.repo),
            Some(command.action),
            reason,
        );
    }

    (
        Ok(command),
        SshAuditEvent {
            key_id: Some(key.id),
            actor: Some(key.owner),
            repo: Some(command.repo),
            action: Some(command.action),
            allowed: true,
            refusal: None,
        },
    )
}

/// Check whether an authenticated key is still valid for the given repository and action.
pub fn check_key_active(
    key: &SshKey<'_>,
    repo: &str,
    action: GitAction,
    now_ms: u64,
) -> Result<(), SshRefusal> {
    if let Some(revoked_at_ms) = key.revoked_at_ms {
        return Err(SshRefusal::KeyRevoked {
            revoked_age_ms: now_ms.saturating_sub(revoked_at_ms),
        });
    }
    if let Some(expires_at_ms) = key.expires_at_ms
        && expires_at_ms <= now_ms
    {
        return Err(SshRefusal::KeyExpired {
            expired_age_ms: now_ms.saturating_sub(expires_at_ms),
        });
    }
    if !key.allowed_repos.contains(&repo) {
        return Err(SshRefusal::ForbiddenRepository);
    }
    if action == GitAction::Write && key.allowed_action == GitAction::Read {
        return Err(SshRefusal::ForbiddenAction);
    }
    Ok(())
}

/// Host key entry supporting planned zero-downtime rotation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostKeyEntry<'a> {
    pub id: &'a str,
    pub fingerprint: &'a str,
    pub active_from_ms: u64,
    pub retire_after_ms: Option<u64>,
}

/// Determine whether a host key is active for serving new SSH handshakes at `now_ms`.
pub fn is_host_key_active(entry: &HostKeyEntry<'_>, now_ms: u64) -> bool {
    if now_ms < entry.active_from_ms {
        return false;
    }
    match entry.retire_after_ms {
        Some(retire_after_ms) => now_ms < retire_after_ms,
        None => true,
    }
}

fn refuse<'a>(
    key_id: Option<&'a str>,
    actor: Option<&'a str>,
    repo: Option<&'a str>,
    action: Option<GitAction>,
    reason: SshRefusal,
) -> (Result<GitSshCommand<'a>, SshRefusal>, SshAuditEvent<'a>) {
    (
        Err(reason),
        SshAuditEvent {
            key_id,
            actor,
            repo,
            action,
            allowed: false,
            refusal: Some(reason),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key(allowed_action: GitAction) -> SshKey<'static> {
        SshKey {
            id: "key-1",
            owner: "alice",
            owner_kind: SshKeyOwnerKind::Person,
            fingerprint: "SHA256:abc",
            allowed_repos: &["ordinality/supremal"],
            allowed_action,
            expires_at_ms: Some(10_000),
            revoked_at_ms: None,
            last_used_at_ms: None,
        }
    }

    #[test]
    fn parses_valid_git_upload_and_receive_commands() {
        assert_eq!(
            parse_git_ssh_command("git-upload-pack 'ordinality/supremal.git'"),
            Ok(GitSshCommand {
                action: GitAction::Read,
                repo: "ordinality/supremal",
            })
        );
        assert_eq!(
            parse_git_ssh_command("git-receive-pack \"/ordinality/supremal.git\""),
            Ok(GitSshCommand {
                action: GitAction::Write,
                repo: "ordinality/supremal",
            })
        );
        assert_eq!(
            parse_git_ssh_command("git-upload-pack ordinality/supremal"),
            Ok(GitSshCommand {
                action: GitAction::Read,
                repo: "ordinality/supremal",
            })
        );
    }

    #[test]
    fn refuses_non_git_commands_shells_forwarding_and_injection() {
        let key = sample_key(GitAction::Write);
        for raw in [
            "sh",
            "git-upload-pack 'a/b' && id",
            "git-upload-pack 'a/b'; cat /etc/passwd",
            "git-upload-pack 'a/b' 'extra'",
            "git-upload-pack '../etc/passwd'",
            "git-upload-pack 'a/b",
        ] {
            let (res, audit) = authorize_ssh_request(Some(&key), SshChannelRequest::Exec(raw), 100);
            assert!(res.is_err(), "expected refusal for {raw}");
            assert!(!audit.allowed);
            assert!(audit.refusal.is_some());
        }

        for (req, expected) in [
            (SshChannelRequest::Shell, SshRefusal::ShellDisallowed),
            (
                SshChannelRequest::Forwarding,
                SshRefusal::ForwardingDisallowed,
            ),
            (
                SshChannelRequest::Subsystem("sftp"),
                SshRefusal::SubsystemDisallowed,
            ),
        ] {
            let (res, audit) = authorize_ssh_request(Some(&key), req, 100);
            assert_eq!(res, Err(expected));
            assert!(!audit.allowed);
            assert_eq!(audit.refusal, Some(expected));
        }
    }

    #[test]
    fn enforces_scope_expiry_and_immediate_revocation() {
        let read_key = sample_key(GitAction::Read);
        let (res, _) = authorize_ssh_request(
            Some(&read_key),
            SshChannelRequest::Exec("git-receive-pack 'ordinality/supremal.git'"),
            100,
        );
        assert_eq!(res, Err(SshRefusal::ForbiddenAction));

        let (res, _) = authorize_ssh_request(
            Some(&read_key),
            SshChannelRequest::Exec("git-upload-pack 'other/repo.git'"),
            100,
        );
        assert_eq!(res, Err(SshRefusal::ForbiddenRepository));

        let (res, _) = authorize_ssh_request(
            Some(&read_key),
            SshChannelRequest::Exec("git-upload-pack 'ordinality/supremal.git'"),
            10_250,
        );
        assert_eq!(
            res,
            Err(SshRefusal::KeyExpired {
                expired_age_ms: 250
            })
        );

        let mut revoked = read_key;
        revoked.revoked_at_ms = Some(500);
        assert_eq!(
            check_key_active(&revoked, "ordinality/supremal", GitAction::Read, 501),
            Err(SshRefusal::KeyRevoked { revoked_age_ms: 1 })
        );
    }

    #[test]
    fn every_ssh_refusal_formats_cause_source_age_and_next_step() {
        use alloc::string::ToString;

        for refusal in [
            SshRefusal::ShellDisallowed,
            SshRefusal::ForwardingDisallowed,
            SshRefusal::SubsystemDisallowed,
            SshRefusal::CommandDisallowed,
            SshRefusal::InvalidRepositoryPath,
            SshRefusal::KeyUnknown,
            SshRefusal::KeyRevoked {
                revoked_age_ms: 120,
            },
            SshRefusal::KeyExpired {
                expired_age_ms: 450,
            },
            SshRefusal::ForbiddenRepository,
            SshRefusal::ForbiddenAction,
        ] {
            let ctx = refusal.refusal();
            assert_eq!(ctx.source, "git_ssh");
            assert!(!ctx.code.is_empty());
            assert!(!ctx.cause.is_empty());
            assert!(!ctx.next_step.is_empty());
            let formatted = refusal.to_string();
            assert!(formatted.contains(refusal.as_str()));
            assert!(formatted.contains("source=git_ssh"));
            assert!(formatted.contains("next step:"));
            if let Some(age) = ctx.age_ms {
                assert!(formatted.contains(&alloc::format!("age_ms={age}")));
            }
        }
    }

    #[test]
    fn host_key_rotation_window_is_exact() {
        let old = HostKeyEntry {
            id: "hk-1",
            fingerprint: "SHA256:old",
            active_from_ms: 0,
            retire_after_ms: Some(1_000),
        };
        let next = HostKeyEntry {
            id: "hk-2",
            fingerprint: "SHA256:new",
            active_from_ms: 800,
            retire_after_ms: None,
        };
        assert!(is_host_key_active(&old, 500));
        assert!(!is_host_key_active(&next, 500));
        assert!(is_host_key_active(&old, 900));
        assert!(is_host_key_active(&next, 900));
        assert!(!is_host_key_active(&old, 1_000));
        assert!(is_host_key_active(&next, 1_000));
    }
}
