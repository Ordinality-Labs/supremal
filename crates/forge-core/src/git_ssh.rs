//! Pure SSH Git command parsing, key authorization, and host-key rotation policy (ORD-72).
//!
//! Only `git-upload-pack` and `git-receive-pack` are accepted. Interactive shells,
//! forwarding, subsystems, and arbitrary commands are refused and produce audit events.

use crate::account::AccountId;
use crate::git_http::{GitAction, validate_repo_path};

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
    pub profile: &'a str,
    pub owner: &'a AccountId,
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
    KeyRevoked,
    KeyExpired,
    ForbiddenProfile,
    ForbiddenAccount,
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
            Self::KeyRevoked => "SSH key has been revoked",
            Self::KeyExpired => "SSH key has expired",
            Self::ForbiddenProfile => "SSH key does not belong to the active profile",
            Self::ForbiddenAccount => "SSH key does not belong to the verified account",
            Self::ForbiddenRepository => "SSH key does not grant access to this repository",
            Self::ForbiddenAction => "SSH key does not permit this action",
        }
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
    pub profile: &'a str,
    pub key_id: Option<&'a str>,
    pub actor: Option<&'a AccountId>,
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
    profile: &'a str,
    expected_account: &AccountId,
    key: Option<&SshKey<'a>>,
    request: SshChannelRequest<'a>,
    now_ms: u64,
) -> (Result<GitSshCommand<'a>, SshRefusal>, SshAuditEvent<'a>) {
    let key_id = key.map(|k| k.id);
    let actor = key.map(|k| k.owner);

    let command = match request {
        SshChannelRequest::Shell => {
            return refuse(
                profile,
                key_id,
                actor,
                None,
                None,
                SshRefusal::ShellDisallowed,
            );
        }
        SshChannelRequest::Forwarding => {
            return refuse(
                profile,
                key_id,
                actor,
                None,
                None,
                SshRefusal::ForwardingDisallowed,
            );
        }
        SshChannelRequest::Subsystem(_) => {
            return refuse(
                profile,
                key_id,
                actor,
                None,
                None,
                SshRefusal::SubsystemDisallowed,
            );
        }
        SshChannelRequest::Exec(raw) => match parse_git_ssh_command(raw) {
            Ok(cmd) => cmd,
            Err(reason) => return refuse(profile, key_id, actor, None, None, reason),
        },
    };

    let Some(key) = key else {
        return refuse(
            profile,
            None,
            None,
            Some(command.repo),
            Some(command.action),
            SshRefusal::KeyUnknown,
        );
    };

    if let Err(reason) = check_key_active(
        key,
        profile,
        expected_account,
        command.repo,
        command.action,
        now_ms,
    ) {
        return refuse(
            profile,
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
            profile,
            key_id: Some(key.id),
            actor: Some(key.owner),
            repo: Some(command.repo),
            action: Some(command.action),
            allowed: true,
            refusal: None,
        },
    )
}

/// Check whether an authenticated key is still valid for the given profile, account, repository, and action.
pub fn check_key_active(
    key: &SshKey<'_>,
    profile: &str,
    expected_account: &AccountId,
    repo: &str,
    action: GitAction,
    now_ms: u64,
) -> Result<(), SshRefusal> {
    if key.revoked_at_ms.is_some() {
        return Err(SshRefusal::KeyRevoked);
    }
    if let Some(expires_at_ms) = key.expires_at_ms
        && expires_at_ms <= now_ms
    {
        return Err(SshRefusal::KeyExpired);
    }
    if profile.is_empty() || key.profile != profile {
        return Err(SshRefusal::ForbiddenProfile);
    }
    if key.owner != expected_account {
        return Err(SshRefusal::ForbiddenAccount);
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
    profile: &'a str,
    key_id: Option<&'a str>,
    actor: Option<&'a AccountId>,
    repo: Option<&'a str>,
    action: Option<GitAction>,
    reason: SshRefusal,
) -> (Result<GitSshCommand<'a>, SshRefusal>, SshAuditEvent<'a>) {
    (
        Err(reason),
        SshAuditEvent {
            profile,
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

    fn sample_key<'a>(owner: &'a AccountId, allowed_action: GitAction) -> SshKey<'a> {
        SshKey {
            id: "key-1",
            profile: "work",
            owner,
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
        let owner = AccountId::new("github", "github.com", "alice").unwrap();
        let key = sample_key(&owner, GitAction::Write);
        for raw in [
            "sh",
            "git-upload-pack 'a/b' && id",
            "git-upload-pack 'a/b'; cat /etc/passwd",
            "git-upload-pack 'a/b' 'extra'",
            "git-upload-pack '../etc/passwd'",
            "git-upload-pack 'a/b",
        ] {
            let (res, audit) = authorize_ssh_request(
                "work",
                &owner,
                Some(&key),
                SshChannelRequest::Exec(raw),
                100,
            );
            assert!(res.is_err(), "expected refusal for {raw}");
            assert!(!audit.allowed);
            assert_eq!(audit.profile, "work");
            assert_eq!(audit.actor, Some(&owner));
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
            let (res, audit) = authorize_ssh_request("work", &owner, Some(&key), req, 100);
            assert_eq!(res, Err(expected));
            assert!(!audit.allowed);
            assert_eq!(audit.refusal, Some(expected));
        }
    }

    #[test]
    fn enforces_scope_profile_account_expiry_and_immediate_revocation() {
        let owner = AccountId::new("github", "github.com", "alice").unwrap();
        let other_instance = AccountId::new("github", "work.example", "alice").unwrap();
        let read_key = sample_key(&owner, GitAction::Read);
        let (res, audit) = authorize_ssh_request(
            "work",
            &owner,
            Some(&read_key),
            SshChannelRequest::Exec("git-upload-pack 'ordinality/supremal.git'"),
            100,
        );
        assert!(res.is_ok());
        assert!(audit.allowed);
        assert_eq!(audit.profile, "work");
        assert_eq!(audit.actor, Some(&owner));

        let (res, audit) = authorize_ssh_request(
            "personal",
            &owner,
            Some(&read_key),
            SshChannelRequest::Exec("git-upload-pack 'ordinality/supremal.git'"),
            100,
        );
        assert_eq!(res, Err(SshRefusal::ForbiddenProfile));
        assert!(!audit.allowed);
        assert_eq!(audit.profile, "personal");

        let (res, audit) = authorize_ssh_request(
            "work",
            &other_instance,
            Some(&read_key),
            SshChannelRequest::Exec("git-upload-pack 'ordinality/supremal.git'"),
            100,
        );
        assert_eq!(res, Err(SshRefusal::ForbiddenAccount));
        assert!(!audit.allowed);
        assert_eq!(audit.actor, Some(&owner));

        let (res, _) = authorize_ssh_request(
            "work",
            &owner,
            Some(&read_key),
            SshChannelRequest::Exec("git-receive-pack 'ordinality/supremal.git'"),
            100,
        );
        assert_eq!(res, Err(SshRefusal::ForbiddenAction));

        let (res, _) = authorize_ssh_request(
            "work",
            &owner,
            Some(&read_key),
            SshChannelRequest::Exec("git-upload-pack 'other/repo.git'"),
            100,
        );
        assert_eq!(res, Err(SshRefusal::ForbiddenRepository));

        let (res, _) = authorize_ssh_request(
            "work",
            &owner,
            Some(&read_key),
            SshChannelRequest::Exec("git-upload-pack 'ordinality/supremal.git'"),
            10_000,
        );
        assert_eq!(res, Err(SshRefusal::KeyExpired));

        let mut revoked = read_key;
        revoked.revoked_at_ms = Some(500);
        assert_eq!(
            check_key_active(
                &revoked,
                "work",
                &owner,
                "ordinality/supremal",
                GitAction::Read,
                501
            ),
            Err(SshRefusal::KeyRevoked)
        );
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
