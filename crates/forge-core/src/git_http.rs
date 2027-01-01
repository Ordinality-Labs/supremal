use crate::account::AccountId;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitAction {
    Read,
    Write,
}

impl GitAction {
    pub const fn service(self) -> &'static str {
        match self {
            Self::Read => "git-upload-pack",
            Self::Write => "git-receive-pack",
        }
    }
}

pub struct GitAccessToken<'a> {
    pub id: &'a str,
    pub profile: &'a str,
    pub account_id: &'a AccountId,
    pub repo: &'a str,
    pub allowed_action: GitAction,
    pub expires_at_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitAuthError {
    Unauthorized,
    Expired,
    ForbiddenProfile,
    ForbiddenAccount,
    ForbiddenRepository,
    ForbiddenAction,
}

pub fn authorize_git_request(
    token: Option<&GitAccessToken<'_>>,
    profile: &str,
    expected_account: &AccountId,
    repo: &str,
    action: GitAction,
    now_ms: u64,
) -> Result<(), GitAuthError> {
    let token = token.ok_or(GitAuthError::Unauthorized)?;
    if token.expires_at_ms <= now_ms {
        return Err(GitAuthError::Expired);
    }
    if profile.is_empty() || token.profile != profile {
        return Err(GitAuthError::ForbiddenProfile);
    }
    if token.account_id != expected_account {
        return Err(GitAuthError::ForbiddenAccount);
    }
    if token.repo != repo {
        return Err(GitAuthError::ForbiddenRepository);
    }
    if action == GitAction::Write && token.allowed_action == GitAction::Read {
        return Err(GitAuthError::ForbiddenAction);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub struct GitTransferLimits {
    pub max_transfer_duration_ms: u64,
    pub max_memory_bytes: u64,
    pub max_concurrent_per_user: usize,
    pub io_timeout_ms: u64,
    pub max_request_body_bytes: u64,
}

impl Default for GitTransferLimits {
    fn default() -> Self {
        Self {
            max_transfer_duration_ms: 300_000,
            max_memory_bytes: 64 * 1024 * 1024,
            max_concurrent_per_user: 4,
            io_timeout_ms: 15_000,
            max_request_body_bytes: 1024 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitHttpRoute<'a> {
    InfoRefs { repo: &'a str, action: GitAction },
    ServiceRpc { repo: &'a str, action: GitAction },
}

impl<'a> GitHttpRoute<'a> {
    pub const fn scope(self) -> (&'a str, GitAction) {
        match self {
            Self::InfoRefs { repo, action } | Self::ServiceRpc { repo, action } => (repo, action),
        }
    }
}

pub fn parse_git_http_route<'a>(method: &str, target: &'a str) -> Option<GitHttpRoute<'a>> {
    let target = target.strip_prefix('/')?;
    for action in [GitAction::Read, GitAction::Write] {
        let service = action.service();
        if method == "GET"
            && let Some(path) = target.strip_suffix(service)
            && let Some(repo) = path.strip_suffix("/info/refs?service=")
        {
            return Some(GitHttpRoute::InfoRefs {
                repo: validate_repo_path(repo)?,
                action,
            });
        }
        if method == "POST"
            && let Some(path) = target.strip_suffix(service)
            && let Some(repo) = path.strip_suffix('/')
        {
            return Some(GitHttpRoute::ServiceRpc {
                repo: validate_repo_path(repo)?,
                action,
            });
        }
    }
    None
}

pub fn validate_repo_path(raw: &str) -> Option<&str> {
    let repo = raw.strip_suffix(".git").unwrap_or(raw);
    if repo.split('/').all(|segment| {
        !segment.is_empty()
            && !segment.starts_with('-')
            && !segment.ends_with('.')
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    }) {
        Some(repo)
    } else {
        None
    }
}

pub struct GitAccessLogEntry<'a> {
    pub timestamp_ms: u64,
    pub remote_addr: &'a str,
    pub profile: &'a str,
    pub account_id: Option<&'a AccountId>,
    pub repo: Option<&'a str>,
    pub service: Option<&'a str>,
    pub method: Option<&'a str>,
    pub path: Option<&'a str>,
    pub status: u16,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub duration_ms: u64,
    pub outcome: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_smart_git_routes_only() {
        assert_eq!(
            parse_git_http_route("GET", "/team/project.git/info/refs?service=git-upload-pack"),
            Some(GitHttpRoute::InfoRefs {
                repo: "team/project",
                action: GitAction::Read
            })
        );
        assert_eq!(
            parse_git_http_route("POST", "/project/git-receive-pack"),
            Some(GitHttpRoute::ServiceRpc {
                repo: "project",
                action: GitAction::Write
            })
        );
        for (method, target) in [
            ("GET", ""),
            ("GET", "/project/info/refs"),
            ("GET", "/project/git-upload-pack"),
            ("POST", "/../private/git-upload-pack"),
            ("POST", "/project/git-receive-pack?extra"),
        ] {
            assert_eq!(parse_git_http_route(method, target), None, "{target}");
        }
    }

    #[test]
    fn repository_paths_are_unambiguous_across_platforms() {
        assert_eq!(
            validate_repo_path("Team/a-b_1.test.git"),
            Some("Team/a-b_1.test")
        );
        for path in [
            "",
            ".git",
            "/r",
            "r/",
            "a//b",
            "a/./b",
            "a/../b",
            "a\\b",
            "a\rb",
            "C:b",
            "-a/b",
            "a/%2e%2e/b",
            "a./b",
            "a /b",
        ] {
            assert_eq!(validate_repo_path(path), None, "{path:?}");
        }
    }

    #[test]
    fn tokens_only_grant_their_repository_profile_and_account_until_expiry() {
        let account = AccountId::new("github", "github.com", "alice").unwrap();
        let other_instance = AccountId::new("github", "work.example", "alice").unwrap();
        let mut token = GitAccessToken {
            id: "id",
            profile: "work",
            account_id: &account,
            repo: "team/repo",
            allowed_action: GitAction::Read,
            expires_at_ms: 10,
        };
        assert_eq!(
            authorize_git_request(None, "work", &account, token.repo, GitAction::Read, 0),
            Err(GitAuthError::Unauthorized)
        );
        assert_eq!(
            authorize_git_request(
                Some(&token),
                "work",
                &account,
                token.repo,
                GitAction::Read,
                9
            ),
            Ok(())
        );
        assert_eq!(
            authorize_git_request(
                Some(&token),
                "work",
                &account,
                token.repo,
                GitAction::Read,
                10
            ),
            Err(GitAuthError::Expired)
        );
        assert_eq!(
            authorize_git_request(
                Some(&token),
                "personal",
                &account,
                token.repo,
                GitAction::Read,
                0
            ),
            Err(GitAuthError::ForbiddenProfile)
        );
        assert_eq!(
            authorize_git_request(Some(&token), "", &account, token.repo, GitAction::Read, 0),
            Err(GitAuthError::ForbiddenProfile)
        );
        assert_eq!(
            authorize_git_request(
                Some(&token),
                "work",
                &other_instance,
                token.repo,
                GitAction::Read,
                0
            ),
            Err(GitAuthError::ForbiddenAccount)
        );
        assert_eq!(
            authorize_git_request(
                Some(&token),
                "work",
                &account,
                "wrong/repo",
                GitAction::Read,
                0
            ),
            Err(GitAuthError::ForbiddenRepository)
        );
        assert_eq!(
            authorize_git_request(
                Some(&token),
                "work",
                &account,
                token.repo,
                GitAction::Write,
                0
            ),
            Err(GitAuthError::ForbiddenAction)
        );
        token.allowed_action = GitAction::Write;
        for action in [GitAction::Read, GitAction::Write] {
            assert_eq!(
                authorize_git_request(Some(&token), "work", &account, token.repo, action, 0),
                Ok(())
            );
        }
    }
}
