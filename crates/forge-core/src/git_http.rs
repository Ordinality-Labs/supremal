use core::fmt;

use crate::refusal::RefusalContext;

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
    pub user: &'a str,
    pub repo: &'a str,
    pub allowed_action: GitAction,
    pub expires_at_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitAuthError {
    Unauthorized,
    Expired { expired_age_ms: u64 },
    ForbiddenRepository,
    ForbiddenAction,
}

impl GitAuthError {
    pub const fn refusal(self) -> RefusalContext<'static> {
        match self {
            Self::Unauthorized => RefusalContext::borrowed(
                "git_http_unauthorized",
                "missing or unrecognized Git HTTP access token",
                "git_http_auth",
                None,
                "authenticate with a valid Bearer or Basic Git access token",
            ),
            Self::Expired { expired_age_ms } => RefusalContext::borrowed(
                "git_http_token_expired",
                "Git HTTP access token has expired",
                "git_http_auth",
                Some(expired_age_ms),
                "mint a new Git HTTP access token and retry the request",
            ),
            Self::ForbiddenRepository => RefusalContext::borrowed(
                "git_http_forbidden_repository",
                "Git HTTP access token is not scoped to this repository",
                "git_http_auth",
                None,
                "use a Git access token scoped to the target repository",
            ),
            Self::ForbiddenAction => RefusalContext::borrowed(
                "git_http_forbidden_action",
                "Git HTTP access token does not permit write access",
                "git_http_auth",
                None,
                "use a Git access token with write permission for git-receive-pack",
            ),
        }
    }
}

impl fmt::Display for GitAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.refusal().fmt(f)
    }
}

pub fn authorize_git_request(
    token: Option<&GitAccessToken<'_>>,
    repo: &str,
    action: GitAction,
    now_ms: u64,
) -> Result<(), GitAuthError> {
    let token = token.ok_or(GitAuthError::Unauthorized)?;
    if token.expires_at_ms <= now_ms {
        return Err(GitAuthError::Expired {
            expired_age_ms: now_ms.saturating_sub(token.expires_at_ms),
        });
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
    pub user: Option<&'a str>,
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
    fn tokens_only_grant_their_repository_until_expiry() {
        let mut token = GitAccessToken {
            id: "id",
            user: "actor",
            repo: "team/repo",
            allowed_action: GitAction::Read,
            expires_at_ms: 10,
        };
        assert_eq!(
            authorize_git_request(None, token.repo, GitAction::Read, 0),
            Err(GitAuthError::Unauthorized)
        );
        assert_eq!(
            authorize_git_request(Some(&token), token.repo, GitAction::Read, 9),
            Ok(())
        );
        assert_eq!(
            authorize_git_request(Some(&token), token.repo, GitAction::Read, 10),
            Err(GitAuthError::Expired { expired_age_ms: 0 })
        );
        assert_eq!(
            authorize_git_request(Some(&token), token.repo, GitAction::Read, 35),
            Err(GitAuthError::Expired { expired_age_ms: 25 })
        );
        assert_eq!(
            authorize_git_request(Some(&token), "wrong/repo", GitAction::Read, 0),
            Err(GitAuthError::ForbiddenRepository)
        );
        assert_eq!(
            authorize_git_request(Some(&token), token.repo, GitAction::Write, 0),
            Err(GitAuthError::ForbiddenAction)
        );
        token.allowed_action = GitAction::Write;
        for action in [GitAction::Read, GitAction::Write] {
            assert_eq!(
                authorize_git_request(Some(&token), token.repo, action, 0),
                Ok(())
            );
        }
    }

    #[test]
    fn every_git_auth_error_formats_refusal_metadata() {
        use alloc::string::ToString;

        for err in [
            GitAuthError::Unauthorized,
            GitAuthError::Expired {
                expired_age_ms: 750,
            },
            GitAuthError::ForbiddenRepository,
            GitAuthError::ForbiddenAction,
        ] {
            let ctx = err.refusal();
            assert_eq!(ctx.source, "git_http_auth");
            assert!(!ctx.code.is_empty());
            assert!(!ctx.cause.is_empty());
            assert!(!ctx.next_step.is_empty());
            let formatted = err.to_string();
            assert!(formatted.contains("source=git_http_auth"));
            assert!(formatted.contains("next step:"));
            if let Some(age) = ctx.age_ms {
                assert!(formatted.contains(&alloc::format!("age_ms={age}")));
            }
        }
    }
}
