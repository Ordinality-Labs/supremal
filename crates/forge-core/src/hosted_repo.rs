//! Hosted repository metadata and namespace rules.

use alloc::string::String;
use core::fmt;

pub const RECOVERY_WINDOW_MS: i64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedRepoId(pub String);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum RepoVisibility {
    #[default]
    Private,
    Public,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepoState {
    Creating,
    Active,
    Archived,
    Deleting,
    Deleted,
    Purging,
}

impl RepoVisibility {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Public => "public",
        }
    }
}

impl RepoState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "creating",
            Self::Active => "active",
            Self::Archived => "archived",
            Self::Deleting => "deleting",
            Self::Deleted => "deleted",
            Self::Purging => "purging",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepoLimits {
    pub max_repos: usize,
    pub max_repo_bytes: u64,
}

impl Default for RepoLimits {
    fn default() -> Self {
        Self {
            max_repos: 1000,
            max_repo_bytes: 1024 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedRepo {
    pub id: HostedRepoId,
    pub owner: String,
    pub name: String,
    pub canonical_name: String,
    pub visibility: RepoVisibility,
    pub state: RepoState,
    pub description: String,
    pub size_bytes: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub deleted_at_ms: Option<i64>,
    pub purge_after_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoLookup {
    pub repo: HostedRepo,
    pub redirected_from: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepoRuleError {
    InvalidName,
    CountLimit,
    SizeLimit,
}

impl fmt::Display for RepoRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidName => "invalid repository or owner name",
            Self::CountLimit => "hosted repository count limit reached",
            Self::SizeLimit => "hosted repository size limit exceeded",
        })
    }
}

pub fn canonical_key(name: &str) -> String {
    name.to_ascii_lowercase()
}

pub fn validate_owner(owner: &str) -> Result<(), RepoRuleError> {
    validate_repo_name(owner)
}

pub fn validate_repo_name(name: &str) -> Result<(), RepoRuleError> {
    if name.is_empty()
        || name.len() > 100
        || name.starts_with(['.', '-'])
        || name.ends_with(['.', '-'])
        || name.contains("..")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(RepoRuleError::InvalidName);
    }
    let key = canonical_key(name);
    let stem = key.split('.').next().unwrap_or_default();
    let numbered_device = matches!(
        stem.as_bytes(),
        [b'c', b'o', b'm', b'1'..=b'9'] | [b'l', b'p', b't', b'1'..=b'9']
    );
    if key.ends_with(".git") || numbered_device || matches!(stem, "con" | "prn" | "aux" | "nul") {
        return Err(RepoRuleError::InvalidName);
    }
    Ok(())
}

pub fn can_access(repo: &HostedRepo, actor: &str) -> bool {
    repo.owner.eq_ignore_ascii_case(actor)
        || (repo.visibility == RepoVisibility::Public
            && matches!(repo.state, RepoState::Active | RepoState::Archived))
}

pub fn check_repo_count_limit(count: usize, limits: RepoLimits) -> Result<(), RepoRuleError> {
    if count >= limits.max_repos {
        return Err(RepoRuleError::CountLimit);
    }
    Ok(())
}

pub fn check_repo_size_limit(size_bytes: u64, limits: RepoLimits) -> Result<(), RepoRuleError> {
    if size_bytes > limits.max_repo_bytes {
        return Err(RepoRuleError::SizeLimit);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_is_portable() {
        for invalid in [
            "",
            "../repo",
            "a..b",
            "a/b",
            "a\\b",
            "repo.GiT",
            "Nul.txt",
            "CON",
            "pRn",
            "aux",
            "com1.tar.gz",
            "LPT9",
            "a\0",
            " x",
            "é",
            ".a",
            "a.",
            "-a",
            "a-",
        ] {
            assert_eq!(
                validate_repo_name(invalid),
                Err(RepoRuleError::InvalidName),
                "{invalid:?}"
            );
            assert_eq!(
                validate_owner(invalid),
                Err(RepoRuleError::InvalidName),
                "{invalid:?}"
            );
        }
        assert!(validate_repo_name(&"a".repeat(101)).is_err());
        assert!(validate_repo_name(&"a".repeat(100)).is_ok());
        assert!(validate_repo_name("Some_Repo-1.0").is_ok());
        assert_eq!(canonical_key("Alpha"), canonical_key("alpha"));
    }

    #[test]
    fn visibility_and_limits() {
        let mut repo = HostedRepo {
            id: HostedRepoId("opaque".into()),
            owner: "Alice".into(),
            name: "repo".into(),
            canonical_name: "repo".into(),
            visibility: RepoVisibility::default(),
            state: RepoState::Active,
            description: String::new(),
            size_bytes: 0,
            created_at_ms: 0,
            updated_at_ms: 0,
            deleted_at_ms: None,
            purge_after_ms: None,
        };
        assert!(can_access(&repo, "alice"));
        assert!(!can_access(&repo, "bob"));
        repo.visibility = RepoVisibility::Public;
        assert!(can_access(&repo, "bob"));
        repo.state = RepoState::Deleted;
        assert!(!can_access(&repo, "bob"));
        let limits = RepoLimits {
            max_repos: 1,
            max_repo_bytes: 10,
        };
        assert_eq!(check_repo_count_limit(0, limits), Ok(()));
        assert_eq!(
            check_repo_count_limit(1, limits),
            Err(RepoRuleError::CountLimit)
        );
        assert_eq!(check_repo_size_limit(10, limits), Ok(()));
        assert_eq!(
            check_repo_size_limit(11, limits),
            Err(RepoRuleError::SizeLimit)
        );
    }
}
