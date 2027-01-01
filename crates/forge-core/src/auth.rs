use alloc::string::String;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    GitHub,
    GitLab,
    Forgejo,
}

impl Provider {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
            Self::Forgejo => "forgejo",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "github" => Some(Self::GitHub),
            "gitlab" => Some(Self::GitLab),
            "forgejo" => Some(Self::Forgejo),
            _ => None,
        }
    }

    pub const fn flow(self) -> Flow {
        match self {
            Self::GitHub | Self::GitLab => Flow::Device,
            Self::Forgejo => Flow::LoopbackPkce,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Device,
    LoopbackPkce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub name: &'static str,
    pub explanation: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScopeSet {
    #[default]
    Identity,
    ReadOnlyRepository,
}

impl ScopeSet {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::ReadOnlyRepository => "read-only",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "identity" => Some(Self::Identity),
            "read-only" | "read_only_repository" => Some(Self::ReadOnlyRepository),
            _ => None,
        }
    }
}

pub const fn identity_scopes(provider: Provider) -> &'static [Scope] {
    match provider {
        Provider::GitHub => &[Scope {
            name: "",
            explanation: "Read your public profile to identify your account; no extra permissions.",
        }],
        Provider::GitLab => &[Scope {
            name: "read_user",
            explanation: "Read your GitLab profile to identify your account.",
        }],
        Provider::Forgejo => &[Scope {
            name: "read:user",
            explanation: "Read your Forgejo user information to identify your account.",
        }],
    }
}

pub const fn read_only_repository_scopes(provider: Provider) -> &'static [Scope] {
    match provider {
        Provider::GitHub => identity_scopes(Provider::GitHub),
        Provider::GitLab => &[Scope {
            name: "read_api",
            explanation: "Read your GitLab profile, repositories, merge requests, and pipelines without write access.",
        }],
        Provider::Forgejo => &[
            Scope {
                name: "read:user",
                explanation: "Read your Forgejo user information to identify your account.",
            },
            Scope {
                name: "read:repository",
                explanation: "Read your Forgejo repositories and pull requests without write access.",
            },
            Scope {
                name: "read:issue",
                explanation: "Read your Forgejo pull request comments and issues without write access.",
            },
        ],
    }
}

pub const fn scopes_for(provider: Provider, scope_set: ScopeSet) -> &'static [Scope] {
    match scope_set {
        ScopeSet::Identity => identity_scopes(provider),
        ScopeSet::ReadOnlyRepository => read_only_repository_scopes(provider),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRef {
    pub id: String,
    pub provider: Provider,
    pub instance: String,
    pub provider_user_id: String,
    pub login: String,
    pub scopes: String,
    pub store_backend: String,
    pub status: CredentialStatus,
    pub expires_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialStatus {
    Active,
    Missing,
    Expired,
    Revoked,
}

impl CredentialStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Missing => "missing",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "active" => Some(Self::Active),
            "missing" => Some(Self::Missing),
            "expired" => Some(Self::Expired),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }

    pub const fn message(self) -> Option<&'static str> {
        match self {
            Self::Active => None,
            Self::Missing => Some("Credential is missing. Sign in again with sup auth login."),
            Self::Expired => Some("Credential expired. Sign in again with sup auth login."),
            Self::Revoked => {
                Some("Host access was revoked or denied. Sign in again with sup auth login.")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenHealth {
    VerifyOnHost,
    Refresh,
    SignIn(CredentialStatus),
}

pub fn evaluate_token_health(
    status: CredentialStatus,
    expires_at_ms: Option<i64>,
    now_ms: i64,
    has_refresh_token: bool,
) -> TokenHealth {
    if status != CredentialStatus::Active {
        return TokenHealth::SignIn(status);
    }
    if expires_at_ms.is_some_and(|expiry| expiry <= now_ms) {
        return if has_refresh_token {
            TokenHealth::Refresh
        } else {
            TokenHealth::SignIn(CredentialStatus::Expired)
        };
    }
    TokenHealth::VerifyOnHost
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_requests_only_explained_read_permissions() {
        for (provider, scope) in [
            (Provider::GitHub, ""),
            (Provider::GitLab, "read_user"),
            (Provider::Forgejo, "read:user"),
        ] {
            let [permission] = identity_scopes(provider) else {
                panic!("expected one permission")
            };
            assert_eq!(permission.name, scope);
            assert!(!permission.explanation.is_empty());
        }
    }

    #[test]
    fn read_only_repository_scopes_match_expected_provider_permissions() {
        assert_eq!(ScopeSet::parse("identity"), Some(ScopeSet::Identity));
        assert_eq!(
            ScopeSet::parse("read-only"),
            Some(ScopeSet::ReadOnlyRepository)
        );
        assert_eq!(ScopeSet::parse("write"), None);

        let gitlab = scopes_for(Provider::GitLab, ScopeSet::ReadOnlyRepository);
        assert_eq!(gitlab.len(), 1);
        assert_eq!(gitlab[0].name, "read_api");
        assert!(!gitlab[0].explanation.is_empty());

        let forgejo = scopes_for(Provider::Forgejo, ScopeSet::ReadOnlyRepository);
        let names: alloc::vec::Vec<_> = forgejo.iter().map(|s| s.name).collect();
        assert_eq!(names, ["read:user", "read:repository", "read:issue"]);
        assert!(forgejo.iter().all(|s| !s.explanation.is_empty()));

        assert_eq!(
            scopes_for(Provider::GitHub, ScopeSet::ReadOnlyRepository),
            identity_scopes(Provider::GitHub)
        );
    }

    #[test]
    fn expiry_is_inclusive_and_revocation_disables_refresh() {
        let active = CredentialStatus::Active;
        assert_eq!(
            evaluate_token_health(active, None, 10, false),
            TokenHealth::VerifyOnHost
        );
        assert_eq!(
            evaluate_token_health(active, Some(11), 10, false),
            TokenHealth::VerifyOnHost
        );
        assert_eq!(
            evaluate_token_health(active, Some(10), 10, true),
            TokenHealth::Refresh
        );
        assert_eq!(
            evaluate_token_health(active, Some(10), 10, false),
            TokenHealth::SignIn(CredentialStatus::Expired)
        );
        assert_eq!(
            evaluate_token_health(CredentialStatus::Revoked, Some(10), 10, true),
            TokenHealth::SignIn(CredentialStatus::Revoked)
        );
    }
}
