use alloc::string::String;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    GitHub,
    GitLab,
    Forgejo,
    AzureDevOps,
}

impl Provider {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
            Self::Forgejo => "forgejo",
            Self::AzureDevOps => "azure-devops",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "github" => Some(Self::GitHub),
            "gitlab" => Some(Self::GitLab),
            "forgejo" => Some(Self::Forgejo),
            "azure-devops" => Some(Self::AzureDevOps),
            _ => None,
        }
    }

    pub const fn flow(self) -> Flow {
        match self {
            Self::GitHub | Self::GitLab => Flow::Device,
            Self::Forgejo => Flow::LoopbackPkce,
            Self::AzureDevOps => Flow::Cli,
        }
    }
}

/// Extract the lowercase-comparable hostname component from a provider instance URL or host string.
pub fn host_from_instance(instance: &str) -> Option<&str> {
    let trimmed = instance.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = rest.split('/').next()?;
    let host = authority.split(':').next()?;
    if host.is_empty() { None } else { Some(host) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Device,
    LoopbackPkce,
    Cli,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub name: &'static str,
    pub explanation: &'static str,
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
        Provider::AzureDevOps => &[],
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
        assert!(identity_scopes(Provider::AzureDevOps).is_empty());
        assert_eq!(Provider::AzureDevOps.as_str(), "azure-devops");
        assert_eq!(Provider::parse("azure-devops"), Some(Provider::AzureDevOps));
        assert_eq!(Provider::AzureDevOps.flow(), Flow::Cli);
    }

    #[test]
    fn host_from_instance_extracts_hostname() {
        assert_eq!(host_from_instance("https://github.com"), Some("github.com"));
        assert_eq!(
            host_from_instance("https://forge.example.com:8443/sub"),
            Some("forge.example.com")
        );
        assert_eq!(host_from_instance("gitlab.com"), Some("gitlab.com"));
        assert_eq!(
            host_from_instance("https://dev.azure.com/org"),
            Some("dev.azure.com")
        );
        assert_eq!(host_from_instance(""), None);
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
