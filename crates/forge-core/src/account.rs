//! Pure, `#![no_std]` typed account identity and deterministic account resolution (Design §11).
//!
//! An account is identified by `(provider, instance, permanent_user_id)` and never
//! by an email address or commit author string. Every resolution decision is pure
//! and deterministic so recorded runs remain replayable.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Validation errors for [`AccountId`] components and canonical strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountIdError {
    EmptyProvider,
    InvalidProvider,
    EmptyInstance,
    InvalidInstance,
    EmptyPermanentUserId,
    EmailOrCommitAuthorId,
    InvalidPermanentUserId,
    MalformedCanonicalId,
}

impl fmt::Display for AccountIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyProvider => write!(f, "account provider must not be empty"),
            Self::InvalidProvider => {
                write!(
                    f,
                    "account provider must contain only ASCII alphanumeric characters or '-'"
                )
            }
            Self::EmptyInstance => write!(f, "account instance must not be empty"),
            Self::InvalidInstance => {
                write!(
                    f,
                    "account instance must be a valid host name without whitespace, control characters, '/', or '@'"
                )
            }
            Self::EmptyPermanentUserId => {
                write!(f, "account permanent user ID must not be empty")
            }
            Self::EmailOrCommitAuthorId => write!(
                f,
                "account permanent user ID must not be an email address or commit author string"
            ),
            Self::InvalidPermanentUserId => write!(
                f,
                "account permanent user ID must contain only ASCII alphanumeric characters, '_', or '-'"
            ),
            Self::MalformedCanonicalId => write!(
                f,
                "canonical account ID must have the form '<provider>:<instance>:<permanent_user_id>' or '<provider>/<instance>/<permanent_user_id>'"
            ),
        }
    }
}

fn component(value: &str, punctuation: &[u8]) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || punctuation.contains(&byte))
}

/// Validate a provider's permanent user ID according to Design §11.
///
/// Rejects empty values, email addresses (`@`), commit author strings (`<`, `>`,
/// or whitespace), control characters, and canonical path delimiters (`/` or `:`).
pub fn validate_permanent_user_id(id: &str) -> Result<&str, AccountIdError> {
    if id.is_empty() || id.chars().all(char::is_whitespace) {
        return Err(AccountIdError::EmptyPermanentUserId);
    }
    for ch in id.chars() {
        if ch == '@' || ch == '<' || ch == '>' || ch.is_whitespace() {
            return Err(AccountIdError::EmailOrCommitAuthorId);
        }
        if ch.is_control() || ch == '/' || ch == ':' {
            return Err(AccountIdError::InvalidPermanentUserId);
        }
    }
    if !component(id, b"_-") {
        return Err(AccountIdError::InvalidPermanentUserId);
    }
    Ok(id)
}

fn validate_provider(provider: &str) -> Result<&str, AccountIdError> {
    if provider.is_empty() || provider.chars().all(char::is_whitespace) {
        return Err(AccountIdError::EmptyProvider);
    }
    if !component(provider, b"-") {
        return Err(AccountIdError::InvalidProvider);
    }
    Ok(provider)
}

fn validate_instance(instance: &str) -> Result<&str, AccountIdError> {
    if instance.is_empty() || instance.chars().all(char::is_whitespace) {
        return Err(AccountIdError::EmptyInstance);
    }
    if !instance
        .split('.')
        .all(|label| component(label, b"-") && !label.starts_with('-') && !label.ends_with('-'))
    {
        return Err(AccountIdError::InvalidInstance);
    }
    Ok(instance)
}

/// Permanent, typed account identity: `(provider, instance, user_id)`.
///
/// Every instance is guaranteed valid by construction, independent of commit
/// authors, emails, and display names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId {
    provider: String,
    instance: String,
    user_id: String,
}

impl AccountId {
    /// Construct a validated [`AccountId`], returning `None` if invalid.
    pub fn new(provider: &str, instance: &str, user_id: &str) -> Option<Self> {
        Self::try_new(provider, instance, user_id).ok()
    }

    /// Construct a validated [`AccountId`] with a typed [`AccountIdError`].
    pub fn try_new(
        provider: &str,
        instance: &str,
        permanent_user_id: &str,
    ) -> Result<Self, AccountIdError> {
        let provider = validate_provider(provider)?;
        let instance = validate_instance(instance)?;
        let user_id = validate_permanent_user_id(permanent_user_id)?;
        Ok(Self {
            provider: provider.to_ascii_lowercase(),
            instance: instance.to_ascii_lowercase(),
            user_id: user_id.into(),
        })
    }

    /// Parse a canonical `<provider>:<instance>:<user_id>` account ID.
    pub fn parse(id: &str) -> Option<Self> {
        let (provider, rest) = id.split_once(':')?;
        let (instance, user_id) = rest.split_once(':')?;
        Self::new(provider, instance, user_id)
    }

    /// Parse a canonical account ID delimited by either `:` or `/`, returning
    /// a typed [`AccountIdError`] on failure.
    pub fn parse_canonical(canonical: &str) -> Result<Self, AccountIdError> {
        let delim = if canonical.contains(':') {
            ':'
        } else if canonical.contains('/') {
            '/'
        } else {
            return Err(AccountIdError::MalformedCanonicalId);
        };
        let mut parts = canonical.split(delim);
        let Some(provider) = parts.next() else {
            return Err(AccountIdError::MalformedCanonicalId);
        };
        let Some(instance) = parts.next() else {
            return Err(AccountIdError::MalformedCanonicalId);
        };
        let Some(permanent_user_id) = parts.next() else {
            return Err(AccountIdError::MalformedCanonicalId);
        };
        if parts.next().is_some() {
            return Err(AccountIdError::MalformedCanonicalId);
        }
        Self::try_new(provider, instance, permanent_user_id)
    }

    pub fn provider(&self) -> &str {
        &self.provider
    }

    pub fn instance(&self) -> &str {
        &self.instance
    }

    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    pub fn permanent_user_id(&self) -> &str {
        &self.user_id
    }

    /// Return true when this account belongs to `(provider, instance)`.
    pub fn matches_host(&self, provider: &str, instance: &str) -> bool {
        self.provider.eq_ignore_ascii_case(provider) && self.instance.eq_ignore_ascii_case(instance)
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}:{}:{}",
            self.provider, self.instance, self.user_id
        )
    }
}

/// Target host and repository for which an acting account must be resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostTarget<'a> {
    pub provider: &'a str,
    pub instance: &'a str,
    pub repository: &'a str,
}

/// Binding associating a repository on a host with a specific account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryBinding<'a> {
    pub provider: &'a str,
    pub instance: &'a str,
    pub repository: &'a str,
    pub account: AccountId,
}

/// How [`resolve_account`] chose the acting account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionSource {
    ExplicitChoice,
    RepositoryBinding,
    SingleHostCandidate,
}

/// Result of resolving a single acting account for a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAccount {
    pub account: AccountId,
    pub source: ResolutionSource,
}

/// Deterministic error returned when a single acting account cannot be resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountResolutionError<'a> {
    /// The caller requested an explicit account that is not registered for the target host.
    ExplicitAccountNotRegistered {
        requested: AccountId,
        provider: &'a str,
        instance: &'a str,
    },
    /// No registered account matches the target host.
    MissingAccount {
        provider: &'a str,
        instance: &'a str,
        repository: &'a str,
    },
    /// Multiple accounts match the request; the caller must stop and ask the user to choose.
    Ambiguous {
        provider: &'a str,
        instance: &'a str,
        repository: &'a str,
        candidates: Vec<AccountId>,
    },
}

impl fmt::Display for AccountResolutionError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExplicitAccountNotRegistered {
                requested,
                provider,
                instance,
            } => write!(
                f,
                "explicit account '{requested}' is not registered for {provider}/{instance}"
            ),
            Self::MissingAccount {
                provider,
                instance,
                repository,
            } => write!(
                f,
                "no registered account found for {provider}/{instance} ({repository})"
            ),
            Self::Ambiguous {
                provider,
                instance,
                repository,
                candidates,
            } => {
                write!(
                    f,
                    "ambiguous account for {provider}/{instance} ({repository}); choose one of: "
                )?;
                for (idx, candidate) in candidates.iter().enumerate() {
                    if idx > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{candidate}")?;
                }
                Ok(())
            }
        }
    }
}

/// Deterministically resolve the single acting account for `target` (Design §11).
///
/// Precedence:
/// 1. Explicit account choice (must be registered for `(target.provider, target.instance)`).
/// 2. Single repository binding matching `target` whose account is registered for that host.
///    Multiple distinct matching bindings stop with [`AccountResolutionError::Ambiguous`].
/// 3. Single registered candidate account for `(target.provider, target.instance)`.
///    Zero candidates return [`AccountResolutionError::MissingAccount`]; two or more
///    return [`AccountResolutionError::Ambiguous`] listing all conflicting accounts in
///    deterministic sorted order.
pub fn resolve_account<'a>(
    target: HostTarget<'a>,
    explicit: Option<AccountId>,
    bindings: &[RepositoryBinding<'a>],
    candidates: &[AccountId],
) -> Result<ResolvedAccount, AccountResolutionError<'a>> {
    let mut host_candidates: Vec<AccountId> = candidates
        .iter()
        .filter(|acct| acct.matches_host(target.provider, target.instance))
        .cloned()
        .collect();
    host_candidates.sort();
    host_candidates.dedup();

    if let Some(requested) = explicit {
        if requested.matches_host(target.provider, target.instance)
            && host_candidates.contains(&requested)
        {
            return Ok(ResolvedAccount {
                account: requested,
                source: ResolutionSource::ExplicitChoice,
            });
        }
        return Err(AccountResolutionError::ExplicitAccountNotRegistered {
            requested,
            provider: target.provider,
            instance: target.instance,
        });
    }

    let mut bound_accounts: Vec<AccountId> = bindings
        .iter()
        .filter(|binding| {
            binding.provider.eq_ignore_ascii_case(target.provider)
                && binding.instance.eq_ignore_ascii_case(target.instance)
                && binding.repository == target.repository
                && binding
                    .account
                    .matches_host(target.provider, target.instance)
                && host_candidates.contains(&binding.account)
        })
        .map(|binding| binding.account.clone())
        .collect();
    bound_accounts.sort();
    bound_accounts.dedup();

    if bound_accounts.len() == 1 {
        return Ok(ResolvedAccount {
            account: bound_accounts.remove(0),
            source: ResolutionSource::RepositoryBinding,
        });
    }
    if bound_accounts.len() > 1 {
        return Err(AccountResolutionError::Ambiguous {
            provider: target.provider,
            instance: target.instance,
            repository: target.repository,
            candidates: bound_accounts,
        });
    }

    match host_candidates.len() {
        0 => Err(AccountResolutionError::MissingAccount {
            provider: target.provider,
            instance: target.instance,
            repository: target.repository,
        }),
        1 => Ok(ResolvedAccount {
            account: host_candidates.remove(0),
            source: ResolutionSource::SingleHostCandidate,
        }),
        _ => Err(AccountResolutionError::Ambiguous {
            provider: target.provider,
            instance: target.instance,
            repository: target.repository,
            candidates: host_candidates,
        }),
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;

    fn github_account(user_id: &str) -> AccountId {
        AccountId::try_new("github", "github.com", user_id).unwrap()
    }

    #[test]
    fn identity_is_the_tuple_and_preserves_opaque_user_ids() {
        let account = AccountId::new("GitHub", "GitHub.com", "AbC-123").unwrap();
        assert_eq!(account.to_string(), "github:github.com:AbC-123");
        assert_eq!(
            AccountId::parse(&account.to_string()),
            Some(account.clone())
        );
        assert_ne!(
            AccountId::new("gitlab", "github.com", "AbC-123"),
            Some(account.clone())
        );
        assert_ne!(
            AccountId::new("github", "work.example", "AbC-123"),
            Some(account.clone())
        );
        assert_ne!(
            AccountId::new("github", "github.com", "abc-123"),
            Some(account)
        );
        assert!(AccountId::new("github", "github.com", "me@example.com").is_none());
        assert!(AccountId::new("github", "github.com", "Pat Example <me@example.com>").is_none());
    }

    #[test]
    fn rejects_empty_fields_and_email_or_commit_author_ids() {
        assert_eq!(
            AccountId::try_new("", "github.com", "12345"),
            Err(AccountIdError::EmptyProvider)
        );
        assert_eq!(
            AccountId::try_new("github", "", "12345"),
            Err(AccountIdError::EmptyInstance)
        );
        assert_eq!(
            AccountId::try_new("github", "github.com", ""),
            Err(AccountIdError::EmptyPermanentUserId)
        );
        assert_eq!(
            AccountId::try_new("github", "github.com", "   "),
            Err(AccountIdError::EmptyPermanentUserId)
        );
        assert_eq!(
            AccountId::try_new("github", "github.com", "alice@example.com"),
            Err(AccountIdError::EmailOrCommitAuthorId)
        );
        assert_eq!(
            AccountId::try_new("github", "github.com", "Alice <alice@example.com>"),
            Err(AccountIdError::EmailOrCommitAuthorId)
        );
        assert_eq!(
            AccountId::try_new("github", "github.com", "Alice Smith"),
            Err(AccountIdError::EmailOrCommitAuthorId)
        );
        assert_eq!(
            AccountId::try_new("github", "github.com", "U_kgDOA/123"),
            Err(AccountIdError::InvalidPermanentUserId)
        );
        assert_eq!(
            AccountId::parse_canonical("github/github.com"),
            Err(AccountIdError::MalformedCanonicalId)
        );
        assert_eq!(
            AccountId::parse_canonical("github/github.com/alice@example.com"),
            Err(AccountIdError::EmailOrCommitAuthorId)
        );
    }

    #[test]
    fn formats_and_parses_canonical_account_id() {
        let account = AccountId::try_new("github", "github.com", "U_kgDOA12345").unwrap();
        let canonical = account.to_string();
        assert_eq!(canonical, "github:github.com:U_kgDOA12345");
        assert_eq!(AccountId::parse_canonical(&canonical), Ok(account.clone()));
        assert_eq!(
            AccountId::parse_canonical("github/github.com/U_kgDOA12345"),
            Ok(account)
        );
    }

    #[test]
    fn resolves_explicit_choice_over_binding_and_multiple_candidates() {
        let work = github_account("U_work_1");
        let personal = github_account("U_personal_2");
        let target = HostTarget {
            provider: "github",
            instance: "github.com",
            repository: "Ordinality-Labs/supremal",
        };
        let bindings = [RepositoryBinding {
            provider: "github",
            instance: "github.com",
            repository: "Ordinality-Labs/supremal",
            account: work.clone(),
        }];
        let candidates = [work, personal.clone()];

        let resolved =
            resolve_account(target, Some(personal.clone()), &bindings, &candidates).unwrap();
        assert_eq!(
            resolved,
            ResolvedAccount {
                account: personal,
                source: ResolutionSource::ExplicitChoice,
            }
        );

        let unregistered = github_account("U_other_3");
        let err = resolve_account(target, Some(unregistered.clone()), &bindings, &candidates)
            .unwrap_err();
        assert_eq!(
            err,
            AccountResolutionError::ExplicitAccountNotRegistered {
                requested: unregistered,
                provider: "github",
                instance: "github.com",
            }
        );
    }

    #[test]
    fn resolves_single_repository_binding_when_two_host_accounts_exist() {
        let work = github_account("U_work_1");
        let personal = github_account("U_personal_2");
        let target = HostTarget {
            provider: "github",
            instance: "github.com",
            repository: "Ordinality-Labs/supremal",
        };
        let bindings = [RepositoryBinding {
            provider: "github",
            instance: "github.com",
            repository: "Ordinality-Labs/supremal",
            account: work.clone(),
        }];
        let candidates = [personal, work.clone()];

        let resolved = resolve_account(target, None, &bindings, &candidates).unwrap();
        assert_eq!(
            resolved,
            ResolvedAccount {
                account: work,
                source: ResolutionSource::RepositoryBinding,
            }
        );
    }

    #[test]
    fn resolves_single_host_candidate_without_binding() {
        let work = github_account("U_work_1");
        let gitlab = AccountId::try_new("gitlab", "gitlab.com", "9001").unwrap();
        let target = HostTarget {
            provider: "github",
            instance: "github.com",
            repository: "Ordinality-Labs/supremal",
        };
        let candidates = [gitlab, work.clone(), work.clone()];

        let resolved = resolve_account(target, None, &[], &candidates).unwrap();
        assert_eq!(
            resolved,
            ResolvedAccount {
                account: work,
                source: ResolutionSource::SingleHostCandidate,
            }
        );
    }

    #[test]
    fn returns_missing_account_when_zero_candidates_match() {
        let gitlab = AccountId::try_new("gitlab", "gitlab.com", "9001").unwrap();
        let target = HostTarget {
            provider: "github",
            instance: "github.com",
            repository: "Ordinality-Labs/supremal",
        };

        let err = resolve_account(target, None, &[], &[gitlab]).unwrap_err();
        assert_eq!(
            err,
            AccountResolutionError::MissingAccount {
                provider: "github",
                instance: "github.com",
                repository: "Ordinality-Labs/supremal",
            }
        );
    }

    #[test]
    fn stops_with_deterministic_ambiguity_error_when_two_accounts_match() {
        let acct_b = github_account("U_200");
        let acct_a = github_account("U_100");
        let target = HostTarget {
            provider: "github",
            instance: "github.com",
            repository: "Ordinality-Labs/supremal",
        };

        let err =
            resolve_account(target, None, &[], &[acct_b.clone(), acct_a.clone()]).unwrap_err();
        assert_eq!(
            err,
            AccountResolutionError::Ambiguous {
                provider: "github",
                instance: "github.com",
                repository: "Ordinality-Labs/supremal",
                candidates: vec![acct_a, acct_b],
            }
        );
        assert!(err.to_string().contains("github:github.com:U_100"));
        assert!(err.to_string().contains("github:github.com:U_200"));
    }

    #[test]
    fn stops_with_ambiguity_error_when_two_bindings_match_same_repo() {
        let acct_a = github_account("U_100");
        let acct_b = github_account("U_200");
        let target = HostTarget {
            provider: "github",
            instance: "github.com",
            repository: "Ordinality-Labs/supremal",
        };
        let bindings = [
            RepositoryBinding {
                provider: "github",
                instance: "github.com",
                repository: "Ordinality-Labs/supremal",
                account: acct_b.clone(),
            },
            RepositoryBinding {
                provider: "github",
                instance: "github.com",
                repository: "Ordinality-Labs/supremal",
                account: acct_a.clone(),
            },
        ];

        let err = resolve_account(target, None, &bindings, &[acct_a.clone(), acct_b.clone()])
            .unwrap_err();
        assert_eq!(
            err,
            AccountResolutionError::Ambiguous {
                provider: "github",
                instance: "github.com",
                repository: "Ordinality-Labs/supremal",
                candidates: vec![acct_a, acct_b],
            }
        );
    }
}
