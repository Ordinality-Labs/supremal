//! Provider-issued account identity, independent of authors and display names.

use alloc::string::String;
use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId {
    provider: String,
    instance: String,
    user_id: String,
}

impl AccountId {
    pub fn new(provider: &str, instance: &str, user_id: &str) -> Option<Self> {
        if !component(provider, b"-")
            || !instance.split('.').all(|label| {
                component(label, b"-") && !label.starts_with('-') && !label.ends_with('-')
            })
            || !component(user_id, b"_-")
        {
            return None;
        }
        Some(Self {
            provider: provider.to_ascii_lowercase(),
            instance: instance.to_ascii_lowercase(),
            user_id: user_id.into(),
        })
    }

    pub fn parse(id: &str) -> Option<Self> {
        let (provider, rest) = id.split_once(':')?;
        let (instance, user_id) = rest.split_once(':')?;
        Self::new(provider, instance, user_id)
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

fn component(value: &str, punctuation: &[u8]) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || punctuation.contains(&byte))
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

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
}
