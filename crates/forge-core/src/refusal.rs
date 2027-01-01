//! Unified `#![no_std]` refusal context shared across domain, store, and server errors.

use alloc::borrow::Cow;
use core::fmt;

/// Structured metadata describing why an operation was refused and how to recover.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefusalContext<'a> {
    pub code: Cow<'a, str>,
    pub cause: Cow<'a, str>,
    pub source: Cow<'a, str>,
    pub age_ms: Option<u64>,
    pub next_step: Cow<'a, str>,
}

impl<'a> RefusalContext<'a> {
    /// Construct a refusal context from borrowed static or scoped strings without allocating.
    pub const fn borrowed(
        code: &'a str,
        cause: &'a str,
        source: &'a str,
        age_ms: Option<u64>,
        next_step: &'a str,
    ) -> Self {
        Self {
            code: Cow::Borrowed(code),
            cause: Cow::Borrowed(cause),
            source: Cow::Borrowed(source),
            age_ms,
            next_step: Cow::Borrowed(next_step),
        }
    }

    /// Construct a refusal context from borrowed or owned strings.
    pub fn new(
        code: impl Into<Cow<'a, str>>,
        cause: impl Into<Cow<'a, str>>,
        source: impl Into<Cow<'a, str>>,
        age_ms: Option<u64>,
        next_step: impl Into<Cow<'a, str>>,
    ) -> Self {
        Self {
            code: code.into(),
            cause: cause.into(),
            source: source.into(),
            age_ms,
            next_step: next_step.into(),
        }
    }

    /// Convert any borrowed fields into owned `'static` storage.
    pub fn into_owned(self) -> RefusalContext<'static> {
        RefusalContext {
            code: Cow::Owned(self.code.into_owned()),
            cause: Cow::Owned(self.cause.into_owned()),
            source: Cow::Owned(self.source.into_owned()),
            age_ms: self.age_ms,
            next_step: Cow::Owned(self.next_step.into_owned()),
        }
    }
}

impl fmt::Display for RefusalContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.age_ms {
            Some(age_ms) => write!(
                f,
                "{} [rule={}, source={}, age_ms={}] (next step: {})",
                self.cause, self.code, self.source, age_ms, self.next_step
            ),
            None => write!(
                f,
                "{} [rule={}, source={}] (next step: {})",
                self.cause, self.code, self.source, self.next_step
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn formats_refusal_with_and_without_age() {
        let with_age = RefusalContext::borrowed(
            "token_expired",
            "Git HTTP access token has expired",
            "git_http_auth",
            Some(4_200),
            "mint a new Git HTTP access token and retry the request",
        );
        let text = with_age.to_string();
        assert!(text.contains("Git HTTP access token has expired"));
        assert!(text.contains("rule=token_expired"));
        assert!(text.contains("source=git_http_auth"));
        assert!(text.contains("age_ms=4200"));
        assert!(text.contains("next step: mint a new Git HTTP access token"));

        let without_age = RefusalContext::borrowed(
            "protected-ref",
            "direct updates to this protected ref are not allowed",
            "write_policy",
            None,
            "submit the change through the landing queue",
        );
        let text = without_age.to_string();
        assert!(text.contains("rule=protected-ref"));
        assert!(text.contains("source=write_policy"));
        assert!(!text.contains("age_ms="));
        assert!(text.contains("next step: submit the change through the landing queue"));

        let owned: RefusalContext<'static> = with_age.into_owned();
        assert_eq!(owned.code, "token_expired");
        assert_eq!(owned.age_ms, Some(4_200));
    }
}
