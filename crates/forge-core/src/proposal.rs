//! Provider-neutral proposal origin classification for fail-closed fork handling.

use alloc::string::String;

/// Normalized origin of a change proposal (pull request or merge request).
///
/// Downstream CI dispatch, routing, runner selection, and budget controls use
/// this signal to distinguish internal same-repository branches from external
/// forks and deleted/missing fork metadata. All policy checks must fail closed
/// via [`Self::is_untrusted`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ProposalOrigin {
    /// Proposal head branch lives in the same target repository.
    SameRepository,
    /// Proposal head branch originates from a cross-repository fork.
    ///
    /// `head_repository` is `None` when the host omits or deletes the fork
    /// repository metadata.
    Fork { head_repository: Option<String> },
    /// Proposal origin could not be determined from host metadata.
    ///
    /// Treated as untrusted (fail-closed) by [`Self::is_untrusted`].
    #[default]
    Unknown,
}

impl ProposalOrigin {
    /// Fail-closed trust check: returns `true` for [`Self::Fork`] and
    /// [`Self::Unknown`], and `false` only for [`Self::SameRepository`].
    pub const fn is_untrusted(&self) -> bool {
        !matches!(self, Self::SameRepository)
    }

    /// Returns `true` only when the proposal is confirmed to originate from the
    /// same repository.
    pub const fn is_same_repository(&self) -> bool {
        matches!(self, Self::SameRepository)
    }

    /// Returns `true` when the proposal is confirmed to originate from a fork.
    pub const fn is_fork(&self) -> bool {
        matches!(self, Self::Fork { .. })
    }

    /// Returns the optional head repository name for a fork proposal.
    pub fn head_repository(&self) -> Option<&str> {
        match self {
            Self::Fork { head_repository } => head_repository.as_deref(),
            Self::SameRepository | Self::Unknown => None,
        }
    }

    /// Stable lowercase classification label for JSON export and storage.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::SameRepository => "same_repository",
            Self::Fork { .. } => "fork",
            Self::Unknown => "unknown",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn fail_closed_helper_treats_fork_and_unknown_as_untrusted() {
        let same = ProposalOrigin::SameRepository;
        assert!(!same.is_untrusted());
        assert!(same.is_same_repository());
        assert!(!same.is_fork());
        assert_eq!(same.head_repository(), None);
        assert_eq!(same.kind(), "same_repository");

        let named_fork = ProposalOrigin::Fork {
            head_repository: Some("contributor/repo".to_string()),
        };
        assert!(named_fork.is_untrusted());
        assert!(!named_fork.is_same_repository());
        assert!(named_fork.is_fork());
        assert_eq!(named_fork.head_repository(), Some("contributor/repo"));
        assert_eq!(named_fork.kind(), "fork");

        let deleted_fork = ProposalOrigin::Fork {
            head_repository: None,
        };
        assert!(deleted_fork.is_untrusted());
        assert!(!deleted_fork.is_same_repository());
        assert!(deleted_fork.is_fork());
        assert_eq!(deleted_fork.head_repository(), None);
        assert_eq!(deleted_fork.kind(), "fork");

        let unknown = ProposalOrigin::Unknown;
        assert!(unknown.is_untrusted());
        assert!(!unknown.is_same_repository());
        assert!(!unknown.is_fork());
        assert_eq!(unknown.head_repository(), None);
        assert_eq!(unknown.kind(), "unknown");

        assert_eq!(ProposalOrigin::default(), ProposalOrigin::Unknown);
        assert!(ProposalOrigin::default().is_untrusted());
    }
}
