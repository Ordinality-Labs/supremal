//! Pure, resumable authority-switch state machine with monotonic fencing epochs (ORD-75).
//!
//! Enforces the single-writer invariant across all steps:
//! `Mirror` -> `FreezeSource` -> `FinalSyncAndCompare` -> `Switch` -> `MirrorBack` -> `Seal`.
//! Until sealed, a switch can be rolled back while advancing the fencing epoch.

use alloc::format;
use core::fmt;

use crate::refusal::RefusalContext;

/// Which host may currently accept writes for the repository.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WritableAuthority {
    Remote,
    Frozen,
    Supremal,
}

impl WritableAuthority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Remote => "remote",
            Self::Frozen => "frozen",
            Self::Supremal => "supremal",
        }
    }
}

/// Ordered steps of switching authoritative hosting to Supremal.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum SwitchStep {
    Mirror,
    FreezeSource,
    FinalSyncAndCompare,
    Switch,
    MirrorBack,
    Seal,
}

impl SwitchStep {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mirror => "mirror",
            Self::FreezeSource => "freeze_source",
            Self::FinalSyncAndCompare => "final_sync_and_compare",
            Self::Switch => "switch",
            Self::MirrorBack => "mirror_back",
            Self::Seal => "seal",
        }
    }
}

/// Persisted state of an authority switch for one repository.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SwitchState {
    pub step: SwitchStep,
    pub authority: WritableAuthority,
    /// Monotonically increasing fencing number; incremented on every authority change.
    pub epoch: u64,
    pub sealed: bool,
    pub refs_matched: bool,
    pub human_approved: bool,
}

impl SwitchState {
    /// Start a new switch from an existing remote-authoritative repository.
    pub const fn new(initial_epoch: u64) -> Self {
        Self {
            step: SwitchStep::Mirror,
            authority: WritableAuthority::Remote,
            epoch: initial_epoch,
            sealed: false,
            refs_matched: false,
            human_approved: false,
        }
    }

    /// Verify that a client or job presenting `client_epoch` is not stale.
    pub fn check_epoch(&self, client_epoch: u64) -> Result<(), SwitchError> {
        if client_epoch != self.epoch {
            return Err(SwitchError::StaleEpoch {
                presented: client_epoch,
                current: self.epoch,
            });
        }
        Ok(())
    }

    /// Check whether a write may be accepted on `target` in the current state.
    pub fn allow_write(
        &self,
        target: WritableAuthority,
        client_epoch: u64,
    ) -> Result<(), SwitchError> {
        self.check_epoch(client_epoch)?;
        if self.authority == WritableAuthority::Frozen {
            return Err(SwitchError::RepositoryFrozen);
        }
        if target != self.authority {
            return Err(SwitchError::WrongAuthority {
                requested: target,
                current: self.authority,
            });
        }
        Ok(())
    }
}

/// Error returned when a transition, rollback, or fenced write is invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SwitchError {
    AlreadySealed,
    RefsNotMatched,
    ApprovalRequired,
    InvalidStep {
        current: SwitchStep,
        requested: SwitchStep,
    },
    RollbackNotAllowed {
        step: SwitchStep,
    },
    StaleEpoch {
        presented: u64,
        current: u64,
    },
    RepositoryFrozen,
    WrongAuthority {
        requested: WritableAuthority,
        current: WritableAuthority,
    },
}

impl SwitchError {
    pub fn refusal(self) -> RefusalContext<'static> {
        match self {
            Self::AlreadySealed => RefusalContext::borrowed(
                "switch_already_sealed",
                "authority switch is already sealed",
                "authority_switch",
                None,
                "treat Supremal as the permanent authority; sealed switches cannot be modified or rolled back",
            ),
            Self::RefsNotMatched => RefusalContext::borrowed(
                "switch_refs_not_matched",
                "source and destination refs do not match",
                "authority_switch",
                None,
                "run final sync and verify all refs match before switching or rolling back",
            ),
            Self::ApprovalRequired => RefusalContext::borrowed(
                "switch_approval_required",
                "explicit human approval is required for this authority switch transition",
                "authority_switch",
                None,
                "obtain human approval and retry the transition",
            ),
            Self::InvalidStep { current, requested } => RefusalContext::new(
                "switch_invalid_step",
                format!(
                    "cannot transition authority switch from '{}' to '{}'",
                    current.as_str(),
                    requested.as_str()
                ),
                "authority_switch",
                None,
                "advance the authority switch through the next ordered step",
            ),
            Self::RollbackNotAllowed { step } => RefusalContext::new(
                "switch_rollback_not_allowed",
                format!("rollback is not allowed from step '{}'", step.as_str()),
                "authority_switch",
                None,
                "cannot roll back a sealed switch; manage the repository on Supremal",
            ),
            Self::StaleEpoch { presented, current } => RefusalContext::new(
                "switch_stale_epoch",
                format!("stale authority fencing epoch {presented}; current epoch is {current}"),
                "authority_switch",
                None,
                "refresh the current authority switch state and retry with the latest epoch",
            ),
            Self::RepositoryFrozen => RefusalContext::borrowed(
                "switch_repository_frozen",
                "repository writes are frozen during authority switch",
                "authority_switch",
                None,
                "wait for the authority switch to complete or roll back before retrying writes",
            ),
            Self::WrongAuthority { requested, current } => RefusalContext::new(
                "switch_wrong_authority",
                format!(
                    "write targeted '{}' authority, but current writable authority is '{}'",
                    requested.as_str(),
                    current.as_str()
                ),
                "authority_switch",
                None,
                "direct writes to the current writable authority",
            ),
        }
    }
}

impl fmt::Display for SwitchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.refusal().fmt(f)
    }
}

/// Advance the switch state machine by one step, preserving at most one writable copy.
pub fn advance_switch(
    state: SwitchState,
    next: SwitchStep,
    refs_matched: bool,
    human_approved: bool,
) -> Result<SwitchState, SwitchError> {
    if state.sealed {
        return Err(SwitchError::AlreadySealed);
    }

    match (state.step, next) {
        (SwitchStep::Mirror, SwitchStep::FreezeSource) => Ok(SwitchState {
            step: SwitchStep::FreezeSource,
            authority: WritableAuthority::Frozen,
            epoch: state.epoch + 1,
            sealed: false,
            refs_matched: false,
            human_approved: state.human_approved || human_approved,
        }),
        (SwitchStep::FreezeSource, SwitchStep::FinalSyncAndCompare) => Ok(SwitchState {
            step: SwitchStep::FinalSyncAndCompare,
            authority: WritableAuthority::Frozen,
            epoch: state.epoch,
            sealed: false,
            refs_matched,
            human_approved: state.human_approved || human_approved,
        }),
        (SwitchStep::FinalSyncAndCompare, SwitchStep::Switch) => {
            if !state.refs_matched && !refs_matched {
                return Err(SwitchError::RefsNotMatched);
            }
            if !state.human_approved && !human_approved {
                return Err(SwitchError::ApprovalRequired);
            }
            Ok(SwitchState {
                step: SwitchStep::Switch,
                authority: WritableAuthority::Supremal,
                epoch: state.epoch + 1,
                sealed: false,
                refs_matched: true,
                human_approved: true,
            })
        }
        (SwitchStep::Switch, SwitchStep::MirrorBack) => Ok(SwitchState {
            step: SwitchStep::MirrorBack,
            authority: WritableAuthority::Supremal,
            epoch: state.epoch,
            sealed: false,
            refs_matched: true,
            human_approved: true,
        }),
        (SwitchStep::MirrorBack, SwitchStep::Seal) => {
            if !human_approved {
                return Err(SwitchError::ApprovalRequired);
            }
            Ok(SwitchState {
                step: SwitchStep::Seal,
                authority: WritableAuthority::Supremal,
                epoch: state.epoch + 1,
                sealed: true,
                refs_matched: true,
                human_approved: true,
            })
        }
        (current, requested) => Err(SwitchError::InvalidStep { current, requested }),
    }
}

/// Roll back an unsealed switch to remote authority, incrementing the fencing epoch.
///
/// Callers must carry back any new Supremal writes before completing rollback when
/// `state.authority == WritableAuthority::Supremal`.
pub fn rollback_switch(
    state: SwitchState,
    writes_carried_back: bool,
    human_approved: bool,
) -> Result<SwitchState, SwitchError> {
    if state.sealed {
        return Err(SwitchError::AlreadySealed);
    }
    if !human_approved {
        return Err(SwitchError::ApprovalRequired);
    }
    if state.authority == WritableAuthority::Supremal && !writes_carried_back {
        return Err(SwitchError::RefsNotMatched);
    }
    match state.step {
        SwitchStep::Mirror
        | SwitchStep::FreezeSource
        | SwitchStep::FinalSyncAndCompare
        | SwitchStep::Switch
        | SwitchStep::MirrorBack => Ok(SwitchState {
            step: SwitchStep::Mirror,
            authority: WritableAuthority::Remote,
            epoch: state.epoch + 1,
            sealed: false,
            refs_matched: false,
            human_approved: false,
        }),
        SwitchStep::Seal => Err(SwitchError::RollbackNotAllowed { step: state.step }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_switch_advances_epoch_and_keeps_one_writer() {
        let s0 = SwitchState::new(1);
        assert_eq!(s0.authority, WritableAuthority::Remote);
        assert_eq!(s0.allow_write(WritableAuthority::Remote, 1), Ok(()));
        assert!(s0.allow_write(WritableAuthority::Supremal, 1).is_err());

        let s1 = advance_switch(s0, SwitchStep::FreezeSource, false, false).unwrap();
        assert_eq!(s1.authority, WritableAuthority::Frozen);
        assert_eq!(s1.epoch, 2);
        assert_eq!(
            s1.allow_write(WritableAuthority::Remote, 1),
            Err(SwitchError::StaleEpoch {
                presented: 1,
                current: 2
            })
        );
        assert_eq!(
            s1.allow_write(WritableAuthority::Remote, 2),
            Err(SwitchError::RepositoryFrozen)
        );

        let s2 = advance_switch(s1, SwitchStep::FinalSyncAndCompare, true, false).unwrap();
        assert_eq!(
            advance_switch(s2, SwitchStep::Switch, true, false),
            Err(SwitchError::ApprovalRequired)
        );

        let s3 = advance_switch(s2, SwitchStep::Switch, true, true).unwrap();
        assert_eq!(s3.authority, WritableAuthority::Supremal);
        assert_eq!(s3.epoch, 3);
        assert_eq!(s3.allow_write(WritableAuthority::Supremal, 3), Ok(()));
        assert!(s3.allow_write(WritableAuthority::Remote, 3).is_err());

        let s4 = advance_switch(s3, SwitchStep::MirrorBack, true, false).unwrap();
        assert_eq!(
            advance_switch(s4, SwitchStep::Seal, true, false),
            Err(SwitchError::ApprovalRequired)
        );

        let s5 = advance_switch(s4, SwitchStep::Seal, true, true).unwrap();
        assert!(s5.sealed);
        assert_eq!(s5.epoch, 4);
        assert_eq!(
            rollback_switch(s5, true, true),
            Err(SwitchError::AlreadySealed)
        );
    }

    #[test]
    fn switch_requires_matched_refs_and_rollback_carries_writes_back() {
        let s0 = SwitchState::new(10);
        let s1 = advance_switch(s0, SwitchStep::FreezeSource, false, false).unwrap();
        let s2 = advance_switch(s1, SwitchStep::FinalSyncAndCompare, false, true).unwrap();
        assert_eq!(
            advance_switch(s2, SwitchStep::Switch, false, true),
            Err(SwitchError::RefsNotMatched)
        );

        let s3 = advance_switch(s2, SwitchStep::Switch, true, true).unwrap();
        assert_eq!(
            rollback_switch(s3, false, true),
            Err(SwitchError::RefsNotMatched)
        );
        let rolled = rollback_switch(s3, true, true).unwrap();
        assert_eq!(rolled.authority, WritableAuthority::Remote);
        assert_eq!(rolled.step, SwitchStep::Mirror);
        assert!(rolled.epoch > s3.epoch);
    }

    #[test]
    fn every_switch_error_formats_refusal_metadata() {
        use alloc::string::ToString;

        for err in [
            SwitchError::AlreadySealed,
            SwitchError::RefsNotMatched,
            SwitchError::ApprovalRequired,
            SwitchError::InvalidStep {
                current: SwitchStep::Mirror,
                requested: SwitchStep::Seal,
            },
            SwitchError::RollbackNotAllowed {
                step: SwitchStep::Seal,
            },
            SwitchError::StaleEpoch {
                presented: 1,
                current: 3,
            },
            SwitchError::RepositoryFrozen,
            SwitchError::WrongAuthority {
                requested: WritableAuthority::Remote,
                current: WritableAuthority::Supremal,
            },
        ] {
            let ctx = err.refusal();
            assert_eq!(ctx.source, "authority_switch");
            assert!(!ctx.code.is_empty());
            assert!(!ctx.cause.is_empty());
            assert!(!ctx.next_step.is_empty());
            let formatted = err.to_string();
            assert!(formatted.contains("source=authority_switch"));
            assert!(formatted.contains("next step:"));
        }
    }
}
