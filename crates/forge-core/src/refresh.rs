//! Eligibility and accounting for conflict-driven branch refreshes.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshContext {
    pub near_landing: bool,
    pub incident_open: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshAvoided {
    IncidentOpen,
    NotNearLanding,
    CleanTextMerge,
    ConflictNotEstablished,
}

impl RefreshAvoided {
    pub const fn reason(self) -> &'static str {
        match self {
            Self::IncidentOpen => "incident_open",
            Self::NotNearLanding => "not_near_landing",
            Self::CleanTextMerge => "clean_text_merge",
            Self::ConflictNotEstablished => "conflict_not_established",
        }
    }
}

pub const fn refresh_eligibility(
    context: RefreshContext,
    conflict: Option<bool>,
) -> Result<(), RefreshAvoided> {
    if context.incident_open {
        Err(RefreshAvoided::IncidentOpen)
    } else if !context.near_landing {
        Err(RefreshAvoided::NotNearLanding)
    } else {
        match conflict {
            Some(true) => Ok(()),
            Some(false) => Err(RefreshAvoided::CleanTextMerge),
            None => Err(RefreshAvoided::ConflictNotEstablished),
        }
    }
}
