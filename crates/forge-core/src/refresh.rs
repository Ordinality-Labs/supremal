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

    pub fn parse(reason: &str) -> Option<Self> {
        match reason {
            "incident_open" => Some(Self::IncidentOpen),
            "not_near_landing" => Some(Self::NotNearLanding),
            "clean_text_merge" => Some(Self::CleanTextMerge),
            "conflict_not_established" => Some(Self::ConflictNotEstablished),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshMade {
    Rehearsed,
    Pushed,
}

impl RefreshMade {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rehearsed => "rehearsed",
            Self::Pushed => "pushed",
        }
    }

    pub fn parse(status: &str) -> Option<Self> {
        match status {
            "rehearsed" => Some(Self::Rehearsed),
            "pushed" => Some(Self::Pushed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshOutcome {
    Avoided(RefreshAvoided),
    Made(RefreshMade),
    AgentPacket,
    Blocked,
}

impl RefreshOutcome {
    pub const fn status(self) -> &'static str {
        match self {
            Self::Avoided(_) => "avoided",
            Self::Made(made) => made.as_str(),
            Self::AgentPacket => "agent_packet",
            Self::Blocked => "blocked",
        }
    }

    pub const fn reason(self) -> &'static str {
        match self {
            Self::Avoided(reason) => reason.reason(),
            Self::Made(_) => "derived_conflict",
            Self::AgentPacket => "source_conflict",
            Self::Blocked => "rehearsal_did_not_pass",
        }
    }

    pub fn parse(status: &str, reason: Option<&str>) -> Option<Self> {
        match status {
            "avoided" => reason.and_then(RefreshAvoided::parse).map(Self::Avoided),
            "rehearsed" => Some(Self::Made(RefreshMade::Rehearsed)),
            "pushed" => Some(Self::Made(RefreshMade::Pushed)),
            "agent_packet" => Some(Self::AgentPacket),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RefreshCounts {
    pub avoided_incident_open: u64,
    pub avoided_not_near_landing: u64,
    pub avoided_clean_text_merge: u64,
    pub avoided_conflict_not_established: u64,
    pub made_rehearsed: u64,
    pub made_pushed: u64,
    pub agent_packet: u64,
    pub blocked: u64,
}

impl RefreshCounts {
    pub const fn new() -> Self {
        Self {
            avoided_incident_open: 0,
            avoided_not_near_landing: 0,
            avoided_clean_text_merge: 0,
            avoided_conflict_not_established: 0,
            made_rehearsed: 0,
            made_pushed: 0,
            agent_packet: 0,
            blocked: 0,
        }
    }

    pub fn record(&mut self, outcome: RefreshOutcome) {
        match outcome {
            RefreshOutcome::Avoided(RefreshAvoided::IncidentOpen) => {
                self.avoided_incident_open = self.avoided_incident_open.saturating_add(1);
            }
            RefreshOutcome::Avoided(RefreshAvoided::NotNearLanding) => {
                self.avoided_not_near_landing = self.avoided_not_near_landing.saturating_add(1);
            }
            RefreshOutcome::Avoided(RefreshAvoided::CleanTextMerge) => {
                self.avoided_clean_text_merge = self.avoided_clean_text_merge.saturating_add(1);
            }
            RefreshOutcome::Avoided(RefreshAvoided::ConflictNotEstablished) => {
                self.avoided_conflict_not_established =
                    self.avoided_conflict_not_established.saturating_add(1);
            }
            RefreshOutcome::Made(RefreshMade::Rehearsed) => {
                self.made_rehearsed = self.made_rehearsed.saturating_add(1);
            }
            RefreshOutcome::Made(RefreshMade::Pushed) => {
                self.made_pushed = self.made_pushed.saturating_add(1);
            }
            RefreshOutcome::AgentPacket => {
                self.agent_packet = self.agent_packet.saturating_add(1);
            }
            RefreshOutcome::Blocked => {
                self.blocked = self.blocked.saturating_add(1);
            }
        }
    }

    pub const fn avoided(&self) -> u64 {
        self.avoided_incident_open
            .saturating_add(self.avoided_not_near_landing)
            .saturating_add(self.avoided_clean_text_merge)
            .saturating_add(self.avoided_conflict_not_established)
    }

    pub const fn made(&self) -> u64 {
        self.made_rehearsed.saturating_add(self.made_pushed)
    }

    pub const fn total(&self) -> u64 {
        self.avoided()
            .saturating_add(self.made())
            .saturating_add(self.agent_packet)
            .saturating_add(self.blocked)
    }

    pub const fn merge(&self, other: &Self) -> Self {
        Self {
            avoided_incident_open: self
                .avoided_incident_open
                .saturating_add(other.avoided_incident_open),
            avoided_not_near_landing: self
                .avoided_not_near_landing
                .saturating_add(other.avoided_not_near_landing),
            avoided_clean_text_merge: self
                .avoided_clean_text_merge
                .saturating_add(other.avoided_clean_text_merge),
            avoided_conflict_not_established: self
                .avoided_conflict_not_established
                .saturating_add(other.avoided_conflict_not_established),
            made_rehearsed: self.made_rehearsed.saturating_add(other.made_rehearsed),
            made_pushed: self.made_pushed.saturating_add(other.made_pushed),
            agent_packet: self.agent_packet.saturating_add(other.agent_packet),
            blocked: self.blocked.saturating_add(other.blocked),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RefreshReport {
    pub counts: RefreshCounts,
    pub latest: Option<RefreshOutcome>,
}

impl RefreshReport {
    pub const fn new() -> Self {
        Self {
            counts: RefreshCounts::new(),
            latest: None,
        }
    }

    pub fn from_outcomes(outcomes: &[RefreshOutcome]) -> Self {
        let mut report = Self::new();
        for &outcome in outcomes {
            report.record(outcome);
        }
        report
    }

    pub fn record(&mut self, outcome: RefreshOutcome) {
        self.counts.record(outcome);
        self.latest = Some(outcome);
    }

    pub const fn avoided(&self) -> u64 {
        self.counts.avoided()
    }

    pub const fn made(&self) -> u64 {
        self.counts.made()
    }

    pub const fn total(&self) -> u64 {
        self.counts.total()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eligibility_enforces_incident_proximity_and_conflict_gates() {
        let incident = RefreshContext {
            near_landing: true,
            incident_open: true,
        };
        assert_eq!(
            refresh_eligibility(incident, Some(true)),
            Err(RefreshAvoided::IncidentOpen)
        );

        let waiting = RefreshContext {
            near_landing: false,
            incident_open: false,
        };
        assert_eq!(
            refresh_eligibility(waiting, Some(true)),
            Err(RefreshAvoided::NotNearLanding)
        );

        let near = RefreshContext {
            near_landing: true,
            incident_open: false,
        };
        assert_eq!(
            refresh_eligibility(near, Some(false)),
            Err(RefreshAvoided::CleanTextMerge)
        );
        assert_eq!(
            refresh_eligibility(near, None),
            Err(RefreshAvoided::ConflictNotEstablished)
        );
        assert_eq!(refresh_eligibility(near, Some(true)), Ok(()));
    }

    #[test]
    fn counts_and_report_tally_every_avoided_made_agent_and_blocked_outcome() {
        let outcomes = [
            RefreshOutcome::Avoided(RefreshAvoided::IncidentOpen),
            RefreshOutcome::Avoided(RefreshAvoided::NotNearLanding),
            RefreshOutcome::Avoided(RefreshAvoided::CleanTextMerge),
            RefreshOutcome::Avoided(RefreshAvoided::ConflictNotEstablished),
            RefreshOutcome::Avoided(RefreshAvoided::CleanTextMerge),
            RefreshOutcome::Made(RefreshMade::Rehearsed),
            RefreshOutcome::Made(RefreshMade::Pushed),
            RefreshOutcome::Made(RefreshMade::Pushed),
            RefreshOutcome::AgentPacket,
            RefreshOutcome::Blocked,
        ];

        let report = RefreshReport::from_outcomes(&outcomes);
        assert_eq!(report.counts.avoided_incident_open, 1);
        assert_eq!(report.counts.avoided_not_near_landing, 1);
        assert_eq!(report.counts.avoided_clean_text_merge, 2);
        assert_eq!(report.counts.avoided_conflict_not_established, 1);
        assert_eq!(report.counts.made_rehearsed, 1);
        assert_eq!(report.counts.made_pushed, 2);
        assert_eq!(report.counts.agent_packet, 1);
        assert_eq!(report.counts.blocked, 1);
        assert_eq!(report.avoided(), 5);
        assert_eq!(report.made(), 3);
        assert_eq!(report.total(), 10);
        assert_eq!(report.latest, Some(RefreshOutcome::Blocked));
    }

    #[test]
    fn outcome_status_reason_and_parse_round_trip_every_variant() {
        let variants = [
            RefreshOutcome::Avoided(RefreshAvoided::IncidentOpen),
            RefreshOutcome::Avoided(RefreshAvoided::NotNearLanding),
            RefreshOutcome::Avoided(RefreshAvoided::CleanTextMerge),
            RefreshOutcome::Avoided(RefreshAvoided::ConflictNotEstablished),
            RefreshOutcome::Made(RefreshMade::Rehearsed),
            RefreshOutcome::Made(RefreshMade::Pushed),
            RefreshOutcome::AgentPacket,
            RefreshOutcome::Blocked,
        ];
        for outcome in variants {
            assert_eq!(
                RefreshOutcome::parse(outcome.status(), Some(outcome.reason())),
                Some(outcome)
            );
        }
        assert_eq!(RefreshOutcome::parse("avoided", None), None);
        assert_eq!(RefreshOutcome::parse("avoided", Some("unknown")), None);
        assert_eq!(RefreshOutcome::parse("unknown", None), None);
        assert_eq!(
            RefreshMade::parse("rehearsed"),
            Some(RefreshMade::Rehearsed)
        );
        assert_eq!(RefreshMade::parse("pushed"), Some(RefreshMade::Pushed));
        assert_eq!(RefreshMade::parse("other"), None);
    }

    #[test]
    fn counts_merge_combines_independent_tallies_without_overflow() {
        let mut a = RefreshCounts::new();
        a.record(RefreshOutcome::Avoided(RefreshAvoided::IncidentOpen));
        a.record(RefreshOutcome::Made(RefreshMade::Rehearsed));

        let mut b = RefreshCounts::new();
        b.record(RefreshOutcome::Avoided(RefreshAvoided::NotNearLanding));
        b.record(RefreshOutcome::Made(RefreshMade::Pushed));
        b.record(RefreshOutcome::AgentPacket);
        b.record(RefreshOutcome::Blocked);

        let merged = a.merge(&b);
        assert_eq!(merged.avoided(), 2);
        assert_eq!(merged.made(), 2);
        assert_eq!(merged.agent_packet, 1);
        assert_eq!(merged.blocked, 1);
        assert_eq!(merged.total(), 6);

        let saturated = RefreshCounts {
            avoided_clean_text_merge: u64::MAX,
            ..RefreshCounts::new()
        };
        let mut sat = saturated;
        sat.record(RefreshOutcome::Avoided(RefreshAvoided::CleanTextMerge));
        assert_eq!(sat.avoided_clean_text_merge, u64::MAX);
    }
}
