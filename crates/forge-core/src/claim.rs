use crate::action::ActorRole;
use crate::budget::{Limits, Usage};
use alloc::string::String;

pub const DEFAULT_MAX_CONCURRENT_REPAIRS: u32 = 3;
pub const DEFAULT_MAX_ATTEMPTS_PER_INCIDENT: u32 = 2;

pub fn normalize_repository(repository: &str) -> String {
    repository.trim().to_ascii_lowercase()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Incident,
    Change,
}

impl Scope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Incident => "incident",
            Self::Change => "change",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "incident" => Some(Self::Incident),
            "change" => Some(Self::Change),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Work {
    pub scope: Scope,
    pub repository: String,
    pub target: String,
}

impl Work {
    pub fn normalized_repository(&self) -> String {
        normalize_repository(&self.repository)
    }

    pub fn normalized_target(&self) -> String {
        self.target.trim().to_ascii_lowercase()
    }

    pub fn valid(&self) -> bool {
        !self.repository.trim().is_empty() && !self.target.trim().is_empty()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Actor<'a> {
    pub name: &'a str,
    pub role: ActorRole,
}

impl Actor<'_> {
    pub fn require_human(self) -> Result<(), Refusal> {
        if self.role != ActorRole::Human {
            return Err(Refusal::HumanRequired);
        }
        self.validate()
    }

    pub fn validate(self) -> Result<(), Refusal> {
        if self.role == ActorRole::RepositoryText || self.name.trim().is_empty() {
            return Err(Refusal::InvalidInput);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegation {
    pub id: String,
    pub agent: String,
    pub work: Work,
    pub expires_at_ms: i64,
    pub max_attempts: u32,
    pub limits: Limits,
}

impl Delegation {
    pub fn validate_issue(&self, issuer: Actor<'_>, now_ms: i64) -> Result<(), Refusal> {
        issuer.require_human()?;
        if self.id.trim().is_empty()
            || self.agent.trim().is_empty()
            || !self.work.valid()
            || self.expires_at_ms <= now_ms
            || self.max_attempts == 0
            || self.limits.money == Some(0)
            || self.limits.minutes == Some(0)
        {
            return Err(Refusal::InvalidInput);
        }
        Ok(())
    }

    pub fn is_budget_exceeded(&self, used: Usage) -> bool {
        self.limits
            .money
            .is_some_and(|limit| used.money >= u128::from(limit))
            || self
                .limits
                .minutes
                .is_some_and(|limit| used.minutes >= u128::from(limit))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub id: i64,
    pub work: Work,
    pub owner: String,
    pub owner_role: ActorRole,
    pub delegation_id: Option<String>,
    pub expires_at_ms: i64,
    pub heartbeat_at_ms: i64,
}

impl Claim {
    pub fn require_owner(&self, actor: Actor<'_>) -> Result<(), Refusal> {
        actor.validate()?;
        if actor.name != self.owner || actor.role != self.owner_role {
            return Err(Refusal::NotOwner);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    InvalidInput,
    HumanRequired,
    DelegationRequired,
    DelegationMismatch,
    DelegationExpired,
    DelegationExhausted,
    DelegationBudgetExceeded,
    DelegationExists,
    Held,
    Inactive,
    NotOwner,
    ConcurrentRepairLimit,
    IncidentAttemptLimit,
}

impl Refusal {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::HumanRequired => "human_required",
            Self::DelegationRequired => "delegation_required",
            Self::DelegationMismatch => "delegation_mismatch",
            Self::DelegationExpired => "delegation_expired",
            Self::DelegationExhausted => "delegation_exhausted",
            Self::DelegationBudgetExceeded => "delegation_budget_exceeded",
            Self::DelegationExists => "delegation_exists",
            Self::Held => "claim_held",
            Self::Inactive => "claim_inactive",
            Self::NotOwner => "not_claim_owner",
            Self::ConcurrentRepairLimit => "concurrent_repair_limit",
            Self::IncidentAttemptLimit => "incident_attempt_limit",
        }
    }

    pub const fn decision_required(self) -> bool {
        matches!(self, Self::IncidentAttemptLimit)
    }
}

pub fn lease_expiry(now_ms: i64, ttl_ms: i64) -> Result<i64, Refusal> {
    now_ms
        .checked_add(ttl_ms)
        .filter(|expiry| *expiry > now_ms)
        .ok_or(Refusal::InvalidInput)
}

pub fn authorize_agent(
    actor: Actor<'_>,
    work: &Work,
    delegation: Option<(&Delegation, u32)>,
    now_ms: i64,
) -> Result<i64, Refusal> {
    actor.validate()?;
    let (delegation, used) = delegation.ok_or(Refusal::DelegationRequired)?;
    if actor.role != ActorRole::Agent
        || actor.name != delegation.agent
        || work.scope != delegation.work.scope
        || work.normalized_target() != delegation.work.normalized_target()
        || work.normalized_repository() != delegation.work.normalized_repository()
    {
        return Err(Refusal::DelegationMismatch);
    }
    if delegation.expires_at_ms <= now_ms {
        return Err(Refusal::DelegationExpired);
    }
    if used >= delegation.max_attempts {
        return Err(Refusal::DelegationExhausted);
    }
    Ok(delegation.expires_at_ms)
}

pub fn check_claim_limits(
    scope: Scope,
    held: bool,
    active_repairs: u32,
    incident_attempts: u32,
) -> Result<(), Refusal> {
    if held {
        return Err(Refusal::Held);
    }
    if scope == Scope::Incident {
        if incident_attempts >= DEFAULT_MAX_ATTEMPTS_PER_INCIDENT {
            return Err(Refusal::IncidentAttemptLimit);
        }
        if active_repairs >= DEFAULT_MAX_CONCURRENT_REPAIRS {
            return Err(Refusal::ConcurrentRepairLimit);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incident_limits_do_not_apply_to_advisory_changes() {
        assert_eq!(check_claim_limits(Scope::Change, false, 3, 2), Ok(()));
        assert_eq!(
            check_claim_limits(Scope::Incident, true, 0, 0),
            Err(Refusal::Held)
        );
        assert_eq!(
            check_claim_limits(Scope::Incident, false, 3, 0),
            Err(Refusal::ConcurrentRepairLimit)
        );
        let reason = check_claim_limits(Scope::Incident, false, 3, 2).unwrap_err();
        assert_eq!(reason, Refusal::IncidentAttemptLimit);
        assert!(reason.decision_required());
    }

    #[test]
    fn lease_must_have_positive_representable_lifetime() {
        assert_eq!(lease_expiry(10, 2), Ok(12));
        assert_eq!(lease_expiry(10, 0), Err(Refusal::InvalidInput));
        assert_eq!(lease_expiry(i64::MAX, 1), Err(Refusal::InvalidInput));
    }

    #[test]
    fn delegation_limits_reject_zero_and_detect_exhaustion() {
        let human = Actor {
            name: "oncall",
            role: ActorRole::Human,
        };
        let mut delegation = Delegation {
            id: "del-1".into(),
            agent: "bot".into(),
            work: Work {
                scope: Scope::Incident,
                repository: "Org/Repo".into(),
                target: "42".into(),
            },
            expires_at_ms: 100,
            max_attempts: 2,
            limits: Limits {
                money: Some(50),
                minutes: Some(10),
            },
        };
        assert_eq!(delegation.validate_issue(human, 0), Ok(()));
        assert!(!delegation.is_budget_exceeded(Usage {
            money: 49,
            minutes: 9
        }));
        assert!(delegation.is_budget_exceeded(Usage {
            money: 50,
            minutes: 0
        }));
        assert!(delegation.is_budget_exceeded(Usage {
            money: 0,
            minutes: 10
        }));

        delegation.limits.money = Some(0);
        assert_eq!(
            delegation.validate_issue(human, 0),
            Err(Refusal::InvalidInput)
        );
        delegation.limits = Limits {
            money: None,
            minutes: Some(0),
        };
        assert_eq!(
            delegation.validate_issue(human, 0),
            Err(Refusal::InvalidInput)
        );
        delegation.limits = Limits::default();
        assert_eq!(delegation.validate_issue(human, 0), Ok(()));
        assert!(!delegation.is_budget_exceeded(Usage {
            money: 999,
            minutes: 999
        }));
    }

    #[test]
    fn work_normalizes_target_by_trimming_and_ascii_lowercasing() {
        let work = Work {
            scope: Scope::Incident,
            repository: " Org/Repo ".into(),
            target: " INC-42/Café ".into(),
        };
        assert_eq!(work.normalized_target(), "inc-42/café");
    }

    #[test]
    fn authorize_agent_matches_target_case_and_whitespace_variants() {
        let actor = Actor {
            name: "bot",
            role: ActorRole::Agent,
        };
        let delegation = Delegation {
            id: "d1".into(),
            agent: "bot".into(),
            work: Work {
                scope: Scope::Incident,
                repository: " Org/Repo ".into(),
                target: " INC-42 ".into(),
            },
            expires_at_ms: 100,
            max_attempts: 2,
            limits: Limits::default(),
        };
        let variant = Work {
            scope: Scope::Incident,
            repository: "org/repo".into(),
            target: "inc-42".into(),
        };
        let different = Work {
            scope: Scope::Incident,
            repository: "org/repo".into(),
            target: "inc-43".into(),
        };
        assert_eq!(
            authorize_agent(actor, &variant, Some((&delegation, 0)), 10),
            Ok(100)
        );
        assert_eq!(
            authorize_agent(actor, &different, Some((&delegation, 0)), 10),
            Err(Refusal::DelegationMismatch)
        );
    }
}
