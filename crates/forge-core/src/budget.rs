//! Spending limits and job admission policy. Money is in USD microdollars.

use alloc::vec::Vec;

pub const DAY_MS: i64 = 86_400_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Period {
    #[default]
    AllTime,
    Daily,
    Day(i64),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scope<'a> {
    pub period: Period,
    pub repository: Option<&'a str>,
    pub provider: Option<&'a str>,
    pub agent: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobScope<'a> {
    pub day: i64,
    pub repository: &'a str,
    pub provider: &'a str,
    pub agent: &'a str,
}

impl Scope<'_> {
    pub fn matches(self, job: JobScope<'_>) -> bool {
        !matches!(self.period, Period::Day(day) if day != job.day)
            && self.repository.is_none_or(|value| value == job.repository)
            && self.provider.is_none_or(|value| value == job.provider)
            && self.agent.is_none_or(|value| value == job.agent)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    pub money: Option<u64>,
    pub minutes: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cost {
    pub money: u64,
    pub minutes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub money: u128,
    pub minutes: u128,
}

impl Usage {
    pub fn add(&mut self, cost: Cost) {
        self.money += u128::from(cost.money);
        self.minutes += u128::from(cost.minutes);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Credit {
    pub balance: u64,
    pub expires_at_ms: i64,
}

impl Credit {
    pub fn available(self, now_ms: i64, held: u128) -> u64 {
        if now_ms >= self.expires_at_ms {
            return 0;
        }
        u128::from(self.balance).saturating_sub(held) as u64
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Estimate {
    pub list_money: Option<u64>,
    pub minutes: Option<u64>,
    pub net_money: Option<u64>,
}

impl Estimate {
    pub fn new(
        list_money: Option<u64>,
        minutes: Option<u64>,
        credit_available: Option<u64>,
    ) -> Self {
        Self {
            list_money,
            minutes,
            net_money: list_money
                .zip(credit_available)
                .map(|(money, credit)| money.saturating_sub(credit)),
        }
    }

    pub fn compare(self, actual: Cost, actual_net: u64) -> Comparison {
        let difference = |actual, estimate: Option<u64>| {
            estimate.map(|estimate| i128::from(actual) - i128::from(estimate))
        };
        Comparison {
            list_money: difference(actual.money, self.list_money),
            net_money: difference(actual_net, self.net_money),
            minutes: difference(actual.minutes, self.minutes),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Comparison {
    pub list_money: Option<i128>,
    pub net_money: Option<i128>,
    pub minutes: Option<i128>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelegationCheck {
    pub expires_at_ms: i64,
    pub now_ms: i64,
    pub limits: Limits,
    pub used: Usage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    UnknownPrice,
    UnknownMinutes,
    UnknownQuota,
    UnknownCredit,
    InsufficientQuota { excess: u128 },
    MissingMoneyLimit,
    MissingMinuteLimit,
    OverMoney { budget: i64, excess: u128 },
    OverMinutes { budget: i64, excess: u128 },
    DelegationExpired,
    DelegationOverMoney { excess: u128 },
    DelegationOverMinutes { excess: u128 },
}

impl Reason {
    pub const fn is_delegation_refusal(self) -> bool {
        matches!(
            self,
            Self::DelegationExpired
                | Self::DelegationOverMoney { .. }
                | Self::DelegationOverMinutes { .. }
        )
    }
}

pub fn approval_reasons(
    estimate: Estimate,
    quota: Option<u64>,
    held_minutes: u128,
    credit_known: bool,
    budgets: impl IntoIterator<Item = (i64, Limits, Usage)>,
    delegation: Option<DelegationCheck>,
) -> Vec<Reason> {
    let mut reasons = Vec::new();
    if estimate.list_money.is_none() {
        reasons.push(Reason::UnknownPrice);
    }
    if estimate.minutes.is_none() {
        reasons.push(Reason::UnknownMinutes);
    }
    if !credit_known {
        reasons.push(Reason::UnknownCredit);
    }
    match quota {
        None => reasons.push(Reason::UnknownQuota),
        Some(quota) => {
            if let Some(minutes) = estimate.minutes {
                let excess = (held_minutes + u128::from(minutes)).saturating_sub(u128::from(quota));
                if excess > 0 {
                    reasons.push(Reason::InsufficientQuota { excess });
                }
            }
        }
    }

    let mut money_limited = false;
    let mut minutes_limited = false;
    for (budget, limits, used) in budgets {
        money_limited |= limits.money.is_some();
        minutes_limited |= limits.minutes.is_some();
        if let Some((cost, limit)) = estimate.list_money.zip(limits.money) {
            let excess = (used.money + u128::from(cost)).saturating_sub(u128::from(limit));
            if excess > 0 {
                reasons.push(Reason::OverMoney { budget, excess });
            }
        }
        if let Some((cost, limit)) = estimate.minutes.zip(limits.minutes) {
            let excess = (used.minutes + u128::from(cost)).saturating_sub(u128::from(limit));
            if excess > 0 {
                reasons.push(Reason::OverMinutes { budget, excess });
            }
        }
    }
    if let Some(delegation) = delegation {
        money_limited |= delegation.limits.money.is_some();
        minutes_limited |= delegation.limits.minutes.is_some();
        if delegation.expires_at_ms <= delegation.now_ms {
            reasons.push(Reason::DelegationExpired);
        }
        if let Some(limit) = delegation.limits.money {
            let projected = delegation.used.money + u128::from(estimate.list_money.unwrap_or(0));
            let excess = projected.saturating_sub(u128::from(limit));
            if excess > 0 {
                reasons.push(Reason::DelegationOverMoney { excess });
            }
        }
        if let Some(limit) = delegation.limits.minutes {
            let projected = delegation.used.minutes + u128::from(estimate.minutes.unwrap_or(0));
            let excess = projected.saturating_sub(u128::from(limit));
            if excess > 0 {
                reasons.push(Reason::DelegationOverMinutes { excess });
            }
        }
    }
    if !money_limited && estimate.list_money.is_some_and(|money| money > 0) {
        reasons.push(Reason::MissingMoneyLimit);
    }
    if !minutes_limited && estimate.minutes.is_some_and(|minutes| minutes > 0) {
        reasons.push(Reason::MissingMinuteLimit);
    }
    reasons
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_scope_combinations_match_only_the_selected_dimensions() {
        let job = JobScope {
            day: 2,
            repository: "org/project",
            provider: "ci",
            agent: "bot",
        };
        for period in [Period::AllTime, Period::Daily, Period::Day(2)] {
            for mask in 0..8 {
                let scope = Scope {
                    period,
                    repository: (mask & 1 != 0).then_some(job.repository),
                    provider: (mask & 2 != 0).then_some(job.provider),
                    agent: (mask & 4 != 0).then_some(job.agent),
                };
                assert!(scope.matches(job));
                assert_eq!(
                    scope.matches(JobScope { day: 1, ..job }),
                    period != Period::Day(2)
                );
                assert_eq!(
                    scope.matches(JobScope {
                        repository: "other",
                        ..job
                    }),
                    mask & 1 == 0
                );
                assert_eq!(
                    scope.matches(JobScope {
                        provider: "other",
                        ..job
                    }),
                    mask & 2 == 0
                );
                assert_eq!(
                    scope.matches(JobScope {
                        agent: "other",
                        ..job
                    }),
                    mask & 4 == 0
                );
            }
        }
    }

    #[test]
    fn credits_expire_at_the_boundary_and_estimates_keep_list_and_net_prices() {
        let credit = Credit {
            balance: 8,
            expires_at_ms: 10,
        };
        let estimate = Estimate::new(Some(10), Some(2), Some(credit.available(9, 3)));
        assert_eq!(estimate.list_money, Some(10));
        assert_eq!(estimate.net_money, Some(5));
        assert_eq!(credit.available(10, 0), 0);
        assert_eq!(credit.available(9, 9), 0);
        assert_eq!(
            estimate.compare(
                Cost {
                    money: 9,
                    minutes: 3
                },
                7
            ),
            Comparison {
                list_money: Some(-1),
                net_money: Some(2),
                minutes: Some(1)
            },
        );
        assert_eq!(
            Estimate::default().compare(Cost::default(), 0),
            Comparison {
                list_money: None,
                net_money: None,
                minutes: None
            },
        );
    }

    #[test]
    fn any_unknown_blocks_admission_but_known_zero_is_not_unknown() {
        let free = Estimate::new(Some(0), Some(0), Some(0));
        assert!(approval_reasons(free, Some(0), 0, true, [], None).is_empty());
        assert_eq!(
            approval_reasons(free, None, 0, true, [], None),
            [Reason::UnknownQuota]
        );
        assert_eq!(
            approval_reasons(free, Some(0), 0, false, [], None),
            [Reason::UnknownCredit]
        );
        assert_eq!(
            approval_reasons(
                Estimate {
                    list_money: None,
                    ..free
                },
                Some(0),
                0,
                true,
                [],
                None,
            ),
            [Reason::UnknownPrice],
        );
        assert_eq!(
            approval_reasons(
                Estimate {
                    minutes: None,
                    ..free
                },
                Some(0),
                0,
                true,
                [],
                None,
            ),
            [Reason::UnknownMinutes],
        );
    }

    #[test]
    fn checks_each_limit_including_usage_and_requires_coverage_for_spend() {
        let estimate = Estimate::new(Some(4), Some(2), Some(4));
        let used = Usage {
            money: 6,
            minutes: 1,
        };
        assert_eq!(
            approval_reasons(
                estimate,
                Some(5),
                4,
                true,
                [
                    (
                        1,
                        Limits {
                            money: Some(9),
                            minutes: None
                        },
                        used
                    ),
                    (
                        2,
                        Limits {
                            money: Some(10),
                            minutes: Some(2)
                        },
                        used
                    ),
                ],
                None,
            ),
            [
                Reason::InsufficientQuota { excess: 1 },
                Reason::OverMoney {
                    budget: 1,
                    excess: 1
                },
                Reason::OverMinutes {
                    budget: 2,
                    excess: 1
                }
            ],
        );
        assert_eq!(
            approval_reasons(estimate, Some(5), 0, true, [], None),
            [Reason::MissingMoneyLimit, Reason::MissingMinuteLimit],
        );
    }

    #[test]
    fn checks_delegation_expiry_and_money_and_minute_caps() {
        let estimate = Estimate::new(Some(10), Some(5), Some(10));
        let check = DelegationCheck {
            expires_at_ms: 100,
            now_ms: 99,
            limits: Limits {
                money: Some(20),
                minutes: Some(10),
            },
            used: Usage {
                money: 10,
                minutes: 5,
            },
        };
        assert!(approval_reasons(estimate, Some(10), 0, true, [], Some(check)).is_empty());

        let expired_and_over = DelegationCheck {
            now_ms: 100,
            used: Usage {
                money: 12,
                minutes: 7,
            },
            ..check
        };
        assert_eq!(
            approval_reasons(estimate, Some(10), 0, true, [], Some(expired_and_over)),
            [
                Reason::DelegationExpired,
                Reason::DelegationOverMoney { excess: 2 },
                Reason::DelegationOverMinutes { excess: 2 },
            ]
        );
    }
}
