//! Offline routing replay. All times are seconds; money is in USD microdollars.

use alloc::collections::{BTreeMap, BinaryHeap};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::num::NonZeroU32;

use crate::budget::{Cost, Credit, Estimate, Limits, Period, Reason, Usage, approval_reasons};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustClass {
    Untrusted,
    Trusted,
    Protected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Offline,
    Limited,
    Internet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub id: String,
    pub platform: String,
    pub arch: String,
    pub tools: Vec<String>,
    pub trust_class: TrustClass,
    pub network: Network,
    pub secrets_allowed: bool,
    pub region: String,
    pub licence: String,
    pub capacity: usize,
    pub startup_secs: u64,
    pub artifact_transfer_secs: u64,
    pub speed_factor_bps: NonZeroU32,
    pub reliability_bps: u16,
    pub price_per_min_micro_usd: Option<u64>,
    pub artifact_transfer_micro_usd: u64,
    pub provider: Option<String>,
    pub account: Option<String>,
}

/// An in-memory credit pool scoped to a provider and account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreditPool {
    pub provider: String,
    pub account: String,
    pub credit: Credit,
}

/// An in-memory spending cap scoped by period and optional provider/account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetCap {
    pub id: i64,
    pub period: Period,
    pub provider: Option<String>,
    pub account: Option<String>,
    pub limits: Limits,
}

/// Pure in-memory credit and budget policy for routing simulations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimulationPolicy {
    pub credits: Vec<CreditPool>,
    pub budgets: Vec<BudgetCap>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRequirements {
    pub platform: String,
    pub arch: String,
    pub required_tools: Vec<String>,
    pub trust_class: TrustClass,
    pub network: Network,
    pub needs_secrets: bool,
    pub region: Option<String>,
    pub licence: Option<String>,
}

#[derive(Debug)]
pub struct RecordedJob {
    pub id: String,
    pub check_name: String,
    pub submitted_at_secs: u64,
    pub actual_wait_secs: u64,
    /// Time on the recorded runner, including startup and artifact transfer.
    pub actual_run_secs: u64,
    pub actual_destination_id: String,
    /// Jobs whose latest finish determines a shared landing-readiness time.
    pub landing_group_id: Option<String>,
    /// Recorded finish of an unchanged prerequisite, if any, for this group.
    pub landing_blocked_until_secs: Option<u64>,
    pub on_critical_path: bool,
    /// None means unbounded slack; for noncritical jobs, no landing impact.
    pub landing_slack_secs: Option<u64>,
    pub requirements: JobRequirements,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HardLimitViolation {
    Platform,
    Architecture,
    MissingTool(String),
    Trust,
    Network,
    Secrets,
    Region,
    Licence,
    NoCapacity,
}

impl HardLimitViolation {
    pub fn explanation(&self) -> String {
        let reason = match self {
            Self::Platform => "platform mismatch",
            Self::Architecture => "architecture mismatch",
            Self::MissingTool(tool) => return format!("missing required tool: {tool}"),
            Self::Trust => "trust class mismatch",
            Self::Network => "network policy mismatch",
            Self::Secrets => "secrets unavailable",
            Self::Region => "region mismatch",
            Self::Licence => "licence mismatch",
            Self::NoCapacity => "no capacity",
        };
        reason.into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedDestination {
    pub destination_id: String,
    pub reasons: Vec<HardLimitViolation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalBlockedDestination {
    pub destination_id: String,
    pub reasons: Vec<Reason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub destination_id: String,
    pub predicted_wait_secs: u64,
    pub predicted_startup_secs: u64,
    pub predicted_run_secs: u64,
    pub predicted_artifact_secs: u64,
    pub predicted_total_secs: u64,
    pub predicted_landing_delta_secs: i64,
    pub reliability_bps: u16,
    pub predicted_cost_micro_usd: u64,
    pub predicted_net_cost_micro_usd: u64,
    pub credit_applied_micro_usd: u64,
}

impl Candidate {
    fn occupied_secs(&self) -> u64 {
        self.predicted_run_secs
            .saturating_add(self.predicted_startup_secs)
            .saturating_add(self.predicted_artifact_secs)
    }
}

#[derive(Debug)]
pub struct RoutingDecision {
    pub job_id: String,
    pub check_name: String,
    pub actual_destination_id: String,
    pub chosen_destination_id: Option<String>,
    pub ranked_candidates: Vec<Candidate>,
    pub approval_required: Vec<ApprovalBlockedDestination>,
    pub rejected_destinations: Vec<RejectedDestination>,
    pub explanation: String,
}

#[derive(Debug, Default)]
pub struct ScenarioTotals {
    pub jobs: usize,
    pub wait_secs: u64,
    /// Includes startup and artifact transfer.
    pub run_secs: u64,
    pub cost_micro_usd: u64,
    pub net_cost_micro_usd: u64,
    pub credits_used_micro_usd: u64,
    pub unpriced_jobs: usize,
    pub approval_required_jobs: usize,
    pub approval_reasons: Vec<Reason>,
    pub landing_delta_secs: i64,
}

impl ScenarioTotals {
    fn record(
        &mut self,
        wait: u64,
        run: u64,
        cost: Option<u64>,
        net_cost: Option<u64>,
        credit_applied: u64,
        landing_delta: i64,
    ) {
        self.jobs += 1;
        self.wait_secs = self.wait_secs.saturating_add(wait);
        self.run_secs = self.run_secs.saturating_add(run);
        if let Some(cost) = cost {
            self.cost_micro_usd = self.cost_micro_usd.saturating_add(cost);
            let net = net_cost.unwrap_or(cost);
            self.net_cost_micro_usd = self.net_cost_micro_usd.saturating_add(net);
            self.credits_used_micro_usd =
                self.credits_used_micro_usd.saturating_add(credit_applied);
        } else {
            self.unpriced_jobs += 1;
        }
        self.landing_delta_secs = self.landing_delta_secs.saturating_add(landing_delta);
    }

    fn record_candidate(&mut self, job: &RecordedJob, candidate: &Candidate) {
        self.record(
            candidate.predicted_wait_secs,
            candidate.occupied_secs(),
            Some(candidate.predicted_cost_micro_usd),
            Some(candidate.predicted_net_cost_micro_usd),
            candidate.credit_applied_micro_usd,
            if job.landing_group_id.is_none() {
                candidate.predicted_landing_delta_secs
            } else {
                0
            },
        );
    }

    fn record_approval_blocked(&mut self, blocked: &[ApprovalBlockedDestination]) {
        self.approval_required_jobs += 1;
        let mut saw_unknown_price = false;
        for dest in blocked {
            for &reason in &dest.reasons {
                if reason == Reason::UnknownPrice {
                    saw_unknown_price = true;
                }
                merge_approval_reason(&mut self.approval_reasons, reason);
            }
        }
        if saw_unknown_price {
            self.unpriced_jobs += 1;
        }
    }
}

fn merge_approval_reason(reasons: &mut Vec<Reason>, reason: Reason) {
    match reason {
        Reason::OverMoney { budget, excess } => {
            if let Some(Reason::OverMoney { excess: cur, .. }) = reasons
                .iter_mut()
                .find(|r| matches!(r, Reason::OverMoney { budget: b, .. } if *b == budget))
            {
                *cur = (*cur).max(excess);
                return;
            }
        }
        Reason::OverMinutes { budget, excess } => {
            if let Some(Reason::OverMinutes { excess: cur, .. }) = reasons
                .iter_mut()
                .find(|r| matches!(r, Reason::OverMinutes { budget: b, .. } if *b == budget))
            {
                *cur = (*cur).max(excess);
                return;
            }
        }
        Reason::InsufficientQuota { excess } => {
            if let Some(Reason::InsufficientQuota { excess: cur }) = reasons
                .iter_mut()
                .find(|r| matches!(r, Reason::InsufficientQuota { .. }))
            {
                *cur = (*cur).max(excess);
                return;
            }
        }
        other => {
            if reasons.contains(&other) {
                return;
            }
        }
    }
    reasons.push(reason);
}

#[derive(Default)]
struct LandingFinishes {
    actual: u64,
    current: u64,
    routed: u64,
    incomplete: bool,
}

impl LandingFinishes {
    fn record(
        &mut self,
        job: &RecordedJob,
        actual: u64,
        current: Option<u64>,
        routed: Option<u64>,
    ) {
        let (Some(current), Some(routed)) = (current, routed) else {
            self.incomplete = true;
            return;
        };
        let floor = job.landing_blocked_until_secs.unwrap_or(0);
        let finish = |total| job.submitted_at_secs.saturating_add(total).max(floor);
        self.actual = self.actual.max(finish(actual));
        self.current = self.current.max(finish(current));
        self.routed = self.routed.max(finish(routed));
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RoutingRecommendation {
    Continue { rationale: &'static str },
    Stop { rationale: &'static str },
}

#[derive(Debug)]
pub struct SimulationReport {
    pub actual: ScenarioTotals,
    pub current_placement: ScenarioTotals,
    pub routed: ScenarioTotals,
    pub landing_time_saved_secs: i64,
    pub net_cost_saved_micro_usd: i64,
    pub decisions: Vec<RoutingDecision>,
    pub recommendation: RoutingRecommendation,
}

struct CreditLedger {
    pools: Vec<(String, String, Credit, u128)>,
}

impl CreditLedger {
    fn new(pools: &[CreditPool]) -> Self {
        let mut entries: Vec<_> = pools
            .iter()
            .map(|pool| {
                (
                    pool.provider.clone(),
                    pool.account.clone(),
                    pool.credit,
                    0u128,
                )
            })
            .collect();
        entries.sort_by_key(|(_, _, credit, _)| credit.expires_at_ms);
        Self { pools: entries }
    }

    fn available(&self, dest: &Destination, now_ms: i64) -> u64 {
        let (Some(provider), Some(account)) = (&dest.provider, &dest.account) else {
            return 0;
        };
        self.pools
            .iter()
            .filter(|(p, a, _, _)| p == provider && a == account)
            .fold(0u64, |acc, (_, _, credit, used)| {
                acc.saturating_add(credit.available(now_ms, *used))
            })
    }

    fn consume(&mut self, dest: &Destination, now_ms: i64, mut amount: u64) -> u64 {
        if amount == 0 {
            return 0;
        }
        let (Some(provider), Some(account)) = (&dest.provider, &dest.account) else {
            return 0;
        };
        let mut consumed = 0u64;
        for (p, a, credit, used) in &mut self.pools {
            if amount == 0 {
                break;
            }
            if p != provider || a != account {
                continue;
            }
            let avail = credit.available(now_ms, *used);
            let take = avail.min(amount);
            *used = used.saturating_add(u128::from(take));
            amount -= take;
            consumed = consumed.saturating_add(take);
        }
        consumed
    }
}

struct BudgetLedger {
    caps: Vec<BudgetCap>,
    usage: BTreeMap<(usize, Option<i64>), Usage>,
}

impl BudgetLedger {
    fn new(caps: &[BudgetCap]) -> Self {
        Self {
            caps: caps.to_vec(),
            usage: BTreeMap::new(),
        }
    }

    fn bucket(cap: &BudgetCap, dest: &Destination, day: i64) -> Option<Option<i64>> {
        if cap
            .provider
            .as_ref()
            .is_some_and(|p| dest.provider.as_ref() != Some(p))
        {
            return None;
        }
        if cap
            .account
            .as_ref()
            .is_some_and(|a| dest.account.as_ref() != Some(a))
        {
            return None;
        }
        match cap.period {
            Period::AllTime => Some(None),
            Period::Daily => Some(Some(day)),
            Period::Day(d) if d == day => Some(Some(d)),
            Period::Day(_) => None,
        }
    }

    fn check(&self, dest: &Destination, day: i64, estimate: Estimate) -> Vec<Reason> {
        let mut matching = Vec::new();
        let mut has_money_limit = false;
        let mut has_minutes_limit = false;
        for (idx, cap) in self.caps.iter().enumerate() {
            if let Some(bucket) = Self::bucket(cap, dest, day) {
                has_money_limit |= cap.limits.money.is_some();
                has_minutes_limit |= cap.limits.minutes.is_some();
                let used = self.usage.get(&(idx, bucket)).copied().unwrap_or_default();
                matching.push((cap.id, cap.limits, used));
            }
        }
        if !has_money_limit || !has_minutes_limit {
            matching.push((
                0,
                Limits {
                    money: (!has_money_limit).then_some(u64::MAX),
                    minutes: (!has_minutes_limit).then_some(u64::MAX),
                },
                Usage::default(),
            ));
        }
        approval_reasons(estimate, Some(u64::MAX), 0, true, matching)
    }

    fn record(&mut self, dest: &Destination, day: i64, cost: Cost) {
        for (idx, cap) in self.caps.iter().enumerate() {
            if let Some(bucket) = Self::bucket(cap, dest, day) {
                self.usage.entry((idx, bucket)).or_default().add(cost);
            }
        }
    }
}

#[derive(Default)]
struct Slots(BinaryHeap<Reverse<u64>>);

impl Slots {
    fn wait(&self, capacity: usize, submitted: u64) -> u64 {
        if self.0.len() < capacity {
            0
        } else {
            self.0
                .peek()
                .map_or(0, |slot| slot.0.saturating_sub(submitted))
        }
    }

    fn reserve(&mut self, capacity: usize, submitted: u64, duration: u64) {
        if self.0.len() == capacity || self.0.peek().is_some_and(|slot| slot.0 <= submitted) {
            self.0.pop();
        }
        self.0.push(Reverse(submitted.saturating_add(duration)));
    }
}

fn violations(requirements: &JobRequirements, dest: &Destination) -> Vec<HardLimitViolation> {
    use HardLimitViolation as Limit;

    let mut limits = Vec::new();
    if requirements.platform != dest.platform {
        limits.push(Limit::Platform);
    }
    if requirements.arch != dest.arch {
        limits.push(Limit::Architecture);
    }
    for tool in &requirements.required_tools {
        if !dest.tools.contains(tool) {
            limits.push(Limit::MissingTool(tool.clone()));
        }
    }
    if requirements.trust_class != dest.trust_class {
        limits.push(Limit::Trust);
    }
    if requirements.network != dest.network {
        limits.push(Limit::Network);
    }
    if requirements.needs_secrets
        && (!dest.secrets_allowed || requirements.trust_class == TrustClass::Untrusted)
    {
        limits.push(Limit::Secrets);
    }
    if requirements
        .region
        .as_ref()
        .is_some_and(|region| *region != dest.region)
    {
        limits.push(Limit::Region);
    }
    if requirements
        .licence
        .as_ref()
        .is_some_and(|licence| *licence != dest.licence)
    {
        limits.push(Limit::Licence);
    }
    if dest.capacity == 0 {
        limits.push(Limit::NoCapacity);
    }
    limits
}

fn landing_delta(job: &RecordedJob, actual: u64, predicted: u64) -> i64 {
    let slack = job.landing_slack_secs.unwrap_or(u64::MAX);
    let (delay, saving) = if job.on_critical_path {
        (
            predicted.saturating_sub(actual),
            actual.saturating_sub(predicted).min(slack),
        )
    } else {
        (predicted.saturating_sub(actual).saturating_sub(slack), 0)
    };
    signed_delta(delay, saving)
}

fn signed_delta(after: u64, before: u64) -> i64 {
    let delta = i64::try_from(after.abs_diff(before)).unwrap_or(i64::MAX);
    if after < before { -delta } else { delta }
}

fn billable_minutes(dest: &Destination, run: u64) -> u64 {
    run.saturating_add(dest.startup_secs).div_ceil(60)
}

fn list_cost(dest: &Destination, run: u64) -> Option<u64> {
    let price = dest.price_per_min_micro_usd?;
    Some(
        billable_minutes(dest, run)
            .saturating_mul(price)
            .saturating_add(dest.artifact_transfer_micro_usd),
    )
}

fn submitted_ms(submitted_at_secs: u64) -> i64 {
    i64::try_from(submitted_at_secs)
        .ok()
        .and_then(|secs| secs.checked_mul(1_000))
        .unwrap_or(i64::MAX)
}

fn submitted_day(submitted_at_secs: u64) -> i64 {
    i64::try_from(submitted_at_secs / 86_400).unwrap_or(i64::MAX)
}

fn predict_timing(
    job: &RecordedJob,
    dest: &Destination,
    slots: &Slots,
    actual: u64,
    run: u64,
) -> (u64, u64, i64) {
    let wait = slots.wait(dest.capacity, job.submitted_at_secs);
    let total = wait
        .saturating_add(run)
        .saturating_add(dest.startup_secs)
        .saturating_add(dest.artifact_transfer_secs);
    (wait, total, landing_delta(job, actual, total))
}

/// Replays today's placements and eligible alternatives in independent queues.
/// Destination IDs identify distinct capacity pools and must be unique.
pub fn simulate_routing(
    jobs: &[RecordedJob],
    destinations: &[Destination],
    policy: &SimulationPolicy,
) -> SimulationReport {
    let mut actual = ScenarioTotals::default();
    let mut current_placement = ScenarioTotals::default();
    let mut routed = ScenarioTotals::default();
    let mut decisions = Vec::with_capacity(jobs.len());
    let mut landing_groups = BTreeMap::<&str, LandingFinishes>::new();
    let mut current_slots: Vec<_> = destinations.iter().map(|_| Slots::default()).collect();
    let mut routed_slots: Vec<_> = destinations.iter().map(|_| Slots::default()).collect();
    let mut actual_credits = CreditLedger::new(&policy.credits);
    let mut current_credits = CreditLedger::new(&policy.credits);
    let mut routed_credits = CreditLedger::new(&policy.credits);
    let mut routed_budgets = BudgetLedger::new(&policy.budgets);
    let mut jobs: Vec<_> = jobs.iter().collect();
    jobs.sort_by(|a, b| (a.submitted_at_secs, &a.id).cmp(&(b.submitted_at_secs, &b.id)));

    for job in jobs {
        let now_ms = submitted_ms(job.submitted_at_secs);
        let day = submitted_day(job.submitted_at_secs);
        let today = destinations
            .iter()
            .position(|dest| dest.id == job.actual_destination_id);
        let work = today.map_or(job.actual_run_secs, |i| {
            job.actual_run_secs
                .saturating_sub(destinations[i].startup_secs)
                .saturating_sub(destinations[i].artifact_transfer_secs)
        });
        let today_total = job.actual_wait_secs.saturating_add(job.actual_run_secs);
        let (actual_list, actual_net, actual_credit_used) = if let Some(i) = today {
            let dest = &destinations[i];
            let billable = job
                .actual_run_secs
                .saturating_sub(dest.artifact_transfer_secs);
            let minutes = billable.div_ceil(60);
            let list = dest.price_per_min_micro_usd.map(|price| {
                minutes
                    .saturating_mul(price)
                    .saturating_add(dest.artifact_transfer_micro_usd)
            });
            let avail = actual_credits.available(dest, now_ms);
            let estimate = Estimate::new(list, Some(minutes), Some(avail));
            let used = list.zip(estimate.net_money).map_or(0, |(l, n)| {
                actual_credits.consume(dest, now_ms, l.saturating_sub(n))
            });
            (estimate.list_money, estimate.net_money, used)
        } else {
            (None, None, 0)
        };
        actual.record(
            job.actual_wait_secs,
            job.actual_run_secs,
            actual_list,
            actual_net,
            actual_credit_used,
            0,
        );
        let mut candidates = Vec::new();
        let mut approval_required = Vec::new();
        let mut rejected = Vec::new();
        let mut current_total = None;
        for (i, dest) in destinations.iter().enumerate() {
            let reasons = violations(&job.requirements, dest);
            if !reasons.is_empty() {
                rejected.push(RejectedDestination {
                    destination_id: dest.id.clone(),
                    reasons,
                });
                continue;
            }
            if Some(i) == today {
                let (wait, total, delta) =
                    predict_timing(job, dest, &current_slots[i], today_total, work);
                let occupied = work
                    .saturating_add(dest.startup_secs)
                    .saturating_add(dest.artifact_transfer_secs);
                let minutes = billable_minutes(dest, work);
                let list = list_cost(dest, work);
                let avail = current_credits.available(dest, now_ms);
                let estimate = Estimate::new(list, Some(minutes), Some(avail));
                let credit_used = list.zip(estimate.net_money).map_or(0, |(l, n)| {
                    current_credits.consume(dest, now_ms, l.saturating_sub(n))
                });
                current_slots[i].reserve(dest.capacity, job.submitted_at_secs, total);
                current_total = Some(total);
                current_placement.record(
                    wait,
                    occupied,
                    estimate.list_money,
                    estimate.net_money,
                    credit_used,
                    if job.landing_group_id.is_none() {
                        delta
                    } else {
                        0
                    },
                );
            }
            let reference_speed = today.map_or(10_000, |i| destinations[i].speed_factor_bps.get());
            let run = (u128::from(work) * u128::from(reference_speed))
                .div_ceil(u128::from(dest.speed_factor_bps.get()));
            let run = u64::try_from(run).unwrap_or(u64::MAX);
            let (wait, total, delta) =
                predict_timing(job, dest, &routed_slots[i], today_total, run);
            let minutes = billable_minutes(dest, run);
            let list = list_cost(dest, run);
            let avail = routed_credits.available(dest, now_ms);
            let estimate = Estimate::new(list, Some(minutes), Some(avail));
            let reasons = routed_budgets.check(dest, day, estimate);
            if !reasons.is_empty() {
                approval_required.push(ApprovalBlockedDestination {
                    destination_id: dest.id.clone(),
                    reasons,
                });
                continue;
            }
            let predicted_cost = estimate.list_money.unwrap_or(0);
            let predicted_net = estimate.net_money.unwrap_or(predicted_cost);
            candidates.push((
                i,
                minutes,
                Candidate {
                    destination_id: dest.id.clone(),
                    predicted_wait_secs: wait,
                    predicted_startup_secs: dest.startup_secs,
                    predicted_run_secs: run,
                    predicted_artifact_secs: dest.artifact_transfer_secs,
                    predicted_total_secs: total,
                    predicted_landing_delta_secs: delta,
                    reliability_bps: dest.reliability_bps,
                    predicted_cost_micro_usd: predicted_cost,
                    predicted_net_cost_micro_usd: predicted_net,
                    credit_applied_micro_usd: predicted_cost.saturating_sub(predicted_net),
                },
            ));
        }
        candidates.sort_by(|(_, _, a), (_, _, b)| {
            (
                a.predicted_landing_delta_secs,
                Reverse(a.reliability_bps),
                a.predicted_net_cost_micro_usd,
                &a.destination_id,
            )
                .cmp(&(
                    b.predicted_landing_delta_secs,
                    Reverse(b.reliability_bps),
                    b.predicted_net_cost_micro_usd,
                    &b.destination_id,
                ))
        });
        approval_required.sort_by(|a, b| a.destination_id.cmp(&b.destination_id));
        rejected.sort_by(|a, b| a.destination_id.cmp(&b.destination_id));
        if let Some(group) = job.landing_group_id.as_deref() {
            landing_groups.entry(group).or_default().record(
                job,
                today_total,
                current_total,
                candidates
                    .first()
                    .map(|(_, _, best)| best.predicted_total_secs),
            );
        }
        let (chosen_destination_id, explanation) = if let Some((i, minutes, best)) =
            candidates.first()
        {
            let dest = &destinations[*i];
            routed_slots[*i].reserve(
                dest.capacity,
                job.submitted_at_secs,
                best.predicted_total_secs,
            );
            routed_credits.consume(dest, now_ms, best.credit_applied_micro_usd);
            routed_budgets.record(
                dest,
                day,
                Cost {
                    money: best.predicted_cost_micro_usd,
                    minutes: *minutes,
                },
            );
            routed.record_candidate(job, best);
            (
                Some(best.destination_id.clone()),
                format!(
                    "{} ranks first by landing delta ({:+} s), reliability ({} bps), net cost ({} micro-USD; list {} micro-USD), then destination ID.",
                    best.destination_id,
                    best.predicted_landing_delta_secs,
                    best.reliability_bps,
                    best.predicted_net_cost_micro_usd,
                    best.predicted_cost_micro_usd,
                ),
            )
        } else if !approval_required.is_empty() {
            routed.record_approval_blocked(&approval_required);
            (
                None,
                "Pending approval: no eligible destination passed pricing and budget checks."
                    .into(),
            )
        } else {
            (
                None,
                "No eligible destination; hard limits were not relaxed.".into(),
            )
        };
        decisions.push(RoutingDecision {
            job_id: job.id.clone(),
            check_name: job.check_name.clone(),
            actual_destination_id: job.actual_destination_id.clone(),
            chosen_destination_id,
            ranked_candidates: candidates
                .into_iter()
                .map(|(_, _, candidate)| candidate)
                .collect(),
            approval_required,
            rejected_destinations: rejected,
            explanation,
        });
    }

    for finishes in landing_groups
        .values()
        .filter(|finishes| !finishes.incomplete)
    {
        current_placement.landing_delta_secs = current_placement
            .landing_delta_secs
            .saturating_add(signed_delta(finishes.current, finishes.actual));
        routed.landing_delta_secs = routed
            .landing_delta_secs
            .saturating_add(signed_delta(finishes.routed, finishes.actual));
    }
    let comparable = !decisions.is_empty()
        && routed.jobs == actual.jobs
        && current_placement.jobs == actual.jobs;
    let landing_time_saved_secs = current_placement
        .landing_delta_secs
        .saturating_sub(routed.landing_delta_secs);
    let net_cost_saved_micro_usd = signed_delta(
        current_placement.net_cost_micro_usd,
        routed.net_cost_micro_usd,
    );
    let priced_comparable =
        comparable && current_placement.unpriced_jobs == 0 && routed.unpriced_jobs == 0;
    let recommendation = if routed.approval_required_jobs > 0 {
        if routed.unpriced_jobs > 0 {
            RoutingRecommendation::Stop {
                rationale: "Routing has jobs pending approval due to unknown prices or budget limits.",
            }
        } else {
            RoutingRecommendation::Stop {
                rationale: "Routing has jobs pending approval due to budget limits.",
            }
        }
    } else if !comparable {
        RoutingRecommendation::Stop {
            rationale: "The replay has no jobs or incomplete placement coverage.",
        }
    } else if landing_time_saved_secs > 0 {
        RoutingRecommendation::Continue {
            rationale: "Routing reduces modeled landing time versus today's placement.",
        }
    } else if !priced_comparable {
        RoutingRecommendation::Stop {
            rationale: "Routing cannot confirm net cost savings because some jobs are unpriced.",
        }
    } else if routed.net_cost_micro_usd < current_placement.net_cost_micro_usd {
        RoutingRecommendation::Continue {
            rationale: "Routing reduces modeled net cost after credits versus today's placement.",
        }
    } else {
        RoutingRecommendation::Stop {
            rationale: "Routing improves neither modeled landing time nor net cost after credits.",
        }
    };
    SimulationReport {
        actual,
        current_placement,
        routed,
        landing_time_saved_secs,
        net_cost_saved_micro_usd,
        decisions,
        recommendation,
    }
}

/// Checks all hard limits for `requirements` against `dest`.
///
/// Returns every hard-limit violation; an empty list means `dest` is eligible.
pub fn check_hard_limits(
    requirements: &JobRequirements,
    dest: &Destination,
) -> Vec<HardLimitViolation> {
    violations(requirements, dest)
}

/// A routing destination paired with its GitHub Actions `inputs.runner` label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerDestination {
    pub destination: Destination,
    pub runner_label: String,
}

/// An eligible runner destination selected for dispatch or fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibleRunner {
    pub destination_id: String,
    pub runner_label: String,
    pub reliability_bps: u16,
    pub price_per_min_micro_usd: Option<u64>,
}

/// Ordered fallback plan containing only destinations that satisfy every hard limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackPlan {
    pub eligible: Vec<EligibleRunner>,
    pub rejected: Vec<RejectedDestination>,
}

impl FallbackPlan {
    /// Returns the next hard-limit-eligible runner not present in `unavailable_ids`.
    pub fn next_available(&self, unavailable_ids: &[&str]) -> Option<&EligibleRunner> {
        self.eligible
            .iter()
            .find(|runner| !unavailable_ids.contains(&runner.destination_id.as_str()))
    }
}

/// Builds an ordered fallback plan that strictly enforces `requirements` hard limits.
///
/// Destinations that violate any hard limit are placed in `rejected` and never
/// considered for dispatch or fallback. Eligible destinations are ordered by
/// `preferred_order` first (when present), then higher reliability, lower price
/// per minute, and destination ID.
pub fn plan_fallback_order(
    requirements: &JobRequirements,
    destinations: &[RunnerDestination],
    preferred_order: &[&str],
) -> FallbackPlan {
    let mut eligible = Vec::new();
    let mut rejected = Vec::new();

    for entry in destinations {
        let reasons = check_hard_limits(requirements, &entry.destination);
        if reasons.is_empty() {
            eligible.push(EligibleRunner {
                destination_id: entry.destination.id.clone(),
                runner_label: entry.runner_label.clone(),
                reliability_bps: entry.destination.reliability_bps,
                price_per_min_micro_usd: entry.destination.price_per_min_micro_usd,
            });
        } else {
            rejected.push(RejectedDestination {
                destination_id: entry.destination.id.clone(),
                reasons,
            });
        }
    }

    eligible.sort_by(|a, b| {
        let rank_a = preferred_order
            .iter()
            .position(|id| *id == a.destination_id.as_str())
            .unwrap_or(usize::MAX);
        let rank_b = preferred_order
            .iter()
            .position(|id| *id == b.destination_id.as_str())
            .unwrap_or(usize::MAX);
        rank_a
            .cmp(&rank_b)
            .then_with(|| b.reliability_bps.cmp(&a.reliability_bps))
            .then_with(|| {
                (
                    a.price_per_min_micro_usd.is_none(),
                    a.price_per_min_micro_usd,
                )
                    .cmp(&(
                        b.price_per_min_micro_usd.is_none(),
                        b.price_per_min_micro_usd,
                    ))
            })
            .then_with(|| a.destination_id.cmp(&b.destination_id))
    });
    rejected.sort_by(|a, b| a.destination_id.cmp(&b.destination_id));

    FallbackPlan { eligible, rejected }
}

/// Lifecycle state of a dispatched GitHub Actions run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchRunState {
    Queued,
    InProgress,
    Completed,
    Cancelled,
}

impl DispatchRunState {
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Queued | Self::InProgress)
    }
}

/// Pure view of a tracked dispatched run used for superseded-work cancellation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedDispatch {
    pub run_id: u64,
    pub repository: String,
    pub target_ref: String,
    pub head_sha: String,
    pub state: DispatchRunState,
}

/// Selects active runs for `(repository, target_ref)` made pointless by `current_revision`.
pub fn plan_superseded_cancellations(
    runs: &[TrackedDispatch],
    repository: &str,
    target_ref: &str,
    current_revision: &str,
) -> Vec<u64> {
    let mut ids: Vec<u64> = runs
        .iter()
        .filter(|run| {
            run.state.is_active()
                && run.repository == repository
                && run.target_ref == target_ref
                && run.head_sha != current_revision
        })
        .map(|run| run.run_id)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Computes elapsed seconds and billable whole minutes (GitHub Actions rounds
/// each started job up to the next whole minute; unstarted runs bill 0).
pub fn billable_usage_from_ms(
    started_at_ms: Option<i64>,
    completed_at_ms: Option<i64>,
) -> (u64, u64) {
    let (Some(start), Some(end)) = (started_at_ms, completed_at_ms) else {
        return (0, 0);
    };
    if end <= start {
        return (0, 0);
    }
    let elapsed_ms = (end - start) as u64;
    let duration_secs = elapsed_ms.div_ceil(1_000);
    let minutes_used = duration_secs.div_ceil(60);
    (duration_secs, minutes_used)
}

/// Verification result confirming required check names remain intact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredCheckAudit {
    pub unchanged: bool,
    pub missing: Vec<String>,
}

/// Verifies every required check name appears verbatim in `observed`.
pub fn verify_required_checks_unchanged(
    required: &[String],
    observed: &[String],
) -> RequiredCheckAudit {
    let missing: Vec<String> = required
        .iter()
        .filter(|name| !observed.iter().any(|obs| obs == *name))
        .cloned()
        .collect();
    RequiredCheckAudit {
        unchanged: missing.is_empty(),
        missing,
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn runner(id: &str) -> Destination {
        Destination {
            id: id.into(),
            platform: "linux".into(),
            arch: "x64".into(),
            tools: vec!["cargo".into(), "git".into()],
            trust_class: TrustClass::Untrusted,
            network: Network::Limited,
            secrets_allowed: false,
            region: "us".into(),
            licence: "oss".into(),
            capacity: 1,
            startup_secs: 0,
            artifact_transfer_secs: 0,
            speed_factor_bps: NonZeroU32::new(10_000).unwrap(),
            reliability_bps: 9_900,
            price_per_min_micro_usd: Some(6_000),
            artifact_transfer_micro_usd: 0,
            provider: None,
            account: None,
        }
    }

    fn job(id: &str) -> RecordedJob {
        RecordedJob {
            id: id.into(),
            check_name: "check (linux)".into(),
            submitted_at_secs: 100,
            actual_wait_secs: 0,
            actual_run_secs: 60,
            actual_destination_id: "today".into(),
            landing_group_id: None,
            landing_blocked_until_secs: None,
            on_critical_path: true,
            landing_slack_secs: None,
            requirements: JobRequirements {
                platform: "linux".into(),
                arch: "x64".into(),
                required_tools: vec!["cargo".into(), "git".into()],
                trust_class: TrustClass::Untrusted,
                network: Network::Limited,
                needs_secrets: false,
                region: Some("us".into()),
                licence: Some("oss".into()),
            },
        }
    }

    #[test]
    fn exposes_all_hard_limits_without_falling_back() {
        let mut job = job("1");
        job.requirements.trust_class = TrustClass::Protected;
        job.requirements.needs_secrets = true;
        let mut wrong = runner("today");
        wrong.platform = "windows".into();
        wrong.arch = "arm64".into();
        wrong.tools.clear();
        wrong.network = Network::Internet;
        wrong.region = "eu".into();
        wrong.licence = "commercial".into();
        wrong.capacity = 0;
        let report = simulate_routing(&[job], &[wrong], &SimulationPolicy::default());
        let decision = &report.decisions[0];
        assert_eq!(decision.chosen_destination_id, None);
        assert!(decision.ranked_candidates.is_empty());
        assert!(
            decision
                .explanation
                .contains("hard limits were not relaxed")
        );
        let reasons = &decision.rejected_destinations[0].reasons;
        use HardLimitViolation as Limit;
        assert_eq!(
            *reasons,
            [
                Limit::Platform,
                Limit::Architecture,
                Limit::MissingTool("cargo".into()),
                Limit::MissingTool("git".into()),
                Limit::Trust,
                Limit::Network,
                Limit::Secrets,
                Limit::Region,
                Limit::Licence,
                Limit::NoCapacity
            ]
        );
        assert!(
            reasons
                .iter()
                .all(|reason| !reason.explanation().is_empty())
        );
        assert_eq!(report.current_placement.jobs, 0);
        assert_eq!(report.routed.jobs, 0);
        assert!(matches!(
            report.recommendation,
            RoutingRecommendation::Stop { .. }
        ));
    }

    #[test]
    fn ranked_by_landing_then_reliability_cost_and_id() {
        let today = runner("today");
        let mut fast = runner("fast");
        fast.speed_factor_bps = NonZeroU32::new(20_000).unwrap();
        fast.reliability_bps = 9_000;
        let mut costly = runner("costly");
        costly.reliability_bps = 10_000;
        costly.price_per_min_micro_usd = Some(9_000);
        let mut first = runner("a");
        first.reliability_bps = 10_000;
        let mut second = runner("b");
        second.reliability_bps = 10_000;
        let destinations = [today, fast, costly, second, first];
        let critical = simulate_routing(&[job("1")], &destinations, &SimulationPolicy::default());
        let ids = |report: &SimulationReport| {
            report.decisions[0]
                .ranked_candidates
                .iter()
                .map(|candidate| candidate.destination_id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&critical), ["fast", "a", "b", "costly", "today"]);
        assert_eq!(critical.landing_time_saved_secs, 30);
        assert!(matches!(
            critical.recommendation,
            RoutingRecommendation::Continue { .. }
        ));
        let mut noncritical = job("2");
        noncritical.on_critical_path = false;
        let report = simulate_routing(&[noncritical], &destinations, &SimulationPolicy::default());
        assert_eq!(ids(&report), ["a", "b", "costly", "today", "fast"]);
        assert_eq!(
            report.decisions[0].ranked_candidates[4].predicted_landing_delta_secs,
            0
        );
        assert!(
            report.decisions[0]
                .explanation
                .contains("reliability (10000 bps)")
        );
        assert!(matches!(
            report.recommendation,
            RoutingRecommendation::Stop { .. }
        ));
    }

    #[test]
    fn only_landing_effect_within_slack_gets_credit() {
        let mut job = job("1");
        job.landing_slack_secs = Some(5);
        assert_eq!(landing_delta(&job, 60, 30), -5);
        assert_eq!(landing_delta(&job, 60, 75), 15);
        job.on_critical_path = false;
        assert_eq!(landing_delta(&job, 60, 30), 0);
        assert_eq!(landing_delta(&job, 60, 65), 0);
        assert_eq!(landing_delta(&job, 60, 75), 10);
    }

    #[test]
    fn replay_uses_capacity_and_keeps_scenario_queues_separate() {
        let mut today = runner("today");
        today.capacity = 2;
        let mut extra = runner("z");
        extra.capacity = 1;
        extra.reliability_bps -= 1;
        let mut third = job("c");
        third.submitted_at_secs += 10;
        let mut fourth = job("d");
        fourth.submitted_at_secs += 11;
        let mut fifth = job("e");
        fifth.submitted_at_secs += 12;
        let report = simulate_routing(
            &[fifth, fourth, third, job("b"), job("a")],
            &[today, extra],
            &SimulationPolicy::default(),
        );
        let chosen: Vec<_> = report
            .decisions
            .iter()
            .map(|d| {
                (
                    d.job_id.as_str(),
                    d.chosen_destination_id.as_deref().unwrap(),
                    d.ranked_candidates[0].predicted_wait_secs,
                )
            })
            .collect();
        assert_eq!(
            chosen,
            [
                ("a", "today", 0),
                ("b", "today", 0),
                ("c", "z", 0),
                ("d", "today", 49),
                ("e", "today", 48)
            ]
        );
        assert_eq!(report.current_placement.wait_secs, 207);
        assert_eq!(report.routed.wait_secs, 97);
    }

    #[test]
    fn overhead_occupies_slots_but_only_startup_and_work_are_billed_as_minutes() {
        let mut today = runner("today");
        today.startup_secs = 11;
        today.artifact_transfer_secs = 52;
        today.artifact_transfer_micro_usd = 175;
        let mut first = job("1");
        first.actual_wait_secs = 6;
        first.actual_run_secs = 123;
        let mut second = job("2");
        second.actual_run_secs = 123;
        let report = simulate_routing(&[first, second], &[today], &SimulationPolicy::default());
        let candidate = &report.decisions[1].ranked_candidates[0];
        assert_eq!(candidate.predicted_startup_secs, 11);
        assert_eq!(candidate.predicted_run_secs, 60);
        assert_eq!(candidate.predicted_artifact_secs, 52);
        assert_eq!(candidate.predicted_wait_secs, 123);
        assert_eq!(candidate.predicted_total_secs, 246);
        assert_eq!(candidate.predicted_cost_micro_usd, 12_175);
        assert_eq!(report.actual.wait_secs, 6);
        assert_eq!(report.actual.run_secs, 246);
        assert_eq!(report.routed.run_secs, 246);
        assert_eq!(report.actual.cost_micro_usd, 24_350);
    }

    #[test]
    fn no_work_or_unknown_baseline_does_not_imply_savings() {
        let empty = simulate_routing(&[], &[], &SimulationPolicy::default());
        assert!(empty.decisions.is_empty());
        assert!(matches!(
            empty.recommendation,
            RoutingRecommendation::Stop { .. }
        ));
        let unknown = simulate_routing(
            &[job("1")],
            &[runner("other")],
            &SimulationPolicy::default(),
        );
        assert_eq!(unknown.actual.unpriced_jobs, 1);
        assert_eq!(unknown.routed.jobs, 1);
        assert!(matches!(
            unknown.recommendation,
            RoutingRecommendation::Stop { .. }
        ));
    }

    #[test]
    fn lower_cost_can_justify_routing_without_landing_savings() {
        let mut cheaper = runner("cheaper");
        cheaper.price_per_min_micro_usd = Some(5_999);
        let report = simulate_routing(
            &[job("1")],
            &[runner("today"), cheaper],
            &SimulationPolicy::default(),
        );
        assert_eq!(report.landing_time_saved_secs, 0);
        assert_eq!(report.routed.cost_micro_usd, 5_999);
        assert!(matches!(
            report.recommendation,
            RoutingRecommendation::Continue { .. }
        ));
    }

    #[test]
    fn parallel_checks_measure_the_last_finish_not_the_sum_of_candidate_deltas() {
        let mut today = runner("today");
        today.capacity = 2;
        let mut fast = runner("fast");
        fast.capacity = 2;
        fast.speed_factor_bps = NonZeroU32::new(20_000).unwrap();
        fast.reliability_bps += 1;
        let destinations = [today, fast];

        for (floor, expected_saving) in [(None, 50), (Some(155), 45)] {
            let mut first = job("1");
            first.actual_run_secs = 100;
            first.landing_group_id = Some("pr/1".into());
            first.landing_blocked_until_secs = floor;
            first.landing_slack_secs = Some(10);
            let mut second = job("2");
            second.submitted_at_secs += 10;
            second.actual_run_secs = 80;
            second.on_critical_path = false;
            second.landing_group_id = first.landing_group_id.clone();
            second.landing_slack_secs = Some(10);
            let report = simulate_routing(
                &[first, second],
                &destinations,
                &SimulationPolicy::default(),
            );
            let candidates: Vec<_> = report
                .decisions
                .iter()
                .map(|d| &d.ranked_candidates[0])
                .collect();
            assert!(candidates.iter().all(|c| c.destination_id == "fast"));
            assert_eq!(candidates[0].predicted_landing_delta_secs, -10);
            assert_eq!(candidates[1].predicted_landing_delta_secs, 0);
            assert_eq!(report.current_placement.landing_delta_secs, 0);
            assert_eq!(report.routed.landing_delta_secs, -expected_saving);
            assert_eq!(report.landing_time_saved_secs, expected_saving);
        }
    }

    #[test]
    fn fallback_plan_only_selects_destinations_meeting_all_hard_limits() {
        let mut local = runner("ord-local");
        local.trust_class = TrustClass::Trusted;
        local.secrets_allowed = true;
        local.reliability_bps = 9_950;

        let mut backup = runner("ubuntu-hosted-trusted");
        backup.trust_class = TrustClass::Trusted;
        backup.secrets_allowed = true;
        backup.reliability_bps = 9_900;

        let mut untrusted = runner("cheap-untrusted");
        untrusted.trust_class = TrustClass::Untrusted;
        untrusted.secrets_allowed = false;
        untrusted.price_per_min_micro_usd = Some(1_000);

        let mut wrong_platform = runner("windows-trusted");
        wrong_platform.platform = "windows".into();
        wrong_platform.trust_class = TrustClass::Trusted;
        wrong_platform.secrets_allowed = true;

        let requirements = JobRequirements {
            platform: "linux".into(),
            arch: "x64".into(),
            required_tools: vec!["cargo".into(), "git".into()],
            trust_class: TrustClass::Trusted,
            network: Network::Limited,
            needs_secrets: true,
            region: None,
            licence: None,
        };

        let destinations = [
            RunnerDestination {
                destination: local,
                runner_label: "ord-local".into(),
            },
            RunnerDestination {
                destination: backup,
                runner_label: "ubuntu-latest".into(),
            },
            RunnerDestination {
                destination: untrusted,
                runner_label: "ubuntu-cheap".into(),
            },
            RunnerDestination {
                destination: wrong_platform,
                runner_label: "windows-latest".into(),
            },
        ];

        let plan = plan_fallback_order(&requirements, &destinations, &["ord-local"]);
        assert_eq!(plan.eligible.len(), 2);
        assert_eq!(plan.eligible[0].destination_id, "ord-local");
        assert_eq!(plan.eligible[1].destination_id, "ubuntu-hosted-trusted");
        assert_eq!(plan.rejected.len(), 2);

        // Primary unavailable -> falls back to backup meeting the same hard limits.
        let fallback = plan.next_available(&["ord-local"]).unwrap();
        assert_eq!(fallback.destination_id, "ubuntu-hosted-trusted");
        assert_eq!(fallback.runner_label, "ubuntu-latest");

        // All hard-limit-compliant destinations unavailable -> refuses fallback.
        assert!(
            plan.next_available(&["ord-local", "ubuntu-hosted-trusted"])
                .is_none()
        );
    }

    #[test]
    fn superseded_cancellation_selects_only_active_older_runs_for_same_ref() {
        let runs = [
            TrackedDispatch {
                run_id: 10,
                repository: "owner/repo".into(),
                target_ref: "refs/heads/feat".into(),
                head_sha: "old-1".into(),
                state: DispatchRunState::InProgress,
            },
            TrackedDispatch {
                run_id: 11,
                repository: "owner/repo".into(),
                target_ref: "refs/heads/feat".into(),
                head_sha: "old-2".into(),
                state: DispatchRunState::Queued,
            },
            TrackedDispatch {
                run_id: 12,
                repository: "owner/repo".into(),
                target_ref: "refs/heads/feat".into(),
                head_sha: "new-sha".into(),
                state: DispatchRunState::InProgress,
            },
            TrackedDispatch {
                run_id: 13,
                repository: "owner/repo".into(),
                target_ref: "refs/heads/feat".into(),
                head_sha: "old-3".into(),
                state: DispatchRunState::Completed,
            },
            TrackedDispatch {
                run_id: 14,
                repository: "owner/repo".into(),
                target_ref: "refs/heads/other".into(),
                head_sha: "old-1".into(),
                state: DispatchRunState::InProgress,
            },
        ];

        assert_eq!(
            plan_superseded_cancellations(&runs, "owner/repo", "refs/heads/feat", "new-sha"),
            vec![10, 11]
        );
    }

    #[test]
    fn billable_usage_rounds_up_started_jobs_and_zeroes_queued_runs() {
        assert_eq!(billable_usage_from_ms(None, Some(10_000)), (0, 0));
        assert_eq!(billable_usage_from_ms(Some(10_000), Some(10_000)), (0, 0));
        assert_eq!(billable_usage_from_ms(Some(1_000), Some(2_500)), (2, 1));
        assert_eq!(billable_usage_from_ms(Some(0), Some(60_000)), (60, 1));
        assert_eq!(billable_usage_from_ms(Some(0), Some(61_000)), (61, 2));
    }

    #[test]
    fn verify_required_checks_detects_missing_or_renamed_checks() {
        let required = vec![
            "check (linux)".into(),
            "Gitleaks secret scan".into(),
            "Privacy & hygiene guard".into(),
        ];
        let observed_ok = vec![
            "check (linux)".into(),
            "Gitleaks secret scan".into(),
            "Privacy & hygiene guard".into(),
            "check (windows)".into(),
        ];
        assert!(verify_required_checks_unchanged(&required, &observed_ok).unchanged);

        let observed_renamed = vec![
            "check (linux-supremal)".into(),
            "Gitleaks secret scan".into(),
            "Privacy & hygiene guard".into(),
        ];
        let audit = verify_required_checks_unchanged(&required, &observed_renamed);
        assert!(!audit.unchanged);
        assert_eq!(audit.missing, vec!["check (linux)"]);
    }

    #[test]
    fn ranks_by_net_cost_after_credits_and_tracks_exhaustion_and_expiry() {
        let mut today = runner("today");
        today.capacity = 4;
        today.provider = Some("github".into());
        today.account = Some("default".into());
        today.price_per_min_micro_usd = Some(6_000);

        let mut credited = runner("cloud-credited");
        credited.capacity = 4;
        credited.provider = Some("cloud".into());
        credited.account = Some("promo".into());
        credited.price_per_min_micro_usd = Some(8_000);

        let policy = SimulationPolicy {
            credits: vec![CreditPool {
                provider: "cloud".into(),
                account: "promo".into(),
                credit: Credit {
                    balance: 10_000,
                    expires_at_ms: 250_000,
                },
            }],
            budgets: Vec::new(),
        };

        let mut j1 = job("1");
        j1.submitted_at_secs = 100; // 100_000 ms < 250_000 ms -> 8_000 covered, net = 0, 2_000 left
        let mut j2 = job("2");
        j2.submitted_at_secs = 200; // 200_000 ms < 250_000 ms -> 2_000 left, net = 6_000 (ties today 6_000, "cloud-credited" < "today")
        let mut j3 = job("3");
        j3.submitted_at_secs = 260; // 260_000 ms >= 250_000 ms -> expired! net = 8_000 > today 6_000 -> picks today

        let report = simulate_routing(&[j1, j2, j3], &[today, credited], &policy);
        assert_eq!(
            report.decisions[0].chosen_destination_id.as_deref(),
            Some("cloud-credited")
        );
        assert_eq!(
            report.decisions[0].ranked_candidates[0].predicted_cost_micro_usd,
            8_000
        );
        assert_eq!(
            report.decisions[0].ranked_candidates[0].predicted_net_cost_micro_usd,
            0
        );
        assert_eq!(
            report.decisions[0].ranked_candidates[0].credit_applied_micro_usd,
            8_000
        );

        assert_eq!(
            report.decisions[1].chosen_destination_id.as_deref(),
            Some("cloud-credited")
        );
        assert_eq!(
            report.decisions[1].ranked_candidates[0].predicted_net_cost_micro_usd,
            6_000
        );
        assert_eq!(
            report.decisions[1].ranked_candidates[0].credit_applied_micro_usd,
            2_000
        );

        assert_eq!(
            report.decisions[2].chosen_destination_id.as_deref(),
            Some("today")
        );
        assert_eq!(report.routed.cost_micro_usd, 22_000);
        assert_eq!(report.routed.net_cost_micro_usd, 12_000);
        assert_eq!(report.routed.credits_used_micro_usd, 10_000);
        assert_eq!(report.current_placement.net_cost_micro_usd, 18_000);
        assert_eq!(report.net_cost_saved_micro_usd, 6_000);
        assert!(matches!(
            report.recommendation,
            RoutingRecommendation::Continue { .. }
        ));
    }

    #[test]
    fn enforces_budget_caps_and_records_approval_reasons() {
        let mut today = runner("today");
        today.capacity = 4;
        today.provider = Some("github".into());
        today.account = Some("default".into());
        today.price_per_min_micro_usd = Some(6_000);

        let policy = SimulationPolicy {
            credits: Vec::new(),
            budgets: vec![BudgetCap {
                id: 7,
                period: Period::AllTime,
                provider: Some("github".into()),
                account: None,
                limits: Limits {
                    money: Some(10_000),
                    minutes: None,
                },
            }],
        };

        let mut j1 = job("1");
        j1.submitted_at_secs = 100;
        let mut j2 = job("2");
        j2.submitted_at_secs = 200;

        let report = simulate_routing(&[j1, j2], &[today], &policy);
        assert_eq!(
            report.decisions[0].chosen_destination_id.as_deref(),
            Some("today")
        );
        assert!(report.decisions[0].approval_required.is_empty());

        assert_eq!(report.decisions[1].chosen_destination_id, None);
        assert!(report.decisions[1].ranked_candidates.is_empty());
        assert_eq!(
            report.decisions[1].approval_required,
            vec![ApprovalBlockedDestination {
                destination_id: "today".into(),
                reasons: vec![Reason::OverMoney {
                    budget: 7,
                    excess: 2_000
                }],
            }]
        );
        assert_eq!(report.routed.jobs, 1);
        assert_eq!(report.routed.approval_required_jobs, 1);
        assert_eq!(
            report.routed.approval_reasons,
            vec![Reason::OverMoney {
                budget: 7,
                excess: 2_000
            }]
        );
        assert!(matches!(
            report.recommendation,
            RoutingRecommendation::Stop { .. }
        ));
    }

    #[test]
    fn flags_unknown_price_for_approval_instead_of_selecting_silently() {
        let mut unpriced = runner("today");
        unpriced.price_per_min_micro_usd = None;

        let report = simulate_routing(&[job("1")], &[unpriced], &SimulationPolicy::default());
        assert_eq!(report.decisions[0].chosen_destination_id, None);
        assert!(report.decisions[0].ranked_candidates.is_empty());
        assert_eq!(
            report.decisions[0].approval_required,
            vec![ApprovalBlockedDestination {
                destination_id: "today".into(),
                reasons: vec![Reason::UnknownPrice],
            }]
        );
        assert_eq!(report.routed.approval_required_jobs, 1);
        assert_eq!(report.routed.unpriced_jobs, 1);
        assert_eq!(report.routed.approval_reasons, vec![Reason::UnknownPrice]);
        assert!(matches!(
            report.recommendation,
            RoutingRecommendation::Stop { .. }
        ));
    }

    #[test]
    fn hard_limits_reject_ineligible_runners_before_pricing_or_credit_ranking() {
        let mut today = runner("today");
        today.provider = Some("github".into());
        today.account = Some("default".into());
        today.price_per_min_micro_usd = Some(6_000);

        let mut wrong_platform_credited = runner("free-windows");
        wrong_platform_credited.platform = "windows".into();
        wrong_platform_credited.provider = Some("cloud".into());
        wrong_platform_credited.account = Some("promo".into());
        wrong_platform_credited.price_per_min_micro_usd = None;

        let policy = SimulationPolicy {
            credits: vec![CreditPool {
                provider: "cloud".into(),
                account: "promo".into(),
                credit: Credit {
                    balance: 1_000_000,
                    expires_at_ms: i64::MAX,
                },
            }],
            budgets: Vec::new(),
        };

        let report = simulate_routing(&[job("1")], &[today, wrong_platform_credited], &policy);
        let decision = &report.decisions[0];
        assert_eq!(decision.chosen_destination_id.as_deref(), Some("today"));
        assert!(decision.approval_required.is_empty());
        assert_eq!(decision.rejected_destinations.len(), 1);
        assert_eq!(
            decision.rejected_destinations[0].destination_id,
            "free-windows"
        );
        assert_eq!(
            decision.rejected_destinations[0].reasons,
            vec![HardLimitViolation::Platform]
        );
    }
}
