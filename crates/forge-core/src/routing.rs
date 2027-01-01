//! Offline routing replay. All times are seconds, and prices exclude credits.

use alloc::collections::{BTreeMap, BinaryHeap};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::num::NonZeroU32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustClass {
    Untrusted,
    Trusted,
    Protected,
}

impl TrustClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Trusted => "trusted",
            Self::Protected => "protected",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "untrusted" => Some(Self::Untrusted),
            "trusted" => Some(Self::Trusted),
            "protected" => Some(Self::Protected),
            _ => None,
        }
    }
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
    pub price_per_min_micro_usd: u64,
    pub artifact_transfer_micro_usd: u64,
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

#[derive(Debug)]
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
    pub unpriced_jobs: usize,
    pub landing_delta_secs: i64,
}

impl ScenarioTotals {
    fn record(&mut self, wait: u64, run: u64, cost: Option<u64>, landing_delta: i64) {
        self.jobs += 1;
        self.wait_secs = self.wait_secs.saturating_add(wait);
        self.run_secs = self.run_secs.saturating_add(run);
        if let Some(cost) = cost {
            self.cost_micro_usd = self.cost_micro_usd.saturating_add(cost);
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
            if job.landing_group_id.is_none() {
                candidate.predicted_landing_delta_secs
            } else {
                0
            },
        );
    }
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
    pub decisions: Vec<RoutingDecision>,
    pub recommendation: RoutingRecommendation,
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

fn cost(dest: &Destination, run: u64) -> u64 {
    run.saturating_add(dest.startup_secs)
        .div_ceil(60)
        .saturating_mul(dest.price_per_min_micro_usd)
        .saturating_add(dest.artifact_transfer_micro_usd)
}

fn predict(
    job: &RecordedJob,
    dest: &Destination,
    slots: &Slots,
    actual: u64,
    run: u64,
) -> Candidate {
    let wait = slots.wait(dest.capacity, job.submitted_at_secs);
    let total = wait
        .saturating_add(run)
        .saturating_add(dest.startup_secs)
        .saturating_add(dest.artifact_transfer_secs);
    Candidate {
        destination_id: dest.id.clone(),
        predicted_wait_secs: wait,
        predicted_startup_secs: dest.startup_secs,
        predicted_run_secs: run,
        predicted_artifact_secs: dest.artifact_transfer_secs,
        predicted_total_secs: total,
        predicted_landing_delta_secs: landing_delta(job, actual, total),
        reliability_bps: dest.reliability_bps,
        predicted_cost_micro_usd: cost(dest, run),
    }
}

/// Replays today's placements and eligible alternatives in independent queues.
/// Destination IDs identify distinct capacity pools and must be unique.
pub fn simulate_routing(jobs: &[RecordedJob], destinations: &[Destination]) -> SimulationReport {
    let mut actual = ScenarioTotals::default();
    let mut current_placement = ScenarioTotals::default();
    let mut routed = ScenarioTotals::default();
    let mut decisions = Vec::with_capacity(jobs.len());
    let mut landing_groups = BTreeMap::<&str, LandingFinishes>::new();
    let mut current_slots: Vec<_> = destinations.iter().map(|_| Slots::default()).collect();
    let mut routed_slots: Vec<_> = destinations.iter().map(|_| Slots::default()).collect();
    let mut jobs: Vec<_> = jobs.iter().collect();
    jobs.sort_by(|a, b| (a.submitted_at_secs, &a.id).cmp(&(b.submitted_at_secs, &b.id)));

    for job in jobs {
        let today = destinations
            .iter()
            .position(|dest| dest.id == job.actual_destination_id);
        let work = today.map_or(job.actual_run_secs, |i| {
            job.actual_run_secs
                .saturating_sub(destinations[i].startup_secs)
                .saturating_sub(destinations[i].artifact_transfer_secs)
        });
        let today_total = job.actual_wait_secs.saturating_add(job.actual_run_secs);
        actual.record(
            job.actual_wait_secs,
            job.actual_run_secs,
            today.map(|i| {
                let dest = &destinations[i];
                let billable = job
                    .actual_run_secs
                    .saturating_sub(dest.artifact_transfer_secs);
                billable
                    .div_ceil(60)
                    .saturating_mul(dest.price_per_min_micro_usd)
                    .saturating_add(dest.artifact_transfer_micro_usd)
            }),
            0,
        );
        let mut candidates = Vec::new();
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
                let prediction = predict(job, dest, &current_slots[i], today_total, work);
                current_slots[i].reserve(
                    dest.capacity,
                    job.submitted_at_secs,
                    prediction.predicted_total_secs,
                );
                current_total = Some(prediction.predicted_total_secs);
                current_placement.record_candidate(job, &prediction);
            }
            let reference_speed = today.map_or(10_000, |i| destinations[i].speed_factor_bps.get());
            let run = (u128::from(work) * u128::from(reference_speed))
                .div_ceil(u128::from(dest.speed_factor_bps.get()));
            let run = u64::try_from(run).unwrap_or(u64::MAX);
            candidates.push((i, predict(job, dest, &routed_slots[i], today_total, run)));
        }
        candidates.sort_by(|(_, a), (_, b)| {
            (
                a.predicted_landing_delta_secs,
                Reverse(a.reliability_bps),
                a.predicted_cost_micro_usd,
                &a.destination_id,
            )
                .cmp(&(
                    b.predicted_landing_delta_secs,
                    Reverse(b.reliability_bps),
                    b.predicted_cost_micro_usd,
                    &b.destination_id,
                ))
        });
        rejected.sort_by(|a, b| a.destination_id.cmp(&b.destination_id));
        if let Some(group) = job.landing_group_id.as_deref() {
            landing_groups.entry(group).or_default().record(
                job,
                today_total,
                current_total,
                candidates
                    .first()
                    .map(|(_, best)| best.predicted_total_secs),
            );
        }
        let (chosen_destination_id, explanation) = if let Some((i, best)) = candidates.first() {
            routed_slots[*i].reserve(
                destinations[*i].capacity,
                job.submitted_at_secs,
                best.predicted_total_secs,
            );
            routed.record_candidate(job, best);
            (
                Some(best.destination_id.clone()),
                format!(
                    "{} ranks first by landing delta ({:+} s), reliability ({} bps), cost ({} micro-USD), then destination ID.",
                    best.destination_id,
                    best.predicted_landing_delta_secs,
                    best.reliability_bps,
                    best.predicted_cost_micro_usd
                ),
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
                .map(|(_, candidate)| candidate)
                .collect(),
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
    let recommendation = if !comparable {
        RoutingRecommendation::Stop {
            rationale: "The replay has no jobs or incomplete placement coverage.",
        }
    } else if landing_time_saved_secs > 0 {
        RoutingRecommendation::Continue {
            rationale: "Routing reduces modeled landing time versus today's placement.",
        }
    } else if routed.cost_micro_usd < current_placement.cost_micro_usd {
        RoutingRecommendation::Continue {
            rationale: "Routing reduces modeled list-price cost versus today's placement.",
        }
    } else {
        RoutingRecommendation::Stop {
            rationale: "Routing improves neither modeled landing time nor list-price cost.",
        }
    };
    SimulationReport {
        actual,
        current_placement,
        routed,
        landing_time_saved_secs,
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
    pub price_per_min_micro_usd: u64,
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
            .then_with(|| a.price_per_min_micro_usd.cmp(&b.price_per_min_micro_usd))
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
            price_per_min_micro_usd: 6_000,
            artifact_transfer_micro_usd: 0,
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
        let report = simulate_routing(&[job], &[wrong]);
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
        costly.price_per_min_micro_usd = 9_000;
        let mut first = runner("a");
        first.reliability_bps = 10_000;
        let mut second = runner("b");
        second.reliability_bps = 10_000;
        let destinations = [today, fast, costly, second, first];
        let critical = simulate_routing(&[job("1")], &destinations);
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
        let report = simulate_routing(&[noncritical], &destinations);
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
        let report = simulate_routing(&[fifth, fourth, third, job("b"), job("a")], &[today, extra]);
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
        let report = simulate_routing(&[first, second], &[today]);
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
        let empty = simulate_routing(&[], &[]);
        assert!(empty.decisions.is_empty());
        assert!(matches!(
            empty.recommendation,
            RoutingRecommendation::Stop { .. }
        ));
        let unknown = simulate_routing(&[job("1")], &[runner("other")]);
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
        cheaper.price_per_min_micro_usd -= 1;
        let report = simulate_routing(&[job("1")], &[runner("today"), cheaper]);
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
            let report = simulate_routing(&[first, second], &destinations);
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
        untrusted.price_per_min_micro_usd = 1_000;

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
}
