//! Canonical `ordinality.forge.v1` response schemas and stored view models.

use serde::{Deserialize, Serialize};

use crate::clock::DataAge;
use crate::sanitize::UntrustedText;

/// Canonical JSON envelope schema identifier (Design §18).
pub const SCHEMA_V1: &str = "ordinality.forge.v1";

/// Standard `ordinality.forge.v1` response envelope shared by CLI, MCP, and HTTP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope<T> {
    pub schema: String,
    pub command: String,
    pub ok: bool,
    pub data: T,
}

impl<T> Envelope<T> {
    pub fn ok(command: impl Into<String>, data: T) -> Self {
        Self {
            schema: SCHEMA_V1.to_owned(),
            command: command.into(),
            ok: true,
            data,
        }
    }

    pub fn err(command: impl Into<String>, data: T) -> Self {
        Self {
            schema: SCHEMA_V1.to_owned(),
            command: command.into(),
            ok: false,
            data,
        }
    }
}

/// Explicit refusal returned for any write or queue mutation while offline (R6.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineWriteRefusal {
    pub code: String,
    pub operation: String,
    pub reason: String,
    pub queued: bool,
    pub data_age: DataAge,
}

/// Individual trunk check verdict row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrunkCheckView {
    pub name: String,
    pub verdict: String,
    pub basis: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_at_ms: Option<u64>,
    pub age_label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<UntrustedText>,
}

/// Culprit / breakage summary for a broken trunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrunkBreakageView {
    pub check: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_bad_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub landing_pr: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_number: Option<u64>,
    pub check_ran_in_batch: bool,
    pub search_strategy: String,
    pub probes: usize,
}

/// Exposure warning for a check that can be skipped in a batch yet fail on trunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckExposureView {
    pub check_name: String,
    pub skip_paths: Vec<String>,
}

/// Response payload for `trunk` / `forge_trunk` / `GET /api/v1/trunk`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrunkData {
    pub health: String,
    pub host_gate: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trunk_commit: Option<String>,
    pub checks: Vec<TrunkCheckView>,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breakage: Option<TrunkBreakageView>,
    pub exposure: Vec<CheckExposureView>,
    pub data_age: DataAge,
}

/// One open change's recommended next step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextItemView {
    pub change_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    pub title: UntrustedText,
    pub step: String,
    pub reason_code: String,
    pub message: String,
    pub actor: String,
    pub rule_order: u8,
    pub do_not_push: bool,
    pub queued: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    pub evidence_age_ms: u64,
    pub age_label: String,
}

/// Response payload for `next` / `forge_next` / `GET /api/v1/next`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextData {
    pub items: Vec<NextItemView>,
    pub total: usize,
    pub shown: usize,
    pub partial: bool,
    pub data_age: DataAge,
}

/// One entry in a change's timeline (revision, check, attempt, or review).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEventView {
    pub kind: String,
    pub summary: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurred_at_ms: Option<u64>,
    pub age_label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<UntrustedText>,
}

/// Response payload for `why` / `forge_why` / `GET /api/v1/why/:change`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhyData {
    pub change: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<UntrustedText>,
    pub step: String,
    pub reason_code: String,
    pub message: String,
    pub actor: String,
    pub do_not_push: bool,
    pub evidence_age_ms: u64,
    pub age_label: String,
    pub conflict_paths: Vec<String>,
    pub timeline: Vec<TimelineEventView>,
    pub untrusted_context: Vec<UntrustedText>,
    pub data_age: DataAge,
}

/// Structured failure signature `(check, kind, subject)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureSignatureView {
    pub check: String,
    pub kind: String,
    pub subject: String,
}

/// One open incident computed from trunk verdicts and batch attempts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentView {
    pub id: String,
    pub status: String,
    pub signature: FailureSignatureView,
    pub attribution: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_bad_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub landing_pr: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repairing_change: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opened_at_ms: Option<u64>,
    pub age_label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<UntrustedText>,
}

/// Response payload for `incident` / `GET /api/v1/incidents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentData {
    pub open_incidents: Vec<IncidentView>,
    pub data_age: DataAge,
}

/// Execution guardrails embedded in a read-only repair packet (Design §17).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketLimits {
    pub max_concurrent_repairs: usize,
    pub max_attempts_per_incident: usize,
    pub timeout_secs: u64,
}

/// Response payload for `forge_packet` / `GET /api/v1/packet/:change`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketData {
    pub mode: String,
    pub change: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    pub step: String,
    pub reason_code: String,
    pub do_not_push: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<FailureSignatureView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reproduce_command: Option<String>,
    pub paths: Vec<String>,
    pub checks_to_run: Vec<String>,
    pub limits: PacketLimits,
    pub do_not_do: Vec<String>,
    pub untrusted_context: Vec<UntrustedText>,
    pub data_age: DataAge,
}

/// One trial merge result from `ManagedMirror::trial_merge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RehearseEntryView {
    pub base: String,
    pub head: String,
    pub clean: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_oid: Option<String>,
    pub conflict_paths: Vec<String>,
}

/// Response payload for `rehearse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RehearseData {
    pub base: String,
    pub clean: bool,
    pub covered: usize,
    pub limit_hit: bool,
    pub results: Vec<RehearseEntryView>,
    pub data_age: DataAge,
}

/// Diagnostic finding row for `doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorFindingView {
    pub check: String,
    pub status: String,
    pub value: String,
    pub next_step: String,
}

/// Storage role summary for `doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorStorageRoleView {
    pub role: String,
    pub backend: String,
    pub authoritative: bool,
    pub guarantees: Vec<String>,
}

/// Response payload for `doctor` / `GET /api/v1/doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorData {
    pub telemetry: bool,
    pub endpoints_contacted: Vec<String>,
    pub findings: Vec<DoctorFindingView>,
    #[serde(default)]
    pub storage: Vec<DoctorStorageRoleView>,
    #[serde(default)]
    pub backup: serde_json::Value,
    pub data_age: DataAge,
}

// ---------------------------------------------------------------------------
// Stored derived-view record payloads persisted in SQLite (`forge-store`).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredRepository {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub trunk_branch: Option<String>,
    #[serde(default)]
    pub trunk_commit: Option<String>,
    #[serde(default)]
    pub host_gate: Option<String>,
    #[serde(default)]
    pub observed_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredCheck {
    pub name: String,
    #[serde(default)]
    pub skippable_by_batch: bool,
    #[serde(default)]
    pub can_fail_on_trunk: bool,
    #[serde(default)]
    pub skip_paths: Vec<String>,
    #[serde(default)]
    pub declares_inputs: bool,
    #[serde(default)]
    pub reproduce_command: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredVerdict {
    pub check: String,
    #[serde(default)]
    pub commit: Option<String>,
    #[serde(default)]
    pub tree: Option<String>,
    /// `"success" | "failure" | "skipped" | "neutral" | "cancelled" | "timed_out" | "other"`
    #[serde(default)]
    pub observed_conclusion: Option<String>,
    #[serde(default = "default_true")]
    pub trusted_reporter: bool,
    #[serde(default)]
    pub evaluated_passed: Option<bool>,
    #[serde(default = "default_true")]
    pub used_trusted_tool: bool,
    #[serde(default)]
    pub hit_timeout: bool,
    #[serde(default)]
    pub hit_memory_limit: bool,
    #[serde(default)]
    pub hit_network_block: bool,
    #[serde(default)]
    pub previous_verdict: Option<String>,
    #[serde(default)]
    pub declares_inputs: bool,
    #[serde(default)]
    pub inputs_unchanged: bool,
    #[serde(default)]
    pub change_edits_checker: bool,
    #[serde(default)]
    pub diagnostic: Option<String>,
    #[serde(default)]
    pub observed_at_ms: Option<u64>,
    #[serde(default)]
    pub commit_order: Option<u64>,
    #[serde(default)]
    pub landing_pr: Option<u64>,
    #[serde(default)]
    pub batch_number: Option<u64>,
    #[serde(default)]
    pub check_ran_in_batch: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredChange {
    pub id: String,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub base: Option<String>,
    #[serde(default)]
    pub data_missing_or_stale: bool,
    #[serde(default)]
    pub own_check_failed_while_trunk_passes: bool,
    #[serde(default)]
    pub conflicts_with_trunk: bool,
    #[serde(default)]
    pub repairs_open_incident: bool,
    #[serde(default)]
    pub needs_decision: bool,
    #[serde(default)]
    pub conflicts_with_change_ahead: bool,
    #[serde(default)]
    pub queued: bool,
    #[serde(default)]
    pub touches_failing_file: bool,
    #[serde(default)]
    pub repair_passes_check: bool,
    #[serde(default)]
    pub failing_check: Option<String>,
    #[serde(default)]
    pub failing_diagnostic: Option<String>,
    #[serde(default)]
    pub conflict_paths: Vec<String>,
    #[serde(default)]
    pub touched_paths: Vec<String>,
    #[serde(default)]
    pub reviews: Vec<StoredReview>,
    #[serde(default)]
    pub observed_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredReview {
    pub reviewer: String,
    pub state: String,
    #[serde(default)]
    pub occurred_at_ms: Option<u64>,
    #[serde(default)]
    pub body: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredRevision {
    pub change_id: String,
    pub commit: String,
    #[serde(default)]
    pub tree: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub occurred_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredAttempt {
    pub id: String,
    #[serde(default)]
    pub change_ids: Vec<String>,
    pub outcome: String,
    #[serde(default)]
    pub check: Option<String>,
    #[serde(default)]
    pub diagnostic: Option<String>,
    #[serde(default)]
    pub is_infrastructure: bool,
    #[serde(default)]
    pub reproduces_on_trunk: bool,
    #[serde(default)]
    pub failing_members_alone: usize,
    #[serde(default)]
    pub all_members_pass_alone: bool,
    #[serde(default)]
    pub occurred_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredIncident {
    pub id: String,
    #[serde(default)]
    pub check: String,
    #[serde(default)]
    pub diagnostic: String,
    #[serde(default)]
    pub first_bad_commit: Option<String>,
    #[serde(default)]
    pub landing_pr: Option<u64>,
    #[serde(default)]
    pub repairing_change: Option<String>,
    #[serde(default)]
    pub later_trunk_verdict: Option<String>,
    #[serde(default)]
    pub opened_at_ms: Option<u64>,
    #[serde(default)]
    pub is_infrastructure: bool,
    #[serde(default = "default_true")]
    pub reproduces_on_trunk: bool,
}

fn default_true() -> bool {
    true
}
