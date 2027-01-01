//! Pure `#![no_std]` conflict-graph advisor for rehearsal output (Design §8, R3.5, ORD-24).
//!
//! Partitions unrehearsed and independent changes, emits derived-file rule pointers
//! and same-agent small-change combining suggestions, and orders remaining conflicted
//! changes with a deterministic greedy least-blocking rule.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Advisory notice attached to every rehearsal advice output.
pub const ADVISORY_NOTICE: &str = "Advisory only. The merge queue retains sole merge authority.";

/// Default combined diff-size threshold (in lines) for same-agent combining advice.
pub const DEFAULT_SMALL_CHANGE_THRESHOLD: usize = 200;

/// Default maximum number of open heads per rehearsal run (Design §8).
pub const DEFAULT_HEAD_LIMIT: usize = 200;

/// Default timeout in seconds per rehearsal run (Design §8).
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;

/// Structured reason why a change could not be rehearsed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnrehearsedReason {
    /// Change conflicted with trunk in Stage 1 and stopped before pairwise rehearsal.
    TrunkConflict { paths: Vec<String> },
    /// Rehearsal stopped because the head budget was reached.
    HeadLimitReached { limit: usize },
    /// Rehearsal stopped because the time budget elapsed.
    Timeout { limit_secs: u64 },
    /// Any other explicit reason.
    Other(String),
}

impl UnrehearsedReason {
    /// Stable machine-readable reason code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TrunkConflict { .. } => "trunk_conflict",
            Self::HeadLimitReached { .. } => "head_limit_reached",
            Self::Timeout { .. } => "timeout",
            Self::Other(_) => "other",
        }
    }

    /// One-line human-readable description naming the exact paths or limit.
    pub fn describe(&self) -> String {
        match self {
            Self::TrunkConflict { paths } => {
                let unique: BTreeSet<String> = paths
                    .iter()
                    .map(|p| one_line(p))
                    .filter(|p| !p.trim().is_empty())
                    .collect();
                if unique.is_empty() {
                    "Conflicted with trunk before pairwise rehearsal.".into()
                } else {
                    format!("Conflicted with trunk on paths {}.", join_set(&unique))
                }
            }
            Self::HeadLimitReached { limit } => {
                format!("Skipped because rehearsal head limit ({limit}) was reached.")
            }
            Self::Timeout { limit_secs } => {
                format!("Skipped because rehearsal timeout ({limit_secs}s) was reached.")
            }
            Self::Other(reason) => {
                let cleaned = one_line(reason);
                if cleaned.trim().is_empty() {
                    "Not rehearsed.".into()
                } else {
                    cleaned
                }
            }
        }
    }
}

/// Whether a change completed rehearsal or was skipped/stopped early.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RehearsalStatus {
    Rehearsed,
    Unrehearsed(UnrehearsedReason),
}

/// Input metadata for one open change in a rehearsal snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RehearsalChange {
    pub id: String,
    pub agent: Option<String>,
    pub diff_size: usize,
    pub queue_position: Option<usize>,
    pub status: RehearsalStatus,
}

/// Validation failure for a rehearsal snapshot before graph construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotValidationError {
    /// A change ID was empty/whitespace-only or duplicated.
    EmptyOrDuplicateChangeId,
    /// A conflict edge was a self-loop or referenced an unknown change ID.
    UnknownOrSelfConflictEndpoint,
    /// A conflict edge named neither a non-empty path nor a non-empty whole-tree check.
    MissingConflictEvidence,
}

impl SnapshotValidationError {
    /// Stable human-readable error message shared across CLI and MCP.
    pub fn message(self) -> &'static str {
        match self {
            Self::EmptyOrDuplicateChangeId => "change IDs must be nonempty and unique",
            Self::UnknownOrSelfConflictEndpoint => {
                "each conflict must name two distinct known changes"
            }
            Self::MissingConflictEvidence => "each conflict must name a path or whole-tree check",
        }
    }
}

impl core::fmt::Display for SnapshotValidationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.message())
    }
}

/// Validate a rehearsal snapshot's changes and conflict edges before building
/// a [`ConflictGraph`] or invoking [`advise_rehearsal`].
pub fn validate_snapshot(
    changes: &[RehearsalChange],
    conflicts: &[ConflictEdge],
) -> Result<(), SnapshotValidationError> {
    let mut ids = BTreeSet::new();
    if changes
        .iter()
        .any(|change| change.id.trim().is_empty() || !ids.insert(change.id.as_str()))
    {
        return Err(SnapshotValidationError::EmptyOrDuplicateChangeId);
    }
    for edge in conflicts {
        if edge.change_a == edge.change_b
            || !ids.contains(edge.change_a.as_str())
            || !ids.contains(edge.change_b.as_str())
        {
            return Err(SnapshotValidationError::UnknownOrSelfConflictEndpoint);
        }
        if !edge.paths.iter().any(|path| !path.trim().is_empty())
            && edge
                .whole_tree_check
                .as_deref()
                .is_none_or(|check| check.trim().is_empty())
        {
            return Err(SnapshotValidationError::MissingConflictEvidence);
        }
    }
    Ok(())
}

/// Pairwise conflict edge observed between two changes during rehearsal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictEdge {
    pub change_a: String,
    pub change_b: String,
    pub paths: Vec<String>,
    pub derived_rule: Option<String>,
    pub whole_tree_check: Option<String>,
}

/// Configured derived-file rule mapping an exact repository path to a rule name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedFileRuleEntry {
    pub path: String,
    pub rule: String,
}

/// Configuration for the conflict-graph advisor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RehearsalConfig {
    pub derived_files: Vec<DerivedFileRuleEntry>,
    pub small_change_threshold: usize,
}

impl Default for RehearsalConfig {
    fn default() -> Self {
        Self {
            derived_files: Vec::new(),
            small_change_threshold: DEFAULT_SMALL_CHANGE_THRESHOLD,
        }
    }
}

impl RehearsalConfig {
    /// Build a rehearsal config from `crate::derived::DerivedFileConfig`.
    pub fn from_derived_config(
        config: &crate::derived::DerivedFileConfig,
        small_change_threshold: usize,
    ) -> Self {
        let derived_files = config
            .files
            .iter()
            .map(|entry| DerivedFileRuleEntry {
                path: entry.path.clone(),
                rule: match entry.kind {
                    crate::derived::DerivedRuleKind::Regenerate => "regenerate".into(),
                    crate::derived::DerivedRuleKind::AddDifferences => "add_differences".into(),
                },
            })
            .collect();
        Self {
            derived_files,
            small_change_threshold,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct EdgeEvidence {
    paths: BTreeSet<String>,
    path_derived_rules: BTreeMap<String, BTreeSet<String>>,
    whole_tree_checks: BTreeSet<String>,
}

/// Undirected canonicalized conflict graph built from pairwise rehearsal edges.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ConflictGraph {
    edges: BTreeMap<(String, String), EdgeEvidence>,
}

impl ConflictGraph {
    /// Build a deterministic conflict graph from an iterator of conflict edges.
    ///
    /// Self-edges are ignored and duplicate/reversed pairs are merged canonically.
    pub fn new(edges: impl IntoIterator<Item = ConflictEdge>) -> Self {
        let mut graph = Self::default();
        for edge in edges {
            let key = match edge.change_a.cmp(&edge.change_b) {
                core::cmp::Ordering::Less => (edge.change_a, edge.change_b),
                core::cmp::Ordering::Greater => (edge.change_b, edge.change_a),
                core::cmp::Ordering::Equal => continue,
            };
            let evidence = graph.edges.entry(key).or_default();
            let derived_rule = edge
                .derived_rule
                .map(|r| one_line(&r))
                .filter(|r| !r.trim().is_empty());
            for path in edge.paths {
                let cleaned = one_line(&path);
                if cleaned.trim().is_empty() {
                    continue;
                }
                if let Some(rule) = &derived_rule {
                    evidence
                        .path_derived_rules
                        .entry(cleaned.clone())
                        .or_default()
                        .insert(rule.clone());
                }
                evidence.paths.insert(cleaned);
            }
            if let Some(check) = edge.whole_tree_check {
                let cleaned = one_line(&check);
                if !cleaned.trim().is_empty() {
                    evidence.whole_tree_checks.insert(cleaned);
                }
            }
        }
        graph
    }

    /// Number of distinct undirected conflict edges in the graph.
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Iterate over canonical `(change_a, change_b)` pairs in the graph.
    pub fn edge_pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.edges.keys().map(|(a, b)| (a.as_str(), b.as_str()))
    }
}

/// A rehearsed change with zero conflict edges that receives no ordering delay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentChange {
    pub id: String,
    pub delay: usize,
    pub reason: String,
    pub advisory: bool,
}

/// A conflicted rehearsed change ordered by the deterministic greedy least-blocking rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedChange {
    pub id: String,
    pub active_blocks: usize,
    pub avoided_paths: Vec<String>,
    pub avoided_checks: Vec<String>,
    pub reason: String,
    pub advisory: bool,
}

/// Advisory pointer to a derived-file rule for an edge whose conflicted paths are all derived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedFileSuggestion {
    pub change_a: String,
    pub change_b: String,
    pub paths: Vec<String>,
    pub rules: Vec<String>,
    pub reason: String,
    pub advisory: bool,
}

/// Advisory suggestion to combine two small conflicting changes authored by the same agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CombineSuggestion {
    pub change_a: String,
    pub change_b: String,
    pub agent: String,
    pub combined_diff_size: usize,
    pub shared_paths: Vec<String>,
    pub shared_checks: Vec<String>,
    pub reason: String,
    pub advisory: bool,
}

/// A change excluded from ordering because it was not rehearsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnrehearsedChange {
    pub id: String,
    pub reason: UnrehearsedReason,
    pub reason_text: String,
}

/// Complete deterministic advisory output from a rehearsal conflict graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RehearsalAdvice {
    pub advisory: bool,
    pub notice: &'static str,
    pub incomplete: bool,
    pub independent: Vec<IndependentChange>,
    pub ordered: Vec<OrderedChange>,
    pub derived_file_suggestions: Vec<DerivedFileSuggestion>,
    pub combine_suggestions: Vec<CombineSuggestion>,
    pub unrehearsed: Vec<UnrehearsedChange>,
}

/// Compute deterministic landing-order, derived-file, and combining advice from
/// a rehearsal snapshot and conflict graph.
///
/// Guarantees:
/// - Output is 100% deterministic regardless of input slice order.
/// - Unrehearsed changes are separated before ordering and never appear in
///   `independent` or `ordered`.
/// - Rehearsed changes with zero conflict edges appear in `independent` with
///   `delay == 0`.
/// - Edges whose conflicted paths all match configured derived files emit a
///   `DerivedFileSuggestion` naming the paths and rules instead of a combine suggestion.
/// - Same-agent conflicting changes within `config.small_change_threshold` emit a
///   `CombineSuggestion` naming the shared paths or whole-tree check.
/// - Remaining conflicted changes are ordered greedily by lowest active conflict
///   degree, breaking ties by smallest `diff_size` and then canonical `id`.
/// - Every advisory record sets `advisory: true` and includes a one-line reason.
pub fn advise_rehearsal(
    changes: &[RehearsalChange],
    graph: &ConflictGraph,
    config: &RehearsalConfig,
) -> RehearsalAdvice {
    // 1. Canonicalize changes by ID so input slice order never affects output.
    let mut by_id = BTreeMap::<&str, &RehearsalChange>::new();
    for change in changes {
        by_id.entry(change.id.as_str()).or_insert(change);
    }

    // 2. Separate unrehearsed changes before running any graph/ordering logic.
    let mut unrehearsed = Vec::new();
    let mut rehearsed = BTreeMap::<&str, &RehearsalChange>::new();
    for (id, change) in by_id {
        match &change.status {
            RehearsalStatus::Rehearsed => {
                rehearsed.insert(id, change);
            }
            RehearsalStatus::Unrehearsed(reason) => {
                unrehearsed.push(UnrehearsedChange {
                    id: change.id.clone(),
                    reason: reason.clone(),
                    reason_text: reason.describe(),
                });
            }
        }
    }

    // Map configured derived file paths -> rule names.
    let mut configured_derived = BTreeMap::<String, BTreeSet<String>>::new();
    for entry in &config.derived_files {
        let path = one_line(&entry.path);
        let rule = one_line(&entry.rule);
        if !path.trim().is_empty() && !rule.trim().is_empty() {
            configured_derived.entry(path).or_default().insert(rule);
        }
    }

    // 3. Build active adjacency over rehearsed changes and emit edge-level suggestions.
    let mut neighbors = BTreeMap::<&str, BTreeMap<&str, &EdgeEvidence>>::new();
    let mut derived_file_suggestions = Vec::new();
    let mut combine_suggestions = Vec::new();

    for ((a, b), evidence) in &graph.edges {
        let (Some(&left), Some(&right)) = (rehearsed.get(a.as_str()), rehearsed.get(b.as_str()))
        else {
            continue;
        };

        if let Some((paths, rules)) = derived_only_match(evidence, &configured_derived) {
            let reason = format!(
                "Use derived-file rule {} for {} instead of manual conflict resolution.",
                rules.join(", "),
                paths.join(", ")
            );
            derived_file_suggestions.push(DerivedFileSuggestion {
                change_a: a.clone(),
                change_b: b.clone(),
                paths,
                rules,
                reason,
                advisory: true,
            });
            continue;
        }

        neighbors
            .entry(a.as_str())
            .or_default()
            .insert(b.as_str(), evidence);
        neighbors
            .entry(b.as_str())
            .or_default()
            .insert(a.as_str(), evidence);

        if let Some(agent) = &left.agent
            && right.agent.as_ref() == Some(agent)
            && !agent.trim().is_empty()
        {
            let combined_diff_size = left.diff_size.saturating_add(right.diff_size);
            if combined_diff_size <= config.small_change_threshold {
                let shared_paths: Vec<String> = evidence.paths.iter().cloned().collect();
                let shared_checks: Vec<String> =
                    evidence.whole_tree_checks.iter().cloned().collect();
                let detail = describe_evidence(evidence, &configured_derived);
                let reason = format!(
                    "Combine same-agent changes ({agent}, {combined_diff_size} lines) to avoid conflicts on {detail}."
                );
                combine_suggestions.push(CombineSuggestion {
                    change_a: a.clone(),
                    change_b: b.clone(),
                    agent: one_line(agent),
                    combined_diff_size,
                    shared_paths,
                    shared_checks,
                    reason: one_line(&reason),
                    advisory: true,
                });
            }
        }
    }

    // 4. Partition zero-edge rehearsed changes into `independent` with zero delay.
    let mut independent = Vec::new();
    let mut remaining = BTreeMap::<&str, usize>::new();
    for &id in rehearsed.keys() {
        if let Some(adj) = neighbors.get(id) {
            remaining.insert(id, adj.len());
        } else {
            independent.push(IndependentChange {
                id: id.to_string(),
                delay: 0,
                reason:
                    "No conflicts with other rehearsed changes; land immediately with zero delay."
                        .into(),
                advisory: true,
            });
        }
    }

    // 5. Greedy least-blocking ordering over remaining conflicted changes.
    //    Tie-break on (active_degree, initial_degree, queue_position_or_diff_size, id).
    let mut ordered = Vec::with_capacity(remaining.len());
    while let Some((&chosen_id, &active_blocks)) = remaining.iter().min_by_key(|&(&id, &degree)| {
        let change = rehearsed[id];
        (
            degree,
            neighbors[id].len(),
            change.queue_position.unwrap_or(change.diff_size),
            id,
        )
    }) {
        remaining.remove(chosen_id);

        let mut avoided_paths = BTreeSet::new();
        let mut avoided_checks = BTreeSet::new();
        let mut evidence_parts = BTreeSet::new();

        if let Some(adj) = neighbors.get(chosen_id) {
            for (&neighbor_id, evidence) in adj {
                if let Some(deg) = remaining.get_mut(neighbor_id) {
                    avoided_paths.extend(evidence.paths.iter().cloned());
                    avoided_checks.extend(evidence.whole_tree_checks.iter().cloned());
                    evidence_parts.insert(describe_evidence(evidence, &configured_derived));
                    *deg = deg.saturating_sub(1);
                }
            }
        }

        let reason = if active_blocks == 0 {
            "Blocks 0 remaining changes; all conflicting peers are already ordered ahead."
                .to_string()
        } else {
            let summary = if evidence_parts.is_empty() {
                "unidentified paths or checks".to_string()
            } else {
                evidence_parts.into_iter().collect::<Vec<_>>().join("; ")
            };
            let noun = if active_blocks == 1 {
                "change"
            } else {
                "changes"
            };
            format!("Blocks {active_blocks} remaining {noun}; avoids conflicts on {summary}.")
        };

        ordered.push(OrderedChange {
            id: chosen_id.to_string(),
            active_blocks,
            avoided_paths: avoided_paths.into_iter().collect(),
            avoided_checks: avoided_checks.into_iter().collect(),
            reason: one_line(&reason),
            advisory: true,
        });
    }

    let incomplete = !unrehearsed.is_empty();
    RehearsalAdvice {
        advisory: true,
        notice: ADVISORY_NOTICE,
        incomplete,
        independent,
        ordered,
        derived_file_suggestions,
        combine_suggestions,
        unrehearsed,
    }
}

fn derived_only_match(
    evidence: &EdgeEvidence,
    configured_derived: &BTreeMap<String, BTreeSet<String>>,
) -> Option<(Vec<String>, Vec<String>)> {
    if evidence.paths.is_empty() || !evidence.whole_tree_checks.is_empty() {
        return None;
    }
    let mut matched_rules = BTreeSet::new();
    for path in &evidence.paths {
        let mut found = false;
        if let Some(rules) = configured_derived.get(path) {
            matched_rules.extend(rules.iter().cloned());
            found = true;
        }
        if let Some(rules) = evidence.path_derived_rules.get(path) {
            matched_rules.extend(rules.iter().cloned());
            found = true;
        }
        if !found {
            return None;
        }
    }
    Some((
        evidence.paths.iter().cloned().collect(),
        matched_rules.into_iter().collect(),
    ))
}

fn describe_evidence(
    evidence: &EdgeEvidence,
    configured_derived: &BTreeMap<String, BTreeSet<String>>,
) -> String {
    let mut parts = Vec::new();
    if !evidence.paths.is_empty() {
        let mut derived_notes = Vec::new();
        for path in &evidence.paths {
            let mut rules = BTreeSet::new();
            if let Some(r) = configured_derived.get(path) {
                rules.extend(r.iter().cloned());
            }
            if let Some(r) = evidence.path_derived_rules.get(path) {
                rules.extend(r.iter().cloned());
            }
            if !rules.is_empty() {
                derived_notes.push(format!("{path} (rule {})", join_set(&rules)));
            }
        }
        if derived_notes.len() == evidence.paths.len() {
            parts.push(format!("derived paths {}", derived_notes.join(", ")));
        } else {
            parts.push(format!("paths {}", join_set(&evidence.paths)));
            if !derived_notes.is_empty() {
                parts.push(format!("derived rules {}", derived_notes.join(", ")));
            }
        }
    }
    if !evidence.whole_tree_checks.is_empty() {
        parts.push(format!(
            "whole-tree check {}",
            join_set(&evidence.whole_tree_checks)
        ));
    }
    if parts.is_empty() {
        "unidentified paths or checks".into()
    } else {
        parts.join("; ")
    }
}

fn join_set(values: &BTreeSet<String>) -> String {
    values.iter().cloned().collect::<Vec<_>>().join(", ")
}

fn one_line(text: &str) -> String {
    text.replace("\r\n", "\n").replace(
        [
            '\n', '\r', '\u{000b}', '\u{000c}', '\u{0085}', '\u{2028}', '\u{2029}',
        ],
        " ",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn rehearsed(id: &str, diff_size: usize) -> RehearsalChange {
        RehearsalChange {
            id: id.into(),
            agent: None,
            diff_size,
            queue_position: None,
            status: RehearsalStatus::Rehearsed,
        }
    }

    fn path_edge(a: &str, b: &str, paths: &[&str]) -> ConflictEdge {
        ConflictEdge {
            change_a: a.into(),
            change_b: b.into(),
            paths: paths.iter().map(|p| (*p).into()).collect(),
            derived_rule: None,
            whole_tree_check: None,
        }
    }

    #[test]
    fn identical_graphs_in_shuffled_input_orders_produce_identical_advice() {
        let changes_a = vec![
            rehearsed("hub", 50),
            rehearsed("leaf-c", 10),
            rehearsed("indep-b", 15),
            RehearsalChange {
                id: "skip-timeout".into(),
                agent: None,
                diff_size: 20,
                queue_position: None,
                status: RehearsalStatus::Unrehearsed(UnrehearsedReason::Timeout { limit_secs: 60 }),
            },
            rehearsed("leaf-a", 30),
            rehearsed("leaf-b", 10),
            rehearsed("indep-a", 5),
        ];
        let mut changes_b = changes_a.clone();
        changes_b.reverse();

        let edges_a = vec![
            path_edge("hub", "leaf-a", &["scripts/ci-scope.sh"]),
            path_edge("hub", "leaf-b", &["src/lib.rs"]),
            path_edge("leaf-c", "hub", &["Cargo.toml"]),
        ];
        let edges_b = vec![
            path_edge("hub", "leaf-c", &["Cargo.toml"]),
            path_edge("leaf-b", "hub", &["src/lib.rs"]),
            path_edge("leaf-a", "hub", &["scripts/ci-scope.sh"]),
        ];

        let graph_a = ConflictGraph::new(edges_a);
        let graph_b = ConflictGraph::new(edges_b);
        assert_eq!(graph_a, graph_b);

        let config = RehearsalConfig::default();
        let advice_a = advise_rehearsal(&changes_a, &graph_a, &config);
        let advice_b = advise_rehearsal(&changes_b, &graph_b, &config);
        assert_eq!(advice_a, advice_b);

        // Tie-breaking check: leaf-b (deg 1, init 1, size 10, id "leaf-b") before leaf-c (deg 1, init 1, size 10, id "leaf-c")
        // before leaf-a (deg 1, init 1, size 30) before hub (deg 0 after leaves removed).
        let ordered_ids: Vec<&str> = advice_a.ordered.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ordered_ids, vec!["leaf-b", "leaf-c", "leaf-a", "hub"]);
    }

    #[test]
    fn zero_edge_changes_appear_in_independent_group_with_zero_delay() {
        let changes = vec![
            rehearsed("z-free", 80),
            rehearsed("a-free", 12),
            rehearsed("c1", 20),
            rehearsed("c2", 25),
        ];
        let graph = ConflictGraph::new([path_edge("c1", "c2", &["src/main.rs"])]);
        let advice = advise_rehearsal(&changes, &graph, &RehearsalConfig::default());

        let indep_ids: Vec<&str> = advice.independent.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(indep_ids, vec!["a-free", "z-free"]);
        for item in &advice.independent {
            assert_eq!(item.delay, 0);
            assert!(item.advisory);
            assert_eq!(item.reason.lines().count(), 1);
        }
        assert!(advice.advisory);
        assert!(!advice.incomplete);
    }

    #[test]
    fn derived_file_only_conflicts_emit_rule_pointers_instead_of_combine() {
        let changes = vec![
            RehearsalChange {
                id: "pr-1".into(),
                agent: Some("agent-1".into()),
                diff_size: 20,
                queue_position: None,
                status: RehearsalStatus::Rehearsed,
            },
            RehearsalChange {
                id: "pr-2".into(),
                agent: Some("agent-1".into()),
                diff_size: 30,
                queue_position: None,
                status: RehearsalStatus::Rehearsed,
            },
        ];
        let graph = ConflictGraph::new([path_edge(
            "pr-1",
            "pr-2",
            &["scripts/file-size-ratchet-baseline.json"],
        )]);
        let config = RehearsalConfig {
            derived_files: vec![DerivedFileRuleEntry {
                path: "scripts/file-size-ratchet-baseline.json".into(),
                rule: "add_differences".into(),
            }],
            small_change_threshold: 200,
        };

        let advice = advise_rehearsal(&changes, &graph, &config);
        // Derived-only conflicts must not block PRs or enter the ordered conflict queue.
        let indep_ids: Vec<&str> = advice.independent.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(indep_ids, vec!["pr-1", "pr-2"]);
        assert!(advice.ordered.is_empty());

        assert_eq!(advice.derived_file_suggestions.len(), 1);
        let suggestion = &advice.derived_file_suggestions[0];
        assert!(suggestion.advisory);
        assert_eq!(
            suggestion.paths,
            vec!["scripts/file-size-ratchet-baseline.json"]
        );
        assert_eq!(suggestion.rules, vec!["add_differences"]);
        assert!(
            suggestion
                .reason
                .contains("scripts/file-size-ratchet-baseline.json")
        );
        assert!(suggestion.reason.contains("add_differences"));
        assert_eq!(suggestion.reason.lines().count(), 1);
        // Derived-file-only conflicts point to the rule instead of suggesting combining.
        assert!(advice.combine_suggestions.is_empty());
    }

    #[test]
    fn same_agent_small_conflicts_emit_combining_advice_naming_paths_or_check() {
        let changes = vec![
            RehearsalChange {
                id: "pr-10".into(),
                agent: Some("coder-bot".into()),
                diff_size: 80,
                queue_position: None,
                status: RehearsalStatus::Rehearsed,
            },
            RehearsalChange {
                id: "pr-11".into(),
                agent: Some("coder-bot".into()),
                diff_size: 120,
                queue_position: None,
                status: RehearsalStatus::Rehearsed,
            },
            RehearsalChange {
                id: "pr-12".into(),
                agent: Some("coder-bot".into()),
                diff_size: 150,
                queue_position: None,
                status: RehearsalStatus::Rehearsed,
            },
            RehearsalChange {
                id: "pr-13".into(),
                agent: Some("other-bot".into()),
                diff_size: 10,
                queue_position: None,
                status: RehearsalStatus::Rehearsed,
            },
        ];
        let graph = ConflictGraph::new([
            path_edge("pr-10", "pr-11", &["scripts/ci-scope.sh"]),
            ConflictEdge {
                change_a: "pr-10".into(),
                change_b: "pr-12".into(),
                paths: vec![],
                derived_rule: None,
                whole_tree_check: Some("file-size-ratchet".into()),
            },
            path_edge("pr-10", "pr-13", &["src/lib.rs"]),
        ]);

        // Threshold 200: pr-10 (80) + pr-11 (120) = 200 <= 200 (combine),
        // pr-10 (80) + pr-12 (150) = 230 > 200 (no combine),
        // pr-10 vs pr-13 different agents (no combine).
        let advice = advise_rehearsal(&changes, &graph, &RehearsalConfig::default());
        assert_eq!(advice.combine_suggestions.len(), 1);
        let combine = &advice.combine_suggestions[0];
        assert_eq!(combine.change_a, "pr-10");
        assert_eq!(combine.change_b, "pr-11");
        assert_eq!(combine.agent, "coder-bot");
        assert_eq!(combine.combined_diff_size, 200);
        assert_eq!(combine.shared_paths, vec!["scripts/ci-scope.sh"]);
        assert!(combine.advisory);
        assert!(combine.reason.contains("scripts/ci-scope.sh"));
        assert_eq!(combine.reason.lines().count(), 1);

        // Raising threshold to 250 also suggests combining pr-10 and pr-12, naming the check.
        let advice_wider = advise_rehearsal(
            &changes,
            &graph,
            &RehearsalConfig {
                small_change_threshold: 250,
                ..RehearsalConfig::default()
            },
        );
        assert_eq!(advice_wider.combine_suggestions.len(), 2);
        let check_combine = advice_wider
            .combine_suggestions
            .iter()
            .find(|c| c.change_b == "pr-12")
            .unwrap();
        assert_eq!(check_combine.shared_checks, vec!["file-size-ratchet"]);
        assert!(check_combine.reason.contains("file-size-ratchet"));
        assert!(check_combine.advisory);
    }

    #[test]
    fn unrehearsed_changes_are_separated_with_structured_reasons_and_never_mixed() {
        let changes = vec![
            RehearsalChange {
                id: "trunk-hit".into(),
                agent: None,
                diff_size: 10,
                queue_position: None,
                status: RehearsalStatus::Unrehearsed(UnrehearsedReason::TrunkConflict {
                    paths: vec!["Cargo.lock".into()],
                }),
            },
            RehearsalChange {
                id: "limit-hit".into(),
                agent: None,
                diff_size: 10,
                queue_position: None,
                status: RehearsalStatus::Unrehearsed(UnrehearsedReason::HeadLimitReached {
                    limit: DEFAULT_HEAD_LIMIT,
                }),
            },
            RehearsalChange {
                id: "time-hit".into(),
                agent: None,
                diff_size: 10,
                queue_position: None,
                status: RehearsalStatus::Unrehearsed(UnrehearsedReason::Timeout {
                    limit_secs: DEFAULT_TIMEOUT_SECS,
                }),
            },
            rehearsed("clean-pr", 15),
        ];
        // Edge to an unrehearsed change must not drag clean-pr out of independent.
        let graph = ConflictGraph::new([path_edge("clean-pr", "trunk-hit", &["Cargo.lock"])]);
        let advice = advise_rehearsal(&changes, &graph, &RehearsalConfig::default());

        assert!(advice.incomplete);
        assert_eq!(advice.independent.len(), 1);
        assert_eq!(advice.independent[0].id, "clean-pr");
        assert!(advice.ordered.is_empty());
        assert_eq!(advice.unrehearsed.len(), 3);
        let unrehearsed_ids: Vec<&str> = advice.unrehearsed.iter().map(|u| u.id.as_str()).collect();
        assert_eq!(unrehearsed_ids, vec!["limit-hit", "time-hit", "trunk-hit"]);
        assert_eq!(advice.unrehearsed[0].reason.code(), "head_limit_reached");
        assert_eq!(advice.unrehearsed[1].reason.code(), "timeout");
        assert_eq!(advice.unrehearsed[2].reason.code(), "trunk_conflict");
        assert!(advice.unrehearsed[2].reason_text.contains("Cargo.lock"));
    }

    #[test]
    fn every_ordering_suggestion_is_one_line_advisory_and_names_only_remaining_peers() {
        let changes = vec![rehearsed("a", 10), rehearsed("b", 20), rehearsed("c", 30)];
        let graph = ConflictGraph::new([
            path_edge("a", "b", &["src/alpha.rs", "src/beta\nline.rs"]),
            ConflictEdge {
                change_a: "b".into(),
                change_b: "c".into(),
                paths: vec![],
                derived_rule: None,
                whole_tree_check: Some("file-size-ratchet".into()),
            },
        ]);
        let advice = advise_rehearsal(&changes, &graph, &RehearsalConfig::default());
        assert_eq!(advice.ordered.len(), 3);
        // Active degrees: a=(1,1,10), c=(1,1,30), b=(2,2,20).
        // Pick a first, then c=(1,1,30) beats b=(1,2,20) on initial_degree, then b=(0,2,20).
        let ids: Vec<&str> = advice.ordered.iter().map(|o| o.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "c", "b"]);
        for item in &advice.ordered {
            assert!(item.advisory);
            assert_eq!(item.reason.lines().count(), 1);
            assert!(!item.reason.contains('\r'));
        }
        assert_eq!(advice.ordered[0].active_blocks, 1);
        assert_eq!(
            advice.ordered[0].avoided_paths,
            vec!["src/alpha.rs", "src/beta line.rs"]
        );
        assert!(advice.ordered[0].avoided_checks.is_empty());
        assert!(advice.ordered[0].reason.contains("src/alpha.rs"));
        assert!(advice.ordered[0].reason.contains("src/beta line.rs"));

        assert_eq!(advice.ordered[1].active_blocks, 1);
        assert!(advice.ordered[1].avoided_paths.is_empty());
        assert_eq!(advice.ordered[1].avoided_checks, vec!["file-size-ratchet"]);
        assert!(advice.ordered[1].reason.contains("file-size-ratchet"));

        // b lands last with zero remaining blocks and must not cite already-landed peers.
        assert_eq!(advice.ordered[2].active_blocks, 0);
        assert!(advice.ordered[2].avoided_paths.is_empty());
        assert!(advice.ordered[2].avoided_checks.is_empty());
        assert!(
            advice.ordered[2]
                .reason
                .starts_with("Blocks 0 remaining changes;")
        );
        assert!(!advice.ordered[2].reason.contains("src/alpha.rs"));
        assert!(!advice.ordered[2].reason.contains("file-size-ratchet"));
    }

    #[test]
    fn remaining_peer_attribution_excludes_already_landed_neighbors() {
        // Chain a - b - c - d where b is picked after a lands, leaving only b - c active.
        let changes = vec![
            rehearsed("a", 1),
            rehearsed("b", 2),
            rehearsed("c", 3),
            rehearsed("d", 4),
        ];
        let graph = ConflictGraph::new([
            path_edge("a", "b", &["already_landed.rs"]),
            path_edge("b", "c", &["still_unlanded.rs"]),
            ConflictEdge {
                change_a: "c".into(),
                change_b: "d".into(),
                paths: vec![],
                derived_rule: None,
                whole_tree_check: Some("check-cd".into()),
            },
        ]);
        let advice = advise_rehearsal(&changes, &graph, &RehearsalConfig::default());
        // Degrees: a=(1,1,1), d=(1,1,4), b=(2,2,2), c=(2,2,3).
        // 1. a (active 1, avoids already_landed.rs)
        // 2. d (active 1, avoids check-cd)
        // 3. b (active 1, only c remains -> avoids still_unlanded.rs, NOT already_landed.rs)
        // 4. c (active 0, empty avoided_paths/checks)
        let ids: Vec<&str> = advice.ordered.iter().map(|o| o.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "d", "b", "c"]);

        let b = &advice.ordered[2];
        assert_eq!(b.active_blocks, 1);
        assert_eq!(b.avoided_paths, vec!["still_unlanded.rs"]);
        assert!(b.avoided_checks.is_empty());
        assert!(b.reason.contains("still_unlanded.rs"));
        assert!(!b.reason.contains("already_landed.rs"));

        let c = &advice.ordered[3];
        assert_eq!(c.active_blocks, 0);
        assert!(c.avoided_paths.is_empty());
        assert!(c.avoided_checks.is_empty());
        assert!(!c.reason.contains("still_unlanded.rs"));
        assert!(!c.reason.contains("check-cd"));
    }

    #[test]
    fn validate_snapshot_rejects_malformed_changes_and_edges() {
        let valid_changes = vec![rehearsed("a", 10), rehearsed("b", 20)];
        let valid_edges = vec![path_edge("a", "b", &["src/lib.rs"])];
        assert_eq!(validate_snapshot(&valid_changes, &valid_edges), Ok(()));

        // Empty change ID
        assert_eq!(
            validate_snapshot(&[rehearsed("  ", 1)], &[]),
            Err(SnapshotValidationError::EmptyOrDuplicateChangeId)
        );
        // Duplicate change ID
        assert_eq!(
            validate_snapshot(&[rehearsed("a", 1), rehearsed("a", 2)], &[]),
            Err(SnapshotValidationError::EmptyOrDuplicateChangeId)
        );
        // Self-loop conflict
        assert_eq!(
            validate_snapshot(&valid_changes, &[path_edge("a", "a", &["x.rs"])]),
            Err(SnapshotValidationError::UnknownOrSelfConflictEndpoint)
        );
        // Unknown endpoint
        assert_eq!(
            validate_snapshot(&valid_changes, &[path_edge("a", "ghost", &["x.rs"])]),
            Err(SnapshotValidationError::UnknownOrSelfConflictEndpoint)
        );
        // Empty paths and no whole-tree check
        assert_eq!(
            validate_snapshot(
                &valid_changes,
                &[ConflictEdge {
                    change_a: "a".into(),
                    change_b: "b".into(),
                    paths: vec!["   ".into()],
                    derived_rule: None,
                    whole_tree_check: Some("  ".into()),
                }]
            ),
            Err(SnapshotValidationError::MissingConflictEvidence)
        );
    }

    #[test]
    fn handles_200_head_budget_deterministically() {
        let mut changes = Vec::with_capacity(DEFAULT_HEAD_LIMIT);
        let mut edges = Vec::new();
        for i in 0..DEFAULT_HEAD_LIMIT {
            changes.push(rehearsed(&format!("pr-{i:03}"), (i % 50) + 1));
            if i > 0 && i % 4 != 0 {
                edges.push(path_edge(
                    &format!("pr-{i:03}"),
                    &format!("pr-{:03}", i - 1),
                    &["scripts/ci-scope.sh"],
                ));
            }
        }
        let graph = ConflictGraph::new(edges);
        let advice = advise_rehearsal(&changes, &graph, &RehearsalConfig::default());
        assert!(advice.advisory);
        assert!(!advice.incomplete);
        assert_eq!(
            advice.independent.len() + advice.ordered.len(),
            DEFAULT_HEAD_LIMIT
        );
    }
}
