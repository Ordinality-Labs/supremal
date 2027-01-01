//! Advisory landing order adapter over `crate::rehearsal` (Design §8, ORD-24).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::rehearsal::{
    self, ConflictEdge as CoreConflictEdge, ConflictGraph as CoreConflictGraph, RehearsalChange,
    RehearsalConfig, RehearsalStatus, SnapshotValidationError, UnrehearsedReason, advise_rehearsal,
};

pub const ADVISORY_NOTICE: &str = rehearsal::ADVISORY_NOTICE;
pub const SMALL_CHANGE_MAX_LINES: usize = rehearsal::DEFAULT_SMALL_CHANGE_THRESHOLD;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RehearsalState {
    Rehearsed,
    NotRehearsed { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeInput {
    pub id: String,
    pub agent: Option<String>,
    pub changed_lines: usize,
    pub queue_position: usize,
    pub rehearsal: RehearsalState,
}

impl ChangeInput {
    fn to_rehearsal_change(&self) -> RehearsalChange {
        RehearsalChange {
            id: self.id.clone(),
            agent: self.agent.clone(),
            diff_size: self.changed_lines,
            queue_position: Some(self.queue_position),
            status: match &self.rehearsal {
                RehearsalState::Rehearsed => RehearsalStatus::Rehearsed,
                RehearsalState::NotRehearsed { reason } => {
                    RehearsalStatus::Unrehearsed(UnrehearsedReason::Other(reason.clone()))
                }
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictEdge {
    pub change_a: String,
    pub change_b: String,
    pub paths: Vec<String>,
    pub check: Option<String>,
    pub derived_rule: Option<String>,
    pub collision_count: usize,
}

impl ConflictEdge {
    fn to_rehearsal_edge(&self) -> CoreConflictEdge {
        CoreConflictEdge {
            change_a: self.change_a.clone(),
            change_b: self.change_b.clone(),
            paths: self.paths.clone(),
            derived_rule: self.derived_rule.clone(),
            whole_tree_check: self.check.clone(),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ConflictGraph {
    inner: CoreConflictGraph,
}

impl ConflictGraph {
    pub fn new(edges: impl IntoIterator<Item = ConflictEdge>) -> Self {
        Self {
            inner: CoreConflictGraph::new(edges.into_iter().map(|edge| edge.to_rehearsal_edge())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedChange {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CombineSuggestion {
    pub change_a: String,
    pub change_b: String,
    pub agent: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnrehearsedChange {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandingOrderAdvice {
    pub advisory: bool,
    pub notice: &'static str,
    pub incomplete: bool,
    pub ordered: Vec<OrderedChange>,
    pub combine: Vec<CombineSuggestion>,
    pub unrehearsed: Vec<UnrehearsedChange>,
}

/// Validate a `landing_order` snapshot using the shared `forge_core::rehearsal` validator.
pub fn validate_snapshot(
    changes: &[ChangeInput],
    conflicts: &[ConflictEdge],
) -> Result<(), SnapshotValidationError> {
    let core_changes: Vec<_> = changes
        .iter()
        .map(ChangeInput::to_rehearsal_change)
        .collect();
    let core_edges: Vec<_> = conflicts
        .iter()
        .map(ConflictEdge::to_rehearsal_edge)
        .collect();
    rehearsal::validate_snapshot(&core_changes, &core_edges)
}

/// Suggest an order for a snapshot by delegating to `forge_core::rehearsal::advise_rehearsal`.
/// Only non-derived edges between rehearsed changes in the snapshot affect the order.
pub fn suggest_landing_order(changes: &[ChangeInput], graph: &ConflictGraph) -> LandingOrderAdvice {
    let mut sorted: Vec<_> = changes.iter().collect();
    sorted.sort_unstable_by_key(|change| (change.queue_position, change.id.as_str()));

    let mut seen_ids = BTreeSet::new();
    let mut rehearsed_slots = Vec::new();
    let mut core_changes = Vec::new();
    let mut queue_positions = BTreeMap::new();
    for change in sorted {
        if !seen_ids.insert(change.id.as_str()) {
            continue;
        }
        queue_positions.insert(change.id.as_str(), change.queue_position);
        if matches!(change.rehearsal, RehearsalState::Rehearsed) {
            rehearsed_slots.push(change.id.as_str());
        }
        core_changes.push(change.to_rehearsal_change());
    }

    let advice = advise_rehearsal(&core_changes, &graph.inner, &RehearsalConfig::default());

    let mut independent_by_id: BTreeMap<String, rehearsal::IndependentChange> = advice
        .independent
        .into_iter()
        .map(|row| (row.id.clone(), row))
        .collect();
    let mut conflicted = advice.ordered.into_iter();
    let mut ordered = Vec::with_capacity(rehearsed_slots.len());
    for slot in rehearsed_slots {
        if let Some(indep) = independent_by_id.remove(slot) {
            ordered.push(OrderedChange {
                id: indep.id,
                reason: indep.reason,
            });
        } else if let Some(next_conflicted) = conflicted.next() {
            ordered.push(OrderedChange {
                id: next_conflicted.id,
                reason: next_conflicted.reason,
            });
        }
    }

    let combine = advice
        .combine_suggestions
        .into_iter()
        .map(|row| CombineSuggestion {
            change_a: row.change_a,
            change_b: row.change_b,
            agent: row.agent,
            reason: row.reason,
        })
        .collect();

    let mut unrehearsed: Vec<_> = advice
        .unrehearsed
        .into_iter()
        .map(|row| UnrehearsedChange {
            id: row.id,
            reason: row.reason_text,
        })
        .collect();
    unrehearsed.sort_by_key(|row| {
        (
            queue_positions
                .get(row.id.as_str())
                .copied()
                .unwrap_or(usize::MAX),
            row.id.clone(),
        )
    });

    LandingOrderAdvice {
        advisory: advice.advisory,
        notice: advice.notice,
        incomplete: advice.incomplete,
        ordered,
        combine,
        unrehearsed,
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RepairCounts {
    pub changes_needing_repair: usize,
    pub total_repairs: usize,
}

/// Each distinct conflict pair charges one repair to its later change.
/// Edges outside the order are ignored; repeated observations of a pair
/// are evidence for that edge, not additional simulated repairs.
pub fn count_repairs<'a>(
    order: impl IntoIterator<Item = &'a str>,
    graph: &ConflictGraph,
) -> RepairCounts {
    let mut positions = BTreeMap::new();
    for (index, id) in order.into_iter().enumerate() {
        positions.entry(id).or_insert(index);
    }
    let mut repaired = BTreeSet::new();
    let mut total_repairs = 0;
    for (a, b) in graph.inner.edge_pairs() {
        if let (Some(&a), Some(&b)) = (positions.get(a), positions.get(b)) {
            total_repairs += 1;
            repaired.insert(a.max(b));
        }
    }
    RepairCounts {
        changes_needing_repair: repaired.len(),
        total_repairs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn change(id: &str, queue_position: usize) -> ChangeInput {
        ChangeInput {
            id: id.into(),
            agent: None,
            changed_lines: 42,
            queue_position,
            rehearsal: RehearsalState::Rehearsed,
        }
    }

    fn edge(a: &str, b: &str, path: &str) -> ConflictEdge {
        ConflictEdge {
            change_a: a.into(),
            change_b: b.into(),
            paths: vec![path.into()],
            check: None,
            derived_rule: None,
            collision_count: 1,
        }
    }

    #[test]
    fn moves_hub_behind_spokes_without_moving_independent_slots() {
        let changes = [
            change("hub", 0),
            change("independent", 1),
            change("leaf-a", 2),
            change("leaf-b", 3),
            change("leaf-c", 4),
            change("also-independent", 5),
        ];
        let graph = ConflictGraph::new([
            edge("hub", "leaf-a", "a.rs"),
            edge("hub", "leaf-b", "b.rs"),
            edge("hub", "leaf-c", "c.rs"),
        ]);
        let advice = suggest_landing_order(&changes, &graph);
        let suggested: Vec<_> = advice.ordered.iter().map(|row| row.id.as_str()).collect();
        assert_eq!(
            suggested,
            [
                "leaf-a",
                "independent",
                "leaf-b",
                "leaf-c",
                "hub",
                "also-independent"
            ]
        );
        assert!(advice.ordered[1].reason.contains("No conflicts"));
        assert!(!advice.incomplete);
        assert_eq!(
            count_repairs(changes.iter().map(|row| row.id.as_str()), &graph),
            RepairCounts {
                changes_needing_repair: 3,
                total_repairs: 3
            }
        );
        assert_eq!(
            count_repairs(suggested, &graph),
            RepairCounts {
                changes_needing_repair: 1,
                total_repairs: 3
            }
        );
    }

    #[test]
    fn combines_small_same_agent_changes_and_keeps_all_edge_evidence() {
        let changes = ["a", "b"].map(|id| ChangeInput {
            agent: Some("worker".into()),
            changed_lines: 100,
            ..change(id, 0)
        });
        let mut first = edge("a", "b", "src/z.rs");
        first.check = Some("lint".into());
        let mut second = edge("b", "a", "baseline.json");
        second.paths.push("baseline.json".into());
        second.check = Some("test\ncheck".into());
        second.derived_rule = Some("rebuild\r\nbaseline".into());
        let graph = ConflictGraph::new([first.clone(), second.clone()]);
        let advice = suggest_landing_order(&changes, &graph);
        assert_eq!(advice.ordered[0].id, "a");
        let [combine] = advice.combine.as_slice() else {
            panic!("expected one suggestion")
        };
        assert_eq!(
            (&*combine.change_a, &*combine.change_b, &*combine.agent),
            ("a", "b", "worker")
        );
        // First ordered change ("a") still blocks "b", so it cites all shared evidence.
        for reason in [&advice.ordered[0].reason, &combine.reason] {
            assert_eq!(reason.lines().count(), 1);
            assert!(!reason.contains('\r'));
            assert!(reason.contains("paths baseline.json, src/z.rs"));
            assert!(reason.contains("whole-tree check lint, test check"));
            assert!(reason.contains("baseline.json (rule rebuild baseline)"));
        }
        // Second ordered change ("b") blocks 0 remaining changes and does not cite "a".
        assert!(advice.ordered[1].reason.starts_with("Blocks 0 remaining"));
        assert!(!advice.ordered[1].reason.contains("src/z.rs"));

        let reverse = ConflictGraph::new([second, first]);
        assert_eq!(graph, reverse);
        let mut shuffled = changes;
        shuffled.reverse();
        assert_eq!(advice, suggest_landing_order(&shuffled, &reverse));
        assert_eq!(count_repairs(["b", "a"], &reverse).total_repairs, 1);
    }

    #[test]
    fn does_not_combine_large_or_different_agent_changes() {
        let mut changes = [change("a", 0), change("b", 1)];
        changes[0].agent = Some("worker".into());
        changes[1].agent = changes[0].agent.clone();
        let evidence = edge("a", "b", "src.rs");
        let graph = ConflictGraph::new([evidence]);

        // Combined 42 + 42 = 84 <= 200 -> combine suggestion emitted even on 1 conflict.
        assert_eq!(suggest_landing_order(&changes, &graph).combine.len(), 1);

        // Combined 42 + 159 = 201 > 200 -> no combine.
        changes[1].changed_lines = SMALL_CHANGE_MAX_LINES - changes[0].changed_lines + 1;
        assert!(suggest_landing_order(&changes, &graph).combine.is_empty());

        changes[1].changed_lines = 1;
        changes[1].agent = Some("other worker".into());
        assert!(suggest_landing_order(&changes, &graph).combine.is_empty());

        changes[1].agent = None;
        changes[0].agent = None;
        assert!(suggest_landing_order(&changes, &graph).combine.is_empty());
    }

    #[test]
    fn duplicate_rehearsed_ids_never_panic() {
        let changes = [change("dup", 0), change("dup", 1), change("peer", 2)];
        let graph = ConflictGraph::new([edge("dup", "peer", "src/lib.rs")]);
        let advice = suggest_landing_order(&changes, &graph);
        let ids: Vec<_> = advice.ordered.iter().map(|row| row.id.as_str()).collect();
        assert_eq!(ids, vec!["dup", "peer"]);
    }

    #[test]
    fn separates_unrehearsed_changes_and_ignores_out_of_scope_edges() {
        let skipped = |id, queue_position, reason: &str| ChangeInput {
            rehearsal: RehearsalState::NotRehearsed {
                reason: reason.into(),
            },
            ..change(id, queue_position)
        };
        let changes = [
            skipped("later", 9, "outside limit"),
            skipped("timeout", 0, "timed out"),
            change("known", 1),
        ];
        let graph = ConflictGraph::new([
            edge("known", "timeout", "unknown.rs"),
            edge("unknown", "known", "unknown.rs"),
            edge("known", "known", "not a pair.rs"),
        ]);
        let advice = suggest_landing_order(&changes, &graph);
        assert!(advice.incomplete);
        assert_eq!(advice.ordered[0].id, "known");
        assert!(
            advice.ordered[0]
                .reason
                .contains("No conflicts with other rehearsed changes")
        );
        assert_eq!(
            advice.unrehearsed,
            [
                UnrehearsedChange {
                    id: "timeout".into(),
                    reason: "timed out".into()
                },
                UnrehearsedChange {
                    id: "later".into(),
                    reason: "outside limit".into()
                },
            ]
        );
        assert_eq!(count_repairs(["known"], &graph), RepairCounts::default());
    }

    #[test]
    fn empty_evidence_still_marks_advice() {
        let graph = ConflictGraph::default();
        let advice = suggest_landing_order(&[], &graph);
        assert!(advice.advisory);
        assert!(!advice.incomplete);
        assert_eq!(advice.notice, rehearsal::ADVISORY_NOTICE);
        assert!(
            advice.ordered.is_empty() && advice.combine.is_empty() && advice.unrehearsed.is_empty()
        );
        assert_eq!(count_repairs([], &graph), RepairCounts::default());
    }
}
