//! Advisory landing order from rehearsal evidence (Design §8).

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::queue_control::is_negative_full_ci_gate;

pub const ADVISORY_NOTICE: &str = "Advice only. The queue still decides.";
pub const SMALL_CHANGE_MAX_LINES: usize = 100;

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
    pub lane: Option<String>,
    pub failing_negative_checks: Vec<String>,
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

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ConflictEvidence {
    paths: BTreeSet<String>,
    checks: BTreeSet<String>,
    derived: BTreeMap<String, BTreeSet<String>>,
    collision_count: usize,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ConflictGraph {
    edges: BTreeMap<(String, String), ConflictEvidence>,
}

impl ConflictGraph {
    pub fn new(edges: impl IntoIterator<Item = ConflictEdge>) -> Self {
        let mut graph = Self::default();
        for edge in edges {
            let (a, b) = (edge.change_a, edge.change_b);
            let key = match a.cmp(&b) {
                core::cmp::Ordering::Less => (a, b),
                core::cmp::Ordering::Greater => (b, a),
                core::cmp::Ordering::Equal => continue,
            };
            let evidence = graph.edges.entry(key).or_default();
            if let Some(rule) = edge.derived_rule {
                evidence
                    .derived
                    .entry(rule)
                    .or_default()
                    .extend(edge.paths.iter().cloned());
            }
            evidence.paths.extend(edge.paths);
            evidence.checks.extend(edge.check);
            evidence.collision_count = evidence
                .collision_count
                .saturating_add(edge.collision_count);
        }
        graph
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedChange {
    pub id: String,
    pub lane: Option<String>,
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
pub struct DisqualifiedChange {
    pub id: String,
    pub lane: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandingOrderAdvice {
    pub advisory: bool,
    pub notice: &'static str,
    pub ordered: Vec<OrderedChange>,
    pub combine: Vec<CombineSuggestion>,
    pub unrehearsed: Vec<UnrehearsedChange>,
    pub disqualified: Vec<DisqualifiedChange>,
}

/// Suggest an order for a snapshot with one input per change ID.
/// Only edges between rehearsed, non-disqualified changes in the snapshot affect the order.
pub fn suggest_landing_order(changes: &[ChangeInput], graph: &ConflictGraph) -> LandingOrderAdvice {
    let mut changes: Vec<_> = changes.iter().collect();
    changes.sort_unstable_by_key(|change| (change.queue_position, change.id.as_str()));
    let mut advice = LandingOrderAdvice {
        advisory: true,
        notice: ADVISORY_NOTICE,
        ordered: Vec::new(),
        combine: Vec::new(),
        unrehearsed: Vec::new(),
        disqualified: Vec::new(),
    };
    let mut slots = Vec::new();
    let mut rehearsed = BTreeMap::new();
    for change in changes {
        let failing_gates: BTreeSet<String> = change
            .failing_negative_checks
            .iter()
            .filter(|check| is_negative_full_ci_gate(check))
            .cloned()
            .collect();
        if !failing_gates.is_empty() {
            advice.disqualified.push(DisqualifiedChange {
                id: change.id.clone(),
                lane: change.lane.clone(),
                reason: format!(
                    "Disqualified by failing negative full-ci gate(s): {}.",
                    names(&failing_gates)
                ),
            });
            continue;
        }
        match &change.rehearsal {
            RehearsalState::Rehearsed => {
                slots.push(change.id.as_str());
                rehearsed.insert(change.id.as_str(), change);
            }
            RehearsalState::NotRehearsed { reason } => advice.unrehearsed.push(UnrehearsedChange {
                id: change.id.clone(),
                reason: reason.clone(),
            }),
        }
    }

    let mut neighbors = BTreeMap::<&str, BTreeMap<&str, &ConflictEvidence>>::new();
    for ((a, b), evidence) in &graph.edges {
        let (Some(left), Some(right)) = (rehearsed.get(a.as_str()), rehearsed.get(b.as_str()))
        else {
            continue;
        };
        neighbors.entry(a).or_default().insert(b, evidence);
        neighbors.entry(b).or_default().insert(a, evidence);
        if let Some(agent) = &left.agent
            && right.agent.as_ref() == Some(agent)
            && left.changed_lines <= SMALL_CHANGE_MAX_LINES
            && right.changed_lines <= SMALL_CHANGE_MAX_LINES
            && evidence.collision_count >= 2
        {
            advice.combine.push(CombineSuggestion {
                change_a: a.clone(),
                change_b: b.clone(),
                agent: agent.clone(),
                reason: format!(
                    "Combine to avoid repeated conflicts on {}.",
                    describe(evidence)
                ),
            });
        }
    }

    let mut remaining: BTreeMap<_, _> = neighbors
        .iter()
        .map(|(&id, adjacent)| (id, adjacent.len()))
        .collect();
    for slot in slots {
        let (id, reason) = if neighbors.contains_key(slot) {
            let (&id, &degree) = remaining
                .iter()
                .min_by_key(|&(&id, &degree)| {
                    (
                        degree,
                        neighbors[id].len(),
                        rehearsed[id].queue_position,
                        id,
                    )
                })
                .expect("one conflicting change per conflicting slot");
            remaining.remove(id);
            let evidence = neighbors[id]
                .values()
                .map(|evidence| describe(evidence))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join("; ");
            for neighbor in neighbors[id].keys() {
                if let Some(degree) = remaining.get_mut(neighbor) {
                    *degree -= 1;
                }
            }
            let reason = if degree == 0 {
                format!("No remaining changes blocked; rehearsed conflicts: {evidence}.")
            } else {
                format!("Blocks {degree} remaining change(s); rehearsed conflicts: {evidence}.")
            };
            (id, reason)
        } else {
            (
                slot,
                "No conflicts with other rehearsed changes; keep queue position.".into(),
            )
        };
        advice.ordered.push(OrderedChange {
            id: id.into(),
            lane: rehearsed[id].lane.clone(),
            reason,
        });
    }
    advice
}

fn one_line(text: &str) -> String {
    text.replace("\r\n", "\n").replace(
        [
            '\n', '\r', '\u{000b}', '\u{000c}', '\u{0085}', '\u{2028}', '\u{2029}',
        ],
        " ",
    )
}

fn names(values: &BTreeSet<String>) -> String {
    values
        .iter()
        .map(|name| one_line(name))
        .collect::<Vec<_>>()
        .join(", ")
}

fn describe(evidence: &ConflictEvidence) -> String {
    let mut parts = Vec::new();
    if !evidence.paths.is_empty() {
        parts.push(format!("paths {}", names(&evidence.paths)));
    }
    if !evidence.checks.is_empty() {
        parts.push(format!("checks {}", names(&evidence.checks)));
    }
    for (rule, paths) in &evidence.derived {
        let rule = one_line(rule);
        if paths.is_empty() {
            parts.push(format!("derived-file rule {rule}"));
        } else {
            parts.push(format!("derived paths {} (rule {rule})", names(paths)));
        }
    }
    if parts.is_empty() {
        "unidentified paths or checks".into()
    } else {
        parts.join("; ")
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
    for (a, b) in graph.edges.keys() {
        if let (Some(&a), Some(&b)) = (positions.get(a.as_str()), positions.get(b.as_str())) {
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
            lane: None,
            failing_negative_checks: Vec::new(),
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
            changed_lines: SMALL_CHANGE_MAX_LINES,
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
        for reason in advice
            .ordered
            .iter()
            .map(|row| &row.reason)
            .chain([&combine.reason])
        {
            assert_eq!(reason.lines().count(), 1);
            assert!(!reason.contains('\r'));
            assert!(reason.contains("paths baseline.json, src/z.rs"));
            assert!(reason.contains("checks lint, test check"));
            assert!(reason.contains("derived paths baseline.json (rule rebuild baseline)"));
        }
        let reverse = ConflictGraph::new([second, first]);
        assert_eq!(graph, reverse);
        let mut shuffled = changes;
        shuffled.reverse();
        assert_eq!(advice, suggest_landing_order(&shuffled, &reverse));
        assert_eq!(count_repairs(["b", "a"], &reverse).total_repairs, 1);
    }

    #[test]
    fn does_not_combine_large_different_agent_or_one_off_conflicts() {
        let mut changes = [change("a", 0), change("b", 1)];
        changes[0].agent = Some("worker".into());
        changes[1].agent = changes[0].agent.clone();
        let mut evidence = edge("a", "b", "src.rs");
        assert!(
            suggest_landing_order(&changes, &ConflictGraph::new([evidence.clone()]))
                .combine
                .is_empty()
        );
        evidence.collision_count = 2;
        let graph = ConflictGraph::new([evidence]);
        changes[1].changed_lines = SMALL_CHANGE_MAX_LINES + 1;
        assert!(suggest_landing_order(&changes, &graph).combine.is_empty());
        changes[1].changed_lines = 1;
        changes[1].agent = Some("other worker".into());
        assert!(suggest_landing_order(&changes, &graph).combine.is_empty());
        changes[1].agent = None;
        changes[0].agent = None;
        assert!(suggest_landing_order(&changes, &graph).combine.is_empty());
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
        assert_eq!(advice.notice, "Advice only. The queue still decides.");
        assert!(
            advice.ordered.is_empty()
                && advice.combine.is_empty()
                && advice.unrehearsed.is_empty()
                && advice.disqualified.is_empty()
        );
        assert_eq!(count_repairs([], &graph), RepairCounts::default());
    }

    #[test]
    fn exposes_lanes_and_disqualifies_failing_negative_full_ci_gates() {
        let mut core_pr = change("pr-core", 0);
        core_pr.lane = Some("core-solo".into());
        let mut default_pr = change("pr-default", 1);
        default_pr.lane = Some("default".into());
        let mut gated_pr = change("pr-gated", 2);
        gated_pr.lane = Some("default".into());
        gated_pr.failing_negative_checks = vec!["full-ci / check (linux)".into()];

        let advice = suggest_landing_order(
            &[core_pr, default_pr, gated_pr],
            &ConflictGraph::new([edge("pr-core", "pr-gated", "crates/pqvcs-kernel/lib.rs")]),
        );
        assert_eq!(advice.ordered.len(), 2);
        assert_eq!(advice.ordered[0].id, "pr-core");
        assert_eq!(advice.ordered[0].lane.as_deref(), Some("core-solo"));
        assert_eq!(advice.ordered[1].id, "pr-default");
        assert_eq!(advice.ordered[1].lane.as_deref(), Some("default"));
        assert_eq!(advice.disqualified.len(), 1);
        assert_eq!(advice.disqualified[0].id, "pr-gated");
        assert_eq!(advice.disqualified[0].lane.as_deref(), Some("default"));
        assert!(
            advice.disqualified[0]
                .reason
                .contains("full-ci / check (linux)")
        );
    }
}
