//! Advisory landing order from rehearsal evidence (Design §8).

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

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
    pub parent_id: Option<String>,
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
    pub ordered: Vec<OrderedChange>,
    pub combine: Vec<CombineSuggestion>,
    pub unrehearsed: Vec<UnrehearsedChange>,
}

/// Suggest an order for a snapshot with one input per change ID.
/// Only edges between rehearsed changes in the snapshot affect the order.
pub fn suggest_landing_order(changes: &[ChangeInput], graph: &ConflictGraph) -> LandingOrderAdvice {
    let mut changes: Vec<_> = changes.iter().collect();
    changes.sort_unstable_by_key(|change| (change.queue_position, change.id.as_str()));
    let mut advice = LandingOrderAdvice {
        advisory: true,
        notice: ADVISORY_NOTICE,
        ordered: Vec::new(),
        combine: Vec::new(),
        unrehearsed: Vec::new(),
    };
    let mut slots = Vec::new();
    let mut rehearsed = BTreeMap::new();
    let mut unrehearsed_ids = BTreeSet::new();
    for change in changes {
        match &change.rehearsal {
            RehearsalState::Rehearsed => {
                slots.push(change.id.as_str());
                rehearsed.insert(change.id.as_str(), change);
            }
            RehearsalState::NotRehearsed { reason } => {
                unrehearsed_ids.insert(change.id.as_str());
                advice.unrehearsed.push(UnrehearsedChange {
                    id: change.id.clone(),
                    reason: reason.clone(),
                });
            }
        }
    }

    // Build parent -> children edges among rehearsed changes and detect unrehearsed parents / cycles.
    let mut stack_parent = BTreeMap::<&str, &str>::new();
    let mut stack_children = BTreeMap::<&str, Vec<&str>>::new();
    let mut in_degree = BTreeMap::<&str, usize>::new();
    let mut removed_for_unrehearsed_parent = BTreeMap::<&str, String>::new();

    for &id in &slots {
        in_degree.insert(id, 0);
    }

    // First pass: mark any rehearsed change whose parent_id points to an already-unrehearsed change,
    // propagating down the chain so descendants of unrehearsed changes are also marked unrehearsed.
    loop {
        let mut newly_removed = Vec::new();
        for &id in &slots {
            if removed_for_unrehearsed_parent.contains_key(id) {
                continue;
            }
            if let Some(parent) = rehearsed[id].parent_id.as_deref()
                && (unrehearsed_ids.contains(parent)
                    || removed_for_unrehearsed_parent.contains_key(parent))
            {
                newly_removed.push((id, format!("Parent change {parent} is not rehearsed.")));
            }
        }
        if newly_removed.is_empty() {
            break;
        }
        for (id, reason) in newly_removed {
            removed_for_unrehearsed_parent.insert(id, reason);
        }
    }

    let mut active_slots = Vec::new();
    for &id in &slots {
        if let Some(reason) = removed_for_unrehearsed_parent.remove(id) {
            rehearsed.remove(id);
            in_degree.remove(id);
            advice.unrehearsed.push(UnrehearsedChange {
                id: id.into(),
                reason,
            });
        } else {
            active_slots.push(id);
        }
    }

    let mut has_stack_edges = false;
    for &id in &active_slots {
        if let Some(parent) = rehearsed[id].parent_id.as_deref()
            && rehearsed.contains_key(parent)
        {
            has_stack_edges = true;
            stack_parent.insert(id, parent);
            stack_children.entry(parent).or_default().push(id);
            *in_degree.entry(id).or_insert(0) += 1;
        }
    }

    // Detect cycles among active_slots using Kahn's algorithm.
    if has_stack_edges {
        let mut test_in_degree = in_degree.clone();
        let mut ready: Vec<&str> = active_slots
            .iter()
            .copied()
            .filter(|id| test_in_degree.get(id).copied().unwrap_or(0) == 0)
            .collect();
        let mut acyclic = BTreeSet::new();
        while let Some(id) = ready.pop() {
            acyclic.insert(id);
            if let Some(children) = stack_children.get(id) {
                for &child in children {
                    if let Some(deg) = test_in_degree.get_mut(child) {
                        *deg -= 1;
                        if *deg == 0 {
                            ready.push(child);
                        }
                    }
                }
            }
        }
        if acyclic.len() < active_slots.len() {
            let mut next_active = Vec::new();
            for id in active_slots {
                if acyclic.contains(id) {
                    next_active.push(id);
                } else {
                    rehearsed.remove(id);
                    in_degree.remove(id);
                    stack_parent.remove(id);
                    advice.unrehearsed.push(UnrehearsedChange {
                        id: id.into(),
                        reason: "Stack dependency cycle detected; cannot determine landing order."
                            .into(),
                    });
                }
            }
            active_slots = next_active;
            for children in stack_children.values_mut() {
                children.retain(|child| rehearsed.contains_key(child));
            }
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

    if !has_stack_edges {
        for slot in active_slots {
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
                reason,
            });
        }
    } else {
        let mut ready: BTreeSet<&str> = active_slots
            .iter()
            .copied()
            .filter(|id| in_degree.get(id).copied().unwrap_or(0) == 0)
            .collect();
        while !ready.is_empty() {
            let id = *ready
                .iter()
                .min_by_key(|&&id| {
                    let rem_degree = remaining.get(id).copied().unwrap_or(0);
                    let total_degree = neighbors.get(id).map_or(0, BTreeMap::len);
                    (rem_degree, total_degree, rehearsed[id].queue_position, id)
                })
                .expect("ready set is non-empty");
            ready.remove(id);
            let parent = stack_parent.get(id).copied();
            let has_children = stack_children
                .get(id)
                .is_some_and(|children| !children.is_empty());

            let reason = if let Some(adjacent) = neighbors.get(id) {
                let degree = remaining.remove(id).unwrap_or(0);
                let evidence = adjacent
                    .values()
                    .map(|evidence| describe(evidence))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join("; ");
                for neighbor in adjacent.keys() {
                    if let Some(deg) = remaining.get_mut(neighbor) {
                        *deg -= 1;
                    }
                }
                let base = if degree == 0 {
                    format!("No remaining changes blocked; rehearsed conflicts: {evidence}.")
                } else {
                    format!("Blocks {degree} remaining change(s); rehearsed conflicts: {evidence}.")
                };
                if let Some(parent_id) = parent {
                    format!("{base} Ordered after stack parent {parent_id}.")
                } else {
                    base
                }
            } else if let Some(parent_id) = parent {
                format!(
                    "Ordered after stack parent {parent_id}; no conflicts with other rehearsed changes."
                )
            } else if has_children {
                "Stack parent ordered before dependent child changes; no conflicts with other rehearsed changes."
                    .into()
            } else {
                "No conflicts with other rehearsed changes; keep queue position.".into()
            };

            advice.ordered.push(OrderedChange {
                id: id.into(),
                reason,
            });

            if let Some(children) = stack_children.get(id) {
                for &child in children {
                    if let Some(deg) = in_degree.get_mut(child) {
                        *deg -= 1;
                        if *deg == 0 {
                            ready.insert(child);
                        }
                    }
                }
            }
        }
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
            parent_id: None,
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
            advice.ordered.is_empty() && advice.combine.is_empty() && advice.unrehearsed.is_empty()
        );
        assert_eq!(count_repairs([], &graph), RepairCounts::default());
    }

    #[test]
    fn orders_linear_stack_parent_before_child_even_when_child_is_earlier_in_queue() {
        let mut child = change("pr-2", 0);
        child.parent_id = Some("pr-1".into());
        let mut grandchild = change("pr-3", 1);
        grandchild.parent_id = Some("pr-2".into());
        let parent = change("pr-1", 2);

        let advice = suggest_landing_order(&[child, grandchild, parent], &ConflictGraph::default());
        let ordered: Vec<_> = advice.ordered.iter().map(|row| row.id.as_str()).collect();
        assert_eq!(ordered, ["pr-1", "pr-2", "pr-3"]);
        assert!(advice.ordered[1].reason.contains("stack parent pr-1"));
        assert!(advice.ordered[2].reason.contains("stack parent pr-2"));
        assert!(advice.unrehearsed.is_empty());
    }

    #[test]
    fn orders_branching_stack_parent_before_all_children() {
        let mut child_a = change("pr-a", 0);
        child_a.parent_id = Some("pr-root".into());
        let mut child_b = change("pr-b", 1);
        child_b.parent_id = Some("pr-root".into());
        let root = change("pr-root", 2);

        let advice = suggest_landing_order(&[child_a, child_b, root], &ConflictGraph::default());
        let ordered: Vec<_> = advice.ordered.iter().map(|row| row.id.as_str()).collect();
        assert_eq!(ordered, ["pr-root", "pr-a", "pr-b"]);
        assert!(advice.unrehearsed.is_empty());
    }

    #[test]
    fn marks_stack_dependency_cycle_and_descendants_as_unrehearsed() {
        let mut a = change("pr-a", 0);
        a.parent_id = Some("pr-b".into());
        let mut b = change("pr-b", 1);
        b.parent_id = Some("pr-a".into());
        let mut c = change("pr-c", 2);
        c.parent_id = Some("pr-b".into());
        let independent = change("pr-ok", 3);

        let advice = suggest_landing_order(&[a, b, c, independent], &ConflictGraph::default());
        let ordered: Vec<_> = advice.ordered.iter().map(|row| row.id.as_str()).collect();
        assert_eq!(ordered, ["pr-ok"]);
        let unrehearsed: Vec<_> = advice
            .unrehearsed
            .iter()
            .map(|row| row.id.as_str())
            .collect();
        assert_eq!(unrehearsed, ["pr-a", "pr-b", "pr-c"]);
        assert!(
            advice
                .unrehearsed
                .iter()
                .all(|row| row.reason.contains("cycle"))
        );
    }

    #[test]
    fn marks_child_of_unrehearsed_parent_as_unrehearsed() {
        let parent = ChangeInput {
            rehearsal: RehearsalState::NotRehearsed {
                reason: "timed out".into(),
            },
            ..change("pr-1", 0)
        };
        let mut child = change("pr-2", 1);
        child.parent_id = Some("pr-1".into());

        let advice = suggest_landing_order(&[parent, child], &ConflictGraph::default());
        assert!(advice.ordered.is_empty());
        assert_eq!(advice.unrehearsed.len(), 2);
        assert_eq!(advice.unrehearsed[0].id, "pr-1");
        assert_eq!(advice.unrehearsed[1].id, "pr-2");
        assert!(
            advice.unrehearsed[1]
                .reason
                .contains("Parent change pr-1 is not rehearsed")
        );
    }
}
