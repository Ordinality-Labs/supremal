//! Pure, `#![no_std]` passive stack graph reconstruction (R7.1).
//!
//! Reconstructs parent-child stacks deterministically from forge proposal
//! branch references (`base_ref` -> `head_ref`), corroborated by local VCS
//! revision parent OIDs when available. Missing or ambiguous matches are
//! treated as unknown rather than guessed.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Proposal metadata used to reconstruct passive stack dependencies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StackProposalInput {
    pub id: String,
    pub base_ref: String,
    pub head_ref: Option<String>,
    pub head_oid: Option<String>,
    pub parent_oids: Vec<String>,
    pub state: String,
    pub title: String,
}

impl StackProposalInput {
    /// Returns true when the proposal is considered open for stack reconstruction.
    /// An empty state is treated as open so callers without state strings still work.
    pub fn is_open(&self) -> bool {
        self.state.is_empty()
            || self.state.eq_ignore_ascii_case("open")
            || self.state.eq_ignore_ascii_case("opened")
    }
}

/// Evidence supporting a reconstructed parent-child edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkEvidence {
    BranchRef,
    LocalParent,
    BranchRefAndLocalParent,
}

impl LinkEvidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BranchRef => "branch_ref",
            Self::LocalParent => "local_parent",
            Self::BranchRefAndLocalParent => "branch_ref_and_local_parent",
        }
    }
}

/// Ambiguous parent match left unresolved rather than guessed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmbiguousLink {
    pub child_id: String,
    pub base_ref: String,
    pub candidates: Vec<String>,
}

/// One node in a reconstructed stack, ordered bottom-to-top from trunk to tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackNode {
    pub id: String,
    pub parent_id: Option<String>,
    pub children: Vec<String>,
    pub depth: usize,
    pub evidence: Option<LinkEvidence>,
}

/// First-class reconstructed stack record (R7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackRecord {
    pub id: String,
    pub root_id: String,
    pub base_ref: String,
    /// Member proposal IDs in deterministic bottom-to-top topological order.
    pub members: Vec<String>,
    pub nodes: Vec<StackNode>,
}

/// Complete passive stack reconstruction output.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StackGraph {
    /// Multi-proposal stacks ordered deterministically by root ID.
    pub stacks: Vec<StackRecord>,
    /// Detected dependency cycles (each cycle lists member IDs deterministically).
    pub cycles: Vec<Vec<String>>,
    /// Proposals whose base branch matched multiple open proposals without unique corroboration.
    pub ambiguous: Vec<AmbiguousLink>,
    /// Open proposals with no parent and no children.
    pub standalone: Vec<String>,
}

/// Reconstruct parent-child stacks passively and deterministically from open proposals.
///
/// Rules:
/// - Only open proposals participate.
/// - A proposal's `base_ref` matching a unique open proposal's `head_ref` links child -> parent.
/// - If `parent.head_oid` is also present in `child.parent_oids`, the evidence is upgraded to
///   [`LinkEvidence::BranchRefAndLocalParent`].
/// - If `base_ref` matches multiple open proposals, local `parent_oids` corroboration is used
///   only when it uniquely identifies one candidate; otherwise the link is recorded in
///   [`StackGraph::ambiguous`] and treated as unknown.
/// - If `base_ref` matches no open proposal, a unique local `parent_oids` match to another open
///   proposal's `head_oid` links child -> parent with [`LinkEvidence::LocalParent`].
/// - Cycles are detected explicitly and never silently dropped.
pub fn build_stack_graph(proposals: &[StackProposalInput]) -> StackGraph {
    let mut open: Vec<&StackProposalInput> = proposals
        .iter()
        .filter(|p| !p.id.trim().is_empty() && p.is_open())
        .collect();
    open.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    open.dedup_by(|a, b| a.id == b.id);

    let by_id: BTreeMap<&str, &StackProposalInput> =
        open.iter().map(|p| (p.id.as_str(), *p)).collect();

    let mut by_head_ref: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut by_head_oid: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for p in &open {
        if let Some(head_ref) = p.head_ref.as_deref().filter(|s| !s.is_empty()) {
            by_head_ref.entry(head_ref).or_default().push(p.id.as_str());
        }
        if let Some(head_oid) = p.head_oid.as_deref().filter(|s| !s.is_empty()) {
            by_head_oid.entry(head_oid).or_default().push(p.id.as_str());
        }
    }

    let mut parent_of: BTreeMap<&str, (&str, LinkEvidence)> = BTreeMap::new();
    let mut ambiguous: Vec<AmbiguousLink> = Vec::new();

    for p in &open {
        let local_matches: BTreeSet<&str> = p
            .parent_oids
            .iter()
            .filter_map(|oid| by_head_oid.get(oid.as_str()))
            .flat_map(|ids| ids.iter().copied())
            .filter(|&cand| cand != p.id.as_str())
            .collect();

        let ref_candidates: Vec<&str> = if p.base_ref.is_empty() {
            Vec::new()
        } else {
            by_head_ref
                .get(p.base_ref.as_str())
                .map(|ids| {
                    ids.iter()
                        .copied()
                        .filter(|&cand| cand != p.id.as_str())
                        .collect()
                })
                .unwrap_or_default()
        };

        match ref_candidates.as_slice() {
            [parent] => {
                let evidence = if local_matches.contains(parent) {
                    LinkEvidence::BranchRefAndLocalParent
                } else {
                    LinkEvidence::BranchRef
                };
                parent_of.insert(p.id.as_str(), (*parent, evidence));
            }
            many if many.len() > 1 => {
                let corroborated: Vec<&str> = many
                    .iter()
                    .copied()
                    .filter(|cand| local_matches.contains(cand))
                    .collect();
                if corroborated.len() == 1 {
                    parent_of.insert(
                        p.id.as_str(),
                        (corroborated[0], LinkEvidence::BranchRefAndLocalParent),
                    );
                } else {
                    ambiguous.push(AmbiguousLink {
                        child_id: p.id.clone(),
                        base_ref: p.base_ref.clone(),
                        candidates: many.iter().map(|id| String::from(*id)).collect(),
                    });
                }
            }
            _ => {
                if local_matches.len() == 1 {
                    let parent = *local_matches.iter().next().expect("one local match");
                    parent_of.insert(p.id.as_str(), (parent, LinkEvidence::LocalParent));
                } else if local_matches.len() > 1 {
                    ambiguous.push(AmbiguousLink {
                        child_id: p.id.clone(),
                        base_ref: p.base_ref.clone(),
                        candidates: local_matches.iter().map(|id| String::from(*id)).collect(),
                    });
                }
            }
        }
    }

    // Detect cycles: walk parent pointers from each node (each node has at most one parent).
    let mut in_cycle_component: BTreeSet<&str> = BTreeSet::new();
    let mut seen_cycles: BTreeSet<Vec<String>> = BTreeSet::new();
    for p in &open {
        let mut path: Vec<&str> = Vec::new();
        let mut index_by_node: BTreeMap<&str, usize> = BTreeMap::new();
        let mut cur = p.id.as_str();
        loop {
            if let Some(&start) = index_by_node.get(cur) {
                let mut cycle: Vec<String> =
                    path[start..].iter().map(|id| String::from(*id)).collect();
                // Canonicalize cycle rotation to start at its lexicographically smallest ID.
                if let Some((min_pos, _)) = cycle.iter().enumerate().min_by(|a, b| a.1.cmp(b.1)) {
                    cycle.rotate_left(min_pos);
                }
                seen_cycles.insert(cycle);
                for &member in &path {
                    in_cycle_component.insert(member);
                }
                break;
            }
            index_by_node.insert(cur, path.len());
            path.push(cur);
            match parent_of.get(cur) {
                Some(&(parent, _)) => cur = parent,
                None => break,
            }
        }
    }

    let mut children_of: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (&child, &(parent, _)) in &parent_of {
        if in_cycle_component.contains(child) || in_cycle_component.contains(parent) {
            continue;
        }
        children_of.entry(parent).or_default().push(child);
    }
    for kids in children_of.values_mut() {
        kids.sort_unstable();
    }

    let mut stacks = Vec::new();
    let mut standalone = Vec::new();

    for p in &open {
        let id = p.id.as_str();
        if in_cycle_component.contains(id) || parent_of.contains_key(id) {
            continue;
        }
        // `id` is a root node. Traverse bottom-to-top (BFS by depth, deterministic by ID).
        let mut nodes = Vec::new();
        let mut members = Vec::new();
        let mut frontier: Vec<(&str, usize)> = alloc::vec![(id, 0)];
        while !frontier.is_empty() {
            frontier.sort_unstable_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(b.0)));
            let mut next_frontier = Vec::new();
            for (node_id, depth) in frontier {
                let kids = children_of.get(node_id).cloned().unwrap_or_default();
                let (parent_id, evidence) = parent_of
                    .get(node_id)
                    .map(|&(pid, ev)| (Some(String::from(pid)), Some(ev)))
                    .unwrap_or((None, None));
                for &kid in &kids {
                    next_frontier.push((kid, depth + 1));
                }
                members.push(String::from(node_id));
                nodes.push(StackNode {
                    id: String::from(node_id),
                    parent_id,
                    children: kids.into_iter().map(String::from).collect(),
                    depth,
                    evidence,
                });
            }
            frontier = next_frontier;
        }

        if members.len() > 1 {
            stacks.push(StackRecord {
                id: format!("stack:{}", id),
                root_id: String::from(id),
                base_ref: by_id[id].base_ref.clone(),
                members,
                nodes,
            });
        } else {
            standalone.push(String::from(id));
        }
    }

    StackGraph {
        stacks,
        cycles: seen_cycles.into_iter().collect(),
        ambiguous,
        standalone,
    }
}

/// Position of a change within a known stack (bottom-to-top).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackMembership {
    pub stack_id: String,
    pub root_id: String,
    pub position: usize,
    pub total: usize,
    pub parent_id: Option<String>,
}

/// Map each member ID in `stacks` to its stack membership metadata.
pub fn index_stack_memberships(stacks: &[StackRecord]) -> BTreeMap<String, StackMembership> {
    let mut map = BTreeMap::new();
    for stack in stacks {
        let total = stack.members.len();
        let parent_map: BTreeMap<&str, Option<&str>> = stack
            .nodes
            .iter()
            .map(|n| (n.id.as_str(), n.parent_id.as_deref()))
            .collect();
        for (position, member) in stack.members.iter().enumerate() {
            let parent_id = parent_map
                .get(member.as_str())
                .and_then(|p| *p)
                .map(String::from);
            map.insert(
                member.clone(),
                StackMembership {
                    stack_id: stack.id.clone(),
                    root_id: stack.root_id.clone(),
                    position,
                    total,
                    parent_id,
                },
            );
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn pr(id: &str, base: &str, head: Option<&str>) -> StackProposalInput {
        StackProposalInput {
            id: id.into(),
            base_ref: base.into(),
            head_ref: head.map(String::from),
            head_oid: None,
            parent_oids: Vec::new(),
            state: "open".into(),
            title: format!("PR {id}"),
        }
    }

    #[test]
    fn reconstructs_linear_three_pr_stack_bottom_to_top() {
        let proposals = [
            pr("pr-3", "feat/step-2", Some("feat/step-3")),
            pr("pr-1", "main", Some("feat/step-1")),
            pr("pr-2", "feat/step-1", Some("feat/step-2")),
            pr("pr-solo", "main", Some("chore/docs")),
        ];
        let graph = build_stack_graph(&proposals);
        assert_eq!(graph.stacks.len(), 1);
        assert_eq!(graph.stacks[0].id, "stack:pr-1");
        assert_eq!(graph.stacks[0].root_id, "pr-1");
        assert_eq!(graph.stacks[0].base_ref, "main");
        assert_eq!(graph.stacks[0].members, ["pr-1", "pr-2", "pr-3"]);
        assert_eq!(graph.stacks[0].nodes[0].depth, 0);
        assert_eq!(graph.stacks[0].nodes[1].depth, 1);
        assert_eq!(
            graph.stacks[0].nodes[1].evidence,
            Some(LinkEvidence::BranchRef)
        );
        assert_eq!(graph.stacks[0].nodes[2].depth, 2);
        assert_eq!(graph.standalone, ["pr-solo"]);
        assert!(graph.cycles.is_empty());
        assert!(graph.ambiguous.is_empty());
    }

    #[test]
    fn reconstructs_branching_stack_deterministically() {
        let proposals = [
            pr("pr-root", "main", Some("feat/base")),
            pr("pr-b", "feat/base", Some("feat/b")),
            pr("pr-a", "feat/base", Some("feat/a")),
            pr("pr-a2", "feat/a", Some("feat/a2")),
        ];
        let graph = build_stack_graph(&proposals);
        assert_eq!(graph.stacks.len(), 1);
        assert_eq!(
            graph.stacks[0].members,
            ["pr-root", "pr-a", "pr-b", "pr-a2"]
        );
        assert_eq!(graph.stacks[0].nodes[0].children, ["pr-a", "pr-b"]);
    }

    #[test]
    fn corroborates_and_disambiguates_with_local_parent_oids() {
        let mut p1 = pr("pr-1", "main", Some("shared-branch"));
        p1.head_oid = Some("oid-1".into());
        let mut p2 = pr("pr-2", "main", Some("shared-branch"));
        p2.head_oid = Some("oid-2".into());
        let mut child = pr("pr-3", "shared-branch", Some("feat/top"));
        child.parent_oids = vec!["oid-2".into()];

        let graph = build_stack_graph(&[p1, p2, child]);
        assert!(graph.ambiguous.is_empty());
        assert_eq!(graph.stacks.len(), 1);
        assert_eq!(graph.stacks[0].members, ["pr-2", "pr-3"]);
        assert_eq!(
            graph.stacks[0].nodes[1].evidence,
            Some(LinkEvidence::BranchRefAndLocalParent)
        );
        assert_eq!(graph.standalone, ["pr-1"]);
    }

    #[test]
    fn leaves_uncorroborated_ambiguous_branch_matches_as_unknown() {
        let p1 = pr("pr-1", "main", Some("dup"));
        let p2 = pr("pr-2", "main", Some("dup"));
        let child = pr("pr-3", "dup", Some("feat/top"));
        let graph = build_stack_graph(&[p1, p2, child]);
        assert!(graph.stacks.is_empty());
        assert_eq!(graph.ambiguous.len(), 1);
        assert_eq!(graph.ambiguous[0].child_id, "pr-3");
        assert_eq!(graph.ambiguous[0].candidates, ["pr-1", "pr-2"]);
        assert_eq!(graph.standalone, ["pr-1", "pr-2", "pr-3"]);
    }

    #[test]
    fn detects_dependency_cycles_explicitly() {
        let proposals = [
            pr("pr-a", "branch-b", Some("branch-a")),
            pr("pr-b", "branch-a", Some("branch-b")),
            pr("pr-child", "branch-b", Some("branch-c")),
        ];
        let graph = build_stack_graph(&proposals);
        assert!(graph.stacks.is_empty());
        assert_eq!(graph.cycles, vec![vec!["pr-a", "pr-b"]]);
    }
}
