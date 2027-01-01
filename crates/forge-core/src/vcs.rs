use alloc::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VcsKind {
    Git,
    ColocatedOrdinality,
    Jujutsu,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevisionRecord {
    pub revision: String,
    pub change_id: Option<String>,
    pub predecessors: Vec<String>,
    pub parents: Vec<String>,
    pub agent_run_id: Option<String>,
    pub published_remotes: Vec<String>,
    pub description: String,
    pub conflicted: bool,
    pub divergent: bool,
    pub has_local_bookmark: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackedChange {
    pub change_id: Option<String>,
    pub head: String,
    pub heads: Vec<String>,
    pub divergent: bool,
    pub has_conflicts: bool,
    pub revisions: Vec<RevisionRecord>,
    pub agent_run_ids: Vec<String>,
    pub parent_changes: Vec<String>,
}

/// Records are supplied newest first. Prefer a revision that has not been rewritten by
/// another record, using input order to break ties between divergent heads.
/// Records from a log and an evolution history can supply different fields for the same revision.
pub fn track_changes(revisions: &[RevisionRecord]) -> Vec<TrackedChange> {
    let mut groups = Vec::<Vec<RevisionRecord>>::new();
    let mut indices = BTreeMap::new();
    let mut revision_indices = BTreeMap::new();
    for record in revisions {
        let key = match &record.change_id {
            Some(id) => (true, id),
            None => (false, &record.revision),
        };
        let index = *indices.entry(key).or_insert_with(|| {
            groups.push(Vec::new());
            groups.len() - 1
        });
        let group = &mut groups[index];
        match revision_indices.entry((index, record.revision.as_str())) {
            Entry::Vacant(entry) => {
                entry.insert(group.len());
                group.push(record.clone());
            }
            Entry::Occupied(entry) => {
                let revision = &mut group[*entry.get()];
                if revision.predecessors.is_empty() {
                    revision.predecessors.clone_from(&record.predecessors);
                }
                if revision.parents.is_empty() {
                    revision.parents.clone_from(&record.parents);
                }
                if revision.agent_run_id.is_none() {
                    revision.agent_run_id.clone_from(&record.agent_run_id);
                }
                if revision.published_remotes.is_empty() {
                    revision
                        .published_remotes
                        .clone_from(&record.published_remotes);
                }
                if revision.description.is_empty() {
                    revision.description.clone_from(&record.description);
                }
                revision.conflicted |= record.conflicted;
                revision.divergent |= record.divergent;
                revision.has_local_bookmark |= record.has_local_bookmark;
            }
        }
    }
    let mut tracked: Vec<TrackedChange> = groups
        .into_iter()
        .map(|revisions| {
            let predecessors: BTreeSet<_> =
                revisions.iter().flat_map(|r| &r.predecessors).collect();
            let mut heads: Vec<_> = revisions
                .iter()
                .filter(|r| !predecessors.contains(&r.revision))
                .map(|r| r.revision.clone())
                .collect();
            if heads.is_empty() {
                heads.push(revisions[0].revision.clone());
            }
            let agent_run_ids = revisions
                .iter()
                .filter_map(|r| r.agent_run_id.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            TrackedChange {
                change_id: revisions[0].change_id.clone(),
                head: heads[0].clone(),
                divergent: heads.len() > 1 || revisions.iter().any(|r| r.divergent),
                has_conflicts: revisions.iter().any(|r| r.conflicted),
                heads,
                revisions,
                agent_run_ids,
                parent_changes: Vec::new(),
            }
        })
        .collect();

    let mut rev_to_change: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for (idx, change) in tracked.iter().enumerate() {
        let canonical = change
            .change_id
            .clone()
            .unwrap_or_else(|| change.head.clone());
        for rev in &change.revisions {
            rev_to_change
                .entry(rev.revision.clone())
                .or_insert_with(|| (idx, canonical.clone()));
        }
    }

    for (idx, item) in tracked.iter_mut().enumerate() {
        let head_set: BTreeSet<String> = item.heads.iter().cloned().collect();
        let mut parents = BTreeSet::new();
        for rev in &item.revisions {
            if !head_set.contains(&rev.revision) {
                continue;
            }
            for parent_oid in &rev.parents {
                if let Some((parent_idx, parent_key)) = rev_to_change.get(parent_oid)
                    && *parent_idx != idx
                {
                    parents.insert(parent_key.clone());
                }
            }
        }
        item.parent_changes = parents.into_iter().collect();
    }

    tracked
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsupportedOperation {
    pub operation: String,
    pub reason: String,
}

pub fn unsupported_operations(kind: VcsKind) -> Vec<UnsupportedOperation> {
    let operations: &[(&str, &str)] = match kind {
        VcsKind::Git => &[
            ("agent_runs", "Git does not expose Ordinality agent runs."),
            (
                "explain_undo",
                "Git does not expose Ordinality undo metadata.",
            ),
            (
                "native_rehearsal",
                "The Git adapter uses the shared Git rehearsal engine.",
            ),
        ],
        VcsKind::ColocatedOrdinality => &[],
        VcsKind::Jujutsu => &[
            (
                "agent_runs",
                "Jujutsu does not expose Ordinality agent runs.",
            ),
            (
                "explain_undo",
                "Jujutsu does not expose Ordinality undo metadata.",
            ),
            (
                "mutating_working_copy_or_oplog",
                "Supremal only reads Jujutsu workspaces.",
            ),
            (
                "native_jj_rehearsal",
                "Supremal rehearses through the Git backend.",
            ),
        ],
    };
    operations
        .iter()
        .map(|&(operation, reason)| UnsupportedOperation {
            operation: operation.into(),
            reason: reason.into(),
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitBackendLoss {
    pub kind: String,
    pub message: String,
}

pub fn describe_git_backend_losses(
    changes: &[TrackedChange],
    standalone: bool,
) -> Vec<GitBackendLoss> {
    let mut losses = Vec::new();
    let mut add = |kind: &str, message: &str| {
        losses.push(GitBackendLoss {
            kind: kind.into(),
            message: message.into(),
        });
    };
    if changes.iter().any(|change| change.has_conflicts) {
        add(
            "stored_conflicts",
            "Git rehearsal and trunk checks do not interpret conflicts stored in Jujutsu commits.",
        );
    }
    if changes.iter().any(|change| change.divergent) {
        add(
            "divergent_changes",
            "Git treats divergent revisions as separate commits, not heads of the same Jujutsu change.",
        );
    }
    if changes.iter().any(|change| {
        change.revisions.iter().any(|revision| {
            change.heads.contains(&revision.revision)
                && revision.revision.bytes().any(|b| b != b'0')
                && !revision.has_local_bookmark
                && revision.published_remotes.is_empty()
        })
    }) {
        add(
            "unbookmarked_revisions",
            "Git branch discovery can omit unbookmarked revisions, including working-copy commits; use explicit commit IDs.",
        );
    }
    if standalone {
        add(
            "standalone_git_store",
            "Git runs against the standalone backend, not the Jujutsu workspace; unsnapshotted working-copy changes are excluded.",
        );
    }
    losses
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeLinkSuggestion {
    pub jj_change_id: String,
    pub existing_change_id: Option<String>,
    pub existing_head: String,
    pub question: String,
    pub reason: String,
}

pub fn suggest_change_links(
    jj_changes: &[TrackedChange],
    existing_changes: &[TrackedChange],
) -> Vec<ChangeLinkSuggestion> {
    let mut suggestions = Vec::new();
    for jj in jj_changes {
        let Some(jj_change_id) = &jj.change_id else {
            continue;
        };
        let revisions: BTreeSet<_> = jj.revisions.iter().map(|r| &r.revision).collect();
        for existing in existing_changes {
            if existing.change_id == jj.change_id {
                continue;
            }
            let reason = if existing
                .revisions
                .iter()
                .any(|r| revisions.contains(&r.revision))
            {
                "They share a revision ID."
            } else if jj.revisions.iter().any(|left| {
                !left.description.trim().is_empty()
                    && existing.revisions.iter().any(|right| {
                        left.description == right.description && left.parents == right.parents
                    })
            }) {
                "They have the same non-empty description and parents."
            } else {
                continue;
            };
            let target = existing.change_id.as_deref().unwrap_or(&existing.head);
            suggestions.push(ChangeLinkSuggestion {
                jj_change_id: jj_change_id.clone(),
                existing_change_id: existing.change_id.clone(),
                existing_head: existing.head.clone(),
                question: format!(
                    "Link Jujutsu change {jj_change_id} to existing change {target}?"
                ),
                reason: reason.into(),
            });
        }
    }
    suggestions
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RehearsalOutcome {
    Clean,
    Conflict { paths: Vec<String> },
    Error { message: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairVerdict {
    pub left: String,
    pub right: String,
    pub outcome: RehearsalOutcome,
}

impl PairVerdict {
    pub fn unordered_key(&self) -> (&str, &str) {
        let (left, right) = (self.left.as_str(), self.right.as_str());
        if left <= right {
            (left, right)
        } else {
            (right, left)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisagreementKind {
    GitCleanVcsConflict,
    GitConflictVcsClean,
    ConflictPathsDiffer,
    EngineError,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RehearsalDisagreement {
    pub left: String,
    pub right: String,
    pub vcs_engine: String,
    pub kind: DisagreementKind,
    pub git: RehearsalOutcome,
    pub vcs: RehearsalOutcome,
}

pub fn compare_rehearsal_outcomes(
    git: &[PairVerdict],
    vcs_engine: &str,
    vcs: &[PairVerdict],
) -> Vec<RehearsalDisagreement> {
    use DisagreementKind::*;
    use RehearsalOutcome::*;
    let by_pair: BTreeMap<_, _> = vcs
        .iter()
        .map(|row| (row.unordered_key(), &row.outcome))
        .collect();
    git.iter()
        .filter_map(|row| {
            let vcs = *by_pair.get(&row.unordered_key())?;
            let kind = match (&row.outcome, vcs) {
                (Error { .. }, _) | (_, Error { .. }) => EngineError,
                (Clean, Conflict { .. }) => GitCleanVcsConflict,
                (Conflict { .. }, Clean) => GitConflictVcsClean,
                (Conflict { paths: a }, Conflict { paths: b })
                    if a.iter().collect::<BTreeSet<_>>() != b.iter().collect::<BTreeSet<_>>() =>
                {
                    ConflictPathsDiffer
                }
                _ => return None,
            };
            Some(RehearsalDisagreement {
                left: row.left.clone(),
                right: row.right.clone(),
                vcs_engine: vcs_engine.into(),
                kind,
                git: row.outcome.clone(),
                vcs: vcs.clone(),
            })
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentRunLink {
    pub run_id: String,
    pub status: String,
    pub workload: Option<String>,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub undone: bool,
    pub changed_paths: Vec<String>,
    pub revisions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndoLocalAction {
    pub path: String,
    pub action: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreversiblePublishedEffect {
    pub revision: String,
    pub change_id: Option<String>,
    pub remotes: Vec<String>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndoExplanation {
    pub run_id: Option<String>,
    pub dry_run: bool,
    pub reversible_local: Vec<UndoLocalAction>,
    pub not_reversible_published: Vec<UnreversiblePublishedEffect>,
}

pub fn explain_undo(
    run_id: Option<&str>,
    dry_run: bool,
    local_actions: Vec<UndoLocalAction>,
    revisions: &[RevisionRecord],
) -> UndoExplanation {
    let not_reversible_published = revisions
        .iter()
        .filter(|r| !r.published_remotes.is_empty())
        .map(|r| UnreversiblePublishedEffect {
            revision: r.revision.clone(),
            change_id: r.change_id.clone(),
            remotes: r.published_remotes.clone(),
            reason:
                "Already published; a local ord undo cannot reverse this revision on its remotes."
                    .into(),
        })
        .collect();
    UndoExplanation {
        run_id: run_id.map(String::from),
        dry_run,
        reversible_local: local_actions,
        not_reversible_published,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn pair(i: usize, reverse: bool, outcome: RehearsalOutcome) -> PairVerdict {
        let a = alloc::format!("head-{i}");
        let b = "other".into();
        let (left, right) = if reverse { (b, a) } else { (a, b) };
        PairVerdict {
            left,
            right,
            outcome,
        }
    }

    fn conflict(paths: &[&str]) -> RehearsalOutcome {
        RehearsalOutcome::Conflict {
            paths: paths.iter().map(|p| (*p).into()).collect(),
        }
    }

    #[test]
    fn compares_matching_pairs_and_path_sets() {
        use RehearsalOutcome::{Clean, Error};
        let git = [
            pair(0, false, Clean),
            pair(1, false, conflict(&["a"])),
            pair(2, false, conflict(&["a", "b"])),
            pair(3, false, conflict(&["a", "b"])),
            pair(4, false, Clean),
            pair(5, false, Clean),
        ];
        let ord = [
            pair(0, true, conflict(&["a"])),
            pair(1, true, Clean),
            pair(2, true, conflict(&["b"])),
            pair(3, true, conflict(&["b", "a", "a"])),
            pair(
                4,
                true,
                Error {
                    message: "unavailable".into(),
                },
            ),
        ];
        let disagreements = compare_rehearsal_outcomes(&git, "ord", &ord);
        assert_eq!(
            disagreements.iter().map(|d| d.kind).collect::<Vec<_>>(),
            [
                DisagreementKind::GitCleanVcsConflict,
                DisagreementKind::GitConflictVcsClean,
                DisagreementKind::ConflictPathsDiffer,
                DisagreementKind::EngineError,
            ]
        );
        assert_eq!(disagreements[0].vcs_engine, "ord");
        assert!(compare_rehearsal_outcomes(&[], "ord", &ord).is_empty());
    }

    #[test]
    fn rewrite_lineage_selects_head_even_when_predecessor_is_first() {
        let old = RevisionRecord {
            revision: "old".into(),
            change_id: Some("change".into()),
            agent_run_id: Some("agent".into()),
            ..RevisionRecord::default()
        };
        let new = RevisionRecord {
            revision: "new".into(),
            predecessors: vec!["old".into()],
            ..old.clone()
        };
        let git = RevisionRecord {
            revision: "change".into(),
            ..RevisionRecord::default()
        };
        let tracked = track_changes(&[old.clone(), new.clone(), git]);
        assert_eq!(tracked.len(), 2);
        assert_eq!(tracked[0].head, "new");
        assert_eq!(tracked[0].revisions, [old, new]);
        assert_eq!(tracked[0].agent_run_ids, ["agent"]);
        assert_eq!(tracked[1].head, "change");
        assert_eq!(tracked[1].change_id, None);
        assert!(track_changes(&[]).is_empty());
    }

    fn jj(revision: &str) -> RevisionRecord {
        RevisionRecord {
            revision: revision.into(),
            change_id: Some("jj-change".into()),
            ..RevisionRecord::default()
        }
    }

    #[test]
    fn tracks_all_heads_and_preserves_duplicate_jj_metadata() {
        let old = jj("old");
        let left = RevisionRecord {
            predecessors: vec!["old".into()],
            ..jj("left")
        };
        let right = RevisionRecord {
            predecessors: vec!["old".into()],
            ..jj("right")
        };
        let copy = RevisionRecord {
            conflicted: true,
            divergent: true,
            has_local_bookmark: true,
            ..jj("left")
        };
        let tracked = track_changes(&[old, left, right, copy.clone()]);
        let change = &tracked[0];
        assert_eq!(change.head, "left");
        assert_eq!(change.heads, ["left", "right"]);
        assert!(change.divergent);
        assert!(change.has_conflicts);
        assert!(change.revisions[1].has_local_bookmark);
        assert_eq!(change.revisions[1].predecessors, ["old"]);
        assert!(track_changes(&[copy])[0].divergent);
        assert!(!track_changes(&[jj("only")])[0].divergent);

        let cycle = RevisionRecord {
            predecessors: vec!["cycle".into()],
            ..jj("cycle")
        };
        assert_eq!(track_changes(&[cycle])[0].heads, ["cycle"]);
    }

    #[test]
    fn explains_backend_losses_and_unsupported_operations() {
        assert!(describe_git_backend_losses(&[], false).is_empty());
        assert_eq!(
            describe_git_backend_losses(&[], true)[0].kind,
            "standalone_git_store"
        );
        let tracked = track_changes(&[RevisionRecord {
            conflicted: true,
            divergent: true,
            ..jj("head")
        }]);
        let losses = describe_git_backend_losses(&tracked, true);
        assert_eq!(
            losses
                .iter()
                .map(|loss| loss.kind.as_str())
                .collect::<Vec<_>>(),
            [
                "stored_conflicts",
                "divergent_changes",
                "unbookmarked_revisions",
                "standalone_git_store"
            ]
        );
        let tracked = track_changes(&[
            RevisionRecord {
                has_local_bookmark: true,
                ..jj("bookmarked")
            },
            RevisionRecord {
                change_id: Some("root-change".into()),
                ..jj("0000000000000000000000000000000000000000")
            },
        ]);
        assert!(describe_git_backend_losses(&tracked, false).is_empty());
        let unsupported = unsupported_operations(VcsKind::Jujutsu);
        assert_eq!(unsupported.len(), 4);
        assert!(
            unsupported
                .iter()
                .any(|item| item.operation == "mutating_working_copy_or_oplog")
        );
        assert!(unsupported.iter().all(|item| !item.reason.is_empty()));
        assert!(!unsupported_operations(VcsKind::Git).is_empty());
        assert!(unsupported_operations(VcsKind::ColocatedOrdinality).is_empty());
    }

    #[test]
    fn proposes_links_only_when_there_is_evidence_and_ids_differ() {
        let left = RevisionRecord {
            description: "Fix the check".into(),
            parents: vec!["base".into()],
            ..jj("shared")
        };
        let source = track_changes(core::slice::from_ref(&left));
        let existing = track_changes(&[
            left.clone(),
            RevisionRecord {
                change_id: None,
                description: "Another title".into(),
                ..left.clone()
            },
            RevisionRecord {
                revision: "similar".into(),
                change_id: Some("other-change".into()),
                ..left.clone()
            },
            RevisionRecord {
                revision: "different-parent".into(),
                parents: vec!["unrelated".into()],
                change_id: None,
                ..left
            },
        ]);
        let before = existing.clone();
        let links = suggest_change_links(&source, &existing);
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].existing_head, "shared");
        assert_eq!(links[0].existing_change_id, None);
        assert_eq!(links[1].existing_change_id.as_deref(), Some("other-change"));
        assert_ne!(links[0].reason, links[1].reason);
        assert!(links.iter().all(|link| link.question.ends_with('?')));
        assert_eq!(source[0].change_id.as_deref(), Some("jj-change"));
        assert_eq!(existing, before);
        assert!(suggest_change_links(&source, &[]).is_empty());
        assert!(
            suggest_change_links(
                &track_changes(&[jj("empty")]),
                &track_changes(&[RevisionRecord {
                    revision: "different".into(),
                    ..RevisionRecord::default()
                }])
            )
            .is_empty()
        );
    }

    #[test]
    fn distinguishes_local_actions_from_published_effects() {
        let local = UndoLocalAction {
            path: "file".into(),
            action: "restore".into(),
        };
        let revision = RevisionRecord {
            revision: "published".into(),
            published_remotes: vec!["origin".into()],
            ..RevisionRecord::default()
        };
        let explained = explain_undo(
            Some("agent"),
            true,
            vec![local.clone()],
            &[RevisionRecord::default(), revision],
        );
        assert_eq!(explained.run_id.as_deref(), Some("agent"));
        assert!(explained.dry_run);
        assert_eq!(explained.reversible_local, [local]);
        assert_eq!(explained.not_reversible_published.len(), 1);
        assert_eq!(explained.not_reversible_published[0].revision, "published");
        assert_eq!(explained.not_reversible_published[0].remotes, ["origin"]);
        assert!(
            explain_undo(None, true, vec![], &[])
                .not_reversible_published
                .is_empty()
        );
    }

    #[test]
    fn track_changes_preserves_parent_child_dependency_edges() {
        let base = RevisionRecord {
            revision: "rev-1".into(),
            change_id: Some("chg-1".into()),
            parents: vec!["trunk".into()],
            ..RevisionRecord::default()
        };
        let mid = RevisionRecord {
            revision: "rev-2".into(),
            change_id: Some("chg-2".into()),
            parents: vec!["rev-1".into()],
            ..RevisionRecord::default()
        };
        let tip_a = RevisionRecord {
            revision: "rev-3a".into(),
            change_id: Some("chg-3a".into()),
            parents: vec!["rev-2".into()],
            ..RevisionRecord::default()
        };
        let tip_b = RevisionRecord {
            revision: "rev-3b".into(),
            change_id: None,
            parents: vec!["rev-2".into()],
            ..RevisionRecord::default()
        };
        let tracked = track_changes(&[tip_b, tip_a, mid, base]);
        assert_eq!(tracked[0].head, "rev-3b");
        assert_eq!(tracked[0].parent_changes, ["chg-2"]);
        assert_eq!(tracked[1].change_id.as_deref(), Some("chg-3a"));
        assert_eq!(tracked[1].parent_changes, ["chg-2"]);
        assert_eq!(tracked[2].change_id.as_deref(), Some("chg-2"));
        assert_eq!(tracked[2].parent_changes, ["chg-1"]);
        assert_eq!(tracked[3].change_id.as_deref(), Some("chg-1"));
        assert!(tracked[3].parent_changes.is_empty());
    }
}
