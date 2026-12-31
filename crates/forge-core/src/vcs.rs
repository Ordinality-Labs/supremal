use alloc::collections::{BTreeMap, BTreeSet, btree_map::Entry};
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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackedChange {
    pub change_id: Option<String>,
    pub head: String,
    pub revisions: Vec<RevisionRecord>,
    pub agent_run_ids: Vec<String>,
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
            }
        }
    }
    groups
        .into_iter()
        .map(|revisions| {
            let predecessors: BTreeSet<_> =
                revisions.iter().flat_map(|r| &r.predecessors).collect();
            let head = revisions
                .iter()
                .find(|r| !predecessors.contains(&r.revision))
                .unwrap_or(&revisions[0])
                .revision
                .clone();
            let agent_run_ids = revisions
                .iter()
                .filter_map(|r| r.agent_run_id.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            TrackedChange {
                change_id: revisions[0].change_id.clone(),
                head,
                revisions,
                agent_run_ids,
            }
        })
        .collect()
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
}
