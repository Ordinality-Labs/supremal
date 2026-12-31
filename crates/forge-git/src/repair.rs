//! Integrated local repair-candidate discovery and selection using
//! [`ManagedMirror`] and [`forge_core::culprit`].

use forge_core::culprit::{
    ChangedFilesStatus, MAX_REPAIR_CANDIDATES, OpenChangeRevision, PreparedRepairCandidates,
    RepairCandidate, RepairOutcome, RevisionTimeKey, compare_revision_newest_first, find_repair,
    prepare_repair_candidates as prepare_candidates_pure, touches_failing_file,
};
use forge_core::trunk::CheckVerdict;

use crate::{GitError, ManagedMirror, validate_safe_rev};

/// Metadata describing an open pull request head revision to consider as a
/// trunk repair candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenPrHead {
    pub pr_number: u64,
    pub head_oid: String,
    /// Commit timestamp of the head revision (preferred for newest-first order).
    pub committed_at: Option<String>,
    /// Proposal update timestamp (used only when `committed_at` is absent).
    pub updated_at: Option<String>,
}

/// Combined outcome of preparing open PR candidates from the local bare mirror
/// and testing them with [`forge_core::culprit::find_repair`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairSearchResult<'a> {
    pub outcome: RepairOutcome<&'a str>,
    pub prepared: PreparedRepairCandidates<&'a str>,
}

impl ManagedMirror {
    /// Order `open_prs` newest-first by revision commit timestamp (falling back
    /// to `updated_at` only when `committed_at` is absent), ensure candidate
    /// commits exist in the bare mirror (optionally fetching missing
    /// `refs/pull/<n>/head` refs from `fetch_remote`), compute merge-base
    /// changed files locally, and stop once [`MAX_REPAIR_CANDIDATES`] (20)
    /// matching candidates have been found.
    ///
    /// Missing local commits or failed fetches are recorded as
    /// [`ChangedFilesStatus::Unavailable`] so `prepared.complete` is `false`
    /// and callers never emit a false negative.
    pub fn prepare_repair_candidates<'a, S: AsRef<str>>(
        &self,
        trunk_commit: &str,
        open_prs: &'a [OpenPrHead],
        failing_files: &[S],
        fetch_remote: Option<&str>,
    ) -> Result<PreparedRepairCandidates<&'a str>, GitError> {
        validate_safe_rev("trunk_commit", trunk_commit)?;
        let trunk_oid = self.rev_parse(trunk_commit)?;

        let mut ordered: Vec<&'a OpenPrHead> = open_prs.iter().collect();
        ordered.sort_by(|a, b| {
            let ka = RevisionTimeKey {
                committed_at: a.committed_at.as_deref(),
                updated_at: a.updated_at.as_deref(),
                pr_number: a.pr_number,
            };
            let kb = RevisionTimeKey {
                committed_at: b.committed_at.as_deref(),
                updated_at: b.updated_at.as_deref(),
                pr_number: b.pr_number,
            };
            compare_revision_newest_first(&ka, &kb)
        });

        let mut revisions = Vec::with_capacity(ordered.len());
        let mut matching_count = 0_usize;

        for pr in ordered {
            if matching_count >= MAX_REPAIR_CANDIDATES {
                break;
            }

            let status = self.resolve_candidate_changed_files(&trunk_oid, pr, fetch_remote);
            if let ChangedFilesStatus::Known(ref paths) = status
                && touches_failing_file(paths, failing_files)
            {
                matching_count += 1;
            }

            revisions.push(OpenChangeRevision {
                pr_number: pr.pr_number,
                revision: pr.head_oid.as_str(),
                committed_at: pr.committed_at.clone(),
                updated_at: pr.updated_at.clone(),
                changed_files: status,
            });
        }

        Ok(prepare_candidates_pure(&revisions, failing_files))
    }

    /// Prepare repair candidates from the local bare mirror and run
    /// [`forge_core::culprit::find_repair`] over them.
    pub fn find_repair_candidate<'a, S, F>(
        &self,
        trunk_commit: &str,
        open_prs: &'a [OpenPrHead],
        failing_files: &[S],
        fetch_remote: Option<&str>,
        check_merged_tree: F,
    ) -> Result<RepairSearchResult<'a>, GitError>
    where
        S: AsRef<str>,
        F: FnMut(&RepairCandidate<&'a str>) -> CheckVerdict,
    {
        let prepared =
            self.prepare_repair_candidates(trunk_commit, open_prs, failing_files, fetch_remote)?;
        let outcome = find_repair(&prepared.candidates, check_merged_tree);
        Ok(RepairSearchResult { outcome, prepared })
    }

    fn resolve_candidate_changed_files(
        &self,
        trunk_oid: &str,
        pr: &OpenPrHead,
        fetch_remote: Option<&str>,
    ) -> ChangedFilesStatus {
        if let Err(err) = validate_safe_rev("head_oid", &pr.head_oid) {
            return ChangedFilesStatus::Unavailable {
                reason: err.to_string(),
            };
        }

        let commit_available = match self.has_commit(&pr.head_oid) {
            Ok(true) => true,
            Ok(false) => match fetch_remote {
                Some(remote) => {
                    match self.ensure_pull_request_head(remote, pr.pr_number, Some(&pr.head_oid)) {
                        Ok(_) => true,
                        Err(err) => {
                            return ChangedFilesStatus::Unavailable {
                                reason: err.to_string(),
                            };
                        }
                    }
                }
                None => false,
            },
            Err(err) => {
                return ChangedFilesStatus::Unavailable {
                    reason: err.to_string(),
                };
            }
        };

        if !commit_available {
            return ChangedFilesStatus::Unavailable {
                reason: format!(
                    "commit {} for PR #{} is not present in local mirror",
                    pr.head_oid, pr.pr_number
                ),
            };
        }

        match self.changed_files(trunk_oid, &pr.head_oid) {
            Ok(paths) => ChangedFilesStatus::Known(paths),
            Err(err) => ChangedFilesStatus::Unavailable {
                reason: err.to_string(),
            },
        }
    }
}
