//! Pure read-only repository import loss-report and record accounting model (ORD-74).
//!
//! Ensures an import reports exact, transformed, and dropped records before running,
//! reconciles source vs. imported counts per record kind, preserves unmapped authors
//! without granting access, and treats imported approvals as historical only.

use alloc::format;
use core::fmt;

use crate::refusal::RefusalContext;

/// Source forge supported for read-only imports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImportSource {
    GitHub,
    GitLab,
    Forgejo,
}

/// Kind of repository record accounted for in an import loss report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImportRecordKind {
    Commit,
    BranchOrTag,
    Change,
    Review,
    Comment,
    Label,
    Release,
    File,
    Setting,
}

impl ImportRecordKind {
    pub const ALL: [Self; 9] = [
        Self::Commit,
        Self::BranchOrTag,
        Self::Change,
        Self::Review,
        Self::Comment,
        Self::Label,
        Self::Release,
        Self::File,
        Self::Setting,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::BranchOrTag => "branch_or_tag",
            Self::Change => "change",
            Self::Review => "review",
            Self::Comment => "comment",
            Self::Label => "label",
            Self::Release => "release",
            Self::File => "file",
            Self::Setting => "setting",
        }
    }
}

/// How one class of source records carries over into Supremal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordLossEntry<'a> {
    pub kind: ImportRecordKind,
    pub source_count: u64,
    pub exact_count: u64,
    pub changed_count: u64,
    pub dropped_count: u64,
    pub note: Option<&'a str>,
}

impl RecordLossEntry<'_> {
    /// Total records accounted for on the destination side (exact + changed + dropped).
    pub const fn accounted_count(&self) -> u64 {
        self.exact_count
            .saturating_add(self.changed_count)
            .saturating_add(self.dropped_count)
    }

    /// Return true when every source record is accounted for, and any change or drop has an explanation.
    pub fn is_reconciled(&self) -> bool {
        if self.accounted_count() != self.source_count {
            return false;
        }
        if (self.changed_count > 0 || self.dropped_count > 0)
            && self.note.is_none_or(|n| n.trim().is_empty())
        {
            return false;
        }
        true
    }
}

/// Pre-flight import loss report including time/cost estimates and API budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImportLossReport<'a> {
    pub source: ImportSource,
    pub read_only_source: bool,
    pub estimated_duration_secs: u64,
    pub estimated_api_requests: u64,
    pub api_budget_remaining: u64,
    pub entries: &'a [RecordLossEntry<'a>],
}

/// Reasons a pre-flight or post-import check cannot be accepted cleanly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImportValidationError {
    SourceNotReadOnly,
    ExceedsApiBudget { required: u64, remaining: u64 },
    UnreconciledRecordKind { kind: ImportRecordKind },
}

impl ImportValidationError {
    pub fn refusal(self) -> RefusalContext<'static> {
        match self {
            Self::SourceNotReadOnly => RefusalContext::borrowed(
                "import_source_not_read_only",
                "import source is not configured as read-only",
                "repo_import",
                None,
                "use a read-only source token and retry the pre-flight import check",
            ),
            Self::ExceedsApiBudget {
                required,
                remaining,
            } => RefusalContext::new(
                "import_exceeds_api_budget",
                format!(
                    "estimated import requires {required} API requests, exceeding remaining budget of {remaining}"
                ),
                "repo_import",
                None,
                "wait for the source API rate-limit budget to replenish or increase the allowed budget",
            ),
            Self::UnreconciledRecordKind { kind } => RefusalContext::new(
                "import_unreconciled_record_kind",
                format!(
                    "import loss report for '{}' records has unreconciled counts or missing explanation",
                    kind.as_str()
                ),
                "repo_import",
                None,
                "reconcile exact, changed, and dropped counts and document any changed or dropped records",
            ),
        }
    }
}

impl fmt::Display for ImportValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.refusal().fmt(f)
    }
}

/// Validate that an import is read-only, fits the API allowance, and reconciles all counts.
pub fn validate_import_report(report: &ImportLossReport<'_>) -> Result<(), ImportValidationError> {
    if !report.read_only_source {
        return Err(ImportValidationError::SourceNotReadOnly);
    }
    if report.estimated_api_requests > report.api_budget_remaining {
        return Err(ImportValidationError::ExceedsApiBudget {
            required: report.estimated_api_requests,
            remaining: report.api_budget_remaining,
        });
    }
    for entry in report.entries {
        if !entry.is_reconciled() {
            return Err(ImportValidationError::UnreconciledRecordKind { kind: entry.kind });
        }
    }
    Ok(())
}

/// Author mapping for an imported record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImportedAuthor<'a> {
    pub source_name: &'a str,
    pub supremal_account_id: Option<&'a str>,
}

impl ImportedAuthor<'_> {
    /// Imported authors without a linked Supremal account remain named, with no access.
    pub const fn grants_access(&self) -> bool {
        self.supremal_account_id.is_some()
    }
}

/// Imported review approval state: always historical, never authorizes a new merge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImportedApproval<'a> {
    pub source_id: &'a str,
    pub author: ImportedAuthor<'a>,
    pub approved_at_ms: u64,
    pub source_verdict_approved: bool,
}

impl ImportedApproval<'_> {
    /// Imported approvals never count as active approvals in Supremal.
    pub const fn counts_as_current_approval(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_read_only_budget_and_reconciled_counts() {
        let entries = [
            RecordLossEntry {
                kind: ImportRecordKind::Commit,
                source_count: 100,
                exact_count: 100,
                changed_count: 0,
                dropped_count: 0,
                note: None,
            },
            RecordLossEntry {
                kind: ImportRecordKind::Review,
                source_count: 10,
                exact_count: 0,
                changed_count: 10,
                dropped_count: 0,
                note: Some("imported as historical reviews only"),
            },
        ];
        let report = ImportLossReport {
            source: ImportSource::GitHub,
            read_only_source: true,
            estimated_duration_secs: 120,
            estimated_api_requests: 500,
            api_budget_remaining: 4_500,
            entries: &entries,
        };
        assert_eq!(validate_import_report(&report), Ok(()));

        let mut mutating = report;
        mutating.read_only_source = false;
        assert_eq!(
            validate_import_report(&mutating),
            Err(ImportValidationError::SourceNotReadOnly)
        );

        let mut over_budget = report;
        over_budget.estimated_api_requests = 5_000;
        assert_eq!(
            validate_import_report(&over_budget),
            Err(ImportValidationError::ExceedsApiBudget {
                required: 5_000,
                remaining: 4_500
            })
        );
    }

    #[test]
    fn rejects_unexplained_changes_or_mismatched_counts() {
        let unexplained = [RecordLossEntry {
            kind: ImportRecordKind::Setting,
            source_count: 5,
            exact_count: 3,
            changed_count: 0,
            dropped_count: 2,
            note: None,
        }];
        let report = ImportLossReport {
            source: ImportSource::GitLab,
            read_only_source: true,
            estimated_duration_secs: 10,
            estimated_api_requests: 20,
            api_budget_remaining: 100,
            entries: &unexplained,
        };
        assert_eq!(
            validate_import_report(&report),
            Err(ImportValidationError::UnreconciledRecordKind {
                kind: ImportRecordKind::Setting
            })
        );
    }

    #[test]
    fn unmapped_authors_and_imported_approvals_grant_no_authority() {
        let author = ImportedAuthor {
            source_name: "former-dev",
            supremal_account_id: None,
        };
        assert!(!author.grants_access());

        let approval = ImportedApproval {
            source_id: "rev-42",
            author,
            approved_at_ms: 1_700_000_000_000,
            source_verdict_approved: true,
        };
        assert!(!approval.counts_as_current_approval());
    }

    #[test]
    fn every_import_validation_error_formats_refusal_metadata() {
        use alloc::string::ToString;

        for err in [
            ImportValidationError::SourceNotReadOnly,
            ImportValidationError::ExceedsApiBudget {
                required: 5_000,
                remaining: 4_500,
            },
            ImportValidationError::UnreconciledRecordKind {
                kind: ImportRecordKind::Setting,
            },
        ] {
            let ctx = err.refusal();
            assert_eq!(ctx.source, "repo_import");
            assert!(!ctx.code.is_empty());
            assert!(!ctx.cause.is_empty());
            assert!(!ctx.next_step.is_empty());
            let formatted = err.to_string();
            assert!(formatted.contains("source=repo_import"));
            assert!(formatted.contains("next step:"));
        }
    }
}
