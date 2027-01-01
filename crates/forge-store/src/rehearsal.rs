use forge_core::batch_rehearsal::{
    BatchRehearsalReport, BreakageKind, CandidateCheckOutcome, CandidateMergeOutcome,
    CandidateStatus, CandidateStepResult, FirstBreakage,
};
use forge_core::check_class::{
    CheckClass, CheckClassification, ClassSource, ClassTransition, ContradictionEvidence,
    PairCheckObservation,
};
use forge_core::trunk::{CheckVerdict, NotEvaluatedReason};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use crate::migrations::BATCH_REHEARSAL_SCHEMA_VERSION;
use crate::{SqliteStore, StoreError};

#[derive(Debug, Clone, Copy)]
pub enum RehearsalKind {
    Trunk,
    Pair,
}

#[derive(Debug, Clone, Copy)]
pub struct RehearsalKey<'a> {
    pub kind: RehearsalKind,
    pub left_commit: &'a str,
    pub right_commit: &'a str,
    pub attributes: &'a str,
}

impl RehearsalKey<'_> {
    fn parts(&self) -> Result<(&str, &str, &str), StoreError> {
        let valid = |oid: &str| {
            matches!(oid.len(), 40 | 64)
                && oid
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if !valid(self.left_commit) || !valid(self.right_commit) {
            return Err(StoreError::InvalidInput(
                "cache keys require full commit IDs".into(),
            ));
        }
        let (left, right) = (self.left_commit, self.right_commit);
        Ok(match self.kind {
            RehearsalKind::Trunk => ("trunk", left, right),
            RehearsalKind::Pair if left > right => ("pair", right, left),
            RehearsalKind::Pair => ("pair", left, right),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct CachedMerge {
    pub clean: bool,
    /// Identity of the generated tree, not a promise it is available in Git.
    pub tree_oid: Option<String>,
    pub conflict_paths: Vec<String>,
    pub computed_at_ms: i64,
}

impl SqliteStore {
    pub fn get_rehearsal(&self, key: RehearsalKey<'_>) -> Result<Option<CachedMerge>, StoreError> {
        let (kind, left, right) = key.parts()?;
        let mut statement = self.conn.prepare(
            "SELECT clean, tree_oid, conflict_paths, computed_at_ms FROM rehearsal_cache
             WHERE kind = ?1 AND left_commit = ?2 AND right_commit = ?3 AND attributes = ?4",
        )?;
        Ok(statement
            .query_row(params![kind, left, right, key.attributes], |row| {
                let json: String = row.get(2)?;
                let conflict_paths = serde_json::from_str(&json).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        2,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?;
                Ok(CachedMerge {
                    clean: row.get(0)?,
                    tree_oid: row.get(1)?,
                    conflict_paths,
                    computed_at_ms: row.get(3)?,
                })
            })
            .optional()?)
    }

    pub fn put_rehearsal_batch<'a>(
        &mut self,
        entries: impl IntoIterator<Item = (RehearsalKey<'a>, &'a CachedMerge)>,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        {
            let mut statement = tx.prepare(
                "INSERT INTO rehearsal_cache
                 (kind, left_commit, right_commit, attributes, clean, tree_oid, conflict_paths, computed_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT (kind, left_commit, right_commit, attributes) DO UPDATE SET
                    clean = excluded.clean, tree_oid = excluded.tree_oid,
                    conflict_paths = excluded.conflict_paths, computed_at_ms = excluded.computed_at_ms",
            )?;
            for (key, result) in entries {
                let (kind, left, right) = key.parts()?;
                let paths = serde_json::to_string(&result.conflict_paths)
                    .map_err(|error| StoreError::InvalidInput(error.to_string()))?;
                statement.execute(params![
                    kind,
                    left,
                    right,
                    key.attributes,
                    result.clean,
                    result.tree_oid,
                    paths,
                    result.computed_at_ms
                ])?;
            }
        }
        Ok(tx.commit()?)
    }

    /// Persist a [`CheckClassification`] and all its [`ContradictionEvidence`] records.
    pub fn save_check_classification(
        &mut self,
        classification: &CheckClassification,
        updated_at_ms: i64,
    ) -> Result<(), StoreError> {
        if classification.name.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "check_name must not be empty".into(),
            ));
        }
        let tx = self.conn.transaction()?;
        let (source_kind, source_owner, source_reason) = match &classification.source {
            ClassSource::Default => ("default", None, None),
            ClassSource::OwnerDecision { owner, reason } => (
                "owner_decision",
                Some(owner.as_str()),
                Some(reason.as_str()),
            ),
            ClassSource::Contradiction(_) => ("contradiction", None, None),
        };
        tx.execute(
            "INSERT INTO check_classifications
             (check_name, class, source_kind, source_owner, source_reason, source_contradiction_id, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6)
             ON CONFLICT (check_name) DO UPDATE SET
                class = excluded.class,
                source_kind = excluded.source_kind,
                source_owner = excluded.source_owner,
                source_reason = excluded.source_reason,
                source_contradiction_id = NULL,
                updated_at_ms = excluded.updated_at_ms",
            params![
                classification.name,
                classification.class.as_str(),
                source_kind,
                source_owner,
                source_reason,
                updated_at_ms,
            ],
        )?;
        tx.execute(
            "DELETE FROM check_contradictions WHERE check_name = ?1",
            [&classification.name],
        )?;
        let mut matched_contradiction_id: Option<i64> = None;
        for ev in &classification.evidence {
            let change_a = i64::try_from(ev.change_a)
                .map_err(|_| StoreError::InvalidInput("change_a exceeds i64 range".into()))?;
            let change_b = i64::try_from(ev.change_b)
                .map_err(|_| StoreError::InvalidInput("change_b exceeds i64 range".into()))?;
            let batch_id = ev
                .batch_id
                .map(|id| {
                    i64::try_from(id)
                        .map_err(|_| StoreError::InvalidInput("batch_id exceeds i64 range".into()))
                })
                .transpose()?;
            tx.execute(
                "INSERT INTO check_contradictions
                 (check_name, change_a, change_b, batch_id, detail, recorded_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    classification.name,
                    change_a,
                    change_b,
                    batch_id,
                    ev.detail,
                    updated_at_ms,
                ],
            )?;
            let row_id = tx.last_insert_rowid();
            if let ClassSource::Contradiction(src_ev) = &classification.source
                && src_ev == ev
            {
                matched_contradiction_id = Some(row_id);
            }
        }
        if let ClassSource::Contradiction(src_ev) = &classification.source {
            if let Some(id) = matched_contradiction_id {
                tx.execute(
                    "UPDATE check_classifications SET source_contradiction_id = ?1 WHERE check_name = ?2",
                    params![id, classification.name],
                )?;
            } else {
                let fallback = contradiction_to_json(src_ev).to_string();
                tx.execute(
                    "UPDATE check_classifications SET source_reason = ?1 WHERE check_name = ?2",
                    params![fallback, classification.name],
                )?;
            }
        }
        Ok(tx.commit()?)
    }

    /// Load a persisted [`CheckClassification`] with all contradiction evidence.
    pub fn get_check_classification(
        &self,
        check_name: &str,
    ) -> Result<Option<CheckClassification>, StoreError> {
        if self.schema_version()? < BATCH_REHEARSAL_SCHEMA_VERSION {
            return Ok(None);
        }
        let row = self
            .conn
            .query_row(
                "SELECT check_name, class, source_kind, source_owner, source_reason, source_contradiction_id
                 FROM check_classifications WHERE check_name = ?1",
                [check_name],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((name, class_str, source_kind, source_owner, source_reason, source_cid)) = row
        else {
            return Ok(None);
        };
        self.hydrate_classification(
            name,
            &class_str,
            &source_kind,
            source_owner,
            source_reason,
            source_cid,
        )
        .map(Some)
    }

    /// List all persisted [`CheckClassification`] records ordered by check name.
    pub fn list_check_classifications(&self) -> Result<Vec<CheckClassification>, StoreError> {
        if self.schema_version()? < BATCH_REHEARSAL_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT check_name, class, source_kind, source_owner, source_reason, source_contradiction_id
             FROM check_classifications ORDER BY check_name ASC",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut results = Vec::with_capacity(rows.len());
        for (name, class_str, source_kind, source_owner, source_reason, source_cid) in rows {
            results.push(self.hydrate_classification(
                name,
                &class_str,
                &source_kind,
                source_owner,
                source_reason,
                source_cid,
            )?);
        }
        Ok(results)
    }

    /// Apply a pair observation to the persisted [`CheckClassification`] for
    /// `check_name` (creating a default `WholeTree` record if absent). Any
    /// pass-apart, fail-together observation demotes the check back to
    /// `WholeTree` and persists the contradicting evidence.
    pub fn record_check_pair_observation(
        &mut self,
        check_name: &str,
        observation: PairCheckObservation,
        recorded_at_ms: i64,
    ) -> Result<(CheckClassification, ClassTransition), StoreError> {
        let mut classification = self
            .get_check_classification(check_name)?
            .unwrap_or_else(|| CheckClassification::new(check_name));
        let transition = classification.record_pair_observation(observation);
        if !matches!(transition, ClassTransition::Unchanged) {
            self.save_check_classification(&classification, recorded_at_ms)?;
        }
        Ok((classification, transition))
    }

    /// Persist a [`BatchRehearsalReport`] and return its assigned row ID.
    pub fn save_batch_rehearsal(
        &mut self,
        report: &BatchRehearsalReport,
        recorded_at_ms: i64,
    ) -> Result<i64, StoreError> {
        let covered = i64::try_from(report.covered_members)
            .map_err(|_| StoreError::InvalidInput("covered_members exceeds i64".into()))?;
        let total = i64::try_from(report.total_members)
            .map_err(|_| StoreError::InvalidInput("total_members exceeds i64".into()))?;
        let first_breakage_json = report
            .first_breakage
            .as_ref()
            .map(|fb| first_breakage_to_json(fb).to_string());
        let steps_json = Value::Array(report.steps.iter().map(step_to_json).collect()).to_string();
        self.conn.execute(
            "INSERT INTO batch_rehearsals
             (trunk_commit, covered_members, total_members, complete, flagged, first_breakage_json, steps_json, recorded_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                report.trunk_commit,
                covered,
                total,
                report.complete,
                report.is_flagged(),
                first_breakage_json,
                steps_json,
                recorded_at_ms,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Load a persisted [`BatchRehearsalReport`] by its row ID.
    pub fn get_batch_rehearsal(&self, id: i64) -> Result<Option<BatchRehearsalReport>, StoreError> {
        if self.schema_version()? < BATCH_REHEARSAL_SCHEMA_VERSION {
            return Ok(None);
        }
        let row = self
            .conn
            .query_row(
                "SELECT trunk_commit, covered_members, total_members, complete, first_breakage_json, steps_json
                 FROM batch_rehearsals WHERE id = ?1",
                [id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, bool>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()?;
        row.map(
            |(trunk_commit, covered, total, complete, fb_json, steps_json)| {
                decode_batch_rehearsal(trunk_commit, covered, total, complete, fb_json, &steps_json)
            },
        )
        .transpose()
    }

    /// List persisted [`BatchRehearsalReport`] records newest first.
    pub fn list_batch_rehearsals(
        &self,
        limit: usize,
    ) -> Result<Vec<PersistedBatchRehearsal>, StoreError> {
        if self.schema_version()? < BATCH_REHEARSAL_SCHEMA_VERSION || limit == 0 {
            return Ok(Vec::new());
        }
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT id, trunk_commit, covered_members, total_members, complete, first_breakage_json, steps_json, recorded_at_ms
             FROM batch_rehearsals ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map([limit], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, bool>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for (id, trunk_commit, covered, total, complete, fb_json, steps_json, recorded_at_ms) in
            rows
        {
            out.push(PersistedBatchRehearsal {
                id,
                recorded_at_ms,
                report: decode_batch_rehearsal(
                    trunk_commit,
                    covered,
                    total,
                    complete,
                    fb_json,
                    &steps_json,
                )?,
            });
        }
        Ok(out)
    }

    fn hydrate_classification(
        &self,
        name: String,
        class_str: &str,
        source_kind: &str,
        source_owner: Option<String>,
        source_reason: Option<String>,
        source_cid: Option<i64>,
    ) -> Result<CheckClassification, StoreError> {
        let class = CheckClass::parse(class_str).ok_or_else(|| {
            StoreError::InvalidInput(format!("unknown stored check class '{class_str}'"))
        })?;
        let mut stmt = self.conn.prepare(
            "SELECT id, change_a, change_b, batch_id, detail
             FROM check_contradictions WHERE check_name = ?1 ORDER BY id ASC",
        )?;
        let raw_evidence = stmt
            .query_map([&name], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut evidence = Vec::with_capacity(raw_evidence.len());
        let mut source_contradiction = None;
        for (id, change_a, change_b, batch_id, detail) in raw_evidence {
            let ev = ContradictionEvidence {
                check: name.clone(),
                change_a: u64::try_from(change_a)
                    .map_err(|_| StoreError::InvalidInput("negative change_a".into()))?,
                change_b: u64::try_from(change_b)
                    .map_err(|_| StoreError::InvalidInput("negative change_b".into()))?,
                batch_id: batch_id
                    .map(|b| {
                        u64::try_from(b)
                            .map_err(|_| StoreError::InvalidInput("negative batch_id".into()))
                    })
                    .transpose()?,
                detail,
            };
            if source_cid == Some(id) {
                source_contradiction = Some(ev.clone());
            }
            evidence.push(ev);
        }

        let source = match source_kind {
            "default" => ClassSource::Default,
            "owner_decision" => ClassSource::OwnerDecision {
                owner: source_owner.unwrap_or_default(),
                reason: source_reason.unwrap_or_default(),
            },
            "contradiction" => {
                let ev = if let Some(ev) = source_contradiction {
                    ev
                } else if let Some(raw) = source_reason {
                    contradiction_from_json(&parse_json(&raw)?)?
                } else if let Some(last) = evidence.last() {
                    last.clone()
                } else {
                    return Err(StoreError::InvalidInput(
                        "contradiction source missing evidence".into(),
                    ));
                };
                ClassSource::Contradiction(ev)
            }
            other => {
                return Err(StoreError::InvalidInput(format!(
                    "unknown check classification source '{other}'"
                )));
            }
        };

        Ok(CheckClassification {
            name,
            class,
            source,
            evidence,
        })
    }
}

/// A persisted [`BatchRehearsalReport`] paired with its store metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedBatchRehearsal {
    pub id: i64,
    pub recorded_at_ms: i64,
    pub report: BatchRehearsalReport,
}

fn parse_json(raw: &str) -> Result<Value, StoreError> {
    serde_json::from_str(raw).map_err(|err| StoreError::InvalidInput(err.to_string()))
}

fn contradiction_to_json(ev: &ContradictionEvidence) -> Value {
    json!({
        "check": ev.check,
        "change_a": ev.change_a,
        "change_b": ev.change_b,
        "batch_id": ev.batch_id,
        "detail": ev.detail,
    })
}

fn contradiction_from_json(value: &Value) -> Result<ContradictionEvidence, StoreError> {
    Ok(ContradictionEvidence {
        check: req_str(value, "check")?.to_owned(),
        change_a: req_u64(value, "change_a")?,
        change_b: req_u64(value, "change_b")?,
        batch_id: value.get("batch_id").and_then(Value::as_u64),
        detail: req_str(value, "detail")?.to_owned(),
    })
}

fn verdict_to_str(verdict: CheckVerdict) -> &'static str {
    match verdict {
        CheckVerdict::Pass => "pass",
        CheckVerdict::Fail => "fail",
        CheckVerdict::NotEvaluated => "not_evaluated",
    }
}

fn verdict_from_str(raw: &str) -> Result<CheckVerdict, StoreError> {
    match raw {
        "pass" => Ok(CheckVerdict::Pass),
        "fail" => Ok(CheckVerdict::Fail),
        "not_evaluated" => Ok(CheckVerdict::NotEvaluated),
        other => Err(StoreError::InvalidInput(format!(
            "unknown check verdict '{other}'"
        ))),
    }
}

fn reason_to_str(reason: NotEvaluatedReason) -> &'static str {
    match reason {
        NotEvaluatedReason::Skipped => "skipped",
        NotEvaluatedReason::Neutral => "neutral",
        NotEvaluatedReason::Cancelled => "cancelled",
        NotEvaluatedReason::Absent => "absent",
        NotEvaluatedReason::TimedOut => "timed_out",
        NotEvaluatedReason::MemoryLimit => "memory_limit",
        NotEvaluatedReason::DiskLimit => "disk_limit",
        NotEvaluatedReason::ProcessLimit => "process_limit",
        NotEvaluatedReason::NetworkBlocked => "network_blocked",
        NotEvaluatedReason::SandboxUnavailable => "sandbox_unavailable",
        NotEvaluatedReason::CheckerModifiedByChange => "checker_modified_by_change",
        NotEvaluatedReason::InputsChanged => "inputs_changed",
        NotEvaluatedReason::UntrustedReporter => "untrusted_reporter",
        NotEvaluatedReason::UntrustedTool => "untrusted_tool",
        NotEvaluatedReason::UnknownConclusion => "unknown_conclusion",
    }
}

fn reason_from_str(raw: &str) -> Result<NotEvaluatedReason, StoreError> {
    match raw {
        "skipped" => Ok(NotEvaluatedReason::Skipped),
        "neutral" => Ok(NotEvaluatedReason::Neutral),
        "cancelled" => Ok(NotEvaluatedReason::Cancelled),
        "absent" => Ok(NotEvaluatedReason::Absent),
        "timed_out" => Ok(NotEvaluatedReason::TimedOut),
        "memory_limit" => Ok(NotEvaluatedReason::MemoryLimit),
        "disk_limit" => Ok(NotEvaluatedReason::DiskLimit),
        "process_limit" => Ok(NotEvaluatedReason::ProcessLimit),
        "network_blocked" => Ok(NotEvaluatedReason::NetworkBlocked),
        "sandbox_unavailable" => Ok(NotEvaluatedReason::SandboxUnavailable),
        "checker_modified_by_change" => Ok(NotEvaluatedReason::CheckerModifiedByChange),
        "inputs_changed" => Ok(NotEvaluatedReason::InputsChanged),
        "untrusted_reporter" => Ok(NotEvaluatedReason::UntrustedReporter),
        "untrusted_tool" => Ok(NotEvaluatedReason::UntrustedTool),
        "unknown_conclusion" => Ok(NotEvaluatedReason::UnknownConclusion),
        other => Err(StoreError::InvalidInput(format!(
            "unknown not_evaluated reason '{other}'"
        ))),
    }
}

fn first_breakage_to_json(fb: &FirstBreakage) -> Value {
    let kind = match &fb.kind {
        BreakageKind::MergeConflict { paths } => json!({
            "type": "merge_conflict",
            "paths": paths,
        }),
        BreakageKind::CheckFailed { check, diagnostic } => json!({
            "type": "check_failed",
            "check": check,
            "diagnostic": diagnostic,
        }),
    };
    json!({
        "position": fb.position,
        "change_id": fb.change_id,
        "kind": kind,
    })
}

fn first_breakage_from_json(value: &Value) -> Result<FirstBreakage, StoreError> {
    let position = usize::try_from(req_u64(value, "position")?)
        .map_err(|_| StoreError::InvalidInput("position exceeds usize".into()))?;
    let change_id = req_u64(value, "change_id")?;
    let kind_val = value
        .get("kind")
        .ok_or_else(|| StoreError::InvalidInput("missing breakage kind".into()))?;
    let kind = match req_str(kind_val, "type")? {
        "merge_conflict" => BreakageKind::MergeConflict {
            paths: req_str_vec(kind_val, "paths")?,
        },
        "check_failed" => BreakageKind::CheckFailed {
            check: req_str(kind_val, "check")?.to_owned(),
            diagnostic: kind_val
                .get("diagnostic")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        },
        other => {
            return Err(StoreError::InvalidInput(format!(
                "unknown breakage kind '{other}'"
            )));
        }
    };
    Ok(FirstBreakage {
        position,
        change_id,
        kind,
    })
}

fn step_to_json(step: &CandidateStepResult) -> Value {
    let merge = match &step.merge {
        CandidateMergeOutcome::CleanTextMerge { tree_oid } => json!({
            "type": "clean_text_merge",
            "tree_oid": tree_oid,
        }),
        CandidateMergeOutcome::Conflict { paths } => json!({
            "type": "conflict",
            "paths": paths,
        }),
    };
    let checks: Vec<Value> = step
        .checks
        .iter()
        .map(|c| {
            json!({
                "check": c.check,
                "class": c.class.as_str(),
                "verdict": verdict_to_str(c.verdict),
                "reason": c.reason.map(reason_to_str),
                "used_trusted_trunk_tool": c.used_trusted_trunk_tool,
                "ran_in_sandbox": c.ran_in_sandbox,
                "diagnostic": c.diagnostic,
            })
        })
        .collect();
    let status = match &step.status {
        CandidateStatus::CleanTextMergeAndChecksPassed => {
            json!({ "type": "clean_text_merge_and_checks_passed" })
        }
        CandidateStatus::MergeConflict => json!({ "type": "merge_conflict" }),
        CandidateStatus::CheckFailed { failing_checks } => json!({
            "type": "check_failed",
            "failing_checks": failing_checks,
        }),
        CandidateStatus::Incomplete { unevaluated_checks } => json!({
            "type": "incomplete",
            "unevaluated_checks": unevaluated_checks,
        }),
    };
    json!({
        "position": step.position,
        "added_change": step.added_change,
        "included_changes": step.included_changes,
        "merge": merge,
        "checks": checks,
        "status": status,
    })
}

fn step_from_json(value: &Value) -> Result<CandidateStepResult, StoreError> {
    let position = usize::try_from(req_u64(value, "position")?)
        .map_err(|_| StoreError::InvalidInput("step position exceeds usize".into()))?;
    let added_change = req_u64(value, "added_change")?;
    let included_changes = value
        .get("included_changes")
        .and_then(Value::as_array)
        .ok_or_else(|| StoreError::InvalidInput("missing included_changes".into()))?
        .iter()
        .map(|v| {
            v.as_u64()
                .ok_or_else(|| StoreError::InvalidInput("invalid included_change id".into()))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let merge_val = value
        .get("merge")
        .ok_or_else(|| StoreError::InvalidInput("missing step merge".into()))?;
    let merge = match req_str(merge_val, "type")? {
        "clean_text_merge" => CandidateMergeOutcome::CleanTextMerge {
            tree_oid: req_str(merge_val, "tree_oid")?.to_owned(),
        },
        "conflict" => CandidateMergeOutcome::Conflict {
            paths: req_str_vec(merge_val, "paths")?,
        },
        other => {
            return Err(StoreError::InvalidInput(format!(
                "unknown merge outcome '{other}'"
            )));
        }
    };

    let checks = value
        .get("checks")
        .and_then(Value::as_array)
        .ok_or_else(|| StoreError::InvalidInput("missing step checks".into()))?
        .iter()
        .map(|c| {
            let class_str = req_str(c, "class")?;
            let class = CheckClass::parse(class_str).ok_or_else(|| {
                StoreError::InvalidInput(format!("unknown check class '{class_str}'"))
            })?;
            let reason = c
                .get("reason")
                .and_then(Value::as_str)
                .map(reason_from_str)
                .transpose()?;
            Ok(CandidateCheckOutcome {
                check: req_str(c, "check")?.to_owned(),
                class,
                verdict: verdict_from_str(req_str(c, "verdict")?)?,
                reason,
                used_trusted_trunk_tool: c
                    .get("used_trusted_trunk_tool")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| {
                        StoreError::InvalidInput("missing used_trusted_trunk_tool".into())
                    })?,
                ran_in_sandbox: c
                    .get("ran_in_sandbox")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| StoreError::InvalidInput("missing ran_in_sandbox".into()))?,
                diagnostic: c
                    .get("diagnostic")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            })
        })
        .collect::<Result<Vec<_>, StoreError>>()?;

    let status_val = value
        .get("status")
        .ok_or_else(|| StoreError::InvalidInput("missing step status".into()))?;
    let status = match req_str(status_val, "type")? {
        "clean_text_merge_and_checks_passed" => CandidateStatus::CleanTextMergeAndChecksPassed,
        "merge_conflict" => CandidateStatus::MergeConflict,
        "check_failed" => CandidateStatus::CheckFailed {
            failing_checks: req_str_vec(status_val, "failing_checks")?,
        },
        "incomplete" => CandidateStatus::Incomplete {
            unevaluated_checks: req_str_vec(status_val, "unevaluated_checks")?,
        },
        other => {
            return Err(StoreError::InvalidInput(format!(
                "unknown candidate status '{other}'"
            )));
        }
    };

    Ok(CandidateStepResult {
        position,
        added_change,
        included_changes,
        merge,
        checks,
        status,
    })
}

fn decode_batch_rehearsal(
    trunk_commit: String,
    covered_members: i64,
    total_members: i64,
    complete: bool,
    first_breakage_json: Option<String>,
    steps_json: &str,
) -> Result<BatchRehearsalReport, StoreError> {
    let steps_val = parse_json(steps_json)?;
    let steps = steps_val
        .as_array()
        .ok_or_else(|| StoreError::InvalidInput("steps_json must be an array".into()))?
        .iter()
        .map(step_from_json)
        .collect::<Result<Vec<_>, _>>()?;
    let first_breakage = first_breakage_json
        .as_deref()
        .map(|raw| first_breakage_from_json(&parse_json(raw)?))
        .transpose()?;
    Ok(BatchRehearsalReport {
        trunk_commit,
        steps,
        first_breakage,
        covered_members: usize::try_from(covered_members)
            .map_err(|_| StoreError::InvalidInput("negative covered_members".into()))?,
        total_members: usize::try_from(total_members)
            .map_err(|_| StoreError::InvalidInput("negative total_members".into()))?,
        complete,
    })
}

fn req_str<'a>(value: &'a Value, field: &str) -> Result<&'a str, StoreError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| StoreError::InvalidInput(format!("missing string field '{field}'")))
}

fn req_u64(value: &Value, field: &str) -> Result<u64, StoreError> {
    value
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| StoreError::InvalidInput(format!("missing u64 field '{field}'")))
}

fn req_str_vec(value: &Value, field: &str) -> Result<Vec<String>, StoreError> {
    value
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| StoreError::InvalidInput(format!("missing array field '{field}'")))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| StoreError::InvalidInput(format!("non-string element in '{field}'")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_persists_exact_commit_keys_and_conflict_paths() {
        let db = crate::tests::temp_db("rehearsal");
        let mut store = SqliteStore::open(&db).unwrap();
        let (a, b, c) = ("a".repeat(40), "b".repeat(40), "c".repeat(40));
        let key = RehearsalKey {
            kind: RehearsalKind::Pair,
            left_commit: &a,
            right_commit: &b,
            attributes: "",
        };
        assert!(store.get_rehearsal(key).unwrap().is_none());
        let result = || CachedMerge {
            clean: false,
            tree_oid: Some(c.clone()),
            conflict_paths: vec!["quote\" and newline\n".into()],
            computed_at_ms: 123,
        };
        store.put_rehearsal_batch([(key, &result())]).unwrap();
        drop(store);
        let store = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(
            store
                .get_rehearsal(RehearsalKey {
                    left_commit: &b,
                    right_commit: &a,
                    ..key
                })
                .unwrap(),
            Some(result())
        );
        assert!(
            store
                .get_rehearsal(RehearsalKey {
                    attributes: "other",
                    ..key
                })
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_rehearsal(RehearsalKey {
                    right_commit: &c,
                    ..key
                })
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_rehearsal(RehearsalKey {
                    kind: RehearsalKind::Trunk,
                    ..key
                })
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_rehearsal(RehearsalKey {
                    right_commit: "main",
                    ..key
                })
                .is_err()
        );
        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn check_classification_contradiction_demotion_survives_restart() {
        use forge_core::check_class::ClassChangeActor;

        let db = crate::tests::temp_db("check-classification");
        let mut store = SqliteStore::open(&db).unwrap();

        let mut cls = CheckClassification::new("file-size-ratchet");
        cls.relax(
            CheckClass::Composable,
            ClassChangeActor::Owner,
            "daniel",
            "assumed independent",
        )
        .unwrap();
        store.save_check_classification(&cls, 100).unwrap();

        let (updated, transition) = store
            .record_check_pair_observation(
                "file-size-ratchet",
                PairCheckObservation {
                    change_a: 4918,
                    change_b: 4884,
                    batch_id: Some(5011),
                    a_alone: CheckVerdict::Pass,
                    b_alone: CheckVerdict::Pass,
                    combined: CheckVerdict::Fail,
                    detail: String::from("passed apart, failed together"),
                },
                200,
            )
            .unwrap();
        assert_eq!(transition, ClassTransition::DemotedToWholeTree);
        assert_eq!(updated.class, CheckClass::WholeTree);
        assert_eq!(updated.evidence.len(), 1);
        drop(store);

        let reopened = SqliteStore::open_readonly(&db).unwrap();
        let loaded = reopened
            .get_check_classification("file-size-ratchet")
            .unwrap()
            .unwrap();
        assert_eq!(loaded, updated);
        assert_eq!(loaded.class, CheckClass::WholeTree);
        assert!(matches!(loaded.source, ClassSource::Contradiction(_)));
        assert_eq!(reopened.list_check_classifications().unwrap(), vec![loaded]);
        drop(reopened);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn batch_rehearsal_report_round_trips_all_variants() {
        let db = crate::tests::temp_db("batch-rehearsal-roundtrip");
        let mut store = SqliteStore::open(&db).unwrap();

        let report = BatchRehearsalReport {
            trunk_commit: "1".repeat(40),
            steps: vec![
                CandidateStepResult {
                    position: 0,
                    added_change: 10,
                    included_changes: vec![10],
                    merge: CandidateMergeOutcome::CleanTextMerge {
                        tree_oid: "2".repeat(40),
                    },
                    checks: vec![CandidateCheckOutcome {
                        check: String::from("ratchet"),
                        class: CheckClass::WholeTree,
                        verdict: CheckVerdict::NotEvaluated,
                        reason: Some(NotEvaluatedReason::CheckerModifiedByChange),
                        used_trusted_trunk_tool: false,
                        ran_in_sandbox: false,
                        diagnostic: Some(String::from("no sandbox configured")),
                    }],
                    status: CandidateStatus::Incomplete {
                        unevaluated_checks: vec![String::from("ratchet")],
                    },
                },
                CandidateStepResult {
                    position: 1,
                    added_change: 20,
                    included_changes: vec![10, 20],
                    merge: CandidateMergeOutcome::Conflict {
                        paths: vec![String::from("src/lib.rs")],
                    },
                    checks: Vec::new(),
                    status: CandidateStatus::MergeConflict,
                },
            ],
            first_breakage: Some(FirstBreakage {
                position: 1,
                change_id: 20,
                kind: BreakageKind::MergeConflict {
                    paths: vec![String::from("src/lib.rs")],
                },
            }),
            covered_members: 2,
            total_members: 3,
            complete: false,
        };

        let id = store.save_batch_rehearsal(&report, 999).unwrap();
        drop(store);

        let reopened = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(
            reopened.get_batch_rehearsal(id).unwrap(),
            Some(report.clone())
        );
        let listed = reopened.list_batch_rehearsals(5).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, id);
        assert_eq!(listed[0].recorded_at_ms, 999);
        assert_eq!(listed[0].report, report);
        drop(reopened);
        crate::tests::cleanup(&db);
    }
}
