use forge_core::action::ActionKind;
use forge_core::derived::DerivedRuleKind;
use forge_core::diff::{
    CommentAnchor, CommentPlacement, CommentSide, DiffLine, DiffLineKind, DiffMode, FileChangeKind,
    FileDiff, FileKind, ImageBlob, RelocatedComment, ReviewDiff, to_split_rows,
};
use forge_core::review::{
    AllowedNow, FourFacts, HostApproval, HostSays, ProofVerifies, ReviewAccount, ReviewDraft,
    ReviewInboxItem, ReviewItemKind, ReviewTarget, SupremalSaw, build_review_inbox,
    evaluate_host_approvals,
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use crate::migrations::{REVIEW_CHECKPOINTS_SCHEMA_VERSION, REVIEW_SCHEMA_VERSION};
use crate::{SqliteStore, StoreError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewCheckpoint {
    pub target: ReviewTarget,
    pub base_rev: String,
    pub head_rev: String,
    pub updated_at_ms: i64,
}

impl ReviewCheckpoint {
    pub fn is_complete(&self) -> bool {
        self.target.is_complete()
            && !self.base_rev.trim().is_empty()
            && !self.head_rev.trim().is_empty()
    }
}

fn anchor_is_complete(anchor: &CommentAnchor) -> bool {
    !anchor.id.trim().is_empty()
        && !anchor.author.trim().is_empty()
        && !anchor.body.trim().is_empty()
        && !anchor.path.trim().is_empty()
        && !anchor.revision.trim().is_empty()
        && anchor.line > 0
}

fn invalid() -> StoreError {
    StoreError::InvalidInput("invalid review record".to_owned())
}

impl SqliteStore {
    pub fn replace_review_items(
        &mut self,
        source: &ReviewAccount,
        items: &[ReviewInboxItem],
    ) -> Result<(), StoreError> {
        if !source.is_complete()
            || items.iter().any(|item| {
                &item.target.source != source
                    || !item.target.is_complete()
                    || item.id.trim().is_empty()
                    || item.facts.supremal_saw.revision.trim().is_empty()
            })
        {
            return Err(invalid());
        }
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM review_items WHERE provider = ?1 AND instance = ?2 AND account = ?3",
            params![source.provider, source.instance, source.account],
        )?;
        for item in items {
            tx.execute(
                "INSERT INTO review_items (provider, instance, account, id, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    source.provider,
                    source.instance,
                    source.account,
                    item.id,
                    review_item_json(item).to_string()
                ],
            )?;
        }
        Ok(tx.commit()?)
    }

    pub fn list_review_items(&self) -> Result<Vec<ReviewInboxItem>, StoreError> {
        if self.schema_version()? < REVIEW_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut query = self.conn.prepare("SELECT payload FROM review_items")?;
        let items = query
            .query_map([], |row| row.get::<_, String>(0))?
            .map(|row| parse_review_item(&decode(&row?)?))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(build_review_inbox(items))
    }

    pub fn save_review_draft(&self, draft: &ReviewDraft) -> Result<(), StoreError> {
        if !draft.is_complete() {
            return Err(invalid());
        }
        self.conn.execute(
            "INSERT INTO review_drafts (id, payload) VALUES (?1, ?2)
             ON CONFLICT (id) DO UPDATE SET payload = excluded.payload",
            params![draft.id, review_draft_json(draft).to_string()],
        )?;
        Ok(())
    }

    pub fn get_review_draft(&self, id: &str) -> Result<Option<ReviewDraft>, StoreError> {
        if self.schema_version()? < REVIEW_SCHEMA_VERSION {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT payload FROM review_drafts WHERE id = ?1",
                [id],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .map(|payload| parse_review_draft(&decode(&payload)?))
            .transpose()
    }

    pub fn list_review_drafts(&self) -> Result<Vec<ReviewDraft>, StoreError> {
        if self.schema_version()? < REVIEW_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut query = self
            .conn
            .prepare("SELECT payload FROM review_drafts ORDER BY id")?;
        query
            .query_map([], |row| row.get::<_, String>(0))?
            .map(|row| parse_review_draft(&decode(&row?)?))
            .collect()
    }

    pub fn delete_review_draft(&self, id: &str) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .execute("DELETE FROM review_drafts WHERE id = ?1", [id])?
            != 0)
    }

    pub fn save_review_checkpoint(&self, checkpoint: &ReviewCheckpoint) -> Result<(), StoreError> {
        if !checkpoint.is_complete() {
            return Err(invalid());
        }
        let source = &checkpoint.target.source;
        self.conn.execute(
            "INSERT INTO review_checkpoints
                (provider, instance, account, repository, change, base_rev, head_rev, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (provider, instance, account, repository, change)
             DO UPDATE SET
                base_rev = excluded.base_rev,
                head_rev = excluded.head_rev,
                updated_at_ms = excluded.updated_at_ms",
            params![
                source.provider,
                source.instance,
                source.account,
                checkpoint.target.repository,
                checkpoint.target.change,
                checkpoint.base_rev,
                checkpoint.head_rev,
                checkpoint.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    pub fn get_review_checkpoint(
        &self,
        target: &ReviewTarget,
    ) -> Result<Option<ReviewCheckpoint>, StoreError> {
        if !target.is_complete() {
            return Err(invalid());
        }
        if self.schema_version()? < REVIEW_CHECKPOINTS_SCHEMA_VERSION {
            return Ok(None);
        }
        let source = &target.source;
        self.conn
            .query_row(
                "SELECT base_rev, head_rev, updated_at_ms
                 FROM review_checkpoints
                 WHERE provider = ?1 AND instance = ?2 AND account = ?3
                   AND repository = ?4 AND change = ?5",
                params![
                    source.provider,
                    source.instance,
                    source.account,
                    target.repository,
                    target.change,
                ],
                |row| {
                    Ok(ReviewCheckpoint {
                        target: target.clone(),
                        base_rev: row.get(0)?,
                        head_rev: row.get(1)?,
                        updated_at_ms: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn list_review_checkpoints(&self) -> Result<Vec<ReviewCheckpoint>, StoreError> {
        if self.schema_version()? < REVIEW_CHECKPOINTS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut query = self.conn.prepare(
            "SELECT provider, instance, account, repository, change, base_rev, head_rev, updated_at_ms
             FROM review_checkpoints
             ORDER BY provider, instance, account, repository, change",
        )?;
        query
            .query_map([], |row| {
                Ok(ReviewCheckpoint {
                    target: ReviewTarget {
                        source: ReviewAccount {
                            provider: row.get(0)?,
                            instance: row.get(1)?,
                            account: row.get(2)?,
                        },
                        repository: row.get(3)?,
                        change: row.get(4)?,
                    },
                    base_rev: row.get(5)?,
                    head_rev: row.get(6)?,
                    updated_at_ms: row.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn delete_review_checkpoint(&self, target: &ReviewTarget) -> Result<bool, StoreError> {
        if !target.is_complete() {
            return Err(invalid());
        }
        let source = &target.source;
        Ok(self.conn.execute(
            "DELETE FROM review_checkpoints
             WHERE provider = ?1 AND instance = ?2 AND account = ?3
               AND repository = ?4 AND change = ?5",
            params![
                source.provider,
                source.instance,
                source.account,
                target.repository,
                target.change,
            ],
        )? != 0)
    }

    pub fn replace_review_comment_anchors(
        &mut self,
        target: &ReviewTarget,
        anchors: &[CommentAnchor],
    ) -> Result<(), StoreError> {
        if !target.is_complete() || anchors.iter().any(|anchor| !anchor_is_complete(anchor)) {
            return Err(invalid());
        }
        let source = &target.source;
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM review_comment_anchors
             WHERE provider = ?1 AND instance = ?2 AND account = ?3
               AND repository = ?4 AND change = ?5",
            params![
                source.provider,
                source.instance,
                source.account,
                target.repository,
                target.change,
            ],
        )?;
        for anchor in anchors {
            tx.execute(
                "INSERT INTO review_comment_anchors
                    (provider, instance, account, repository, change, id, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    source.provider,
                    source.instance,
                    source.account,
                    target.repository,
                    target.change,
                    anchor.id,
                    comment_anchor_json(anchor).to_string(),
                ],
            )?;
        }
        Ok(tx.commit()?)
    }

    pub fn save_review_comment_anchor(
        &self,
        target: &ReviewTarget,
        anchor: &CommentAnchor,
    ) -> Result<(), StoreError> {
        if !target.is_complete() || !anchor_is_complete(anchor) {
            return Err(invalid());
        }
        let source = &target.source;
        self.conn.execute(
            "INSERT INTO review_comment_anchors
                (provider, instance, account, repository, change, id, payload)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (provider, instance, account, repository, change, id)
             DO UPDATE SET payload = excluded.payload",
            params![
                source.provider,
                source.instance,
                source.account,
                target.repository,
                target.change,
                anchor.id,
                comment_anchor_json(anchor).to_string(),
            ],
        )?;
        Ok(())
    }

    pub fn list_review_comment_anchors(
        &self,
        target: &ReviewTarget,
    ) -> Result<Vec<CommentAnchor>, StoreError> {
        if !target.is_complete() {
            return Err(invalid());
        }
        if self.schema_version()? < REVIEW_CHECKPOINTS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let source = &target.source;
        let mut query = self.conn.prepare(
            "SELECT payload FROM review_comment_anchors
             WHERE provider = ?1 AND instance = ?2 AND account = ?3
               AND repository = ?4 AND change = ?5
             ORDER BY id",
        )?;
        query
            .query_map(
                params![
                    source.provider,
                    source.instance,
                    source.account,
                    target.repository,
                    target.change,
                ],
                |row| row.get::<_, String>(0),
            )?
            .map(|row| parse_comment_anchor(&decode(&row?)?))
            .collect()
    }

    pub fn delete_review_comment_anchor(
        &self,
        target: &ReviewTarget,
        id: &str,
    ) -> Result<bool, StoreError> {
        if !target.is_complete() || id.trim().is_empty() {
            return Err(invalid());
        }
        let source = &target.source;
        Ok(self.conn.execute(
            "DELETE FROM review_comment_anchors
             WHERE provider = ?1 AND instance = ?2 AND account = ?3
               AND repository = ?4 AND change = ?5 AND id = ?6",
            params![
                source.provider,
                source.instance,
                source.account,
                target.repository,
                target.change,
                id,
            ],
        )? != 0)
    }
}

pub fn review_draft_json(draft: &ReviewDraft) -> Value {
    let mut value = target_json(&draft.target);
    value["id"] = json!(draft.id);
    value["revision"] = json!(draft.revision);
    value["body"] = json!(draft.body);
    value
}

pub fn parse_review_draft(value: &Value) -> Result<ReviewDraft, StoreError> {
    let draft = ReviewDraft {
        id: string(value, "id")?,
        target: parse_target(value)?,
        revision: string(value, "revision")?,
        body: string(value, "body")?,
    };
    draft.is_complete().then_some(draft).ok_or_else(invalid)
}

pub fn review_item_json(item: &ReviewInboxItem) -> Value {
    let mut value = target_json(&item.target);
    let facts = &item.facts;
    let (host, context_only) = evaluate_host_approvals(&item.target, item.approvals.clone());
    value["id"] = json!(item.id);
    value["title"] = json!(item.title);
    value["kind"] = json!(item.kind.as_str());
    value["next_action"] = json!(item.kind.next_action().as_str());
    value["host_says"] = json!({
        "approval_state": facts.host_says.approval_state,
        "approval_rules": facts.host_says.approval_rules,
        "approvals": host.iter().map(approval_json).collect::<Vec<_>>(),
    });
    value["supremal_saw"] = json!({
        "revision": facts.supremal_saw.revision,
        "trunk": facts.supremal_saw.trunk,
        "rehearsal": facts.supremal_saw.rehearsal,
        "observed_at_ms": facts.supremal_saw.observed_at_ms,
    });
    value["proof_verifies"] = json!(facts.proof_verifies.as_str());
    value["allowed_now"] = json!(
        facts
            .allowed_now
            .actions
            .iter()
            .map(|kind| kind.as_str())
            .collect::<Vec<_>>()
    );
    value["context_only"] = json!(context_only.iter().map(approval_json).collect::<Vec<_>>());
    value
}

fn parse_review_item(value: &Value) -> Result<ReviewInboxItem, StoreError> {
    let host = &value["host_says"];
    let saw = &value["supremal_saw"];
    Ok(ReviewInboxItem {
        id: string(value, "id")?,
        target: parse_target(value)?,
        title: string(value, "title")?,
        kind: ReviewItemKind::parse(&string(value, "kind")?).ok_or_else(invalid)?,
        facts: FourFacts {
            host_says: HostSays {
                approval_state: optional_string(host, "approval_state")?,
                approval_rules: optional_string(host, "approval_rules")?,
            },
            supremal_saw: SupremalSaw {
                revision: string(saw, "revision")?,
                trunk: optional_string(saw, "trunk")?,
                rehearsal: optional_string(saw, "rehearsal")?,
                observed_at_ms: saw["observed_at_ms"].as_i64().ok_or_else(invalid)?,
            },
            proof_verifies: ProofVerifies::parse(&string(value, "proof_verifies")?)
                .ok_or_else(invalid)?,
            allowed_now: AllowedNow {
                actions: array(&value["allowed_now"])?
                    .iter()
                    .map(|kind| {
                        kind.as_str()
                            .and_then(ActionKind::parse)
                            .ok_or_else(invalid)
                    })
                    .collect::<Result<_, _>>()?,
            },
        },
        approvals: array(&host["approvals"])?
            .iter()
            .chain(array(&value["context_only"])?)
            .map(parse_approval)
            .collect::<Result<_, _>>()?,
    })
}

fn target_json(target: &ReviewTarget) -> Value {
    json!({
        "provider": target.source.provider, "instance": target.source.instance,
        "account": target.source.account, "repository": target.repository, "change": target.change,
    })
}

fn parse_target(value: &Value) -> Result<ReviewTarget, StoreError> {
    Ok(ReviewTarget {
        source: ReviewAccount {
            provider: string(value, "provider")?,
            instance: string(value, "instance")?,
            account: string(value, "account")?,
        },
        repository: string(value, "repository")?,
        change: string(value, "change")?,
    })
}

fn approval_json(approval: &HostApproval) -> Value {
    json!({
        "provider": approval.provider, "instance": approval.instance,
        "repository": approval.repository, "change": approval.change,
        "reviewer": approval.reviewer, "decision": approval.decision,
    })
}

fn parse_approval(value: &Value) -> Result<HostApproval, StoreError> {
    Ok(HostApproval {
        provider: string(value, "provider")?,
        instance: string(value, "instance")?,
        repository: string(value, "repository")?,
        change: string(value, "change")?,
        reviewer: string(value, "reviewer")?,
        decision: string(value, "decision")?,
    })
}

fn string(value: &Value, name: &str) -> Result<String, StoreError> {
    value[name].as_str().map(str::to_owned).ok_or_else(invalid)
}

fn optional_string(value: &Value, name: &str) -> Result<Option<String>, StoreError> {
    if value.get(name).is_some_and(Value::is_null) {
        Ok(None)
    } else {
        Ok(Some(string(value, name)?))
    }
}

fn array(value: &Value) -> Result<&[Value], StoreError> {
    value.as_array().map(Vec::as_slice).ok_or_else(invalid)
}

fn decode(payload: &str) -> Result<Value, StoreError> {
    serde_json::from_str(payload).map_err(|_| invalid())
}

pub fn review_checkpoint_json(checkpoint: &ReviewCheckpoint) -> Value {
    let mut value = target_json(&checkpoint.target);
    value["base_rev"] = json!(checkpoint.base_rev);
    value["head_rev"] = json!(checkpoint.head_rev);
    value["updated_at_ms"] = json!(checkpoint.updated_at_ms);
    value
}

pub fn parse_review_checkpoint(value: &Value) -> Result<ReviewCheckpoint, StoreError> {
    let checkpoint = ReviewCheckpoint {
        target: parse_target(value)?,
        base_rev: string(value, "base_rev")?,
        head_rev: string(value, "head_rev")?,
        updated_at_ms: value["updated_at_ms"].as_i64().ok_or_else(invalid)?,
    };
    checkpoint
        .is_complete()
        .then_some(checkpoint)
        .ok_or_else(invalid)
}

pub fn comment_side_str(side: CommentSide) -> &'static str {
    match side {
        CommentSide::Old => "old",
        CommentSide::New => "new",
    }
}

pub fn parse_comment_side(value: &str) -> Option<CommentSide> {
    match value {
        "old" => Some(CommentSide::Old),
        "new" => Some(CommentSide::New),
        _ => None,
    }
}

pub fn comment_anchor_json(anchor: &CommentAnchor) -> Value {
    json!({
        "id": anchor.id,
        "author": anchor.author,
        "body": anchor.body,
        "path": anchor.path,
        "revision": anchor.revision,
        "line": anchor.line,
        "side": comment_side_str(anchor.side),
        "context_before": anchor.context_before,
        "target_line": anchor.target_line,
        "context_after": anchor.context_after,
    })
}

pub fn parse_comment_anchor(value: &Value) -> Result<CommentAnchor, StoreError> {
    let line = value["line"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(invalid)?;
    let side = parse_comment_side(&string(value, "side")?).ok_or_else(invalid)?;
    let string_list = |name: &str| -> Result<Vec<String>, StoreError> {
        match value.get(name) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(list) => array(list)?
                .iter()
                .map(|entry| entry.as_str().map(str::to_owned).ok_or_else(invalid))
                .collect(),
        }
    };
    let anchor = CommentAnchor {
        id: string(value, "id")?,
        author: string(value, "author")?,
        body: string(value, "body")?,
        path: string(value, "path")?,
        revision: string(value, "revision")?,
        line,
        side,
        context_before: string_list("context_before")?,
        target_line: string(value, "target_line")?,
        context_after: string_list("context_after")?,
    };
    anchor_is_complete(&anchor)
        .then_some(anchor)
        .ok_or_else(invalid)
}

pub fn relocated_comment_json(comment: &RelocatedComment) -> Value {
    let placement = match &comment.placement {
        CommentPlacement::Current { path, line, side } => json!({
            "kind": "current",
            "path": path,
            "line": line,
            "side": comment_side_str(*side),
        }),
        CommentPlacement::Outdated {
            original_path,
            original_revision,
            original_line,
            reason,
        } => json!({
            "kind": "outdated",
            "original_path": original_path,
            "original_revision": original_revision,
            "original_line": original_line,
            "reason": reason,
        }),
    };
    json!({
        "id": comment.id,
        "author": comment.author,
        "body": comment.body,
        "placement": placement,
    })
}

fn mode_name(mode: DiffMode) -> &'static str {
    match mode {
        DiffMode::Unified => "unified",
        DiffMode::Split => "split",
    }
}

fn derived_name(rule: DerivedRuleKind) -> &'static str {
    match rule {
        DerivedRuleKind::Regenerate => "regenerate",
        DerivedRuleKind::AddDifferences => "add_differences",
    }
}

pub fn review_diff_json(review: &ReviewDiff, mode: DiffMode) -> Value {
    json!({
        "mode": mode_name(mode),
        "base_rev": review.base_rev,
        "head_rev": review.head_rev,
        "compared_against_rev": review.compared_against_rev,
        "trunk_changes_removed": review.trunk_changes_removed,
        "total_files": review.total_files,
        "total_additions": review.total_additions,
        "total_deletions": review.total_deletions,
        "files": review.files.iter().map(|file| file_json(file, mode)).collect::<Vec<_>>(),
        "comments": review.comments.iter().map(relocated_comment_json).collect::<Vec<_>>(),
    })
}

fn file_json(file: &FileDiff, mode: DiffMode) -> Value {
    let (change, similarity) = match file.change_kind {
        FileChangeKind::Added => ("added", None),
        FileChangeKind::Deleted => ("deleted", None),
        FileChangeKind::Modified => ("modified", None),
        FileChangeKind::Renamed { similarity, .. } => ("renamed", Some(similarity)),
        FileChangeKind::Copied { similarity, .. } => ("copied", Some(similarity)),
    };
    let (kind, mime) = match &file.file_kind {
        FileKind::Text => ("text", None),
        FileKind::Binary => ("binary", None),
        FileKind::Image { mime } => ("image", Some(mime)),
    };
    let hunks: Vec<_> = file
        .hunks
        .iter()
        .map(|hunk| {
            let mut value = json!({
                "old_start": hunk.old_start, "old_count": hunk.old_count,
                "new_start": hunk.new_start, "new_count": hunk.new_count,
                "header": hunk.header,
            });
            match mode {
                DiffMode::Unified => {
                    value["lines"] = json!(hunk.lines.iter().map(line_json).collect::<Vec<_>>());
                }
                DiffMode::Split => {
                    let rows = to_split_rows(hunk)
                        .into_iter()
                        .map(|row| {
                            json!({
                                "left": row.left.as_ref().map(line_json),
                                "right": row.right.as_ref().map(line_json),
                            })
                        })
                        .collect::<Vec<_>>();
                    value["rows"] = json!(rows);
                }
            }
            value
        })
        .collect();
    json!({
        "path": file.path, "old_path": file.old_path, "change_kind": change, "similarity": similarity,
        "file_kind": kind, "mime": mime,
        "derived_rule": file.derived_rule.map(derived_name),
        "collapsed_by_default": file.collapsed_by_default,
        "additions": file.additions, "deletions": file.deletions,
        "hunks": hunks, "truncated": file.truncated, "truncation_reason": file.truncation_reason,
        "image_old": file.image_old.as_ref().map(image_json), "image_new": file.image_new.as_ref().map(image_json),
        "byte_size": file.byte_size,
    })
}

fn line_json(line: &DiffLine) -> Value {
    let (kind, group_id) = match line.kind {
        DiffLineKind::Context => ("context", None),
        DiffLineKind::Added => ("added", None),
        DiffLineKind::Removed => ("removed", None),
        DiffLineKind::MovedFrom { group_id } => ("moved_from", Some(group_id)),
        DiffLineKind::MovedTo { group_id } => ("moved_to", Some(group_id)),
    };
    json!({
        "kind": kind,
        "group_id": group_id,
        "old_line": line.old_line,
        "new_line": line.new_line,
        "text": line.text,
        "no_newline_at_eof": line.no_newline_at_eof,
    })
}

fn image_json(blob: &ImageBlob) -> Value {
    json!({
        "mime": blob.mime,
        "byte_size": blob.byte_size,
        "data_base64": blob.data_base64,
        "truncated": blob.truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> ReviewTarget {
        ReviewTarget {
            source: ReviewAccount {
                provider: "github".to_owned(),
                instance: "github.com".to_owned(),
                account: "alice".to_owned(),
            },
            repository: "owner/repo".to_owned(),
            change: "pull/42".to_owned(),
        }
    }

    #[test]
    fn review_checkpoint_crud_and_json_round_trip() {
        let db = crate::tests::temp_db("review-checkpoints-crud");
        let store = SqliteStore::open(&db).unwrap();
        let target = target();
        assert!(store.get_review_checkpoint(&target).unwrap().is_none());

        let checkpoint = ReviewCheckpoint {
            target: target.clone(),
            base_rev: "base-1".to_owned(),
            head_rev: "head-1".to_owned(),
            updated_at_ms: 1_000,
        };
        store.save_review_checkpoint(&checkpoint).unwrap();
        assert_eq!(
            store.get_review_checkpoint(&target).unwrap(),
            Some(checkpoint.clone())
        );
        assert_eq!(
            store.list_review_checkpoints().unwrap(),
            vec![checkpoint.clone()]
        );
        assert_eq!(
            parse_review_checkpoint(&review_checkpoint_json(&checkpoint)).unwrap(),
            checkpoint
        );

        let updated = ReviewCheckpoint {
            base_rev: "base-2".to_owned(),
            head_rev: "head-2".to_owned(),
            updated_at_ms: 2_000,
            ..checkpoint
        };
        store.save_review_checkpoint(&updated).unwrap();
        assert_eq!(store.get_review_checkpoint(&target).unwrap(), Some(updated));
        assert!(store.delete_review_checkpoint(&target).unwrap());
        assert!(!store.delete_review_checkpoint(&target).unwrap());
        assert!(store.get_review_checkpoint(&target).unwrap().is_none());

        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn review_comment_anchor_crud_and_relocated_json() {
        let db = crate::tests::temp_db("review-comment-anchors-crud");
        let mut store = SqliteStore::open(&db).unwrap();
        let target = target();
        assert!(
            store
                .list_review_comment_anchors(&target)
                .unwrap()
                .is_empty()
        );

        let anchor = CommentAnchor {
            id: "c1".to_owned(),
            author: "alice".to_owned(),
            body: "Check bounds".to_owned(),
            path: "src/lib.rs".to_owned(),
            revision: "head-1".to_owned(),
            line: 12,
            side: CommentSide::New,
            context_before: vec!["fn f() {".to_owned()],
            target_line: "    check();".to_owned(),
            context_after: vec!["}".to_owned()],
        };
        store.save_review_comment_anchor(&target, &anchor).unwrap();
        assert_eq!(
            store.list_review_comment_anchors(&target).unwrap(),
            vec![anchor.clone()]
        );
        assert_eq!(
            parse_comment_anchor(&comment_anchor_json(&anchor)).unwrap(),
            anchor
        );

        let replacement = CommentAnchor {
            id: "c2".to_owned(),
            body: "Updated note".to_owned(),
            side: CommentSide::Old,
            ..anchor.clone()
        };
        store
            .replace_review_comment_anchors(&target, std::slice::from_ref(&replacement))
            .unwrap();
        assert_eq!(
            store.list_review_comment_anchors(&target).unwrap(),
            vec![replacement]
        );
        assert!(store.delete_review_comment_anchor(&target, "c2").unwrap());
        assert!(!store.delete_review_comment_anchor(&target, "c2").unwrap());

        let current = RelocatedComment {
            id: "c1".to_owned(),
            author: "alice".to_owned(),
            body: "Check bounds".to_owned(),
            placement: CommentPlacement::Current {
                path: "src/lib.rs".to_owned(),
                line: 14,
                side: CommentSide::New,
            },
        };
        assert_eq!(
            relocated_comment_json(&current)["placement"]["kind"],
            "current"
        );
        let outdated = RelocatedComment {
            id: "c2".to_owned(),
            author: "bob".to_owned(),
            body: "Old note".to_owned(),
            placement: CommentPlacement::Outdated {
                original_path: "src/lib.rs".to_owned(),
                original_revision: "head-1".to_owned(),
                original_line: 12,
                reason: "target line or surrounding context changed".to_owned(),
            },
        };
        assert_eq!(
            relocated_comment_json(&outdated)["placement"]["kind"],
            "outdated"
        );

        drop(store);
        crate::tests::cleanup(&db);
    }
}
