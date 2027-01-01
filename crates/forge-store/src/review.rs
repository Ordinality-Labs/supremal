use forge_core::action::ActionKind;
use forge_core::diff::CommentSide;
use forge_core::review::{
    AllowedNow, FourFacts, HostApproval, HostSays, ProofVerifies, ReviewAccount, ReviewDraft,
    ReviewDraftComment, ReviewInboxItem, ReviewItemKind, ReviewTarget, ReviewVerdict, SupremalSaw,
    build_review_inbox, evaluate_host_approvals,
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use crate::migrations::REVIEW_SCHEMA_VERSION;
use crate::{SqliteStore, StoreError};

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
}

pub fn review_draft_json(draft: &ReviewDraft) -> Value {
    let mut value = target_json(&draft.target);
    value["id"] = json!(draft.id);
    value["revision"] = json!(draft.revision);
    value["body"] = json!(draft.body);
    if let Some(verdict) = draft.verdict {
        value["verdict"] = json!(verdict.as_str());
    }
    if !draft.comments.is_empty() {
        value["comments"] = json!(
            draft
                .comments
                .iter()
                .map(draft_comment_json)
                .collect::<Vec<_>>()
        );
    }
    value
}

pub fn parse_review_draft(value: &Value) -> Result<ReviewDraft, StoreError> {
    let body = match value.get("body") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        _ => return Err(invalid()),
    };
    let verdict = match value.get("verdict") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(ReviewVerdict::parse(text).ok_or_else(invalid)?),
        _ => return Err(invalid()),
    };
    let comments = match value.get("comments") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(parse_draft_comment)
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(invalid()),
    };
    let draft = ReviewDraft {
        id: string(value, "id")?,
        target: parse_target(value)?,
        revision: string(value, "revision")?,
        body,
        verdict,
        comments,
    };
    draft.is_complete().then_some(draft).ok_or_else(invalid)
}

fn draft_comment_json(comment: &ReviewDraftComment) -> Value {
    let mut value = json!({
        "id": comment.id,
        "path": comment.path,
        "body": comment.body,
    });
    if let Some(start_line) = comment.start_line {
        value["start_line"] = json!(start_line);
    }
    if let Some(line) = comment.line {
        value["line"] = json!(line);
    }
    if let Some(side) = comment.side {
        value["side"] = json!(side.as_str());
    }
    value
}

fn parse_draft_comment(value: &Value) -> Result<ReviewDraftComment, StoreError> {
    let start_line = optional_u32(value, "start_line")?;
    let line = optional_u32(value, "line")?;
    let side = match value.get("side") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(CommentSide::parse(text).ok_or_else(invalid)?),
        _ => return Err(invalid()),
    };
    let comment = ReviewDraftComment {
        id: string(value, "id")?,
        path: string(value, "path")?,
        start_line,
        line,
        side,
        body: string(value, "body")?,
    };
    comment.is_complete().then_some(comment).ok_or_else(invalid)
}

fn optional_u32(value: &Value, name: &str) -> Result<Option<u32>, StoreError> {
    match value.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(invalid),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_flat_and_structured_batch_drafts_in_sqlite() {
        let dir =
            std::env::temp_dir().join(format!("sup-store-review-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = SqliteStore::open(dir.join("review.db")).unwrap();
        let flat_json = json!({
            "id": "flat-1",
            "provider": "github",
            "instance": "github.com",
            "account": "alice",
            "repository": "owner/repo",
            "change": "42",
            "revision": "rev-a",
            "body": "legacy flat draft"
        });
        let flat = parse_review_draft(&flat_json).unwrap();
        assert_eq!(flat.verdict, None);
        assert!(flat.comments.is_empty());
        assert_eq!(review_draft_json(&flat), flat_json);
        store.save_review_draft(&flat).unwrap();
        assert_eq!(store.get_review_draft("flat-1").unwrap(), Some(flat));

        let batch = ReviewDraft {
            id: "batch-1".into(),
            target: ReviewTarget {
                source: ReviewAccount {
                    provider: "github".into(),
                    instance: "github.com".into(),
                    account: "alice".into(),
                },
                repository: "owner/repo".into(),
                change: "42".into(),
            },
            revision: "rev-b".into(),
            body: "Batch summary".into(),
            verdict: Some(ReviewVerdict::RequestChanges),
            comments: vec![
                ReviewDraftComment {
                    id: "c1".into(),
                    path: "src/lib.rs".into(),
                    start_line: None,
                    line: None,
                    side: None,
                    body: "File-level feedback".into(),
                },
                ReviewDraftComment {
                    id: "c2".into(),
                    path: "src/lib.rs".into(),
                    start_line: Some(144),
                    line: Some(152),
                    side: Some(CommentSide::New),
                    body: "Range feedback".into(),
                },
            ],
        };
        store.save_review_draft(&batch).unwrap();
        let loaded = store.get_review_draft("batch-1").unwrap().unwrap();
        assert_eq!(loaded, batch);
        let serialized = review_draft_json(&loaded);
        assert_eq!(serialized["verdict"], "request_changes");
        assert_eq!(serialized["comments"].as_array().unwrap().len(), 2);
        assert_eq!(parse_review_draft(&serialized).unwrap(), batch);
    }
}
