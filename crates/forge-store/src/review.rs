use forge_core::action::ActionKind;
use forge_core::review::{
    AllowedNow, FourFacts, HostApproval, HostSays, ProofVerifies, ReviewAccount, ReviewDraft,
    ReviewInboxItem, ReviewItemKind, ReviewTarget, SupremalSaw, build_review_inbox,
    evaluate_host_approvals,
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use crate::migrations::REVIEW_SCHEMA_VERSION;
use crate::{SqliteStore, StoreError, redact_json_strings, redact_stored_text};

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
                    redact_stored_text(&review_item_json(item).to_string())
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
            params![
                draft.id,
                redact_stored_text(&review_draft_json(draft).to_string())
            ],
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
    let mut value: Value = serde_json::from_str(payload).map_err(|_| invalid())?;
    redact_json_strings(&mut value);
    Ok(value)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn temp_db(label: &str) -> (PathBuf, PathBuf) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sup-store-review-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("supremal.db");
        (dir, db)
    }

    fn fixture_token(tag: &str) -> String {
        format!("{}{}{tag}0123456789AbCdEfGhIjKl", "gh", "p_")
    }

    fn sample_target() -> ReviewTarget {
        ReviewTarget {
            source: ReviewAccount {
                provider: "github".into(),
                instance: "github.com".into(),
                account: "alice".into(),
            },
            repository: "owner/repo".into(),
            change: "42".into(),
        }
    }

    fn sample_item(title: String) -> ReviewInboxItem {
        ReviewInboxItem {
            id: "pr-42".into(),
            target: sample_target(),
            title,
            kind: ReviewItemKind::ReviewRequest,
            facts: FourFacts {
                host_says: HostSays {
                    approval_state: Some("review_required".into()),
                    approval_rules: Some("codeowners".into()),
                },
                supremal_saw: SupremalSaw {
                    revision: "abc123".into(),
                    trunk: None,
                    rehearsal: None,
                    observed_at_ms: 100,
                },
                proof_verifies: ProofVerifies::NotRequired,
                allowed_now: AllowedNow {
                    actions: vec![ActionKind::Comment],
                },
            },
            approvals: vec![],
        }
    }

    #[test]
    fn write_redacts_review_items_and_drafts_in_sqlite() {
        let (dir, db_path) = temp_db("write");
        let item_token = fixture_token("ItemWrite");
        let draft_token = fixture_token("DraftWrite");
        let mut store = SqliteStore::open(&db_path).unwrap();
        let item = sample_item(format!("Review token {item_token}"));
        store
            .replace_review_items(&item.target.source, std::slice::from_ref(&item))
            .unwrap();
        let draft = ReviewDraft {
            id: "d1".into(),
            target: sample_target(),
            revision: "abc123".into(),
            body: format!("Authorization: Bearer {draft_token}"),
        };
        store.save_review_draft(&draft).unwrap();

        let raw_item: String = store
            .conn
            .query_row(
                "SELECT payload FROM review_items WHERE id = 'pr-42'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!raw_item.contains(&item_token));
        assert!(raw_item.contains("[REDACTED]"));

        let raw_draft: String = store
            .conn
            .query_row(
                "SELECT payload FROM review_drafts WHERE id = 'd1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!raw_draft.contains(&draft_token));
        assert!(raw_draft.contains("[REDACTED]"));

        let items = store.list_review_items().unwrap();
        assert_eq!(items.len(), 1);
        assert!(!items[0].title.contains(&item_token));
        assert!(items[0].title.contains("[REDACTED]"));

        let stored_draft = store.get_review_draft("d1").unwrap().unwrap();
        assert!(!stored_draft.body.contains(&draft_token));
        assert!(stored_draft.body.contains("[REDACTED]"));

        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_redacts_legacy_unredacted_review_rows() {
        let (dir, db_path) = temp_db("legacy-read");
        let item_token = fixture_token("LegacyItem");
        let draft_token = fixture_token("LegacyDraft");
        let store = SqliteStore::open(&db_path).unwrap();
        let item = sample_item(format!("Legacy title {item_token}"));
        let draft = ReviewDraft {
            id: "legacy-draft".into(),
            target: sample_target(),
            revision: "abc123".into(),
            body: format!("Legacy body {draft_token}"),
        };
        // Simulate legacy rows written before storage redaction was applied.
        store
            .conn
            .execute(
                "INSERT INTO review_items (provider, instance, account, id, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    item.target.source.provider,
                    item.target.source.instance,
                    item.target.source.account,
                    item.id,
                    review_item_json(&item).to_string()
                ],
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO review_drafts (id, payload) VALUES (?1, ?2)",
                params![draft.id, review_draft_json(&draft).to_string()],
            )
            .unwrap();

        let items = store.list_review_items().unwrap();
        assert_eq!(items.len(), 1);
        assert!(!items[0].title.contains(&item_token));
        assert!(items[0].title.contains("[REDACTED]"));

        let fetched = store.get_review_draft("legacy-draft").unwrap().unwrap();
        assert!(!fetched.body.contains(&draft_token));
        assert!(fetched.body.contains("[REDACTED]"));

        let listed = store.list_review_drafts().unwrap();
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].body.contains(&draft_token));
        assert!(listed[0].body.contains("[REDACTED]"));

        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
