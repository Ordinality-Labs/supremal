use forge_core::action::ActionKind;
use forge_core::review::{
    AllowedNow, FourFacts, HostApproval, HostSays, ProofVerifies, ReviewAccount, ReviewDraft,
    ReviewInboxItem, ReviewItemKind, ReviewTarget, SupremalSaw, build_review_inbox,
    evaluate_host_approvals,
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use crate::migrations::{PAGINATION_INDEX_SCHEMA_VERSION, REVIEW_SCHEMA_VERSION};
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
                "INSERT INTO review_items (provider, instance, account, id, sort_key, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    source.provider,
                    source.instance,
                    source.account,
                    item.id,
                    review_item_sort_key(item),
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

    /// List a bounded page of review items ordered by `sort_key ASC` after an optional cursor.
    pub fn list_review_items_page(
        &self,
        after_key: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReviewInboxItem>, StoreError> {
        let version = self.schema_version()?;
        if version < REVIEW_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        if version < PAGINATION_INDEX_SCHEMA_VERSION {
            let mut items = self
                .list_review_items()?
                .into_iter()
                .map(|item| (review_item_sort_key(&item), item))
                .filter(|(key, _)| after_key.is_none_or(|cursor| key.as_str() > cursor))
                .collect::<Vec<_>>();
            items.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            items.truncate(limit);
            return Ok(items.into_iter().map(|(_, item)| item).collect());
        }
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        if let Some(after_key) = after_key {
            let mut query = self.conn.prepare(
                "SELECT payload FROM review_items WHERE sort_key > ?1 ORDER BY sort_key ASC LIMIT ?2",
            )?;
            query
                .query_map(params![after_key, limit], |row| row.get::<_, String>(0))?
                .map(|row| parse_review_item(&decode(&row?)?))
                .collect()
        } else {
            let mut query = self
                .conn
                .prepare("SELECT payload FROM review_items ORDER BY sort_key ASC LIMIT ?1")?;
            query
                .query_map(params![limit], |row| row.get::<_, String>(0))?
                .map(|row| parse_review_item(&decode(&row?)?))
                .collect()
        }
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

    /// List a bounded page of review drafts ordered by ID (`id ASC`) after an optional cursor.
    pub fn list_review_drafts_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReviewDraft>, StoreError> {
        if self.schema_version()? < REVIEW_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        if let Some(after_id) = after_id {
            let mut query = self.conn.prepare(
                "SELECT payload FROM review_drafts WHERE id > ?1 ORDER BY id ASC LIMIT ?2",
            )?;
            query
                .query_map(params![after_id, limit], |row| row.get::<_, String>(0))?
                .map(|row| parse_review_draft(&decode(&row?)?))
                .collect()
        } else {
            let mut query = self
                .conn
                .prepare("SELECT payload FROM review_drafts ORDER BY id ASC LIMIT ?1")?;
            query
                .query_map(params![limit], |row| row.get::<_, String>(0))?
                .map(|row| parse_review_draft(&decode(&row?)?))
                .collect()
        }
    }

    pub fn delete_review_draft(&self, id: &str) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .execute("DELETE FROM review_drafts WHERE id = ?1", [id])?
            != 0)
    }
}

pub fn review_item_sort_key(item: &ReviewInboxItem) -> String {
    let source = &item.target.source;
    json!([
        item.kind.next_action() as u8,
        source.provider,
        source.instance,
        source.account,
        item.id,
    ])
    .to_string()
}

pub(crate) fn review_item_sort_key_from_payload(
    provider: &str,
    instance: &str,
    account: &str,
    id: &str,
    payload: &str,
) -> String {
    let next_action = serde_json::from_str::<Value>(payload)
        .ok()
        .and_then(|value| value.get("kind").and_then(Value::as_str).map(str::to_owned))
        .and_then(|kind| ReviewItemKind::parse(&kind))
        .map_or(u8::MAX, |kind| kind.next_action() as u8);
    json!([next_action, provider, instance, account, id]).to_string()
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
