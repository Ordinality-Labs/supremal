use forge_core::action::ActionKind;
use forge_core::review::{
    AllowedNow, FourFacts, HostApproval, HostSays, ProofVerifies, ReviewAccount, ReviewDraft,
    ReviewInboxItem, ReviewItemKind, ReviewTarget, SupremalSaw, build_review_inbox,
    evaluate_host_approvals,
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use crate::migrations::{PAGINATION_INDEXES_SCHEMA_VERSION, REVIEW_SCHEMA_VERSION};
use crate::{PageSlice, SqliteStore, StoreError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewCursor {
    pub next_action_rank: u8,
    pub provider: String,
    pub instance: String,
    pub account: String,
    pub id: String,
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
                "INSERT INTO review_items (provider, instance, account, id, next_action_rank, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    source.provider,
                    source.instance,
                    source.account,
                    item.id,
                    i64::from(item.kind.next_action() as u8),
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

    /// List a bounded keyset page of review inbox items ordered by
    /// `(next_action_rank, provider, instance, account, id) ASC`.
    pub fn list_review_items_page(
        &self,
        after: Option<&ReviewCursor>,
        limit: usize,
    ) -> Result<PageSlice<ReviewInboxItem>, StoreError> {
        if limit == 0 {
            return Ok(PageSlice {
                items: Vec::new(),
                has_more: false,
            });
        }
        let version = self.schema_version()?;
        if version < REVIEW_SCHEMA_VERSION {
            return Ok(PageSlice {
                items: Vec::new(),
                has_more: false,
            });
        }
        if version < PAGINATION_INDEXES_SCHEMA_VERSION {
            let mut items = self
                .list_review_items()?
                .into_iter()
                .filter(|item| {
                    after.is_none_or(|cursor| {
                        let source = &item.target.source;
                        (
                            item.kind.next_action() as u8,
                            source.provider.as_str(),
                            source.instance.as_str(),
                            source.account.as_str(),
                            item.id.as_str(),
                        ) > (
                            cursor.next_action_rank,
                            cursor.provider.as_str(),
                            cursor.instance.as_str(),
                            cursor.account.as_str(),
                            cursor.id.as_str(),
                        )
                    })
                })
                .collect::<Vec<_>>();
            let has_more = items.len() > limit;
            items.truncate(limit);
            return Ok(PageSlice { items, has_more });
        }
        let fetch_limit = i64::try_from(limit)
            .unwrap_or(i64::MAX - 1)
            .saturating_add(1);
        let mut items = if let Some(cursor) = after {
            let mut stmt = self.conn.prepare(
                "SELECT payload
                   FROM review_items
                  WHERE (next_action_rank, provider, instance, account, id)
                      > (?1, ?2, ?3, ?4, ?5)
                  ORDER BY next_action_rank ASC, provider ASC, instance ASC, account ASC, id ASC
                  LIMIT ?6",
            )?;
            stmt.query_map(
                params![
                    i64::from(cursor.next_action_rank),
                    cursor.provider,
                    cursor.instance,
                    cursor.account,
                    cursor.id,
                    fetch_limit,
                ],
                |row| row.get::<_, String>(0),
            )?
            .map(|row| parse_review_item(&decode(&row?)?))
            .collect::<Result<Vec<_>, _>>()?
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT payload
                   FROM review_items
                  ORDER BY next_action_rank ASC, provider ASC, instance ASC, account ASC, id ASC
                  LIMIT ?1",
            )?;
            stmt.query_map([fetch_limit], |row| row.get::<_, String>(0))?
                .map(|row| parse_review_item(&decode(&row?)?))
                .collect::<Result<Vec<_>, _>>()?
        };
        let has_more = items.len() > limit;
        items.truncate(limit);
        Ok(PageSlice { items, has_more })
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

    /// List a bounded keyset page of review drafts ordered by `id ASC`.
    pub fn list_review_drafts_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<PageSlice<ReviewDraft>, StoreError> {
        if limit == 0 || self.schema_version()? < REVIEW_SCHEMA_VERSION {
            return Ok(PageSlice {
                items: Vec::new(),
                has_more: false,
            });
        }
        let fetch_limit = i64::try_from(limit)
            .unwrap_or(i64::MAX - 1)
            .saturating_add(1);
        let mut items = if let Some(after_id) = after_id {
            let mut stmt = self.conn.prepare(
                "SELECT payload FROM review_drafts WHERE id > ?1 ORDER BY id ASC LIMIT ?2",
            )?;
            stmt.query_map(params![after_id, fetch_limit], |row| {
                row.get::<_, String>(0)
            })?
            .map(|row| parse_review_draft(&decode(&row?)?))
            .collect::<Result<Vec<_>, _>>()?
        } else {
            let mut stmt = self
                .conn
                .prepare("SELECT payload FROM review_drafts ORDER BY id ASC LIMIT ?1")?;
            stmt.query_map([fetch_limit], |row| row.get::<_, String>(0))?
                .map(|row| parse_review_draft(&decode(&row?)?))
                .collect::<Result<Vec<_>, _>>()?
        };
        let has_more = items.len() > limit;
        items.truncate(limit);
        Ok(PageSlice { items, has_more })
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
    serde_json::from_str(payload).map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::{HOSTED_REPOS_SCHEMA_VERSION, apply_migration};
    use rusqlite::Connection;

    fn sample_item(account: &str, id: &str, kind: ReviewItemKind) -> ReviewInboxItem {
        ReviewInboxItem {
            id: id.into(),
            kind,
            target: ReviewTarget {
                source: ReviewAccount {
                    provider: "github".into(),
                    instance: "github.com".into(),
                    account: account.into(),
                },
                repository: "org/repo".into(),
                change: id.into(),
            },
            title: format!("Review {id}"),
            facts: FourFacts {
                host_says: HostSays {
                    approval_state: None,
                    approval_rules: None,
                },
                supremal_saw: SupremalSaw {
                    revision: "rev-1".into(),
                    trunk: None,
                    rehearsal: None,
                    observed_at_ms: 1,
                },
                proof_verifies: ProofVerifies::NotRequired,
                allowed_now: AllowedNow {
                    actions: vec![ActionKind::Comment],
                },
            },
            approvals: Vec::new(),
        }
    }

    fn sample_draft(id: &str) -> ReviewDraft {
        ReviewDraft {
            id: id.into(),
            target: ReviewTarget {
                source: ReviewAccount {
                    provider: "github".into(),
                    instance: "github.com".into(),
                    account: "alice".into(),
                },
                repository: "org/repo".into(),
                change: "42".into(),
            },
            revision: "rev-1".into(),
            body: format!("draft body {id}"),
        }
    }

    fn query_plan(conn: &Connection, sql: &str) -> Vec<String> {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        stmt.query_map([], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    #[test]
    fn review_items_and_drafts_pages_use_indexed_plans_and_match_full_order() {
        let db = crate::tests::temp_db("review-keyset-pages");
        let mut store = SqliteStore::open(&db).unwrap();
        let acct_a = ReviewAccount {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "acct-a".into(),
        };
        let acct_b = ReviewAccount {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "acct-b".into(),
        };
        store
            .replace_review_items(
                &acct_a,
                &[
                    sample_item("acct-a", "m-1", ReviewItemKind::Mention),
                    sample_item("acct-a", "r-2", ReviewItemKind::ReviewRequest),
                    sample_item("acct-a", "t-1", ReviewItemKind::OpenThread),
                ],
            )
            .unwrap();
        store
            .replace_review_items(
                &acct_b,
                &[
                    sample_item("acct-b", "r-1", ReviewItemKind::ReviewRequest),
                    sample_item("acct-b", "t-2", ReviewItemKind::OpenThread),
                ],
            )
            .unwrap();

        for id in ["draft-c", "draft-a", "draft-d", "draft-b"] {
            store.save_review_draft(&sample_draft(id)).unwrap();
        }

        let reader = SqliteStore::open_readonly(&db).unwrap();
        for sql in [
            "SELECT payload FROM review_items
              WHERE (next_action_rank, provider, instance, account, id) > (0, 'github', 'github.com', 'acct-a', 'r-2')
              ORDER BY next_action_rank ASC, provider ASC, instance ASC, account ASC, id ASC LIMIT 3",
            "SELECT payload FROM review_items
              ORDER BY next_action_rank ASC, provider ASC, instance ASC, account ASC, id ASC LIMIT 3",
        ] {
            let plan = query_plan(&reader.conn, sql);
            assert!(
                plan.iter()
                    .any(|detail| detail.contains("USING INDEX idx_review_items_inbox")),
                "expected idx_review_items_inbox in {plan:?}"
            );
            assert!(
                plan.iter().all(|detail| !detail.contains("TEMP B-TREE")),
                "unexpected temp B-tree sort in {plan:?}"
            );
        }

        for sql in [
            "SELECT payload FROM review_drafts WHERE id > 'draft-a' ORDER BY id ASC LIMIT 3",
            "SELECT payload FROM review_drafts ORDER BY id ASC LIMIT 3",
        ] {
            let plan = query_plan(&reader.conn, sql);
            assert!(
                plan.iter().any(|detail| detail.contains("USING INDEX")),
                "expected index lookup in {plan:?}"
            );
            assert!(
                plan.iter().all(|detail| !detail.contains("TEMP B-TREE")),
                "unexpected temp B-tree sort in {plan:?}"
            );
        }

        let full_items = reader.list_review_items().unwrap();
        let mut paged_items = Vec::new();
        let mut cursor: Option<ReviewCursor> = None;
        loop {
            let page = reader.list_review_items_page(cursor.as_ref(), 2).unwrap();
            let has_more = page.has_more;
            if let Some(last) = page.items.last() {
                cursor = Some(ReviewCursor {
                    next_action_rank: last.kind.next_action() as u8,
                    provider: last.target.source.provider.clone(),
                    instance: last.target.source.instance.clone(),
                    account: last.target.source.account.clone(),
                    id: last.id.clone(),
                });
            }
            paged_items.extend(page.items);
            if !has_more {
                break;
            }
        }
        assert_eq!(paged_items, full_items);

        let full_drafts = reader.list_review_drafts().unwrap();
        let mut paged_drafts = Vec::new();
        let mut after_id: Option<String> = None;
        loop {
            let page = reader
                .list_review_drafts_page(after_id.as_deref(), 2)
                .unwrap();
            let has_more = page.has_more;
            after_id = page.items.last().map(|d| d.id.clone());
            paged_drafts.extend(page.items);
            if !has_more {
                break;
            }
        }
        assert_eq!(paged_drafts, full_drafts);

        drop((reader, store));
        crate::tests::cleanup(&db);
    }

    #[test]
    fn pre_v24_readonly_database_paginates_review_items_without_migrating() {
        let db = crate::tests::temp_db("review-pre-v24-readonly");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=9 {
            apply_migration(&mut conn, version).unwrap();
        }
        conn.execute_batch(
            "ALTER TABLE profile_accounts ADD COLUMN credential_key TEXT;
             ALTER TABLE profile_accounts DROP COLUMN credential_owned;
             INSERT INTO schema_migrations (version) VALUES (10);
             PRAGMA user_version = 10;",
        )
        .unwrap();
        for version in 11..=HOSTED_REPOS_SCHEMA_VERSION {
            apply_migration(&mut conn, version).unwrap();
        }
        let item_a = sample_item("acct-a", "m-1", ReviewItemKind::Mention);
        let item_b = sample_item("acct-a", "r-1", ReviewItemKind::ReviewRequest);
        for item in [&item_a, &item_b] {
            conn.execute(
                "INSERT INTO review_items (provider, instance, account, id, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    item.target.source.provider,
                    item.target.source.instance,
                    item.target.source.account,
                    item.id,
                    review_item_json(item).to_string(),
                ],
            )
            .unwrap();
        }
        drop(conn);

        let reader = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(
            reader.schema_version().unwrap(),
            HOSTED_REPOS_SCHEMA_VERSION
        );
        let first = reader.list_review_items_page(None, 1).unwrap();
        assert!(first.has_more);
        assert_eq!(first.items, vec![item_b.clone()]);
        let cursor = ReviewCursor {
            next_action_rank: item_b.kind.next_action() as u8,
            provider: item_b.target.source.provider,
            instance: item_b.target.source.instance,
            account: item_b.target.source.account,
            id: item_b.id,
        };
        let second = reader.list_review_items_page(Some(&cursor), 1).unwrap();
        assert!(!second.has_more);
        assert_eq!(second.items, vec![item_a]);

        drop(reader);
        crate::tests::cleanup(&db);
    }
}
