use forge_core::account::AccountId;
use forge_core::action::ActionKind;
use forge_core::review::{
    AllowedNow, FourFacts, HostApproval, HostSays, ProofVerifies, ReviewAccount, ReviewDraft,
    ReviewInboxItem, ReviewItemKind, ReviewTarget, SupremalSaw, build_review_inbox,
    evaluate_host_approvals,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use crate::migrations::{REVIEW_ACCOUNT_LINK_SCHEMA_VERSION, REVIEW_SCHEMA_VERSION};
use crate::{SqliteStore, StoreError};

fn invalid() -> StoreError {
    StoreError::InvalidInput("invalid review record".to_owned())
}

pub(crate) fn resolve_review_account_id(
    conn: &Connection,
    source: &ReviewAccount,
) -> rusqlite::Result<Option<String>> {
    let provider = source.provider.to_ascii_lowercase();
    let instance = source.instance.to_ascii_lowercase();
    let account = source.account.as_str();

    if let Some(id) = conn
        .query_row(
            "SELECT id FROM profile_accounts WHERE id = ?1 AND provider = ?2 AND instance = ?3",
            params![account, provider, instance],
            |row| row.get::<_, String>(0),
        )
        .optional()?
    {
        return Ok(Some(id));
    }

    let candidate_id = format!("{provider}:{instance}:{account}");
    if let Some(id) = conn
        .query_row(
            "SELECT id FROM profile_accounts WHERE id = ?1",
            [&candidate_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
    {
        return Ok(Some(id));
    }

    conn.query_row(
        "SELECT pa.id
         FROM profile_accounts pa
         JOIN credential_refs cr
           ON lower(cr.provider) = pa.provider
          AND lower(cr.instance) = pa.instance
          AND pa.id = pa.provider || ':' || pa.instance || ':' || cr.provider_user_id
         WHERE pa.provider = ?1
           AND pa.instance = ?2
           AND cr.login = ?3
         ORDER BY pa.active DESC, pa.id ASC
         LIMIT 1",
        params![provider, instance, account],
        |row| row.get::<_, String>(0),
    )
    .optional()
}

fn is_review_account_inactive(conn: &Connection, source: &ReviewAccount) -> rusqlite::Result<bool> {
    let provider = source.provider.to_ascii_lowercase();
    let instance = source.instance.to_ascii_lowercase();
    let account = source.account.as_str();
    let candidate_id = format!("{provider}:{instance}:{account}");

    conn.query_row(
        "SELECT EXISTS(
            SELECT 1
            FROM profile_accounts inactive
            WHERE inactive.active = 0
              AND inactive.provider = ?1
              AND inactive.instance = ?2
              AND (
                inactive.id = ?3
                OR inactive.id = ?4
                OR EXISTS (
                    SELECT 1
                    FROM credential_refs cr
                    WHERE lower(cr.provider) = inactive.provider
                      AND lower(cr.instance) = inactive.instance
                      AND cr.login = ?3
                      AND inactive.id = inactive.provider || ':' || inactive.instance || ':' || cr.provider_user_id
                )
              )
        )",
        params![provider, instance, account, candidate_id],
        |row| row.get(0),
    )
}

fn validate_review_items(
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
    Ok(())
}

impl SqliteStore {
    pub fn replace_review_items(
        &mut self,
        source: &ReviewAccount,
        items: &[ReviewInboxItem],
    ) -> Result<(), StoreError> {
        validate_review_items(source, items)?;
        let tx = self.conn.transaction()?;
        let account_id = resolve_review_account_id(&tx, source)?;
        tx.execute(
            "DELETE FROM review_items WHERE provider = ?1 AND instance = ?2 AND account = ?3",
            params![source.provider, source.instance, source.account],
        )?;
        for item in items {
            tx.execute(
                "INSERT INTO review_items (provider, instance, account, id, payload, account_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    source.provider,
                    source.instance,
                    source.account,
                    item.id,
                    review_item_json(item).to_string(),
                    account_id.as_deref()
                ],
            )?;
        }
        Ok(tx.commit()?)
    }

    pub fn replace_review_items_for_account(
        &mut self,
        account: &AccountId,
        source: &ReviewAccount,
        items: &[ReviewInboxItem],
    ) -> Result<(), StoreError> {
        validate_review_items(source, items)?;
        if !source.provider.eq_ignore_ascii_case(account.provider())
            || !source.instance.eq_ignore_ascii_case(account.instance())
        {
            return Err(invalid());
        }
        let account_id = account.to_string();
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM review_items
             WHERE (provider = ?1 AND instance = ?2 AND account = ?3)
                OR account_id = ?4",
            params![source.provider, source.instance, source.account, account_id],
        )?;
        for item in items {
            tx.execute(
                "INSERT INTO review_items (provider, instance, account, id, payload, account_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    source.provider,
                    source.instance,
                    source.account,
                    item.id,
                    review_item_json(item).to_string(),
                    account_id
                ],
            )?;
        }
        Ok(tx.commit()?)
    }

    pub fn list_review_items(&self) -> Result<Vec<ReviewInboxItem>, StoreError> {
        let version = self.schema_version()?;
        if version < REVIEW_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let sql = if version >= REVIEW_ACCOUNT_LINK_SCHEMA_VERSION {
            "SELECT ri.payload
             FROM review_items ri
             LEFT JOIN profile_accounts pa ON pa.id = ri.account_id
             WHERE (ri.account_id IS NOT NULL AND pa.active = 1)
                OR (
                    ri.account_id IS NULL
                    AND NOT EXISTS (
                        SELECT 1
                        FROM profile_accounts inactive
                        WHERE inactive.active = 0
                          AND inactive.provider = lower(ri.provider)
                          AND inactive.instance = lower(ri.instance)
                          AND (
                              inactive.id = ri.account
                              OR inactive.id = lower(ri.provider) || ':' || lower(ri.instance) || ':' || ri.account
                              OR EXISTS (
                                  SELECT 1
                                  FROM credential_refs cr
                                  WHERE lower(cr.provider) = inactive.provider
                                    AND lower(cr.instance) = inactive.instance
                                    AND cr.login = ri.account
                                    AND inactive.id = inactive.provider || ':' || inactive.instance || ':' || cr.provider_user_id
                              )
                          )
                    )
                )"
        } else {
            "SELECT ri.payload
             FROM review_items ri
             WHERE NOT EXISTS (
                 SELECT 1
                 FROM profile_accounts inactive
                 WHERE inactive.active = 0
                   AND inactive.provider = lower(ri.provider)
                   AND inactive.instance = lower(ri.instance)
                   AND (
                       inactive.id = ri.account
                       OR inactive.id = lower(ri.provider) || ':' || lower(ri.instance) || ':' || ri.account
                       OR EXISTS (
                           SELECT 1
                           FROM credential_refs cr
                           WHERE lower(cr.provider) = inactive.provider
                             AND lower(cr.instance) = inactive.instance
                             AND cr.login = ri.account
                             AND inactive.id = inactive.provider || ':' || inactive.instance || ':' || cr.provider_user_id
                       )
                   )
             )"
        };
        let mut query = self.conn.prepare(sql)?;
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
        let account_id = resolve_review_account_id(&self.conn, &draft.target.source)?;
        self.conn.execute(
            "INSERT INTO review_drafts (id, payload, account_id) VALUES (?1, ?2, ?3)
             ON CONFLICT (id) DO UPDATE SET payload = excluded.payload, account_id = excluded.account_id",
            params![
                draft.id,
                review_draft_json(draft).to_string(),
                account_id.as_deref()
            ],
        )?;
        Ok(())
    }

    pub fn get_review_draft(&self, id: &str) -> Result<Option<ReviewDraft>, StoreError> {
        let version = self.schema_version()?;
        if version < REVIEW_SCHEMA_VERSION {
            return Ok(None);
        }
        let row: Option<(String, Option<String>)> = if version >= REVIEW_ACCOUNT_LINK_SCHEMA_VERSION
        {
            self.conn
                .query_row(
                    "SELECT rd.payload, rd.account_id
                     FROM review_drafts rd
                     LEFT JOIN profile_accounts pa ON pa.id = rd.account_id
                     WHERE rd.id = ?1 AND (rd.account_id IS NULL OR pa.active = 1)",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?
        } else {
            self.conn
                .query_row(
                    "SELECT payload FROM review_drafts WHERE id = ?1",
                    [id],
                    |row| Ok((row.get(0)?, None)),
                )
                .optional()?
        };
        let Some((payload, account_id)) = row else {
            return Ok(None);
        };
        let draft = parse_review_draft(&decode(&payload)?)?;
        if account_id.is_none() && is_review_account_inactive(&self.conn, &draft.target.source)? {
            return Ok(None);
        }
        Ok(Some(draft))
    }

    pub fn list_review_drafts(&self) -> Result<Vec<ReviewDraft>, StoreError> {
        let version = self.schema_version()?;
        if version < REVIEW_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let rows: Vec<(String, Option<String>)> = if version >= REVIEW_ACCOUNT_LINK_SCHEMA_VERSION {
            let mut query = self.conn.prepare(
                "SELECT rd.payload, rd.account_id
                 FROM review_drafts rd
                 LEFT JOIN profile_accounts pa ON pa.id = rd.account_id
                 WHERE rd.account_id IS NULL OR pa.active = 1
                 ORDER BY rd.id",
            )?;
            query
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?
        } else {
            let mut query = self
                .conn
                .prepare("SELECT payload FROM review_drafts ORDER BY id")?;
            query
                .query_map([], |row| Ok((row.get(0)?, None)))?
                .collect::<Result<Vec<_>, _>>()?
        };
        let mut drafts = Vec::with_capacity(rows.len());
        for (payload, account_id) in rows {
            let draft = parse_review_draft(&decode(&payload)?)?;
            if account_id.is_none() && is_review_account_inactive(&self.conn, &draft.target.source)?
            {
                continue;
            }
            drafts.push(draft);
        }
        Ok(drafts)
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
