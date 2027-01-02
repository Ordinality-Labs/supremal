//! SQLite-backed [`RateBudgetStore`] adapters for sharing per-account API quota
//! across CLI, server, and emergency stop processes.

use std::path::{Path, PathBuf};

use forge_store::{RateBudgetRecord, SqliteStore, StoreError};

use crate::model::{RateBudgetKey, RateBudgetState, RateBudgetStore};

fn record_to_state(record: RateBudgetRecord) -> RateBudgetState {
    RateBudgetState {
        hourly_limit: record.hourly_limit,
        window_start_ms: record.window_start_ms,
        spent: record.spent,
        last_remaining: record.last_remaining,
        remote_limit: record.remote_limit,
        reset_at_ms: record.reset_at_ms,
        reset_at_raw: record.reset_at_raw,
    }
}

fn state_to_record(
    key: &RateBudgetKey,
    state: &RateBudgetState,
    updated_at_ms: i64,
) -> RateBudgetRecord {
    RateBudgetRecord {
        provider: key.provider.clone(),
        instance: key.instance.clone(),
        account: key.account.clone(),
        hourly_limit: state.hourly_limit,
        window_start_ms: state.window_start_ms,
        spent: state.spent,
        last_remaining: state.last_remaining,
        remote_limit: state.remote_limit,
        reset_at_ms: state.reset_at_ms,
        reset_at_raw: state.reset_at_raw.clone(),
        updated_at_ms,
    }
}

impl RateBudgetStore for SqliteStore {
    type Error = StoreError;

    fn load_budget(&self, key: &RateBudgetKey) -> Result<Option<RateBudgetState>, Self::Error> {
        Ok(self
            .load_rate_budget(&key.provider, &key.instance, &key.account)?
            .map(record_to_state))
    }

    fn save_budget(
        &mut self,
        key: &RateBudgetKey,
        state: &RateBudgetState,
        updated_at_ms: i64,
    ) -> Result<(), Self::Error> {
        let record = state_to_record(key, state, updated_at_ms);
        self.upsert_rate_budget(&record)
    }
}

/// Path-backed SQLite [`RateBudgetStore`] adapter that reads via read-only
/// handles and writes transactionally so CLI, server, and stop processes can
/// share `rate_budgets` even when a single-writer lock is active.
#[derive(Debug, Clone)]
pub struct SqliteRateBudgetStore {
    path: PathBuf,
}

impl SqliteRateBudgetStore {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl RateBudgetStore for SqliteRateBudgetStore {
    type Error = StoreError;

    fn load_budget(&self, key: &RateBudgetKey) -> Result<Option<RateBudgetState>, Self::Error> {
        Ok(SqliteStore::load_rate_budget_at_path(
            &self.path,
            &key.provider,
            &key.instance,
            &key.account,
        )?
        .map(record_to_state))
    }

    fn save_budget(
        &mut self,
        key: &RateBudgetKey,
        state: &RateBudgetState,
        updated_at_ms: i64,
    ) -> Result<(), Self::Error> {
        let record = state_to_record(key, state, updated_at_ms);
        SqliteStore::upsert_rate_budget_at_path(&self.path, &record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{RateBudget, RateLimitSnapshot};

    #[test]
    fn sqlite_rate_budget_store_persists_and_shares_across_open_writer_lock() {
        let root =
            std::env::temp_dir().join(format!("sup-rate-budget-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let db = root.join("supremal.db");

        let mut writer = SqliteStore::open(&db).unwrap();
        let key = RateBudgetKey::new("github", "github.com", "42");
        let now_ms = 1_700_000_000_000;

        let mut budget = RateBudget::load_or_default(&writer, &key, now_ms).unwrap();
        budget.record(
            &RateLimitSnapshot {
                cost: 3,
                remaining: 4_997,
                limit: 5_000,
                reset_at: Some("2023-11-14T23:13:20Z".to_owned()),
            },
            now_ms,
        );
        budget.persist(&mut writer, &key, now_ms).unwrap();

        // While `writer` still holds the single-writer lock, a path-backed
        // SqliteRateBudgetStore can read and update the same rate_budgets row.
        let mut path_store = SqliteRateBudgetStore::new(&db);
        let mut reloaded = RateBudget::load_or_default(&path_store, &key, now_ms + 1_000).unwrap();
        assert_eq!(reloaded.spent(), 3);
        assert_eq!(reloaded.last_remaining(), Some(4_997));

        reloaded.record(
            &RateLimitSnapshot {
                cost: 2,
                remaining: 4_995,
                limit: 5_000,
                reset_at: Some("2023-11-14T23:13:20Z".to_owned()),
            },
            now_ms + 1_000,
        );
        reloaded
            .persist(&mut path_store, &key, now_ms + 1_000)
            .unwrap();

        let from_writer = RateBudget::load_or_default(&writer, &key, now_ms + 2_000).unwrap();
        assert_eq!(from_writer.spent(), 5);
        assert_eq!(from_writer.last_remaining(), Some(4_995));

        drop(writer);
        std::fs::remove_dir_all(root).unwrap();
    }
}
