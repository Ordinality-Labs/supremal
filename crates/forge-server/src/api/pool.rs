use std::ops::Deref;
use std::path::PathBuf;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};

use forge_store::{SqliteStore, StoreError};

/// Bounded pool of read-only SQLite handles backed only by `std::sync`.
pub(super) struct ReadPool {
    db: PathBuf,
    max_size: usize,
    state: Mutex<PoolState>,
    available: Condvar,
    #[cfg(test)]
    opens: AtomicUsize,
}

struct PoolState {
    idle: Vec<SqliteStore>,
    checked_out: usize,
}

pub(super) struct PooledReader<'a> {
    pool: &'a ReadPool,
    store: Option<SqliteStore>,
}

impl Deref for PooledReader<'_> {
    type Target = SqliteStore;

    fn deref(&self) -> &Self::Target {
        self.store.as_ref().expect("pooled reader present")
    }
}

impl Drop for PooledReader<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .pool
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.checked_out = guard.checked_out.saturating_sub(1);
        if let Some(store) = self.store.take() {
            guard.idle.push(store);
        }
        self.pool.available.notify_one();
    }
}

impl ReadPool {
    pub(super) fn new(db: PathBuf, max_size: usize) -> Result<Self, StoreError> {
        let max_size = max_size.max(1);
        let mut idle = Vec::with_capacity(max_size);
        for _ in 0..max_size {
            idle.push(SqliteStore::open_readonly(&db)?);
        }
        Ok(Self {
            db,
            max_size,
            state: Mutex::new(PoolState {
                idle,
                checked_out: 0,
            }),
            available: Condvar::new(),
            #[cfg(test)]
            opens: AtomicUsize::new(max_size),
        })
    }

    pub(super) fn checkout(&self) -> Result<PooledReader<'_>, StoreError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(store) = guard.idle.pop() {
                guard.checked_out += 1;
                return Ok(PooledReader {
                    pool: self,
                    store: Some(store),
                });
            }
            if guard.checked_out < self.max_size {
                guard.checked_out += 1;
                drop(guard);
                match SqliteStore::open_readonly(&self.db) {
                    Ok(store) => {
                        #[cfg(test)]
                        self.opens.fetch_add(1, Ordering::Relaxed);
                        return Ok(PooledReader {
                            pool: self,
                            store: Some(store),
                        });
                    }
                    Err(err) => {
                        let mut guard = self
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.checked_out = guard.checked_out.saturating_sub(1);
                        self.available.notify_one();
                        return Err(err);
                    }
                }
            }
            guard = self
                .available
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    #[cfg(test)]
    pub(super) fn open_count(&self) -> usize {
        self.opens.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn checked_out_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .checked_out
    }
}
