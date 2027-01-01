//! Persisted monotonic clock watermark and abnormal forward-jump guard.

use std::cell::Cell;
use std::time::Instant;

use rusqlite::{Connection, OptionalExtension};

use crate::StoreError;
use crate::migrations::{RESERVATION_TTL_AND_CLOCK_SCHEMA_VERSION, read_user_version};

/// Default threshold for detecting an abnormal forward wall-clock jump relative
/// to the process monotonic clock (`Instant`), in milliseconds (5 minutes).
pub const DEFAULT_MAX_FORWARD_JUMP_MS: i64 = 300_000;

/// Result of clamping a wall-clock sample against the persisted monotonic
/// watermark and optional in-process monotonic anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockSample {
    pub effective_ms: i64,
    pub jumped_backward: bool,
    pub jumped_forward: bool,
}

/// Guards store timestamps against backward wall-clock jumps (using the
/// persisted `clock_watermark` table) and optionally against abnormal forward
/// jumps (using an in-process `Instant` anchor).
pub(crate) struct ClockGuard {
    anchor: Cell<Option<(i64, Instant)>>,
    max_forward_jump_ms: Option<i64>,
}

impl ClockGuard {
    pub(crate) fn watermark_only() -> Self {
        Self {
            anchor: Cell::new(None),
            max_forward_jump_ms: None,
        }
    }

    pub(crate) fn with_forward_jump_guard(max_forward_jump_ms: i64) -> Self {
        Self {
            anchor: Cell::new(None),
            max_forward_jump_ms: Some(max_forward_jump_ms),
        }
    }

    /// Compute the guarded effective timestamp and advance the persisted
    /// `clock_watermark` inside an active write transaction.
    ///
    /// Call [`Self::commit_anchor`] after the transaction commits so rolled-back
    /// transactions do not move the in-process monotonic anchor.
    pub(crate) fn advance_in_tx(
        &self,
        tx: &Connection,
        wall_now_ms: i64,
    ) -> Result<ClockSample, StoreError> {
        let watermark = read_watermark(tx)?;
        let sample = self.evaluate(watermark, wall_now_ms);
        if sample.effective_ms > watermark {
            tx.execute(
                "INSERT INTO clock_watermark (singleton, high_water_ms)
                 VALUES (1, ?1)
                 ON CONFLICT(singleton) DO UPDATE
                 SET high_water_ms = MAX(high_water_ms, excluded.high_water_ms)",
                [sample.effective_ms],
            )?;
        }
        Ok(sample)
    }

    /// Record the committed effective timestamp as the in-process monotonic
    /// anchor when no abnormal forward jump occurred.
    pub(crate) fn commit_anchor(&self, sample: ClockSample) {
        if !sample.jumped_forward {
            self.anchor.set(Some((sample.effective_ms, Instant::now())));
        }
    }

    /// Compute the guarded effective timestamp without writing to the database.
    pub(crate) fn read_clamped(
        &self,
        conn: &Connection,
        wall_now_ms: i64,
    ) -> Result<ClockSample, StoreError> {
        let watermark = read_watermark(conn)?;
        Ok(self.evaluate(watermark, wall_now_ms))
    }

    fn evaluate(&self, watermark: i64, wall_now_ms: i64) -> ClockSample {
        if wall_now_ms < watermark {
            return ClockSample {
                effective_ms: watermark,
                jumped_backward: true,
                jumped_forward: false,
            };
        }
        if let (Some(limit), Some((anchor_ms, anchor_instant))) =
            (self.max_forward_jump_ms, self.anchor.get())
        {
            let mono_elapsed_ms =
                i64::try_from(anchor_instant.elapsed().as_millis()).unwrap_or(i64::MAX);
            let expected_ms = anchor_ms.saturating_add(mono_elapsed_ms);
            if wall_now_ms.saturating_sub(expected_ms) > limit {
                return ClockSample {
                    effective_ms: expected_ms.max(watermark),
                    jumped_backward: false,
                    jumped_forward: true,
                };
            }
        }
        ClockSample {
            effective_ms: wall_now_ms.max(watermark),
            jumped_backward: false,
            jumped_forward: false,
        }
    }
}

/// Read the persisted high-water mark, returning `0` on older schemas that do
/// not yet have the `clock_watermark` table.
pub(crate) fn read_watermark(conn: &Connection) -> Result<i64, StoreError> {
    if read_user_version(conn)? < RESERVATION_TTL_AND_CLOCK_SCHEMA_VERSION {
        return Ok(0);
    }
    Ok(conn
        .query_row(
            "SELECT high_water_ms FROM clock_watermark WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(0))
}
