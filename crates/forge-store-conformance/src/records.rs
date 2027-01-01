use std::sync::Barrier;
use std::time::Duration;

use forge_store::roles::{Guarantee, RecordsStore, StorageRole};
use forge_store::{
    DerivedRecord, Observation, ObservationInput, RecordKind, StoreError, ViewMeta, sha256_hex,
};

use crate::{
    BackendInfo, DeterministicRng, FaultKind, FaultOutcome, Report, SuiteConfig, ensure,
    redact_error,
};

/// Disposable namespace fixture for a [`RecordsStore`] backend.
///
/// `open` must return independent handles pointing at the same test namespace.
/// Fault-injection hooks are optional to implement; authoritative backends must
/// exercise them before [`Report::admit`] succeeds.
pub trait RecordsFixture: Sync {
    fn info(&self) -> BackendInfo;
    fn open(&self) -> Result<Box<dyn RecordsStore>, StoreError>;

    /// Interrupt an observation append at the requested fault boundary.
    fn interrupt_append(
        &self,
        _input: &ObservationInput,
        _fault: FaultKind,
    ) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }

    /// Kill a multi-record derived commit after prepare, before durable commit.
    fn interrupt_commit(
        &self,
        _expected: &ViewMeta,
        _next: &ViewMeta,
        _rows: &[DerivedRecord],
    ) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }

    /// Apply a simulated wall-clock jump (in milliseconds, positive or negative).
    fn skew_clock(&self, _delta_ms: i64) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }

    /// Restart the active writer handle or service against the same storage namespace.
    fn restart_writer(&self) -> Result<FaultOutcome, StoreError> {
        for _ in 0..25 {
            match self.open() {
                Ok(_) => return Ok(FaultOutcome::Exercised),
                Err(StoreError::WriterLocked { .. }) => {
                    std::thread::park_timeout(Duration::from_millis(2));
                }
                Err(err) => return Err(err),
            }
        }
        let _ = self.open()?;
        Ok(FaultOutcome::Exercised)
    }

    /// Export/snapshot, replace the active namespace, and restore into it.
    fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }
}

fn make_input(seed: u64, index: usize, rng: &mut DeterministicRng) -> ObservationInput {
    let payload = format!("{{\"seed\":{seed},\"value\":{}}}", rng.next_u64());
    ObservationInput {
        provider: "conformance".into(),
        instance: "local".into(),
        account: "test".into(),
        native_id: format!("event-{seed}-{index}"),
        observed_at_ms: if index.is_multiple_of(2) {
            1_000 + index as i64
        } else {
            -(index as i64)
        },
        occurred_at_ms: -(index as i64),
        payload_digest: sha256_hex(payload.as_bytes()),
        payload,
    }
}

fn to_input(row: &Observation) -> ObservationInput {
    ObservationInput {
        provider: row.provider.clone(),
        instance: row.instance.clone(),
        account: row.account.clone(),
        native_id: row.native_id.clone(),
        observed_at_ms: row.observed_at_ms,
        occurred_at_ms: row.occurred_at_ms,
        payload_digest: row.payload_digest.clone(),
        payload: row.payload.clone(),
    }
}

fn open_sequential(fixture: &dyn RecordsFixture) -> Result<Box<dyn RecordsStore>, String> {
    for _ in 0..25 {
        match fixture.open() {
            Ok(store) => return Ok(store),
            Err(StoreError::WriterLocked { .. }) => {
                std::thread::park_timeout(Duration::from_millis(2));
            }
            Err(err) => return Err(redact_error(err)),
        }
    }
    fixture.open().map_err(redact_error)
}

fn audit_observations(
    fixture: &dyn RecordsFixture,
    accepted: &[(i64, ObservationInput)],
) -> Result<(), String> {
    let rows = open_sequential(fixture)?
        .observations_after(0)
        .map_err(redact_error)?;
    ensure(
        rows.len() == accepted.len(),
        "committed log differs from the accepted-write ledger",
    )?;
    ensure(
        rows.windows(2).all(|pair| pair[0].seq < pair[1].seq),
        "append sequence is not strictly increasing",
    )?;
    for (row, (seq, input)) in rows.iter().zip(accepted) {
        ensure(
            row.seq == *seq && to_input(row) == *input,
            "an accepted record is missing, reordered, or changed",
        )?;
    }
    Ok(())
}

fn audit_views(
    fixture: &dyn RecordsFixture,
    rows: &[DerivedRecord],
    revision: &ViewMeta,
) -> Result<(), String> {
    let store = open_sequential(fixture)?;
    ensure(
        store.view_meta().map_err(redact_error)?.as_ref() == Some(revision),
        "accepted view revision changed during recovery",
    )?;
    for row in rows {
        ensure(
            store.get_derived(row.kind, &row.id).map_err(redact_error)? == Some(row.clone()),
            "an accepted derived record changed during recovery",
        )?;
    }
    Ok(())
}

/// Run the full `RecordsStore` conformance suite against `fixture`.
pub fn records_suite(fixture: &dyn RecordsFixture, config: SuiteConfig) -> Report {
    use Guarantee::*;
    let seed = config.seed;
    let mut report = Report::new(StorageRole::Records, fixture.info(), seed);
    let mut rng = DeterministicRng::new(seed);
    let inputs: Vec<_> = (0..8).map(|i| make_input(seed, i, &mut rng)).collect();

    let mut fault_order = [
        (FaultKind::KillPrepared, "killed_prepared_writer"),
        (FaultKind::KillDurable, "lost_reply_after_durable_commit"),
        (FaultKind::DropConnection, "dropped_connection"),
        (FaultKind::StorageFull, "full_storage"),
    ];
    rng.shuffle(&mut fault_order);
    let fault_names: Vec<&str> = fault_order.iter().map(|(_, name)| *name).collect();
    report.set_workload_digest(sha256_hex(
        format!("records:{seed}:{inputs:?}:{fault_names:?}").as_bytes(),
    ));
    for step in [
        "ordered_append_with_clock_changes",
        "unique_retry_keys",
        "read_your_own_writes",
        "multi_record_commit",
        "compare_and_set_and_race",
        "writer_restart_durability",
        "killed_transaction_is_atomic",
    ] {
        report.push_schedule(step);
    }
    for (_, name) in &fault_order {
        report.push_schedule(*name);
    }
    report.push_schedule("clock_skew_ordering");
    report.push_schedule("export_and_restore_audit");

    let mut accepted = Vec::new();
    report.record_check(
        "ordered_append_with_clock_changes",
        Some(OrderedAppend),
        None,
        (|| {
            ensure(
                open_sequential(fixture)?
                    .observations_after(0)
                    .map_err(redact_error)?
                    .is_empty(),
                "fresh store already contains observations",
            )?;
            for input in &inputs {
                let seq = open_sequential(fixture)?
                    .append_observation(input)
                    .map_err(redact_error)?
                    .ok_or("a fresh observation was not accepted")?;
                accepted.push((seq, input.clone()));
            }
            audit_observations(fixture, &accepted)
        })(),
    );

    report.record_check(
        "unique_retry_keys",
        Some(UniqueKeys),
        None,
        (|| {
            for (_, input) in &accepted {
                ensure(
                    open_sequential(fixture)?
                        .append_observation(input)
                        .map_err(redact_error)?
                        .is_none(),
                    "retry applied the same input twice",
                )?;
            }
            audit_observations(fixture, &accepted)
        })(),
    );

    let row = DerivedRecord {
        kind: RecordKind::Repository,
        id: format!("read-own-write-{seed}"),
        source_seq: accepted.first().map_or(1, |(seq, _)| *seq),
        payload: "first".into(),
    };
    report.record_check(
        "read_your_own_writes",
        Some(ReadYourOwnWrites),
        None,
        (|| {
            let mut store = open_sequential(fixture)?;
            store.upsert_view(&row).map_err(redact_error)?;
            ensure(
                store.get_derived(row.kind, &row.id).map_err(redact_error)? == Some(row.clone()),
                "own write was not visible",
            )
        })(),
    );

    let pair = vec![
        DerivedRecord {
            kind: RecordKind::Repository,
            id: format!("atomic-left-{seed}"),
            ..row.clone()
        },
        DerivedRecord {
            kind: RecordKind::Change,
            id: format!("atomic-right-{seed}"),
            ..row.clone()
        },
    ];
    report.record_check(
        "multi_record_commit",
        Some(AtomicMultiRecordCommit),
        None,
        (|| {
            let mut store = open_sequential(fixture)?;
            ensure(
                store.view_meta().map_err(redact_error)?.is_none(),
                "fresh store already has a view revision",
            )?;
            let next = ViewMeta {
                view_version: 1,
                last_observation_seq: accepted.last().map_or(0, |(seq, _)| *seq),
            };
            ensure(
                store
                    .commit_derived_if_revision(None, &next, &pair)
                    .map_err(redact_error)?,
                "initial transaction was refused",
            )?;
            ensure(
                store.view_meta().map_err(redact_error)? == Some(next),
                "committed revision was lost",
            )?;
            for item in &pair {
                ensure(
                    store
                        .get_derived(item.kind, &item.id)
                        .map_err(redact_error)?
                        == Some(item.clone()),
                    "only part of a multi-record commit was visible",
                )?;
            }
            Ok(())
        })(),
    );

    let mut committed = None;
    report.record_check(
        "compare_and_set_and_race",
        Some(CompareAndSet),
        None,
        (|| {
            let before = open_sequential(fixture)?
                .view_meta()
                .map_err(redact_error)?
                .ok_or("missing committed revision")?;
            let barrier = Barrier::new(2);
            let raced_id = format!("raced-{seed}");
            let results = std::thread::scope(|scope| {
                let row = &row;
                let raced_id = &raced_id;
                let run = |version, payload: &'static str| {
                    let before = &before;
                    let barrier = &barrier;
                    scope.spawn(move || -> Result<bool, String> {
                        barrier.wait();
                        let mut store = match fixture.open() {
                            Ok(store) => store,
                            Err(StoreError::WriterLocked { .. }) => return Ok(false),
                            Err(err) => return Err(redact_error(err)),
                        };
                        store
                            .commit_derived_if_revision(
                                Some(before),
                                &ViewMeta {
                                    view_version: version,
                                    ..before.clone()
                                },
                                &[DerivedRecord {
                                    id: raced_id.clone(),
                                    payload: payload.into(),
                                    ..row.clone()
                                }],
                            )
                            .map_err(redact_error)
                    })
                };
                let left = run(2, "left");
                let right = run(3, "right");
                (left.join(), right.join())
            });
            let left = results.0.map_err(|_| "left writer panicked")??;
            let right = results.1.map_err(|_| "right writer panicked")??;
            ensure(
                left != right,
                "competing writers did not produce exactly one winner",
            )?;
            let mut store = open_sequential(fixture)?;
            let winner = if left { (2, "left") } else { (3, "right") };
            ensure(
                store
                    .view_meta()
                    .map_err(redact_error)?
                    .map(|m| m.view_version)
                    == Some(winner.0),
                "winner revision does not match accepted write",
            )?;
            ensure(
                store
                    .get_derived(row.kind, &raced_id)
                    .map_err(redact_error)?
                    .map(|r| r.payload)
                    == Some(winner.1.into()),
                "winner payload does not match accepted write",
            )?;
            let stale = ViewMeta {
                view_version: 4,
                ..before.clone()
            };
            ensure(
                !store
                    .commit_derived_if_revision(Some(&before), &stale, &pair)
                    .map_err(redact_error)?,
                "a stale expected revision was accepted",
            )?;
            committed = Some((
                ViewMeta {
                    view_version: winner.0,
                    ..before
                },
                DerivedRecord {
                    id: raced_id,
                    payload: winner.1.into(),
                    ..row.clone()
                },
            ));
            Ok(())
        })(),
    );

    if report.has_failure() {
        return report;
    }
    let Some((revision, raced)) = committed else {
        return report;
    };
    let mut accepted_views = vec![row, raced];
    accepted_views.extend(pair.iter().cloned());

    report.record_check(
        "writer_restart_durability",
        Some(ReadYourOwnWrites),
        None,
        (|| {
            let _ = fixture.restart_writer().map_err(redact_error)?;
            audit_observations(fixture, &accepted)?;
            audit_views(fixture, &accepted_views, &revision)
        })(),
    );

    report.record_fault(
        "killed_transaction_is_atomic",
        FaultKind::KillPrepared,
        Some(AtomicMultiRecordCommit),
        (|| {
            let before = open_sequential(fixture)?
                .view_meta()
                .map_err(redact_error)?
                .ok_or("missing revision")?;
            let next = ViewMeta {
                view_version: before.view_version + 10,
                ..before.clone()
            };
            let rows: Vec<_> = pair
                .iter()
                .map(|r| DerivedRecord {
                    payload: "uncommitted".into(),
                    ..r.clone()
                })
                .collect();
            if fixture
                .interrupt_commit(&before, &next, &rows)
                .map_err(redact_error)?
                == FaultOutcome::Skipped
            {
                return Ok(FaultOutcome::Skipped);
            }
            let store = open_sequential(fixture)?;
            ensure(
                store.view_meta().map_err(redact_error)? == Some(before),
                "killed transaction published its revision",
            )?;
            for item in &pair {
                ensure(
                    store
                        .get_derived(item.kind, &item.id)
                        .map_err(redact_error)?
                        == Some(item.clone()),
                    "killed transaction changed part of the previous commit",
                )?;
            }
            Ok(FaultOutcome::Exercised)
        })(),
    );

    for (index, (fault, name)) in fault_order.into_iter().enumerate() {
        report.record_fault(
            name,
            fault,
            None,
            (|| {
                let mut pending = make_input(seed, index + 100, &mut rng);
                if fault == FaultKind::StorageFull {
                    pending.payload = "x".repeat(2 * 1024 * 1024);
                    pending.payload_digest = sha256_hex(pending.payload.as_bytes());
                }
                if fixture
                    .interrupt_append(&pending, fault)
                    .map_err(redact_error)?
                    == FaultOutcome::Skipped
                {
                    return Ok(FaultOutcome::Skipped);
                }
                let mut store = open_sequential(fixture)?;
                let matching: Vec<_> = store
                    .observations_after(0)
                    .map_err(redact_error)?
                    .into_iter()
                    .filter(|r| r.native_id == pending.native_id)
                    .collect();
                if fault == FaultKind::KillDurable {
                    ensure(
                        matching.len() == 1 && to_input(&matching[0]) == pending,
                        "a durable write whose reply was lost cannot be found by key",
                    )?;
                    accepted.push((matching[0].seq, pending.clone()));
                    ensure(
                        store
                            .append_observation(&pending)
                            .map_err(redact_error)?
                            .is_none(),
                        "retry after a lost reply was applied twice",
                    )?;
                } else {
                    ensure(
                        matching.is_empty(),
                        "a rejected or uncommitted write was published",
                    )?;
                }
                drop(store);
                audit_observations(fixture, &accepted)?;
                audit_views(fixture, &accepted_views, &revision)?;
                Ok(FaultOutcome::Exercised)
            })(),
        );
    }

    report.record_fault(
        "clock_skew_ordering",
        FaultKind::ClockSkew,
        Some(OrderedAppend),
        (|| {
            if fixture.skew_clock(-86_400_000).map_err(redact_error)? == FaultOutcome::Skipped {
                return Ok(FaultOutcome::Skipped);
            }
            let mut skewed = make_input(seed, 500, &mut rng);
            skewed.observed_at_ms = -999_999;
            skewed.occurred_at_ms = -999_999;
            let seq = open_sequential(fixture)?
                .append_observation(&skewed)
                .map_err(redact_error)?
                .ok_or("observation under backward clock skew was not accepted")?;
            accepted.push((seq, skewed));
            audit_observations(fixture, &accepted)?;
            Ok(FaultOutcome::Exercised)
        })(),
    );

    report.record_fault(
        "export_and_restore_audit",
        FaultKind::ExportRestore,
        None,
        (|| {
            if fixture.export_and_restore().map_err(redact_error)? == FaultOutcome::Skipped {
                return Ok(FaultOutcome::Skipped);
            }
            audit_observations(fixture, &accepted)?;
            audit_views(fixture, &accepted_views, &revision)?;
            Ok(FaultOutcome::Exercised)
        })(),
    );

    report
}
