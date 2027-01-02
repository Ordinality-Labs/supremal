use std::sync::Barrier;

use crate::roles::{Guarantee, RecordsStore, StorageRole};
use crate::{
    DerivedRecord, NewAction, NewActionLogEntry, Observation, ObservationInput, RecordKind,
    StoreError, ViewMeta, sha256_hex,
};

use super::{BackendInfo, Fault, Random, Report, ensure, error};

/// A fresh, empty, disposable namespace. `open` must return independent handles.
pub trait RecordsFixture: Sync {
    fn info(&self) -> BackendInfo;
    fn open(&self) -> Result<Box<dyn RecordsStore>, StoreError>;
    /// Complete only after the specified boundary was reached and interrupted.
    fn interrupt_append(&self, input: &ObservationInput, fault: Fault) -> Result<(), StoreError>;
    fn interrupt_commit(
        &self,
        expected: &ViewMeta,
        next: &ViewMeta,
        rows: &[DerivedRecord],
    ) -> Result<(), StoreError>;
    /// Snapshot, close connections, restore into the test namespace, and reopen.
    fn restore(&self) -> Result<(), StoreError>;
}

fn input(seed: u64, index: usize, random: &mut Random) -> ObservationInput {
    let payload = format!("{{\"seed\":{seed},\"value\":{}}}", random.next());
    ObservationInput {
        provider: "conformance".into(),
        instance: "local".into(),
        account: "test".into(),
        native_id: format!("event-{index}"),
        observed_at_ms: if index.is_multiple_of(2) {
            index as i64
        } else {
            -(index as i64)
        },
        occurred_at_ms: -(index as i64),
        payload_digest: sha256_hex(payload.as_bytes()),
        payload,
    }
}

fn original(row: &Observation) -> ObservationInput {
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

fn audit(fixture: &dyn RecordsFixture, accepted: &[(i64, ObservationInput)]) -> Result<(), String> {
    let rows = fixture
        .open()
        .map_err(error)?
        .observations_after(0)
        .map_err(error)?;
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
            row.seq == *seq && original(row) == *input,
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
    let store = fixture.open().map_err(error)?;
    ensure(
        store.view_meta().map_err(error)?.as_ref() == Some(revision),
        "accepted view revision changed during recovery",
    )?;
    for row in rows {
        ensure(
            store.get_derived(row.kind, &row.id).map_err(error)? == Some(row.clone()),
            "an accepted derived record changed during recovery",
        )?;
    }
    Ok(())
}

pub fn records_suite(fixture: &dyn RecordsFixture, seed: u64) -> Report {
    use Guarantee::*;
    let mut report = Report::new(StorageRole::Records, fixture.info(), seed);
    let mut random = Random::new(seed);
    let inputs: Vec<_> = (0..8).map(|i| input(seed, i, &mut random)).collect();
    report.workload_digest = sha256_hex(format!("{inputs:?}").as_bytes());
    let mut accepted = Vec::new();
    report.check(
        "ordered_append_with_clock_changes",
        Some(OrderedAppend),
        (|| {
            for input in &inputs {
                let seq = fixture
                    .open()
                    .map_err(error)?
                    .append_observation(input)
                    .map_err(error)?
                    .ok_or("a fresh observation was not accepted")?;
                accepted.push((seq, input.clone()));
            }
            audit(fixture, &accepted)
        })(),
    );
    report.check(
        "unique_retry_keys",
        Some(UniqueKeys),
        (|| {
            for (_, input) in &accepted {
                ensure(
                    fixture
                        .open()
                        .map_err(error)?
                        .append_observation(input)
                        .map_err(error)?
                        .is_none(),
                    "retry applied the same input twice",
                )?;
            }
            audit(fixture, &accepted)
        })(),
    );
    report.check(
        "action_ledger_and_log",
        Some(UniqueKeys),
        (|| {
            let mut store = fixture.open().map_err(error)?;
            let action = NewAction {
                id: format!("conformance-action-{seed}"),
                idempotency_key: format!("conformance-key-{seed}"),
                action_class: "local".into(),
                state: "queued".into(),
                actor: "conformance".into(),
                account: "test".into(),
                grant_id: None,
                payload: format!("{{\"seed\":{seed}}}"),
                outcome: None,
                created_at_ms: 1,
                updated_at_ms: 1,
            };
            store.record_action(&action).map_err(error)?;
            let duplicate = NewAction {
                id: format!("conformance-action-{seed}-dup"),
                ..action.clone()
            };
            ensure(
                store.record_action(&duplicate).is_err(),
                "duplicate action idempotency key was accepted",
            )?;
            let entry = NewActionLogEntry {
                action_id: action.id,
                idempotency_key: action.idempotency_key,
                event_kind: "queued".into(),
                state: "queued".into(),
                initiator: "conformance".into(),
                agent: None,
                executor: "local".into(),
                account: action.account,
                grant_id: None,
                detail: format!("conformance seed {seed}"),
                created_at_ms: 1,
            };
            store.append_action_log(&entry).map_err(error)
        })(),
    );
    let row = DerivedRecord {
        kind: RecordKind::Repository,
        id: "read-own-write".into(),
        source_seq: 1,
        payload: "first".into(),
    };
    report.check(
        "read_your_own_writes",
        Some(ReadYourOwnWrites),
        (|| {
            let mut store = fixture.open().map_err(error)?;
            store.upsert_view(&row).map_err(error)?;
            ensure(
                store.get_derived(row.kind, &row.id).map_err(error)? == Some(row.clone()),
                "own write was not visible",
            )
        })(),
    );
    let pair = vec![
        DerivedRecord {
            id: "atomic-left".into(),
            ..row.clone()
        },
        DerivedRecord {
            id: "atomic-right".into(),
            ..row.clone()
        },
    ];
    report.check(
        "multi_record_commit",
        Some(AtomicMultiRecordCommit),
        (|| {
            let mut store = fixture.open().map_err(error)?;
            let next = ViewMeta {
                view_version: 1,
                last_observation_seq: accepted.last().map_or(0, |(seq, _)| *seq),
            };
            ensure(
                store
                    .commit_derived_if_revision(None, &next, &pair)
                    .map_err(error)?,
                "initial transaction was refused",
            )?;
            ensure(
                store.view_meta().map_err(error)? == Some(next),
                "committed revision was lost",
            )?;
            for row in &pair {
                ensure(
                    store.get_derived(row.kind, &row.id).map_err(error)? == Some(row.clone()),
                    "only part of a multi-record commit was visible",
                )?;
            }
            Ok(())
        })(),
    );
    let mut committed = None;
    report.check(
        "compare_and_set_and_race",
        Some(CompareAndSet),
        (|| {
            let before = fixture
                .open()
                .map_err(error)?
                .view_meta()
                .map_err(error)?
                .ok_or("missing committed revision")?;
            let barrier = Barrier::new(2);
            let results = std::thread::scope(|scope| {
                let row = &row;
                let run = |version, payload: &'static str| {
                    let before = &before;
                    let barrier = &barrier;
                    scope.spawn(move || -> Result<bool, String> {
                        barrier.wait();
                        let mut store = match fixture.open() {
                            Ok(store) => store,
                            Err(StoreError::WriterLocked { .. }) => return Ok(false),
                            Err(err) => return Err(error(err)),
                        };
                        store
                            .commit_derived_if_revision(
                                Some(before),
                                &ViewMeta {
                                    view_version: version,
                                    ..before.clone()
                                },
                                &[DerivedRecord {
                                    id: "raced".into(),
                                    payload: payload.into(),
                                    ..row.clone()
                                }],
                            )
                            .map_err(error)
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
            let mut store = fixture.open().map_err(error)?;
            let winner = if left { (2, "left") } else { (3, "right") };
            ensure(
                store.view_meta().map_err(error)?.map(|m| m.view_version) == Some(winner.0),
                "winner revision does not match accepted write",
            )?;
            ensure(
                store
                    .get_derived(row.kind, "raced")
                    .map_err(error)?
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
                    .map_err(error)?,
                "a stale expected revision was accepted",
            )?;
            committed = Some((
                ViewMeta {
                    view_version: winner.0,
                    ..before
                },
                DerivedRecord {
                    id: "raced".into(),
                    payload: winner.1.into(),
                    ..row.clone()
                },
            ));
            Ok(())
        })(),
    );
    // Do not run destructive fault scenarios on an already-invalid baseline.
    if report.checks.iter().any(|check| check.error.is_some()) {
        return report;
    }
    let Some((revision, raced)) = committed else {
        return report;
    };
    let mut accepted_views = vec![row, raced];
    accepted_views.extend(pair.iter().cloned());
    report.check(
        "killed_transaction_is_atomic",
        Some(AtomicMultiRecordCommit),
        (|| {
            let before = fixture
                .open()
                .map_err(error)?
                .view_meta()
                .map_err(error)?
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
            fixture
                .interrupt_commit(&before, &next, &rows)
                .map_err(error)?;
            let store = fixture.open().map_err(error)?;
            ensure(
                store.view_meta().map_err(error)? == Some(before),
                "killed transaction published its revision",
            )?;
            for row in &pair {
                ensure(
                    store.get_derived(row.kind, &row.id).map_err(error)? == Some(row.clone()),
                    "killed transaction changed part of the previous commit",
                )?;
            }
            Ok(())
        })(),
    );
    for (index, (fault, name)) in [
        (Fault::KillPrepared, "killed_prepared_writer"),
        (Fault::KillDurable, "lost_reply_after_durable_commit"),
        (Fault::DropConnection, "dropped_connection"),
        (Fault::StorageFull, "full_storage"),
    ]
    .into_iter()
    .enumerate()
    {
        report.check(
            name,
            None,
            (|| {
                let mut pending = input(seed, index + 100, &mut random);
                if fault == Fault::StorageFull {
                    pending.payload = "x".repeat(2 * 1024 * 1024);
                    pending.payload_digest = sha256_hex(pending.payload.as_bytes());
                }
                fixture.interrupt_append(&pending, fault).map_err(error)?;
                let mut store = fixture.open().map_err(error)?;
                let matching: Vec<_> = store
                    .observations_after(0)
                    .map_err(error)?
                    .into_iter()
                    .filter(|r| r.native_id == pending.native_id)
                    .collect();
                if fault == Fault::KillDurable {
                    ensure(
                        matching.len() == 1 && original(&matching[0]) == pending,
                        "a durable write whose reply was lost cannot be found by key",
                    )?;
                    accepted.push((matching[0].seq, pending.clone()));
                    ensure(
                        store.append_observation(&pending).map_err(error)?.is_none(),
                        "retry after a lost reply was applied twice",
                    )?;
                } else {
                    ensure(
                        matching.is_empty(),
                        "a rejected or uncommitted write was published",
                    )?;
                }
                drop(store);
                audit(fixture, &accepted)?;
                audit_views(fixture, &accepted_views, &revision)
            })(),
        );
    }
    report.check(
        "restore_and_accepted_write_audit",
        None,
        (|| {
            fixture.restore().map_err(error)?;
            audit(fixture, &accepted)?;
            audit_views(fixture, &accepted_views, &revision)
        })(),
    );
    report
}
