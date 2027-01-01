use std::sync::Barrier;

use forge_store::roles::{GitDataStore, GitObjectKind, Guarantee, StorageRole};
use forge_store::{StoreError, sha256_hex};

use crate::{
    BackendInfo, DeterministicRng, FaultKind, FaultOutcome, Report, SuiteConfig, ensure,
    redact_error,
};

/// Disposable namespace fixture for a [`GitDataStore`] backend.
///
/// `open` must return independent handles pointing at the same bare Git store.
/// Fault-injection hooks are optional to implement; authoritative backends must
/// exercise them before [`Report::admit`] succeeds.
pub trait GitDataFixture: Sync {
    fn info(&self) -> BackendInfo;
    fn open(&self) -> Result<Box<dyn GitDataStore + Send + Sync>, StoreError>;

    /// Interrupt a ref/object publication at the requested fault boundary.
    ///
    /// For `KillDurable`, the fixture must durably publish `bytes` and advance
    /// `ref_name` from `expected` to the written object ID before simulating a
    /// lost reply. For `KillPrepared`, `DropConnection`, and `StorageFull`, the
    /// ref must remain at `expected`.
    fn interrupt_ref_update(
        &self,
        _ref_name: &str,
        _expected: Option<&str>,
        _bytes: &[u8],
        _fault: FaultKind,
    ) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }

    /// Apply a simulated wall-clock jump (in milliseconds, positive or negative).
    fn skew_clock(&self, _delta_ms: i64) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }

    /// Restart the active writer handle against the same Git store.
    fn restart_writer(&self) -> Result<FaultOutcome, StoreError> {
        let _ = self.open()?;
        Ok(FaultOutcome::Exercised)
    }

    /// Export/bundle, replace the store, and restore into the test namespace.
    fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }
}

fn audit_git(
    fixture: &dyn GitDataFixture,
    accepted_objects: &[(String, Vec<u8>)],
    expected_ref: (&str, &str),
) -> Result<(), String> {
    let store = fixture.open().map_err(redact_error)?;
    for (id, bytes) in accepted_objects {
        let object = store.read_object(id).map_err(redact_error)?;
        ensure(
            object.kind == GitObjectKind::Blob && object.bytes == *bytes,
            "an accepted Git object is missing or changed",
        )?;
    }
    ensure(
        store
            .read_ref(expected_ref.0)
            .map_err(redact_error)?
            .as_deref()
            == Some(expected_ref.1),
        "accepted Git ref does not match expected object ID",
    )?;
    let refs = store.list_refs().map_err(redact_error)?;
    ensure(
        refs.iter()
            .any(|(name, id)| name == expected_ref.0 && id == expected_ref.1),
        "accepted Git ref is missing from list_refs",
    )
}

/// Run the full `GitDataStore` conformance suite against `fixture`.
pub fn git_data_suite(fixture: &dyn GitDataFixture, config: SuiteConfig) -> Report {
    use Guarantee::*;
    let seed = config.seed;
    let mut report = Report::new(StorageRole::GitData, fixture.info(), seed);
    let mut rng = DeterministicRng::new(seed);
    let ref_name = format!("refs/tags/conformance-{seed}");
    let mut first_bytes = format!("first-{seed}-{}", rng.next_u64()).into_bytes();
    first_bytes.extend_from_slice(&[0x00, 0xff]);
    let second_bytes = format!("second-{seed}-{}", rng.next_u64()).into_bytes();
    let left_bytes = format!("left-{seed}-{}", rng.next_u64()).into_bytes();
    let right_bytes = format!("right-{seed}-{}", rng.next_u64()).into_bytes();

    let mut fault_order = [
        (FaultKind::KillPrepared, "killed_prepared_ref_update"),
        (
            FaultKind::KillDurable,
            "lost_reply_after_durable_ref_update",
        ),
        (FaultKind::DropConnection, "dropped_git_connection"),
        (FaultKind::StorageFull, "full_git_storage"),
    ];
    rng.shuffle(&mut fault_order);
    let fault_names: Vec<&str> = fault_order.iter().map(|(_, name)| *name).collect();
    report.set_workload_digest(sha256_hex(
        format!("git_data:{seed}:{ref_name}:{first_bytes:?}:{fault_names:?}").as_bytes(),
    ));
    for step in [
        "durable_objects_before_refs",
        "ref_expected_values",
        "racing_ref_updates",
        "writer_restart_durability",
    ] {
        report.push_schedule(step);
    }
    for (_, name) in &fault_order {
        report.push_schedule(*name);
    }
    report.push_schedule("clock_skew_ref_update");
    report.push_schedule("export_and_restore_audit");

    let mut accepted_objects: Vec<(String, Vec<u8>)> = Vec::new();
    let mut first_id: Option<String> = None;

    report.record_check(
        "durable_objects_before_refs",
        Some(ObjectsDurableBeforeRefs),
        None,
        (|| {
            let store = fixture.open().map_err(redact_error)?;
            ensure(
                store.read_ref(&ref_name).map_err(redact_error)?.is_none(),
                "fresh store already contains test ref",
            )?;
            ensure(
                store.list_refs().map_err(redact_error)?.is_empty(),
                "fresh store already lists refs",
            )?;
            let id = store
                .write_object(GitObjectKind::Blob, &first_bytes)
                .map_err(redact_error)?;
            let reopened = fixture.open().map_err(redact_error)?;
            let blob = reopened.read_object(&id).map_err(redact_error)?;
            ensure(
                blob.kind == GitObjectKind::Blob && blob.bytes == first_bytes,
                "acknowledged object is missing or corrupted across handles",
            )?;
            let absent = "f".repeat(id.len());
            ensure(
                store
                    .update_ref_if_expected(&ref_name, None, &absent)
                    .is_err(),
                "ref to a nonexistent object was accepted",
            )?;
            ensure(
                store.read_ref(&ref_name).map_err(redact_error)?.is_none(),
                "invalid ref was published",
            )?;
            accepted_objects.push((id.clone(), first_bytes.clone()));
            first_id = Some(id);
            Ok(())
        })(),
    );

    let mut current_ref: Option<String> = None;
    report.record_check(
        "ref_expected_values",
        Some(AtomicRefUpdatesWithExpectedValues),
        None,
        (|| {
            let first = first_id.as_ref().ok_or("missing initial object")?;
            let store = fixture.open().map_err(redact_error)?;
            let second = store
                .write_object(GitObjectKind::Blob, &second_bytes)
                .map_err(redact_error)?;
            store
                .update_ref_if_expected(&ref_name, None, first)
                .map_err(redact_error)?;
            ensure(
                store
                    .update_ref_if_expected(&ref_name, None, &second)
                    .is_err(),
                "a stale expected ref was accepted",
            )?;
            ensure(
                store.read_ref(&ref_name).map_err(redact_error)?.as_ref() == Some(first),
                "failed CAS changed the ref",
            )?;
            store
                .update_ref_if_expected(&ref_name, Some(first), &second)
                .map_err(redact_error)?;
            ensure(
                store.read_ref(&ref_name).map_err(redact_error)?.as_ref() == Some(&second),
                "accepted ref update was lost",
            )?;
            accepted_objects.push((second.clone(), second_bytes.clone()));
            current_ref = Some(second);
            Ok(())
        })(),
    );

    report.record_check(
        "racing_ref_updates",
        Some(AtomicRefUpdatesWithExpectedValues),
        None,
        (|| {
            let before = current_ref
                .as_ref()
                .ok_or("missing initial ref for race")?
                .clone();
            let store = fixture.open().map_err(redact_error)?;
            let left = store
                .write_object(GitObjectKind::Blob, &left_bytes)
                .map_err(redact_error)?;
            let right = store
                .write_object(GitObjectKind::Blob, &right_bytes)
                .map_err(redact_error)?;
            let barrier = Barrier::new(2);
            let (a, b) = std::thread::scope(|scope| {
                let a = scope.spawn(|| {
                    barrier.wait();
                    let handle = fixture.open()?;
                    handle.update_ref_if_expected(&ref_name, Some(&before), &left)
                });
                let b = scope.spawn(|| {
                    barrier.wait();
                    let handle = fixture.open()?;
                    handle.update_ref_if_expected(&ref_name, Some(&before), &right)
                });
                (a.join(), b.join())
            });
            let a_ok = a.map_err(|_| "ref writer panicked")?.is_ok();
            let b_ok = b.map_err(|_| "ref writer panicked")?.is_ok();
            ensure(
                a_ok != b_ok,
                "competing ref writes did not have exactly one winner",
            )?;
            let (winner_id, winner_bytes) = if a_ok {
                (left, left_bytes.clone())
            } else {
                (right, right_bytes.clone())
            };
            ensure(
                store.read_ref(&ref_name).map_err(redact_error)?.as_deref()
                    == Some(winner_id.as_str()),
                "ref does not name the accepted winner",
            )?;
            accepted_objects.push((winner_id.clone(), winner_bytes));
            current_ref = Some(winner_id);
            Ok(())
        })(),
    );

    if report.has_failure() {
        return report;
    }
    let Some(mut head) = current_ref else {
        return report;
    };

    report.record_check(
        "writer_restart_durability",
        Some(ObjectsDurableBeforeRefs),
        None,
        (|| {
            let _ = fixture.restart_writer().map_err(redact_error)?;
            audit_git(fixture, &accepted_objects, (&ref_name, &head))
        })(),
    );

    for (index, (fault, name)) in fault_order.into_iter().enumerate() {
        report.record_fault(
            name,
            fault,
            None,
            (|| {
                let bytes = format!("git-fault-{seed}-{index}-{}", rng.next_u64()).into_bytes();
                if fixture
                    .interrupt_ref_update(&ref_name, Some(&head), &bytes, fault)
                    .map_err(redact_error)?
                    == FaultOutcome::Skipped
                {
                    return Ok(FaultOutcome::Skipped);
                }
                let store = fixture.open().map_err(redact_error)?;
                let observed = store.read_ref(&ref_name).map_err(redact_error)?;
                if fault == FaultKind::KillDurable {
                    let new_id = observed.ok_or("durable ref disappeared after lost reply")?;
                    ensure(
                        new_id != head,
                        "durable ref update after lost reply did not advance ref",
                    )?;
                    let obj = store.read_object(&new_id).map_err(redact_error)?;
                    ensure(
                        obj.kind == GitObjectKind::Blob && obj.bytes == bytes,
                        "durable ref points at wrong or missing object after lost reply",
                    )?;
                    ensure(
                        store
                            .update_ref_if_expected(&ref_name, Some(&head), &new_id)
                            .is_err(),
                        "stale retry after lost reply was accepted",
                    )?;
                    accepted_objects.push((new_id.clone(), bytes));
                    head = new_id;
                } else {
                    ensure(
                        observed.as_deref() == Some(head.as_str()),
                        "uncommitted or rejected ref update modified the ref",
                    )?;
                }
                audit_git(fixture, &accepted_objects, (&ref_name, &head))?;
                Ok(FaultOutcome::Exercised)
            })(),
        );
    }

    report.record_fault(
        "clock_skew_ref_update",
        FaultKind::ClockSkew,
        Some(AtomicRefUpdatesWithExpectedValues),
        (|| {
            if fixture.skew_clock(-86_400_000).map_err(redact_error)? == FaultOutcome::Skipped {
                return Ok(FaultOutcome::Skipped);
            }
            let bytes = format!("git-skew-{seed}-{}", rng.next_u64()).into_bytes();
            let store = fixture.open().map_err(redact_error)?;
            let next_id = store
                .write_object(GitObjectKind::Blob, &bytes)
                .map_err(redact_error)?;
            store
                .update_ref_if_expected(&ref_name, Some(&head), &next_id)
                .map_err(redact_error)?;
            accepted_objects.push((next_id.clone(), bytes));
            head = next_id;
            audit_git(fixture, &accepted_objects, (&ref_name, &head))?;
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
            audit_git(fixture, &accepted_objects, (&ref_name, &head))?;
            Ok(FaultOutcome::Exercised)
        })(),
    );

    report
}
