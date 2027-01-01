use std::sync::Barrier;

use forge_store::roles::{FileDigest, FileStore, Guarantee, StorageRole};
use forge_store::{StoreError, sha256_hex};

use crate::{
    BackendInfo, DeterministicRng, FaultKind, FaultOutcome, Report, SuiteConfig, ensure,
    redact_error,
};

/// Disposable namespace fixture for a [`FileStore`] backend.
///
/// `open` must return independent handles pointing at the same file store.
/// Fault-injection hooks are optional to implement; authoritative backends must
/// exercise them before [`Report::admit`] succeeds.
pub trait FilesFixture: Sync {
    fn info(&self) -> BackendInfo;
    fn open(&self) -> Result<Box<dyn FileStore + Send + Sync>, StoreError>;

    /// Interrupt a `put_once` operation at the requested fault boundary.
    fn interrupt_put(&self, _bytes: &[u8], _fault: FaultKind) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }

    /// Apply a simulated wall-clock jump (in milliseconds, positive or negative).
    fn skew_clock(&self, _delta_ms: i64) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }

    /// Restart the active writer handle against the same file store.
    fn restart_writer(&self) -> Result<FaultOutcome, StoreError> {
        let _ = self.open()?;
        Ok(FaultOutcome::Exercised)
    }

    /// Export/snapshot, replace the store, and restore into the test namespace.
    fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }

    /// Deliberately alter only this test object to exercise checksum detection.
    fn corrupt(&self, _digest: &FileDigest) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }
}

fn audit_files(
    fixture: &dyn FilesFixture,
    accepted: &[(FileDigest, Vec<u8>)],
) -> Result<(), String> {
    let files = fixture.open().map_err(redact_error)?;
    for (digest, bytes) in accepted {
        ensure(
            files.exists(digest).map_err(redact_error)?,
            "an accepted file is missing",
        )?;
        ensure(
            files.get(digest).map_err(redact_error)? == *bytes,
            "an accepted file changed",
        )?;
        ensure(
            files.verify_checksum(digest).map_err(redact_error)?,
            "an accepted file has the wrong checksum",
        )?;
    }
    Ok(())
}

/// Run the full `FileStore` conformance suite against `fixture`.
pub fn files_suite(fixture: &dyn FilesFixture, config: SuiteConfig) -> Report {
    use Guarantee::*;
    let seed = config.seed;
    let mut report = Report::new(StorageRole::Files, fixture.info(), seed);
    let mut rng = DeterministicRng::new(seed);
    let samples: Vec<Vec<u8>> = (0..8)
        .map(|n| (0..(17 + n * 13)).map(|_| rng.next_u64() as u8).collect())
        .collect();

    let mut fault_order = [
        (FaultKind::KillPrepared, "killed_staged_file"),
        (FaultKind::KillDurable, "lost_reply_after_file_publication"),
        (FaultKind::DropConnection, "interrupted_file_handle"),
        (FaultKind::StorageFull, "full_file_storage"),
    ];
    rng.shuffle(&mut fault_order);
    let fault_names: Vec<&str> = fault_order.iter().map(|(_, name)| *name).collect();
    report.set_workload_digest(sha256_hex(
        format!("files:{seed}:{samples:?}:{fault_names:?}").as_bytes(),
    ));
    for step in [
        "content_addressed_and_readable",
        "write_once_with_racing_retries",
        "bounded_ranges",
        "writer_restart_durability",
    ] {
        report.push_schedule(step);
    }
    for (_, name) in &fault_order {
        report.push_schedule(*name);
    }
    report.push_schedule("clock_skew_file_publication");
    report.push_schedule("export_and_restore_audit");
    report.push_schedule("checksums_detect_corruption");

    let mut accepted = Vec::new();
    report.record_check(
        "content_addressed_and_readable",
        Some(ContentAddressed),
        None,
        (|| {
            ensure(
                "../file".parse::<FileDigest>().is_err(),
                "invalid path-like digest was accepted",
            )?;
            let probe_digest: FileDigest = sha256_hex(&samples[0]).parse().map_err(redact_error)?;
            let initial = fixture.open().map_err(redact_error)?;
            ensure(
                !initial.exists(&probe_digest).map_err(redact_error)?,
                "fresh file store already contains test digest",
            )?;
            ensure(
                initial.get(&probe_digest).is_err(),
                "missing file read unexpectedly succeeded",
            )?;
            for bytes in &samples {
                let files = fixture.open().map_err(redact_error)?;
                let digest = files.put_once(bytes).map_err(redact_error)?;
                ensure(
                    digest.as_str() == sha256_hex(bytes),
                    "object ID does not match content",
                )?;
                ensure(
                    files.get(&digest).map_err(redact_error)? == *bytes,
                    "own file write was not readable",
                )?;
                accepted.push((digest, bytes.clone()));
            }
            audit_files(fixture, &accepted)
        })(),
    );

    report.record_check(
        "write_once_with_racing_retries",
        Some(WriteOnce),
        None,
        (|| {
            let bytes = &samples[0];
            let barrier = Barrier::new(2);
            let (left, right) = std::thread::scope(|scope| {
                let run = || {
                    scope.spawn(|| -> Result<FileDigest, StoreError> {
                        barrier.wait();
                        let files = fixture.open()?;
                        files.put_once(bytes)
                    })
                };
                let left = run();
                let right = run();
                (left.join(), right.join())
            });
            let left = left
                .map_err(|_| "file writer panicked")?
                .map_err(redact_error)?;
            let right = right
                .map_err(|_| "file writer panicked")?
                .map_err(redact_error)?;
            ensure(
                left == right && left.as_str() == sha256_hex(bytes),
                "racing retries did not preserve the same object",
            )?;
            audit_files(fixture, &accepted)
        })(),
    );

    report.record_check(
        "bounded_ranges",
        Some(RangeReads),
        None,
        (|| {
            let files = fixture.open().map_err(redact_error)?;
            let (digest, bytes) = accepted.first().ok_or("no accepted file")?;
            for (offset, len) in [
                (0, 0),
                (0, 4),
                (3, 5),
                (bytes.len() as u64 - 2, 20),
                (bytes.len() as u64 + 3, 10),
            ] {
                let start = usize::try_from(offset)
                    .unwrap_or(usize::MAX)
                    .min(bytes.len());
                let end = start.saturating_add(len as usize).min(bytes.len());
                ensure(
                    files
                        .read_range(digest, offset, len)
                        .map_err(redact_error)?
                        == bytes[start..end],
                    "range returned bytes outside the requested interval",
                )?;
            }
            Ok(())
        })(),
    );

    if report.has_failure() {
        return report;
    }

    report.record_check(
        "writer_restart_durability",
        Some(ContentAddressed),
        None,
        (|| {
            let _ = fixture.restart_writer().map_err(redact_error)?;
            audit_files(fixture, &accepted)
        })(),
    );

    for (index, (fault, name)) in fault_order.into_iter().enumerate() {
        report.record_fault(
            name,
            fault,
            None,
            (|| {
                let bytes = format!("seed:{seed}:fault:{index}:{}", rng.next_u64()).into_bytes();
                let digest: FileDigest = sha256_hex(&bytes).parse().map_err(redact_error)?;
                if fixture.interrupt_put(&bytes, fault).map_err(redact_error)?
                    == FaultOutcome::Skipped
                {
                    return Ok(FaultOutcome::Skipped);
                }
                let files = fixture.open().map_err(redact_error)?;
                if fault == FaultKind::KillDurable {
                    ensure(
                        files.get(&digest).map_err(redact_error)? == bytes,
                        "published file cannot be found by its content key after lost reply",
                    )?;
                    ensure(
                        files.put_once(&bytes).map_err(redact_error)? == digest,
                        "lost-reply retry changed the object key",
                    )?;
                    accepted.push((digest, bytes));
                } else {
                    ensure(
                        !files.exists(&digest).map_err(redact_error)?,
                        "an unpublished file became visible",
                    )?;
                }
                audit_files(fixture, &accepted)?;
                Ok(FaultOutcome::Exercised)
            })(),
        );
    }

    report.record_fault(
        "clock_skew_file_publication",
        FaultKind::ClockSkew,
        Some(ContentAddressed),
        (|| {
            if fixture.skew_clock(-86_400_000).map_err(redact_error)? == FaultOutcome::Skipped {
                return Ok(FaultOutcome::Skipped);
            }
            let bytes = format!("seed:{seed}:clock-skew:{}", rng.next_u64()).into_bytes();
            let files = fixture.open().map_err(redact_error)?;
            let digest = files.put_once(&bytes).map_err(redact_error)?;
            ensure(
                digest.as_str() == sha256_hex(&bytes),
                "clock skew altered content-addressed digest",
            )?;
            accepted.push((digest, bytes));
            audit_files(fixture, &accepted)?;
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
            audit_files(fixture, &accepted)?;
            Ok(FaultOutcome::Exercised)
        })(),
    );

    // Damage a separate probe only after auditing the accepted-write ledger.
    report.record_check(
        "checksums_detect_corruption",
        Some(Checksums),
        None,
        (|| {
            let files = fixture.open().map_err(redact_error)?;
            let probe = format!("intentional-corruption-probe-{seed}").into_bytes();
            let digest = files.put_once(&probe).map_err(redact_error)?;
            ensure(
                files.verify_checksum(&digest).map_err(redact_error)?,
                "uncorrupted file failed checksum verification",
            )?;
            if fixture.corrupt(&digest).map_err(redact_error)? == FaultOutcome::Exercised {
                ensure(
                    !files.verify_checksum(&digest).map_err(redact_error)?,
                    "corruption was reported as a valid checksum",
                )?;
                ensure(
                    files.get(&digest).is_err(),
                    "corrupted file was returned by get",
                )?;
                ensure(
                    files.read_range(&digest, 0, 1).is_err(),
                    "corrupted file was returned by read_range",
                )?;
            }
            Ok(())
        })(),
    );

    report
}
