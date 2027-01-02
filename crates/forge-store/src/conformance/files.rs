use std::sync::Barrier;

use crate::roles::{FileDigest, FileStore, Guarantee, StorageRole};
use crate::{StoreError, sha256_hex};

use super::{BackendInfo, Fault, Random, Report, ensure, error};

pub trait FilesFixture: Sync {
    fn info(&self) -> BackendInfo;
    fn open(&self) -> Result<Box<dyn FileStore>, StoreError>;
    fn interrupt_put(&self, bytes: &[u8], fault: Fault) -> Result<(), StoreError>;
    fn restore(&self) -> Result<(), StoreError>;
    /// Deliberately alter only this test object to exercise checksum detection.
    fn corrupt(&self, digest: &FileDigest) -> Result<(), StoreError>;
}

fn audit(fixture: &dyn FilesFixture, accepted: &[(FileDigest, Vec<u8>)]) -> Result<(), String> {
    let files = fixture.open().map_err(error)?;
    for (digest, bytes) in accepted {
        ensure(
            files.exists(digest).map_err(error)?,
            "an accepted file is missing",
        )?;
        ensure(
            files.get(digest).map_err(error)? == *bytes,
            "an accepted file changed",
        )?;
        ensure(
            files.verify_checksum(digest).map_err(error)?,
            "an accepted file has the wrong checksum",
        )?;
    }
    Ok(())
}

pub fn files_suite(fixture: &dyn FilesFixture, seed: u64) -> Report {
    use Guarantee::*;
    let mut report = Report::new(StorageRole::Files, fixture.info(), seed);
    let mut random = Random::new(seed);
    let samples: Vec<Vec<u8>> = (0..8)
        .map(|n| (0..(17 + n * 13)).map(|_| random.next() as u8).collect())
        .collect();
    report.workload_digest = sha256_hex(format!("{samples:?}").as_bytes());
    let mut accepted = Vec::new();
    report.check(
        "content_addressed_and_readable",
        Some(ContentAddressed),
        (|| {
            for bytes in &samples {
                let files = fixture.open().map_err(error)?;
                let digest = files.put_once(bytes).map_err(error)?;
                ensure(
                    digest.as_str() == sha256_hex(bytes),
                    "object ID does not match content",
                )?;
                ensure(
                    files.get(&digest).map_err(error)? == *bytes,
                    "own file write was not readable",
                )?;
                accepted.push((digest, bytes.clone()));
            }
            audit(fixture, &accepted)
        })(),
    );
    report.check(
        "write_once_with_racing_retries",
        Some(WriteOnce),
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
            let left = left.map_err(|_| "file writer panicked")?.map_err(error)?;
            let right = right.map_err(|_| "file writer panicked")?.map_err(error)?;
            ensure(
                left == right && left.as_str() == sha256_hex(bytes),
                "racing retries did not preserve the same object",
            )?;
            audit(fixture, &accepted)
        })(),
    );
    report.check(
        "bounded_ranges",
        Some(RangeReads),
        (|| {
            let files = fixture.open().map_err(error)?;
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
                    files.read_range(digest, offset, len).map_err(error)? == bytes[start..end],
                    "range returned bytes outside the requested interval",
                )?;
            }
            Ok(())
        })(),
    );
    if report.checks.iter().any(|check| check.error.is_some()) {
        return report;
    }
    for (index, (fault, name)) in [
        (Fault::KillPrepared, "killed_staged_file"),
        (Fault::KillDurable, "lost_reply_after_file_publication"),
        (Fault::DropConnection, "interrupted_file_handle"),
        (Fault::StorageFull, "full_file_storage"),
    ]
    .into_iter()
    .enumerate()
    {
        report.check(
            name,
            None,
            (|| {
                let bytes = format!("seed:{seed}:fault:{index}:{}", random.next()).into_bytes();
                let digest: FileDigest = sha256_hex(&bytes).parse().map_err(error)?;
                fixture.interrupt_put(&bytes, fault).map_err(error)?;
                let files = fixture.open().map_err(error)?;
                if fault == Fault::KillDurable {
                    ensure(
                        files.get(&digest).map_err(error)? == bytes,
                        "published file cannot be found by its content key after lost reply",
                    )?;
                    ensure(
                        files.put_once(&bytes).map_err(error)? == digest,
                        "lost-reply retry changed the object key",
                    )?;
                    accepted.push((digest, bytes));
                } else {
                    ensure(
                        !files.exists(&digest).map_err(error)?,
                        "an unpublished file became visible",
                    )?;
                }
                audit(fixture, &accepted)
            })(),
        );
    }
    report.check(
        "restore_and_accepted_file_audit",
        None,
        (|| {
            fixture.restore().map_err(error)?;
            audit(fixture, &accepted)
        })(),
    );
    // Damage a separate probe only after auditing the accepted-write ledger.
    report.check(
        "checksums_detect_corruption",
        Some(Checksums),
        (|| {
            let files = fixture.open().map_err(error)?;
            let digest = files
                .put_once(b"intentional corruption probe")
                .map_err(error)?;
            fixture.corrupt(&digest).map_err(error)?;
            ensure(
                !files.verify_checksum(&digest).map_err(error)?,
                "corruption was reported as a valid checksum",
            )?;
            ensure(
                files.get(&digest).is_err(),
                "corrupted file was returned by get",
            )?;
            ensure(
                files.read_range(&digest, 0, 4).is_err(),
                "corrupted file was returned by read_range",
            )
        })(),
    );
    report
}
