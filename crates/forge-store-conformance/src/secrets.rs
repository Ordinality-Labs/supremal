use std::sync::Barrier;

use forge_store::roles::{Guarantee, SecretStore, StorageRole};
use forge_store::{StoreError, sha256_hex};

use crate::{
    BackendInfo, DeterministicRng, FaultKind, FaultOutcome, Report, SuiteConfig, ensure,
    redact_error,
};

/// Disposable, isolated namespace fixture for a [`SecretStore`] backend.
///
/// Must NEVER touch real host credentials on developer machines or CI runners.
/// Fault-injection hooks are optional to implement; authoritative backends must
/// exercise them before [`Report::admit`] succeeds.
pub trait SecretsFixture: Sync {
    fn info(&self) -> BackendInfo;
    fn open(&self) -> Result<Box<dyn SecretStore + Send + Sync>, StoreError>;

    /// Verify that `key` is persisted in an OS-protected or isolated backing store
    /// (not exposed as world-readable plaintext or leaked in diagnostics).
    fn verify_os_protected(&self, key: &str, expected_secret: &str) -> Result<bool, StoreError>;

    /// Interrupt a `store_secret` call at the requested fault boundary.
    ///
    /// For `KillDurable`, the secret must be durably stored before simulating a
    /// lost reply. For `KillPrepared`, `DropConnection`, and `StorageFull`, the
    /// secret must not be published.
    fn interrupt_store(
        &self,
        _key: &str,
        _secret: &str,
        _fault: FaultKind,
    ) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }

    /// Apply a simulated wall-clock jump (in milliseconds, positive or negative).
    fn skew_clock(&self, _delta_ms: i64) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }

    /// Restart the active handle against the same isolated secret store.
    fn restart_writer(&self) -> Result<FaultOutcome, StoreError> {
        let _ = self.open()?;
        Ok(FaultOutcome::Exercised)
    }

    /// Export/snapshot, wipe or replace the isolated secret store, and restore.
    fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }
}

fn audit_secrets(
    fixture: &dyn SecretsFixture,
    accepted: &[(String, String)],
) -> Result<(), String> {
    let store = fixture.open().map_err(redact_error)?;
    for (key, secret) in accepted {
        ensure(
            store.load_secret(key).map_err(redact_error)?.as_deref() == Some(secret.as_str()),
            "an accepted secret is missing or changed",
        )?;
        ensure(
            fixture
                .verify_os_protected(key, secret)
                .map_err(redact_error)?,
            "an accepted secret failed OS-protection verification",
        )?;
    }
    Ok(())
}

/// Run the full `SecretStore` conformance suite against `fixture`.
pub fn secrets_suite(fixture: &dyn SecretsFixture, config: SuiteConfig) -> Report {
    let seed = config.seed;
    let mut report = Report::new(StorageRole::Secrets, fixture.info(), seed);
    let mut rng = DeterministicRng::new(seed);
    let key_primary = format!("conformance-account-{seed}-primary");
    let key_secondary = format!("conformance-account-{seed}-secondary");
    let key_raced = format!("conformance-account-{seed}-raced");
    let secret_v1 = format!("synthetic-secret-v1-{seed}-{}", rng.next_u64());
    let secret_v2 = format!("synthetic-secret-v2-{seed}-{}", rng.next_u64());
    let secret_secondary = format!("synthetic-secret-other-{seed}-{}", rng.next_u64());
    let race_left = format!("synthetic-race-left-{seed}-{}", rng.next_u64());
    let race_right = format!("synthetic-race-right-{seed}-{}", rng.next_u64());

    let mut fault_order = [
        (FaultKind::KillPrepared, "killed_prepared_secret_write"),
        (
            FaultKind::KillDurable,
            "lost_reply_after_durable_secret_write",
        ),
        (FaultKind::DropConnection, "dropped_secret_store_connection"),
        (FaultKind::StorageFull, "full_secret_storage"),
    ];
    rng.shuffle(&mut fault_order);
    let fault_names: Vec<&str> = fault_order.iter().map(|(_, name)| *name).collect();
    // Digest keys and fault schedule without embedding raw secret material.
    report.set_workload_digest(sha256_hex(
        format!("secrets:{seed}:{key_primary}:{key_secondary}:{key_raced}:{fault_names:?}")
            .as_bytes(),
    ));
    for step in [
        "os_protected_round_trip_and_isolation",
        "concurrent_secret_races",
        "writer_restart_durability",
    ] {
        report.push_schedule(step);
    }
    for (_, name) in &fault_order {
        report.push_schedule(*name);
    }
    report.push_schedule("clock_skew_secret_persistence");
    report.push_schedule("export_and_restore_audit");
    report.push_schedule("delete_removes_secret_completely");

    let mut accepted: Vec<(String, String)> = Vec::new();

    report.record_check(
        "os_protected_round_trip_and_isolation",
        Some(Guarantee::OsProtected),
        None,
        (|| {
            let store = fixture.open().map_err(redact_error)?;
            ensure(
                store
                    .load_secret(&key_primary)
                    .map_err(redact_error)?
                    .is_none(),
                "fresh secret store already contains test key",
            )?;
            store
                .store_secret(&key_primary, &secret_v1)
                .map_err(redact_error)?;
            ensure(
                store
                    .load_secret(&key_primary)
                    .map_err(redact_error)?
                    .as_deref()
                    == Some(secret_v1.as_str()),
                "stored secret was not readable",
            )?;
            ensure(
                fixture
                    .verify_os_protected(&key_primary, &secret_v1)
                    .map_err(redact_error)?,
                "stored secret did not pass OS-protection verification",
            )?;
            store
                .store_secret(&key_primary, &secret_v2)
                .map_err(redact_error)?;
            store
                .store_secret(&key_secondary, &secret_secondary)
                .map_err(redact_error)?;
            ensure(
                store
                    .load_secret(&key_primary)
                    .map_err(redact_error)?
                    .as_deref()
                    == Some(secret_v2.as_str()),
                "secret overwrite did not replace prior value",
            )?;
            ensure(
                store
                    .load_secret(&key_secondary)
                    .map_err(redact_error)?
                    .as_deref()
                    == Some(secret_secondary.as_str()),
                "secondary secret was not isolated from primary key",
            )?;
            accepted.push((key_primary.clone(), secret_v2.clone()));
            accepted.push((key_secondary.clone(), secret_secondary.clone()));
            audit_secrets(fixture, &accepted)
        })(),
    );

    report.record_check(
        "concurrent_secret_races",
        Some(Guarantee::OsProtected),
        None,
        (|| {
            let barrier = Barrier::new(2);
            let (left, right) = std::thread::scope(|scope| {
                let left = scope.spawn(|| -> Result<(), StoreError> {
                    barrier.wait();
                    let store = fixture.open()?;
                    store.store_secret(&key_raced, &race_left)
                });
                let right = scope.spawn(|| -> Result<(), StoreError> {
                    barrier.wait();
                    let store = fixture.open()?;
                    store.store_secret(&key_raced, &race_right)
                });
                (left.join(), right.join())
            });
            left.map_err(|_| "left secret writer panicked")?
                .map_err(redact_error)?;
            right
                .map_err(|_| "right secret writer panicked")?
                .map_err(redact_error)?;
            let store = fixture.open().map_err(redact_error)?;
            let winner = store
                .load_secret(&key_raced)
                .map_err(redact_error)?
                .ok_or("concurrent secret writes lost the key")?;
            ensure(
                winner == race_left || winner == race_right,
                "concurrent secret writes produced a torn or corrupted secret",
            )?;
            accepted.push((key_raced.clone(), winner));
            audit_secrets(fixture, &accepted)
        })(),
    );

    if report.has_failure() {
        return report;
    }

    report.record_check(
        "writer_restart_durability",
        Some(Guarantee::OsProtected),
        None,
        (|| {
            let _ = fixture.restart_writer().map_err(redact_error)?;
            audit_secrets(fixture, &accepted)
        })(),
    );

    for (index, (fault, name)) in fault_order.into_iter().enumerate() {
        report.record_fault(
            name,
            fault,
            None,
            (|| {
                let fault_key = format!("conformance-fault-{seed}-{index}");
                let fault_secret = format!("synthetic-fault-{seed}-{index}-{}", rng.next_u64());
                if fixture
                    .interrupt_store(&fault_key, &fault_secret, fault)
                    .map_err(redact_error)?
                    == FaultOutcome::Skipped
                {
                    return Ok(FaultOutcome::Skipped);
                }
                let store = fixture.open().map_err(redact_error)?;
                let loaded = store.load_secret(&fault_key).map_err(redact_error)?;
                if fault == FaultKind::KillDurable {
                    ensure(
                        loaded.as_deref() == Some(fault_secret.as_str()),
                        "durable secret write was lost after reply drop",
                    )?;
                    // Lost-reply retry must be idempotent.
                    store
                        .store_secret(&fault_key, &fault_secret)
                        .map_err(redact_error)?;
                    ensure(
                        store
                            .load_secret(&fault_key)
                            .map_err(redact_error)?
                            .as_deref()
                            == Some(fault_secret.as_str()),
                        "retry after lost reply corrupted the stored secret",
                    )?;
                    accepted.push((fault_key, fault_secret));
                } else {
                    ensure(
                        loaded.is_none(),
                        "an uncommitted or rejected secret write became visible",
                    )?;
                }
                audit_secrets(fixture, &accepted)?;
                Ok(FaultOutcome::Exercised)
            })(),
        );
    }

    report.record_fault(
        "clock_skew_secret_persistence",
        FaultKind::ClockSkew,
        Some(Guarantee::OsProtected),
        (|| {
            if fixture.skew_clock(-86_400_000).map_err(redact_error)? == FaultOutcome::Skipped {
                return Ok(FaultOutcome::Skipped);
            }
            let skew_key = format!("conformance-skew-{seed}");
            let skew_secret = format!("synthetic-skew-{seed}-{}", rng.next_u64());
            let store = fixture.open().map_err(redact_error)?;
            store
                .store_secret(&skew_key, &skew_secret)
                .map_err(redact_error)?;
            accepted.push((skew_key, skew_secret));
            audit_secrets(fixture, &accepted)?;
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
            audit_secrets(fixture, &accepted)?;
            Ok(FaultOutcome::Exercised)
        })(),
    );

    report.record_check(
        "delete_removes_secret_completely",
        Some(Guarantee::OsProtected),
        None,
        (|| {
            let store = fixture.open().map_err(redact_error)?;
            store.delete_secret(&key_primary).map_err(redact_error)?;
            store.delete_secret(&key_primary).map_err(redact_error)?;
            ensure(
                store
                    .load_secret(&key_primary)
                    .map_err(redact_error)?
                    .is_none(),
                "deleted secret remained readable",
            )?;
            ensure(
                !fixture
                    .verify_os_protected(&key_primary, &secret_v2)
                    .map_err(redact_error)?,
                "deleted secret remained present in backing store",
            )?;
            ensure(
                store
                    .load_secret(&key_secondary)
                    .map_err(redact_error)?
                    .as_deref()
                    == Some(secret_secondary.as_str()),
                "deleting primary secret affected unrelated key",
            )
        })(),
    );

    report
}
