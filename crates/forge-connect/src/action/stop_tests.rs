use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::*;
use crate::stop::stop_with_read_back;

#[test]
fn stop_fences_ten_in_flight_dispatches_even_with_the_service_writer_open() {
    let root = std::env::temp_dir().join(format!("sup-ten-dispatches-{}", std::process::id()));
    let path = root.join("store.db");
    let service_writer = SqliteStore::open(&path).unwrap();
    let prepared = Barrier::new(11);
    let stopped = Barrier::new(11);
    let sends = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..10 {
            scope.spawn(|| {
                let store = SqliteStore::open_readonly(&path).unwrap();
                let dispatch = Dispatch::new(&store, store.automation_generation().unwrap());
                assert!(!store.is_automation_stopped().unwrap());
                prepared.wait();
                stopped.wait();
                assert!(
                    dispatch
                        .start(|| {
                            sends.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        })
                        .is_err()
                );
            });
        }
        prepared.wait();
        let start = Instant::now();
        let report = stop_with_read_back(&path, 100, "test", |_| panic!("no sends to read back"));
        stopped.wait();
        assert!(report.unwrap().revocations.is_some());
        assert!(start.elapsed() < Duration::from_secs(5));
    });
    assert_eq!(sends.load(Ordering::SeqCst), 0);
    assert!(service_writer.is_automation_stopped().unwrap());
    drop(service_writer);
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn stopping_automation_during_wait_for_child_kills_child_and_returns_error() {
    use std::process::{Command, Stdio};

    let root = std::env::temp_dir().join(format!("sup-wait-stop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("store.db");
    let marker = root.join("started");
    let service_writer = SqliteStore::open(&path).unwrap();
    let reader = SqliteStore::open_readonly(&path).unwrap();
    let dispatch = Dispatch::new(&reader, reader.automation_generation().unwrap());

    let child = dispatch
        .start(|| {
            Command::new("/bin/sh")
                .args([
                    "-c",
                    &format!("printf started > '{}'; exec sleep 30", marker.display()),
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|err| TransportError::Failed(err.to_string()))
        })
        .unwrap();

    let started = Instant::now();
    let outcome = std::thread::scope(|scope| {
        let stopper = scope.spawn(|| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !marker.exists() && Instant::now() < deadline {
                std::thread::park_timeout(Duration::from_millis(5));
            }
            assert!(marker.exists(), "child process did not start");
            stop_with_read_back(&path, 100, "test", |_| panic!("no sends to read back")).unwrap();
        });
        let result = dispatch.wait_for_child(child);
        stopper.join().unwrap();
        result
    });

    assert!(
        outcome.is_err(),
        "expected wait_for_child to fail on automation stop"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "child was not killed promptly on stop: {:?}",
        started.elapsed()
    );

    drop((reader, service_writer));
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn wait_for_child_wakes_promptly_on_fast_child_exit() {
    use std::process::{Command, Stdio};

    let root = std::env::temp_dir().join(format!("sup-wait-fast-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("store.db");
    let service_writer = SqliteStore::open(&path).unwrap();
    let reader = SqliteStore::open_readonly(&path).unwrap();
    let dispatch = Dispatch::new(&reader, reader.automation_generation().unwrap());

    // Prove Condvar wakes immediately rather than waiting for check_interval (500ms).
    let mut condvar_durations = Vec::new();
    for _ in 0..5 {
        let child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        let status = wait_child_interruptible(
            child,
            Duration::from_millis(500),
            || Ok::<(), TransportError>(()),
            || TransportError::Failed("wait failed".into()),
        )
        .unwrap();
        assert!(status.success());
        condvar_durations.push(start.elapsed());
    }
    condvar_durations.sort();
    let median = condvar_durations[condvar_durations.len() / 2];
    assert!(
        median < Duration::from_millis(200),
        "expected Condvar wakeup well under 500ms check interval, got median {median:?}"
    );

    // Also verify Dispatch::wait_for_child returns stdout and success promptly.
    let child = Command::new("/bin/sh")
        .args(["-c", "printf ok"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (status, stdout) = dispatch.wait_for_child(child).unwrap();
    assert!(status.success());
    assert_eq!(stdout, b"ok");

    drop((reader, service_writer));
    std::fs::remove_dir_all(root).unwrap();
}
