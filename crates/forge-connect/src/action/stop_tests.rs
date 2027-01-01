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

#[test]
fn sleeping_dispatch_child_helper() {
    if std::env::var_os("SUP_DISPATCH_SLEEP_CHILD").is_none() {
        return;
    }
    std::thread::park_timeout(Duration::from_secs(30));
}

#[test]
fn stop_kills_in_flight_child_through_readonly_dispatch_and_blocks_new_dispatches() {
    use std::process::{Command, Stdio};

    let root = std::env::temp_dir().join(format!("sup-kill-child-{}", std::process::id()));
    let path = root.join("store.db");
    let store = SqliteStore::open(&path).unwrap();
    let generation = store.automation_generation().unwrap();
    drop(store);

    let dispatch = Dispatch::for_path(&path, generation);
    let spawned = Barrier::new(2);
    std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            let child = dispatch
                .start(|| {
                    Command::new(std::env::current_exe().unwrap())
                        .args([
                            "--exact",
                            "action::stop_tests::sleeping_dispatch_child_helper",
                        ])
                        .env("SUP_DISPATCH_SLEEP_CHILD", "1")
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .spawn()
                        .map_err(|err| TransportError::Failed(err.to_string()))
                })
                .unwrap();
            spawned.wait();
            dispatch.wait_for_child(child)
        });
        spawned.wait();
        let start = Instant::now();
        SqliteStore::stop_at_path(&path, 200, "operator", "emergency stop")
            .unwrap()
            .unwrap();
        let outcome = handle.join().unwrap();
        assert!(outcome.is_err());
        assert!(start.elapsed() < Duration::from_secs(5));
    });
    assert!(dispatch.start(|| Ok(())).is_err());
    std::fs::remove_dir_all(root).unwrap();
}
