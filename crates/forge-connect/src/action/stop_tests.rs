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
                let mut store = SqliteStore::open_readonly(&path).unwrap();
                let generation = store.automation_generation().unwrap();
                assert!(!store.is_automation_stopped().unwrap());
                let dispatch = Dispatch::new(&mut store, generation);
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
