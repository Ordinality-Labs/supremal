//! Local forge server, stdio MCP, and background service state.

pub mod api;
pub mod claims;
pub mod git_http;
pub mod hosted_repo;
pub mod mcp;
pub mod packet;
pub mod service;
pub mod views;
pub mod web;
pub mod why;

pub use mcp::{
    BoundedText, MAX_TEXT_BYTES, MCP_PROTOCOL_VERSION, READ_ONLY_TOOLS, SCHEMA, bound_text,
    dispatch_tool, handle_jsonrpc_line, serve_stdio, untrusted_json,
};
pub use service::{
    CatchUpPlan, HOST_SYNC_BUDGET_MS, IDLE_MEMORY_BUDGET_BYTES, MAX_CONSECUTIVE_SLOW_RUNS,
    Notification, NotificationGate, NotifyKind, RegressionVerdict, ServiceCheckpoint,
    check_perf_regression,
};

use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub(crate) const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_POLL: Duration = Duration::from_millis(25);

pub(crate) fn drain_workers(mut workers: Vec<JoinHandle<()>>, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut remaining = Vec::with_capacity(workers.len());
        for worker in workers {
            if worker.is_finished() {
                let _ = worker.join();
            } else {
                remaining.push(worker);
            }
        }
        workers = remaining;
        if workers.is_empty() || Instant::now() >= deadline {
            break;
        }
        let sleep_for = deadline
            .saturating_duration_since(Instant::now())
            .min(DRAIN_POLL);
        thread::park_timeout(sleep_for);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::drain_workers;

    #[test]
    fn drain_workers_joins_completed_workers_promptly() {
        let done = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&done);
        let worker = thread::spawn(move || {
            thread::park_timeout(Duration::from_millis(20));
            flag.store(true, Ordering::Release);
        });
        drain_workers(vec![worker], Duration::from_secs(2));
        assert!(done.load(Ordering::Acquire));
    }

    #[test]
    fn drain_workers_enforces_bounded_timeout_on_hung_worker() {
        let release = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&release);
        let worker = thread::spawn(move || {
            while !flag.load(Ordering::Acquire) {
                thread::park_timeout(Duration::from_millis(20));
            }
        });
        let started = Instant::now();
        drain_workers(vec![worker], Duration::from_millis(80));
        let elapsed = started.elapsed();
        release.store(true, Ordering::Release);
        assert!(elapsed >= Duration::from_millis(70));
        assert!(elapsed < Duration::from_secs(2));
    }
}
