//! In-process worker and child-process supervisor with cooperative
//! cancellation and bounded forceful termination.

use std::collections::HashMap;
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Cooperative cancellation token handed to registered in-process workers.
#[derive(Clone)]
pub struct CancellationToken {
    flag: Arc<AtomicBool>,
    signal: Arc<(Mutex<bool>, Condvar)>,
}

impl CancellationToken {
    fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            signal: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
        let (lock, cv) = &*self.signal;
        if let Ok(mut cancelled) = lock.lock() {
            *cancelled = true;
            cv.notify_all();
        }
    }

    /// Returns `true` once emergency stop cancellation has been broadcast.
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    /// Block until cancellation is triggered.
    pub fn wait_cancelled(&self) {
        let (lock, cv) = &*self.signal;
        let Ok(mut cancelled) = lock.lock() else {
            return;
        };
        while !*cancelled {
            let Ok(guard) = cv.wait(cancelled) else {
                return;
            };
            cancelled = guard;
        }
    }

    /// Block until cancelled or `timeout` elapses. Returns `true` if cancelled.
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        let (lock, cv) = &*self.signal;
        let Ok(mut cancelled) = lock.lock() else {
            return self.is_cancelled();
        };
        if *cancelled {
            return true;
        }
        let deadline = Instant::now() + timeout;
        while !*cancelled {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let Ok((guard, _)) = cv.wait_timeout(cancelled, deadline - now) else {
                return self.is_cancelled();
            };
            cancelled = guard;
        }
        true
    }
}

/// Summary returned after halting all supervised workers and child processes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorStopReport {
    pub halted_workers: usize,
    pub cooperative_stops: usize,
    pub forced_kills: usize,
    pub unresponsive_workers: usize,
}

struct RegisteredWorker {
    _name: String,
    token: CancellationToken,
}

struct RegisteredChild {
    _name: String,
    child: Child,
}

struct SupervisorState {
    stopped: bool,
    workers: HashMap<String, RegisteredWorker>,
    children: HashMap<String, RegisteredChild>,
}

struct SupervisorInner {
    next_id: AtomicU64,
    state: Mutex<SupervisorState>,
    done_cv: Condvar,
}

/// Handle held by an active in-process worker. Dropping it marks the worker finished.
pub struct WorkerGuard {
    id: String,
    token: CancellationToken,
    inner: Arc<SupervisorInner>,
    finished: bool,
}

impl WorkerGuard {
    /// Unique worker registration ID.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Cancellation token for cooperative shutdown.
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }

    /// Explicitly mark this worker finished.
    pub fn finish(mut self) {
        self.mark_done();
    }

    fn mark_done(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        if let Ok(mut state) = self.inner.state.lock() {
            state.workers.remove(&self.id);
            self.inner.done_cv.notify_all();
        }
    }
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.mark_done();
    }
}

/// In-process supervisor tracking active cooperative workers and child processes.
pub struct WorkerSupervisor {
    inner: Arc<SupervisorInner>,
}

impl Default for WorkerSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerSupervisor {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(SupervisorInner {
                next_id: AtomicU64::new(1),
                state: Mutex::new(SupervisorState {
                    stopped: false,
                    workers: HashMap::new(),
                    children: HashMap::new(),
                }),
                done_cv: Condvar::new(),
            }),
        }
    }

    /// Register an active in-process cooperative worker.
    ///
    /// If the supervisor is already stopped, the returned guard's token is
    /// already cancelled.
    pub fn register_worker(&self, name: impl Into<String>) -> WorkerGuard {
        let id = format!(
            "worker-{}",
            self.inner.next_id.fetch_add(1, Ordering::Relaxed)
        );
        let token = CancellationToken::new();
        if let Ok(mut state) = self.inner.state.lock() {
            if state.stopped {
                token.cancel();
            } else {
                state.workers.insert(
                    id.clone(),
                    RegisteredWorker {
                        _name: name.into(),
                        token: token.clone(),
                    },
                );
            }
        }
        WorkerGuard {
            id,
            token,
            inner: Arc::clone(&self.inner),
            finished: false,
        }
    }

    /// Register an OS child process managed by the supervisor.
    ///
    /// If the supervisor is already stopped, the child is terminated immediately.
    pub fn register_child(&self, name: impl Into<String>, mut child: Child) -> String {
        let id = format!(
            "child-{}",
            self.inner.next_id.fetch_add(1, Ordering::Relaxed)
        );
        if let Ok(mut state) = self.inner.state.lock() {
            if state.stopped {
                let _ = child.kill();
                let _ = child.wait();
            } else {
                state.children.insert(
                    id.clone(),
                    RegisteredChild {
                        _name: name.into(),
                        child,
                    },
                );
            }
        }
        id
    }

    /// Count of currently active workers and child processes.
    pub fn active_count(&self) -> usize {
        let Ok(mut state) = self.inner.state.lock() else {
            return 0;
        };
        reap_exited_children(&mut state.children);
        state.workers.len() + state.children.len()
    }

    /// Returns `true` if emergency stop has been triggered.
    pub fn is_stopped(&self) -> bool {
        self.inner
            .state
            .lock()
            .map(|state| state.stopped)
            .unwrap_or(false)
    }

    /// Broadcast cooperative cancellation to all workers, wait up to
    /// `grace_timeout` for workers and child processes to exit cleanly, and
    /// forcefully terminate any child processes still alive after the grace window.
    pub fn stop_all(&self, grace_timeout: Duration) -> SupervisorStopReport {
        let initial_workers: usize;
        let initial_children: usize;

        {
            let Ok(mut state) = self.inner.state.lock() else {
                return SupervisorStopReport {
                    halted_workers: 0,
                    cooperative_stops: 0,
                    forced_kills: 0,
                    unresponsive_workers: 0,
                };
            };
            state.stopped = true;
            reap_exited_children(&mut state.children);
            initial_workers = state.workers.len();
            initial_children = state.children.len();
            for worker in state.workers.values() {
                worker.token.cancel();
            }
        }

        let deadline = Instant::now() + grace_timeout;
        let mut cooperative_child_exits = 0_usize;

        let Ok(mut state) = self.inner.state.lock() else {
            return SupervisorStopReport {
                halted_workers: 0,
                cooperative_stops: 0,
                forced_kills: 0,
                unresponsive_workers: 0,
            };
        };

        loop {
            cooperative_child_exits += reap_exited_children(&mut state.children);
            if state.workers.is_empty() && state.children.is_empty() {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline - now;
            let step = remaining.min(Duration::from_millis(20));
            let Ok((guard, _)) = self.inner.done_cv.wait_timeout(state, step) else {
                return SupervisorStopReport {
                    halted_workers: initial_workers + initial_children,
                    cooperative_stops: cooperative_child_exits,
                    forced_kills: 0,
                    unresponsive_workers: 0,
                };
            };
            state = guard;
        }

        cooperative_child_exits += reap_exited_children(&mut state.children);
        let unresponsive_workers = state.workers.len();
        let cooperative_worker_exits = initial_workers.saturating_sub(unresponsive_workers);

        let mut forced_kills = 0_usize;
        for (_, mut entry) in state.children.drain() {
            match entry.child.try_wait() {
                Ok(Some(_)) => {
                    cooperative_child_exits += 1;
                }
                _ => {
                    let _ = entry.child.kill();
                    let _ = entry.child.wait();
                    forced_kills += 1;
                }
            }
        }

        let cooperative_stops = cooperative_worker_exits + cooperative_child_exits;
        let halted_workers = cooperative_stops + forced_kills;

        SupervisorStopReport {
            halted_workers,
            cooperative_stops,
            forced_kills,
            unresponsive_workers,
        }
    }
}

fn reap_exited_children(children: &mut HashMap<String, RegisteredChild>) -> usize {
    let mut exited = Vec::new();
    for (id, entry) in children.iter_mut() {
        if matches!(entry.child.try_wait(), Ok(Some(_))) {
            exited.push(id.clone());
        }
    }
    let count = exited.len();
    for id in exited {
        children.remove(&id);
    }
    count
}
