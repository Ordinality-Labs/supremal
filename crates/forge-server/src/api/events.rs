use std::collections::VecDeque;
use std::io::{self, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use forge_store::{ApiEvent, SqliteStore};
use serde_json::json;

use super::http::{self, Fault};
use super::{MAX_PAGE, State, views};

pub(super) const MAX_SSE_STREAMS: usize = 64;
pub(super) const EVENT_RING_CAPACITY: usize = 1024;
const TAILER_POLL: Duration = Duration::from_millis(5);
const SSE_PEER_CHECK: Duration = Duration::from_millis(250);
const SSE_KEEPALIVE: Duration = Duration::from_secs(5);

struct HubInner {
    ring: VecDeque<ApiEvent>,
    synced_seq: i64,
    ring_floor_seq: i64,
    active_subscribers: usize,
    tailer_running: bool,
    write_epoch: u64,
    closed: bool,
}

pub(super) struct EventHub {
    inner: Mutex<HubInner>,
    subscribers_cv: Condvar,
    tailer_cv: Condvar,
    tailer_handle: Mutex<Option<JoinHandle<()>>>,
    tailer_queries: AtomicU64,
}

pub(super) struct Subscription {
    hub: Arc<EventHub>,
}

enum HubStep {
    Closed,
    CatchUp { target_seq: i64 },
    Events(Vec<ApiEvent>),
    Timeout,
}

impl EventHub {
    pub(super) fn new() -> Self {
        Self {
            inner: Mutex::new(HubInner {
                ring: VecDeque::with_capacity(EVENT_RING_CAPACITY),
                synced_seq: 0,
                ring_floor_seq: 0,
                active_subscribers: 0,
                tailer_running: false,
                write_epoch: 0,
                closed: false,
            }),
            subscribers_cv: Condvar::new(),
            tailer_cv: Condvar::new(),
            tailer_handle: Mutex::new(None),
            tailer_queries: AtomicU64::new(0),
        }
    }

    pub(super) fn subscribe(self: &Arc<Self>, db: &Path) -> http::Result<Subscription> {
        let should_spawn = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.closed {
                return Err(Fault::new(
                    503,
                    "server_shutting_down",
                    "server is shutting down",
                ));
            }
            if inner.active_subscribers >= MAX_SSE_STREAMS {
                return Err(Fault::new(
                    503,
                    "too_many_streams",
                    "maximum concurrent event streams reached",
                ));
            }
            inner.active_subscribers += 1;
            if !inner.tailer_running {
                inner.tailer_running = true;
                true
            } else {
                false
            }
        };

        if should_spawn {
            let mut handle_slot = self.tailer_handle.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(previous) = handle_slot.take() {
                let _ = previous.join();
            }
            let hub = Arc::clone(self);
            let db = db.to_owned();
            match thread::Builder::new()
                .name("sup-api-events".into())
                .spawn(move || run_tailer(hub, db))
            {
                Ok(handle) => {
                    *handle_slot = Some(handle);
                }
                Err(_) => {
                    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    inner.tailer_running = false;
                    inner.active_subscribers = inner.active_subscribers.saturating_sub(1);
                    return Err(Fault::new(
                        503,
                        "event_hub_unavailable",
                        "failed to start event stream",
                    ));
                }
            }
        }

        Ok(Subscription {
            hub: Arc::clone(self),
        })
    }

    pub(super) fn notify_write(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.write_epoch = inner.write_epoch.wrapping_add(1);
        if inner.tailer_running {
            self.tailer_cv.notify_one();
        }
    }

    pub(super) fn close(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.closed = true;
        self.subscribers_cv.notify_all();
        self.tailer_cv.notify_one();
    }

    pub(super) fn join_tailer(&self) {
        let handle = self
            .tailer_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }

    #[cfg(test)]
    pub(super) fn tailer_query_count(&self) -> u64 {
        self.tailer_queries.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn active_subscribers(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_subscribers
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut inner = self.hub.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.active_subscribers = inner.active_subscribers.saturating_sub(1);
        if inner.active_subscribers == 0 {
            self.hub.tailer_cv.notify_one();
        }
    }
}

impl Subscription {
    fn next_batch(&self, after: i64, timeout: Duration) -> HubStep {
        let mut inner = self.hub.inner.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(step) = check_ready(&inner, after) {
                return step;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return HubStep::Timeout;
            }
            let (guard, wait_result) = self
                .hub
                .subscribers_cv
                .wait_timeout(inner, remaining)
                .unwrap_or_else(|e| e.into_inner());
            inner = guard;
            if wait_result.timed_out() {
                return check_ready(&inner, after).unwrap_or(HubStep::Timeout);
            }
        }
    }
}

fn check_ready(inner: &HubInner, after: i64) -> Option<HubStep> {
    if inner.closed {
        return Some(HubStep::Closed);
    }
    if after < inner.ring_floor_seq {
        return Some(HubStep::CatchUp {
            target_seq: inner.ring_floor_seq,
        });
    }
    if inner.synced_seq > after {
        let start = inner.ring.partition_point(|event| event.seq <= after);
        if start < inner.ring.len() {
            let batch: Vec<ApiEvent> = inner.ring.range(start..).cloned().collect();
            return Some(HubStep::Events(batch));
        }
    }
    None
}

fn run_tailer(hub: Arc<EventHub>, db: PathBuf) {
    let mut seen_write_epoch: u64 = 0;

    loop {
        let opened = match SqliteStore::open_readonly(&db) {
            Ok(opened) => opened,
            Err(_) => {
                let mut inner = hub.inner.lock().unwrap_or_else(|e| e.into_inner());
                if inner.closed || inner.active_subscribers == 0 {
                    inner.tailer_running = false;
                    return;
                }
                let _ = hub.tailer_cv.wait_timeout(inner, TAILER_POLL);
                continue;
            }
        };

        if let Ok(latest) = opened.latest_api_event() {
            let mut inner = hub.inner.lock().unwrap_or_else(|e| e.into_inner());
            if latest.saturating_sub(inner.synced_seq) > EVENT_RING_CAPACITY as i64 {
                inner.ring.clear();
                inner.ring_floor_seq = latest;
                inner.synced_seq = latest;
                hub.subscribers_cv.notify_all();
            }
        }

        let Ok(mut reader) = opened.api_event_reader() else {
            let mut inner = hub.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.closed || inner.active_subscribers == 0 {
                inner.tailer_running = false;
                return;
            }
            let _ = hub.tailer_cv.wait_timeout(inner, TAILER_POLL);
            continue;
        };

        let mut last_data_version: Option<i64> = None;

        loop {
            let (current_epoch, synced_seq) = {
                let mut inner = hub.inner.lock().unwrap_or_else(|e| e.into_inner());
                if inner.closed || inner.active_subscribers == 0 {
                    inner.tailer_running = false;
                    return;
                }
                (inner.write_epoch, inner.synced_seq)
            };

            let write_notified = current_epoch != seen_write_epoch;
            let data_version = reader.data_version().ok();
            let version_changed = match (last_data_version, data_version) {
                (None, _) => true,
                (Some(prev), Some(curr)) => prev != curr,
                (Some(_), None) => true,
            };

            if write_notified || version_changed {
                seen_write_epoch = current_epoch;
                last_data_version = data_version;
                let mut cursor = synced_seq;
                let mut new_events = Vec::new();
                let mut read_error = false;
                loop {
                    hub.tailer_queries.fetch_add(1, Ordering::Relaxed);
                    match reader.api_events_after(cursor, MAX_PAGE as u32) {
                        Ok(batch) => {
                            let count = batch.len();
                            if let Some(last) = batch.last() {
                                cursor = last.seq;
                            }
                            new_events.extend(batch);
                            if count < MAX_PAGE {
                                break;
                            }
                        }
                        Err(_) => {
                            read_error = true;
                            break;
                        }
                    }
                }
                if !new_events.is_empty() {
                    let mut inner = hub.inner.lock().unwrap_or_else(|e| e.into_inner());
                    for event in new_events {
                        if event.seq <= inner.synced_seq {
                            continue;
                        }
                        if inner.ring.len() == EVENT_RING_CAPACITY
                            && let Some(evicted) = inner.ring.pop_front()
                        {
                            inner.ring_floor_seq = evicted.seq;
                        }
                        inner.synced_seq = event.seq;
                        inner.ring.push_back(event);
                    }
                    hub.subscribers_cv.notify_all();
                }
                if read_error {
                    break;
                }
            }

            let mut inner = hub.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.closed || inner.active_subscribers == 0 {
                inner.tailer_running = false;
                return;
            }
            if inner.write_epoch != seen_write_epoch {
                continue;
            }
            let _ = hub.tailer_cv.wait_timeout(inner, TAILER_POLL);
        }
    }
}

pub(super) fn events_once(
    stream: &mut TcpStream,
    state: &State,
    store: &SqliteStore,
    mut after: i64,
    end: i64,
) -> io::Result<()> {
    http::headers(stream, 200, "text/event-stream", None)?;
    let mut reader = store.api_event_reader().map_err(io::Error::other)?;
    while !state.stop.load(Ordering::Relaxed) && after < end {
        let batch = reader
            .api_events_after(after, MAX_PAGE as u32)
            .map_err(io::Error::other)?;
        if batch.is_empty() {
            break;
        }
        let mut wrote = false;
        for event in batch.into_iter().take_while(|event| event.seq <= end) {
            write_sse_event(stream, &event)?;
            after = event.seq;
            wrote = true;
        }
        if !wrote {
            break;
        }
    }
    Ok(())
}

pub(super) fn events_live(
    stream: &mut TcpStream,
    state: &State,
    subscription: &Subscription,
    mut after: i64,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    http::headers(stream, 200, "text/event-stream", None)?;
    let mut last_write = Instant::now();

    while !state.stop.load(Ordering::Relaxed) {
        if peer_disconnected(stream) {
            break;
        }
        let keepalive_remaining = SSE_KEEPALIVE.saturating_sub(last_write.elapsed());
        let wait_timeout = SSE_PEER_CHECK.min(keepalive_remaining);

        match subscription.next_batch(after, wait_timeout) {
            HubStep::Closed => break,
            HubStep::CatchUp { target_seq } => {
                let store = SqliteStore::open_readonly(&state.db).map_err(io::Error::other)?;
                let mut reader = store.api_event_reader().map_err(io::Error::other)?;
                while !state.stop.load(Ordering::Relaxed) && after < target_seq {
                    if peer_disconnected(stream) {
                        return Ok(());
                    }
                    let batch = reader
                        .api_events_after(after, MAX_PAGE as u32)
                        .map_err(io::Error::other)?;
                    if batch.is_empty() {
                        after = after.max(target_seq);
                        break;
                    }
                    for event in batch {
                        if event.seq <= after {
                            continue;
                        }
                        write_sse_event(stream, &event)?;
                        after = event.seq;
                        last_write = Instant::now();
                    }
                }
            }
            HubStep::Events(batch) => {
                for event in batch {
                    if event.seq <= after {
                        continue;
                    }
                    write_sse_event(stream, &event)?;
                    after = event.seq;
                    last_write = Instant::now();
                }
            }
            HubStep::Timeout => {
                if peer_disconnected(stream) {
                    break;
                }
                if last_write.elapsed() >= SSE_KEEPALIVE {
                    stream.write_all(b": keep-alive\n\n")?;
                    last_write = Instant::now();
                }
            }
        }
    }
    Ok(())
}

fn write_sse_event(stream: &mut TcpStream, event: &ApiEvent) -> io::Result<()> {
    let data = json!({
        "seq": event.seq,
        "source_seq": event.source_seq,
        "id": views::redact_secrets(&event.changed_id),
        "state": event.state,
    });
    write!(
        stream,
        "id: {}\nevent: {}\ndata: {}\n\n",
        event.seq, event.kind, data
    )
}

fn peer_disconnected(stream: &TcpStream) -> bool {
    let mut buf = [0u8; 1];
    if stream.set_nonblocking(true).is_err() {
        return true;
    }
    let disconnected = match stream.peek(&mut buf) {
        Ok(0) => true,
        Ok(_) => false,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            false
        }
        Err(_) => true,
    };
    if stream.set_nonblocking(false).is_err() {
        return true;
    }
    disconnected
}
