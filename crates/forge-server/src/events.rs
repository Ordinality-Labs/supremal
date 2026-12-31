//! In-process event stream broadcaster for `/api/v1/events` (SSE).

use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver, Sender};

const MAX_HISTORY: usize = 64;

/// A sequenced event emitted on `/api/v1/events`.
#[derive(Debug, Clone)]
pub struct ServerEvent {
    pub seq: u64,
    pub event_type: String,
    pub data: serde_json::Value,
}

impl ServerEvent {
    /// Format this event in standard Server-Sent Events (SSE) wire format.
    pub fn to_sse_frame(&self) -> String {
        format!(
            "id: {}\nevent: {}\ndata: {}\n\n",
            self.seq, self.event_type, self.data
        )
    }
}

struct EventHubState {
    next_seq: u64,
    closed: bool,
    history: Vec<ServerEvent>,
    subscribers: Vec<Sender<ServerEvent>>,
}

/// Thread-safe event stream hub backing `/api/v1/events`.
pub struct EventStream {
    state: Mutex<EventHubState>,
}

impl Default for EventStream {
    fn default() -> Self {
        Self::new()
    }
}

impl EventStream {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(EventHubState {
                next_seq: 1,
                closed: false,
                history: Vec::new(),
                subscribers: Vec::new(),
            }),
        }
    }

    /// Publish an event to history and all connected subscribers.
    pub fn publish(&self, event_type: impl Into<String>, data: serde_json::Value) -> ServerEvent {
        let Ok(mut state) = self.state.lock() else {
            return ServerEvent {
                seq: 0,
                event_type: event_type.into(),
                data,
            };
        };
        let seq = state.next_seq;
        state.next_seq += 1;
        let event = ServerEvent {
            seq,
            event_type: event_type.into(),
            data,
        };
        if state.history.len() >= MAX_HISTORY {
            state.history.remove(0);
        }
        state.history.push(event.clone());
        state
            .subscribers
            .retain(|tx| tx.send(event.clone()).is_ok());
        event
    }

    /// Subscribe to future events and optionally replay buffered events after `since_seq`.
    pub fn subscribe(&self, since_seq: Option<u64>) -> (Vec<ServerEvent>, Receiver<ServerEvent>) {
        let (tx, rx) = mpsc::channel();
        let Ok(mut state) = self.state.lock() else {
            return (Vec::new(), rx);
        };
        let replay = match since_seq {
            Some(last) => state
                .history
                .iter()
                .filter(|ev| ev.seq > last)
                .cloned()
                .collect(),
            None => Vec::new(),
        };
        if !state.closed {
            state.subscribers.push(tx);
        }
        (replay, rx)
    }

    /// Close the hub so all SSE subscriber channels disconnect cleanly.
    pub fn close(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.closed = true;
            state.subscribers.clear();
        }
    }
}
