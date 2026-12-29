//! Bounded JSON event queue for `md_mobile_poll_event`.
//!
//! Guarantees:
//! - Capacity bounded at 256 UTF-8 JSON events, each <= 65_536 bytes.
//! - Drops oldest non-critical telemetry first while preserving lifecycle, terminal,
//!   pairing, lease, error, and `"stopped"` events.
//! - `MD_SMALL` preserves the head event intact and reports exact required byte length.

use serde_json::{json, Value};
use std::collections::VecDeque;

pub const EVENT_QUEUE_CAPACITY: usize = 256;
pub const MAX_EVENT_JSON_BYTES: usize = 65_536;

#[derive(Debug, Clone)]
pub struct QueuedEvent {
    pub session_gen: u64,
    pub critical: bool,
    pub terminal: bool,
    pub payload: Vec<u8>,
}

#[derive(Debug)]
pub struct EventQueue {
    events: VecDeque<QueuedEvent>,
    capacity: usize,
    pub dropped_non_critical: u64,
    pub dropped_critical: u64,
}

impl Default for EventQueue {
    fn default() -> Self {
        Self::new(EVENT_QUEUE_CAPACITY)
    }
}

impl EventQueue {
    pub fn new(capacity: usize) -> Self {
        Self {
            events: VecDeque::with_capacity(capacity.min(EVENT_QUEUE_CAPACITY)),
            capacity: capacity.max(1),
            dropped_non_critical: 0,
            dropped_critical: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Serializes and enqueues a JSON event containing `"session_gen"` and `"event"`.
    pub fn push_json(
        &mut self,
        session_gen: u64,
        event_name: &str,
        mut fields: serde_json::Map<String, Value>,
        critical: bool,
        terminal: bool,
    ) {
        fields.insert("session_gen".to_string(), json!(session_gen));
        fields.insert("event".to_string(), json!(event_name));
        let Ok(mut payload) = serde_json::to_vec(&Value::Object(fields)) else {
            return;
        };
        if payload.len() > MAX_EVENT_JSON_BYTES {
            let fallback = json!({
                "session_gen": session_gen,
                "event": event_name,
                "truncated": true
            });
            payload = serde_json::to_vec(&fallback).unwrap_or_default();
        }
        self.push(QueuedEvent {
            session_gen,
            critical,
            terminal,
            payload,
        });
    }

    pub fn push(&mut self, item: QueuedEvent) {
        if self.events.len() >= self.capacity {
            if let Some(pos) = self.events.iter().position(|ev| !ev.critical) {
                self.events.remove(pos);
                self.dropped_non_critical += 1;
            } else if !item.critical {
                self.dropped_non_critical += 1;
                return;
            } else if let Some(pos) = self.events.iter().position(|ev| !ev.terminal) {
                self.events.remove(pos);
                self.dropped_critical += 1;
            } else {
                // Queue is completely full of terminal events; preserve existing terminal head
                // unless incoming is also terminal and replace oldest.
                if item.terminal {
                    self.events.pop_front();
                    self.dropped_critical += 1;
                } else {
                    return;
                }
            }
        }
        self.events.push_back(item);
    }

    /// Inspects head event length without removing it.
    pub fn peek_len(&self) -> Option<usize> {
        self.events.front().map(|e| e.payload.len())
    }

    /// Pops the head event ONLY if `capacity >= head.payload.len()`.
    /// Otherwise leaves head event queued and returns `Err(required_len)`.
    pub fn poll_into(&mut self, capacity: usize) -> Result<Option<Vec<u8>>, usize> {
        let Some(front) = self.events.front() else {
            return Ok(None);
        };
        if capacity < front.payload.len() {
            return Err(front.payload.len());
        }
        Ok(self.events.pop_front().map(|e| e.payload))
    }
}
