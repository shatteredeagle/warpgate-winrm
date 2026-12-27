//! The server messages a session has already decoded.
//!
//! A PowerShell shell answers a repeated `Receive` with the same output again. The audit
//! recognises most repeats by the request and the answer it saw (see the replay guard of the
//! observer); this ring catches what that check cannot name, such as an answer whose content was
//! cut for the check, and drops a server message whose key it has seen before it is decoded.
//!
//! What it can cover: a repeated answer that starts on a fragment boundary, which is how a Windows
//! target packs its answers, for as long as the original messages are among the last
//! [`SeenObjects::capacity`] ones. What it cannot cover: a repeat that starts in the middle of an
//! object (the first fragments are missing, so there is nothing to repair), a repeat that arrives
//! after more than `capacity` other messages, and a repeat that reaches a different process: the
//! ring is memory of this session alone.
//!
//! A key covers the whole message: its object id, its type, its pipeline and a digest of its
//! payload. A different message that reuses an object id is therefore processed as usual, and so
//! is a message of the other direction (only the server direction is checked).

use std::collections::{HashSet, VecDeque};

use sha2::{Digest, Sha256};

use crate::message::Message;

/// Bytes of the digest kept per message.
const KEY_LEN: usize = 16;

type Key = [u8; KEY_LEN];

/// The most recent messages of a direction, by key.
#[derive(Debug, Clone)]
pub struct SeenObjects {
    capacity: usize,
    order: VecDeque<Key>,
    keys: HashSet<Key>,
}

impl SeenObjects {
    /// A ring that remembers up to `capacity` messages. `0` remembers none.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::new(),
            keys: HashSet::new(),
        }
    }

    /// How many messages the ring remembers at most.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Messages remembered now.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.order.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Remembers `message`, sent as object `object_id`. Returns `false`, remembering nothing
    /// new, when the ring has seen it before.
    pub fn insert(&mut self, object_id: u64, message: &Message) -> bool {
        if self.capacity == 0 {
            return true;
        }
        let key = key(object_id, message);
        if !self.keys.insert(key) {
            return false;
        }
        self.order.push_back(key);
        while self.order.len() > self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.keys.remove(&oldest);
            }
        }
        true
    }
}

fn key(object_id: u64, message: &Message) -> Key {
    let mut hasher = Sha256::new();
    hasher.update(object_id.to_be_bytes());
    hasher.update(message.message_type.code().to_be_bytes());
    hasher.update(message.pid.0);
    hasher.update(message.payload_len.to_be_bytes());
    // the digest of the whole payload, which the decoder computes while the fragments arrive
    // (the payload kept in `message` may be a prefix)
    hasher.update(message.payload_sha256);
    let digest = hasher.finalize();
    let mut key = [0u8; KEY_LEN];
    for (slot, byte) in key.iter_mut().zip(digest.iter()) {
        *slot = *byte;
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{Destination, Guid, MessageType};

    fn message(kind: MessageType, pid: u8, payload: &[u8]) -> Message {
        Message {
            destination: Destination::Client,
            message_type: kind,
            rpid: Guid([1; 16]),
            pid: Guid([pid; 16]),
            payload: payload.to_vec(),
            payload_len: payload.len() as u64,
            truncated: false,
            payload_sha256: Sha256::digest(payload).into(),
        }
    }

    #[test]
    fn a_message_is_seen_the_second_time() {
        let mut ring = SeenObjects::new(8);
        let m = message(MessageType::PipelineOutput, 1, b"row");
        assert!(ring.insert(7, &m));
        assert!(!ring.insert(7, &m));
        assert_eq!(ring.len(), 1);
    }

    #[test]
    fn the_key_covers_the_object_id_the_type_the_pipeline_and_the_payload() {
        let mut ring = SeenObjects::new(16);
        let m = message(MessageType::PipelineOutput, 1, b"row");
        assert!(ring.insert(7, &m));
        // the same text as another object
        assert!(ring.insert(8, &m));
        // the same object id and payload as another type
        assert!(ring.insert(7, &message(MessageType::ErrorRecord, 1, b"row")));
        // as another pipeline
        assert!(ring.insert(7, &message(MessageType::PipelineOutput, 2, b"row")));
        // as other text
        assert!(ring.insert(7, &message(MessageType::PipelineOutput, 1, b"rox")));
    }

    #[test]
    fn the_oldest_message_is_forgotten_first() {
        let mut ring = SeenObjects::new(2);
        let first = message(MessageType::PipelineOutput, 1, b"a");
        assert!(ring.insert(1, &first));
        assert!(ring.insert(2, &message(MessageType::PipelineOutput, 1, b"b")));
        assert!(ring.insert(3, &message(MessageType::PipelineOutput, 1, b"c")));
        assert_eq!(ring.len(), 2);
        // forgotten, so it is new again
        assert!(ring.insert(1, &first));
    }

    #[test]
    fn a_ring_of_no_capacity_remembers_nothing() {
        let mut ring = SeenObjects::new(0);
        let m = message(MessageType::PipelineOutput, 1, b"row");
        assert!(ring.insert(1, &m));
        assert!(ring.insert(1, &m));
        assert!(ring.is_empty());
    }
}
