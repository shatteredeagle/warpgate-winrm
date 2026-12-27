//! MS-PSRP fragment reassembly (MS-PSRP 2.2.4), one decoder per direction.
//!
//! Each fragment is `u64 BE object id, u64 BE fragment id, u8 flags (bit 0 start, bit 1 end),
//! u32 BE blob length, blob`. Fragments of different objects interleave; the fragments of one
//! object arrive in order. Fragments may straddle the boundaries of the WS-Man stream elements
//! that carry them (seen in real Windows traffic), so the decoder is a byte-stream state machine.
//!
//! Memory is bounded: at most `max_open_objects` objects are being assembled, each keeps at most
//! `max_message_bytes` bytes (the rest is hashed and counted but not stored), and a fragment
//! longer than `max_fragment_len` poisons the decoder because the stream cannot be re-aligned.

use std::collections::HashMap;

use sha2::{Digest, Sha256};

use crate::message::{HEADER_LEN, Message};

const FRAGMENT_HEADER_LEN: usize = 21;

/// Bounds for the reassembler.
#[derive(Clone, Debug)]
#[allow(
    clippy::struct_field_names,
    reason = "the max_ prefix names what is limited"
)]
pub struct FragmentLimits {
    /// Bytes of one message kept in memory (header included). Longer messages are marked truncated.
    pub max_message_bytes: usize,
    /// Messages being assembled at the same time.
    pub max_open_objects: usize,
    /// Largest single fragment blob accepted; above it the stream is considered corrupt.
    pub max_fragment_len: u32,
}

impl Default for FragmentLimits {
    fn default() -> Self {
        Self {
            max_message_bytes: 4 * 1024 * 1024,
            max_open_objects: 64,
            max_fragment_len: 2 * 1024 * 1024,
        }
    }
}

/// Why an object or the whole stream was given up on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// A fragment without start flag for an object that is not being assembled.
    Orphan,
    /// Fragment id did not follow the previous one.
    OutOfOrder,
    /// A start fragment for an object that was still open; the old partial message is dropped.
    Restarted,
    /// More simultaneous objects than `max_open_objects`.
    TooManyObjects,
    /// The message ended with fewer than 40 bytes.
    ShortMessage,
}

/// Output of the reassembler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FragmentEvent {
    Message {
        object_id: u64,
        message: Message,
    },
    Dropped {
        object_id: u64,
        reason: DropReason,
    },
    /// The stream is corrupt and cannot be re-aligned; all further input is discarded until
    /// [`FragmentDecoder::reset`].
    Poisoned {
        fragment_len: u32,
    },
}

struct Partial {
    next_fragment: u64,
    head: Vec<u8>,
    total: u64,
    truncated: bool,
    hasher: Sha256,
}

enum State {
    Header,
    Blob {
        object_id: u64,
        remaining: u32,
        end: bool,
        /// None when the object is being skipped.
        keep: bool,
    },
    Poisoned,
}

/// Fragment reassembler for one direction of one runspace pool.
pub struct FragmentDecoder {
    limits: FragmentLimits,
    state: State,
    header: Vec<u8>,
    objects: HashMap<u64, Partial>,
}

impl FragmentDecoder {
    pub fn new(limits: FragmentLimits) -> Self {
        Self {
            limits,
            state: State::Header,
            header: Vec::with_capacity(FRAGMENT_HEADER_LEN),
            objects: HashMap::new(),
        }
    }

    pub const fn is_poisoned(&self) -> bool {
        matches!(self.state, State::Poisoned)
    }

    /// Nothing is in progress: no partial message, no partial fragment header, and not in the
    /// middle of the blob of a fragment (kept or skipped).
    pub fn is_idle(&self) -> bool {
        matches!(self.state, State::Header) && self.header.is_empty() && self.objects.is_empty()
    }

    /// Number of messages currently being assembled.
    pub fn open_objects(&self) -> usize {
        self.objects.len()
    }

    /// Bytes of partial messages held right now (what a caller that accounts for memory should
    /// charge for this decoder, besides its fixed size).
    pub fn held_bytes(&self) -> usize {
        self.header.len()
            + self
                .objects
                .values()
                .map(|partial| partial.head.len() + std::mem::size_of::<Partial>())
                .sum::<usize>()
    }

    /// Forgets all partial state and clears the poisoned flag.
    pub fn reset(&mut self) {
        self.state = State::Header;
        self.header.clear();
        self.objects.clear();
    }

    /// Feeds bytes (already decompressed). Completed messages and problems are appended to `out`.
    pub fn push(&mut self, mut data: &[u8], out: &mut Vec<FragmentEvent>) {
        while !data.is_empty() {
            match &mut self.state {
                State::Poisoned => return,
                State::Header => {
                    let need = FRAGMENT_HEADER_LEN - self.header.len();
                    let take = need.min(data.len());
                    let (now, rest) = data.split_at(take);
                    self.header.extend_from_slice(now);
                    data = rest;
                    if self.header.len() == FRAGMENT_HEADER_LEN {
                        self.start_fragment(out);
                    }
                }
                State::Blob {
                    object_id,
                    remaining,
                    end,
                    keep,
                } => {
                    let take = (*remaining as usize).min(data.len());
                    let (now, rest) = data.split_at(take);
                    data = rest;
                    let (oid, is_end, kept) = (*object_id, *end, *keep);
                    *remaining -= take as u32;
                    let done = *remaining == 0;
                    if kept {
                        self.append(oid, now);
                    }
                    if done {
                        self.state = State::Header;
                        if is_end && kept {
                            self.finish(oid, out);
                        }
                    }
                }
            }
        }
    }

    fn start_fragment(&mut self, out: &mut Vec<FragmentEvent>) {
        let h = std::mem::take(&mut self.header);
        let be8 = |i: usize| -> u64 {
            let mut b = [0u8; 8];
            for (k, slot) in b.iter_mut().enumerate() {
                *slot = h.get(i + k).copied().unwrap_or(0);
            }
            u64::from_be_bytes(b)
        };
        let object_id = be8(0);
        let fragment_id = be8(8);
        let flags = h.get(16).copied().unwrap_or(0);
        let len = u32::from_be_bytes([
            h.get(17).copied().unwrap_or(0),
            h.get(18).copied().unwrap_or(0),
            h.get(19).copied().unwrap_or(0),
            h.get(20).copied().unwrap_or(0),
        ]);
        self.header = h;
        self.header.clear();
        let start = flags & 1 != 0;
        let end = flags & 2 != 0;

        if len > self.limits.max_fragment_len {
            self.objects.clear();
            self.state = State::Poisoned;
            out.push(FragmentEvent::Poisoned { fragment_len: len });
            return;
        }

        let mut keep = true;
        if start {
            if self.objects.remove(&object_id).is_some() {
                out.push(FragmentEvent::Dropped {
                    object_id,
                    reason: DropReason::Restarted,
                });
            }
            if self.objects.len() >= self.limits.max_open_objects {
                out.push(FragmentEvent::Dropped {
                    object_id,
                    reason: DropReason::TooManyObjects,
                });
                keep = false;
            } else {
                self.objects.insert(
                    object_id,
                    Partial {
                        next_fragment: fragment_id.wrapping_add(1),
                        head: Vec::new(),
                        total: 0,
                        truncated: false,
                        hasher: Sha256::new(),
                    },
                );
            }
        } else {
            match self.objects.get_mut(&object_id) {
                None => {
                    out.push(FragmentEvent::Dropped {
                        object_id,
                        reason: DropReason::Orphan,
                    });
                    keep = false;
                }
                Some(p) if p.next_fragment != fragment_id => {
                    self.objects.remove(&object_id);
                    out.push(FragmentEvent::Dropped {
                        object_id,
                        reason: DropReason::OutOfOrder,
                    });
                    keep = false;
                }
                Some(p) => p.next_fragment = fragment_id.wrapping_add(1),
            }
        }

        if len == 0 {
            // Nothing follows; complete immediately.
            if end && keep {
                self.finish(object_id, out);
            }
            self.state = State::Header;
        } else {
            self.state = State::Blob {
                object_id,
                remaining: len,
                end,
                keep,
            };
        }
    }

    fn append(&mut self, object_id: u64, bytes: &[u8]) {
        let cap = self.limits.max_message_bytes.max(HEADER_LEN);
        let Some(p) = self.objects.get_mut(&object_id) else {
            return;
        };
        // Hash everything after the 40 byte message header.
        let before = p.total;
        let header_end = HEADER_LEN as u64;
        if before + bytes.len() as u64 > header_end {
            let skip = header_end.saturating_sub(before) as usize;
            p.hasher.update(bytes.get(skip..).unwrap_or_default());
        }
        p.total += bytes.len() as u64;
        let room = cap.saturating_sub(p.head.len());
        if room >= bytes.len() {
            p.head.extend_from_slice(bytes);
        } else {
            p.head
                .extend_from_slice(bytes.get(..room).unwrap_or_default());
            p.truncated = true;
        }
    }

    fn finish(&mut self, object_id: u64, out: &mut Vec<FragmentEvent>) {
        let Some(p) = self.objects.remove(&object_id) else {
            return;
        };
        let digest: [u8; 32] = p.hasher.finalize().into();
        match Message::from_parts(&p.head, p.total, p.truncated, digest) {
            Some(message) => out.push(FragmentEvent::Message { object_id, message }),
            None => out.push(FragmentEvent::Dropped {
                object_id,
                reason: DropReason::ShortMessage,
            }),
        }
    }
}

/// Builds a fragment on the wire (used by tests and by callers that want to synthesise traffic).
pub fn encode_fragment(
    object_id: u64,
    fragment_id: u64,
    start: bool,
    end: bool,
    blob: &[u8],
) -> Vec<u8> {
    let mut v = Vec::with_capacity(FRAGMENT_HEADER_LEN + blob.len());
    v.extend_from_slice(&object_id.to_be_bytes());
    v.extend_from_slice(&fragment_id.to_be_bytes());
    v.push(u8::from(start) | (u8::from(end) << 1));
    v.extend_from_slice(&(blob.len() as u32).to_be_bytes());
    v.extend_from_slice(blob);
    v
}

/// Builds the bytes of one PSRP message (header + UTF-8 BOM + data).
pub fn encode_message(
    destination: u32,
    message_type: u32,
    rpid: [u8; 16],
    pid: [u8; 16],
    data: &str,
) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&destination.to_le_bytes());
    v.extend_from_slice(&message_type.to_le_bytes());
    v.extend_from_slice(&rpid);
    v.extend_from_slice(&pid);
    v.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    v.extend_from_slice(data.as_bytes());
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::MessageType;

    fn msgs(events: &[FragmentEvent]) -> Vec<&Message> {
        events
            .iter()
            .filter_map(|e| match e {
                FragmentEvent::Message { message, .. } => Some(message),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn single_fragment_message() {
        let m = encode_message(2, 0x21006, [1; 16], [2; 16], "<S>x</S>");
        let wire = encode_fragment(7, 0, true, true, &m);
        let mut d = FragmentDecoder::new(FragmentLimits::default());
        let mut out = Vec::new();
        d.push(&wire, &mut out);
        let ms = msgs(&out);
        assert_eq!(ms.len(), 1);
        assert_eq!(ms[0].message_type, MessageType::CreatePipeline);
        assert_eq!(ms[0].payload, b"<S>x</S>");
        assert_eq!(ms[0].payload_len, 3 + 8);
    }

    #[test]
    fn interleaved_objects_and_byte_at_a_time() {
        let a = encode_message(1, 0x41004, [0; 16], [0; 16], "<S>first object</S>");
        let b = encode_message(1, 0x41004, [0; 16], [0; 16], "<S>second</S>");
        let (a1, a2) = a.split_at(30);
        let (b1, b2) = b.split_at(45);
        let mut wire = Vec::new();
        wire.extend(encode_fragment(1, 0, true, false, a1));
        wire.extend(encode_fragment(2, 0, true, false, b1));
        wire.extend(encode_fragment(2, 1, false, true, b2));
        wire.extend(encode_fragment(1, 1, false, true, a2));
        let mut d = FragmentDecoder::new(FragmentLimits::default());
        let mut out = Vec::new();
        for byte in &wire {
            d.push(std::slice::from_ref(byte), &mut out);
        }
        let ms = msgs(&out);
        assert_eq!(ms.len(), 2);
        assert_eq!(ms[0].payload, b"<S>second</S>");
        assert_eq!(ms[1].payload, b"<S>first object</S>");
        assert_eq!(d.open_objects(), 0);
    }

    #[test]
    fn orphan_and_out_of_order_are_reported() {
        let m = encode_message(1, 0x41004, [0; 16], [0; 16], "<S>x</S>");
        let mut wire = encode_fragment(9, 3, false, true, &m);
        wire.extend(encode_fragment(5, 0, true, false, &m));
        wire.extend(encode_fragment(5, 2, false, true, &m));
        let mut d = FragmentDecoder::new(FragmentLimits::default());
        let mut out = Vec::new();
        d.push(&wire, &mut out);
        assert!(out.contains(&FragmentEvent::Dropped {
            object_id: 9,
            reason: DropReason::Orphan
        }));
        assert!(out.contains(&FragmentEvent::Dropped {
            object_id: 5,
            reason: DropReason::OutOfOrder
        }));
        assert_eq!(d.open_objects(), 0);
    }

    #[test]
    fn huge_fragment_length_poisons_without_allocating() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&1u64.to_be_bytes());
        wire.extend_from_slice(&0u64.to_be_bytes());
        wire.push(3);
        wire.extend_from_slice(&u32::MAX.to_be_bytes());
        wire.extend(std::iter::repeat_n(0u8, 1000));
        let mut d = FragmentDecoder::new(FragmentLimits::default());
        let mut out = Vec::new();
        d.push(&wire, &mut out);
        assert_eq!(
            out,
            vec![FragmentEvent::Poisoned {
                fragment_len: u32::MAX
            }]
        );
        assert!(d.is_poisoned());
        d.reset();
        assert!(!d.is_poisoned());
    }

    #[test]
    fn long_message_is_truncated_but_hashed_and_counted() {
        let limits = FragmentLimits {
            max_message_bytes: 100,
            ..FragmentLimits::default()
        };
        let data = "x".repeat(10_000);
        let m = encode_message(2, 0x41004, [0; 16], [0; 16], &data);
        let mut wire = Vec::new();
        for (i, chunk) in m.chunks(777).enumerate() {
            let last = (i + 1) * 777 >= m.len();
            wire.extend(encode_fragment(1, i as u64, i == 0, last, chunk));
        }
        let mut d = FragmentDecoder::new(limits);
        let mut out = Vec::new();
        d.push(&wire, &mut out);
        let ms = msgs(&out);
        assert_eq!(ms.len(), 1);
        assert!(ms[0].truncated);
        assert_eq!(ms[0].payload_len, 10_003);
        assert!(ms[0].payload.len() <= 100);
        let mut h = Sha256::new();
        h.update([0xEF, 0xBB, 0xBF]);
        h.update(data.as_bytes());
        let expect: [u8; 32] = h.finalize().into();
        assert_eq!(ms[0].payload_sha256, expect);
    }

    #[test]
    fn open_object_cap() {
        let limits = FragmentLimits {
            max_open_objects: 3,
            ..FragmentLimits::default()
        };
        let mut wire = Vec::new();
        for id in 0..10u64 {
            wire.extend(encode_fragment(id, 0, true, false, &[0u8; 50]));
        }
        let mut d = FragmentDecoder::new(limits);
        let mut out = Vec::new();
        d.push(&wire, &mut out);
        assert_eq!(d.open_objects(), 3);
        assert_eq!(out.len(), 7);
    }
}
