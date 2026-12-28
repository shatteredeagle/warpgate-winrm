//! The Keepalive documents of the target. A Windows target sends them inside a
//! long answer, ahead of the answer, so that the connection is not taken for
//! dead. The relay forwards them as the target sent them, on every leg, and
//! records every one it forwarded. It never makes one of its own.

use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;
use warpgate_winrm_soap::{is_keepalive_message, split_documents_bounded};

use super::hold::HeldBody;

/// Two Keepalives of one answer closer together than this: the later one is
/// dropped (Windows sends about one in 42 s).
pub const KEEPALIVE_MIN_SPACING: Duration = Duration::from_secs(20);

/// The most bytes of Keepalive documents forwarded for one answer.
pub const KEEPALIVE_BYTES_MAX: usize = 1024 * 1024;

/// A document that can be a Keepalive is shorter than this.
const KEEPALIVE_PROBE_LEN: usize = 1024;

/// The most documents a message is split into. More is not an answer.
const MAX_DOCUMENTS: usize = 64;

/// What was done with the Keepalives of one answer.
#[derive(Debug, Default)]
pub struct KeepaliveLog {
    last_forwarded: Option<Instant>,
    bytes: usize,
    forwarded: u32,
    dropped: u32,
    /// Every forwarded document, for the recording
    documents: Vec<Bytes>,
}

impl KeepaliveLog {
    /// Decides whether a Keepalive that is complete at `now` is forwarded, and
    /// counts it either way. The spacing and the byte budget are what bound a
    /// target that sends them all the time.
    pub fn offer(&mut self, now: Instant, document: &Bytes) -> bool {
        let spaced = self
            .last_forwarded
            .is_none_or(|last| now.saturating_duration_since(last) >= KEEPALIVE_MIN_SPACING);
        let within_budget = self.bytes.saturating_add(document.len()) <= KEEPALIVE_BYTES_MAX;
        if spaced && within_budget {
            self.last_forwarded = Some(now);
            self.bytes += document.len();
            self.forwarded += 1;
            self.documents.push(document.clone());
            true
        } else {
            self.dropped += 1;
            false
        }
    }

    pub const fn forwarded(&self) -> u32 {
        self.forwarded
    }

    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    pub fn documents(&self) -> &[Bytes] {
        &self.documents
    }
}

/// Whether `document` is nothing but one document: it starts with `<` and ends
/// with `>`, whitespace apart. Bytes in front of or behind it are not part of a
/// Keepalive that is forwarded as the target sent it.
fn is_bare(document: &[u8]) -> bool {
    let trimmed = document.trim_ascii();
    trimmed.first() == Some(&b'<') && trimmed.last() == Some(&b'>')
}

/// Whether `chunks` (one message or one piece of it) is a Keepalive to forward.
fn is_forwardable<B: AsRef<[u8]>>(chunks: &[B]) -> bool {
    let len: usize = chunks.iter().map(|chunk| chunk.as_ref().len()).sum();
    len < KEEPALIVE_PROBE_LEN
        && is_keepalive_message(chunks)
        && match chunks {
            [only] => is_bare(only.as_ref()),
            many => {
                let mut joined = Vec::with_capacity(len);
                for chunk in many {
                    joined.extend_from_slice(chunk.as_ref());
                }
                is_bare(&joined)
            }
        }
}

/// What is left of a message once its leading Keepalives are taken off.
#[derive(Debug, PartialEq, Eq)]
pub struct Leading {
    /// The Keepalive documents that opened the message, in order
    pub keepalives: Vec<Bytes>,
    /// How many documents that are not Keepalives are left
    pub answers: usize,
}

/// Takes the Keepalives off the front of the message held, leaving the rest in
/// `held`. A message is zero or more Keepalives and then one document; more than
/// one document left is the caller's refusal (`answers`).
///
/// A message that is one document is looked at without a copy of it. Only a
/// message that holds more than one document is joined and split.
pub fn take_leading(held: &mut HeldBody) -> Leading {
    if held.is_empty() {
        return Leading {
            keepalives: Vec::new(),
            answers: 0,
        };
    }
    if document_ends(held.chunks()) <= 1 {
        if is_forwardable(held.chunks()) {
            let whole = held.contiguous();
            held.replace(Vec::new());
            return Leading {
                keepalives: vec![whole],
                answers: 0,
            };
        }
        return Leading {
            keepalives: Vec::new(),
            answers: 1,
        };
    }
    let joined = held.contiguous();
    let Some(pieces) = split_documents_bounded(&joined, MAX_DOCUMENTS, usize::MAX) else {
        // not splittable (an unfinished or odd tail): the audit refuses it
        return Leading {
            keepalives: Vec::new(),
            answers: 1,
        };
    };
    let spans: Vec<(usize, usize)> = pieces
        .iter()
        .map(|piece| {
            let start = piece.as_ptr() as usize - joined.as_ptr() as usize;
            (start, start + piece.len())
        })
        .collect();
    let mut keepalives = Vec::new();
    let mut first_answer = spans.len();
    for (index, (start, end)) in spans.iter().enumerate() {
        let piece = joined.slice(*start..*end);
        if is_forwardable(std::slice::from_ref(&piece)) {
            keepalives.push(piece);
        } else {
            first_answer = index;
            break;
        }
    }
    let rest_start = spans
        .get(first_answer)
        .map_or(joined.len(), |(start, _)| *start);
    let answers = spans.len() - first_answer;
    if first_answer > 0 {
        held.replace(if rest_start < joined.len() {
            vec![joined.slice(rest_start..)]
        } else {
            Vec::new()
        });
    }
    Leading {
        keepalives,
        answers,
    }
}

/// While the held prefix is short, whether all of it is Keepalive documents
/// and nothing else. Then they can be forwarded at once, without waiting for
/// the rest of the message: a long answer is announced by Keepalives that must
/// reach the client while it waits.
pub fn complete_keepalives(held: &mut HeldBody) -> Vec<Bytes> {
    if held.is_empty() || held.len() >= KEEPALIVE_PROBE_LEN * 4 {
        return Vec::new();
    }
    let joined = held.contiguous();
    let documents: Vec<Bytes> = if is_forwardable(std::slice::from_ref(&joined)) {
        vec![joined]
    } else if let Some(pieces) = split_documents_bounded(&joined, MAX_DOCUMENTS, usize::MAX) {
        let mut documents = Vec::new();
        for piece in pieces {
            let start = piece.as_ptr() as usize - joined.as_ptr() as usize;
            let piece = joined.slice(start..start + piece.len());
            if !is_forwardable(std::slice::from_ref(&piece)) {
                return Vec::new();
            }
            documents.push(piece);
        }
        documents
    } else {
        return Vec::new();
    };
    held.replace(Vec::new());
    documents
}

/// How many end tags of an envelope the chunks hold. One is the normal answer;
/// more means the message may be several documents. It is a cheap upper bound
/// (the needle has no `</`, so it also matches inside text and comments), so that
/// a large answer is never joined and split unless it needs to be.
fn document_ends(chunks: &[Bytes]) -> usize {
    const NEEDLE: &[u8] = b"Envelope>";
    let overlap = NEEDLE.len() - 1;
    let mut count = 0;
    // the last bytes of what came before, for a needle across a boundary
    let mut tail: Vec<u8> = Vec::with_capacity(overlap);
    for chunk in chunks {
        let mut from = 0;
        while let Some(at) = find(chunk.get(from..).unwrap_or_default(), NEEDLE) {
            count += 1;
            from += at + NEEDLE.len();
        }
        // every match in these bytes starts in the tail and ends in the chunk
        let mut straddle = tail.clone();
        straddle.extend_from_slice(chunk.get(..overlap.min(chunk.len())).unwrap_or_default());
        if straddle.len() >= NEEDLE.len() {
            count += straddle
                .windows(NEEDLE.len())
                .filter(|window| *window == NEEDLE)
                .count();
        }
        let last = chunk
            .get(chunk.len().saturating_sub(overlap)..)
            .unwrap_or_default();
        if last.len() == overlap {
            tail.clear();
        }
        tail.extend_from_slice(last);
        let cut = tail.len().saturating_sub(overlap);
        tail.drain(..cut);
    }
    count
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Keepalive and the answer after it, as one target sent them.
    const LAB: &[u8] = include_bytes!(
        "../../../../warpgate-winrm-soap/tests/fixtures/lab_target_receive_keepalive_then_answer_resp.xml"
    );

    const FAULT: &[u8] = br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action></s:Header><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code></s:Fault></s:Body></s:Envelope>"#;

    /// The Keepalive and the answer of the captured file.
    fn lab() -> (Bytes, Bytes) {
        let pieces = split_documents_bounded(LAB, 8, usize::MAX).unwrap();
        let mut pieces = pieces.into_iter().map(Bytes::copy_from_slice);
        (pieces.next().unwrap(), pieces.next().unwrap())
    }

    fn held(parts: &[&[u8]]) -> HeldBody {
        let mut held = HeldBody::new();
        for part in parts {
            assert!(held.push(Bytes::copy_from_slice(part), usize::MAX));
        }
        held
    }

    #[test]
    fn the_lab_keepalive_is_taken_off_and_the_answer_is_left_whole() {
        let (keepalive, answer) = lab();
        assert!(keepalive.len() < KEEPALIVE_PROBE_LEN);
        let mut message = held(&[LAB]);
        let leading = take_leading(&mut message);
        assert_eq!(leading.keepalives, vec![keepalive]);
        assert_eq!(leading.answers, 1);
        assert_eq!(message.contiguous(), answer);
    }

    #[test]
    fn an_answer_alone_is_left_alone() {
        let mut answer = held(&[FAULT]);
        assert_eq!(
            take_leading(&mut answer),
            Leading {
                keepalives: Vec::new(),
                answers: 1
            }
        );
        assert_eq!(answer.len(), FAULT.len());
    }

    #[test]
    fn a_keepalive_alone_is_a_message_of_keepalives_and_no_answer() {
        let (keepalive, _) = lab();
        let mut message = held(&[&keepalive]);
        let leading = take_leading(&mut message);
        assert_eq!(leading.keepalives.len(), 1);
        assert_eq!(leading.answers, 0);
        assert!(message.is_empty());
    }

    #[test]
    fn four_keepalives_and_a_fault_in_one_frame_are_one_answer() {
        let (keepalive, _) = lab();
        let mut body = Vec::new();
        for _ in 0..4 {
            body.extend_from_slice(&keepalive);
        }
        body.extend_from_slice(FAULT);
        let mut message = held(&[&body]);
        let leading = take_leading(&mut message);
        assert_eq!(leading.keepalives.len(), 4);
        assert_eq!(leading.answers, 1);
        assert_eq!(message.contiguous().as_ref(), FAULT);
    }

    #[test]
    fn two_answers_are_counted_as_two() {
        let mut message = held(&[FAULT, FAULT]);
        let leading = take_leading(&mut message);
        assert!(leading.keepalives.is_empty());
        assert_eq!(leading.answers, 2);
        // a Keepalive after the answer is no leading Keepalive
        let (keepalive, _) = lab();
        let mut message = held(&[FAULT, &keepalive]);
        let leading = take_leading(&mut message);
        assert!(leading.keepalives.is_empty());
        assert_eq!(leading.answers, 2);
    }

    #[test]
    fn spacing_drops_a_keepalive_that_follows_too_soon() {
        let mut log = KeepaliveLog::default();
        let doc = Bytes::from_static(b"<ka/>");
        let t0 = Instant::now();
        assert!(log.offer(t0, &doc));
        assert!(!log.offer(t0 + Duration::from_secs(5), &doc));
        assert!(!log.offer(t0 + Duration::from_secs(19), &doc));
        assert!(log.offer(t0 + Duration::from_secs(42), &doc));
        // spacing counts from the last forwarded one, not the last dropped one
        assert!(!log.offer(t0 + Duration::from_secs(50), &doc));
        assert!(log.offer(t0 + Duration::from_secs(62), &doc));
        assert_eq!((log.forwarded(), log.dropped()), (3, 3));
        assert_eq!(log.documents().len(), 3);
    }

    #[test]
    fn there_is_no_count_cap() {
        let mut log = KeepaliveLog::default();
        let doc = Bytes::from_static(b"<ka/>");
        let t0 = Instant::now();
        // a long poll of 11 minutes at one document per 42 s, and well beyond
        for n in 0..100u64 {
            assert!(log.offer(t0 + Duration::from_secs(42 * n), &doc), "{n}");
        }
        assert_eq!(log.forwarded(), 100);
    }

    #[test]
    fn the_byte_budget_drops_the_document_that_would_exceed_it() {
        let mut log = KeepaliveLog::default();
        let big = Bytes::from(vec![b'x'; KEEPALIVE_BYTES_MAX - 10]);
        let small = Bytes::from(vec![b'y'; 11]);
        let t0 = Instant::now();
        assert!(log.offer(t0, &big));
        assert!(!log.offer(t0 + Duration::from_secs(100), &small));
        assert!(log.offer(t0 + Duration::from_secs(200), &Bytes::from(vec![b'z'; 10])));
        assert_eq!((log.forwarded(), log.dropped()), (2, 1));
    }

    #[test]
    fn a_short_prefix_of_keepalives_is_forwarded_at_once_and_a_partial_answer_is_not() {
        let (keepalive, _) = lab();
        let mut prefix = held(&[&keepalive]);
        let taken = complete_keepalives(&mut prefix);
        assert_eq!(taken, vec![keepalive.clone()]);
        assert!(prefix.is_empty());

        // a Keepalive and the start of the answer: the answer is not touched
        let mut partial = held(&[&keepalive, b"<s:Envelope xmlns:s=\"x\"><s:Header>"]);
        assert!(complete_keepalives(&mut partial).is_empty());
        assert!(partial.len() > keepalive.len(), "nothing was taken");
        let mut answer = held(&[FAULT]);
        assert!(complete_keepalives(&mut answer).is_empty());
    }

    #[test]
    fn the_end_tags_are_counted_across_chunk_boundaries() {
        assert_eq!(document_ends(&[Bytes::from_static(b"<a></s:Envelope>")]), 1);
        assert_eq!(
            document_ends(&[
                Bytes::from_static(b"<a></s:Envel"),
                Bytes::from_static(b"ope>")
            ]),
            1
        );
        assert_eq!(
            document_ends(&[
                Bytes::from_static(b"</s:Envelope></s:Envel"),
                Bytes::from_static(b"ope>")
            ]),
            2
        );
        assert_eq!(document_ends(&[Bytes::from_static(b"nothing")]), 0);
        // one byte at a time
        let all: Vec<Bytes> = b"</Envelope></Envelope>"
            .iter()
            .map(|b| Bytes::copy_from_slice(&[*b]))
            .collect();
        assert_eq!(document_ends(&all), 2);
    }
}
