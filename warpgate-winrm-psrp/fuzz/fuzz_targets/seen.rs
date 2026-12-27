#![no_main]

use libfuzzer_sys::fuzz_target;
use warpgate_winrm_psrp::fragment::{encode_fragment, encode_message};
use warpgate_winrm_psrp::{Compression, Direction, Event, PayloadKind, Problem, Session, SessionConfig};

// Layout: [capacity, ..records]. A record is [object id, message type, pipeline, len] and `len`
// bytes of text. Each is sent as one complete fragment from the server; the first copy of a
// message is decoded, an immediate second copy is dropped, and the ring never grows past its
// capacity.
fuzz_target!(|data: &[u8]| {
    let [capacity, rest @ ..] = data else {
        return;
    };
    let capacity = usize::from(*capacity % 16);
    let mut session = Session::new(SessionConfig {
        compression: Compression::None,
        seen_objects: capacity,
        ..SessionConfig::default()
    });
    let mut rest = rest;
    while let [object, kind, pid, len, tail @ ..] = rest {
        let len = usize::from(*len).min(tail.len());
        let (text, tail) = tail.split_at(len);
        rest = tail;
        let text = String::from_utf8_lossy(text);
        let kind = 0x0004_1000 + u32::from(*kind % 16);
        let message = encode_message(1, kind, [7; 16], [*pid; 16], &text);
        let bytes = encode_fragment(u64::from(*object), 0, true, true, &message);
        let first = session.feed_bytes(Direction::ServerToClient, PayloadKind::Stream, &bytes);
        let second = session.feed_bytes(Direction::ServerToClient, PayloadKind::Stream, &bytes);
        let dropped = |events: &[Event]| {
            events.iter().any(|e| {
                matches!(
                    e,
                    Event::Problem {
                        problem: Problem::Repeated,
                        ..
                    }
                )
            })
        };
        let decoded = first.iter().any(|e| matches!(e, Event::Message(_)));
        if capacity > 0 && (decoded || dropped(&first)) {
            assert!(dropped(&second));
        }
    }
});
