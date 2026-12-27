//! A server message that arrives again is dropped before it is decoded; nothing else is.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::load_fixture;
use warpgate_winrm_psrp::fragment::{encode_fragment, encode_message};
use warpgate_winrm_psrp::{
    Compression, Direction, Event, PayloadKind, Problem, Session, SessionConfig,
};

const OUTPUT: u32 = 0x0004_1004;

fn session() -> Session {
    Session::new(SessionConfig {
        compression: Compression::None,
        ..SessionConfig::default()
    })
}

/// One complete PIPELINE_OUTPUT message as a single fragment of object `object_id`.
fn output(object_id: u64, pid: u8, text: &str) -> Vec<u8> {
    let data = format!("<S>{text}</S>");
    let message = encode_message(1, OUTPUT, [9; 16], [pid; 16], &data);
    encode_fragment(object_id, 0, true, true, &message)
}

fn count(events: &[Event]) -> (usize, usize) {
    let messages = events
        .iter()
        .filter(|e| matches!(e, Event::Message(_)))
        .count();
    let repeated = events
        .iter()
        .filter(|e| {
            matches!(
                e,
                Event::Problem {
                    problem: Problem::Repeated,
                    ..
                }
            )
        })
        .count();
    (messages, repeated)
}

fn feed(s: &mut Session, dir: Direction, bytes: &[u8]) -> (usize, usize) {
    count(&s.feed_bytes(dir, PayloadKind::Stream, bytes))
}

#[test]
fn a_server_message_that_arrives_again_is_dropped() {
    let mut s = session();
    let bytes = output(5, 1, "row");
    assert_eq!(feed(&mut s, Direction::ServerToClient, &bytes), (1, 0));
    assert_eq!(feed(&mut s, Direction::ServerToClient, &bytes), (0, 1));
    assert_eq!(s.repeated_messages(), 1);
}

#[test]
fn a_message_reusing_an_object_id_is_decoded() {
    let mut s = session();
    assert_eq!(
        feed(&mut s, Direction::ServerToClient, &output(5, 1, "one")),
        (1, 0)
    );
    // the same object id with other text, and with another pipeline
    assert_eq!(
        feed(&mut s, Direction::ServerToClient, &output(5, 1, "two")),
        (1, 0)
    );
    assert_eq!(
        feed(&mut s, Direction::ServerToClient, &output(5, 2, "one")),
        (1, 0)
    );
}

#[test]
fn a_message_of_another_type_with_the_same_object_id_and_text_is_decoded() {
    let mut s = session();
    let data = "<S>row</S>";
    let as_type = |message_type| {
        let message = encode_message(1, message_type, [9; 16], [1; 16], data);
        encode_fragment(5, 0, true, true, &message)
    };
    assert_eq!(
        feed(&mut s, Direction::ServerToClient, &as_type(OUTPUT)),
        (1, 0)
    );
    assert_eq!(
        feed(&mut s, Direction::ServerToClient, &as_type(0x0004_1005)),
        (1, 0)
    );
}

#[test]
fn what_the_client_sends_twice_is_decoded_twice() {
    let mut s = session();
    let bytes = output(5, 1, "row");
    assert_eq!(feed(&mut s, Direction::ClientToServer, &bytes), (1, 0));
    assert_eq!(feed(&mut s, Direction::ClientToServer, &bytes), (1, 0));
    assert_eq!(s.repeated_messages(), 0);
}

#[test]
fn the_ring_outlives_a_reset_of_the_direction() {
    let mut s = session();
    let bytes = output(5, 1, "row");
    assert_eq!(feed(&mut s, Direction::ServerToClient, &bytes), (1, 0));
    s.reset(Direction::ServerToClient);
    assert_eq!(feed(&mut s, Direction::ServerToClient, &bytes), (0, 1));
}

#[test]
fn a_message_that_left_the_ring_is_decoded_again() {
    let mut s = Session::new(SessionConfig {
        compression: Compression::None,
        seen_objects: 2,
        ..SessionConfig::default()
    });
    let first = output(1, 1, "a");
    assert_eq!(feed(&mut s, Direction::ServerToClient, &first), (1, 0));
    assert_eq!(
        feed(&mut s, Direction::ServerToClient, &output(2, 1, "b")),
        (1, 0)
    );
    assert_eq!(
        feed(&mut s, Direction::ServerToClient, &output(3, 1, "c")),
        (1, 0)
    );
    assert_eq!(feed(&mut s, Direction::ServerToClient, &first), (1, 0));
}

/// A real answer (a PowerShell 5.1 receive of about 700 objects) sent twice: the second copy is
/// dropped whole, message by message.
#[test]
fn a_real_answer_sent_twice_is_dropped_the_second_time() {
    let payloads: Vec<_> = load_fixture("ps51_long_output_prefix.jsonl")
        .into_iter()
        .filter(|p| p.dir == Direction::ServerToClient && p.kind == PayloadKind::Stream)
        .collect();
    assert!(!payloads.is_empty());
    let mut s = Session::new(SessionConfig::default());
    let mut first = (0, 0);
    for p in &payloads {
        let (m, r) = count(&s.feed_base64(p.dir, p.kind, &p.b64));
        first = (first.0 + m, first.1 + r);
    }
    assert!(first.0 > 0);
    assert_eq!(first.1, 0);
    let mut second = (0, 0);
    for p in &payloads {
        let (m, r) = count(&s.feed_base64(p.dir, p.kind, &p.b64));
        second = (second.0 + m, second.1 + r);
    }
    assert_eq!(second, (0, first.0));
}
