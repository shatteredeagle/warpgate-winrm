//! The per-shell PSRP bounds (`psrp::MAX_OPEN_OBJECTS`, `psrp::MAX_MESSAGE_BYTES`) against the
//! real traffic captured from Windows PowerShell 5.1 and pypsrp (the fixtures of
//! `warpgate-winrm-psrp`): every real session must still decode completely under them, and the
//! numbers are measured here so that they can be justified.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use warpgate_protocol_winrm::psrp::{MAX_MESSAGE_BYTES, MAX_OPEN_OBJECTS, session_config};
use warpgate_winrm_psrp::{Compression, Direction, Event, PayloadKind, Session};

const FIXTURES: &[&str] = &[
    "ps51_https_session.jsonl",
    "ps51_http_nocompress.jsonl",
    "ps51_big_stdin_prefix.jsonl",
    "ps51_long_output_prefix.jsonl",
    "pypsrp_host_calls.jsonl",
    "warpgate_qa_ps51_a.jsonl",
    "warpgate_qa_ps51_b.jsonl",
];

struct Stats {
    messages: usize,
    largest_message: u64,
    peak_open: usize,
    problems: Vec<String>,
    truncated_messages: usize,
}

fn replay(name: &str) -> Stats {
    let path = format!(
        "{}/../warpgate-winrm-psrp/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(path).unwrap();
    let mut session = Session::new(session_config(Compression::Auto));
    let mut stats = Stats {
        messages: 0,
        largest_message: 0,
        peak_open: 0,
        problems: vec![],
        truncated_messages: 0,
    };
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let item: serde_json::Value = serde_json::from_str(line).unwrap();
        let dir = if item["dir"] == "c2s" {
            Direction::ClientToServer
        } else {
            Direction::ServerToClient
        };
        let kind = if item["kind"] == "stream" {
            PayloadKind::Stream
        } else {
            PayloadKind::Plain
        };
        for event in session.feed_base64(dir, kind, item["b64"].as_str().unwrap()) {
            match event {
                Event::Message(message) => {
                    stats.messages += 1;
                    stats.largest_message = stats.largest_message.max(message.message.payload_len);
                    if message.message.truncated || message.truncated {
                        stats.truncated_messages += 1;
                    }
                }
                Event::Problem { problem, .. } => stats.problems.push(format!("{problem:?}")),
                Event::Terminal(_) => {}
            }
        }
        for dir in [Direction::ClientToServer, Direction::ServerToClient] {
            stats.peak_open = stats.peak_open.max(session.incomplete_objects(dir));
        }
    }
    stats
}

#[test]
fn every_real_session_decodes_completely_under_the_bounds() {
    for name in FIXTURES {
        let stats = replay(name);
        eprintln!(
            "{name}: {} messages, largest {} bytes, at most {} open at once, {} problems",
            stats.messages,
            stats.largest_message,
            stats.peak_open,
            stats.problems.len()
        );
        assert!(stats.messages > 0, "{name}: nothing decoded");
        assert!(
            stats.problems.is_empty(),
            "{name}: decoding problems under the bounds: {:?}",
            stats.problems
        );
        assert_eq!(
            stats.truncated_messages, 0,
            "{name}: messages cut by the bounds"
        );
        assert!(
            stats.largest_message <= MAX_MESSAGE_BYTES as u64,
            "{name}: a real message of {} bytes exceeds the bound",
            stats.largest_message
        );
        assert!(stats.peak_open <= MAX_OPEN_OBJECTS, "{name}");
    }
}

#[test]
fn the_bounds_are_the_agreed_ones() {
    assert_eq!(MAX_OPEN_OBJECTS, 4);
    assert_eq!(MAX_MESSAGE_BYTES, 4 * 1024 * 1024);
}

/// Every bound that sits between the bytes of a message and the audited text must let a message
/// of the largest size through whole: a smaller one would cut it after the size check passed.
#[test]
fn no_inner_bound_is_below_the_message_bound() {
    let cfg = session_config(Compression::Auto);
    assert_eq!(cfg.fragments.max_message_bytes, MAX_MESSAGE_BYTES);
    assert!(cfg.max_decompressed >= MAX_MESSAGE_BYTES);
    assert!(cfg.clixml.max_string_chars >= MAX_MESSAGE_BYTES);
    assert!(cfg.clixml.max_total_text >= MAX_MESSAGE_BYTES);
    assert!(warpgate_winrm_psrp::pipeline::MAX_ARG_CHARS >= MAX_MESSAGE_BYTES);
    // the request work bound holds two payloads of the largest size
    assert!(warpgate_protocol_winrm::psrp::MAX_REQUEST_WORK_BYTES >= 2 * MAX_MESSAGE_BYTES);
    // and the session holds at least four of them
    assert!(warpgate_protocol_winrm::psrp::MAX_FRAGMENT_BYTES_PER_SESSION >= 4 * MAX_MESSAGE_BYTES);
}
