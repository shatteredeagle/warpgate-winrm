//! The client direction of a session: separate channels, and what the decoder refuses to guess.

use base64::Engine as _;
use warpgate_winrm_psrp::fragment::{encode_fragment, encode_message};
use warpgate_winrm_psrp::{Body, Direction, Event, PayloadKind, Problem, Session, SessionConfig};

const CREATE_PIPELINE: u32 = 0x0002_1006;

fn pipeline_xml(command: &str) -> String {
    format!(
        r#"<Obj RefId="0"><MS><B N="NoInput">true</B><Obj N="PowerShell" RefId="1"><MS><Nil N="ExtraCmds"/><Obj N="Cmds" RefId="2"><LST><Obj RefId="3"><MS><S N="Cmd">{command}</S><B N="IsScript">true</B><Obj N="Args"><LST/></Obj></MS></Obj></LST></Obj></MS></Obj></MS></Obj>"#
    )
}

fn message(command: &str) -> Vec<u8> {
    encode_message(2, CREATE_PIPELINE, [1; 16], [2; 16], &pipeline_xml(command))
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn commands(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Message(m) => match &m.body {
                Body::CreatePipeline(r) => Some(r.command_text()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

fn problems(events: &[Event]) -> Vec<&Problem> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Problem { problem, .. } => Some(problem),
            _ => None,
        })
        .collect()
}

fn feed(s: &mut Session, channel: &str, wire: &[u8]) -> Vec<Event> {
    s.feed_base64_on(
        Direction::ClientToServer,
        PayloadKind::Plain,
        channel,
        &b64(wire),
    )
}

/// The head of a message of one command, the head of another message of equal length on the pool
/// stream and the common tail on the first command again: the decoder must not splice the
/// second head onto the tail.
#[test]
fn fragments_of_two_channels_are_not_joined() {
    let evil = message("Invoke-Evil");
    let good = message("Get-Date!!!");
    assert_eq!(evil.len(), good.len());
    // after the command, before the common tail
    let cut = evil.windows(8).position(|w| w == b"IsScript").unwrap();
    assert_eq!(evil[cut..], good[cut..]);
    let mut s = Session::new(SessionConfig::default());

    let ev = feed(
        &mut s,
        "C/stdin",
        &encode_fragment(7, 0, true, false, &evil[..cut]),
    );
    assert!(problems(&ev).is_empty());
    // same object id, another channel
    let ev = feed(
        &mut s,
        "/stdin",
        &encode_fragment(7, 0, true, false, &good[..cut]),
    );
    assert_eq!(problems(&ev), vec![&Problem::ChannelConflict]);
    assert!(commands(&ev).is_empty());
    // the tail now continues nothing: it is an orphan, not a message
    let ev = feed(
        &mut s,
        "C/stdin",
        &encode_fragment(7, 1, false, true, &evil[cut..]),
    );
    assert!(commands(&ev).is_empty());
    assert!(!problems(&ev).is_empty());
}

#[test]
fn a_message_that_continues_on_its_own_channel_is_decoded_and_channels_do_not_pile_up() {
    let m = message("Get-Date");
    let mut s = Session::new(SessionConfig::default());
    let ev = feed(
        &mut s,
        "C/stdin",
        &encode_fragment(7, 0, true, false, &m[..50]),
    );
    assert!(problems(&ev).is_empty());
    assert_eq!(s.incomplete_objects(Direction::ClientToServer), 1);
    let ev = feed(
        &mut s,
        "C/stdin",
        &encode_fragment(7, 1, false, true, &m[50..]),
    );
    assert_eq!(commands(&ev), vec!["Get-Date".to_owned()]);
    assert_eq!(s.incomplete_objects(Direction::ClientToServer), 0);
    // a whole message on another channel afterwards is fine
    let ev = feed(&mut s, "D/stdin", &encode_fragment(7, 0, true, true, &m));
    assert_eq!(commands(&ev), vec!["Get-Date".to_owned()]);
}

#[test]
fn a_poisoned_channel_says_so_and_the_next_one_starts_clean() {
    let m = message("Get-Date");
    let mut s = Session::new(SessionConfig {
        fragments: warpgate_winrm_psrp::FragmentLimits {
            max_fragment_len: 16,
            ..Default::default()
        },
        ..SessionConfig::default()
    });
    let ev = feed(&mut s, "C/stdin", &encode_fragment(7, 0, true, true, &m));
    assert!(matches!(problems(&ev)[..], [Problem::Poisoned(_)]));
    let ev = feed(&mut s, "C/stdin", &encode_fragment(8, 0, true, true, &m));
    // the second feed hits the same limit again, it is not swallowed
    assert!(matches!(problems(&ev)[..], [Problem::Poisoned(_)]));
}

#[test]
fn a_last_base64_symbol_with_bits_set_is_accepted() {
    let m = message("Get-Date");
    let wire = encode_fragment(7, 0, true, true, &m);
    let mut text = b64(&wire);
    // the last symbol before the padding carries unused bits that .NET ignores: set them
    let pad = text.chars().rev().take_while(|c| *c == '=').count();
    if pad > 0 {
        let at = text.len() - pad - 1;
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let idx = alphabet.find(&text[at..=at]).unwrap();
        let bumped = alphabet.chars().nth(idx | 1).unwrap();
        text.replace_range(at..=at, &bumped.to_string());
    }
    let mut s = Session::new(SessionConfig::default());
    let ev = s.feed_base64(Direction::ClientToServer, PayloadKind::Plain, &text);
    assert_eq!(commands(&ev), vec!["Get-Date".to_owned()]);
}

#[test]
fn the_work_allowed_for_a_request_is_bounded() {
    let m = message("Get-Date");
    let wire = encode_fragment(7, 0, true, true, &m);
    let mut s = Session::new(SessionConfig::default());
    s.set_work_budget(Some(wire.len() + 10));
    let ev = feed(&mut s, "c", &wire);
    assert_eq!(commands(&ev).len(), 1);
    let ev = feed(&mut s, "c", &wire);
    assert_eq!(problems(&ev), vec![&Problem::WorkBudget]);
    s.set_work_budget(None);
    assert_eq!(commands(&feed(&mut s, "c", &wire)).len(), 1);
}

#[test]
fn a_command_that_was_ended_takes_its_partial_message_with_it() {
    let m = message("Get-Date");
    let mut s = Session::new(SessionConfig::default());
    let ev = feed(
        &mut s,
        "c/stdin",
        &encode_fragment(7, 0, true, false, &m[..50]),
    );
    assert!(problems(&ev).is_empty());
    // another command's end leaves it alone (and the prefix is not a prefix match of ids)
    s.reset_command("d");
    s.reset_command("");
    assert_eq!(s.incomplete_objects(Direction::ClientToServer), 1);
    s.reset_command(" C ");
    assert_eq!(s.incomplete_objects(Direction::ClientToServer), 0);
    // a message of another command is then no conflict
    let ev = feed(&mut s, "d/stdin", &encode_fragment(7, 0, true, true, &m));
    assert_eq!(commands(&ev), vec!["Get-Date".to_owned()]);
    assert!(problems(&ev).is_empty());
}
