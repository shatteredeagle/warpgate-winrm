//! A repeated `Receive` is a normal request. Its answer is audited, and what it says is audited
//! and recorded once.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Rig, count, fixture, receive_answer, receive_request, replace_once, rows};
use warpgate_protocol_winrm::audit_port::AuditFailure;

const FIRST: &str = "uuid:319511C0-6B26-410C-BCB5-05403B6D2897";

/// The answer of the capture, as the target would answer a repeat of the request: the content
/// is the same, its own `MessageID` is not.
fn replayed(answer: &[u8]) -> Vec<u8> {
    replace_once(
        answer,
        "uuid:188EF13B-A751-4C24-8F10-56439B7C4A7D",
        "uuid:A4A4A4A4-0000-4000-8000-000000000001",
    )
}

#[test]
fn a_real_answer_that_comes_twice_is_audited_and_recorded_once() {
    let answer = fixture("lab_pypsrp_psrp_receive_large_resp.xml");
    let mut rig = Rig::new();
    rig.open_pypsrp_shell();

    let info = rig.request(&receive_request(FIRST));
    let first = rig.answer(&info, 200, &answer).unwrap();
    assert!(first.exchange_meta.terminal_covered);
    assert_eq!(first.exchange_meta.replay_of, None);
    let rows_once = count(&rig.terminal(), "padding");
    assert_eq!(rows_once, 671);
    let _ = rig.events();

    // the client repeats the identical request, and gets the target's replay
    let info = rig.request(&receive_request(FIRST));
    let second = rig.answer(&info, 200, &replayed(&answer)).unwrap();
    assert_eq!(second.exchange_meta.replay_of.as_deref(), Some(FIRST));
    assert!(second.exchange_meta.terminal_covered);
    assert_eq!(
        second.exchange_meta.ring_dropped, 0,
        "the decoder was not fed"
    );
    assert!(second.effects.is_empty());
    assert!(second.after_state.is_empty());
    assert!(rig.events().is_empty());
    assert_eq!(rig.terminal(), "");
}

#[test]
fn a_replay_is_validated_like_any_answer() {
    let answer = fixture("lab_pypsrp_psrp_receive_large_resp.xml");
    let mut rig = Rig::new();
    rig.open_pypsrp_shell();
    let info = rig.request(&receive_request(FIRST));
    rig.answer(&info, 200, &answer).unwrap();
    let info = rig.request(&receive_request(FIRST));
    let cut = replayed(&answer);
    assert_eq!(
        rig.answer(&info, 200, &cut[..cut.len() - 30]).err(),
        Some(AuditFailure::Unparseable)
    );
}

#[test]
fn identical_output_of_two_different_receives_is_not_suppressed() {
    let mut rig = Rig::new();
    rig.open_pypsrp_shell();

    let first_id = "uuid:00000000-0000-4000-8000-000000000001";
    let second_id = "uuid:00000000-0000-4000-8000-000000000002";
    let info = rig.request(&receive_request(first_id));
    let answer = receive_answer(first_id, &rows(100, &["same", "text"]), None);
    let first = rig.answer(&info, 200, &answer).unwrap();
    assert!(first.exchange_meta.terminal_covered);
    assert_eq!(count(&rig.terminal(), "same"), 1);

    // another request, another answer that says the same: new objects with the same text
    let info = rig.request(&receive_request(second_id));
    let answer = receive_answer(second_id, &rows(200, &["same", "text"]), None);
    let second = rig.answer(&info, 200, &answer).unwrap();
    assert_eq!(second.exchange_meta.replay_of, None);
    assert_eq!(second.exchange_meta.ring_dropped, 0);
    let terminal = rig.terminal();
    assert_eq!(count(&terminal, "same"), 1, "{terminal:?}");
    assert_eq!(count(&terminal, "text"), 1);
}

#[test]
fn the_same_objects_for_another_request_are_fed_and_the_ring_drops_them() {
    let mut rig = Rig::new();
    rig.open_pypsrp_shell();
    let first_id = "uuid:00000000-0000-4000-8000-000000000001";
    let second_id = "uuid:00000000-0000-4000-8000-000000000002";
    let answer = receive_answer(first_id, &rows(100, &["one", "two"]), None);
    let info = rig.request(&receive_request(first_id));
    rig.answer(&info, 200, &answer).unwrap();
    let _ = rig.terminal();

    // the target's replay of an answer to a request with another MessageID: the guard does not
    // know it, the objects are the same ones
    let info = rig.request(&receive_request(second_id));
    let answer = receive_answer(second_id, &rows(100, &["one", "two"]), None);
    let audited = rig.answer(&info, 200, &answer).unwrap();
    assert_eq!(audited.exchange_meta.replay_of, None);
    assert_eq!(audited.exchange_meta.ring_dropped, 2);
    assert!(!audited.exchange_meta.terminal_covered);
    let terminal = rig.terminal();
    assert_eq!(count(&terminal, "one"), 0, "{terminal:?}");
    // one note, however many were dropped
    let events = rig.events();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.starts_with("PowerShellNote"))
            .count(),
        1,
        "{events:?}"
    );
}

#[test]
fn a_crafted_message_id_cannot_suppress_a_new_answer() {
    let mut rig = Rig::new();
    rig.open_pypsrp_shell();
    let id = "uuid:00000000-0000-4000-8000-000000000001";
    let info = rig.request(&receive_request(id));
    let answer = receive_answer(id, &rows(100, &["first"]), None);
    rig.answer(&info, 200, &answer).unwrap();
    let _ = rig.terminal();

    // the same MessageID again, and an answer that is new: other output, other objects
    let info = rig.request(&receive_request(id));
    let answer = receive_answer(id, &rows(300, &["second"]), None);
    let audited = rig.answer(&info, 200, &answer).unwrap();
    assert_eq!(audited.exchange_meta.replay_of, None);
    assert_eq!(count(&rig.terminal(), "second"), 1);

    // and an answer with the old content that names another request
    let info = rig.request(&receive_request(id));
    let other = receive_answer(
        "uuid:00000000-0000-4000-8000-0000000000ff",
        &rows(300, &["second"]),
        None,
    );
    let audited = rig.answer(&info, 200, &other).unwrap();
    assert_eq!(
        audited.exchange_meta.replay_of, None,
        "RelatesTo does not match"
    );
}

#[test]
fn each_command_has_its_own_slot() {
    let mut rig = Rig::new();
    rig.open_pypsrp_shell();
    let (first_id, second_id) = (
        "uuid:00000000-0000-4000-8000-000000000001",
        "uuid:00000000-0000-4000-8000-000000000002",
    );
    let other_command = "11111111-2222-3333-4444-555555555555";
    let request_for_other = |message_id: &str| {
        let xml = replace_once(
            &receive_request(message_id),
            common::PYPSRP_COMMAND,
            other_command,
        );
        xml
    };
    let a = receive_answer(first_id, &rows(100, &["a1"]), None);
    let b = replace_once(
        &receive_answer(second_id, &rows(200, &["b1"]), None),
        common::PYPSRP_COMMAND,
        other_command,
    );
    let info = rig.request(&receive_request(first_id));
    rig.answer(&info, 200, &a).unwrap();
    let info = rig.request(&request_for_other(second_id));
    rig.answer(&info, 200, &b).unwrap();
    let _ = rig.terminal();

    // the answer to the first command repeats after the second command's was audited
    let info = rig.request(&receive_request(first_id));
    let audited = rig.answer(&info, 200, &a).unwrap();
    assert_eq!(audited.exchange_meta.replay_of.as_deref(), Some(first_id));
    let info = rig.request(&request_for_other(second_id));
    let audited = rig.answer(&info, 200, &b).unwrap();
    assert_eq!(audited.exchange_meta.replay_of.as_deref(), Some(second_id));
    assert_eq!(rig.terminal(), "");
}

#[test]
fn an_answer_that_was_not_covered_sets_no_guard() {
    let mut rig = Rig::new();
    rig.open_pypsrp_shell();
    let id = "uuid:00000000-0000-4000-8000-000000000001";
    // corrupt the shell's decoder: a stream that is not base64
    let info = rig.request(&receive_request(
        "uuid:00000000-0000-4000-8000-0000000000aa",
    ));
    let broken = replace_once(
        &receive_answer(
            "uuid:00000000-0000-4000-8000-0000000000aa",
            &rows(1, &["x"]),
            None,
        ),
        "</rsp:Stream>",
        "!!!!</rsp:Stream>",
    );
    let audited = rig.answer(&info, 200, &broken).unwrap();
    assert!(!audited.exchange_meta.terminal_covered);

    // from here on the terminal recording of the shell is not complete, and no answer of it
    // sets a guard
    let info = rig.request(&receive_request(id));
    let answer = receive_answer(id, &rows(100, &["row"]), None);
    let first = rig.answer(&info, 200, &answer).unwrap();
    assert!(!first.exchange_meta.terminal_covered);
    let info = rig.request(&receive_request(id));
    let again = rig.answer(&info, 200, &answer).unwrap();
    assert_eq!(again.exchange_meta.replay_of, None);
}

#[test]
fn the_decoder_that_stopped_is_not_a_covered_decoder() {
    let mut rig = Rig::new();
    rig.open_pypsrp_shell();
    // an answer that carries a fragment length that cannot be right poisons the direction
    let id = "uuid:00000000-0000-4000-8000-000000000001";
    let info = rig.request(&receive_request(id));
    let garbage = base64_stream(&[0xFF; 64]);
    let answer = replace_once(
        &receive_answer(id, &rows(1, &["x"]), None),
        "</rsp:ReceiveResponse>",
        &format!(
            r#"<rsp:Stream Name="stdout" CommandId="{}">{garbage}</rsp:Stream></rsp:ReceiveResponse>"#,
            common::PYPSRP_COMMAND
        ),
    );
    let audited = rig.answer(&info, 200, &answer).unwrap();
    assert!(!audited.exchange_meta.terminal_covered);
}

fn base64_stream(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A client repeats a `Receive` of a 5,000 row output when an answer did not reach it: the
/// terminal recording holds 5,000 rows, not those and the rows of the repeated answer again.
#[test]
fn five_thousand_rows_with_a_repeated_receive_record_five_thousand_rows() {
    let mut rig = Rig::new();
    rig.open_pypsrp_shell();
    let all: Vec<String> = (0..5000).map(|n| format!("row {n:05}")).collect();
    let mut recorded = String::new();
    // the output reaches the client in answers of a few hundred rows
    for (n, part) in all.chunks(700).enumerate() {
        let message_id = format!("uuid:00000000-0000-4000-8000-{n:012}");
        let texts: Vec<&str> = part.iter().map(String::as_str).collect();
        let answer = receive_answer(&message_id, &rows((n * 700) as u64, &texts), None);
        let info = rig.request(&receive_request(&message_id));
        rig.answer(&info, 200, &answer).unwrap();
        recorded.push_str(&rig.terminal());
        if n == 3 {
            // the client did not get this answer, and asks again
            let info = rig.request(&receive_request(&message_id));
            let audited = rig.answer(&info, 200, &answer).unwrap();
            assert_eq!(
                audited.exchange_meta.replay_of.as_deref(),
                Some(message_id.as_str())
            );
            recorded.push_str(&rig.terminal());
        }
    }
    assert_eq!(
        recorded.lines().filter(|l| l.starts_with("row ")).count(),
        5000
    );
    // every row once, in order
    let mut seen: Vec<_> = recorded
        .lines()
        .filter(|l| l.starts_with("row "))
        .map(str::to_owned)
        .collect();
    let in_order = seen.clone();
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 5000);
    assert_eq!(in_order, all);
}

#[test]
fn a_repeated_receive_is_never_refused() {
    let mut rig = Rig::new();
    rig.open_pypsrp_shell();
    for _ in 0..3 {
        let info = rig.request(&receive_request(FIRST));
        assert!(info.refusal.is_none());
    }
}
