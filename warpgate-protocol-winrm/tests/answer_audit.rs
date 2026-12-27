//! The audit of an answer held as chunks, against what the audit of the same answer used to
//! emit (`tests/snapshots/answer_events.txt`), and what it is not allowed to do: touch the
//! shell table, emit twice, or leave the PowerShell decoder half fed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::fmt::Write as _;

use bytes::Bytes;
use common::{Rig, fixture};
use warpgate_protocol_winrm::audit::{ParsedRequest, ResponseAudit};
use warpgate_protocol_winrm::audit_port::{AuditFailure, Refusal, RefusalReason};
use warpgate_protocol_winrm::state::ShellEffect;
use warpgate_winrm_soap::{Limits, Operation, parse_envelope};

/// Answers that are tried against every request: a fault, the routine fault of a long poll, an
/// answer without a body and two that are not SOAP.
fn generic_answers() -> Vec<(&'static str, Vec<u8>, u16)> {
    vec![
        ("fault500", fixture("winrs_fault_resp.xml"), 500),
        ("timeout500", fixture("fault_timeout_resp.xml"), 500),
        ("empty204", Vec::new(), 204),
        ("garbage200", b"\x00\xffnot xml".to_vec(), 200),
        ("garbage502", b"<html>Bad gateway</html>".to_vec(), 502),
    ]
}

struct Case {
    name: String,
    request: Vec<u8>,
    answer: Vec<u8>,
    status: u16,
}

fn request_fixtures() -> Vec<String> {
    let dir = format!(
        "{}/../warpgate-winrm-soap/tests/fixtures",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with("_req.xml"))
        .collect();
    names.sort();
    names
}

fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for name in request_fixtures() {
        let request = fixture(&name);
        let paired = name.replace("_req.xml", "_resp.xml");
        let paired_path = format!(
            "{}/../warpgate-winrm-soap/tests/fixtures/{paired}",
            env!("CARGO_MANIFEST_DIR")
        );
        if std::path::Path::new(&paired_path).exists() {
            let status = if name.contains("http500") { 500 } else { 200 };
            cases.push(Case {
                name: format!("{name} / {paired} {status}"),
                request: request.clone(),
                answer: fixture(&paired),
                status,
            });
        }
        for (label, answer, status) in generic_answers() {
            cases.push(Case {
                name: format!("{name} / {label}"),
                request: request.clone(),
                answer,
                status,
            });
        }
    }
    cases
}

/// A rig whose user owns the shells that the fixtures name, with the kind of each from the
/// request that names it: what the shell table knows when a request comes in.
fn rig_for(request: &[u8]) -> Rig {
    let rig = Rig::new();
    let creating = parse_envelope(request, &Limits::default())
        .is_ok_and(|envelope| matches!(envelope.classify(), Operation::ShellCreate(_)));
    if creating {
        return rig;
    }
    for name in request_fixtures() {
        let xml = fixture(&name);
        if let Ok(envelope) = parse_envelope(&xml, &Limits::default())
            && let Some(shell_id) = envelope.header.shell_id()
        {
            rig.shells.register_in(
                rig.who.user,
                rig.who.target,
                shell_id,
                None,
                envelope.header.resource_uri.as_deref(),
            );
        }
    }
    rig
}

/// What the audit of one answer produced: its events, the terminal text and the shells the
/// session was left with.
fn describe(rig: &mut Rig, events: Vec<String>) -> String {
    let mut out = String::new();
    for event in events {
        writeln!(out, "{event}").unwrap();
    }
    let terminal = rig.terminal();
    if !terminal.is_empty() {
        writeln!(out, "terminal {terminal:?}").unwrap();
    }
    let mut attached = rig.shells.take_attached(common::SESSION);
    attached.sort_by(|a, b| a.shell_id.cmp(&b.shell_id));
    if !attached.is_empty() {
        writeln!(out, "attached {attached:?}").unwrap();
    }
    if out.is_empty() {
        out.push_str("-\n");
    }
    out
}

/// The audit of the answer held as chunks of `size` bytes. `Err` when it is refused.
fn held(case: &Case, size: usize) -> Result<String, AuditFailure> {
    let mut rig = rig_for(&case.request);
    let info = rig.request(&case.request);
    let _ = rig.events();
    let chunks: Vec<Bytes> = if case.answer.is_empty() {
        Vec::new()
    } else {
        case.answer
            .chunks(size)
            .map(Bytes::copy_from_slice)
            .collect()
    };
    rig.answer_in(&info, case.status, &chunks)?;
    let events = rig.events();
    Ok(describe(&mut rig, events))
}

const SNAPSHOTS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/snapshots/answer_events.txt"
);

/// Where the audit differs from the one that wrote the snapshots, and how.
enum Difference {
    /// The routine end of a long poll: no event, counted in the exchange metadata
    LongPollTimeout,
    /// An answer to a request for a shell that was not read: refused instead of being
    /// forwarded without a word
    Unparseable,
}

fn difference(case: &Case) -> Option<Difference> {
    let receive = parse_envelope(&case.request, &Limits::default())
        .is_ok_and(|envelope| matches!(envelope.classify(), Operation::Receive(_)));
    let timeout = String::from_utf8_lossy(&case.answer).contains("2150858793");
    if receive && timeout {
        return Some(Difference::LongPollTimeout);
    }
    let unparseable = !case.answer.is_empty()
        && case.status < 400
        && parse_envelope(&case.answer, &Limits::default()).is_err();
    unparseable.then_some(Difference::Unparseable)
}

#[test]
fn the_answers_are_audited_as_the_snapshots_say() {
    let expected = std::fs::read_to_string(SNAPSHOTS).expect("tests/snapshots/answer_events.txt");
    let mut seen = Vec::new();
    for case in cases() {
        let body = match difference(&case) {
            Some(Difference::LongPollTimeout) => {
                let mut rig = rig_for(&case.request);
                let info = rig.request(&case.request);
                let _ = rig.events();
                let audited = rig.answer(&info, case.status, &case.answer).unwrap();
                assert_eq!(
                    audited.exchange_meta.operation_timeout_faults, 1,
                    "{}",
                    case.name
                );
                assert!(rig.events().is_empty(), "{}", case.name);
                continue;
            }
            Some(Difference::Unparseable) => {
                assert_eq!(
                    held(&case, usize::MAX),
                    Err(AuditFailure::Unparseable),
                    "{}",
                    case.name
                );
                continue;
            }
            None => held(&case, usize::MAX).unwrap_or_else(|e| panic!("{}: {e}", case.name)),
        };
        // the same answer in pieces
        for size in [1, 7, 64, 1000] {
            assert_eq!(
                held(&case, size).unwrap(),
                body,
                "{}: chunks of {size}",
                case.name
            );
        }
        seen.push((case.name.clone(), body));
    }
    // every case that is not an expected difference has a snapshot, and it is the same
    let snapshot = snapshot_entries(&expected);
    for (name, body) in &seen {
        assert_eq!(
            snapshot.iter().find(|(n, _)| n == name).map(|(_, b)| b),
            Some(body),
            "{name}"
        );
    }
}

fn snapshot_entries(text: &str) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("### ") {
            entries.push((name.to_owned(), String::new()));
        } else if let Some((_, body)) = entries.last_mut() {
            if !line.is_empty() {
                body.push_str(line);
                body.push('\n');
            }
        }
    }
    entries
}

#[test]
fn the_id_the_target_assigned_to_a_command_is_stored_with_its_answer() {
    let request = fixture("winrs_command_req.xml");
    let mut rig = rig_for(&request);
    let info = rig.request(&request);
    let events = rig.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].starts_with("CommandStarted"));
    let audited = rig
        .answer(&info, 200, &fixture("winrs_command_resp.xml"))
        .unwrap();
    let [ShellEffect::CommandStarted { command_id, .. }] = audited.effects.as_slice() else {
        panic!("{:?}", audited.effects);
    };
    let events = rig.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].starts_with("CommandAccepted"));
    assert!(events[0].contains(command_id.as_str()), "{events:?}");
}

// ----------------------------------------------------------------------------------------------
// what the audit may not do

#[test]
fn a_create_answer_changes_nothing_until_its_effects_are_stored() {
    let mut rig = Rig::new();
    let info = rig.request(&fixture("lab_pypsrp_psrp_create_req.xml"));
    let chunks = [Bytes::from(fixture("lab_pypsrp_psrp_create_resp.xml"))];
    let audit = ResponseAudit::begin(&info, 200).scan(&chunks);
    let audited = rig.observer.audit_answer(audit, &chunks).unwrap();

    // the shell is not the user's yet, and no `ShellOpened` event exists
    assert_eq!(
        rig.access(Some(common::PYPSRP_SHELL)).ownership,
        warpgate_protocol_winrm::state::Ownership::Unknown
    );
    assert!(rig.events().iter().all(|e| !e.starts_with("ShellOpened")));
    assert_eq!(
        audited.effects,
        vec![ShellEffect::Register {
            shell_id: common::PYPSRP_SHELL.into(),
            resource_uri: Some(common::RESOURCE.into()),
            client_session_id: info.client_session_id.clone(),
            session: Some(common::SESSION),
        }]
    );
    // the event waits for the effects to be stored
    assert_eq!(audited.after_state.len(), 1);
    assert!(matches!(
        audited.after_state[0],
        warpgate_core::logging::WinRmAuditEvent::ShellOpened {
            shell_id: Some(_),
            ..
        }
    ));
    assert!(
        audited
            .shell_kind
            .as_ref()
            .is_some_and(|k| k.is_powershell())
    );
}

#[test]
fn a_refused_create_answer_leaves_no_shell_and_no_opened_event() {
    let mut rig = Rig::new();
    let info = rig.request(&fixture("lab_pypsrp_psrp_create_req.xml"));
    rig.observer.answer_refused(
        &info,
        &Refusal {
            why: RefusalReason::State,
            held_bytes: 1985,
            status: Some(200),
            before_headers: false,
            keepalives_forwarded: 0,
        },
    );
    let events = rig.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].starts_with("ResponseRefused"), "{events:?}");
    assert!(events[0].contains("reason: \"state\""));
    assert!(events[0].contains("shell_kind: \"psrp\""));
    assert!(events[0].contains("held_bytes: 1985"));
    assert_eq!(
        rig.access(Some(common::PYPSRP_SHELL)).ownership,
        warpgate_protocol_winrm::state::Ownership::Unknown
    );
}

#[test]
fn a_refused_answer_to_a_command_repeats_nothing_of_the_command() {
    let mut rig = Rig::new();
    rig.open_pypsrp_shell();
    let info = rig.request(&fixture("lab_pypsrp_psrp_command_req.xml"));
    let _ = rig.events();
    rig.observer.answer_refused(
        &info,
        &Refusal {
            why: RefusalReason::Upstream,
            held_bytes: 0,
            status: None,
            before_headers: true,
            keepalives_forwarded: 0,
        },
    );
    let events = rig.events();
    // the command was audited when its request was read
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].starts_with("ResponseRefused"));
}

#[test]
fn what_an_answer_changes_about_shells_is_returned_not_stored() {
    let mut rig = Rig::new();
    rig.open_pypsrp_shell();

    // a command whose id the client chose is stored with its request: the answer adds nothing
    let info = rig.request(&fixture("lab_pypsrp_psrp_command_req.xml"));
    let chunks = [Bytes::from(fixture("lab_pypsrp_psrp_command_resp.xml"))];
    let audit = ResponseAudit::begin(&info, 200).scan(&chunks);
    let audited = rig.observer.audit_answer(audit, &chunks).unwrap();
    let command = "CC247643-4C3C-4B7A-B5B6-639379DE359D";
    assert_eq!(audited.effects, Vec::new());

    // a delete's answer
    let info = rig.request(&fixture("lab_pypsrp_psrp_delete_req.xml"));
    let chunks = [Bytes::from(fixture("lab_pypsrp_psrp_delete_resp.xml"))];
    let audit = ResponseAudit::begin(&info, 200).scan(&chunks);
    let audited = rig.observer.audit_answer(audit, &chunks).unwrap();
    assert_eq!(
        audited.effects,
        vec![ShellEffect::Delete {
            shell_id: common::PYPSRP_SHELL.into()
        }]
    );
    assert_eq!(
        rig.access(Some(common::PYPSRP_SHELL)).ownership,
        warpgate_protocol_winrm::state::Ownership::Owner,
        "the shell is forgotten when the effect is stored, not before"
    );
    // the command of the opening exchanges is the only one that is stored
    let attached = rig.shells.take_attached(common::SESSION);
    assert_eq!(attached.len(), 1);
    assert_eq!(attached[0].commands, vec![command.to_owned()]);
}

// ----------------------------------------------------------------------------------------------
// failures

#[test]
fn an_answer_that_fails_late_leaves_the_decoder_as_it_was() {
    let answer = fixture("lab_pypsrp_psrp_receive_large_resp.xml");
    let request = common::receive_request("uuid:319511C0-6B26-410C-BCB5-05403B6D2897");

    let mut fresh = Rig::new();
    fresh.open_pypsrp_shell();
    let info = fresh.request(&request);
    let expected = fresh.answer(&info, 200, &answer).unwrap();
    let expected_events = fresh.events();
    let expected_terminal = fresh.terminal();

    let mut rig = Rig::new();
    rig.open_pypsrp_shell();
    let info = rig.request(&request);
    // the tail of the document is missing: every stream is fine, the end is not
    let cut = &answer[..answer.len() - 40];
    assert_eq!(
        rig.answer(&info, 200, cut).err(),
        Some(AuditFailure::Unparseable)
    );
    assert!(rig.events().is_empty());
    assert!(rig.terminal().is_empty());
    // and the answer that follows is audited as if the first had never come
    let info = rig.request(&request);
    let audited = rig.answer(&info, 200, &answer).unwrap();
    assert_eq!(rig.events(), expected_events);
    assert_eq!(rig.terminal(), expected_terminal);
    assert_eq!(
        audited.exchange_meta.terminal_covered,
        expected.exchange_meta.terminal_covered
    );
    assert!(audited.exchange_meta.terminal_covered);
    assert_eq!(audited.exchange_meta.ring_dropped, 0);
}

#[test]
fn a_refusal_resets_nothing() {
    let answer = fixture("lab_pypsrp_psrp_receive_large_resp.xml");
    let request = common::receive_request("uuid:319511C0-6B26-410C-BCB5-05403B6D2897");
    let mut rig = Rig::new();
    rig.open_pypsrp_shell();
    let info = rig.request(&request);
    for why in [
        RefusalReason::OverCap,
        RefusalReason::Upstream,
        RefusalReason::State,
        RefusalReason::Recording,
        RefusalReason::PermitTimeout,
    ] {
        rig.observer.answer_refused(
            &info,
            &Refusal {
                why,
                held_bytes: answer.len(),
                status: Some(200),
                before_headers: false,
                keepalives_forwarded: 0,
            },
        );
    }
    let events = rig.events();
    assert_eq!(events.len(), 5);
    assert!(events.iter().all(|e| e.starts_with("ResponseRefused")));
    // no note about lost output: the decoder never saw the answer
    let info = rig.request(&request);
    let audited = rig.answer(&info, 200, &answer).unwrap();
    assert!(audited.exchange_meta.terminal_covered);
    assert!(
        rig.events()
            .iter()
            .all(|e| !e.starts_with("PowerShellNote"))
    );
}

/// The first pass reads the same bytes as the second, so a failure in the second is not
/// expected; if it comes, the direction starts over and the answer is not called covered later.
#[test]
fn a_failure_while_feeding_resets_the_direction() {
    let answer = fixture("lab_pypsrp_psrp_receive_large_resp.xml");
    let request = common::receive_request("uuid:319511C0-6B26-410C-BCB5-05403B6D2897");
    let mut rig = Rig::new();
    rig.open_pypsrp_shell();
    let info = rig.request(&request);
    let good = [Bytes::from(answer.clone())];
    let bad = [Bytes::from(answer[..answer.len() - 40].to_vec())];
    let audit = ResponseAudit::begin(&info, 200).scan(&good);
    assert_eq!(
        rig.observer.audit_answer(audit, &bad).err(),
        Some(AuditFailure::Unparseable)
    );
    // what came before the failure was decoded; the direction was reset
    let info = rig.request(&common::receive_request(
        "uuid:11111111-1111-1111-1111-111111111111",
    ));
    let rows = common::rows(5000, &["after"]);
    let next = common::receive_answer("uuid:11111111-1111-1111-1111-111111111111", &rows, None);
    let audited = rig.answer(&info, 200, &next).unwrap();
    assert!(!audited.exchange_meta.terminal_covered);
}

#[test]
fn a_poisoned_or_unreadable_answer_is_refused_on_a_success_status_only() {
    let mut rig = rig_for(&fixture("winrs_receive_req.xml"));
    let info = rig.request(&fixture("winrs_receive_req.xml"));
    let _ = rig.events();
    assert_eq!(
        rig.answer(&info, 200, b"<html>no</html>").err(),
        Some(AuditFailure::Unparseable)
    );
    // an error page of the target is forwarded and audited as a rejection
    let audited = rig.answer(&info, 502, b"<html>no</html>").unwrap();
    assert!(audited.effects.is_empty());
    let events = rig.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].starts_with("RequestRejected"));
    assert!(events[0].contains("fault: None"));
}

#[test]
fn a_request_parses_once() {
    // `ParsedRequest` is what the audit takes: nothing of a request is read twice
    let xml = fixture("lab_pypsrp_psrp_command_req.xml");
    let parsed = ParsedRequest::parse(Bytes::from(xml));
    assert_eq!(parsed.shell_id(), Some(common::PYPSRP_SHELL));
}

/// The `Receive` that is pending when a shell is closed is cancelled by the target. That is
/// the normal end of a session, not a rejection; any other fault to a `Receive` still is one.
#[test]
fn the_receive_cancelled_by_a_closing_shell_is_not_a_rejection() {
    let request = request_fixtures()
        .into_iter()
        .map(|name| fixture(&name))
        .find(|xml| {
            parse_envelope(xml, &Limits::default())
                .is_ok_and(|envelope| matches!(envelope.classify(), Operation::Receive(_)))
        })
        .expect("a Receive fixture");
    let timeout =
        String::from_utf8(fixture("lab_target_fault_operation_timeout_resp.xml")).unwrap();
    assert!(timeout.contains("2150858793"));
    for (code, rejected) in [("995", false), ("2150858794", true)] {
        let answer = timeout.replace("2150858793", code);
        let mut rig = rig_for(&request);
        let info = rig.request(&request);
        let _ = rig.events();
        rig.answer(&info, 500, answer.as_bytes()).unwrap();
        let events = rig.events();
        assert_eq!(
            events
                .iter()
                .any(|event| event.starts_with("RequestRejected")),
            rejected,
            "{code}: {events:?}"
        );
    }
}
