//! The audit observer on real PowerShell remoting exchanges, replayed from recordings that
//! Warpgate itself wrote: native Windows PowerShell 5.1 over HTTPS (xpress negotiated, Send and
//! Receive compressed) and pypsrp (no compression, plus a WinRS cmd shell on the side).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use uuid::Uuid;
use warpgate_common::{TargetId, UserId};
use warpgate_core::logging::WinRmAuditEvent;
use warpgate_protocol_winrm::audit::{
    ExchangeObserver, HttpMeta, ParsedRequest, RequestInfo, ResponseAudit, SessionAuditContext,
};
use warpgate_protocol_winrm::psrp::TerminalChunk;
use warpgate_protocol_winrm::shells::ShellRegistry;
use warpgate_protocol_winrm::state::{LocalState, ShellAccess, StatePort};

/// Audits a request as the request path does: the shell table says what it knows of the shell
/// the request names, and takes the effects of the request.
fn observe(
    observer: &mut ExchangeObserver,
    shells: &Arc<ShellRegistry>,
    xml: &[u8],
) -> RequestInfo {
    let parsed = ParsedRequest::parse(Bytes::copy_from_slice(xml));
    let who = observer.owner();
    let access = parsed
        .shell_id()
        .map_or(ShellAccess::UNKNOWN, |id| shells.access(who, id));
    let (info, effects) = observer.on_request(parsed, &HttpMeta::default(), &access);
    LocalState::new(shells.clone()).enqueue(who, effects);
    info
}

struct Replay {
    events: Vec<WinRmAuditEvent>,
    terminal: Vec<TerminalChunk>,
}

fn replay_lines(lines: impl Iterator<Item = String>) -> Replay {
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let mut observer = ExchangeObserver::with_sink(
        SessionAuditContext {
            session_id: Uuid::new_v4(),
            user_id: UserId(Uuid::new_v4()),
            username: "qa".into(),
            target_id: TargetId(Uuid::new_v4()),
            target_name: "dc".into(),
            client_ip: None,
        },
        Box::new(move |e| sink.lock().unwrap().push(e)),
    );
    let shells = Arc::new(ShellRegistry::new());
    let mut terminal = Vec::new();
    for line in lines {
        let item: serde_json::Value = serde_json::from_str(&line).unwrap();
        let request = item["request_xml"].as_str().unwrap();
        let response = item["response_xml"].as_str().unwrap();
        let status = u16::try_from(item["http_status"].as_u64().unwrap()).unwrap();
        let info = observe(&mut observer, &shells, request.as_bytes());
        assert!(info.refusal.is_none(), "refused: {:?}", info.refusal);
        let chunks = [Bytes::copy_from_slice(response.as_bytes())];
        let scanned = ResponseAudit::begin(&info, status).scan(&chunks);
        if let Ok(audited) = observer.audit_answer(scanned, &chunks) {
            // what the relay stores before it releases the answer
            let who = observer.owner();
            LocalState::new(shells.clone()).enqueue(who, audited.effects);
        }
        terminal.extend(observer.take_terminal());
    }
    let events = std::mem::take(&mut *events.lock().unwrap());
    Replay { events, terminal }
}

fn replay(name: &str) -> Replay {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).unwrap();
    replay_lines(text.lines().map(str::to_owned))
}

fn text_of(chunks: &[TerminalChunk]) -> String {
    chunks
        .iter()
        .filter_map(|c| match c {
            TerminalChunk::Text { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

fn commands(events: &[WinRmAuditEvent]) -> Vec<(String, bool, usize, String)> {
    events
        .iter()
        .filter_map(|e| match e {
            WinRmAuditEvent::CommandStarted {
                kind: "powershell",
                command,
                command_truncated,
                command_length: Some(command_length),
                command_sha256: Some(command_sha256),
                continuation: false,
                ..
            } => Some((
                command.clone(),
                *command_truncated,
                *command_length,
                command_sha256.clone(),
            )),
            _ => None,
        })
        .collect()
}

fn states(events: &[WinRmAuditEvent]) -> Vec<&'static str> {
    events
        .iter()
        .filter_map(|e| match e {
            WinRmAuditEvent::PowerShellPipelineState { state, .. } => Some(*state),
            _ => None,
        })
        .collect()
}

fn notes(events: &[WinRmAuditEvent]) -> Vec<&'static str> {
    events
        .iter()
        .filter_map(|e| match e {
            WinRmAuditEvent::PowerShellNote { note, .. } => Some(*note),
            _ => None,
        })
        .collect()
}

#[test]
fn windows_powershell_over_https_is_decoded_through_xpress() {
    let r = replay("ps51_https_recording.ndjson");
    assert!(notes(&r.events).is_empty(), "{:?}", notes(&r.events));
    let cmds = commands(&r.events);
    assert_eq!(cmds.len(), 4, "{cmds:?}");
    for (command, truncated, length, sha) in &cmds {
        assert!(!command.is_empty());
        assert!(!truncated);
        assert_eq!(*length, command.chars().count());
        assert_eq!(sha.len(), 64);
    }
    // the generic command event carries the decoded text, not the placeholder
    let started: Vec<_> = r
        .events
        .iter()
        .filter_map(|e| match e {
            WinRmAuditEvent::CommandStarted { kind, command, .. } => Some((*kind, command.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(started.len(), 4);
    assert!(started.iter().all(|(kind, _)| *kind == "powershell"));
    assert!(started.iter().all(|(_, c)| !c.contains("not decoded")));
    // each pipeline ran and finished
    let st = states(&r.events);
    assert!(
        st.contains(&"Running") || st.contains(&"Completed"),
        "{st:?}"
    );
    assert!(
        st.iter().filter(|s| **s == "Completed").count() >= 4,
        "{st:?}"
    );
    // the terminal recording starts with the shell and ends with it
    assert!(matches!(
        r.terminal.first(),
        Some(TerminalChunk::Start { .. })
    ));
    assert!(matches!(r.terminal.last(), Some(TerminalChunk::End { .. })));
    let text = text_of(&r.terminal);
    assert!(text.contains("PS> "), "{text}");
}

#[test]
fn pypsrp_without_compression_is_decoded_and_the_cmd_shell_is_left_alone() {
    let r = replay("pypsrp_recording.ndjson");
    assert!(notes(&r.events).is_empty(), "{:?}", notes(&r.events));
    let cmds = commands(&r.events);
    assert_eq!(cmds.len(), 1, "{cmds:?}");
    let kinds: Vec<_> = r
        .events
        .iter()
        .filter_map(|e| match e {
            WinRmAuditEvent::CommandStarted { kind, .. } => Some(*kind),
            _ => None,
        })
        .collect();
    assert_eq!(kinds, vec!["cmd", "powershell"]);
    // only the PowerShell shell has a terminal recording
    let starts = r
        .terminal
        .iter()
        .filter(|c| matches!(c, TerminalChunk::Start { .. }))
        .count();
    assert_eq!(starts, 1);
}

/// A real Windows PowerShell 5.1 `Enter-PSSession` through Warpgate (Basic over TLS, captured from a real client). The session asks the server for the commands of its prompt with a
/// GET_COMMAND_METADATA message in the Arguments of a `Command`; refusing that request made the
/// whole session fail. `replay` fails on any refusal.
#[test]
fn enter_pssession_is_audited_and_not_refused() {
    let r = replay("ps51_enter_pssession.ndjson");
    assert!(notes(&r.events).is_empty(), "{:?}", notes(&r.events));
    let cmds: Vec<String> = commands(&r.events).into_iter().map(|c| c.0).collect();
    let metadata: Vec<_> = cmds
        .iter()
        .filter(|c| c.starts_with("Get-Command -Name Out-Default,Exit-PSSession"))
        .collect();
    assert_eq!(metadata.len(), 1, "{cmds:?}");
    // the typed lines of the session are audited too, each with its text
    assert!(cmds.iter().any(|c| c.contains("in-enter:")), "{cmds:?}");
    assert!(cmds.iter().all(|c| !c.is_empty()), "{cmds:?}");
    // the metadata request is not a line typed at the prompt
    let text = text_of(&r.terminal);
    assert!(!text.contains("Get-Command"), "{text}");
}

/// `Import-PSSession` (implicit remoting) asks for command metadata the same way.
#[test]
fn import_pssession_is_audited_and_not_refused() {
    let r = replay("ps51_import_pssession.ndjson");
    let cmds: Vec<String> = commands(&r.events).into_iter().map(|c| c.0).collect();
    assert!(
        cmds.iter().any(|c| c.starts_with("Get-Command -Name ")),
        "{cmds:?}"
    );
}

#[test]
fn garbage_psrp_data_is_refused_and_never_fails() {
    // a real recording whose payloads are replaced by garbage base64 of the right alphabet
    let text = std::fs::read_to_string(format!(
        "{}/tests/fixtures/pypsrp_recording.ndjson",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let mut observer = ExchangeObserver::with_sink(
        SessionAuditContext {
            session_id: Uuid::new_v4(),
            user_id: UserId(Uuid::new_v4()),
            username: "qa".into(),
            target_id: TargetId(Uuid::new_v4()),
            target_name: "dc".into(),
            client_ip: None,
        },
        Box::new(move |e| sink.lock().unwrap().push(e)),
    );
    let shells = Arc::new(ShellRegistry::new());
    let mut refused = 0;
    for line in text.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let request = mangle(v["request_xml"].as_str().unwrap());
        let info = observe(&mut observer, &shells, request.as_bytes());
        // a request with PowerShell data that is garbage does not reach the target
        if info.refusal.is_some() {
            refused += 1;
            continue;
        }
        let response = mangle(v["response_xml"].as_str().unwrap());
        let chunks = [Bytes::copy_from_slice(response.as_bytes())];
        let scanned = ResponseAudit::begin(&info, 200).scan(&chunks);
        let _ = observer.audit_answer(scanned, &chunks);
    }
    assert!(refused > 0, "nothing was refused");
    let events = events.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, WinRmAuditEvent::RequestBlocked { .. }))
    );
    // no command is audited from garbage, with or without text
    assert!(commands(&events).is_empty());
    assert!(!events.iter().any(|e| matches!(
        e,
        WinRmAuditEvent::CommandStarted {
            kind: "psrp" | "powershell",
            ..
        }
    )));
}

/// Overwrites the text inside rsp:Stream / creationXml / Arguments with base64 junk.
fn mangle(xml: &str) -> String {
    let mut out = String::new();
    let mut rest = xml;
    while let Some(i) = rest.find('>') {
        let (head, tail) = rest.split_at(i + 1);
        out.push_str(head);
        let is_payload = ["Stream", "creationXml", "Arguments"]
            .iter()
            .any(|n| head.contains(&format!(":{n}")) || head.starts_with(&format!("<{n}")));
        let end = tail.find('<').unwrap_or(tail.len());
        let (text, after) = tail.split_at(end);
        if is_payload && !head.ends_with("/>") && text.len() > 8 {
            out.push_str(&"QUJD".repeat(text.len() / 4));
        } else {
            out.push_str(text);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}
