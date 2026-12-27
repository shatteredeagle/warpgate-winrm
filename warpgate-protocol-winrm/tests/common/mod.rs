//! A session's audit observer driven the way the request path and the relay drive it: a request
//! is parsed once and audited with what the shell table knows, an answer held as chunks is
//! scanned and then audited under the lock, and what the audit returns is stored.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use bytes::Bytes;
use uuid::Uuid;
use warpgate_common::{TargetId, UserId};
use warpgate_core::logging::{WinRmAuditEvent, WinRmAuditSubject};
use warpgate_protocol_winrm::audit::{
    ExchangeObserver, HttpMeta, ParsedRequest, RequestInfo, ResponseAudit, SessionAuditContext,
};
use warpgate_protocol_winrm::audit_port::{AuditFailure, Audited};
use warpgate_protocol_winrm::psrp::TerminalChunk;
use warpgate_protocol_winrm::shells::ShellRegistry;
use warpgate_protocol_winrm::state::{LocalState, ShellAccess, ShellOwner, StatePort};
use warpgate_winrm_psrp::fragment::{encode_fragment, encode_message};

pub const USER: Uuid = Uuid::from_u128(1);
pub const TARGET: Uuid = Uuid::from_u128(2);
pub const SESSION: Uuid = Uuid::from_u128(3);

pub fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../warpgate-winrm-soap/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap_or_else(|e| panic!("{name}: {e}"))
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

pub struct Rig {
    pub observer: ExchangeObserver,
    pub shells: Arc<ShellRegistry>,
    pub who: ShellOwner,
    events: Arc<Mutex<Vec<WinRmAuditEvent>>>,
}

impl Rig {
    pub fn new() -> Self {
        let shells = Arc::new(ShellRegistry::new());
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let observer = ExchangeObserver::with_sink(
            SessionAuditContext {
                session_id: SESSION,
                user_id: UserId(USER),
                username: "alice".into(),
                target_id: TargetId(TARGET),
                target_name: "win1".into(),
                client_ip: None,
            },
            Box::new(move |event| sink.lock().unwrap().push(event)),
        );
        Self {
            observer,
            shells,
            who: ShellOwner {
                user: UserId(USER),
                target: TargetId(TARGET),
            },
            events,
        }
    }

    pub fn subject() -> WinRmAuditSubject {
        WinRmAuditSubject {
            session_id: SESSION,
            user_id: UserId(USER),
            username: "alice".into(),
            target_id: TargetId(TARGET),
            target_name: "win1".into(),
        }
    }

    /// What the shell table says about `shell_id`, as `prepare` would.
    pub fn access(&self, shell_id: Option<&str>) -> ShellAccess {
        shell_id.map_or(ShellAccess::UNKNOWN, |id| self.shells.access(self.who, id))
    }

    /// Audits a request as the request path does.
    pub fn request(&mut self, xml: &[u8]) -> RequestInfo {
        let parsed = ParsedRequest::parse(Bytes::copy_from_slice(xml));
        let access = self.access(parsed.shell_id());
        self.request_with(parsed, &access)
    }

    pub fn request_with(&mut self, parsed: ParsedRequest, access: &ShellAccess) -> RequestInfo {
        let (info, effects) = self
            .observer
            .on_request(parsed, &HttpMeta::default(), access);
        StatePort::enqueue(&LocalState::new(self.shells.clone()), self.who, effects);
        info
    }

    /// Audits an answer as the relay does, whole, and stores what it returns.
    pub fn answer(
        &mut self,
        info: &RequestInfo,
        status: u16,
        xml: &[u8],
    ) -> Result<Audited, AuditFailure> {
        self.answer_in(info, status, &[Bytes::copy_from_slice(xml)])
    }

    pub fn answer_in(
        &mut self,
        info: &RequestInfo,
        status: u16,
        chunks: &[Bytes],
    ) -> Result<Audited, AuditFailure> {
        let audit = ResponseAudit::begin(info, status).scan(chunks);
        let audited = self.observer.audit_answer(audit, chunks)?;
        for effect in &audited.effects {
            self.shells.apply(self.who, effect);
        }
        self.events
            .lock()
            .unwrap()
            .extend(audited.after_state.iter().cloned());
        Ok(audited)
    }

    /// The events since the last call, without the subject they all carry.
    pub fn events(&self) -> Vec<String> {
        let subject = format!("subject: {:?}, ", Self::subject());
        std::mem::take(&mut *self.events.lock().unwrap())
            .iter()
            .map(|event| format!("{event:?}").replace(&subject, ""))
            .collect()
    }

    pub fn terminal(&mut self) -> String {
        self.observer
            .take_terminal()
            .into_iter()
            .filter_map(|chunk| match chunk {
                TerminalChunk::Text { text, .. } => Some(text),
                _ => None,
            })
            .collect()
    }

    /// Runs the exchanges of the pypsrp capture that open its shell and start its pipeline.
    pub fn open_pypsrp_shell(&mut self) {
        let info = self.request(&fixture("lab_pypsrp_psrp_create_req.xml"));
        assert!(info.refusal.is_none());
        self.answer(&info, 200, &fixture("lab_pypsrp_psrp_create_resp.xml"))
            .unwrap();
        let info = self.request(&fixture("lab_pypsrp_psrp_command_req.xml"));
        assert!(info.refusal.is_none());
        self.answer(&info, 200, &fixture("lab_pypsrp_psrp_command_resp.xml"))
            .unwrap();
        let _ = self.events();
        let _ = self.terminal();
    }
}

pub const PYPSRP_SHELL: &str = "53B03B4E-009F-4455-B73D-66AD6096245B";
pub const PYPSRP_COMMAND: &str = "FA970CB8-1561-4A4F-BA8F-FA0965819AB5";
pub const RESOURCE: &str = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell";

pub fn replace_once(xml: &[u8], from: &str, to: &str) -> Vec<u8> {
    let xml = text(xml);
    assert!(xml.contains(from), "{from}");
    xml.replacen(from, to, 1).into_bytes()
}

/// The `Receive` request of the pypsrp capture, with another `MessageID`.
pub fn receive_request(message_id: &str) -> Vec<u8> {
    replace_once(
        &fixture("lab_pypsrp_psrp_receive_large_req.xml"),
        "uuid:319511C0-6B26-410C-BCB5-05403B6D2897",
        message_id,
    )
}

/// An answer to a `Receive` of the pypsrp shell: one PIPELINE_OUTPUT message of `rows[i].1` as
/// the object `rows[i].0`, in a stream each. `relates_to` is the request's `MessageID`.
pub fn receive_answer(relates_to: &str, rows: &[(u64, String)], state: Option<&str>) -> Vec<u8> {
    let mut xml = format!(
        concat!(
            r#"<s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" "#,
            r#"xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" "#,
            r#"xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" "#,
            r#"xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">"#,
            "<s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action>",
            "<a:MessageID>uuid:{message_id}</a:MessageID>",
            "<a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>",
            "<a:RelatesTo>{relates_to}</a:RelatesTo></s:Header><s:Body><rsp:ReceiveResponse>"
        ),
        message_id = Uuid::new_v4().to_string().to_uppercase(),
        relates_to = relates_to,
    );
    for (object_id, row) in rows {
        let message = encode_message(1, 0x0004_1004, [9; 16], [7; 16], &format!("<S>{row}</S>"));
        let fragment = encode_fragment(*object_id, 0, true, true, &message);
        xml.push_str(&format!(
            r#"<rsp:Stream Name="stdout" CommandId="{PYPSRP_COMMAND}">{}</rsp:Stream>"#,
            base64::engine::general_purpose::STANDARD.encode(fragment)
        ));
    }
    if let Some(state) = state {
        xml.push_str(&format!(
            r#"<rsp:CommandState CommandId="{PYPSRP_COMMAND}" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/{state}">"#
        ));
        if state == "Done" {
            xml.push_str("<rsp:ExitCode>0</rsp:ExitCode>");
        }
        xml.push_str("</rsp:CommandState>");
    }
    xml.push_str("</rsp:ReceiveResponse></s:Body></s:Envelope>");
    xml.into_bytes()
}

pub fn rows(first_object: u64, texts: &[&str]) -> Vec<(u64, String)> {
    texts
        .iter()
        .zip(first_object..)
        .map(|(text, id)| (id, (*text).to_owned()))
        .collect()
}

/// How many of the terminal's lines carry `needle`.
pub fn count(terminal: &str, needle: &str) -> usize {
    terminal
        .lines()
        .filter(|line| line.contains(needle))
        .count()
}
