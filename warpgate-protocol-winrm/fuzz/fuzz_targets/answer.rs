#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use uuid::Uuid;
use warpgate_common::{TargetId, UserId};
use warpgate_protocol_winrm::audit::{
    ExchangeObserver, HttpMeta, ParsedRequest, ResponseAudit, SessionAuditContext,
};
use warpgate_protocol_winrm::state::{Ownership, ShellAccess};
use warpgate_winrm_soap::ShellKind;

const SHELL: &str = "53B03B4E-009F-4455-B73D-66AD6096245B";
const RESOURCE: &str = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell";
const RECEIVE: &str = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive</a:Action><a:MessageID>uuid:319511C0-6B26-410C-BCB5-05403B6D2897</a:MessageID><w:ResourceURI>http://schemas.microsoft.com/powershell/Microsoft.PowerShell</w:ResourceURI><w:SelectorSet><w:Selector Name="ShellId">53B03B4E-009F-4455-B73D-66AD6096245B</w:Selector></w:SelectorSet></s:Header><s:Body><rsp:Receive><rsp:DesiredStream CommandId="FA970CB8-1561-4A4F-BA8F-FA0965819AB5">stdout</rsp:DesiredStream></rsp:Receive></s:Body></s:Envelope>"#;

fn observer() -> ExchangeObserver {
    ExchangeObserver::with_sink(
        SessionAuditContext {
            session_id: Uuid::nil(),
            user_id: UserId(Uuid::nil()),
            username: "fuzz".into(),
            target_id: TargetId(Uuid::nil()),
            target_name: "fuzz".into(),
            client_ip: None,
        },
        Box::new(|_| {}),
    )
}

/// What an audit of `body` in pieces of `size` bytes leaves of the first answer and of a repeat of
/// it: whether each was refused, and what the effects and the metadata were.
fn run(body: &[u8], size: usize, status: u16) -> Vec<String> {
    let mut observer = observer();
    let access = ShellAccess {
        ownership: Ownership::Owner,
        kind: Some(ShellKind::from_resource_uri(RESOURCE)),
        ending: false,
    };
    let mut out = Vec::new();
    for _ in 0..2 {
        let parsed = ParsedRequest::parse(Bytes::from_static(RECEIVE.as_bytes()));
        assert_eq!(parsed.shell_id(), Some(SHELL));
        let (info, _) = observer.on_request(parsed, &HttpMeta::default(), &access);
        let chunks: Vec<Bytes> = body.chunks(size.max(1)).map(Bytes::copy_from_slice).collect();
        let audit = ResponseAudit::begin(&info, status).scan(&chunks);
        match observer.audit_answer(audit, &chunks) {
            Ok(audited) => {
                out.push(format!("{:?} {:?}", audited.effects, audited.exchange_meta));
                out.push(format!("{}", audited.after_state.len()));
            }
            Err(error) => out.push(format!("refused {error:?}")),
        }
        out.push(format!("{:?}", observer.take_terminal()));
    }
    out
}

// Layout: [split, status] body. The answer is audited whole and in pieces: the pieces make no
// difference to what the audit finds, and a repeat of an answer is never audited more
// completely than the answer was.
fuzz_target!(|data: &[u8]| {
    let [split, status, body @ ..] = data else {
        return;
    };
    let status = [200, 200, 500, 502][usize::from(*status) % 4];
    let whole = run(body, usize::MAX, status);
    let pieces = run(body, usize::from(*split) + 1, status);
    assert_eq!(whole, pieces);
});
