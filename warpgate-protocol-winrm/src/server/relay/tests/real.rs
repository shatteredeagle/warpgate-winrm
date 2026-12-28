//! The relay with the real audit: the PowerShell exchanges of the recorded captures go through the
//! observer in every cell, and what comes out is what the audit alone says of them.

use std::sync::Mutex;

use base64::Engine as _;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use warpgate_common::{TargetId, UserId};
use warpgate_core::logging::{WinRmAuditEvent, WinRmAuditSubject};
use warpgate_winrm_psrp::fragment::{encode_fragment, encode_message};
use warpgate_winrm_soap::{Limits, Operation, parse_envelope};

use super::*;
use crate::audit::{ExchangeObserver, HttpMeta, ParsedRequest, SessionAuditContext};
use crate::audit_port::doubles::CompensateDouble;
use crate::correlator::ObserverCell;
use crate::psrp::TerminalChunk;
use crate::server::relay::adapters::ObserverAudit;
use crate::server::relay::doubles::{Mode, RecordDouble, Trace, locked};
use crate::server::relay::{COMMIT_TASKS, HOLD_PERMITS, HoldPermits, RelayCtx, RelayLimits};
use crate::session_handle::SessionEnd;
use crate::shells::ShellRegistry;
use crate::state::{LocalState, ShellOwner, StatePort};

const USER: uuid::Uuid = uuid::Uuid::from_u128(1);
const TARGET: uuid::Uuid = uuid::Uuid::from_u128(2);
const SESSION: uuid::Uuid = uuid::Uuid::from_u128(3);

const PYPSRP_COMMAND: &str = "FA970CB8-1561-4A4F-BA8F-FA0965819AB5";
const FIRST: &str = "uuid:319511C0-6B26-410C-BCB5-05403B6D2897";

const SNAPSHOTS: &str = include_str!("../../../../tests/snapshots/answer_events.txt");

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../warpgate-winrm-soap/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap_or_else(|error| panic!("{name}: {error}"))
}

fn subject() -> WinRmAuditSubject {
    WinRmAuditSubject {
        session_id: SESSION,
        user_id: UserId(USER),
        username: "alice".into(),
        target_id: TargetId(TARGET),
        target_name: "win1".into(),
    }
}

type Events = Arc<Mutex<Vec<WinRmAuditEvent>>>;
type RealCtx = RelayCtx<ObserverAudit, RecordDouble, LocalState, CompensateDouble>;

/// A session's relay over the real observer and the real shell table; the recording and the
/// target's `Delete` are doubles.
struct Real {
    ctx: Arc<RealCtx>,
    cell: ObserverCell,
    shells: Arc<ShellRegistry>,
    events: Events,
    who: ShellOwner,
}

impl Real {
    fn new() -> Self {
        let events: Events = Arc::default();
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
            Box::new(move |event| locked(&sink).push(event)),
        );
        let cell = ObserverCell::new(observer);
        let shells = Arc::new(ShellRegistry::new());
        let who = ShellOwner {
            user: UserId(USER),
            target: TargetId(TARGET),
        };
        let own = events.clone();
        let session_tasks = TaskTracker::new();
        let ctx = RelayCtx {
            audit: ObserverAudit::new(cell.clone(), session_tasks.clone()),
            record: RecordDouble {
                trace: Trace::default(),
                exchanges: Mutex::default(),
                mode: Mutex::new(Mode::Works),
            },
            state: LocalState::new(shells.clone()),
            compensate: CompensateDouble::default(),
            who,
            subject: subject(),
            events: Arc::new(move |event| locked(&own).push(event)),
            permits: HoldPermits::new(HOLD_PERMITS),
            commit_slots: Arc::new(tokio::sync::Semaphore::new(COMMIT_TASKS)),
            session_end: SessionEnd::new(CancellationToken::new()),
            session_tasks,
            runtime_tasks: TaskTracker::new(),
            limits: RelayLimits::default(),
        };
        Self {
            ctx: Arc::new(ctx),
            cell,
            shells,
            events,
            who,
        }
    }

    /// The request, audited as the request path does it: what the state says of the shell goes
    /// in, and the effects of the request are enqueued from inside the observer's closure.
    async fn request(&self, xml: &[u8]) -> RequestInfo {
        let parsed = ParsedRequest::parse(Bytes::copy_from_slice(xml));
        let access = match parsed.shell_id() {
            None => crate::state::ShellAccess::UNKNOWN,
            Some(id) => self.ctx.state.prepare(self.who, Some(id)).await.unwrap(),
        };
        let state = &self.ctx.state;
        let who = self.who;
        self.cell
            .with(|observer| {
                let (info, effects) = observer.on_request(parsed, &HttpMeta::default(), &access);
                state.enqueue(who, effects);
                info
            })
            .await
            .unwrap()
    }

    /// The answer relayed to a client of `cell`: what the client read, and how the body ended.
    async fn relay(
        &self,
        cell: Cell,
        info: RequestInfo,
        status: u16,
        answer: &[u8],
    ) -> (Vec<u8>, Option<RelayError>) {
        let source = target(cell, &[say(0.0, answer)], 16 * 1024);
        let mut request = request(info, 180);
        request.status = status;
        let mut body = relay(self.ctx.clone(), source, TestLeg::new(cell), request).unwrap();
        let (frames, error) = collect(&mut body).await;
        (joined(cell, &frames), error)
    }

    /// The events since the last call, as the snapshots write them.
    fn events(&self) -> Vec<String> {
        let subject = format!("subject: {:?}, ", subject());
        std::mem::take(&mut *locked(&self.events))
            .iter()
            .map(|event| format!("{event:?}").replace(&subject, ""))
            .collect()
    }

    /// The terminal text since the last call.
    async fn terminal(&self) -> String {
        let chunks = self
            .cell
            .with(ExchangeObserver::take_terminal)
            .await
            .unwrap();
        chunks
            .into_iter()
            .filter_map(|chunk| match chunk {
                TerminalChunk::Text { text, .. } => Some(text),
                _ => None,
            })
            .collect()
    }

    /// Opens the shell and the pipeline of the pypsrp capture.
    async fn open_pypsrp(&self, cell: Cell) {
        for (request_fixture, answer_fixture) in [
            (
                "lab_pypsrp_psrp_create_req.xml",
                "lab_pypsrp_psrp_create_resp.xml",
            ),
            (
                "lab_pypsrp_psrp_command_req.xml",
                "lab_pypsrp_psrp_command_resp.xml",
            ),
        ] {
            let info = self.request(&fixture(request_fixture)).await;
            assert!(info.refusal.is_none());
            let (_, error) = self.relay(cell, info, 200, &fixture(answer_fixture)).await;
            assert_eq!(error, None, "{cell:?}");
        }
        let _ = self.events();
        let _ = self.terminal().await;
    }

    async fn settle(&self) {
        self.ctx.session_tasks.close();
        self.ctx.runtime_tasks.close();
        self.ctx.session_tasks.wait().await;
        self.ctx.runtime_tasks.wait().await;
    }
}

fn replace_once(xml: &[u8], from: &str, to: &str) -> Vec<u8> {
    let text = String::from_utf8(xml.to_vec()).unwrap();
    assert!(text.contains(from), "{from}");
    text.replacen(from, to, 1).into_bytes()
}

/// The `Receive` request of the pypsrp capture, with another `MessageID`.
fn receive_request(message_id: &str) -> Vec<u8> {
    replace_once(
        &fixture("lab_pypsrp_psrp_receive_large_req.xml"),
        FIRST,
        message_id,
    )
}

/// An answer to a `Receive` of the pypsrp shell with one stream (`stdout`) for each of
/// `streams`, each the bytes of one fragment.
fn receive_answer(relates_to: &str, streams: &[Vec<u8>]) -> Vec<u8> {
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
        message_id = uuid::Uuid::new_v4().to_string().to_uppercase(),
        relates_to = relates_to,
    );
    for stream in streams {
        xml.push_str(&format!(
            r#"<rsp:Stream Name="stdout" CommandId="{PYPSRP_COMMAND}">{}</rsp:Stream>"#,
            base64::engine::general_purpose::STANDARD.encode(stream)
        ));
    }
    xml.push_str("</rsp:ReceiveResponse></s:Body></s:Envelope>");
    xml.into_bytes()
}

/// One output message, as one whole fragment.
fn row(object_id: u64, text: &str) -> Vec<u8> {
    let message = encode_message(1, 0x0004_1004, [9; 16], [7; 16], &format!("<S>{text}</S>"));
    encode_fragment(object_id, 0, true, true, &message)
}

fn count(terminal: &str, needle: &str) -> usize {
    terminal
        .lines()
        .filter(|line| line.contains(needle))
        .count()
}

/// The events of the audit alone for each paired capture, as the snapshots hold them: the
/// relay, in every cell, emits those and no others, and releases the answer whole.
#[tokio::test(start_paused = true)]
async fn every_cell_emits_the_events_of_the_audit_for_every_capture() {
    let dir = format!(
        "{}/../warpgate-winrm-soap/tests/fixtures",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut requests: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with("_req.xml"))
        .collect();
    requests.sort();
    // the shells that the captures name are the user's, as they are when a request arrives
    let known: Vec<(String, Option<String>)> = requests
        .iter()
        .filter_map(|name| {
            let xml = fixture(name);
            let envelope = parse_envelope(&xml, &Limits::default()).ok()?;
            let id = envelope.header.shell_id()?.to_owned();
            Some((id, envelope.header.resource_uri.clone()))
        })
        .collect();
    let snapshot = snapshot_events();

    let mut compared = 0;
    for name in &requests {
        let paired = name.replace("_req.xml", "_resp.xml");
        if !std::path::Path::new(&format!("{dir}/{paired}")).exists() {
            continue;
        }
        let status = if name.contains("http500") { 500 } else { 200 };
        let key = format!("{name} / {paired} {status}");
        let Some(expected) = snapshot.iter().find(|(n, _)| *n == key).map(|(_, e)| e) else {
            continue;
        };
        let request = fixture(name);
        let creating = parse_envelope(&request, &Limits::default())
            .is_ok_and(|envelope| matches!(envelope.classify(), Operation::ShellCreate(_)));
        for cell in CELLS {
            let real = Real::new();
            if !creating {
                for (id, resource_uri) in &known {
                    real.shells.register_in(
                        real.who.user,
                        real.who.target,
                        id,
                        None,
                        resource_uri.as_deref(),
                    );
                }
            }
            let info = real.request(&request).await;
            let _ = real.events();
            let answer = fixture(&paired);
            let (read, error) = real.relay(cell, info, status, &answer).await;
            real.settle().await;
            assert_eq!(error, None, "{key} {cell:?}");
            assert_eq!(
                read, answer,
                "{key} {cell:?}: the client reads the answer whole"
            );
            assert_eq!(&real.events(), expected, "{key} {cell:?}");
            compared += 1;
        }
    }
    assert!(compared > 150, "{compared}");
}

/// What the snapshots say each capture emits: the event lines of each entry.
fn snapshot_events() -> Vec<(String, Vec<String>)> {
    let mut entries: Vec<(String, Vec<String>)> = Vec::new();
    for line in SNAPSHOTS.lines() {
        if let Some(name) = line.strip_prefix("### ") {
            entries.push((name.to_owned(), Vec::new()));
        } else if let Some((_, events)) = entries.last_mut()
            && !line.is_empty()
            && line != "-"
            && !line.starts_with("terminal ")
            && !line.starts_with("attached ")
        {
            events.push(line.to_owned());
        }
    }
    entries
}

#[tokio::test(start_paused = true)]
async fn a_large_output_reaches_the_terminal_once_in_every_cell() {
    // 12,000 rows are about 2.6 MB: the audit runs on the blocking pool
    for cell in CELLS {
        let real = Real::new();
        real.open_pypsrp(cell).await;
        let streams: Vec<Vec<u8>> = (0..12_000_u64)
            .map(|n| row(1000 + n, &format!("row {n:05}")))
            .collect();
        let request_id = "uuid:00000000-0000-4000-8000-000000000001";
        let answer = receive_answer(request_id, &streams);
        assert!(answer.len() > crate::server::relay::adapters::SCAN_BLOCKING_THRESHOLD);
        let info = real.request(&receive_request(request_id)).await;
        let (read, error) = real.relay(cell, info, 200, &answer).await;
        real.settle().await;
        assert_eq!(error, None, "{cell:?}");
        assert_eq!(read, answer, "{cell:?}");
        let terminal = real.terminal().await;
        assert_eq!(count(&terminal, "row "), 12_000, "{cell:?}");
        let recorded = real.ctx.record.exchanges();
        let last = recorded.last().unwrap();
        assert!(last.meta.terminal_covered, "{cell:?}");
        assert_eq!(last.meta.audit_seq, 3, "{cell:?}");
        assert!(
            real.events()
                .iter()
                .all(|event| !event.starts_with("PowerShellNote")),
            "{cell:?}"
        );
    }
}

/// A whole session of Windows PowerShell 5.1 over HTTPS (Xpress compression negotiated), as
/// Warpgate recorded it, relayed exchange by exchange.
#[tokio::test(start_paused = true)]
async fn the_xpress_session_of_powershell_5_1_is_audited_alike_in_every_cell() {
    let recording = std::fs::read_to_string(format!(
        "{}/tests/fixtures/ps51_https_recording.ndjson",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut seen: Vec<(Vec<String>, String)> = Vec::new();
    for cell in CELLS {
        let real = Real::new();
        for line in recording.lines() {
            let item: serde_json::Value = serde_json::from_str(line).unwrap();
            let status = u16::try_from(item["http_status"].as_u64().unwrap()).unwrap();
            let info = real
                .request(item["request_xml"].as_str().unwrap().as_bytes())
                .await;
            assert!(info.refusal.is_none(), "{cell:?}");
            let answer = item["response_xml"].as_str().unwrap().as_bytes();
            let (read, error) = real.relay(cell, info, status, answer).await;
            assert_eq!((error, read.as_slice()), (None, answer), "{cell:?}");
        }
        real.settle().await;
        let terminal = real.terminal().await;
        let events = real.events();
        assert!(terminal.contains("PS> "), "{cell:?}: {terminal}");
        assert!(
            events
                .iter()
                .all(|event| !event.starts_with("PowerShellNote")),
            "{cell:?}: nothing was dropped"
        );
        assert_eq!(
            events
                .iter()
                .filter(
                    |event| event.starts_with("CommandStarted") && event.contains("\"powershell\"")
                )
                .count(),
            4,
            "{cell:?}"
        );
        seen.push((events, terminal));
    }
    assert!(
        seen.windows(2).all(|pair| pair[0] == pair[1]),
        "the cells audit the session alike"
    );
}

#[tokio::test(start_paused = true)]
async fn an_object_that_spans_two_answers_is_decoded_once_in_every_cell() {
    for cell in CELLS {
        let real = Real::new();
        real.open_pypsrp(cell).await;
        let message = encode_message(
            1,
            0x0004_1004,
            [9; 16],
            [7; 16],
            "<S>a row that arrives in two pieces</S>",
        );
        let (first, second) = message.split_at(message.len() / 2);
        let first = encode_fragment(5000, 0, true, false, first);
        let second = encode_fragment(5000, 1, false, true, second);

        let one = "uuid:00000000-0000-4000-8000-000000000001";
        let info = real.request(&receive_request(one)).await;
        let (_, error) = real
            .relay(cell, info, 200, &receive_answer(one, &[first]))
            .await;
        assert_eq!(error, None, "{cell:?}");
        assert_eq!(count(&real.terminal().await, "two pieces"), 0, "{cell:?}");

        let two = "uuid:00000000-0000-4000-8000-000000000002";
        let info = real.request(&receive_request(two)).await;
        let (_, error) = real
            .relay(cell, info, 200, &receive_answer(two, &[second]))
            .await;
        assert_eq!(error, None, "{cell:?}");
        real.settle().await;
        assert_eq!(count(&real.terminal().await, "two pieces"), 1, "{cell:?}");
        assert!(
            real.events()
                .iter()
                .all(|event| !event.starts_with("PowerShellNote")),
            "{cell:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn two_receives_on_one_shell_are_audited_at_once_and_each_in_full() {
    for cell in CELLS {
        let real = Real::new();
        real.open_pypsrp(cell).await;
        let (one, two) = (
            "uuid:00000000-0000-4000-8000-000000000001",
            "uuid:00000000-0000-4000-8000-000000000002",
        );
        let answers: Vec<Vec<u8>> = [(one, 100_u64, "alpha"), (two, 200, "beta")]
            .iter()
            .map(|(id, first, word)| {
                let streams: Vec<Vec<u8>> = (0..300)
                    .map(|n| row(first + n, &format!("{word} {n}")))
                    .collect();
                receive_answer(id, &streams)
            })
            .collect();
        let first_info = real.request(&receive_request(one)).await;
        let second_info = real.request(&receive_request(two)).await;
        let (left, right) = tokio::join!(
            real.relay(cell, first_info, 200, &answers[0]),
            real.relay(cell, second_info, 200, &answers[1]),
        );
        assert_eq!((left.1, right.1), (None, None), "{cell:?}");
        assert_eq!((&left.0, &right.0), (&answers[0], &answers[1]), "{cell:?}");
        real.settle().await;
        let terminal = real.terminal().await;
        assert_eq!(count(&terminal, "alpha"), 300, "{cell:?}");
        assert_eq!(count(&terminal, "beta"), 300, "{cell:?}");
        assert_eq!(real.ctx.record.exchanges().len(), 4, "{cell:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_replayed_answer_is_released_and_recorded_but_audited_once_in_every_cell() {
    let answer = fixture("lab_pypsrp_psrp_receive_large_resp.xml");
    // the target's answer to a repeat of the request: the content, not its own `MessageID`
    let replay = replace_once(
        &answer,
        "uuid:188EF13B-A751-4C24-8F10-56439B7C4A7D",
        "uuid:A4A4A4A4-0000-4000-8000-000000000001",
    );
    for cell in CELLS {
        let real = Real::new();
        real.open_pypsrp(cell).await;
        let info = real.request(&receive_request(FIRST)).await;
        let (read, error) = real.relay(cell, info, 200, &answer).await;
        assert_eq!((error, read), (None, answer.clone()), "{cell:?}");
        assert_eq!(count(&real.terminal().await, "padding"), 671, "{cell:?}");
        let _ = real.events();

        let info = real.request(&receive_request(FIRST)).await;
        let (read, error) = real.relay(cell, info, 200, &replay).await;
        real.settle().await;
        assert_eq!((error, read), (None, replay.clone()), "{cell:?}");
        assert_eq!(real.terminal().await, "", "{cell:?}: nothing twice");
        assert!(real.events().is_empty(), "{cell:?}");
        let recorded = real.ctx.record.exchanges();
        let last = recorded.last().unwrap();
        assert_eq!(last.meta.replay_of.as_deref(), Some(FIRST), "{cell:?}");
        assert_eq!(
            last.response.iter().map(Bytes::len).sum::<usize>(),
            replay.len()
        );
    }
}

/// A `Create` that cannot be committed leaves nothing behind: the row is not stored, the shell
/// is deleted on the target with the resource it was made for, and the event says so.
#[tokio::test(start_paused = true)]
async fn a_create_that_is_not_recorded_is_deleted_on_the_target_with_its_resource() {
    for cell in CELLS {
        let real = Real::new();
        *locked(&real.ctx.record.mode) = Mode::Fails;
        let info = real
            .request(&fixture("lab_pypsrp_psrp_create_req.xml"))
            .await;
        let (read, error) = real
            .relay(cell, info, 200, &fixture("lab_pypsrp_psrp_create_resp.xml"))
            .await;
        real.settle().await;
        assert_eq!(error, Some(RelayError::Recording), "{cell:?}");
        assert!(read.is_empty(), "{cell:?}: not a byte of the answer");
        assert!(real.ctx.session_end.is_ended(), "{cell:?}");
        let deletes = real.ctx.compensate.calls();
        assert_eq!(deletes.len(), 1, "{cell:?}");
        assert_eq!(
            deletes[0].resource_uri.as_deref(),
            Some("http://schemas.microsoft.com/powershell/Microsoft.PowerShell")
        );
        let events = real.events();
        assert!(
            events.iter().all(|event| !event.starts_with("ShellOpened")),
            "{cell:?}: {events:?}"
        );
        assert!(
            events.iter().any(|event| event.starts_with("ShellCleanup")),
            "{cell:?}: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|event| event.starts_with("ResponseRefused") && event.contains("recording")),
            "{cell:?}: {events:?}"
        );
        assert!(
            real.shells
                .access(real.who, "53B03B4E-009F-4455-B73D-66AD6096245B")
                .ownership
                == crate::state::Ownership::Unknown,
            "{cell:?}: no row"
        );
    }
}

/// An answer that the audit cannot read is refused whatever the cell, and the shell can be
/// used for the next request.
#[tokio::test(start_paused = true)]
async fn an_answer_that_cannot_be_read_is_refused_in_every_cell() {
    for cell in CELLS {
        let real = Real::new();
        real.open_pypsrp(cell).await;
        let one = "uuid:00000000-0000-4000-8000-000000000001";
        let info = real.request(&receive_request(one)).await;
        let (read, error) = real.relay(cell, info, 200, b"<not-an-envelope").await;
        real.settle().await;
        assert!(
            matches!(error, Some(RelayError::Unauditable(_))),
            "{cell:?}"
        );
        assert!(read.is_empty());
        let events = real.events();
        assert!(
            events
                .iter()
                .any(|event| event.starts_with("ResponseRefused") && event.contains("unparseable")),
            "{cell:?}: {events:?}"
        );
        // the shell is still the user's
        assert_eq!(
            real.shells
                .access(real.who, "53B03B4E-009F-4455-B73D-66AD6096245B")
                .ownership,
            crate::state::Ownership::Owner
        );
    }
}

/// The observer is busy until the commit deadline: nothing was fed to it, and the shell that a
/// `Create` made on the target is undone, whether the client chose its id or the target did (a
/// command shell's id is only in the answer).
#[tokio::test(start_paused = true)]
async fn a_busy_observer_makes_a_command_create_undo_the_shell_the_target_chose() {
    for cell in CELLS {
        let real = Real::new();
        let info = real
            .request(&fixture("lab_pypsrp_cmd_create_req.xml"))
            .await;
        assert!(info.refusal.is_none());
        let answer = fixture("lab_pypsrp_cmd_create_resp.xml");
        let shell_id = match parse_envelope(&answer, &Limits::default())
            .unwrap()
            .classify()
        {
            Operation::ShellCreated(created) => created.shell_id.unwrap(),
            other => panic!("{other:?}"),
        };
        // someone else holds the observer for longer than the deadline
        let busy = real.cell.lock().await.unwrap();
        let (read, error) = real.relay(cell, info, 200, &answer).await;
        // what the refusal has to tell the observer waits for it on a task of the session
        drop(busy);
        real.settle().await;
        assert_eq!(error, Some(RelayError::LockTimeout), "{cell:?}");
        assert!(read.is_empty());
        let deletes = real.ctx.compensate.calls();
        assert_eq!(deletes.len(), 1, "{cell:?}");
        assert_eq!(deletes[0].shell_id, shell_id);
        assert!(deletes[0].resource_uri.is_some(), "{cell:?}");
        assert!(
            real.events()
                .iter()
                .any(|event| event.starts_with("ShellCleanup")),
            "{cell:?}"
        );
    }
}
