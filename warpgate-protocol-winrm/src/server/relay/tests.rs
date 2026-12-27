//! The in-process relay matrix: the four cells (client TLS or sealed, target TLS
//! or sealed), driven with a scripted target, a mock sealing context and virtual
//! time, against the doubles of the audit, the recording, the state and the
//! target's `Delete`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod cells;
mod commit_phase;
mod db_state;
mod failures;
mod real;
mod timeline;

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures::{Stream, StreamExt};
use http_body_util::StreamBody;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use warpgate_core::logging::WinRmAuditEvent;
use warpgate_winrm_seal::mock::MockSealContext;
use warpgate_winrm_seal::{EncryptedContentType, Protocol, seal_body, unseal_body};
use warpgate_winrm_soap::{ShellKind, split_documents_bounded};

use super::doubles::{Rig, subject};
use super::leg::{ClientLeg, ContextSealer, PlainLeg, SealFailure, SealedLeg};
use super::source::scripted::Scripted;
use super::source::{FrameSource, MessageSource, ResponseSource, SourceError, UpstreamItem};
use super::{ClientTimers, MAX_HELD, RelayBody, RelayError, RelayRequest, SEAL_OVERHEAD, relay};
use crate::audit::RequestInfo;
use crate::audit_port::{Audited, ExchangeMeta};
use crate::client::{SealedResponseBody, WinRmClientError};
use crate::state::ShellEffect;

/// A Keepalive and the answer after it, as one target sent them.
const LAB: &[u8] = include_bytes!(
    "../../../../warpgate-winrm-soap/tests/fixtures/lab_target_receive_keepalive_then_answer_resp.xml"
);
/// The answer to a PowerShell `Create` (2,161 bytes)
pub(crate) const CREATE: &[u8] =
    include_bytes!("../../../../warpgate-winrm-soap/tests/fixtures/lab_ps51_psrp_create_resp.xml");
/// A `Receive` answer of 154 KB
pub(crate) const LARGE: &[u8] = include_bytes!(
    "../../../../warpgate-winrm-soap/tests/fixtures/lab_ps51_psrp_receive_large_resp.xml"
);
pub(crate) const FAULT: &[u8] = br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action></s:Header><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code></s:Fault></s:Body></s:Envelope>"#;
pub(crate) const PS_URI: &str = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell";
pub(crate) const CREATE_ACTION: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create";
pub(crate) const RECEIVE_ACTION: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive";

pub(crate) fn lab_pieces() -> (Bytes, Bytes) {
    let pieces = split_documents_bounded(LAB, 8, usize::MAX).unwrap();
    let mut pieces = pieces.into_iter().map(Bytes::copy_from_slice);
    (pieces.next().unwrap(), pieces.next().unwrap())
}

pub(crate) fn keepalive() -> Bytes {
    lab_pieces().0
}

/// One of the four combinations of client and target.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Cell {
    pub(crate) client_sealed: bool,
    pub(crate) target_sealed: bool,
}

pub(crate) const CELLS: [Cell; 4] = [
    Cell {
        client_sealed: false,
        target_sealed: false,
    },
    Cell {
        client_sealed: true,
        target_sealed: false,
    },
    Cell {
        client_sealed: false,
        target_sealed: true,
    },
    Cell {
        client_sealed: true,
        target_sealed: true,
    },
];

type Frames = Pin<Box<dyn Stream<Item = Result<http_body::Frame<Bytes>, WinRmClientError>> + Send>>;
pub(crate) type TimedBody = StreamBody<Frames>;

/// A body that gives its pieces after the delays, or fails.
fn timed_body(pieces: Vec<(Duration, Result<Bytes, ()>)>) -> TimedBody {
    let stream = futures::stream::unfold(pieces.into_iter(), |mut pieces| async move {
        let (delay, piece) = pieces.next()?;
        tokio::time::sleep(delay).await;
        let item = match piece {
            Ok(bytes) => Ok(http_body::Frame::data(bytes)),
            Err(()) => Err(WinRmClientError::BadSealedResponse("cut".into())),
        };
        Some((item, pieces))
    });
    StreamBody::new(Box::pin(stream))
}

/// What the target says, in one piece per delay. A TLS target says it as the
/// body's frames; a sealed target says each piece as one message.
#[derive(Clone)]
pub(crate) struct Say {
    pub(crate) after: Duration,
    pub(crate) bytes: Bytes,
}

pub(crate) fn say(after_secs: f64, bytes: &[u8]) -> Say {
    Say {
        after: Duration::from_secs_f64(after_secs),
        bytes: Bytes::copy_from_slice(bytes),
    }
}

/// The target of a test.
pub(crate) enum TestSource {
    Tls(FrameSource<TimedBody>),
    Sealed(Box<MessageSource<SealedResponseBody<TimedBody, MockSealContext>>>),
    Scripted(Scripted),
}

impl ResponseSource for TestSource {
    async fn next(&mut self) -> Result<Option<UpstreamItem>, SourceError> {
        match self {
            Self::Tls(source) => source.next().await,
            Self::Sealed(source) => source.next().await,
            Self::Scripted(source) => source.next().await,
        }
    }

    fn expected_len(&self) -> Option<u64> {
        match self {
            Self::Tls(source) => source.expected_len(),
            Self::Sealed(source) => source.expected_len(),
            Self::Scripted(source) => source.expected_len(),
        }
    }

    fn framing_overhead(&self) -> u64 {
        match self {
            Self::Tls(source) => source.framing_overhead(),
            Self::Sealed(source) => source.framing_overhead(),
            Self::Scripted(source) => source.framing_overhead(),
        }
    }
}

/// The answer as `says`, over the kind of connection the cell has. `chunk` is the
/// size of the pieces a message arrives in on the wire.
pub(crate) fn target(cell: Cell, says: &[Say], chunk: usize) -> TestSource {
    if !cell.target_sealed {
        let mut pieces = Vec::new();
        for say in says {
            let mut delay = say.after;
            if say.bytes.is_empty() {
                continue;
            }
            for piece in say.bytes.chunks(chunk.max(1)) {
                pieces.push((delay, Ok(Bytes::copy_from_slice(piece))));
                delay = Duration::ZERO;
            }
        }
        return TestSource::Tls(FrameSource::new(timed_body(pieces)));
    }
    // each message sealed with the target's side of the context, as one sealed
    // document, and delivered in pieces
    let mut target_side = MockSealContext::new();
    let mut content_type = String::new();
    let mut pieces = Vec::new();
    for say in says {
        let (ct, sealed) = seal_body(&mut target_side, Protocol::Spnego, &say.bytes).unwrap();
        content_type = ct;
        let mut delay = say.after;
        for piece in sealed.chunks(chunk.max(1)) {
            pieces.push((delay, Ok(Bytes::copy_from_slice(piece))));
            delay = Duration::ZERO;
        }
    }
    if content_type.is_empty() {
        content_type = warpgate_winrm_seal::content_type_header(Protocol::Spnego, false);
    }
    sealed_source(content_type, pieces)
}

/// A sealed target whose wire bytes are given as they are (a test can cut or
/// damage them).
pub(crate) fn sealed_source(
    content_type: String,
    pieces: Vec<(Duration, Result<Bytes, ()>)>,
) -> TestSource {
    let boundary = EncryptedContentType::parse(&content_type).unwrap().boundary;
    let body = SealedResponseBody::new(
        timed_body(pieces),
        &boundary,
        content_type,
        Arc::new(Mutex::new(MockSealContext::new())),
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
    )
    .with_message_cap(MAX_HELD + SEAL_OVERHEAD);
    TestSource::Sealed(Box::new(MessageSource::new(body)))
}

/// The client's side of a cell.
pub(crate) enum TestLeg {
    Plain(PlainLeg),
    Sealed(SealedLeg<ContextSealer<MockSealContext>>),
}

impl TestLeg {
    pub(crate) fn new(cell: Cell) -> Self {
        if cell.client_sealed {
            Self::Sealed(SealedLeg::new(ContextSealer::new(
                Arc::new(Mutex::new(MockSealContext::new())),
                Protocol::Spnego,
            )))
        } else {
            Self::Plain(PlainLeg)
        }
    }
}

impl ClientLeg for TestLeg {
    fn release(&mut self, chunks: Vec<Bytes>) -> Result<Vec<Bytes>, SealFailure> {
        match self {
            Self::Plain(leg) => leg.release(chunks),
            Self::Sealed(leg) => leg.release(chunks),
        }
    }

    fn keepalive(&mut self, document: Bytes) -> Result<Vec<Bytes>, SealFailure> {
        match self {
            Self::Plain(leg) => leg.keepalive(document),
            Self::Sealed(leg) => leg.keepalive(document),
        }
    }

    fn content_type(&self) -> Option<http::HeaderValue> {
        match self {
            Self::Plain(leg) => leg.content_type(),
            Self::Sealed(leg) => leg.content_type(),
        }
    }
}

/// What the client reads of the frames: the plaintext of each. A sealed client
/// gets one sealed document per frame; a plain one gets the held chunks.
pub(crate) fn decode(cell: Cell, frames: &[Bytes]) -> Vec<Vec<u8>> {
    if !cell.client_sealed {
        return frames.iter().map(|frame| frame.to_vec()).collect();
    }
    let content_type = warpgate_winrm_seal::content_type_header(Protocol::Spnego, false);
    let mut client_side = MockSealContext::new();
    frames
        .iter()
        .map(|frame| unseal_body(&mut client_side, &content_type, frame).unwrap())
        .collect()
}

/// The answer's bytes on the client, as one buffer.
pub(crate) fn joined(cell: Cell, frames: &[Bytes]) -> Vec<u8> {
    decode(cell, frames).concat()
}

pub(crate) fn info(action: &str, shell_id: Option<&str>) -> RequestInfo {
    let mut info = RequestInfo::default();
    info.action = Some(action.to_owned());
    info.shell_id = shell_id.map(str::to_owned);
    info.resource_uri = Some(PS_URI.to_owned());
    info.client_session_id = Some("uuid:client".to_owned());
    info
}

/// A `Create` request; `named` is the shell id a PowerShell client chose in its body.
pub(crate) fn create_request(named: Option<&str>, ot_secs: u64) -> RelayRequest {
    let mut request = request(info(CREATE_ACTION, None), ot_secs);
    request.named_shell = named.map(str::to_owned);
    request
}

pub(crate) fn request(info: RequestInfo, ot_secs: u64) -> RelayRequest {
    RelayRequest {
        named_shell: None,
        info,
        request_xml: Bytes::from_static(b"<request/>"),
        status: 200,
        read_at: Instant::now(),
        client: ClientTimers::for_operation_timeout(Duration::from_secs(ot_secs)),
        forwarded_max_envelope_size: None,
        connection: CancellationToken::new(),
        release_clock: None,
    }
}

/// Starts relaying `source` to a client of `cell`.
pub(crate) fn start(rig: &Rig, cell: Cell, source: TestSource, request: RelayRequest) -> RelayBody {
    relay(rig.ctx.clone(), source, TestLeg::new(cell), request).unwrap()
}

/// Reads the body to its end: the frames it gave and how it ended.
pub(crate) async fn collect(body: &mut RelayBody) -> (Vec<Bytes>, Option<RelayError>) {
    let mut frames = Vec::new();
    while let Some(item) = body.next().await {
        match item {
            Ok(frame) => frames.push(frame),
            Err(error) => return (frames, Some(error)),
        }
    }
    (frames, None)
}

/// What a `Create` that the target answered makes: the shell and the event.
pub(crate) fn created(shell_id: &str) -> Audited {
    Audited {
        effects: vec![ShellEffect::Register {
            shell_id: shell_id.into(),
            resource_uri: Some(PS_URI.into()),
            client_session_id: Some("uuid:client".into()),
            session: None,
        }],
        after_state: vec![WinRmAuditEvent::ShellOpened {
            subject: subject(),
            resource_uri: PS_URI.into(),
            shell_id: Some(shell_id.into()),
            message_id: None,
        }],
        exchange_meta: ExchangeMeta::default(),
        shell_kind: Some(ShellKind::from_resource_uri(PS_URI)),
    }
}

/// Time since `since`, in seconds with a fraction.
pub(crate) fn secs(since: Instant) -> f64 {
    since.elapsed().as_secs_f64()
}
