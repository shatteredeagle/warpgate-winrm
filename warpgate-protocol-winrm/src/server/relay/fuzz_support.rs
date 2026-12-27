//! Entry points for the fuzz targets `relay` and `sealed_framing`: the relay and
//! the sealed framing on stand-ins, with the invariants of the design asserted.
//! Not a public API; compiled only for the fuzz build.

#![allow(clippy::expect_used)]

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures::{Stream, StreamExt};
use http_body_util::StreamBody;
use tokio_util::sync::CancellationToken;
use warpgate_winrm_seal::mock::MockSealContext;
use warpgate_winrm_seal::{EncryptedContentType, Protocol, seal_body, unseal_body};
use warpgate_winrm_soap::split_documents_bounded;

use super::doubles::{Mode, Rig, locked};
use super::leg::{ClientLeg, ContextSealer, PlainLeg, SealFailure, SealedLeg};
use super::source::{FrameSource, MessageSource, ResponseSource, SourceError, UpstreamItem};
use super::{ClientTimers, MAX_HELD, RelayRequest, SEAL_OVERHEAD, relay};
use crate::audit::RequestInfo;
use crate::audit_port::doubles::AuditCall;
use crate::audit_port::{AuditFailure, Audited, ExchangeMeta};
use crate::client::{SealedResponseBody, WinRmClientError};
use crate::state::ShellEffect;

type Frames = Pin<Box<dyn Stream<Item = Result<http_body::Frame<Bytes>, WinRmClientError>> + Send>>;

const KEEPALIVE_AND_ANSWER: &[u8] = include_bytes!(
    "../../../../warpgate-winrm-soap/tests/fixtures/lab_target_receive_keepalive_then_answer_resp.xml"
);
const FAULT: &[u8] = br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action></s:Header><s:Body><s:Fault/></s:Body></s:Envelope>"#;

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    thread_local! {
        static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime");
    }
    RUNTIME.with(|runtime| runtime.block_on(future))
}

fn keepalive() -> Bytes {
    split_documents_bounded(KEEPALIVE_AND_ANSWER, 8, usize::MAX)
        .and_then(|pieces| pieces.first().copied().map(Bytes::copy_from_slice))
        .unwrap_or_default()
}

/// A source that gives a list of items, then ends.
struct Items(std::collections::VecDeque<Result<UpstreamItem, SourceError>>);

impl ResponseSource for Items {
    async fn next(&mut self) -> Result<Option<UpstreamItem>, SourceError> {
        self.0.pop_front().transpose()
    }
}

enum Leg {
    Plain(PlainLeg),
    Sealed(SealedLeg<ContextSealer<MockSealContext>>),
}

impl ClientLeg for Leg {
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

/// Arbitrary sequences of items through the relay: no panic, no more than the cap
/// held, at most one audit, nothing of an answer released before its audit, the
/// permits and slots conserved.
pub fn relay_target(data: &[u8]) {
    let mut bytes = data.iter().copied();
    let Some(head) = bytes.next() else { return };
    let sealed = head & 1 != 0;
    let audit_result = (head >> 1) & 3;
    let record_fails = head & 0x20 != 0;
    let persist_fails = head & 0x40 != 0;
    let creates = head & 0x80 != 0;

    let mut items = std::collections::VecDeque::new();
    while let Some(op) = bytes.next() {
        match op % 8 {
            0..=2 => {
                let len = bytes.next().map_or(0, usize::from);
                let chunk: Vec<u8> = bytes.by_ref().take(len).collect();
                items.push_back(Ok(UpstreamItem::Data(Bytes::from(chunk))));
            }
            3 => items.push_back(Ok(UpstreamItem::Data(keepalive()))),
            4 => items.push_back(Ok(UpstreamItem::Data(Bytes::from_static(FAULT)))),
            5 => {
                let blocks = bytes.next().map_or(1, |n| usize::from(n % 80) + 1);
                items.push_back(Ok(UpstreamItem::Data(Bytes::from(vec![
                    b'x';
                    blocks * 64 * 1024
                ]))));
            }
            6 => items.push_back(Ok(UpstreamItem::EndOfMessage)),
            _ => items.push_back(Err(SourceError("failed".into()))),
        }
    }

    let rig = Rig::new();
    match audit_result {
        1 => rig
            .ctx
            .audit
            .inner
            .push_result(Err(AuditFailure::Unparseable)),
        2 => rig
            .ctx
            .audit
            .inner
            .push_result(Err(AuditFailure::ObserverPoisoned)),
        _ if creates => rig.ctx.audit.inner.push_result(Ok(Audited {
            effects: vec![ShellEffect::Register {
                shell_id: "S".into(),
                resource_uri: None,
                client_session_id: None,
                session: None,
            }],
            after_state: Vec::new(),
            exchange_meta: ExchangeMeta::default(),
            shell_kind: None,
        })),
        _ => {}
    }
    if record_fails {
        *locked(&rig.ctx.record.mode) = Mode::Fails;
    }
    if persist_fails {
        *locked(&rig.ctx.state.register_mode) = Mode::Fails;
    }
    let leg = if sealed {
        Leg::Sealed(SealedLeg::new(ContextSealer::new(
            Arc::new(Mutex::new(MockSealContext::new())),
            Protocol::Spnego,
        )))
    } else {
        Leg::Plain(PlainLeg)
    };
    let mut info = RequestInfo::default();
    info.action = Some("http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive".into());
    let request = RelayRequest {
        named_shell: None,
        info,
        request_xml: Bytes::from_static(b"<request/>"),
        status: 200,
        read_at: tokio::time::Instant::now(),
        client: ClientTimers::for_operation_timeout(Duration::from_secs(180)),
        forwarded_max_envelope_size: None,
        connection: CancellationToken::new(),
        release_clock: None,
    };

    block_on(async {
        let Ok(mut body) = relay(rig.ctx.clone(), Items(items), leg, request) else {
            rig.drain().await;
            return;
        };
        let mut frames = Vec::new();
        let mut failed = false;
        while let Some(item) = body.next().await {
            if let Ok(frame) = item {
                frames.push(frame);
            } else {
                failed = true;
                break;
            }
        }
        drop(body);
        rig.drain().await;

        let calls = rig.ctx.audit.calls();
        let audits = calls
            .iter()
            .filter(|call| matches!(call, AuditCall::Audit { .. }))
            .count();
        assert!(audits <= 1, "one audit per answer");
        for call in &calls {
            if let AuditCall::Audit { bytes, .. } = call {
                assert!(*bytes <= MAX_HELD, "held more than the cap");
            }
        }
        let closings = calls
            .iter()
            .filter(|call| matches!(call, AuditCall::Refused(_) | AuditCall::Missing { .. }))
            .count();
        assert!(closings <= 1, "a request is closed once");
        if failed {
            // what left before the failure is the target's own Keepalives
            let documents: Vec<Vec<u8>> = if sealed {
                let content_type =
                    warpgate_winrm_seal::content_type_header(Protocol::Spnego, false);
                let mut client = MockSealContext::new();
                frames
                    .iter()
                    .map(|frame| unseal_body(&mut client, &content_type, frame).unwrap_or_default())
                    .collect()
            } else {
                frames.iter().map(|frame| frame.to_vec()).collect()
            };
            assert!(
                documents.iter().all(|document| {
                    let trimmed = document.trim_ascii();
                    trimmed.first() == Some(&b'<')
                        && trimmed.last() == Some(&b'>')
                        && warpgate_winrm_soap::is_keepalive_message(std::slice::from_ref(document))
                }),
                "a refused answer released something besides Keepalives"
            );
        } else if !frames.is_empty() {
            assert_eq!(audits, 1, "released before the audit");
        }
        rig.assert_conserved();
    });
}

/// Arbitrary chunking of a body of several sealed messages gives the same message
/// boundaries and bytes as reading it whole.
pub fn sealed_framing(data: &[u8]) {
    let mut bytes = data.iter().copied();
    let count = bytes.next().map_or(1, |n| usize::from(n % 5) + 1);
    let mut messages = Vec::new();
    for _ in 0..count {
        let len = bytes.next().map_or(0, |n| usize::from(n) * 3);
        messages.push(bytes.by_ref().take(len).collect::<Vec<u8>>());
    }
    let sizes: Vec<usize> = bytes.map(|n| usize::from(n % 97) + 1).collect();

    let mut side = MockSealContext::new();
    let mut wire = Vec::new();
    let mut content_type = String::new();
    for message in &messages {
        let Ok((ct, sealed)) = seal_body(&mut side, Protocol::Spnego, message) else {
            return;
        };
        content_type = ct;
        wire.extend_from_slice(&sealed);
    }
    let Ok(boundary) = EncryptedContentType::parse(&content_type).map(|ct| ct.boundary) else {
        return;
    };

    let read = |chunks: Vec<Bytes>| {
        let stream = futures::stream::iter(
            chunks
                .into_iter()
                .map(|chunk| Ok::<_, WinRmClientError>(http_body::Frame::data(chunk))),
        );
        let body: StreamBody<Frames> = StreamBody::new(Box::pin(stream));
        let body = SealedResponseBody::new(
            body,
            &boundary,
            content_type.clone(),
            Arc::new(Mutex::new(MockSealContext::new())),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        )
        .with_message_cap(MAX_HELD + SEAL_OVERHEAD);
        let mut source = MessageSource::new(body);
        block_on(async move {
            let mut out = Vec::new();
            let mut current = Vec::new();
            loop {
                match source.next().await {
                    Ok(Some(UpstreamItem::Data(data))) => current.extend_from_slice(&data),
                    Ok(Some(UpstreamItem::EndOfMessage)) => out.push(std::mem::take(&mut current)),
                    Ok(None) => return Ok(out),
                    Err(_) => return Err(()),
                }
            }
        })
    };

    let whole = read(vec![Bytes::from(wire.clone())]);
    assert_eq!(whole.as_ref().ok(), Some(&messages), "the whole body");
    let mut chunks = Vec::new();
    let mut rest = wire.as_slice();
    let mut sizes = sizes.iter().cycle();
    while !rest.is_empty() {
        let n = sizes.next().copied().unwrap_or(1).min(rest.len());
        let (head, tail) = rest.split_at(n);
        chunks.push(Bytes::copy_from_slice(head));
        rest = tail;
    }
    assert_eq!(read(chunks), whole, "chunking changed the messages");
}

/// A TLS target's body, for reuse by the targets.
#[allow(dead_code)]
fn tls_source(frames: Vec<Bytes>) -> FrameSource<StreamBody<Frames>> {
    let stream = futures::stream::iter(
        frames
            .into_iter()
            .map(|chunk| Ok::<_, WinRmClientError>(http_body::Frame::data(chunk))),
    );
    FrameSource::new(StreamBody::new(Box::pin(stream)))
}
