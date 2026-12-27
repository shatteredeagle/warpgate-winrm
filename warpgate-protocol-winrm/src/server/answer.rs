//! Gives the target's answer to the client through the audited relay.
//!
//! The head goes out as soon as the target's own head is in, as Windows does:
//! a long poll answers its headers early and its body when there is something to
//! say, and clients time out on a response that has no headers. The body is
//! whatever [`relay`] releases, once the answer has been audited, recorded and its
//! shell state stored.

use std::sync::Arc;

use bytes::Bytes;
use futures::StreamExt as _;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, WWW_AUTHENTICATE};
use http::{Response, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use tokio::time::Instant;
use tracing::{debug, warn};
use warpgate_winrm_seal::{Protocol as SealProtocol, content_type_header, seal_body};

use super::connection::{ConnectionState, GssConnection};
use super::kerberos::Sealer;
use super::relay::adapters::{ObserverAudit, SessionRecorder, TargetCompensator};
use super::relay::hold::HeldBody;
use super::relay::keepalive::KeepaliveLog;
use super::relay::leg::{ClientLeg, DocumentSealer, PlainLeg, SealFailure, SealedLeg};
use super::relay::record::{ExchangeParts, RecordPort as _, answer_exchange};
use super::relay::source::{FrameSource, MessageSource, ResponseSource, SourceError, UpstreamItem};
use super::relay::{ClientTimers, RelayCtx, RelayLimits, RelayRequest, relay};
use super::respond;
use super::response::{FinishResponse, ResponseBody, empty_body, respond, sealed_response};
use crate::audit::RequestInfo;
use crate::audit_port::ExchangeMeta;
use crate::client::{SealedAnswer, UpstreamBody};
use crate::correlator::WinRmTargetSession;
use crate::session_handle::SessionEnd;
use crate::shell_store::DbState;
use crate::state::ShellOwner;

/// What the relay of one answer needs of the request it answers.
pub(super) struct AnswerRequest {
    pub session: Arc<WinRmTargetSession>,
    pub session_end: SessionEnd,
    pub info: RequestInfo,
    /// The request as the client sent it
    pub request_xml: Bytes,
    /// The `MaxEnvelopeSize` the request was forwarded with, when it was lowered
    pub forwarded_max_envelope_size: Option<u32>,
    /// When the request was read
    pub read_at: Instant,
    pub timers: ClientTimers,
    /// The `WWW-Authenticate` value that completes a login, for the answer to the
    /// request that carried it
    pub mutual: Option<String>,
    /// How the client's messages are sealed, if they are
    pub sealing: Option<(Arc<std::sync::Mutex<GssConnection>>, SealProtocol)>,
}

/// Seals documents with the security context of the client's login.
struct GssSealer {
    gss: Arc<std::sync::Mutex<GssConnection>>,
    protocol: SealProtocol,
}

impl DocumentSealer for GssSealer {
    fn seal_document(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SealFailure> {
        let mut gss = self
            .gss
            .lock()
            .map_err(|_| SealFailure("the security context is unusable".into()))?;
        seal_body(&mut Sealer(&mut gss.ctx), self.protocol, plaintext)
            .map(|(_, body)| body)
            .map_err(|error| SealFailure(error.to_string()))
    }

    fn content_type(&self) -> String {
        content_type_header(self.protocol, false)
    }
}

/// The client's side of the answer: its documents are sealed or they are not.
enum Leg {
    Plain(PlainLeg),
    Sealed(SealedLeg<GssSealer>),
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

/// The target's side of the answer: the frames of a body, or whole sealed messages.
enum Source {
    Frames(FrameSource<UpstreamBody>),
    Messages(MessageSource<UpstreamBody>),
}

impl ResponseSource for Source {
    async fn next(&mut self) -> Result<Option<UpstreamItem>, SourceError> {
        match self {
            Self::Frames(source) => source.next().await,
            Self::Messages(source) => source.next().await,
        }
    }

    fn expected_len(&self) -> Option<u64> {
        match self {
            Self::Frames(source) => source.expected_len(),
            Self::Messages(source) => source.expected_len(),
        }
    }

    fn framing_overhead(&self) -> u64 {
        match self {
            Self::Frames(source) => source.framing_overhead(),
            Self::Messages(source) => source.framing_overhead(),
        }
    }
}

/// The shell id a `Create` request chose in its body. Real clients put it there and in no
/// header, so the request's information does not carry it.
fn named_shell(info: &RequestInfo, request_xml: &[u8]) -> Option<String> {
    use warpgate_winrm_soap::{Operation, parse_envelope};
    if !info.is_create() {
        return None;
    }
    match parse_envelope(request_xml, &crate::audit::audit_limits())
        .ok()?
        .classify()
    {
        Operation::ShellCreate(create) => create.shell_id,
        _ => None,
    }
}

/// The `Content-Type` the client is sent for the target's answer, when it has one. It is
/// always one of a few fixed values chosen from what the target said, never the target's own
/// bytes: the headers are neither audited nor recorded, so a free-form value would be a channel
/// from the target to the client that nothing sees.
fn content_type_of(headers: &http::HeaderMap) -> Option<http::HeaderValue> {
    let value = headers.get(CONTENT_TYPE)?;
    let text = value.to_str().unwrap_or_default();
    let (media, parameters) = text.split_once(';').unwrap_or((text, ""));
    let media = media.trim().to_ascii_lowercase();
    let parameters = parameters.trim().to_ascii_lowercase().replace(' ', "");
    let plain_utf8 = parameters.is_empty() || parameters == "charset=utf-8";
    Some(match media.as_str() {
        "text/plain" if plain_utf8 => http::HeaderValue::from_static("text/plain;charset=UTF-8"),
        "text/html" if plain_utf8 => http::HeaderValue::from_static("text/html;charset=UTF-8"),
        _ => respond::soap_content_type(),
    })
}

impl ConnectionState {
    /// Relays `upstream`, the target's answer, to the client of this connection. Every
    /// combination of a TLS or sealed client and a TLS or sealed target goes through here: what
    /// differs is the [`Source`] the answer is read from and the [`Leg`] it is released on.
    pub(super) fn relay_answer(
        &self,
        upstream: Response<UpstreamBody>,
        request: AnswerRequest,
    ) -> Response<ResponseBody> {
        let (parts, body) = upstream.into_parts();
        let status = parts.status;
        let sealed_target = parts.extensions.get::<SealedAnswer>().copied();
        let announced_len = match sealed_target {
            Some(sealed) => sealed.announced_len,
            None => parts
                .headers
                .get(CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.trim().parse::<u64>().ok()),
        };

        // A 204 (what Windows answers to a cancel) has no body at all, sealed or not:
        // sealing nothing would advance the sequence numbers of one side only
        let sealable = request.sealing.is_some()
            && status != StatusCode::NO_CONTENT
            && status != StatusCode::NOT_MODIFIED
            && !http_body::Body::is_end_stream(&body);
        let source = if sealed_target.is_some() {
            Source::Messages(MessageSource::new(body).with_expected_len(announced_len))
        } else {
            Source::Frames(FrameSource::new(body).with_expected_len(announced_len))
        };
        let leg = match &request.sealing {
            Some((gss, protocol)) => Leg::Sealed(SealedLeg::new(GssSealer {
                gss: gss.clone(),
                protocol: *protocol,
            })),
            None => Leg::Plain(PlainLeg),
        };

        let mut builder = respond(status);
        match (&request.sealing, sealable) {
            (Some(_), true) => {
                if let Some(content_type) = leg.content_type() {
                    builder = builder.header(http::header::CONTENT_TYPE, content_type);
                }
            }
            (Some(_), false) => {}
            (None, _) => {
                // Only the content type of the target's answer reaches the client: the
                // headers are neither audited nor recorded, so nothing else may ride in them.
                // The length of the target's body means nothing here, as the relay may put
                // the target's Keepalive documents in front of it.
                if let Some(content_type) = content_type_of(&parts.headers) {
                    builder = builder.header(CONTENT_TYPE, content_type);
                }
            }
        }
        if let Some(value) = &request.mutual {
            builder = builder.header(WWW_AUTHENTICATE, value.as_str());
        }

        let session = request.session.clone();
        let info = request.info.clone();
        let request_xml = request.request_xml.clone();
        let mutual = request.mutual.clone();
        let sealing = request.sealing.clone();
        let forwarded_max_envelope_size = request.forwarded_max_envelope_size;
        let ctx = self.relay_context(&request);
        let named = named_shell(&request.info, &request.request_xml);
        let early_ctx = ctx.clone();
        let relayed = relay(
            ctx,
            source,
            leg,
            RelayRequest {
                named_shell: named.clone(),
                info: request.info,
                request_xml: request.request_xml,
                status: status.as_u16(),
                read_at: request.read_at,
                client: request.timers,
                forwarded_max_envelope_size: request.forwarded_max_envelope_size,
                connection: self.done.clone(),
                release_clock: Some(Box::new(self.activity.release_clock())),
            },
        );
        let stream = match relayed {
            Ok(stream) => stream,
            Err(error) => {
                // the answer is refused before its head is sent: the client is told so
                // with a fault, not with an aborted body
                warn!(%error, "The target's answer is not passed on");
                super::relay::undo_named_create(
                    &early_ctx,
                    &info,
                    named.as_deref(),
                    status.as_u16(),
                );
                let exchange = answer_exchange(
                    &ExchangeParts {
                        info: &info,
                        request_xml: &request_xml,
                        status: status.as_u16(),
                        held: &HeldBody::new(),
                        keepalives: &KeepaliveLog::default(),
                        forwarded_max_envelope_size,
                        fault: Some(format!("warpgate: answer refused: {error}")),
                    },
                    ExchangeMeta::default(),
                );
                let recorder = SessionRecorder::new(session.clone(), self.services.clone());
                let end = request.session_end;
                let observer = session.observer.clone();
                session.tasks.spawn(async move {
                    if recorder.record(exchange).await.is_err() {
                        observer.end_for_recording_failure(end.token());
                    }
                });
                return refused_answer(&info, sealing.as_ref(), mutual.as_deref());
            }
        };

        let stream = stream.map(|item| match item {
            Ok(bytes) => Ok(http_body::Frame::data(bytes)),
            Err(error) => Err(std::io::Error::from(error)),
        });
        if request.sealing.is_some() && !sealable {
            // Nothing to seal: the answer is empty, and the audit and the recording
            // still see it end
            debug!("The answer is empty and is audited without a body");
            session.tasks.spawn(async move {
                stream.collect::<Vec<_>>().await;
            });
            return builder.finish(empty_body());
        }
        let body: ResponseBody = StreamBody::new(stream).boxed_unsync();
        builder.finish(self.activity.guard(body).boxed_unsync())
    }

    fn relay_context(
        &self,
        request: &AnswerRequest,
    ) -> Arc<RelayCtx<ObserverAudit, SessionRecorder, DbState, TargetCompensator>> {
        let session = &request.session;
        let subject = session.observer.shared().subject();
        let who = ShellOwner {
            user: subject.user_id,
            target: subject.target_id,
        };
        let shared = session.observer.shared().clone();
        Arc::new(RelayCtx {
            audit: ObserverAudit::new(session.observer.clone(), session.tasks.clone()),
            record: SessionRecorder::new(session.clone(), self.services.clone()),
            state: self.state.clone(),
            compensate: TargetCompensator::new(session.clone(), self.services.clone()),
            who,
            subject,
            events: Arc::new(move |event| shared.emit(event)),
            permits: session.permits.clone(),
            commit_slots: session.commit_slots.clone(),
            session_end: request.session_end.clone(),
            session_tasks: session.tasks.clone(),
            runtime_tasks: self.background.clone(),
            limits: RelayLimits::default(),
        })
    }
}

/// What the client is told when the answer is refused before the head leaves: a fault, sealed
/// if the request was.
fn refused_answer(
    info: &RequestInfo,
    sealing: Option<&(Arc<std::sync::Mutex<GssConnection>>, SealProtocol)>,
    mutual: Option<&str>,
) -> Response<ResponseBody> {
    let new_id = uuid::Uuid::new_v4().to_string();
    let fault = respond::answer_refused_fault(info.message_id.as_deref(), &new_id);
    if let Some((gss, protocol)) = sealing {
        return sealed_response(
            gss,
            *protocol,
            StatusCode::INTERNAL_SERVER_ERROR,
            fault.as_bytes(),
            mutual,
        );
    }
    let mut builder = respond(StatusCode::INTERNAL_SERVER_ERROR)
        .header(http::header::CONTENT_TYPE, respond::SOAP_CONTENT_TYPE)
        .header(CONTENT_LENGTH, fault.len());
    if let Some(value) = mutual {
        builder = builder.header(WWW_AUTHENTICATE, value);
    }
    builder.finish(
        http_body_util::Full::new(Bytes::from(fault))
            .map_err(|never| match never {})
            .boxed_unsync(),
    )
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue};

    use super::*;

    #[test]
    fn a_sealed_target_is_given_the_room_its_framing_takes() {
        let empty = || {
            http_body_util::Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed()
        };
        let sealed = Source::Messages(MessageSource::new(empty()));
        let plain = Source::Frames(FrameSource::new(empty()));
        assert_eq!(
            sealed.framing_overhead(),
            crate::server::relay::SEAL_OVERHEAD as u64
        );
        assert_eq!(plain.framing_overhead(), 0);
    }

    #[test]
    fn the_client_is_sent_a_fixed_content_type_chosen_from_the_targets() {
        let mut headers = HeaderMap::new();
        headers.insert("x-leak", HeaderValue::from_static("secret"));
        for (said, sent) in [
            (
                "application/soap+xml;charset=UTF-8",
                "application/soap+xml;charset=UTF-8",
            ),
            ("Application/SOAP+xml", "application/soap+xml;charset=UTF-8"),
            ("text/plain; charset=utf-8", "text/plain;charset=UTF-8"),
            ("text/html", "text/html;charset=UTF-8"),
            (
                "application/soap+xml;charset=UTF-8;x=0123456789",
                "application/soap+xml;charset=UTF-8",
            ),
            (
                "text/plain;x=0123456789",
                "application/soap+xml;charset=UTF-8",
            ),
            ("garbage", "application/soap+xml;charset=UTF-8"),
        ] {
            headers.insert(CONTENT_TYPE, HeaderValue::from_str(said).unwrap());
            assert_eq!(
                content_type_of(&headers),
                Some(HeaderValue::from_static(sent)),
                "{said}"
            );
        }
        assert_eq!(content_type_of(&HeaderMap::new()), None);
        // an unknown media type, or one with a character that is not printable ASCII, is replaced
        for odd in ["application/x-evil", "text/html; x=\u{e9}"] {
            let mut headers = HeaderMap::new();
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_bytes(odd.as_bytes()).unwrap(),
            );
            assert_eq!(
                content_type_of(&headers),
                Some(respond::soap_content_type()),
                "{odd:?}"
            );
        }
    }

    #[test]
    fn a_create_names_its_shell_in_the_body_and_nowhere_else() {
        let xml = std::fs::read(format!(
            "{}/../warpgate-winrm-soap/tests/fixtures/lab_ps51_psrp_create_req.xml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let mut info = RequestInfo::default();
        info.action = Some("http://schemas.xmlsoap.org/ws/2004/09/transfer/Create".into());
        // the shape `on_request` makes of a real Create: no header id
        assert!(info.shell_id.is_none());
        let named = named_shell(&info, &xml).expect("the body names the shell");
        assert_eq!(named.len(), 36, "{named}");
        // a request that is no Create names nothing
        info.action =
            Some("http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive".into());
        assert_eq!(named_shell(&info, &xml), None);
    }
}
