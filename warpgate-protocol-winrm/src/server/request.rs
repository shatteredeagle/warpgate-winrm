//! One request on an authenticated connection: the body is read and unsealed,
//! audited, forwarded to the target, and the answer relayed.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, WWW_AUTHENTICATE};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body as _, Incoming};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, warn};
use warpgate_common::{Secret, TargetWinRmOptions};
use warpgate_core::Services;
use warpgate_core::logging::{WinRmAuditEvent, WinRmCredentialWipeReason};
use warpgate_winrm_gss::AuthScheme;
use warpgate_winrm_seal::{
    EncryptedContentType, Limits as SealLimits, Protocol as SealProtocol,
    is_encrypted_content_type, parse_body,
};
use warpgate_winrm_soap::{ParseError, clamp_max_envelope_size, split_documents_bounded};

use super::answer::AnswerRequest;
use super::auth::{SelectionError, interpret, parse_basic};
use super::connection::{ConnectionState, Credentials, GssConnection, InFlight, Phase};
use super::forward::{ForwardGuard, Landed, NoAnswer, REASON_SHELL_DISCONNECTED, forward_detached};
use super::negotiate::token_id;
use super::record::record_exchange;
use super::relay::{ClientTimers, HOLD_DEADLINE, MAX_HELD, Prepared, prepare_bounded};
use super::respond;
use super::response::{
    AbortConnection, BASIC_ON_PLAIN_HTTP, BODY_NOT_SEALABLE, ConnectionAborted, FinishResponse,
    PLAIN_NEEDS_SEALING, ResponseBody, audit_gate, audit_unavailable_response, challenge,
    empty_body, fault_response, plain, plain_close, plain_status, refusal_response,
    refusal_response_for, respond, sealed_response, session_ended,
};
use super::route::check_route;
use crate::audit::{HttpMeta, ParsedRequest, Refusal as AuditRefusal, RefusalKind, RequestInfo};
use crate::client::{self, AuthObserver, UpstreamClient, UpstreamRequest};
use crate::constants::MAX_REQUEST_BODY_BYTES;
use crate::correlator::{ObserverCell, ObserverPoisoned, RecordingFailed, WinRmTargetSession};
use crate::ephemeral::{CredentialCell, CredentialKey, EphemeralVault};
use crate::pending_receives::PendingReceive;
use crate::recording::Exchange;
use crate::state::{ShellAccess, ShellEffect, ShellOwner, StatePort};

/// A request body must arrive within this long once its headers did (a slow
/// sender would otherwise hold the connection and its buffer indefinitely).
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a request waits for room in the audit queue before it is refused.
const AUDIT_ROOM_WAIT: Duration = Duration::from_secs(3);

/// Sealed messages carry MIME framing and a GSS token besides the envelope.
const SEAL_OVERHEAD_BYTES: usize = 64 * 1024;

/// Whether the target answered with a challenge to Warpgate's stored credentials.
fn refuses_credentials(status: StatusCode) -> bool {
    status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN
}

/// The audit reason of a refusal of the supplied credential that came back unsealed on a sealed
/// link.
const REFUSED_UNSEALED_REASON: &str =
    "the target refused the supplied credential (the answer was not sealed)";

/// Opens a sealed request. Errors are the text for the client.
fn unseal_request(
    gss: &Arc<std::sync::Mutex<GssConnection>>,
    content_type: &str,
    body: &[u8],
    limit: usize,
) -> Result<(Vec<u8>, SealProtocol), &'static str> {
    let parsed = EncryptedContentType::parse(content_type)
        .map_err(|_| "unreadable message encryption content type\n")?;
    let Ok(mut gss) = gss.lock() else {
        return Err("the encrypted message could not be opened\n");
    };
    let gss = &mut *gss;
    let expected = match gss.scheme {
        AuthScheme::Negotiate => SealProtocol::Spnego,
        AuthScheme::Kerberos => SealProtocol::Kerberos,
    };
    if parsed.protocol != expected {
        return Err("the message encryption protocol does not match the login\n");
    }
    let limits = SealLimits {
        max_body_len: limit + SEAL_OVERHEAD_BYTES,
        // Windows may split one message into several pairs; the total is still bounded
        max_parts: 64,
        max_plaintext_len: limit,
    };
    let pairs = parse_body(body, &parsed.boundary, parsed.protocol, &limits)
        .map_err(|_| "the encrypted message is malformed\n")?;
    let mut plaintext = Vec::new();
    let count = pairs.len();
    for (index, pair) in pairs.iter().enumerate() {
        let opened =
            warpgate_winrm_gss::SealContext::unseal(&mut gss.ctx, pair.token, pair.ciphertext);
        match opened {
            Ok(opened) if opened.len() == pair.original_length => {
                plaintext.extend_from_slice(&opened)
            }
            other => {
                // framing sizes and GSS error kinds only, never message content
                warn!(
                    index,
                    count,
                    error = ?other.as_ref().err(),
                    opened = ?other.as_ref().ok().map(Vec::len),
                    token_len = pair.token.len(),
                    ciphertext_len = pair.ciphertext.len(),
                    original_length = pair.original_length,
                    head = %pair.token.iter().take(16).map(|byte| format!("{byte:02x}")).collect::<String>(),
                    "Unsealing failed"
                );
                return Err("the encrypted message could not be opened\n");
            }
        }
        if plaintext.len() > limit {
            return Err("the decrypted message is too large\n");
        }
    }
    Ok((plaintext, expected))
}

const BODY_TOO_LARGE: &str = "The request body is larger than this Warpgate accepts\n";
const BODY_UNREADABLE: &str = "The request body could not be read\n";
const BODY_TIMEOUT: &str = "The request body did not arrive in time\n";

fn declared_length(headers: &HeaderMap) -> Option<usize> {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse().ok())
}

/// Audits a request that was refused before it could be classified.
pub(super) fn audit_refusal(
    session: &WinRmTargetSession,
    http: &HttpMeta,
    length: usize,
    status: u16,
    reason: &'static str,
) {
    // the reason texts above end in a newline for the client; the audit
    // event carries the bare sentence
    session
        .observer
        .shared()
        .on_request_refused(http, length, status, reason.trim_end());
}

/// The `MaxEnvelopeSize` a forwarded request is lowered to: what Warpgate holds of an answer
/// less room for the framing around the message.
pub(super) const MAX_ENVELOPE_CLAMP: u64 = (MAX_HELD - 256 * 1024) as u64;
/// A request that announces less than this is forwarded as it is: one PowerShell output stream
/// is about 33 KB and Windows does not shrink it, so a lower limit fails the command instead of
/// shrinking the answer.
pub(super) const MAX_ENVELOPE_FLOOR: u64 = 64 * 1024;
const _: () = assert!(MAX_ENVELOPE_FLOOR < MAX_ENVELOPE_CLAMP);

/// The most documents one request body may hold (a `Cancel` and an `End` of one operation).
const MAX_REQUEST_DOCUMENTS: usize = 4;

const UTF16_INVALID: &str = "The request is not valid UTF-16\n";

/// Windows' own WS-Man tools (`winrm.cmd`, `Test-WSMan`, WMI over WS-Man) send UTF-16 with a
/// byte order mark. Warpgate audits and forwards UTF-8 only, so the body is converted before
/// anything reads it: what is audited is what the target is sent, and the target answers in
/// the encoding it was sent. XML declarations name the encoding, so they are rewritten.
pub(super) fn utf8_request(body: Bytes) -> Result<Bytes, &'static str> {
    let little = match body.get(..2) {
        Some([0xFF, 0xFE]) => true,
        Some([0xFE, 0xFF]) => false,
        _ => return Ok(body),
    };
    let payload = body.get(2..).unwrap_or_default();
    if payload.len() % 2 != 0 {
        return Err(UTF16_INVALID);
    }
    let units = payload.chunks_exact(2).map(|pair| {
        let pair = [
            pair.first().copied().unwrap_or_default(),
            pair.get(1).copied().unwrap_or_default(),
        ];
        if little {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    });
    let text: String = char::decode_utf16(units)
        .collect::<Result<_, _>>()
        .map_err(|_| UTF16_INVALID)?;
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find("<?xml") {
        let (before, from) = rest.split_at(at);
        out.push_str(before);
        // Only a declaration that opens a document is rewritten: at the start of the body, or
        // after the closing tag of the document before it. One inside a CDATA section or a
        // comment is data the client sent and is left as it is.
        let before_end = out.trim_end();
        let opens_document = before_end.is_empty() || before_end.ends_with("Envelope>");
        let declaration = opens_document
            && from
                .get(5..)
                .is_some_and(|after| after.chars().next().is_some_and(char::is_whitespace));
        match from.find("?>").filter(|_| declaration) {
            Some(end) => {
                out.push_str(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
                rest = from.get(end + 2..).unwrap_or_default();
            }
            None => {
                out.push_str("<?xml");
                rest = from.get(5..).unwrap_or_default();
            }
        }
    }
    out.push_str(rest);
    Ok(Bytes::from(out))
}

const CLAMP_UTF16: &str =
    "request is in UTF-16, which cannot be forwarded with a limited answer size";
const CLAMP_FAILED: &str = "request announces an answer size that cannot be limited";

/// A request body ready to be forwarded.
#[derive(Debug)]
pub(super) struct ClampedRequest {
    /// What the target is sent
    pub body: Bytes,
    /// The `MaxEnvelopeSize` that replaced a larger one, when the body was changed
    pub forwarded_max_envelope_size: Option<u32>,
}

/// Lowers the `MaxEnvelopeSize` of every document of `body` to [`MAX_ENVELOPE_CLAMP`]: the
/// target never answers with more than the client announced, so what it may announce is what
/// Warpgate can hold of the answer. Smaller values (the floor included) are left as they are,
/// and so is every other byte.
///
/// # Errors
///
/// The reason for the client when the body cannot be limited faithfully: it is not forwarded.
pub(super) fn clamp_request(body: &Bytes) -> Result<ClampedRequest, &'static str> {
    // The target answers in the encoding of the request, which the relay does not read
    if body.starts_with(&[0xFF, 0xFE]) || body.starts_with(&[0xFE, 0xFF]) {
        return Err(CLAMP_UTF16);
    }
    let unchanged = || ClampedRequest {
        body: body.clone(),
        forwarded_max_envelope_size: None,
    };
    let lowered = |bytes: Vec<u8>| ClampedRequest {
        body: Bytes::from(bytes),
        forwarded_max_envelope_size: u32::try_from(MAX_ENVELOPE_CLAMP).ok(),
    };
    let fail = |error: ParseError| {
        debug!(%error, "A request cannot have its MaxEnvelopeSize lowered");
        CLAMP_FAILED
    };

    let Some(documents) = split_documents_bounded(body, MAX_REQUEST_DOCUMENTS, body.len()) else {
        return Ok(
            match clamp_max_envelope_size(body, MAX_ENVELOPE_CLAMP).map_err(fail)? {
                Some(changed) => lowered(changed.into_owned()),
                None => unchanged(),
            },
        );
    };

    // Several documents: each is lowered on its own and the bytes between them are kept
    let base = body.as_ptr() as usize;
    let mut out = Vec::with_capacity(body.len());
    let mut cursor = 0usize;
    let mut any = false;
    for document in documents {
        let start = (document.as_ptr() as usize)
            .checked_sub(base)
            .ok_or(CLAMP_FAILED)?;
        out.extend_from_slice(body.get(cursor..start).ok_or(CLAMP_FAILED)?);
        match clamp_max_envelope_size(document, MAX_ENVELOPE_CLAMP).map_err(fail)? {
            Some(changed) => {
                any = true;
                out.extend_from_slice(&changed);
            }
            None => out.extend_from_slice(document),
        }
        cursor = start + document.len();
    }
    out.extend_from_slice(body.get(cursor..).ok_or(CLAMP_FAILED)?);
    Ok(if any { lowered(out) } else { unchanged() })
}

/// When a request was read, and the token of the session it belongs to.
#[derive(Clone, Copy)]
pub(super) struct Arrival<'a> {
    pub read_at: tokio::time::Instant,
    pub session_closed: &'a CancellationToken,
    /// `Disconnect` is refused (the target asks for its credential at connect)
    pub deny_disconnect: bool,
}

/// A request that was not audited, so it is not forwarded.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum RequestAborted {
    /// The session ended or its observer is unusable: the connection is closed.
    Ended,
    /// The request starts a command and its audit row could not be committed to the database
    /// in time: it is refused with a 503, and what the audit did to the shell state is undone.
    StartNotStored,
}

impl From<ObserverPoisoned> for RequestAborted {
    fn from(_: ObserverPoisoned) -> Self {
        Self::Ended
    }
}

/// How long the row of a command start may take to be committed before the command is refused.
const COMMAND_START_STORE_WAIT: Duration = Duration::from_secs(3);

/// Why the audit of a command start is undone, as the `WinRmRequestBlocked` row says it.
const START_NOT_STORED: AuditRefusal = AuditRefusal {
    kind: RefusalKind::Unauditable,
    status: 503,
    reason: "the audit log could not store the start of the command",
};

/// What is undone when a request that the observer let through is not forwarded after all: the
/// observer gives back what it held for the request and audits it as blocked. Armed while the
/// start row is being stored; when the request is dropped in that time (the client left) this
/// runs from a task, so that the slot of the decoder is not held for good.
struct UndoOnDrop {
    observer: ObserverCell,
    info: Option<RequestInfo>,
}

impl UndoOnDrop {
    const fn disarm(&mut self) -> Option<RequestInfo> {
        self.info.take()
    }
}

impl Drop for UndoOnDrop {
    fn drop(&mut self) {
        let (Some(info), Ok(runtime)) = (self.info.take(), tokio::runtime::Handle::try_current())
        else {
            return;
        };
        let observer = self.observer.clone();
        runtime.spawn(async move {
            let _ = observer
                .with(|observer| observer.on_request_not_forwarded(&info, &START_NOT_STORED))
                .await;
        });
    }
}

/// The request is a `Disconnect` of a shell on a target that asks for its credential: it is
/// audited as blocked and answered with a fault. Nothing reaches the shell state.
fn disconnect_refused(observer: &ObserverCell, parsed: &ParsedRequest) -> RequestInfo {
    let header = parsed.header();
    let mut info = RequestInfo::default();
    info.action = header.and_then(|h| h.action.clone());
    info.resource_uri = header.and_then(|h| h.resource_uri.clone());
    info.shell_id = parsed.shell_id().map(str::to_owned);
    info.message_id = header.and_then(|h| h.message_id.clone());
    let refusal = AuditRefusal {
        kind: RefusalKind::NotForwarded,
        status: 500,
        reason: respond::DISCONNECT_REFUSED_REASON,
    };
    let shared = observer.shared();
    shared.emit(WinRmAuditEvent::RequestBlocked {
        subject: shared.subject(),
        action: info.action.clone(),
        shell_id: info.shell_id.clone(),
        message_id: info.message_id.clone(),
        status: refusal.status,
        reason: refusal.reason,
    });
    info.refusal = Some(refusal);
    info
}

/// Classifies a request for the audit: it is parsed once, the shell state says what it knows
/// of the shell the request names, and the observer audits it with that as an argument. The
/// shell effects of the request go to the state from inside the observer's critical section.
///
/// A request that cannot be audited or checked for ownership is not forwarded: the state not
/// answering in time, and an observer that was left poisoned, both refuse it. The timers of the
/// request come back with it: they are counted from `read_at`.
pub(super) async fn audit_request<S: StatePort>(
    observer: &ObserverCell,
    state: &S,
    who: ShellOwner,
    allow_wmi: bool,
    http: &HttpMeta,
    body: &Bytes,
    arrival: Arrival<'_>,
) -> Result<(RequestInfo, ClientTimers), RequestAborted> {
    let Arrival {
        read_at,
        session_closed: closed,
        deny_disconnect,
    } = arrival;
    if observer.is_poisoned() {
        return Err(RequestAborted::Ended);
    }
    let parsed = ParsedRequest::parse(body.clone());
    let timers = ClientTimers::of_request(parsed.operation_timeout());
    // Before the observer sees it: a `Disconnect` it audited would mark the shell as one the
    // client left on purpose, and the end-of-session cleanup would leave it on the target
    if deny_disconnect
        && parsed
            .header()
            .and_then(|header| header.action.as_deref())
            .is_some_and(respond::is_disconnect_action)
    {
        return Ok((disconnect_refused(observer, &parsed), timers));
    }
    let access = match parsed.shell_id() {
        None => ShellAccess::UNKNOWN,
        Some(shell_id) => match prepare_bounded(state, who, Some(shell_id), read_at, &timers).await
        {
            Prepared::Ready(access) => access,
            Prepared::Unavailable { fault_not_before } => {
                warn!(shell_id, "The shell state could not be read for a request");
                if parsed.is_receive() {
                    // a client polls again at once: the answer to a long poll that was not
                    // forwarded is not sent before it is due, so that a state that fails at
                    // once does not make a loop of it
                    tokio::select! {
                        biased;
                        () = closed.cancelled() => return Err(RequestAborted::Ended),
                        () = tokio::time::sleep_until(fault_not_before) => {}
                    }
                }
                return Ok((observer.shared().on_state_unavailable(&parsed), timers));
            }
        },
    };
    let (mut info, start_rows) = observer
        .with(|observer| {
            observer.set_allow_wmi(allow_wmi);
            // the rows of the request are held back until it is known whether it goes out
            let ((info, effects), rows) = warpgate_core::logging::capture_audit_rows(|| {
                observer.on_request(parsed, http, &access)
            });
            state.enqueue(who, effects);
            if info.refusal.is_none() && rows.holds_command_start() {
                (info, Some(rows))
            } else {
                // not forwarded, or not a command start: queued, in order, as ever
                rows.release();
                (info, None)
            }
        })
        .await?;
    // A command is forwarded only when the row that says it was submitted is committed to the
    // database: the row is stored directly (not through the queue), and a request whose row is
    // not stored is refused with what the audit did for it undone
    if let Some(rows) = start_rows {
        let mut undo = UndoOnDrop {
            observer: observer.clone(),
            info: Some(info.clone()),
        };
        if rows
            .store_before_forwarding(COMMAND_START_STORE_WAIT)
            .await
            .is_err()
        {
            if let Some(info) = undo.disarm() {
                observer
                    .with(|observer| observer.on_request_not_forwarded(&info, &START_NOT_STORED))
                    .await?;
                // a command id the client chose is known to the shell state since the audit
                if let (Some(shell_id), Some(command_id)) = (&info.shell_id, &info.command_id)
                    && info.is_command()
                {
                    state.enqueue(
                        who,
                        vec![ShellEffect::CommandEnded {
                            shell_id: shell_id.clone(),
                            command_id: command_id.clone(),
                        }],
                    );
                }
            }
            return Err(RequestAborted::StartNotStored);
        }
        undo.disarm();
    }
    // A `Create` that names this id is refused until the answer to the `Delete` is done with
    if let Some(shell_id) = info.deleted_shell().map(str::to_owned) {
        info.hold_ending(state.ending(who, &shell_id));
    }
    Ok((info, timers))
}

/// Same Authorization value as the one the connection authenticated with?
fn same_credentials(stored: &Secret<String>, presented: &Secret<String>) -> bool {
    use subtle::ConstantTimeEq;
    stored
        .expose_secret()
        .as_bytes()
        .ct_eq(presented.expose_secret().as_bytes())
        .into()
}

/// Reads (and drops) what is left of a request that was answered without
/// being read, within the limits a request is read with, so that the
/// connection stays usable for the client's next request.
async fn drain_unread(body: Incoming, headers: &HeaderMap) {
    if body.is_end_stream() {
        return;
    }
    let Some(length) = declared_length(headers) else {
        return;
    };
    if length > DRAIN_LIMIT_BYTES {
        return;
    }
    let _ = tokio::time::timeout(
        DRAIN_TIMEOUT,
        Limited::new(body, DRAIN_LIMIT_BYTES).collect(),
    )
    .await;
}

/// The largest request that is read to the end to keep a connection alive
/// after an early answer (larger ones end the connection).
const DRAIN_LIMIT_BYTES: usize = 1024 * 1024;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a connection to the target was not made.
enum UpstreamUnavailable {
    /// Answered as it is
    Answer(Response<ResponseBody>),
    /// There is no credential to authenticate with: the client is told what to do about it
    Credential(respond::CredentialFault),
}

/// The name of the target of a session, as the person knows it.
fn who_target_name(session: &WinRmTargetSession) -> String {
    session.observer.shared().subject().target_name
}

/// The vault key of a session's user and target.
fn credential_key(observer: &ObserverCell) -> CredentialKey {
    let subject = observer.shared().subject();
    CredentialKey::new(subject.user_id.0, subject.target_id.0)
}

/// Whether `held` is the credential the user supplied last and it is still usable.
fn holds_current_credential(observer: &ObserverCell, held: &Arc<CredentialCell>) -> bool {
    EphemeralVault::global()
        .get(&credential_key(observer))
        .is_some_and(|current| Arc::ptr_eq(&current, held))
}

/// The target answered 401 or 403 to the password the user supplied. It is wiped at once and
/// never sent again (a retry would count against the account's lockout), and the audit log says
/// so. The vault forgets it here too, so that its housekeeping does not report it a second time.
///
/// `unsealed`: the target's answer was not sealed on a sealed link, so it may not be the
/// target's; the audit row says so (the wipe is the same, because a refusal cannot be told from a
/// forged one and a retry would count against the account).
fn target_refused_supplied(observer: &ObserverCell, cell: &Arc<CredentialCell>, unsealed: bool) {
    if !crate::lifecycle::reject_supplied(cell) {
        // another request of the session (or the cleanup) was refused first and has said so
        return;
    }
    let shared = observer.shared();
    let subject = shared.subject();
    let stats = cell.stats();
    shared.emit(WinRmAuditEvent::CredentialUsed {
        subject: subject.clone(),
        uses: stats.uses,
        upstream_connections: stats.upstream_connections,
        refusals: stats.refusals,
    });
    shared.emit(WinRmAuditEvent::CredentialWiped {
        subject: subject.clone(),
        reason: WinRmCredentialWipeReason::TargetRefused,
        // rejecting zeroizes at once, leases or not
        pending: false,
    });
    shared.emit(WinRmAuditEvent::CredentialRefused {
        session_id: warpgate_common::UserSessionId(subject.session_id),
        client_ip: None,
        user_id: subject.user_id,
        username: subject.username,
        target_name: subject.target_name,
        reason: if unsealed {
            REFUSED_UNSEALED_REASON
        } else {
            respond::CredentialFault::Refused.reason()
        },
        status: 500,
    });
    // a dead cell is dropped from the vault by a lookup
    let _ = EphemeralVault::global().get(&credential_key(observer));
}

/// A fault as the answer to a request: sealed when the request was.
fn soap_fault_answer(
    credentials: &Credentials,
    protocol: Option<SealProtocol>,
    mutual: Option<&str>,
    xml: String,
) -> Response<ResponseBody> {
    if let (Some(protocol), Credentials::Gss(gss)) = (protocol, credentials) {
        return sealed_response(
            gss,
            protocol,
            StatusCode::INTERNAL_SERVER_ERROR,
            xml.as_bytes(),
            mutual,
        );
    }
    fault_response(xml)
}

fn connect_failure_response(
    options: &TargetWinRmOptions,
    error: &client::WinRmClientError,
) -> Response<ResponseBody> {
    warn!(%error, host = %options.host, "Could not connect to the WinRM target");
    if matches!(error, client::WinRmClientError::PinMismatch(_)) {
        return plain(
            StatusCode::BAD_GATEWAY,
            "Warpgate refused the connection to the target: its TLS certificate is not the one pinned for it. Ask an administrator\n",
        );
    }
    plain(StatusCode::BAD_GATEWAY, "Could not connect to the target\n")
}

/// Connects to the target. A target that asks for its credential at connect is dialled with
/// the cell the user supplied (`held_before`: this connection had one before, so a missing one
/// has gone since).
/// Whether a request that cannot be sent for want of a credential leaves no row of its own.
///
/// Only a bare WS-Man `End` (it ends an operation the client started, names no shell or command,
/// and carries no data) on a target whose credential is gone or was never held on this node.
/// Forwarded, such a request writes no audit row either, and the target could do nothing with
/// it: PowerShell 7 sends one after the `Delete` of a shell, by when the user has withdrawn the
/// password. Everything else that is refused for want of a credential is audited as before, and so
/// is a `Cancel`, a request that names a shell, and a refusal because the target refused the
/// credential or the feature is off.
fn end_needs_no_row(info: &RequestInfo, why: respond::CredentialFault) -> bool {
    matches!(
        why,
        respond::CredentialFault::Gone | respond::CredentialFault::NotHeld
    ) && info.refusal.is_none()
        && info.shell_id.is_none()
        && info.command_id.is_none()
        && info
            .action
            .as_deref()
            .is_some_and(|action| action.ends_with("/wsman/End"))
}

async fn connect_upstream(
    options: &TargetWinRmOptions,
    services: &Services,
    session: &Arc<WinRmTargetSession>,
    held_before: bool,
) -> Result<UpstreamClient, UpstreamUnavailable> {
    // every Negotiate handshake with the target is audited, reconnects too
    let observer: AuthObserver = {
        let shared = session.observer.shared().clone();
        Arc::new(move |event| shared.on_target_authentication(&event))
    };
    if options.auth.ask_at_connect().is_some() {
        if !services
            .config
            .lock()
            .await
            .store
            .winrm
            .ask_at_connect_enabled
        {
            EphemeralVault::global().set_enabled(false);
            return Err(UpstreamUnavailable::Credential(
                respond::CredentialFault::Disabled,
            ));
        }
        let Some(cell) = EphemeralVault::global().get(&credential_key(&session.observer)) else {
            return Err(UpstreamUnavailable::Credential(if held_before {
                respond::CredentialFault::Gone
            } else {
                respond::CredentialFault::NotHeld
            }));
        };
        // a session of this user and target uses it: the vault keeps it while that lasts
        cell.mark_claimed();
        return UpstreamClient::connect_with_cell(options, cell, Some(observer))
            .await
            .map_err(|error| match error {
                client::WinRmClientError::NoCredential => {
                    UpstreamUnavailable::Credential(respond::CredentialFault::Gone)
                }
                error => UpstreamUnavailable::Answer(connect_failure_response(options, &error)),
            });
    }
    UpstreamClient::connect_observed(options, services, Some(observer))
        .await
        .map_err(|error| UpstreamUnavailable::Answer(connect_failure_response(options, &error)))
}

impl ConnectionState {
    pub(super) async fn handle(
        self: &Arc<Self>,
        request: Request<Incoming>,
    ) -> Result<Response<ResponseBody>, ConnectionAborted> {
        let _in_flight = InFlight::new(&self.activity);
        let scheme = request
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_whitespace().next())
            .map(str::to_owned);
        // which token it was, for telling a repeated login from a new one; only
        // worked out when it is going to be logged
        let token_tag = tracing::enabled!(tracing::Level::DEBUG)
            .then(|| {
                request
                    .headers()
                    .get(http::header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .filter(|value| !value.to_ascii_lowercase().starts_with("basic"))
                    .map(|value| {
                        token_id(value)
                            .iter()
                            .take(4)
                            .map(|byte| format!("{byte:02x}"))
                            .collect::<String>()
                    })
            })
            .flatten();
        let length = declared_length(request.headers());
        debug!(
            authorization = ?scheme,
            request_length = ?length,
            "Received a request"
        );
        let response = match self.handle_inner(request).await {
            Ok(response) | Err(response) => response,
        };
        if response.extensions().get::<AbortConnection>().is_some() {
            debug!(authorization = ?scheme, "Closing the connection without an answer");
            return Err(ConnectionAborted);
        }
        debug!(
            status = response.status().as_u16(),
            authorization = ?scheme,
            token_id = ?token_tag,
            request_length = ?length,
            "Answered a request"
        );
        Ok(response)
    }

    async fn handle_inner(
        self: &Arc<Self>,
        request: Request<Incoming>,
    ) -> Result<Response<ResponseBody>, Response<ResponseBody>> {
        let route = check_route(&request)?;
        let (parts, body) = request.into_parts();

        let presented_header = parts
            .headers
            .get(http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(|value| Secret::new(value.to_owned()));

        let mut phase = self.phase.lock().await;
        // Sent with the response of the request that completed a GSS login
        let mut mutual: Option<String> = None;

        // Authenticate the connection on its first credentialed request
        if !matches!(*phase, Phase::Authenticated(_)) {
            let step: Result<(), Response<ResponseBody>> = async {
                let Some(header) = presented_header.clone() else {
                    return Err(self.challenge_response());
                };
                let scheme = header
                    .expose_secret()
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                match scheme.as_str() {
                    "basic" => {
                        if !self.tls {
                            return Err(plain_status(
                                StatusCode::FORBIDDEN,
                                BASIC_ON_PLAIN_HTTP,
                                self.challenge_headers(),
                            ));
                        }
                        *phase = Phase::Anonymous;
                        let Some(decoded) = parts
                            .headers
                            .get(http::header::AUTHORIZATION)
                            .and_then(parse_basic)
                        else {
                            return Err(challenge());
                        };
                        let presented = match interpret(&decoded, route.target_name.as_deref()) {
                            Ok(presented) => presented,
                            Err(SelectionError::NoTarget) => {
                                debug!("No target named in the credentials or the path");
                                return Err(plain(
                                    StatusCode::FORBIDDEN,
                                    "No target selected: use user:target:password or /<target>/wsman\n",
                                ));
                            }
                            Err(SelectionError::Malformed) => return Err(challenge()),
                        };
                        let authenticated = self
                            .authenticate(
                                presented,
                                Credentials::Basic {
                                    header,
                                    validated: Instant::now(),
                                },
                                route.target_name.clone(),
                            )
                            .await
                            .map_err(refusal_response_for)?;
                        *phase = Phase::Authenticated(Box::new(authenticated));
                    }
                    "negotiate" | "kerberos" => {
                        mutual = Some(
                            self.negotiate_step(&mut phase, header.expose_secret(), &route)
                                .await?,
                        );
                        // The login request itself may carry no message
                        if body.is_end_stream() || declared_length(&parts.headers) == Some(0) {
                            let mut response = respond(StatusCode::OK).header(CONTENT_LENGTH, 0);
                            if let Some(value) = &mutual {
                                response = response.header(WWW_AUTHENTICATE, value.as_str());
                            }
                            return Err(response.finish(empty_body()));
                        }
                    }
                    _ => return Err(self.challenge_response()),
                }
                Ok(())
            }
            .await;
            if let Err(response) = step {
                // An answer given before the request was read makes hyper close
                // the connection unless the rest of it has already arrived, and
                // a client that sent a large body with its first, unauthenticated
                // request (Windows does, over TLS) then waits for its own
                // time-out before it dials again
                drain_unread(body, &parts.headers).await;
                return Err(response);
            }
        }

        let Phase::Authenticated(connection) = &mut *phase else {
            return Err(self.challenge_response());
        };

        // A client may log in again on a connection it has logged in on (Windows
        // does, with a fresh ticket and a new security context for what follows)
        if let (Credentials::Gss(gss), Some(header)) = (&connection.credentials, &presented_header)
        {
            let is_gss = {
                let word = header
                    .expose_secret()
                    .split_whitespace()
                    .next()
                    .unwrap_or_default();
                word.eq_ignore_ascii_case("negotiate") || word.eq_ignore_ascii_case("kerberos")
            };
            if is_gss {
                let gss = gss.clone();
                if let Some(value) = self
                    .reauthenticate(&gss, header.expose_secret(), connection.user_id)
                    .await?
                {
                    mutual = Some(value);
                }
            }
        }

        // Basic is sent every time; a different credential or path on this
        // connection is not served (reconnect to switch). A GSS login belongs
        // to the connection, whatever later requests carry.
        let credentials_match = match &connection.credentials {
            Credentials::Basic { header: stored, .. } => presented_header
                .as_ref()
                .is_some_and(|presented| same_credentials(stored, presented)),
            Credentials::Gss(_) => true,
        };
        if !(credentials_match && connection.path_target == route.target_name) {
            return Err(self.challenge_response());
        }
        if connection.session_closed.is_cancelled() {
            return Err(session_ended());
        }
        if let Credentials::Gss(gss) = &connection.credentials {
            let gss = gss.clone();
            let session_ref = connection.session_ref();
            if let Err(refused) = self
                .revalidate_connection(&gss, connection.user_id, &session_ref)
                .await
            {
                // answered before the body was read: see the drain after a refused login
                drain_unread(body, &parts.headers).await;
                return Err(refused);
            }
        }
        let user_id = connection.user_id;
        let session_ref = connection.session_ref();
        if let Credentials::Basic { header, validated } = &mut connection.credentials {
            if let Err(refused) = self
                .revalidate_basic(
                    user_id,
                    header,
                    validated,
                    route.target_name.as_deref(),
                    &session_ref,
                )
                .await
            {
                // answered before the body was read: see the drain after a refused login
                drain_unread(body, &parts.headers).await;
                return Err(refused);
            }
        }

        let session_closed = connection.session_closed.clone();
        let session_end = connection.session_end.clone();
        let session = connection.session.clone();
        let content_type = parts
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let encrypted = content_type
            .as_deref()
            .is_some_and(is_encrypted_content_type);
        // Windows also sends bare requests (no body) on a connection it has logged
        // in: nothing to forward or audit, and the answer is the same as to the
        // request that carried the login
        if !encrypted
            && matches!(connection.credentials, Credentials::Gss(_))
            && (body.is_end_stream() || declared_length(&parts.headers) == Some(0))
        {
            let mut response = respond(StatusCode::OK).header(CONTENT_LENGTH, 0);
            if let Some(value) = &mutual {
                response = response.header(WWW_AUTHENTICATE, value.as_str());
            }
            return Err(response.finish(empty_body()));
        }
        let mut http_meta = HttpMeta {
            method: parts.method.to_string(),
            path: parts.uri.path().to_owned(),
            // the client's own text goes into one audit row per refused request
            // and must not be as large as a header may be
            content_type: content_type.as_deref().map(super::auth::printable),
        };
        let limit = MAX_REQUEST_BODY_BYTES;

        if encrypted && !matches!(connection.credentials, Credentials::Gss(_)) {
            audit_refusal(&session, &http_meta, 0, 415, BODY_NOT_SEALABLE);
            return Err(plain(StatusCode::UNSUPPORTED_MEDIA_TYPE, BODY_NOT_SEALABLE));
        }
        if !encrypted && !self.tls {
            audit_refusal(&session, &http_meta, 0, 400, PLAIN_NEEDS_SEALING);
            return Err(plain_close(StatusCode::BAD_REQUEST, PLAIN_NEEDS_SEALING));
        }
        if let Err(reason) = respond::check_content_headers(&parts.headers, encrypted) {
            let length = declared_length(&parts.headers).unwrap_or_default();
            audit_refusal(&session, &http_meta, length, 415, reason);
            return Err(plain(StatusCode::UNSUPPORTED_MEDIA_TYPE, reason));
        }
        // What is read off the wire: a sealed message is a little larger than
        // the envelope it carries
        let wire_limit = if encrypted {
            limit + SEAL_OVERHEAD_BYTES
        } else {
            limit
        };
        // A declared length over the limit is refused without reading anything
        if let Some(length) = declared_length(&parts.headers)
            && length > wire_limit
        {
            audit_refusal(&session, &http_meta, length, 413, BODY_TOO_LARGE);
            return Err(plain(StatusCode::PAYLOAD_TOO_LARGE, BODY_TOO_LARGE));
        }
        let body = tokio::select! {
            biased;
            () = session_closed.cancelled() => {
                return Err(session_ended());
            }
            body = tokio::time::timeout(
                BODY_READ_TIMEOUT,
                Limited::new(body, wire_limit).collect(),
            ) => body,
        };
        let body = match body {
            Ok(Ok(collected)) => collected.to_bytes(),
            Ok(Err(error)) if error.is::<http_body_util::LengthLimitError>() => {
                debug!(%error, "The request body is over the limit");
                audit_refusal(&session, &http_meta, wire_limit, 413, BODY_TOO_LARGE);
                return Err(plain(StatusCode::PAYLOAD_TOO_LARGE, BODY_TOO_LARGE));
            }
            Ok(Err(error)) => {
                // a reset or truncated body: the length is not known, and it
                // is not a request that was too large
                debug!(%error, "Could not read the request body");
                audit_refusal(&session, &http_meta, 0, 400, BODY_UNREADABLE);
                return Err(plain_close(StatusCode::BAD_REQUEST, BODY_UNREADABLE));
            }
            Err(_) => {
                warn!(username = %connection.username, "The request body did not arrive in time");
                audit_refusal(&session, &http_meta, 0, 408, BODY_TIMEOUT);
                return Err(plain(StatusCode::REQUEST_TIMEOUT, BODY_TIMEOUT));
            }
        };

        // Unseal: from here on the request is plaintext XML, exactly what the
        // TLS listener would have received, and everything below treats it so
        let mut seal_protocol: Option<SealProtocol> = None;
        let body = if encrypted {
            let Credentials::Gss(gss) = &mut connection.credentials else {
                return Err(plain(StatusCode::UNSUPPORTED_MEDIA_TYPE, BODY_NOT_SEALABLE));
            };
            match unseal_request(
                gss,
                content_type.as_deref().unwrap_or_default(),
                &body,
                limit,
            ) {
                Ok((plaintext, protocol)) => {
                    seal_protocol = Some(protocol);
                    http_meta.content_type = Some(respond::SOAP_CONTENT_TYPE.to_owned());
                    Bytes::from(plaintext)
                }
                Err(reason) => {
                    // The sequence numbers may be out of step now: do not go on
                    warn!(username = %connection.username, reason, "Could not unseal a request");
                    audit_refusal(&session, &http_meta, body.len(), 400, reason);
                    return Err(plain_close(StatusCode::BAD_REQUEST, reason));
                }
            }
        } else {
            body
        };
        let body = match utf8_request(body) {
            Ok(body) => body,
            Err(reason) => {
                audit_refusal(&session, &http_meta, 0, 400, reason);
                return Err(plain(StatusCode::BAD_REQUEST, reason));
            }
        };

        // A request is audited before it is forwarded. Its rows wait in a bounded queue for the
        // database: when the queue stays full the request is refused rather than let in over the
        // bound. That bounds the backlog only. The row that says a command was submitted does not
        // wait in the queue: `audit_request` commits it to the database before the request is
        // let go on, and refuses the request when it cannot.
        audit_gate(AUDIT_ROOM_WAIT).await.inspect_err(|_| {
            error!(
                username = %connection.username,
                "The audit queue is full, a WinRM request is refused until the database catches up"
            );
        })?;

        // Audit first: what cannot be audited, or names someone else's shell,
        // is not forwarded and the target is not even dialled for it.
        let current = self.current_options(&session).await;
        let who = {
            let subject = session.observer.shared().subject();
            ShellOwner {
                user: subject.user_id,
                target: subject.target_id,
            }
        };
        let state = self.state.clone();
        let read_at = tokio::time::Instant::now();
        let (mut info, timers) = match audit_request(
            &session.observer,
            &state,
            who,
            current.allow_wmi,
            &http_meta,
            &body,
            Arrival {
                read_at,
                session_closed: &session_closed,
                deny_disconnect: current.auth.ask_at_connect().is_some(),
            },
        )
        .await
        {
            Ok(audited) => audited,
            Err(RequestAborted::Ended) => return Err(session_ended()),
            Err(RequestAborted::StartNotStored) => {
                error!(
                    username = %connection.username,
                    "The start of a command could not be stored in the audit log: the request is refused and not forwarded"
                );
                return Err(audit_unavailable_response());
            }
        };
        // what a refusal for the lack of a credential says, and to whom
        let fault_target = who_target_name(&session);
        let fault_relates = info.message_id.clone();
        let fault_mutual = mutual.clone();
        // The target is sent a request whose answer fits what is held of it
        let mut forwarded = None;
        if info.refusal.is_none() {
            match clamp_request(&body) {
                Ok(clamped) => forwarded = Some(clamped),
                Err(reason) => {
                    let refusal = AuditRefusal {
                        kind: RefusalKind::Unauditable,
                        status: 400,
                        reason,
                    };
                    let refused = info.clone();
                    let marked = refusal.clone();
                    if session
                        .observer
                        .with(move |observer| observer.on_request_not_forwarded(&refused, &marked))
                        .await
                        .is_err()
                    {
                        return Err(session_ended());
                    }
                    info.refusal = Some(refusal);
                }
            }
        }
        if let Some(refusal) = info.refusal.clone() {
            if self
                .record_refusal(&session, &session_closed, &info, &body, &refusal)
                .await
                .is_err()
            {
                return Err(session_ended());
            }
            // A real server ends the pending `Receive` of a shell it disconnects, and the
            // client waits for that: the refused `Disconnect` ends them too
            if let (true, Some(shell_id)) = (
                refusal.reason == respond::DISCONNECT_REFUSED_REASON,
                info.shell_id.as_deref(),
            ) {
                let ended = session.receives.end_shell(shell_id);
                debug!(
                    shell_id,
                    ended, "A refused Disconnect ended pending Receive requests"
                );
            }
            // A sealed request is refused with a sealed answer: a plaintext
            // one is a protocol error to the client, not a fault it can show
            if let (Some(protocol), Credentials::Gss(gss)) =
                (seal_protocol, &mut connection.credentials)
            {
                let new_id = uuid::Uuid::new_v4().to_string();
                let fault = respond::fault_for_refusal(
                    &refusal,
                    info.is_receive(),
                    info.message_id.as_deref(),
                    &new_id,
                );
                return Err(sealed_response(
                    gss,
                    protocol,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    fault.as_bytes(),
                    mutual.as_deref(),
                ));
            }
            return Err(refusal_response(
                &refusal,
                info.is_receive(),
                info.message_id.as_deref(),
            ));
        }
        let request_copy = body.clone();
        // From here the request has been audited: whatever ends it before the relay takes over
        // is closed by the guard
        let mut guard = ForwardGuard::new(&session, &self.services, &session_closed, &info, &body);
        let Some(ClampedRequest {
            body,
            forwarded_max_envelope_size,
        }) = forwarded
        else {
            return Err(session_ended());
        };

        // A `Receive` waits on the target until a `Disconnect` that is refused on another
        // connection ends it. It is registered before the target is dialled, which can take
        // seconds: a refusal in that time must find it.
        let poll = info
            .is_receive()
            .then_some(info.shell_id.as_deref())
            .flatten()
            .map(|shell_id| session.receives.register(shell_id));
        // The target as configured now, like the other protocols resolve it for
        // every request: `allow_wmi` applies to the next request, and a changed
        // address, credential, pin or TLS setting to the next connection
        let options = self.current_options(&session).await;
        if connection
            .upstream_options
            .as_ref()
            .is_some_and(|dialled| *dialled != options)
        {
            debug!("The target was edited: the next request dials it again");
            connection.upstream = None;
        }
        // A connection holding a credential that is no longer the one the user supplied last
        // (a new supply replaced it, or it was wiped) is dialled again with what is held now
        if options.auth.ask_at_connect().is_some()
            && connection
                .upstream
                .as_ref()
                .and_then(UpstreamClient::credential_cell)
                .is_none_or(|held| !holds_current_credential(&session.observer, held))
        {
            connection.upstream = None;
        }
        // the answer to a request that cannot be sent for want of a credential
        let credential_answer = |why: respond::CredentialFault, credentials: &Credentials| {
            let new_id = uuid::Uuid::new_v4().to_string();
            let xml =
                respond::credential_fault(why, &fault_target, fault_relates.as_deref(), &new_id);
            soap_fault_answer(credentials, seal_protocol, fault_mutual.as_deref(), xml)
        };
        if connection.upstream.is_none() {
            match connect_upstream(
                &options,
                &self.services,
                &session,
                connection.upstream_options.is_some(),
            )
            .await
            {
                Ok(client) => {
                    connection.upstream = Some(client);
                    connection.upstream_options = Some(options);
                }
                Err(UpstreamUnavailable::Answer(response)) => {
                    guard.fails("the target could not be reached");
                    return Err(response);
                }
                Err(UpstreamUnavailable::Credential(why)) => {
                    if end_needs_no_row(&info, why) {
                        // a bare `End` is not audited when it is forwarded either
                        debug!(
                            reason = why.reason(),
                            "A bare End of an operation is answered without the target"
                        );
                        guard.answered_quietly();
                    } else {
                        guard.fails(why.reason());
                    }
                    return Err(credential_answer(why, &connection.credentials));
                }
            }
        }
        if poll.as_ref().is_some_and(PendingReceive::is_ended) {
            // the shell was disconnected while the target was dialled: nothing is sent
            guard.fails(REASON_SHELL_DISCONNECTED);
            let new_id = uuid::Uuid::new_v4().to_string();
            let xml = respond::receive_disconnected_fault(fault_relates.as_deref(), &new_id);
            return Err(soap_fault_answer(
                &connection.credentials,
                seal_protocol,
                fault_mutual.as_deref(),
                xml,
            ));
        }
        // the credential this request is sent with, to be wiped when the target refuses it
        let ask_cell = connection
            .upstream
            .as_ref()
            .and_then(UpstreamClient::credential_cell)
            .cloned();

        let mut headers = HeaderMap::new();
        headers.insert(http::header::CONTENT_TYPE, respond::soap_content_type());
        let started = Instant::now();
        let upstream_id = connection.upstream.as_ref().map(UpstreamClient::conn_id);
        let log_message_id = info.message_id.clone();
        let log_action = info.action.clone();
        let log_shell = info.shell_id.clone();
        let log_command = info.command_id.clone();
        debug!(
            action = ?info.action,
            message_id = ?info.message_id,
            shell_id = ?info.shell_id,
            command_id = ?info.command_id,
            upstream = ?upstream_id,
            sealed = seal_protocol.is_some(),
            forwarded_max_envelope_size,
            "Forwarding a request to the target"
        );
        let username = connection.username.clone();
        let sealing = match (seal_protocol, &connection.credentials) {
            (Some(protocol), Credentials::Gss(gss)) => Some((gss.clone(), protocol)),
            _ => None,
        };
        let creates = info.is_create();
        guard.sending();
        let answer = AnswerRequest {
            session: session.clone(),
            session_end,
            info,
            request_xml: request_copy,
            forwarded_max_envelope_size,
            read_at,
            timers,
            mutual,
            sealing,
        };
        let request = UpstreamRequest { headers, body };
        let (upstream_response, mut guard, answer) = if creates {
            // What a `Create` makes on the target is made whether or not the client waits for
            // it: the send is not cancelled when the client leaves. Its answer is then read as
            // any other and the shell is deleted (see `Self::orphaned_forward`).
            let Some(client) = connection.upstream.take() else {
                guard.fails("the target could not be reached");
                return Err(plain(StatusCode::BAD_GATEWAY, "Upstream unavailable\n"));
            };
            let this = self.clone();
            let refused_cell = ask_cell.clone();
            let landing = forward_detached(
                &session.tasks,
                client,
                request,
                (guard, answer),
                HOLD_DEADLINE,
                move |(guard, answer), response| {
                    this.orphaned_forward(guard, answer, response, refused_cell.as_ref());
                },
            );
            // the guard and the answer's request are in the task: the session ending drops
            // only this wait, and the task closes the request as it ends
            let landed = tokio::select! {
                biased;
                () = session_closed.cancelled() => return Err(session_ended()),
                landed = landing => landed,
            };
            let Ok(Landed {
                upstream,
                result,
                held: (mut guard, answer),
            }) = landed
            else {
                return Err(plain(
                    StatusCode::BAD_GATEWAY,
                    "The target did not answer\n",
                ));
            };
            match result {
                Ok(response) => {
                    connection.upstream = Some(upstream);
                    (response, guard, answer)
                }
                Err(NoAnswer::Failed(client::WinRmClientError::NoCredential)) => {
                    // wiped between the lookup and the send: nothing went to the target
                    let why = respond::CredentialFault::Gone;
                    guard.fails(why.reason());
                    return Err(credential_answer(why, &connection.credentials));
                }
                Err(error) => {
                    guard.fails("the target did not answer");
                    warn!(%username, ?error, "Upstream request failed");
                    return Err(plain(
                        StatusCode::BAD_GATEWAY,
                        "The target did not answer\n",
                    ));
                }
            }
        } else {
            let Some(upstream) = connection.upstream.as_mut() else {
                guard.fails("the target could not be reached");
                return Err(plain(StatusCode::BAD_GATEWAY, "Upstream unavailable\n"));
            };
            let sent = tokio::select! {
                biased;
                () = session_closed.cancelled() => {
                    guard.fails("the session ended before the target answered");
                    return Err(session_ended());
                }
                sent = upstream.send(request) => sent,
                () = async {
                    match &poll {
                        Some(poll) => poll.ended().await,
                        None => std::future::pending().await,
                    }
                } => {
                    // What a real server answers to the pending `Receive` of a shell it
                    // disconnects: the client takes it for the end of its `Disconnect`. What the
                    // target had to say to it is lost to the decoder (the guard says so); the
                    // link to the target is dialled again.
                    connection.upstream = None;
                    guard.fails(REASON_SHELL_DISCONNECTED);
                    let new_id = uuid::Uuid::new_v4().to_string();
                    let xml = respond::receive_disconnected_fault(fault_relates.as_deref(), &new_id);
                    return Err(soap_fault_answer(
                        &connection.credentials,
                        seal_protocol,
                        fault_mutual.as_deref(),
                        xml,
                    ));
                }
            };
            match sent {
                Ok(response) => (response, guard, answer),
                Err(client::WinRmClientError::NoCredential) => {
                    // wiped between the lookup and the send: nothing went to the target
                    connection.upstream = None;
                    let why = respond::CredentialFault::Gone;
                    guard.fails(why.reason());
                    return Err(credential_answer(why, &connection.credentials));
                }
                Err(error) => {
                    // The link may be half dead; the next request dials again
                    connection.upstream = None;
                    guard.fails("the target did not answer");
                    warn!(%error, %username, "Upstream request failed");
                    return Err(plain(
                        StatusCode::BAD_GATEWAY,
                        "The target did not answer\n",
                    ));
                }
            }
        };
        debug!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            status = ?upstream_response.status(),
            action = ?log_action,
            message_id = ?log_message_id,
            shell_id = ?log_shell,
            command_id = ?log_command,
            upstream = ?upstream_id,
            "The target answered"
        );

        if refuses_credentials(upstream_response.status()) {
            if let Some(cell) = &ask_cell {
                // The user's own account: it is wiped now and never sent again, so that a
                // wrong password costs the account one attempt, not one per request
                let unsealed = upstream_response
                    .extensions()
                    .get::<client::UnsealedAnswer>()
                    .is_some();
                target_refused_supplied(&session.observer, cell, unsealed);
                connection.upstream = None;
                let why = respond::CredentialFault::Refused;
                guard.fails(why.reason());
                warn!(status = %upstream_response.status(), %username, "The target refused the supplied credential");
                return Err(credential_answer(why, &connection.credentials));
            }
            // Never relay the target's challenge: it concerns Warpgate's stored
            // credentials, not the client's
            guard.fails("the target refused the stored credentials");
            warn!(status = %upstream_response.status(), %username, "The target refused Warpgate's credentials");
            return Err(plain(
                StatusCode::BAD_GATEWAY,
                "The target refused the stored credentials\n",
            ));
        }
        drop(phase);

        guard.handed_over();
        Ok(self.relay_answer(upstream_response, answer))
    }

    /// The answer to a `Create` whose client left before it arrived. The target made a shell
    /// for it, so the answer is read, audited and recorded as any other, and relayed to nobody:
    /// the shell is deleted at once, as for a client that left while the answer was held.
    fn orphaned_forward(
        self: &Arc<Self>,
        mut guard: ForwardGuard,
        answer: AnswerRequest,
        response: Response<client::UpstreamBody>,
        supplied: Option<&Arc<CredentialCell>>,
    ) {
        if refuses_credentials(response.status()) {
            if let Some(cell) = supplied {
                let unsealed = response
                    .extensions()
                    .get::<client::UnsealedAnswer>()
                    .is_some();
                target_refused_supplied(&answer.session.observer, cell, unsealed);
                guard.fails(respond::CredentialFault::Refused.reason());
                return;
            }
            guard.fails("the target refused the stored credentials");
            return;
        }
        guard.handed_over();
        // dropping the body is the client leaving: the relay finishes the answer without it
        drop(self.relay_answer(response, answer));
    }
    /// Keeps a refused request in the recording, with what the client was told. `Err` when the
    /// recording failed and the session is being ended for it.
    async fn record_refusal(
        &self,
        session: &Arc<WinRmTargetSession>,
        closed: &CancellationToken,
        info: &RequestInfo,
        body: &Bytes,
        refusal: &AuditRefusal,
    ) -> Result<(), RecordingFailed> {
        let exchange = Exchange {
            time: Some(time::OffsetDateTime::now_utc()),
            action: info.action.clone(),
            resource_uri: info.resource_uri.clone(),
            shell_id: info.shell_id.clone(),
            command_id: info.command_id.clone(),
            request_xml: body.clone(),
            http_status: Some(refusal.status),
            fault: Some(format!("warpgate: {}", refusal.reason)),
            ..Exchange::default()
        };
        record_exchange(&self.services, session, closed, exchange).await
    }

    /// The options of the session's target as configured now (those the
    /// session was admitted with when the target cannot be read or is no
    /// longer a WinRM target). Looked up at most once a second per session.
    async fn current_options(&self, session: &Arc<WinRmTargetSession>) -> TargetWinRmOptions {
        session
            .options_now(self.services.config_provider.as_ref())
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::state::{EndingToken, StateFailed};

    fn fixture(name: &str) -> Bytes {
        Bytes::from(
            std::fs::read(format!(
                "{}/../warpgate-winrm-soap/tests/fixtures/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap(),
        )
    }

    fn cell() -> ObserverCell {
        ObserverCell::new(crate::audit::ExchangeObserver::new(
            crate::audit::SessionAuditContext {
                session_id: uuid::Uuid::nil(),
                user_id: warpgate_common::UserId(uuid::Uuid::nil()),
                username: "user".into(),
                target_id: warpgate_common::TargetId(uuid::Uuid::nil()),
                target_name: "target".into(),
                client_ip: None,
            },
        ))
    }

    fn observed(
        user: uuid::Uuid,
        target: uuid::Uuid,
    ) -> (ObserverCell, Arc<Mutex<Vec<WinRmAuditEvent>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let observer = ObserverCell::new(crate::audit::ExchangeObserver::with_sink(
            crate::audit::SessionAuditContext {
                session_id: uuid::Uuid::new_v4(),
                user_id: warpgate_common::UserId(user),
                username: "alice".into(),
                target_id: warpgate_common::TargetId(target),
                target_name: "srv1".into(),
                client_ip: None,
            },
            Box::new(move |event| sink.lock().unwrap().push(event)),
        ));
        (observer, events)
    }

    fn supplied(user: uuid::Uuid, target: uuid::Uuid) -> Arc<CredentialCell> {
        EphemeralVault::global()
            .put(
                CredentialKey::new(user, target),
                "winuser".into(),
                crate::ephemeral::EphemeralSecret::from_string("canary-pw:\"1".into()),
                Duration::from_secs(3600),
            )
            .unwrap()
            .cell
    }

    #[test]
    fn a_target_that_refuses_the_credential_has_it_wiped_once_and_audited() {
        let (user, target) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let (observer, events) = observed(user, target);
        let cell = supplied(user, target);
        assert!(cell.with_secret(|_| ()).is_some());

        target_refused_supplied(&observer, &cell, false);

        // not usable, not in the vault, so a second request has nothing to send
        assert!(cell.with_secret(|_| ()).is_none());
        assert!(cell.is_rejected());
        assert!(
            EphemeralVault::global()
                .get(&CredentialKey::new(user, target))
                .is_none()
        );
        let rows = format!("{:?}", events.lock().unwrap());
        assert!(rows.contains("CredentialWiped"), "{rows}");
        assert!(rows.contains("TargetRefused"), "{rows}");
        assert!(rows.contains("CredentialRefused"), "{rows}");
        assert!(!rows.contains("canary-pw"), "{rows}");

        // a second refusal (a concurrent request) writes nothing more
        let before = events.lock().unwrap().len();
        target_refused_supplied(&observer, &cell, false);
        assert_eq!(events.lock().unwrap().len(), before);
        assert!(!rows.contains("was not sealed"), "{rows}");
    }

    #[test]
    fn a_refusal_that_came_back_unsealed_says_so_in_the_audit_row_and_wipes_all_the_same() {
        let (user, target) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let (observer, events) = observed(user, target);
        let cell = supplied(user, target);
        target_refused_supplied(&observer, &cell, true);
        assert!(cell.is_rejected());
        let rows = format!("{:?}", events.lock().unwrap());
        assert!(rows.contains("TargetRefused"), "{rows}");
        assert!(rows.contains("the answer was not sealed"), "{rows}");
        assert!(!rows.contains("canary-pw"), "{rows}");
    }

    #[test]
    fn a_connection_keeps_only_the_credential_that_is_current() {
        let (user, target) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let (observer, _) = observed(user, target);
        let first = supplied(user, target);
        assert!(holds_current_credential(&observer, &first));
        // a new supply replaces it: a connection holding the old cell is dialled again
        let second = supplied(user, target);
        assert!(!holds_current_credential(&observer, &first));
        assert!(holds_current_credential(&observer, &second));
        EphemeralVault::global().remove(
            &CredentialKey::new(user, target),
            crate::ephemeral::WipeReason::Explicit,
        );
        assert!(!holds_current_credential(&observer, &second));
    }

    const DISCONNECT: &str = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Header><a:To>http://h:5986/wsman</a:To><w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/powershell/Microsoft.PowerShell</w:ResourceURI><a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo><a:Action s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Disconnect</a:Action><a:MessageID>uuid:11111111-1111-1111-1111-111111111111</a:MessageID><w:SelectorSet><w:Selector Name="ShellId">22222222-2222-2222-2222-222222222222</w:Selector></w:SelectorSet></s:Header><s:Body><rsp:Disconnect xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"/></s:Body></s:Envelope>"#;

    fn end_request(shell: Option<&str>) -> String {
        let selector = shell.map_or_else(String::new, |id| {
            format!(
                r#"<w:SelectorSet><w:Selector Name="ShellId">{id}</w:Selector></w:SelectorSet>"#
            )
        });
        format!(
            r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Header><a:To>http://h:5986/wsman</a:To><a:Action s:mustUnderstand="true">http://schemas.dmtf.org/wbem/wsman/1/wsman/End</a:Action><a:MessageID>uuid:11111111-1111-1111-1111-111111111111</a:MessageID>{selector}</s:Header><s:Body/></s:Envelope>"#
        )
    }

    async fn info_of(xml: String) -> RequestInfo {
        let (observer, _) = observed(uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let state =
            crate::state::LocalState::new(std::sync::Arc::new(crate::shells::ShellRegistry::new()));
        let who = ShellOwner {
            user: warpgate_common::UserId(uuid::Uuid::new_v4()),
            target: warpgate_common::TargetId(uuid::Uuid::new_v4()),
        };
        let closed = CancellationToken::new();
        audit_request(
            &observer,
            &state,
            who,
            false,
            &http(),
            &Bytes::from(xml),
            Arrival {
                read_at: tokio::time::Instant::now(),
                session_closed: &closed,
                deny_disconnect: true,
            },
        )
        .await
        .unwrap()
        .0
    }

    #[tokio::test]
    async fn a_bare_end_is_answered_without_a_row_only_when_the_credential_is_gone() {
        use respond::CredentialFault::{Disabled, Gone, NotHeld, Refused};
        let end = info_of(end_request(None)).await;
        assert!(end_needs_no_row(&end, Gone));
        assert!(end_needs_no_row(&end, NotHeld));
        // a target that refused the credential, or the feature being off, stays audited
        assert!(!end_needs_no_row(&end, Refused));
        assert!(!end_needs_no_row(&end, Disabled));
    }

    #[tokio::test]
    async fn requests_that_could_act_are_still_audited_when_the_credential_is_gone() {
        use respond::CredentialFault::Gone;
        // an End that names a shell
        let named = info_of(end_request(Some("22222222-2222-2222-2222-222222222222"))).await;
        assert!(!end_needs_no_row(&named, Gone));
        // a Disconnect, and any other shell request
        let disconnect = info_of(DISCONNECT.to_owned()).await;
        assert!(!end_needs_no_row(&disconnect, Gone));
        let cancel = info_of(end_request(None).replace("wsman/End", "wsman/Cancel")).await;
        assert!(!end_needs_no_row(&cancel, Gone));
    }

    fn http() -> HttpMeta {
        HttpMeta {
            method: "POST".into(),
            path: "/wsman".into(),
            content_type: None,
        }
    }

    #[tokio::test]
    async fn disconnect_of_an_ask_target_is_refused_before_the_shell_state_hears_of_it() {
        let (observer, events) = observed(uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let state =
            crate::state::LocalState::new(std::sync::Arc::new(crate::shells::ShellRegistry::new()));
        let who = ShellOwner {
            user: warpgate_common::UserId(uuid::Uuid::new_v4()),
            target: warpgate_common::TargetId(uuid::Uuid::new_v4()),
        };
        let body = Bytes::from_static(DISCONNECT.as_bytes());
        let closed = CancellationToken::new();
        let arrival = |deny_disconnect| Arrival {
            read_at: tokio::time::Instant::now(),
            session_closed: &closed,
            deny_disconnect,
        };
        let (info, _) = audit_request(&observer, &state, who, false, &http(), &body, arrival(true))
            .await
            .unwrap();
        let refusal = info.refusal.clone().expect("refused");
        assert_eq!(refusal.reason, respond::DISCONNECT_REFUSED_REASON);
        let answer = refusal_response(&refusal, false, info.message_id.as_deref());
        assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let rows = format!("{:?}", events.lock().unwrap());
        assert!(rows.contains("RequestBlocked"), "{rows}");

        // for a target that keeps its password the same request is not refused here
        let (observer, _) = observed(uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let (info, _) = audit_request(
            &observer,
            &state,
            who,
            false,
            &http(),
            &body,
            arrival(false),
        )
        .await
        .unwrap();
        assert_ne!(
            info.refusal.as_ref().map(|r| r.reason),
            Some(respond::DISCONNECT_REFUSED_REASON)
        );
    }

    #[test]
    fn the_no_credential_answer_is_a_500_fault_that_names_the_wrapper() {
        let xml = respond::credential_fault(
            respond::CredentialFault::NotHeld,
            "srv1",
            Some("uuid:1"),
            "m",
        );
        let response = fault_response(xml.clone());
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(xml.contains("Run Connect-WarpgateSession -Target srv1 and try again."));
    }

    /// Audits `body` as a request read now, on a session that is not ending.
    async fn audit<S: StatePort>(
        cell: &ObserverCell,
        state: &S,
        who: ShellOwner,
        allow_wmi: bool,
        http: &HttpMeta,
        body: &Bytes,
    ) -> Result<RequestInfo, RequestAborted> {
        audit_request(
            cell,
            state,
            who,
            allow_wmi,
            http,
            body,
            Arrival {
                read_at: tokio::time::Instant::now(),
                session_closed: &CancellationToken::new(),
                deny_disconnect: false,
            },
        )
        .await
        .map(|(info, _)| info)
    }

    fn who() -> ShellOwner {
        ShellOwner {
            user: warpgate_common::UserId(uuid::Uuid::nil()),
            target: warpgate_common::TargetId(uuid::Uuid::nil()),
        }
    }

    /// What the shell state does when asked.
    enum Prepare {
        Access(ShellAccess),
        Fail,
        Hang,
    }

    struct State {
        prepare: Prepare,
        prepared: Mutex<Vec<Option<String>>>,
        enqueued: Mutex<Vec<ShellEffect>>,
        /// Called with every `enqueue`
        on_enqueue: Box<dyn Fn() + Send + Sync>,
        marked: Mutex<Vec<String>>,
        released: Arc<AtomicUsize>,
    }

    impl State {
        fn new(prepare: Prepare) -> Self {
            Self {
                prepare,
                prepared: Mutex::new(Vec::new()),
                enqueued: Mutex::new(Vec::new()),
                on_enqueue: Box::new(|| {}),
                marked: Mutex::new(Vec::new()),
                released: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl StatePort for State {
        async fn prepare(
            &self,
            _who: ShellOwner,
            shell_id: Option<&str>,
        ) -> Result<ShellAccess, StateFailed> {
            self.prepared
                .lock()
                .unwrap()
                .push(shell_id.map(str::to_owned));
            match &self.prepare {
                Prepare::Access(access) => Ok(access.clone()),
                Prepare::Fail => Err(StateFailed),
                Prepare::Hang => std::future::pending().await,
            }
        }

        fn enqueue(&self, _who: ShellOwner, effects: Vec<ShellEffect>) {
            (self.on_enqueue)();
            self.enqueued.lock().unwrap().extend(effects);
        }

        async fn persist(
            &self,
            _who: ShellOwner,
            _effects: Vec<ShellEffect>,
        ) -> Result<(), StateFailed> {
            Ok(())
        }

        fn ending(&self, _who: ShellOwner, shell_id: &str) -> EndingToken {
            self.marked.lock().unwrap().push(shell_id.to_owned());
            let released = self.released.clone();
            EndingToken::new(move || {
                released.fetch_add(1, Ordering::SeqCst);
            })
        }
    }

    const OWNER: ShellAccess = ShellAccess {
        ownership: crate::state::Ownership::Owner,
        kind: None,
        ending: false,
    };

    /// The audit is what keeps a request from being forwarded unchecked: when
    /// the observer is unusable the request is refused, not defaulted.
    #[tokio::test]
    async fn a_poisoned_observer_refuses_the_request() {
        let cell = cell();
        let state = State::new(Prepare::Access(OWNER));
        let http = HttpMeta::default();
        let body = fixture("winrs_receive_req.xml");
        assert!(
            audit(&cell, &state, who(), false, &http, &body)
                .await
                .is_ok()
        );
        let _ = cell.with_blocking(|_| panic!("poison the observer")).await;
        assert!(matches!(
            audit(&cell, &state, who(), false, &http, &body).await,
            Err(RequestAborted::Ended)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_is_not_forwarded_when_the_state_cannot_say_whose_shell_it_is() {
        let cell = cell();
        let state = State::new(Prepare::Fail);
        let body = fixture("winrs_receive_req.xml");
        let info = audit(&cell, &state, who(), false, &HttpMeta::default(), &body)
            .await
            .unwrap();
        let refusal = info.refusal.expect("refused");
        assert_eq!(refusal.kind, crate::audit::RefusalKind::StateUnavailable);
        assert_eq!(refusal.status, 500);
        // the fault answers the request
        assert!(info.message_id.is_some());
        // asked for the shell the request names, once
        assert_eq!(state.prepared.lock().unwrap().len(), 1);
        assert!(state.enqueued.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_state_that_does_not_answer_in_time_refuses_the_request() {
        let cell = cell();
        let state = State::new(Prepare::Hang);
        // the client waits 0.2 s for an answer, so the state has 0.1 s
        let body = Bytes::from(
            String::from_utf8(fixture("winrs_receive_req.xml").to_vec())
                .unwrap()
                .replace("PT20S", "PT0.2S"),
        );
        let started = tokio::time::Instant::now();
        let info = audit(&cell, &state, who(), false, &HttpMeta::default(), &body)
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::from_millis(100));
        assert_eq!(
            info.refusal.map(|r| r.kind),
            Some(crate::audit::RefusalKind::StateUnavailable)
        );
    }

    #[tokio::test]
    async fn a_request_that_names_no_shell_does_not_ask_the_state() {
        let cell = cell();
        let state = State::new(Prepare::Fail);
        let info = audit(
            &cell,
            &state,
            who(),
            false,
            &HttpMeta::default(),
            &fixture("identify_req.xml"),
        )
        .await
        .unwrap();
        assert!(info.refusal.is_none());
        assert!(state.prepared.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_shell_a_create_chose_is_what_the_state_is_asked_about() {
        let cell = cell();
        let state = State::new(Prepare::Access(ShellAccess::UNKNOWN));
        let info = audit(
            &cell,
            &state,
            who(),
            false,
            &HttpMeta::default(),
            &fixture("lab_pypsrp_psrp_create_req.xml"),
        )
        .await
        .unwrap();
        assert!(info.refusal.is_none());
        assert_eq!(
            *state.prepared.lock().unwrap(),
            vec![Some("53B03B4E-009F-4455-B73D-66AD6096245B".to_owned())]
        );
        // a cmd Create names none
        let info = audit(
            &cell,
            &state,
            who(),
            false,
            &HttpMeta::default(),
            &fixture("lab_winrs_cmd_create_req.xml"),
        )
        .await
        .unwrap();
        assert!(info.refusal.is_none());
        assert_eq!(state.prepared.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_shell_is_marked_as_being_closed_while_its_delete_is_in_flight() {
        let cell = cell();
        let state = State::new(Prepare::Access(OWNER));
        let info = audit(
            &cell,
            &state,
            who(),
            false,
            &HttpMeta::default(),
            &fixture("winrs_delete_req.xml"),
        )
        .await
        .unwrap();
        assert!(info.refusal.is_none());
        assert_eq!(state.marked.lock().unwrap().len(), 1);
        assert_eq!(state.released.load(Ordering::SeqCst), 0);
        // copies of the request's information keep it, and the last one to go releases it
        let copy = info.clone();
        drop(info);
        assert_eq!(state.released.load(Ordering::SeqCst), 0);
        drop(copy);
        assert_eq!(state.released.load(Ordering::SeqCst), 1);
        // other requests are not marked
        let info = audit(
            &cell,
            &state,
            who(),
            false,
            &HttpMeta::default(),
            &fixture("winrs_receive_req.xml"),
        )
        .await
        .unwrap();
        assert_eq!(state.marked.lock().unwrap().len(), 1);
        drop(info);
    }

    #[tokio::test]
    async fn a_request_is_audited_once_whatever_the_state_says_of_the_shell() {
        let cell = cell();
        let state = State::new(Prepare::Access(OWNER));
        let info = audit(
            &cell,
            &state,
            who(),
            false,
            &HttpMeta::default(),
            &fixture("winrs_command_req.xml"),
        )
        .await
        .unwrap();
        assert!(info.refusal.is_none());
        // the effect of the request reached the state
        assert!(matches!(
            state.enqueued.lock().unwrap().as_slice(),
            [ShellEffect::Attach { .. }]
        ));
    }

    /// An observer whose events are audited for real (they become audit rows) and also kept.
    fn auditing_observer() -> (ObserverCell, Arc<Mutex<Vec<WinRmAuditEvent>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let kept = events.clone();
        let observer = ObserverCell::new(crate::audit::ExchangeObserver::with_sink(
            crate::audit::SessionAuditContext {
                session_id: uuid::Uuid::new_v4(),
                user_id: warpgate_common::UserId(uuid::Uuid::new_v4()),
                username: "alice".into(),
                target_id: warpgate_common::TargetId(uuid::Uuid::new_v4()),
                target_name: "srv1".into(),
                client_ip: None,
            },
            Box::new(move |event| {
                kept.lock().unwrap().push(event.clone());
                warpgate_core::logging::test_hooks::emit_as_audit_row(&event);
            }),
        ));
        (observer, events)
    }

    async fn migrated_database() -> sea_orm::DatabaseConnection {
        let db = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        db
    }

    /// The `Command` fixture, with a command id the client chose (so the shell state hears of it)
    fn command_with_id() -> Bytes {
        let xml = String::from_utf8(fixture("winrs_command_req.xml").to_vec()).unwrap();
        Bytes::from(xml.replace(
            "<rsp:CommandLine>",
            r#"<rsp:CommandLine CommandId="AAAAAAAA-0000-0000-0000-000000000001">"#,
        ))
    }

    async fn stored_rows(
        db: &sea_orm::DatabaseConnection,
    ) -> Vec<warpgate_db_entities::LogEntry::Model> {
        use sea_orm::EntityTrait;
        warpgate_db_entities::LogEntry::Entity::find()
            .all(db)
            .await
            .unwrap()
    }

    fn is_command_start(row: &warpgate_db_entities::LogEntry::Model) -> bool {
        row.values["_type"] == "WinRmCommandStarted1"
    }

    /// The row of a command start is committed by the time the audit hands the request back,
    /// which is before anything can forward it (the handler forwards only what comes back
    /// `Ok`). The handler itself needs a database-backed `Services` that no test here builds:
    /// the order inside it is checked in the source by
    /// `a_command_start_is_stored_before_the_request_can_be_forwarded` in `response.rs`.
    #[tokio::test]
    async fn the_start_row_of_a_command_is_committed_when_the_audit_returns() {
        let db = migrated_database().await;
        let _direct =
            warpgate_core::logging::test_hooks::use_database_for_command_starts(db.clone());
        let (observer, _) = auditing_observer();
        let state = State::new(Prepare::Access(OWNER));

        let info = audit(
            &observer,
            &state,
            who(),
            false,
            &HttpMeta::default(),
            &fixture("winrs_command_req.xml"),
        )
        .await
        .unwrap();

        assert!(info.refusal.is_none());
        let rows = stored_rows(&db).await;
        let starts: Vec<_> = rows.iter().filter(|row| is_command_start(row)).collect();
        assert_eq!(starts.len(), 1, "{rows:?}");
        assert_eq!(
            starts[0].values["message_id"],
            "uuid:e63711b5-bc62-4269-84c8-b6d52670c802"
        );
        // a request that starts nothing does not take this path
        let before = stored_rows(&db).await.len();
        audit(
            &observer,
            &state,
            who(),
            false,
            &HttpMeta::default(),
            &fixture("winrs_receive_req.xml"),
        )
        .await
        .unwrap();
        assert_eq!(stored_rows(&db).await.len(), before);
    }

    #[tokio::test]
    async fn a_command_whose_start_row_cannot_be_stored_is_refused_and_its_effects_undone() {
        let db = migrated_database().await;
        let _direct =
            warpgate_core::logging::test_hooks::use_database_for_command_starts(db.clone());
        let (observer, events) = auditing_observer();
        let state = State::new(Prepare::Access(OWNER));
        db.clone().close().await.unwrap();
        let refused_before = warpgate_core::logging::audit_start_rows_refused();

        let outcome = audit(
            &observer,
            &state,
            who(),
            false,
            &HttpMeta::default(),
            &command_with_id(),
        )
        .await;

        assert_eq!(outcome.unwrap_err(), RequestAborted::StartNotStored);
        assert_eq!(
            warpgate_core::logging::audit_start_rows_refused(),
            refused_before + 1
        );
        // what the audit did for the request was undone: the shell state was told the command
        // started and then that it ended
        let effects = state.enqueued.lock().unwrap();
        assert!(
            matches!(
                effects.as_slice(),
                [
                    ShellEffect::Attach { .. },
                    ShellEffect::CommandStarted { command_id: started, .. },
                    ShellEffect::CommandEnded { command_id: ended, .. },
                ] if started == ended
            ),
            "{effects:?}"
        );
        // and the audit says the request was not forwarded
        let events = events.lock().unwrap();
        assert!(
            events.iter().any(|event| matches!(
                event,
                WinRmAuditEvent::RequestBlocked { status: 503, reason, .. }
                    if *reason == START_NOT_STORED.reason
            )),
            "{events:?}"
        );
        // the answer is a 503 with a Retry-After, and nothing was forwarded: the handler returns it
        // in place of the request going on
        let answer = audit_unavailable_response();
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(answer.headers().contains_key(http::header::RETRY_AFTER));
    }

    #[tokio::test]
    async fn a_database_that_does_not_answer_refuses_the_command_after_three_seconds() {
        let db = migrated_database().await;
        let direct = warpgate_core::logging::test_hooks::use_database_for_command_starts(db);
        let (observer, events) = auditing_observer();
        let state = State::new(Prepare::Access(OWNER));
        direct.stall_inserts(true);
        tokio::time::pause();
        let started = tokio::time::Instant::now();

        let outcome = audit(
            &observer,
            &state,
            who(),
            false,
            &HttpMeta::default(),
            &fixture("winrs_command_req.xml"),
        )
        .await;

        assert_eq!(outcome.unwrap_err(), RequestAborted::StartNotStored);
        assert!(started.elapsed() >= COMMAND_START_STORE_WAIT);
        assert!(started.elapsed() < COMMAND_START_STORE_WAIT * 2);
        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|event| matches!(event, WinRmAuditEvent::RequestBlocked { status: 503, .. }))
        );
    }

    /// A client that leaves while the row is being stored must not leave the observer holding
    /// what the request held: the undo runs from a task when the request is dropped.
    #[tokio::test]
    async fn a_request_dropped_while_its_start_row_is_stored_is_undone() {
        let db = migrated_database().await;
        let direct = warpgate_core::logging::test_hooks::use_database_for_command_starts(db);
        let (observer, events) = auditing_observer();
        let state = Arc::new(State::new(Prepare::Access(OWNER)));
        direct.stall_inserts(true);
        let task = {
            let (observer, state) = (observer.clone(), state.clone());
            tokio::spawn(async move {
                let _ = audit(
                    &observer,
                    &*state,
                    who(),
                    false,
                    &HttpMeta::default(),
                    &fixture("winrs_command_req.xml"),
                )
                .await;
            })
        };
        // the audit is stored (stalled): it has not returned
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert!(!task.is_finished());
        task.abort();
        let _ = task.await;
        for _ in 0..200 {
            if events
                .lock()
                .unwrap()
                .iter()
                .any(|event| matches!(event, WinRmAuditEvent::RequestBlocked { status: 503, .. }))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!(
            "the dropped request was not undone: {:?}",
            events.lock().unwrap()
        );
    }

    /// The effects of a request are handed over from inside the observer's critical section:
    /// the observer is held while `enqueue` runs, and two requests never run it at once, so the
    /// order of the effects is the order in which the observer produced them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_effects_of_requests_reach_the_state_in_the_order_of_the_observer() {
        let cell = cell();
        let busy = Arc::new(AtomicBool::new(false));
        let overlaps = Arc::new(AtomicUsize::new(0));
        let held = Arc::new(AtomicUsize::new(0));
        let mut state = State::new(Prepare::Access(OWNER));
        state.on_enqueue = {
            let (cell, busy, overlaps, held) =
                (cell.clone(), busy.clone(), overlaps.clone(), held.clone());
            Box::new(move || {
                // the observer's lock is held by the caller
                if matches!(cell.try_with(|_| ()), Ok(None)) {
                    held.fetch_add(1, Ordering::SeqCst);
                }
                if busy.swap(true, Ordering::SeqCst) {
                    overlaps.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::yield_now();
                busy.store(false, Ordering::SeqCst);
            })
        };
        let state = Arc::new(state);
        let requests = [
            "winrs_command_req.xml",
            "winrs_receive_req.xml",
            "winrs_signal_req.xml",
            "winrs_delete_req.xml",
        ];
        let mut tasks = Vec::new();
        for n in 0..8 {
            let (cell, state) = (cell.clone(), state.clone());
            tasks.push(tokio::spawn(async move {
                for _ in 0..25 {
                    let body = fixture(requests[n % requests.len()]);
                    audit(&cell, &*state, who(), false, &HttpMeta::default(), &body)
                        .await
                        .unwrap();
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let enqueues = state.enqueued.lock().unwrap().len();
        assert!(enqueues >= 200);
        assert_eq!(overlaps.load(Ordering::SeqCst), 0);
        assert_eq!(held.load(Ordering::SeqCst), 200);
    }

    /// `winrs_receive_req.xml` announcing `value`.
    fn receive_announcing(value: &str) -> Bytes {
        let xml = String::from_utf8(fixture("winrs_receive_req.xml").to_vec()).unwrap();
        let xml = xml.replace(">153600<", &format!(">{value}<"));
        assert!(xml.contains(&format!(">{value}</w:MaxEnvelopeSize>")));
        Bytes::from(xml)
    }

    /// The `MaxEnvelopeSize` of the one document of `body`.
    fn announced(body: &[u8]) -> Option<u64> {
        ParsedRequest::parse(Bytes::copy_from_slice(body))
            .header()
            .and_then(|header| header.max_envelope_size)
    }

    #[test]
    fn the_clamp_leaves_the_floor_below_the_cap() {
        assert!(MAX_ENVELOPE_FLOOR < MAX_ENVELOPE_CLAMP);
        assert_eq!(MAX_ENVELOPE_CLAMP, 3_932_160);
        assert_eq!(MAX_ENVELOPE_FLOOR, 65_536);
    }

    #[test]
    fn a_value_above_the_clamp_is_lowered_and_nothing_else_changes() {
        for value in ["5000000", "3932161", "99999999999999999999999"] {
            let body = receive_announcing(value);
            let clamped = clamp_request(&body).unwrap();
            assert_eq!(
                announced(&clamped.body),
                Some(MAX_ENVELOPE_CLAMP),
                "{value}"
            );
            assert_eq!(clamped.forwarded_max_envelope_size, Some(3_932_160));
            let back = String::from_utf8(clamped.body.to_vec())
                .unwrap()
                .replace("3932160", value);
            assert_eq!(back.as_bytes(), &body[..], "{value}");
        }
    }

    #[test]
    fn values_up_to_the_clamp_are_forwarded_as_they_are() {
        // the floor, a value between it and the clamp, the clamp itself, and what stock
        // clients announce
        for value in ["65536", "100000", "153600", "512000", "3932160"] {
            let body = receive_announcing(value);
            let clamped = clamp_request(&body).unwrap();
            assert_eq!(clamped.body, body, "{value}");
            assert_eq!(clamped.forwarded_max_envelope_size, None, "{value}");
        }
    }

    #[test]
    fn values_below_the_floor_are_never_raised() {
        for value in ["20000", "8192", "5000", "65535", "0", "1"] {
            let body = receive_announcing(value);
            let clamped = clamp_request(&body).unwrap();
            assert_eq!(clamped.body, body, "{value}");
            assert_eq!(clamped.forwarded_max_envelope_size, None, "{value}");
        }
    }

    #[test]
    fn a_request_without_a_usable_value_is_forwarded_as_it_is() {
        let body = fixture("ps51_end_req.xml");
        assert_eq!(clamp_request(&body).unwrap().body, body);
        for value in ["lots", "", "-5", "1e7", "0x400000"] {
            let body = receive_announcing(value);
            let clamped = clamp_request(&body).unwrap();
            assert_eq!(clamped.body, body, "{value:?}");
            assert_eq!(clamped.forwarded_max_envelope_size, None);
        }
    }

    #[test]
    fn a_repeated_header_refuses_the_request() {
        let xml = String::from_utf8(receive_announcing("5000000").to_vec()).unwrap();
        let twice = xml.replace(
            "</env:Header>",
            "<w:MaxEnvelopeSize>1000</w:MaxEnvelopeSize></env:Header>",
        );
        assert_ne!(twice, xml, "the fixture has an envelope header");
        assert_eq!(
            clamp_request(&Bytes::from(twice)).unwrap_err(),
            CLAMP_FAILED
        );
    }

    fn as_utf16(text: &str, little: bool) -> Bytes {
        let mut out = if little {
            vec![0xFF, 0xFE]
        } else {
            vec![0xFE, 0xFF]
        };
        for unit in text.encode_utf16() {
            out.extend_from_slice(&if little {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            });
        }
        Bytes::from(out)
    }

    #[test]
    fn a_utf16_request_is_converted_before_it_is_read() {
        let plain = String::from_utf8(fixture("ps51_identify_req.xml").to_vec()).unwrap();
        let declared = format!("<?xml version=\"1.0\" encoding=\"UTF-16\"?>{plain}");
        let two = format!("{declared}\n{declared}");
        for little in [true, false] {
            for text in [plain.as_str(), declared.as_str(), two.as_str()] {
                let converted = utf8_request(as_utf16(text, little)).unwrap();
                let converted = String::from_utf8(converted.to_vec()).unwrap();
                assert!(!converted.contains("UTF-16") && !converted.contains('\u{FEFF}'));
                assert!(converted.contains("Identify"));
                let envelope = warpgate_winrm_soap::parse_envelope(
                    converted.as_bytes(),
                    &warpgate_winrm_soap::Limits::default(),
                );
                // the first document is an envelope the audit reads; a body of two is split
                // by the caller
                if text != two {
                    assert!(envelope.is_ok(), "{envelope:?}");
                }
            }
        }
        // characters outside ASCII survive
        let converted = utf8_request(as_utf16("<a>caf\u{e9} \u{1F600}</a>", true)).unwrap();
        assert_eq!(converted.as_ref(), "<a>caf\u{e9} \u{1F600}</a>".as_bytes());
        // a processing instruction that only starts like a declaration is not one
        let converted = utf8_request(as_utf16("<?xml-stylesheet x?><a/>", true)).unwrap();
        assert_eq!(converted.as_ref(), b"<?xml-stylesheet x?><a/>");
        // text that only looks like a declaration, in a CDATA section or a comment, is data
        let inner = r#"<a><![CDATA[<?xml version="1.0" encoding="UTF-16"?>]]><!-- <?xml version="1.0"?> --></a>"#;
        let converted = utf8_request(as_utf16(inner, true)).unwrap();
        assert_eq!(converted.as_ref(), inner.as_bytes());
        // UTF-8 is not touched
        let body = fixture("identify_req.xml");
        assert_eq!(utf8_request(body.clone()).unwrap(), body);
        // what is not UTF-16 is refused
        assert!(utf8_request(Bytes::from_static(&[0xFF, 0xFE, 0x41])).is_err());
        assert!(utf8_request(Bytes::from_static(&[0xFF, 0xFE, 0x00, 0xD8, 0x41, 0x00])).is_err());
    }

    #[test]
    fn a_utf16_body_refuses_the_request() {
        for mark in [[0xFF, 0xFE], [0xFE, 0xFF]] {
            let mut body = mark.to_vec();
            body.extend_from_slice(&receive_announcing("5000000"));
            assert_eq!(clamp_request(&Bytes::from(body)).unwrap_err(), CLAMP_UTF16);
        }
        // UTF-16 text, as such a client would send it
        let mut body = vec![0xFF, 0xFE];
        for unit in "<a/>".encode_utf16() {
            body.extend_from_slice(&unit.to_le_bytes());
        }
        assert!(clamp_request(&Bytes::from(body)).is_err());
    }

    #[test]
    fn a_utf8_byte_order_mark_is_kept() {
        let mut body = vec![0xEF, 0xBB, 0xBF];
        body.extend_from_slice(&receive_announcing("5000000"));
        let clamped = clamp_request(&Bytes::from(body)).unwrap();
        assert!(clamped.body.starts_with(&[0xEF, 0xBB, 0xBF]));
        assert_eq!(announced(&clamped.body[3..]), Some(MAX_ENVELOPE_CLAMP));
    }

    #[test]
    fn a_cancel_and_an_end_are_lowered_each_on_its_own() {
        let xml = String::from_utf8(fixture("ps51_cancel_end_req.xml").to_vec()).unwrap();
        let announce = |value: &str| {
            format!(
                "</a:To><w:MaxEnvelopeSize s:mustUnderstand=\"true\">{value}</w:MaxEnvelopeSize>"
            )
        };
        let join = |first: &str, second: &str| {
            let (cancel, end) = xml.split_once("</s:Envelope><s:Envelope").unwrap();
            let cancel = cancel.replacen("</a:To>", &announce(first), 1);
            let end = end.replacen("</a:To>", &announce(second), 1);
            Bytes::from(format!("{cancel}</s:Envelope>\r\n<s:Envelope{end}"))
        };
        let texts = |body: &Bytes| {
            let text = String::from_utf8(body.to_vec()).unwrap();
            text.split("</w:MaxEnvelopeSize>")
                .filter_map(|part| part.rsplit_once('>').map(|(_, value)| value.to_owned()))
                .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
                .collect::<Vec<_>>()
        };

        let both = join("5000000", "7000000");
        let clamped = clamp_request(&both).unwrap();
        assert_eq!(texts(&clamped.body), ["3932160", "3932160"]);
        assert_eq!(clamped.forwarded_max_envelope_size, Some(3_932_160));
        // what is between the documents is kept
        assert!(
            String::from_utf8(clamped.body.to_vec())
                .unwrap()
                .contains("</s:Envelope>\r\n<s:Envelope")
        );

        let one = join("5000000", "8192");
        assert_eq!(
            texts(&clamp_request(&one).unwrap().body),
            ["3932160", "8192"]
        );
        let other = join("100000", "5000000");
        assert_eq!(
            texts(&clamp_request(&other).unwrap().body),
            ["100000", "3932160"]
        );
        let none = join("100000", "8192");
        assert_eq!(clamp_request(&none).unwrap().body, none);

        // a repeated header in the second document refuses the whole body
        let twice = Bytes::from(
            String::from_utf8(both.to_vec())
                .unwrap()
                .replacen(
                    "<s:Body></s:Body></s:Envelope>",
                    "<s:Body/></s:Envelope>",
                    1,
                )
                .replace(
                    "</s:Header>",
                    &format!("{}</s:Header>", &announce("1")[7..]),
                ),
        );
        assert!(clamp_request(&twice).is_err());
    }

    /// What the target is sent is the clamped body, and what the exchange records is both
    /// the request as the client sent it and the value it was lowered to.
    #[tokio::test]
    async fn the_target_gets_the_clamped_value_and_the_metadata_both() {
        let sent = receive_announcing("5000000");
        let clamped = clamp_request(&sent).unwrap();
        let UpstreamRequest { body, .. } = UpstreamRequest {
            headers: HeaderMap::new(),
            body: clamped.body.clone(),
        };
        assert_eq!(announced(&body), Some(3_932_160));
        assert_eq!(announced(&sent), Some(5_000_000));
        let meta = crate::audit_port::ExchangeMeta {
            forwarded_max_envelope_size: clamped.forwarded_max_envelope_size,
            ..Default::default()
        };
        assert_eq!(meta.forwarded_max_envelope_size, Some(3_932_160));
    }

    /// A request that was audited and then refused for its size announcement is audited as
    /// blocked, and gives back what it held.
    #[tokio::test]
    async fn a_request_that_cannot_be_clamped_is_audited_as_blocked() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let events = events.clone();
            Box::new(move |event| events.lock().unwrap().push(event))
        };
        let cell = ObserverCell::new(crate::audit::ExchangeObserver::with_sink(
            crate::audit::SessionAuditContext {
                session_id: uuid::Uuid::nil(),
                user_id: warpgate_common::UserId(uuid::Uuid::nil()),
                username: "user".into(),
                target_id: warpgate_common::TargetId(uuid::Uuid::nil()),
                target_name: "target".into(),
                client_ip: None,
            },
            sink,
        ));
        let state = State::new(Prepare::Access(OWNER));
        let info = audit(
            &cell,
            &state,
            who(),
            false,
            &HttpMeta::default(),
            &receive_announcing("5000000"),
        )
        .await
        .unwrap();
        assert!(info.refusal.is_none());
        let refusal = AuditRefusal {
            kind: RefusalKind::Unauditable,
            status: 400,
            reason: CLAMP_FAILED,
        };
        cell.with(|observer| observer.on_request_not_forwarded(&info, &refusal))
            .await
            .unwrap();
        let events = events.lock().unwrap();
        assert!(events.iter().any(|event| matches!(
            event,
            warpgate_core::logging::WinRmAuditEvent::RequestBlocked { status: 400, reason, .. }
                if *reason == CLAMP_FAILED
        )));
    }

    #[test]
    fn same_credentials_compares_whole_values() {
        let a = Secret::new("Basic abc".to_owned());
        assert!(same_credentials(&a, &Secret::new("Basic abc".to_owned())));
        assert!(!same_credentials(&a, &Secret::new("Basic abd".to_owned())));
        assert!(!same_credentials(&a, &Secret::new("Basic ab".to_owned())));
    }
}
