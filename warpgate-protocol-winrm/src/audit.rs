//! Classification of WS-Man requests into audit events
//! ([`warpgate_core::logging::WinRmAuditEvent`]).
//!
//! The observer reads the cleartext SOAP envelopes with
//! `warpgate-winrm-soap`. It never changes what is forwarded. It does decide
//! whether a request may be forwarded at all ([`RequestInfo::refusal`]):
//!
//! - a request it cannot parse is refused (400) and audited as
//!   `WinRmUnknownRequest` with the reason. Warpgate is an audited bastion, so
//!   it does not pass on what it cannot read. This covers a body over the
//!   parser's limits, a DOCTYPE, nesting that is too deep, UTF-16 without a BOM
//!   or an encoding declaration other than UTF-8, and repeated elements
//!   (`Command`, `Action`, a `ShellId` selector...), for which parsers
//!   disagree about the winner, even when the repeat is empty, and lists past
//!   the item cap (more than 64 arguments);
//! - a request that is not a known kind of WS-Man request is refused the same way: one with no
//!   action or no resource URI, an action it does not know on a shell resource, a shell resource
//!   it does not know, or a response sent as a request. Only known actions are forwarded (and, for resources that are not shells, only
//!   where `allow_wmi` says so);
//! - a request naming a shell that the user did not create through Warpgate,
//!   and enumeration of the shell resources (which lists other users' shells),
//!   are refused and audited as `WinRmRequestBlocked` (see [`crate::shells`]);
//! - WMI/CIM and other requests on resources that are not shells, unless the target allows them
//!   (`allow_wmi`): refused with a WS-Man access denied fault and audited as `WinRmRequestBlocked`.
//!
//! Which event is emitted when:
//! - request `Create` of a shell: `WinRmShellOpened` on the response (the shell id is there)
//! - request `Command`: `WinRmCommandStarted` on the request, before it is forwarded. A
//!   PowerShell pipeline that does not fit in the request is audited again by the `Send` that
//!   completes it (`continuation`); `WinRmCommandAccepted` follows on the response when the
//!   client did not choose the command id
//! - `ReceiveResponse` in a terminal state: `WinRmCommandFinished`
//! - a SOAP fault or HTTP error answer: `WinRmRequestRejected`
//! - `Send` (input to a running command): `WinRmInputSent`, sizes only
//! - anything unplaceable, or refused as above: `WinRmUnknownRequest`
//! - WS-Man traffic that is not about shells (WMI/CIM `Get`/`Enumerate`/method calls) is
//!   refused (`WinRmRequestBlocked`) unless the target has `allow_wmi`, in which case it is
//!   forwarded with one `WinRmNonShellRequestAllowed` per request
//!
//! A command is audited when it is read, so one whose response never arrives is audited too.
//!
//! A request is parsed once ([`ParsedRequest`]); what the shell state port knows of the shell it
//! names ([`ShellAccess`]) is an argument of [`ExchangeObserver::on_request`], which returns what
//! the request changes about shells as [`ShellEffect`]s instead of writing them anywhere. An
//! answer held as chunks is audited by [`ResponseAudit`] in two passes: the first validates it
//! and digests it without touching the observer, the second runs under the observer and feeds
//! the PowerShell decoder.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use warpgate_common::{TargetId, UserId};
use warpgate_core::logging::{WinRmAuditEvent, WinRmAuditSubject};
use warpgate_db_entities::Parameters::WinRmCommandText;
use warpgate_winrm_psrp::Direction as PsrpDirection;
use warpgate_winrm_soap::{
    Envelope, Header, Limits, Operation, ParseError, ShellKind, StreamFacts, parse_envelope,
    split_documents,
};

use crate::psrp::{
    Finding, NO_PIPELINE, PsrpShells, TerminalChunk, check_creation, negotiated_compression,
    refusal_of,
};
use crate::redact;
use crate::state::{Ownership, ShellAccess, ShellEffect};

mod answer;
mod replay;

pub use answer::ResponseAudit;
pub use replay::AnswerHash;

/// Longest command line written to an audit event. Longer ones are cut at a
/// character boundary.
pub const MAX_AUDITED_COMMAND_CHARS: usize = 4096;

/// Cuts `command` to [`MAX_AUDITED_COMMAND_CHARS`] characters.
pub fn bound_command(command: &str) -> String {
    bound_command_text(command).0
}

/// `command` cut to [`MAX_AUDITED_COMMAND_CHARS`] characters, and whether it
/// was cut. A command that is too long first has its runs of whitespace
/// collapsed, so that padding in front of it cannot push it out of the
/// bounded text.
pub fn bound_command_text(command: &str) -> (String, bool) {
    if command.chars().count() <= MAX_AUDITED_COMMAND_CHARS {
        return (command.to_owned(), false);
    }
    let mut collapsed = String::new();
    let mut in_space = false;
    for c in command.trim().chars() {
        if c.is_whitespace() {
            if !in_space {
                collapsed.push(' ');
            }
            in_space = true;
        } else {
            collapsed.push(c);
            in_space = false;
        }
    }
    (
        collapsed.chars().take(MAX_AUDITED_COMMAND_CHARS).collect(),
        true,
    )
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

const STATE_URI_PREFIX: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/";

/// Who the observer audits for.
#[derive(Clone)]
pub struct SessionAuditContext {
    pub session_id: Uuid,
    pub user_id: UserId,
    pub username: String,
    pub target_id: TargetId,
    pub target_name: String,
    pub client_ip: Option<IpAddr>,
}

/// The HTTP side of a request, for `WinRmUnknownRequest`.
#[derive(Clone, Debug)]
pub struct HttpMeta {
    pub method: String,
    pub path: String,
    pub content_type: Option<String>,
}

impl Default for HttpMeta {
    fn default() -> Self {
        Self {
            method: "POST".into(),
            path: "/wsman".into(),
            content_type: None,
        }
    }
}

/// Why Warpgate refuses to forward a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalKind {
    /// The request cannot be audited: answered with a plain 400.
    Unauditable,
    /// The request names a shell the user did not create through Warpgate, or
    /// lists the shell resources: answered with a WS-Man fault that looks as if
    /// the shell does not exist.
    ShellNotOwned,
    /// The request names a shell that Warpgate has no usable record of (it
    /// expired, or is being closed): the same fault as for a shell of another
    /// user, but not a violation, so it is not alertable as one.
    ShellUnknown,
    /// A WMI/CIM or other non-shell WS-Man request to a target without
    /// `allow_wmi`: answered with a WS-Man access denied fault that says so.
    NonShellDenied,
    /// The shell state could not be read (or not in time): nothing is known about who owns
    /// the shell, so the request is not forwarded.
    StateUnavailable,
    /// A `Create` names the id of a shell that exists, or that is being closed.
    ShellExists,
    /// A `Create` of a PowerShell shell, or a request for one the decoder does not hold, while
    /// the observer decodes as many shells as it can.
    ShellLimit,
    /// A PowerShell request carries the continuation of a message whose start this node did not
    /// see (the message began on another node, or the request retries a continuation): its text
    /// cannot be audited whole, so it is refused. The session and the shell stay usable.
    ContinuationUnknown,
    /// The request carries something the audit cannot read in full (a PowerShell payload that
    /// is cut, corrupt, interleaved or not a pipeline it can interpret, or a WS-Man action it
    /// does not know): it is refused, with the reason, instead of being forwarded with a row
    /// that says less than what runs.
    Undecodable,
    /// The request was audited and then did not reach the target, or the target gave no answer
    /// to it.
    NotForwarded,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub kind: RefusalKind,
    pub status: u16,
    /// Fixed text, safe to show to the client and to log.
    pub reason: &'static str,
}

/// The most documents one body may hold when they are all cancellations.
const MAX_CANCEL_DOCUMENTS: usize = 4;

const fn parse_refusal(error: &ParseError) -> &'static str {
    match error {
        ParseError::TooLarge { .. } => "request body is larger than the audit parser accepts",
        ParseError::TooDeep { .. } => "request nests elements too deeply to audit",
        ParseError::TooManyElements { .. } => "request has too many elements to audit",
        ParseError::DocType => "request contains a DOCTYPE declaration",
        ParseError::BadEntity(_) => "request contains an unsupported entity reference",
        ParseError::BadEncoding => {
            "request is not UTF-8 (UTF-16 needs a byte order mark and no other declaration)"
        }
        ParseError::Xml(_) => "request is not well-formed XML",
        ParseError::Truncated => "request ends before all elements are closed",
        ParseError::NotAnEnvelope => "request body is not a SOAP envelope",
        ParseError::Duplicate(_) => "request repeats an element that must appear once",
        ParseError::TooManyItems { .. } => "request has more list items than the audit reads",
    }
}

/// What the observer made of a request. Keep it until the response is
/// observed and hand it back.
#[derive(Clone, Debug, Default)]
pub struct RequestInfo {
    pub action: Option<String>,
    pub resource_uri: Option<String>,
    pub shell_id: Option<String>,
    pub command_id: Option<String>,
    pub message_id: Option<String>,
    /// The client's WS-Man `SessionId`: Windows binds a PowerShell shell to it,
    /// so the cleanup of the shell has to use the same one.
    pub client_session_id: Option<String>,
    /// What kind of shell the request is for: as the shell state port knows it for a shell that
    /// exists, from the `ResourceUri` for a `Create`. `None` for a request that names no shell.
    pub shell_kind: Option<ShellKind>,
    pub known: bool,
    /// Set when the request must not be forwarded. The observer has already
    /// audited it.
    pub refusal: Option<Refusal>,
    pending: Pending,
    /// The slot of the decoder's shells that the request holds until its answer is audited,
    /// refused or lost.
    slot: Option<u64>,
    /// The mark that the shell is being closed, held while a `Delete` of it is in flight: it is
    /// released when the last copy of the request's information is dropped, which is when its
    /// answer was committed or lost.
    ending: Option<Arc<crate::state::EndingToken>>,
}

#[derive(Clone, Debug, Default)]
enum Pending {
    #[default]
    Nothing,
    ShellOpened {
        /// PowerShell shells: what the decoder needs from the Create request.
        psrp: Option<Box<PsrpCreate>>,
    },
    /// A `Command` that was forwarded: its answer says which id the target gave it.
    CommandStarted {
        kind: &'static str,
    },
    Receive,
    Send {
        streams: String,
        stream_count: usize,
        encoded_bytes: usize,
        end: bool,
    },
    Delete,
}

/// The parts of a PowerShell Create request that are decoded once the shell has an id.
#[derive(Clone, Debug)]
struct PsrpCreate {
    creation_xml: Option<String>,
    creation_truncated: bool,
    compression_type: Option<String>,
}

/// The request a PowerShell command was decoded from.
struct CommandSource<'a> {
    body: &'a [u8],
    message_id: Option<String>,
    /// The id the client chose, when it did
    command_id: Option<String>,
    /// The request is a `Send` that completes a message begun in the `Command` request
    continuation: bool,
}

/// What a `Command` request says of its text, as an audit row carries it.
#[derive(Default)]
struct CommandText {
    command: String,
    truncated: bool,
    /// Characters and hash of the whole text, when the parser had all of it
    length: Option<usize>,
    sha256: Option<String>,
}

impl CommandText {
    /// Length and hash are of the text as it is logged before the row bound, so that a redacted
    /// row does not carry the hash of what it redacted, and none when no text is logged or the
    /// parser cut it.
    fn of(policy: WinRmCommandText, full: &str, parser_cut: bool) -> Self {
        let shown = redact::present(policy, full);
        let identified = !parser_cut && !matches!(policy, WinRmCommandText::Off);
        let (command, cut) = bound_command_text(&shown);
        Self {
            command,
            truncated: cut || parser_cut,
            length: identified.then(|| shown.chars().count()),
            sha256: identified.then(|| sha256_hex(shown.as_bytes())),
        }
    }
}

impl RequestInfo {
    /// The shell that the request deletes, when it is a `Delete` that is forwarded.
    pub fn deleted_shell(&self) -> Option<&str> {
        match self.pending {
            Pending::Delete => self.shell_id.as_deref(),
            _ => None,
        }
    }

    /// Whether the request is a `Create`: when it is that of a shell, its answer names the shell
    /// the target made.
    pub fn is_create(&self) -> bool {
        self.action
            .as_deref()
            .is_some_and(|action| action.ends_with("/transfer/Create"))
    }

    /// Whether the request is a `Command` that is audited as started.
    pub const fn is_command(&self) -> bool {
        matches!(self.pending, Pending::CommandStarted { .. })
    }

    /// Whether the request is a `Receive`, the long poll that clients repeat.
    pub fn is_receive(&self) -> bool {
        self.action
            .as_deref()
            .is_some_and(|action| action.ends_with("/windows/shell/Receive"))
    }

    /// Holds `mark` until the request's answer is done with.
    pub fn hold_ending(&mut self, mark: crate::state::EndingToken) {
        self.ending = Some(Arc::new(mark));
    }

    pub fn unknown() -> Self {
        Self::default()
    }

    fn refused(refusal: Refusal) -> Self {
        Self {
            refusal: Some(refusal),
            ..Self::default()
        }
    }
}

/// What the decoder made of the streams of a `Send`.
#[derive(PartialEq, Eq)]
enum StreamsOutcome {
    Audited,
    ContinuationUnknown,
    Undecodable(&'static str),
}

type Sink = Box<dyn Fn(WinRmAuditEvent) + Send + Sync>;

/// Limits for the requests and answers the observer parses: the decoder needs the payload text
/// of PowerShell shells.
/// The most characters Windows takes for a command line (`CreateProcess`).
const MAX_COMMAND_LINE_CHARS: usize = 32_767;
const REFUSAL_COMMAND_LINE_TOO_LONG: &str = "the command line is longer than the 32,767 characters that Windows runs, it cannot be audited whole";

pub(crate) fn audit_limits() -> Limits {
    Limits {
        // a Windows command line is at most 32 767 characters, which is 128 KiB in UTF-8 at
        // the very most: a command or argument that the parser cuts is longer than any command
        // Windows runs
        max_command_len: 128 * 1024,
        max_streams: 16 * 1024,
        max_payload_len: 4 * 1024 * 1024,
        max_stream_data_len: 4 * 1024 * 1024,
        ..Limits::default()
    }
}

/// What the audit of a session needs and that no request has to wait for: who the session is,
/// where its events go, and what is audited about the target's own login. It is shared and
/// never locked.
pub struct ObserverShared {
    subject: WinRmAuditSubject,
    sink: Sink,
    /// When a refusal for an unavailable shell state was last audited, and how many were not
    /// since
    state_unavailable: std::sync::Mutex<StateUnavailableLimit>,
}

/// A client re-polls at once and a database that is down fails every time: one event for
/// this in [`STATE_UNAVAILABLE_EVENT_SPACING`], the others are counted.
#[derive(Default)]
struct StateUnavailableLimit {
    last: Option<std::time::Instant>,
    suppressed: u32,
}

/// The shortest time between two audited refusals for an unavailable shell state.
const STATE_UNAVAILABLE_EVENT_SPACING: std::time::Duration = std::time::Duration::from_secs(10);

/// The audit event for Warpgate's own login to a Negotiate target.
pub fn target_authentication_event(
    subject: &WinRmAuditSubject,
    event: &crate::client::TargetAuthEvent,
) -> WinRmAuditEvent {
    if let Some((host, port, mismatch)) = &event.pin_mismatch {
        return WinRmAuditEvent::CertificateMismatch {
            subject: subject.clone(),
            host: host.clone(),
            port: *port,
            presented_sha256: mismatch.actual.clone(),
            pinned_sha256: mismatch.expected.join(", "),
        };
    }
    WinRmAuditEvent::TargetAuthentication {
        subject: subject.clone(),
        mechanism: event.mechanism.clone(),
        kerberos_expected: event.kerberos_expected,
        ntlm_fallback: event.ntlm_fallback,
        failure: event.failure.clone(),
    }
}

impl ObserverShared {
    /// Who the observer audits for.
    pub fn subject(&self) -> WinRmAuditSubject {
        self.subject.clone()
    }

    pub(crate) fn emit(&self, event: WinRmAuditEvent) {
        (self.sink)(event);
    }

    /// Warpgate's own login to a Negotiate target (every connection to it,
    /// reconnects included).
    pub fn on_target_authentication(&self, event: &crate::client::TargetAuthEvent) {
        self.emit(target_authentication_event(&self.subject, event));
    }

    /// Audits a request that was refused before its body was read (too large,
    /// or an unsupported content type or encoding).
    pub fn on_request_refused(
        &self,
        http: &HttpMeta,
        body_length: usize,
        status: u16,
        reason: &'static str,
    ) -> Refusal {
        self.unknown(http, None, body_length, reason, Some(status));
        Refusal {
            kind: RefusalKind::Unauditable,
            status,
            reason,
        }
    }

    /// Audits a request that was not forwarded because the shell state could not be read, and
    /// returns what the caller needs to answer it.
    pub fn on_state_unavailable(&self, request: &ParsedRequest) -> RequestInfo {
        let header = request.header();
        let info = RequestInfo {
            action: header.and_then(|h| h.action.clone()),
            resource_uri: header.and_then(|h| h.resource_uri.clone()),
            shell_id: request.shell_id().map(str::to_owned),
            message_id: header.and_then(|h| h.message_id.clone()),
            refusal: Some(REFUSAL_STATE_UNAVAILABLE),
            ..RequestInfo::default()
        };
        let suppressed = {
            let mut limit = self
                .state_unavailable
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = std::time::Instant::now();
            if limit
                .last
                .is_some_and(|last| now.duration_since(last) < STATE_UNAVAILABLE_EVENT_SPACING)
            {
                limit.suppressed = limit.suppressed.saturating_add(1);
                None
            } else {
                limit.last = Some(now);
                Some(std::mem::take(&mut limit.suppressed))
            }
        };
        if let Some(suppressed) = suppressed {
            if suppressed > 0 {
                tracing::warn!(
                    suppressed,
                    "Requests were refused since the last audited one: the shell state is unavailable"
                );
            }
            self.blocked(&info, &REFUSAL_STATE_UNAVAILABLE);
        }
        info
    }

    fn blocked(&self, request: &RequestInfo, refusal: &Refusal) {
        self.emit(WinRmAuditEvent::RequestBlocked {
            subject: self.subject.clone(),
            action: request.action.clone(),
            shell_id: request.shell_id.clone(),
            message_id: request.message_id.clone(),
            status: refusal.status,
            reason: refusal.reason,
        });
    }

    fn client_left(&self, request: &RequestInfo) {
        self.emit(WinRmAuditEvent::ClientLeft {
            subject: self.subject.clone(),
            action: request.action.clone(),
            shell_id: request.shell_id.clone(),
        });
    }

    fn rejected(&self, request: &RequestInfo, status: u16, fault: Option<String>) {
        self.emit(WinRmAuditEvent::RequestRejected {
            subject: self.subject.clone(),
            action: request.action.clone(),
            shell_id: request.shell_id.clone(),
            status,
            fault,
        });
    }

    fn unknown(
        &self,
        http: &HttpMeta,
        action: Option<String>,
        body_length: usize,
        reason: &'static str,
        response_status: Option<u16>,
    ) {
        self.emit(WinRmAuditEvent::UnknownRequest {
            subject: self.subject.clone(),
            method: http.method.clone(),
            path: http.path.clone(),
            action,
            content_type: http.content_type.clone(),
            body_length,
            reason,
            response_status,
        });
    }
}

const REFUSAL_STATE_UNAVAILABLE: Refusal = Refusal {
    kind: RefusalKind::StateUnavailable,
    status: 500,
    reason: "the state of the shells is unavailable, the request cannot be checked",
};
const REFUSAL_SHELL_EXISTS: Refusal = Refusal {
    kind: RefusalKind::ShellExists,
    status: 500,
    reason: "a shell with this id exists or is being closed",
};
const REFUSAL_SHELL_LIMIT: Refusal = Refusal {
    kind: RefusalKind::ShellLimit,
    status: 500,
    reason: "too many PowerShell shells are open in this session, a new one cannot be audited",
};
const REFUSAL_CONTINUATION_UNKNOWN: Refusal = Refusal {
    kind: RefusalKind::ContinuationUnknown,
    status: 500,
    reason: "the request continues a PowerShell message whose start this node did not see, it cannot be audited",
};

/// A request, parsed once. The shell state port is asked about the shell it names before the
/// observer sees it, and the observer takes what it needs from this value: the body is not
/// parsed again.
pub struct ParsedRequest {
    xml: Bytes,
    parsed: Parsed,
}

enum Parsed {
    Envelope(Box<(Envelope, Operation)>),
    /// A `Cancel` and an `End` in one body (Windows' client does this): see
    /// [`cancel_and_end`].
    CancelAndEnd(Box<Header>),
    Unreadable(ParseError),
}

impl ParsedRequest {
    pub fn parse(xml: Bytes) -> Self {
        let limits = audit_limits();
        let parsed = match parse_request(&xml, &limits) {
            Ok(envelope) => {
                let operation = envelope.classify();
                Parsed::Envelope(Box::new((envelope, operation)))
            }
            Err(error) => match cancel_and_end(&xml, &limits) {
                Some(header) => Parsed::CancelAndEnd(Box::new(header)),
                None => Parsed::Unreadable(error),
            },
        };
        Self { xml, parsed }
    }

    /// The header of the request, when it could be read.
    pub fn header(&self) -> Option<&Header> {
        match &self.parsed {
            Parsed::Envelope(parsed) => Some(&parsed.0.header),
            Parsed::CancelAndEnd(header) => Some(header),
            Parsed::Unreadable(_) => None,
        }
    }

    /// The shell the request names, which the shell state port is asked about: the
    /// `ShellId` selector, or for a `Create` the id the client chose.
    pub fn shell_id(&self) -> Option<&str> {
        let Parsed::Envelope(parsed) = &self.parsed else {
            return None;
        };
        match &parsed.1 {
            Operation::ShellCreate(create) => create.shell_id.as_deref(),
            _ => parsed.0.header.shell_id(),
        }
    }

    /// The `OperationTimeout` the client sent, when it did.
    pub fn operation_timeout(&self) -> Option<std::time::Duration> {
        self.header().and_then(Header::operation_timeout_duration)
    }

    pub fn is_receive(&self) -> bool {
        matches!(
            &self.parsed,
            Parsed::Envelope(parsed) if matches!(parsed.1, Operation::Receive(_))
        )
    }

    pub const fn len(&self) -> usize {
        self.xml.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.xml.is_empty()
    }
}

/// The one call that reads a request's envelope.
fn parse_request(xml: &[u8], limits: &Limits) -> Result<Envelope, ParseError> {
    #[cfg(test)]
    PARSES.with(|count| count.set(count.get() + 1));
    parse_envelope(xml, limits)
}

#[cfg(test)]
thread_local! {
    /// Envelopes read by [`parse_request`] on this thread.
    static PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Windows' client cancels an outstanding operation with a `Cancel` and an `End` envelope back
/// to back in one POST body. That is not one parseable document, but it is harmless when every
/// piece parses on its own and is such a cancellation that names no shell. Anything else in a
/// multi-document body stays refused. The header of the first piece is returned.
fn cancel_and_end(xml: &[u8], limits: &Limits) -> Option<Header> {
    let pieces = split_documents(xml, MAX_CANCEL_DOCUMENTS)?;
    let mut first = None;
    for piece in pieces {
        let envelope = parse_request(piece, limits).ok()?;
        if envelope.header.shell_id().is_some() {
            return None;
        }
        match envelope.classify() {
            Operation::Unknown {
                action: Some(action),
            } if action.ends_with("/wsman/End") || action.ends_with("/wsman/Cancel") => {}
            _ => return None,
        }
        first.get_or_insert(envelope);
    }
    tracing::debug!("The client cancelled an outstanding WS-Man operation");
    Some(first?.header)
}

pub struct ExchangeObserver {
    command_text: WinRmCommandText,
    shared: Arc<ObserverShared>,
    subject: WinRmAuditSubject,
    client_ip: Option<IpAddr>,
    limits: Limits,
    /// The table the answer audit of the legacy relay writes to. The new answer audit and the
    /// request audit only return [`ShellEffect`]s.
    psrp: PsrpShells,
    /// The last fully recorded answer of each command, for recognising a repeated `Receive`
    replay: replay::ReplayGuard,
    /// Answers audited so far
    audit_seq: u64,
    /// The target's `allow_wmi`
    allow_wmi: bool,
}

impl ExchangeObserver {
    pub fn new(session: SessionAuditContext) -> Self {
        Self::with_sink(session, Box::new(|event| event.emit()))
    }

    /// An observer that hands its events to `sink` instead of the audit log.
    pub fn with_sink(session: SessionAuditContext, sink: Sink) -> Self {
        let subject = WinRmAuditSubject {
            session_id: session.session_id,
            user_id: session.user_id,
            username: session.username,
            target_id: session.target_id,
            target_name: session.target_name,
        };
        Self {
            command_text: WinRmCommandText::default(),
            shared: Arc::new(ObserverShared {
                subject: subject.clone(),
                sink,
                state_unavailable: std::sync::Mutex::default(),
            }),
            subject,
            client_ip: session.client_ip,
            limits: audit_limits(),
            psrp: PsrpShells::new(),
            replay: replay::ReplayGuard::default(),
            audit_seq: 0,
            allow_wmi: false,
        }
    }

    /// The part of the observer that needs no lock.
    pub fn shared(&self) -> Arc<ObserverShared> {
        self.shared.clone()
    }

    /// Who this observer audits for.
    pub fn subject(&self) -> WinRmAuditSubject {
        self.subject.clone()
    }

    /// The user and target whose shells this observer audits.
    pub const fn owner(&self) -> crate::state::ShellOwner {
        crate::state::ShellOwner {
            user: self.subject.user_id,
            target: self.subject.target_id,
        }
    }

    /// Lets WMI/CIM and other non-shell WS-Man requests through (the target's
    /// `allow_wmi`); each one is audited as `WinRmNonShellRequestAllowed`.
    /// Without it they are refused.
    #[must_use]
    pub const fn with_allow_wmi(mut self, allow: bool) -> Self {
        self.allow_wmi = allow;
        self
    }

    /// Follows an edit of the target's `allow_wmi` while the session lives.
    pub const fn set_allow_wmi(&mut self, allow: bool) {
        self.allow_wmi = allow;
    }

    /// What of a command's text the audit events carry (default: redacted).
    #[must_use]
    pub fn with_command_text(mut self, policy: WinRmCommandText) -> Self {
        self.command_text = policy;
        self.psrp.set_command_text(policy);
        self
    }

    fn emit(&self, event: WinRmAuditEvent) {
        self.shared.emit(event);
    }

    /// Terminal text of the PowerShell shells since the last call, for the terminal recordings.
    pub fn take_terminal(&mut self) -> Vec<TerminalChunk> {
        self.psrp.take_terminal()
    }

    fn emit_findings(
        &self,
        shell_id: Option<&str>,
        findings: Vec<Finding>,
        source: Option<&CommandSource<'_>>,
    ) {
        for finding in findings {
            let shell_id = shell_id.map(str::to_owned);
            let event = match finding {
                // a request that carries one is refused, never audited as findings
                Finding::ContinuationUnknown
                | Finding::Undecodable(_)
                | Finding::CommandPending => {
                    continue;
                }
                Finding::Command {
                    command_id,
                    command,
                    command_truncated,
                    command_length,
                    command_sha256,
                    payload_length,
                    payload_sha256,
                    script,
                } => {
                    let Some(source) = source else {
                        // only a request carries a command to the target
                        tracing::error!("A PowerShell command was decoded outside of a request");
                        continue;
                    };
                    WinRmAuditEvent::CommandStarted {
                        subject: self.subject.clone(),
                        shell_id,
                        command_id: source.command_id.clone().or(command_id),
                        kind: "powershell",
                        command,
                        command_truncated,
                        command_length,
                        command_sha256,
                        body_length: source.body.len(),
                        body_sha256: sha256_hex(source.body),
                        message_id: source.message_id.clone(),
                        continuation: source.continuation,
                        payload_length: Some(payload_length),
                        payload_sha256,
                        script: Some(script),
                    }
                }
                Finding::State {
                    command_id,
                    state,
                    error,
                    error_records,
                } => WinRmAuditEvent::PowerShellPipelineState {
                    subject: self.subject.clone(),
                    shell_id,
                    command_id,
                    state,
                    error,
                    error_records,
                },
                Finding::Note(note) => WinRmAuditEvent::PowerShellNote {
                    subject: self.subject.clone(),
                    shell_id,
                    command_id: None,
                    note,
                },
            };
            self.emit(event);
        }
    }

    /// Feeds the streams of a PowerShell `Send` or `Receive` to the decoder. `source` is the
    /// request when it is a `Send`: the pipeline it completes is audited as a continuation.
    fn psrp_streams(
        &mut self,
        shell_id: Option<&str>,
        resource_uri: Option<&str>,
        dir: PsrpDirection,
        streams: &[StreamFacts],
        total: usize,
        source: Option<&CommandSource<'_>>,
    ) -> StreamsOutcome {
        let Some(shell_id) = shell_id else {
            return StreamsOutcome::Audited;
        };
        let findings = self.psrp.streams(
            shell_id,
            resource_uri.unwrap_or_default(),
            dir,
            streams,
            total,
        );
        if findings.contains(&Finding::ContinuationUnknown) {
            // the request is refused: what else it carried never reaches the target. A note is
            // said once per shell, so the one this feed raised is not lost with the request.
            self.emit_notes(shell_id, findings);
            return StreamsOutcome::ContinuationUnknown;
        }
        if let Some(why) = refusal_of(&findings) {
            self.emit_notes(shell_id, findings);
            return StreamsOutcome::Undecodable(why);
        }
        self.emit_findings(Some(shell_id), findings, source);
        StreamsOutcome::Audited
    }

    /// Emits the notes among `findings`, whatever else they hold.
    fn emit_notes(&self, shell_id: &str, mut findings: Vec<Finding>) {
        findings.retain(|finding| matches!(finding, Finding::Note(_)));
        self.emit_findings(Some(shell_id), findings, None);
    }

    /// The client-to-server decoder of the shell a request named is dropped when that request
    /// was fed to it and then not delivered: the target does not hold what the decoder does, so
    /// a later fragment of the same message is refused instead of being audited as the text the
    /// target never ran. The user starts the message again.
    fn undelivered(&mut self, request: &RequestInfo) {
        // a shell the decoder does not hold has nothing to reset
        if let Some(shell_id) = request.shell_id.as_deref() {
            self.psrp.reset(shell_id, PsrpDirection::ClientToServer);
        }
    }

    /// Audits a PowerShell request that is refused because it continues a message that did not
    /// start on this node, and gives back the slot it held.
    fn refuse_continuation(&mut self, info: &mut RequestInfo) {
        self.refuse_decoded(info, REFUSAL_CONTINUATION_UNKNOWN);
    }

    /// Audits a PowerShell request that is refused because what it carries cannot be audited
    /// whole, and gives back the slot it held.
    fn refuse_undecodable(&mut self, info: &mut RequestInfo, reason: &'static str) {
        self.refuse_decoded(
            info,
            Refusal {
                kind: RefusalKind::Undecodable,
                status: 500,
                reason,
            },
        );
    }

    fn refuse_decoded(&mut self, info: &mut RequestInfo, refusal: Refusal) {
        self.undelivered(info);
        self.release_slot(info);
        info.slot = None;
        self.blocked(info, &refusal);
        info.refusal = Some(refusal);
        info.known = false;
    }

    /// The row of a command that was submitted: `kind` and `text` say what the request held of it.
    fn command_started(
        &self,
        info: &RequestInfo,
        kind: &'static str,
        text: CommandText,
        body: &[u8],
    ) -> WinRmAuditEvent {
        WinRmAuditEvent::CommandStarted {
            subject: self.subject.clone(),
            shell_id: info.shell_id.clone(),
            command_id: info.command_id.clone(),
            kind,
            command: text.command,
            command_truncated: text.truncated,
            command_length: text.length,
            command_sha256: text.sha256,
            body_length: body.len(),
            body_sha256: sha256_hex(body),
            message_id: info.message_id.clone(),
            continuation: false,
            payload_length: None,
            payload_sha256: None,
            script: None,
        }
    }

    /// Audits a request that was parsed by [`ParsedRequest::parse`]. `access` is what the shell
    /// state port knows of the shell the request names ([`ParsedRequest::shell_id`]). Returns
    /// what the audit learned and what the request changes about shells: the caller hands the
    /// effects to the state port from inside the same critical section, which keeps them in
    /// the order the observer produced them.
    pub fn on_request(
        &mut self,
        request: ParsedRequest,
        http: &HttpMeta,
        access: &ShellAccess,
    ) -> (RequestInfo, Vec<ShellEffect>) {
        let ParsedRequest { xml, parsed } = request;
        let (envelope, operation) = match parsed {
            Parsed::Envelope(parsed) => *parsed,
            Parsed::CancelAndEnd(header) => {
                let header = *header;
                return (
                    RequestInfo {
                        action: header.action,
                        resource_uri: header.resource_uri,
                        message_id: header.message_id,
                        known: true,
                        ..RequestInfo::default()
                    },
                    Vec::new(),
                );
            }
            Parsed::Unreadable(error) => {
                tracing::debug!(%error, client_ip = ?self.client_ip, "Unparseable WS-Man request");
                let reason = parse_refusal(&error);
                self.unknown(http, None, xml.len(), reason, Some(400));
                return (
                    RequestInfo::refused(Refusal {
                        kind: RefusalKind::Unauditable,
                        status: 400,
                        reason,
                    }),
                    Vec::new(),
                );
            }
        };
        if let Some(reason) = unlisted_request(&envelope.header, &operation) {
            tracing::debug!(reason, client_ip = ?self.client_ip, "Refused a WS-Man request");
            self.unknown(
                http,
                envelope.header.action.clone(),
                xml.len(),
                reason,
                Some(400),
            );
            return (
                RequestInfo::refused(Refusal {
                    kind: RefusalKind::Unauditable,
                    status: 400,
                    reason,
                }),
                Vec::new(),
            );
        }
        let mut effects = Vec::new();
        let header = &envelope.header;
        let mut info = RequestInfo {
            action: header.action.clone(),
            resource_uri: header.resource_uri.clone(),
            shell_id: header.shell_id().map(str::to_owned),
            command_id: None,
            message_id: header.message_id.clone(),
            client_session_id: header
                .session_id
                .as_deref()
                .map(|id| id.chars().take(128).collect()),
            shell_kind: match &operation {
                Operation::ShellCreate(create) => Some(create.kind.clone()),
                _ => access.kind.clone(),
            },
            known: true,
            refusal: None,
            pending: Pending::Nothing,
            slot: None,
            ending: None,
        };
        if let Some(refusal) = Self::refuse_shell_access(&info, &operation, access) {
            self.blocked(&info, &refusal);
            info.refusal = Some(refusal);
            info.known = false;
            return (info, effects);
        }
        if let Some(shell_id) = &info.shell_id
            && !matches!(operation, Operation::ShellCreate(_))
        {
            // the shell is in use by this session now (a Reconnect from a new
            // session moves it), which decides what a kill of a session cleans up
            effects.push(ShellEffect::Attach {
                shell_id: shell_id.clone(),
                session_id: self.subject.session_id,
                client_session_id: info.client_session_id.clone(),
            });
            if matches!(
                operation,
                Operation::Disconnect {
                    response: false,
                    ..
                }
            ) {
                effects.push(ShellEffect::Detach {
                    shell_id: shell_id.clone(),
                });
            }
        }
        let non_shell = is_non_shell_request(&operation, info.resource_uri.as_deref());
        if non_shell {
            if !self.allow_wmi {
                let refusal = Refusal {
                    kind: RefusalKind::NonShellDenied,
                    status: 500,
                    reason: "WMI/CIM and other non-shell WS-Man requests are refused for this target",
                };
                self.blocked(&info, &refusal);
                info.refusal = Some(refusal);
                info.known = false;
                return (info, effects);
            }
            self.emit(WinRmAuditEvent::NonShellRequestAllowed {
                subject: self.subject.clone(),
                action: info.action.clone(),
                resource_uri: info.resource_uri.clone(),
                message_id: info.message_id.clone(),
            });
        }
        if let Some(refusal) = self.refuse_powershell_shell(&mut info, &operation, access) {
            self.blocked(&info, &refusal);
            info.refusal = Some(refusal);
            info.known = false;
            return (info, effects);
        }
        match operation {
            Operation::ShellCreate(create) => {
                if create.kind.is_powershell() {
                    // what the Create carries to the runspace pool is checked before it is
                    // forwarded: a pipeline in it would run unaudited
                    let why = if envelope.truncated {
                        Some(
                            "the request was cut by the audit parser, the creationXml of the PowerShell shell cannot be audited whole",
                        )
                    } else {
                        create
                            .creation_xml
                            .as_deref()
                            .and_then(|xml| check_creation(xml, create.creation_xml_truncated))
                    };
                    if let Some(why) = why {
                        self.refuse_undecodable(&mut info, why);
                        return (info, effects);
                    }
                }
                info.pending = Pending::ShellOpened {
                    psrp: create.kind.is_powershell().then(|| {
                        Box::new(PsrpCreate {
                            creation_xml: create.creation_xml,
                            creation_truncated: create.creation_xml_truncated || envelope.truncated,
                            compression_type: create.compression_type,
                        })
                    }),
                };
            }
            Operation::Command(command) => {
                info.command_id.clone_from(&command.command_id);
                let kind = if command.psrp_opaque {
                    let mut findings = if envelope.truncated {
                        // the parser dropped something of the request (more Arguments than it
                        // keeps, for one): the pipeline may be in what it dropped
                        vec![Finding::Undecodable(
                            "the request was cut by the audit parser, a PowerShell pipeline in it cannot be audited whole",
                        )]
                    } else {
                        info.shell_id.as_deref().map_or_else(Vec::new, |shell_id| {
                            self.psrp.command(
                                shell_id,
                                info.resource_uri.as_deref().unwrap_or_default(),
                                info.command_id.as_deref(),
                                &command.arguments,
                                command.truncated,
                            )
                        })
                    };
                    // Windows puts the text of the first command here as well, which is as long
                    // as a script can be: it is not what is audited, the pipeline is
                    if command.command_text_cut
                        && let Some(shell_id) = info.shell_id.as_deref()
                    {
                        findings.extend(self.psrp.command_text_cut(shell_id));
                    }
                    if findings.contains(&Finding::ContinuationUnknown) {
                        if let Some(shell_id) = info.shell_id.as_deref() {
                            self.emit_notes(shell_id, findings);
                        }
                        self.refuse_continuation(&mut info);
                        return (info, effects);
                    }
                    if let Some(why) = refusal_of(&findings) {
                        if let Some(shell_id) = info.shell_id.as_deref() {
                            self.emit_notes(shell_id, findings);
                        }
                        self.refuse_undecodable(&mut info, why);
                        return (info, effects);
                    }
                    if findings
                        .iter()
                        .any(|f| matches!(f, Finding::Command { .. }))
                    {
                        let source = CommandSource {
                            body: &xml,
                            message_id: info.message_id.clone(),
                            command_id: info.command_id.clone(),
                            continuation: false,
                        };
                        self.emit_findings(info.shell_id.as_deref(), findings, Some(&source));
                        "powershell"
                    } else if findings.contains(&Finding::CommandPending) {
                        // the text is not complete in this request: a later `Send` says it
                        let row = self.command_started(&info, "psrp", CommandText::default(), &xml);
                        self.emit(row);
                        self.emit_findings(info.shell_id.as_deref(), findings, None);
                        "psrp"
                    } else {
                        // nothing the audit could read, and nothing that a later request can
                        // complete
                        if let Some(shell_id) = info.shell_id.as_deref() {
                            self.emit_notes(shell_id, findings);
                        }
                        self.refuse_undecodable(&mut info, NO_PIPELINE);
                        return (info, effects);
                    }
                } else {
                    let whole_line = command.command_line().unwrap_or_default();
                    // what Windows cannot run is not forwarded, and what the parser cut is
                    // longer than that: no command line is audited in part
                    if command.truncated || whole_line.chars().count() > MAX_COMMAND_LINE_CHARS {
                        self.refuse_undecodable(&mut info, REFUSAL_COMMAND_LINE_TOO_LONG);
                        return (info, effects);
                    }
                    let line = CommandText::of(self.command_text, &whole_line, false);
                    let row = self.command_started(&info, "cmd", line, &xml);
                    self.emit(row);
                    // the line as sent is audited as well: it is what runs, and it can hold
                    // more than the encoded script
                    if let Some(ps) = &command.decoded_powershell {
                        let text = CommandText::of(self.command_text, &ps.script, ps.truncated);
                        let row = self.command_started(&info, "powershell", text, &xml);
                        self.emit(row);
                        "powershell"
                    } else {
                        "cmd"
                    }
                };
                // a client that chose the id has it now, and may signal the command before any
                // answer; for the others the effect follows the answer, which names the id
                if let (Some(shell_id), Some(command_id)) = (&info.shell_id, &info.command_id) {
                    effects.push(ShellEffect::CommandStarted {
                        shell_id: shell_id.clone(),
                        command_id: command_id.clone(),
                    });
                }
                info.pending = Pending::CommandStarted { kind };
            }
            Operation::Receive(receive) => {
                info.command_id = receive.command_id;
                info.pending = Pending::Receive;
            }
            Operation::Signal(signal) => {
                if let (Some(shell_id), Some(command_id)) = (&info.shell_id, &signal.command_id) {
                    // whatever the client had begun to send for the command is not coming
                    self.psrp.end_command(shell_id, command_id);
                    effects.push(ShellEffect::CommandEnded {
                        shell_id: shell_id.clone(),
                        command_id: command_id.clone(),
                    });
                }
                info.command_id = signal.command_id;
            }
            Operation::Send(send) => {
                info.command_id = send.streams.iter().find_map(|s| s.command_id.clone());
                if send.kind.is_powershell() {
                    let (shell_id, uri) = (info.shell_id.clone(), info.resource_uri.clone());
                    let source = CommandSource {
                        body: &xml,
                        message_id: info.message_id.clone(),
                        command_id: info.command_id.clone(),
                        continuation: true,
                    };
                    match self.psrp_streams(
                        shell_id.as_deref(),
                        uri.as_deref(),
                        PsrpDirection::ClientToServer,
                        &send.streams,
                        send.streams_total,
                        Some(&source),
                    ) {
                        StreamsOutcome::Audited => {}
                        StreamsOutcome::ContinuationUnknown => {
                            self.refuse_continuation(&mut info);
                            return (info, effects);
                        }
                        StreamsOutcome::Undecodable(why) => {
                            self.refuse_undecodable(&mut info, why);
                            return (info, effects);
                        }
                    }
                }
                info.pending = Pending::Send {
                    streams: send
                        .streams
                        .iter()
                        .filter_map(|s| s.name.as_deref())
                        .collect::<Vec<_>>()
                        .join(" "),
                    stream_count: send.streams_total,
                    encoded_bytes: send.streams.iter().map(|s| s.data_len).sum(),
                    end: send.streams.iter().any(|s| s.end),
                };
            }
            Operation::Delete { .. } if !non_shell => {
                // the shell may outlive a Delete that fails; what was begun on it does not
                self.undelivered(&info);
                info.pending = Pending::Delete;
            }
            Operation::Disconnect {
                response: false, ..
            } => self.undelivered(&info),
            Operation::Connect {
                response: false,
                connect_xml,
                connect_xml_truncated,
                ..
            } => {
                // like the creationXml of a Create: a pipeline in it would run unaudited
                let why = if connect_xml_truncated {
                    Some(
                        "the connectXml of the request was cut by the audit parser, it cannot be audited whole",
                    )
                } else {
                    connect_xml
                        .as_deref()
                        .and_then(|xml| check_creation(xml, false))
                };
                if let Some(why) = why {
                    self.refuse_undecodable(&mut info, why);
                    return (info, effects);
                }
            }
            Operation::Generic(_) if !non_shell => {
                self.unknown(
                    http,
                    info.action.clone(),
                    xml.len(),
                    "WS-Man operation that is not a shell",
                    None,
                );
            }
            // Windows PowerShell cancels an outstanding Receive with this (it is
            // sent for every session it tears down), so it is not worth an event
            Operation::Unknown { action }
                if action
                    .as_deref()
                    .is_some_and(|action| action.ends_with("/wsman/End")) =>
            {
                tracing::debug!("The client cancelled an outstanding WS-Man operation");
            }
            Operation::Unknown { action } => {
                info.known = false;
                let cancellation = action
                    .as_deref()
                    .is_some_and(|action| action.ends_with("/wsman/Cancel"));
                // An action that is not a cancellation never gets here on a shell
                // resource: `unlisted_request` refused it before (400, no kill
                // effect). What is left is a cancellation, which carries no data and is
                // forwarded, with a row of its own.
                if !non_shell && cancellation {
                    self.unknown(http, action, xml.len(), "unrecognised WS-Man action", None);
                }
            }
            // Identify, Disconnect, Reconnect, Connect and responses carry
            // nothing worth an event of their own.
            _ => {}
        }
        (info, effects)
    }

    /// Decides whether a request may reach a shell: only the user who created
    /// it through Warpgate may name it, and the shell resources may not be
    /// enumerated (that lists other users' shells).
    fn refuse_shell_access(
        info: &RequestInfo,
        operation: &Operation,
        access: &ShellAccess,
    ) -> Option<Refusal> {
        const NOT_OWNED: Refusal = Refusal {
            kind: RefusalKind::ShellNotOwned,
            status: 500,
            reason: "the shell was not created by this user through Warpgate",
        };
        if matches!(operation, Operation::ShellCreate(_)) {
            return None;
        }
        if info.shell_id.is_some() {
            match access.ownership {
                Ownership::Owner => {}
                Ownership::NotOwner => return Some(NOT_OWNED),
                Ownership::Unknown => {
                    return Some(Refusal {
                        kind: RefusalKind::ShellUnknown,
                        reason: "the shell is not known to Warpgate",
                        ..NOT_OWNED
                    });
                }
            }
        }
        if let Operation::Generic(generic) = operation
            && !generic.response
            && generic
                .resource_uri
                .as_deref()
                .is_some_and(is_shell_collection)
        {
            return Some(Refusal {
                reason: "shells cannot be listed or read through Warpgate",
                ..NOT_OWNED
            });
        }
        None
    }

    /// The limits of PowerShell shells. A `Create` of any kind that names the id of a shell that
    /// exists or is being closed is refused; a `Create` of a PowerShell shell, and a request for one that
    /// the decoder does not hold, hold a slot of the decoder's shells until the answer is
    /// audited, and are refused when there is none. The kind comes from what the state port
    /// knows of the shell, or from the `ResourceUri` of the `Create`, never from the request of
    /// an existing shell.
    fn refuse_powershell_shell(
        &mut self,
        info: &mut RequestInfo,
        operation: &Operation,
        access: &ShellAccess,
    ) -> Option<Refusal> {
        // whatever the kind of the shell: a command shell's `Create` may name an id as well,
        // and the id of somebody else's shell must not be named by anyone
        if let Operation::ShellCreate(create) = operation
            && create.shell_id.is_some()
            && (access.ownership != Ownership::Unknown || access.ending)
        {
            return Some(REFUSAL_SHELL_EXISTS);
        }
        let named = match operation {
            Operation::ShellCreate(create) if create.kind.is_powershell() => {
                create.shell_id.as_deref()
            }
            _ if info.shell_id.is_some()
                && access.kind.as_ref().is_some_and(ShellKind::is_powershell) =>
            {
                info.shell_id.as_deref()
            }
            _ => return None,
        };
        match self.psrp.reserve(named) {
            Some(slot) => {
                info.slot = Some(slot);
                None
            }
            None => Some(REFUSAL_SHELL_LIMIT),
        }
    }

    /// Gives back the slot the request held.
    fn release_slot(&mut self, request: &RequestInfo) {
        if let Some(slot) = request.slot {
            self.psrp.release(slot);
        }
    }

    /// A request that was audited cannot be forwarded as it is (its `MaxEnvelopeSize` cannot be
    /// lowered): gives back what it held and audits it as blocked.
    pub fn on_request_not_forwarded(&mut self, request: &RequestInfo, refusal: &Refusal) {
        self.undelivered(request);
        self.release_slot(request);
        self.blocked(request, refusal);
    }

    /// The request was sent to the target and the client left before the answer was
    /// delivered (a closing client abandons its pending `Receive`). The target may have acted
    /// on the request, so it is audited as forwarded, not as blocked; what the decoder fed
    /// from it is dropped like for any request whose delivery is unsure.
    pub fn on_client_left(&mut self, request: &RequestInfo) {
        self.undelivered(request);
        self.release_slot(request);
        self.shared.client_left(request);
    }

    /// The target gave no usable answer (connection failed, client left). A
    /// shell the target may nevertheless have opened is audited without the id that only the
    /// response carries; a command was audited when it was read.
    pub fn on_response_missing(&mut self, request: &RequestInfo) {
        self.on_response_unseen(request);
    }

    fn on_response_unseen(&mut self, request: &RequestInfo) {
        self.release_slot(request);
        match &request.pending {
            Pending::ShellOpened { .. } => self.shell_opened_without_id(request),
            Pending::Receive => {
                // output the target may have produced is lost to the decoder
                if let Some(shell_id) = request.shell_id.as_deref() {
                    let findings = self.psrp.lost(shell_id, PsrpDirection::ServerToClient);
                    self.emit_findings(Some(shell_id), findings, None);
                }
            }
            _ => {}
        }
    }

    fn shell_opened_event(&self, request: &RequestInfo) -> WinRmAuditEvent {
        WinRmAuditEvent::ShellOpened {
            subject: self.subject.clone(),
            resource_uri: request.resource_uri.clone().unwrap_or_default(),
            shell_id: None,
            message_id: request.message_id.clone(),
        }
    }

    fn shell_opened_without_id(&self, request: &RequestInfo) {
        self.emit(self.shell_opened_event(request));
    }

    fn blocked(&self, request: &RequestInfo, refusal: &Refusal) {
        self.shared.blocked(request, refusal);
    }

    fn rejected(&self, request: &RequestInfo, status: u16, fault: Option<String>) {
        self.shared.rejected(request, status, fault);
    }

    fn unknown(
        &self,
        http: &HttpMeta,
        action: Option<String>,
        body_length: usize,
        reason: &'static str,
        response_status: Option<u16>,
    ) {
        self.shared
            .unknown(http, action, body_length, reason, response_status);
    }
}

const SHELL_RESOURCE_ROOT: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell";
const POWERSHELL_RESOURCE_ROOT: &str = "http://schemas.microsoft.com/powershell";

/// Whether a request is WS-Man traffic that is not about shells: WMI/CIM
/// (`.../wsman/1/wmi/root/cimv2/...`: `Get`, `Enumerate`, `Pull`, method calls
/// such as `Win32_Process/Create`, `Delete` of an instance) and any other
/// resource that is not a shell. Cancellations and everything that is about
/// shells are not.
fn is_non_shell_request(operation: &Operation, resource_uri: Option<&str>) -> bool {
    let non_shell_uri = resource_uri.is_some_and(|uri| !is_shell_collection(uri));
    match operation {
        Operation::Generic(generic) => !generic.response,
        // whatever selectors it carries: a ShellId next to a WMI ResourceURI is still WMI
        Operation::Delete {
            response: false, ..
        } => non_shell_uri,
        Operation::Unknown { action } => {
            let cancellation = action.as_deref().is_some_and(|action| {
                action.ends_with("/wsman/End") || action.ends_with("/wsman/Cancel")
            });
            !cancellation && non_shell_uri
        }
        _ => false,
    }
}

/// Why a request is not one of the known-safe kinds, when it is not. Only a request that Warpgate
/// can place is forwarded: the audit reads an action and a resource URI, and a request that
/// lacks one or carries one it does not know could be audited as something it is not. The
/// resource URI of a shell request must also be of the kind of the shell it names. WMI/CIM
/// requests (a resource URI that is not a shell) are decided by `allow_wmi` afterwards.
fn unlisted_request(header: &Header, operation: &Operation) -> Option<&'static str> {
    const NO_ACTION: &str = "request has no WS-Man action";
    const NO_RESOURCE: &str = "request has no resource URI";
    const BAD_SHELL_RESOURCE: &str = "request names no shell resource that Warpgate knows";
    const RESPONSE: &str = "request is a response, not a WS-Man request";
    const UNRECOGNISED: &str = "unrecognised WS-Man action";

    let uri = header.resource_uri.as_deref();
    let kind = uri.map(ShellKind::from_resource_uri);
    let of_shell = |kind: Option<&ShellKind>| match kind {
        None => Some(NO_RESOURCE),
        Some(ShellKind::Other) => Some(BAD_SHELL_RESOURCE),
        Some(_) => None,
    };
    match operation {
        Operation::Identify { response: false } => None,
        Operation::Unknown { action: None } => Some(NO_ACTION),
        Operation::Unknown {
            action: Some(action),
        } => {
            if action.ends_with("/wsman/End") || action.ends_with("/wsman/Cancel") {
                None
            } else if uri.is_none() {
                Some(NO_RESOURCE)
            } else if uri.is_some_and(is_shell_collection) {
                Some(UNRECOGNISED)
            } else {
                None
            }
        }
        Operation::Generic(generic) if !generic.response => uri.is_none().then_some(NO_RESOURCE),
        Operation::Delete {
            response: false, ..
        } => {
            if uri.is_some_and(|uri| !is_shell_collection(uri)) {
                None
            } else {
                of_shell(kind.as_ref())
            }
        }
        Operation::ShellCreate(_) => None,
        Operation::Command(_)
        | Operation::Send(_)
        | Operation::Receive(_)
        | Operation::Signal(_)
        | Operation::Disconnect {
            response: false, ..
        }
        | Operation::Reconnect {
            response: false, ..
        }
        | Operation::Connect {
            response: false, ..
        } => of_shell(kind.as_ref()),
        _ => Some(RESPONSE),
    }
}

/// A resource URI under which the target lists or reads shells (`.../windows/shell`,
/// `.../windows/shell/cmd`, `http://schemas.microsoft.com/powershell/...`).
fn is_shell_collection(uri: &str) -> bool {
    let starts = |root: &str| {
        uri.get(..root.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(root))
    };
    starts(SHELL_RESOURCE_ROOT) || starts(POWERSHELL_RESOURCE_ROOT)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use std::ops::{Deref, DerefMut};
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::psrp::MAX_MESSAGE_BYTES;
    use crate::shells::ShellRegistry;

    /// An observer and the shell table that its state port is. The audit holds no table of its
    /// own: what an answer changes about shells is returned and stored by the caller.
    struct Observer {
        inner: ExchangeObserver,
        shells: Arc<ShellRegistry>,
    }

    impl Deref for Observer {
        type Target = ExchangeObserver;

        fn deref(&self) -> &ExchangeObserver {
            &self.inner
        }
    }

    impl DerefMut for Observer {
        fn deref_mut(&mut self) -> &mut ExchangeObserver {
            &mut self.inner
        }
    }

    impl Observer {
        /// Audits the answer as the relay does, and stores what it returns.
        fn on_response_status(&mut self, request: &RequestInfo, status: Option<u16>, xml: &[u8]) {
            let chunks = [Bytes::copy_from_slice(xml)];
            let scanned = ResponseAudit::begin(request, status.unwrap_or(200)).scan(&chunks);
            if let Ok(audited) = self.inner.audit_answer(scanned, &chunks) {
                let who = self.inner.owner();
                for effect in &audited.effects {
                    self.shells.apply(who, effect);
                }
                for event in audited.after_state {
                    self.inner.emit(event);
                }
            }
        }

        fn on_response(&mut self, request: &RequestInfo, xml: &[u8]) {
            self.on_response_status(request, None, xml);
        }

        fn with_allow_wmi(mut self, allow: bool) -> Self {
            self.inner = self.inner.with_allow_wmi(allow);
            self
        }
    }

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/../warpgate-winrm-soap/tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    fn context(user_id: UserId, target_id: TargetId, name: &str) -> SessionAuditContext {
        SessionAuditContext {
            session_id: Uuid::new_v4(),
            user_id,
            username: name.into(),
            target_id,
            target_name: "win1".into(),
            client_ip: None,
        }
    }

    /// An observer whose user owns the shell of every fixture.
    fn observer() -> (Observer, Arc<Mutex<Vec<WinRmAuditEvent>>>) {
        let (observer, events) = bare_observer(
            context(UserId(Uuid::new_v4()), TargetId(Uuid::new_v4()), "alice"),
            Arc::new(ShellRegistry::new()),
        );
        let dir = format!(
            "{}/../warpgate-winrm-soap/tests/fixtures",
            env!("CARGO_MANIFEST_DIR")
        );
        for entry in std::fs::read_dir(dir).unwrap() {
            let xml = std::fs::read(entry.unwrap().path()).unwrap();
            if let Ok(envelope) = parse_envelope(&xml, &Limits::default())
                && let Some(shell_id) = envelope.header.shell_id()
            {
                observer.shells.register(
                    observer.subject.user_id,
                    observer.subject.target_id,
                    shell_id,
                );
            }
        }
        (observer, events)
    }

    /// An observer that owns nothing.
    fn bare_observer(
        session: SessionAuditContext,
        shells: Arc<ShellRegistry>,
    ) -> (Observer, Arc<Mutex<Vec<WinRmAuditEvent>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let inner =
            ExchangeObserver::with_sink(session, Box::new(move |e| sink.lock().unwrap().push(e)));
        (Observer { inner, shells }, events)
    }

    /// Audits a request as the request path does: the state port is the table the observer
    /// shares, which says what it knows of the shell, and takes the effects of the request.
    fn request(observer: &mut Observer, xml: &[u8]) -> RequestInfo {
        request_http(observer, &HttpMeta::default(), xml)
    }

    fn request_http(observer: &mut Observer, http: &HttpMeta, xml: &[u8]) -> RequestInfo {
        let parsed = ParsedRequest::parse(Bytes::copy_from_slice(xml));
        let who = crate::state::ShellOwner {
            user: observer.subject.user_id,
            target: observer.subject.target_id,
        };
        let access = parsed
            .shell_id()
            .map_or(ShellAccess::UNKNOWN, |id| observer.shells.access(who, id));
        let (info, effects) = observer.on_request(parsed, http, &access);
        crate::state::StatePort::enqueue(
            &crate::state::LocalState::new(observer.shells.clone()),
            who,
            effects,
        );
        info
    }

    fn take(events: &Arc<Mutex<Vec<WinRmAuditEvent>>>) -> Vec<WinRmAuditEvent> {
        std::mem::take(&mut *events.lock().unwrap())
    }

    fn parses() -> usize {
        PARSES.with(std::cell::Cell::get)
    }

    const OWNER: ShellAccess = ShellAccess {
        ownership: Ownership::Owner,
        kind: None,
        ending: false,
    };

    /// The request is read once, when it is parsed; auditing it reads nothing again, and takes
    /// no fact from the bytes.
    #[test]
    fn refusals_for_an_unavailable_state_are_audited_once_in_ten_seconds() {
        let (mut o, ev) = observer();
        let _ = &mut o;
        let parsed = || ParsedRequest::parse(Bytes::from(fixture("winrs_receive_req.xml")));
        let shared = o.shared();
        let infos: Vec<_> = (0..5)
            .map(|_| shared.on_state_unavailable(&parsed()))
            .collect();
        // every request is refused, one event says so
        assert!(infos.iter().all(|info| info.refusal.is_some()));
        let blocked = take(&ev)
            .into_iter()
            .filter(|e| matches!(e, WinRmAuditEvent::RequestBlocked { .. }))
            .count();
        assert_eq!(blocked, 1);
    }

    #[test]
    fn a_request_is_parsed_once() {
        let (mut o, _) = observer();
        let before = parses();
        let mut parsed = ParsedRequest::parse(Bytes::from(fixture("winrs_command_req.xml")));
        assert_eq!(parses(), before + 1);
        // whatever else is in the bytes, the audit works from the parse
        let length = parsed.xml.len();
        parsed.xml = Bytes::from_static(b"not even xml");
        let (info, _) = o.on_request(parsed, &HttpMeta::default(), &OWNER);
        assert_eq!(parses(), before + 1);
        assert!(info.refusal.is_none());
        assert!(matches!(info.pending, Pending::CommandStarted { .. }));
        assert_ne!(length, 0);
    }

    #[test]
    fn a_body_that_is_not_one_document_is_split_while_it_is_parsed_not_when_it_is_audited() {
        let (mut o, _) = observer();
        let cancel = fixture("ps51_cancel_end_req.xml");
        let before = parses();
        let parsed = ParsedRequest::parse(Bytes::from(cancel));
        let during = parses() - before;
        assert!(during >= 2, "the body and its pieces: {during}");
        let (info, _) = o.on_request(parsed, &HttpMeta::default(), &ShellAccess::UNKNOWN);
        assert_eq!(parses() - before, during);
        assert!(info.refusal.is_none());
    }

    #[test]
    fn a_request_that_cannot_be_read_is_refused_without_a_second_look() {
        let (mut o, ev) = observer();
        let before = parses();
        let parsed = ParsedRequest::parse(Bytes::from_static(b"\x00\xff not xml"));
        let during = parses() - before;
        let (info, effects) = o.on_request(parsed, &HttpMeta::default(), &ShellAccess::UNKNOWN);
        assert_eq!(parses() - before, during);
        assert!(info.refusal.is_some());
        assert!(effects.is_empty());
        assert_eq!(take(&ev).len(), 1);
    }

    /// The answer to a `Create` opens the decoder of the shell; undoing the `Create` takes the
    /// decoder and what the replay guard holds for the shell away, so that nothing is left of a
    /// shell that was not kept.
    #[test]
    fn forgetting_a_shell_drops_its_decoder_and_its_replay_slot() {
        let (mut o, _) = bare_observer(
            context(UserId(Uuid::new_v4()), TargetId(Uuid::new_v4()), "alice"),
            Arc::new(ShellRegistry::new()),
        );
        let create = request(&mut o, &fixture("lab_pypsrp_psrp_create_req.xml"));
        let chunks = [Bytes::from(fixture("lab_pypsrp_psrp_create_resp.xml"))];
        let audited = o
            .audit_answer(ResponseAudit::begin(&create, 200).scan(&chunks), &chunks)
            .unwrap();
        let shell_id = "53B03B4E-009F-4455-B73D-66AD6096245B";
        assert!(o.psrp.is_tracked(shell_id));
        assert_eq!(audited.effects.len(), 1);
        o.replay
            .set(shell_id, None, "uuid:1", replay::AnswerHash::default());
        assert_eq!(o.replay.commands(shell_id), 1);

        o.forget_shell(shell_id);
        assert!(!o.psrp.is_tracked(shell_id));
        assert_eq!(o.replay.commands(shell_id), 0);
        // the slot the shell held is free again
        assert_eq!(o.psrp.slots_in_use(), 0);
    }

    #[test]
    fn a_signal_attaches_the_session_then_ends_the_command() {
        let (mut o, _) = observer();
        let who = o.owner();
        let effects = request_effects(&mut o, who, &fixture("winrs_signal_req.xml"));
        assert!(
            matches!(
                effects.as_slice(),
                [ShellEffect::Attach { .. }, ShellEffect::CommandEnded { .. }]
            ),
            "{effects:?}"
        );
    }

    fn request_effects(
        o: &mut Observer,
        who: crate::state::ShellOwner,
        xml: &[u8],
    ) -> Vec<ShellEffect> {
        let parsed = ParsedRequest::parse(Bytes::copy_from_slice(xml));
        let access = parsed
            .shell_id()
            .map_or(ShellAccess::UNKNOWN, |id| o.shells.access(who, id));
        o.on_request(parsed, &HttpMeta::default(), &access).1
    }

    #[test]
    fn a_disconnect_attaches_then_detaches() {
        let (mut o, _) = observer();
        let who = o.owner();
        let xml = fixture("lab_ps51_psrp_disconnect_req.xml");
        let text = String::from_utf8(xml).unwrap();
        let shell_id = ParsedRequest::parse(Bytes::from(text.clone()))
            .shell_id()
            .unwrap()
            .to_owned();
        o.shells.register(who.user, who.target, &shell_id);
        let effects = request_effects(&mut o, who, text.as_bytes());
        assert!(
            matches!(
                effects.as_slice(),
                [
                    ShellEffect::Attach {
                        client_session_id: Some(_),
                        ..
                    },
                    ShellEffect::Detach { .. }
                ]
            ),
            "{effects:?}"
        );
    }

    #[test]
    fn the_client_session_id_is_the_one_of_the_header_element() {
        let header = |session: &str| {
            format!(
                r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</a:Action><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI><w:SelectorSet><w:Selector Name="ShellId">AAAA</w:Selector></w:SelectorSet>{session}</s:Header><s:Body/></s:Envelope>"#
            )
        };
        let id_of = |xml: String| {
            let (mut o, _ev) = observer();
            request(&mut o, xml.as_bytes()).client_session_id
        };
        assert_eq!(
            id_of(header(
                r#"<p:SessionId s:mustUnderstand="false">uuid:ABC-1</p:SessionId>"#
            ))
            .as_deref(),
            Some("uuid:ABC-1")
        );
        // not a prefix match, not a comment, and unescaped
        assert_eq!(
            id_of(header(
                r#"<!-- <x:SessionIdZ>junk -->
                <p:SessionId>a&amp;b</p:SessionId>"#
            ))
            .as_deref(),
            Some("a&b")
        );
        assert_eq!(id_of(header("")), None);
    }

    #[test]
    fn short_commands_are_kept() {
        assert_eq!(bound_command("dir C:\\"), "dir C:\\");
    }

    #[test]
    fn long_commands_are_cut_on_a_character_boundary() {
        let long = "é".repeat(MAX_AUDITED_COMMAND_CHARS + 10);
        let bounded = bound_command(&long);
        assert_eq!(bounded.chars().count(), MAX_AUDITED_COMMAND_CHARS);
    }

    #[test]
    fn shell_create_is_audited_with_the_response_shell_id() {
        let (mut o, ev) = observer();
        let req = request(&mut o, &fixture("winrs_create_req.xml"));
        assert!(take(&ev).is_empty());
        o.on_response(&req, &fixture("winrs_create_resp.xml"));
        let events = take(&ev);
        assert!(matches!(
            events.as_slice(),
            [WinRmAuditEvent::ShellOpened {
                shell_id: Some(_),
                ..
            }]
        ));
    }

    #[test]
    fn winrs_command_and_exit_code() {
        let (mut o, ev) = observer();
        let req = request(&mut o, &fixture("winrs_command_req.xml"));
        o.on_response(&req, &fixture("winrs_command_resp.xml"));
        let events = take(&ev);
        let [
            WinRmAuditEvent::CommandStarted {
                kind,
                command,
                command_id,
                shell_id,
                continuation,
                ..
            },
            WinRmAuditEvent::CommandAccepted {
                command_id: accepted,
                shell_id: accepted_shell,
                kind: accepted_kind,
                message_id,
                ..
            },
        ] = events.as_slice()
        else {
            panic!("expected a CommandStarted and a CommandAccepted: {events:?}");
        };
        assert_eq!(*kind, "cmd");
        assert!(!command.is_empty());
        // the client did not choose the id: the target's answer names it
        assert!(command_id.is_none() && shell_id.is_some());
        assert!(!*continuation);
        assert!(!accepted.is_empty());
        assert_eq!(accepted_shell, shell_id);
        assert_eq!(*accepted_kind, "cmd");
        assert!(!message_id.is_empty());

        let req = request(&mut o, &fixture("winrs_receive_req.xml"));
        o.on_response(&req, &fixture("winrs_receive_resp_running.xml"));
        assert!(take(&ev).is_empty(), "a running command is not finished");
        o.on_response(&req, &fixture("winrs_receive_resp_exit3.xml"));
        let events = take(&ev);
        assert!(matches!(
            events.as_slice(),
            [WinRmAuditEvent::CommandFinished {
                exit_code: Some(3),
                ..
            }]
        ));
    }

    #[test]
    fn encoded_powershell_is_decoded() {
        let (mut o, ev) = observer();
        let req = request(&mut o, &fixture("winrs_command_encoded_req.xml"));
        o.on_response_missing(&req);
        let events = take(&ev);
        // the line as sent, and the script decoded from it
        let [
            WinRmAuditEvent::CommandStarted {
                kind: "cmd",
                command: line,
                body_sha256: line_body,
                ..
            },
            WinRmAuditEvent::CommandStarted {
                kind: "powershell",
                command,
                body_sha256: script_body,
                ..
            },
        ] = events.as_slice()
        else {
            panic!("expected the line and the script: {events:?}");
        };
        assert!(line.contains("powershell"), "{line}");
        assert!(!command.contains("powershell -"), "{command}");
        assert_eq!(line_body, script_body);
    }

    #[test]
    fn what_surrounds_an_encoded_command_is_audited_and_its_blob_is_redacted() {
        let (mut o, ev) = observer();
        let xml = String::from_utf8(fixture("winrs_command_encoded_req.xml")).unwrap();
        let wrapped = xml.replace(
            "RwBlAHQALQBEAGEAdABlAA==",
            "RwBlAHQALQBEAGEAdABlAA== &amp;&amp; echo after &amp;&amp; net user bob hunter2 /add",
        );
        let _ = request(&mut o, wrapped.as_bytes());
        let events = take(&ev);
        let Some(WinRmAuditEvent::CommandStarted {
            kind: "cmd",
            command,
            ..
        }) = events.first()
        else {
            panic!("{events:?}");
        };
        assert!(command.contains("echo after"), "{command}");
        assert!(command.contains("net user bob [redacted]"), "{command}");
        // the base64 of the script is not left in the redacted line
        assert!(command.contains("-EncodedCommand [redacted]"), "{command}");
        assert!(!command.contains("RwBlAHQ"), "{command}");
    }

    #[test]
    fn a_powershell_remoting_command_is_one_row_at_request_time() {
        let (mut o, ev) = observer();
        let req = request(&mut o, &fixture("psrp_command_req.xml"));
        // the fixture shell was not created through this observer, so it says so first
        let events = take(&ev);
        let [
            WinRmAuditEvent::PowerShellNote { .. },
            WinRmAuditEvent::CommandStarted {
                kind: "powershell",
                command,
                command_id: Some(_),
                command_length: Some(command_length),
                command_sha256: Some(command_sha256),
                payload_sha256: None,
                script: Some(_),
                continuation: false,
                ..
            },
        ] = events.as_slice()
        else {
            panic!("expected a note and one command started event: {events:?}");
        };
        assert!(
            !command.is_empty() && !command.contains("not decoded"),
            "{command}"
        );
        assert_eq!(*command_length, command.chars().count());
        assert_eq!(command_sha256.len(), 64);
        // the client chose the command id: the answer adds no row
        o.on_response(&req, &fixture("psrp_command_resp.xml"));
        assert!(take(&ev).is_empty());
        assert!(
            !o.take_terminal().is_empty(),
            "the shell gets a terminal recording"
        );
    }

    #[test]
    fn the_payload_hash_is_logged_only_where_the_text_is() {
        for (policy, logged) in [
            (WinRmCommandText::Full, true),
            (WinRmCommandText::Redacted, false),
            (WinRmCommandText::Off, false),
        ] {
            let (mut o, ev) = observer();
            o.inner = std::mem::replace(
                &mut o.inner,
                ExchangeObserver::new(context(
                    UserId(Uuid::new_v4()),
                    TargetId(Uuid::new_v4()),
                    "alice",
                )),
            )
            .with_command_text(policy);
            let _ = request(&mut o, &fixture("psrp_command_req.xml"));
            let events = take(&ev);
            let hashes: Vec<_> = events
                .iter()
                .filter_map(|e| match e {
                    WinRmAuditEvent::CommandStarted {
                        kind: "powershell",
                        payload_sha256,
                        ..
                    } => Some(payload_sha256.is_some()),
                    _ => None,
                })
                .collect();
            assert_eq!(hashes, vec![logged], "{policy:?}");
        }
    }

    #[test]
    fn a_powershell_command_the_decoder_cannot_read_is_refused_not_forwarded_without_text() {
        let (mut o, ev) = observer();
        let xml = String::from_utf8(fixture("psrp_command_req.xml")).unwrap();
        // replace the Arguments payload with base64 that is not a PSRP fragment
        let start = xml.find("Arguments>").unwrap() + "Arguments>".len();
        let end = start + xml[start..].find('<').unwrap();
        let mangled = format!("{}{}{}", &xml[..start], "QUJD".repeat(40), &xml[end..]);
        for _ in 0..2 {
            let req = request(&mut o, mangled.as_bytes());
            assert_eq!(
                req.refusal.map(|r| r.kind),
                Some(RefusalKind::Undecodable),
                "every time, not once per shell"
            );
        }
        let events = take(&ev);
        assert!(
            events
                .iter()
                .any(|e| matches!(e, WinRmAuditEvent::RequestBlocked { .. }))
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, WinRmAuditEvent::CommandStarted { .. })),
            "{events:?}"
        );
    }

    /// The `Command` request that carries the first fragment of the fixture's pipeline, and the
    /// `Send` that carries the rest.
    fn split_pipeline() -> (Vec<u8>, Vec<u8>) {
        use base64::Engine as _;
        let engine = base64::engine::general_purpose::STANDARD;
        let xml = String::from_utf8(fixture("psrp_command_req.xml")).unwrap();
        let start = xml.find("Arguments>").unwrap() + "Arguments>".len();
        let end = start + xml[start..].find('<').unwrap();
        let whole = engine.decode(&xml[start..end]).unwrap();
        // object id, fragment id, flags, length, blob
        let blob = &whole[8 + 8 + 1 + 4..];
        let (first, rest) = blob.split_at(blob.len() / 2);
        let object_id = u64::from_be_bytes(whole[..8].try_into().unwrap());
        let a = warpgate_winrm_psrp::fragment::encode_fragment(object_id, 0, true, false, first);
        let b = warpgate_winrm_psrp::fragment::encode_fragment(object_id, 1, false, true, rest);
        let command = format!("{}{}{}", &xml[..start], engine.encode(a), &xml[end..]);
        let send = send_carrying(&b);
        (command.into_bytes(), send)
    }

    /// A `Send` of the pipeline `split_pipeline` splits, with `data` as its stream.
    fn send_carrying(data: &[u8]) -> Vec<u8> {
        use base64::Engine as _;
        let send = String::from_utf8(fixture("lab_ps51_psrp_send_req.xml"))
            .unwrap()
            .replace(
                "3F4A1C50-3407-4412-AB90-56E74AD123C0",
                "E48B6A5D-6388-4C60-B61E-FCFF2CF9C405",
            )
            .replace(
                "5EA60B65-49D8-4D55-B30D-5C2E92191F82",
                "7D66535D-9471-4B38-B375-767F8B85EA08",
            );
        let at = send.find("<rsp:Stream").unwrap();
        let from = at + send[at..].find('>').unwrap() + 1;
        let to = from + send[from..].find('<').unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(data);
        // the stream a command's message continues on: the default priority one
        format!("{}{}{}", &send[..from], encoded, &send[to..])
            .replace("Name=\"pr\"", "Name=\"stdin\"")
            .into_bytes()
    }

    #[test]
    fn a_refused_send_does_not_leave_its_start_in_the_decoder() {
        use warpgate_winrm_psrp::fragment::encode_fragment;
        let (mut o, ev) = observer();
        let (command, send) = split_pipeline();
        // the object the first request starts, and that the target now holds
        let object_id = {
            use base64::Engine as _;
            let xml = String::from_utf8(command.clone()).unwrap();
            let start = xml.find("Arguments>").unwrap() + "Arguments>".len();
            let end = start + xml[start..].find('<').unwrap();
            let raw = base64::engine::general_purpose::STANDARD
                .decode(&xml[start..end])
                .unwrap();
            u64::from_be_bytes(raw[..8].try_into().unwrap())
        };
        assert!(request(&mut o, &command).refusal.is_none());
        take(&ev);
        // a second start of the same object next to a continuation of an object nobody saw
        // start: refused, and not forwarded
        let mut data = encode_fragment(object_id, 0, true, false, b"not what the target holds");
        data.extend(encode_fragment(object_id + 7, 1, false, true, b"orphan"));
        let refused = request(&mut o, &send_carrying(&data));
        assert_eq!(
            refused.refusal.map(|r| r.kind),
            Some(RefusalKind::ContinuationUnknown)
        );
        take(&ev);
        // the end of the message the target holds is a continuation of nothing now: it is
        // refused instead of being audited as the text of the refused start
        let req = request(&mut o, &send);
        assert_eq!(
            req.refusal.map(|r| r.kind),
            Some(RefusalKind::ContinuationUnknown)
        );
        let events = take(&ev);
        assert!(
            !events.iter().any(|e| matches!(
                e,
                WinRmAuditEvent::CommandStarted {
                    continuation: true,
                    ..
                }
            )),
            "{events:?}"
        );
    }

    #[test]
    fn a_request_that_is_not_forwarded_resets_the_decoder_of_its_shell() {
        let (mut o, ev) = observer();
        let (command, send) = split_pipeline();
        let started = request(&mut o, &command);
        assert!(started.refusal.is_none());
        take(&ev);
        // the next request is audited and then cannot be forwarded
        let next = request(&mut o, &fixture("psrp_command_req.xml"));
        let refusal = Refusal {
            kind: RefusalKind::NotForwarded,
            status: 502,
            reason: "the target could not be reached",
        };
        o.inner.on_request_not_forwarded(&next, &refusal);
        take(&ev);
        let req = request(&mut o, &send);
        assert_eq!(
            req.refusal.map(|r| r.kind),
            Some(RefusalKind::ContinuationUnknown)
        );
    }

    #[test]
    fn a_request_whose_client_left_is_audited_as_forwarded_not_as_blocked() {
        let (mut o, ev) = observer();
        let req = request(&mut o, &fixture("winrs_receive_req.xml"));
        take(&ev);
        o.inner.on_client_left(&req);
        let events = take(&ev);
        assert!(
            matches!(events.as_slice(), [WinRmAuditEvent::ClientLeft { .. }]),
            "{events:?}"
        );
    }

    #[test]
    fn a_request_that_was_not_forwarded_is_still_audited_as_blocked() {
        let (mut o, ev) = observer();
        let req = request(&mut o, &fixture("winrs_receive_req.xml"));
        take(&ev);
        let refusal = Refusal {
            kind: RefusalKind::NotForwarded,
            status: 502,
            reason: "the client left before the request was sent",
        };
        o.inner.on_request_not_forwarded(&req, &refusal);
        let events = take(&ev);
        assert!(
            matches!(
                events.as_slice(),
                [WinRmAuditEvent::RequestBlocked { status: 502, .. }]
            ),
            "{events:?}"
        );
    }

    #[test]
    fn a_client_that_left_resets_the_decoder_of_its_shell() {
        let (mut o, ev) = observer();
        let (command, send) = split_pipeline();
        request(&mut o, &command);
        take(&ev);
        let next = request(&mut o, &fixture("psrp_command_req.xml"));
        o.inner.on_client_left(&next);
        take(&ev);
        let req = request(&mut o, &send);
        assert_eq!(
            req.refusal.map(|r| r.kind),
            Some(RefusalKind::ContinuationUnknown)
        );
    }

    #[test]
    fn a_pipeline_that_completes_in_a_send_is_a_psrp_row_and_a_continuation_row() {
        let (mut o, ev) = observer();
        let (command, send) = split_pipeline();
        let req = request(&mut o, &command);
        assert!(req.refusal.is_none());
        let events = take(&ev);
        let rows: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, WinRmAuditEvent::CommandStarted { .. }))
            .collect();
        let [
            WinRmAuditEvent::CommandStarted {
                kind: "psrp",
                command: text,
                command_id,
                command_length: None,
                command_sha256: None,
                continuation: false,
                ..
            },
        ] = rows.as_slice()
        else {
            panic!("expected one psrp row without text: {events:?}");
        };
        assert!(text.is_empty());
        assert_eq!(
            command_id.as_deref(),
            Some("7D66535D-9471-4B38-B375-767F8B85EA08")
        );

        let req = request(&mut o, &send);
        assert!(req.refusal.is_none());
        let events = take(&ev);
        let [
            WinRmAuditEvent::CommandStarted {
                kind: "powershell",
                command: text,
                command_id,
                command_length: Some(length),
                command_sha256: Some(sha),
                body_length,
                body_sha256,
                message_id,
                continuation: true,
                payload_sha256: None,
                script: Some(_),
                ..
            },
        ] = events.as_slice()
        else {
            panic!("expected one continuation row: {events:?}");
        };
        assert!(!text.is_empty() && !text.contains("not decoded"), "{text}");
        assert_eq!(*length, text.chars().count());
        assert_eq!(sha.len(), 64);
        assert_eq!(
            command_id.as_deref(),
            Some("7D66535D-9471-4B38-B375-767F8B85EA08")
        );
        // the row says which request completed the message
        assert_eq!(*body_length, send.len());
        assert_eq!(*body_sha256, sha256_hex(&send));
        assert_eq!(message_id.as_deref(), req.message_id.as_deref());
        assert!(message_id.is_some());
    }

    fn midway_notes(events: &[WinRmAuditEvent]) -> usize {
        events
            .iter()
            .filter(|e| {
                matches!(e, WinRmAuditEvent::PowerShellNote { note, .. }
                    if note.contains("started on another node"))
            })
            .count()
    }

    #[test]
    fn a_continuation_for_a_message_that_did_not_start_here_is_refused_and_audited() {
        let (mut o, ev) = observer();
        let (_, send) = split_pipeline();
        let req = request(&mut o, &send);
        let refusal = req.refusal.as_ref().expect("the request is refused");
        assert_eq!(refusal.kind, RefusalKind::ContinuationUnknown);
        assert!(!req.known);
        let events = take(&ev);
        // the note about the shell that was joined late is said once, with the refusal
        assert_eq!(midway_notes(&events), 1, "{events:?}");
        let [
            WinRmAuditEvent::PowerShellNote { .. },
            WinRmAuditEvent::RequestBlocked {
                status: 500,
                reason,
                shell_id,
                ..
            },
        ] = events.as_slice()
        else {
            panic!("expected the note and the refusal: {events:?}");
        };
        assert_eq!(*reason, refusal.reason);
        assert!(shell_id.is_some());
        // the request holds no slot: only the decoder's shell counts
        assert_eq!(o.inner.psrp.slots_in_use(), 1);
    }

    fn undecodable(info: &RequestInfo) -> bool {
        info.refusal.as_ref().map(|r| r.kind) == Some(RefusalKind::Undecodable)
    }

    fn no_command_row(events: &[WinRmAuditEvent]) -> bool {
        !events
            .iter()
            .any(|e| matches!(e, WinRmAuditEvent::CommandStarted { .. }))
    }

    fn blocked_reason(events: &[WinRmAuditEvent]) -> Option<&'static str> {
        events.iter().find_map(|e| match e {
            WinRmAuditEvent::RequestBlocked { reason, .. } => Some(*reason),
            _ => None,
        })
    }

    #[test]
    fn a_request_the_parser_cut_cannot_hide_a_command_by_having_no_text() {
        let (mut o, ev) = observer();
        let xml = String::from_utf8(fixture("psrp_command_req.xml")).unwrap();
        // a MessageID over the parser's cap: the document is cut, the Arguments are whole
        let from = xml.find("<wsa:MessageID>").unwrap() + "<wsa:MessageID>".len();
        let to = xml.find("</wsa:MessageID>").unwrap();
        let long = format!(
            "{}{}{}",
            &xml[..from],
            "uuid:".to_owned() + &"1".repeat(1100),
            &xml[to..]
        );
        let req = request(&mut o, long.as_bytes());
        assert!(undecodable(&req), "{:?}", req.refusal);
        let events = take(&ev);
        assert!(no_command_row(&events), "{events:?}");
        assert!(blocked_reason(&events).is_some());
        // the same request without the long header is audited with its text
        assert!(request(&mut o, xml.as_bytes()).refusal.is_none());
        assert!(
            take(&ev).iter().any(|e| matches!(
                e,
                WinRmAuditEvent::CommandStarted { kind: "powershell", command, .. } if !command.is_empty()
            ))
        );
    }

    /// The data of the `Command` fixture as one fragment with its object id, and the pieces of
    /// a pipeline that two channels would have to share to splice.
    fn command_fragment() -> (u64, Vec<u8>) {
        use base64::Engine as _;
        let xml = String::from_utf8(fixture("psrp_command_req.xml")).unwrap();
        let start = xml.find("Arguments>").unwrap() + "Arguments>".len();
        let end = start + xml[start..].find('<').unwrap();
        let whole = base64::engine::general_purpose::STANDARD
            .decode(&xml[start..end])
            .unwrap();
        (
            u64::from_be_bytes(whole[..8].try_into().unwrap()),
            whole[8 + 8 + 1 + 4..].to_vec(),
        )
    }

    #[test]
    fn the_head_of_a_message_on_another_stream_does_not_replace_the_head_of_this_one() {
        use warpgate_winrm_psrp::fragment::encode_fragment;
        let (mut o, ev) = observer();
        let (command, _send) = split_pipeline();
        let (object_id, blob) = command_fragment();
        // 1: the head of the command's message goes to the command (the first half)
        assert!(request(&mut o, &command).refusal.is_none());
        take(&ev);
        // 2: the head of another message with the same object id, to the runspace pool
        let (first, _) = blob.split_at(blob.len() / 2);
        let head = encode_fragment(object_id, 0, true, false, first);
        let pool = String::from_utf8(send_carrying(&head))
            .unwrap()
            .replace(" CommandId=\"7D66535D-9471-4B38-B375-767F8B85EA08\"", "");
        assert!(!pool.contains("7D66535D-9471-4B38-B375-767F8B85EA08\">"));
        let req = request(&mut o, pool.as_bytes());
        assert!(undecodable(&req), "{:?}", req.refusal);
        // 3: the tail to the command now has no head on this channel
        let (_, rest) = blob.split_at(blob.len() / 2);
        let tail = send_carrying(&encode_fragment(object_id, 1, false, true, rest));
        let req = request(&mut o, &tail);
        assert!(req.refusal.is_some());
        let events = take(&ev);
        assert!(no_command_row(&events), "{events:?}");
    }

    #[test]
    fn a_stream_of_another_name_does_not_continue_a_message() {
        use warpgate_winrm_psrp::fragment::encode_fragment;
        let (mut o, ev) = observer();
        let (command, _) = split_pipeline();
        let (object_id, blob) = command_fragment();
        assert!(request(&mut o, &command).refusal.is_none());
        take(&ev);
        let (_, rest) = blob.split_at(blob.len() / 2);
        let tail = String::from_utf8(send_carrying(&encode_fragment(
            object_id, 1, false, true, rest,
        )))
        .unwrap()
        .replace("Name=\"stdin\"", "Name=\"pr\"");
        let req = request(&mut o, tail.as_bytes());
        assert!(undecodable(&req), "{:?}", req.refusal);
        assert!(no_command_row(&take(&ev)));
    }

    #[test]
    fn a_fragment_that_poisons_the_direction_refuses_the_request_and_the_next_one_is_audited() {
        let (mut o, ev) = observer();
        let mut bad = Vec::new();
        bad.extend_from_slice(&1u64.to_be_bytes());
        bad.extend_from_slice(&0u64.to_be_bytes());
        bad.push(3);
        bad.extend_from_slice(&(2 * 1024 * 1024u32).to_be_bytes());
        let req = request(&mut o, &send_carrying(&bad));
        assert!(undecodable(&req), "{:?}", req.refusal);
        assert!(no_command_row(&take(&ev)));
        // the refusal started the decoder over: a whole command is audited again
        assert!(
            request(&mut o, &fixture("psrp_command_req.xml"))
                .refusal
                .is_none()
        );
        assert!(!no_command_row(&take(&ev)));
    }

    #[test]
    fn a_fifth_message_in_progress_refuses_the_request() {
        use warpgate_winrm_psrp::fragment::encode_fragment;
        let (mut o, ev) = observer();
        let mut data = Vec::new();
        for object in 0..5u64 {
            data.extend(encode_fragment(object, 0, true, false, b"head"));
        }
        let req = request(&mut o, &send_carrying(&data));
        assert!(undecodable(&req), "{:?}", req.refusal);
        assert!(no_command_row(&take(&ev)));
    }

    #[test]
    fn a_pipeline_the_decoder_cannot_interpret_is_refused() {
        use warpgate_winrm_psrp::fragment::{encode_fragment, encode_message};
        let (mut o, ev) = observer();
        let message = encode_message(
            2,
            0x0002_1006,
            [1; 16],
            [2; 16],
            "<Obj><MS><S N=\"x\">1</S></MS></Obj>",
        );
        let data = encode_fragment(7, 0, true, true, &message);
        let req = request(&mut o, &send_carrying(&data));
        assert!(undecodable(&req), "{:?}", req.refusal);
        let events = take(&ev);
        assert!(no_command_row(&events));
        assert!(blocked_reason(&events).is_some_and(|r| r.contains("pipeline")));
    }

    #[test]
    fn a_creation_xml_that_holds_a_pipeline_is_refused_before_it_is_forwarded() {
        use base64::Engine as _;
        use warpgate_winrm_psrp::fragment::{encode_fragment, encode_message};
        // the fixture's shell id is not one this observer knows
        let (mut o, ev) = bare_observer(
            context(UserId(Uuid::new_v4()), TargetId(Uuid::new_v4()), "alice"),
            Arc::new(ShellRegistry::new()),
        );
        let xml = String::from_utf8(fixture("lab_pypsrp_psrp_create_req.xml")).unwrap();
        // the real one is accepted
        let real = request(&mut o, xml.as_bytes());
        assert!(real.refusal.is_none(), "{:?}", real.refusal);
        o.on_response_missing(&real);
        take(&ev);
        let from = xml.find("creationXml").unwrap();
        let from = from + xml[from..].find('>').unwrap() + 1;
        let to = from + xml[from..].find('<').unwrap();
        let message = encode_message(
            2,
            0x0002_1006,
            [1; 16],
            [2; 16],
            r#"<Obj><MS><Obj N="PowerShell"><MS><Obj N="Cmds"><LST><Obj><MS><S N="Cmd">Invoke-Evil</S></MS></Obj></LST></Obj></MS></Obj></MS></Obj>"#,
        );
        let hidden = base64::engine::general_purpose::STANDARD
            .encode(encode_fragment(1, 0, true, true, &message));
        let evil = format!("{}{}{}", &xml[..from], hidden, &xml[to..]);
        let req = request(&mut o, evil.as_bytes());
        assert!(undecodable(&req), "{:?}", req.refusal);
        assert_eq!(
            o.psrp.slots_in_use(),
            0,
            "the slot of the refused Create is given back"
        );
        assert!(blocked_reason(&take(&ev)).is_some());
    }

    #[test]
    fn a_delete_with_a_shell_id_and_a_wmi_resource_is_a_wmi_request() {
        let (mut o, ev) = observer();
        let xml = String::from_utf8(fixture("lab_pypsrp_cmd_delete_req.xml"))
            .unwrap()
            .replace(
                "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd",
                "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Share",
            );
        let req = request(&mut o, xml.as_bytes());
        assert_eq!(
            req.refusal.as_ref().map(|r| r.kind),
            Some(RefusalKind::NonShellDenied)
        );
        assert!(blocked_reason(&take(&ev)).is_some());
    }

    #[test]
    fn a_redacted_row_does_not_carry_the_hash_of_what_it_redacted() {
        use warpgate_db_entities::Parameters::WinRmCommandText as P;
        let secret = "net user bob hunter2 /add";
        let shown = redact::present(P::Redacted, secret);
        assert!(!shown.contains("hunter2"));
        let redacted = CommandText::of(P::Redacted, secret, false);
        assert_eq!(redacted.sha256, Some(sha256_hex(shown.as_bytes())));
        assert_ne!(redacted.sha256, Some(sha256_hex(secret.as_bytes())));
        assert_eq!(redacted.length, Some(shown.chars().count()));
        let full = CommandText::of(P::Full, secret, false);
        assert_eq!(full.sha256, Some(sha256_hex(secret.as_bytes())));
        // nothing identifies text that is not logged, or that the parser cut
        let off = CommandText::of(P::Off, secret, false);
        assert!(off.sha256.is_none() && off.length.is_none());
        let cut = CommandText::of(P::Full, secret, true);
        assert!(cut.sha256.is_none() && cut.length.is_none() && cut.truncated);
    }

    #[test]
    fn the_shell_stays_usable_after_a_refused_continuation() {
        let (mut o, ev) = observer();
        let (command, send) = split_pipeline();
        assert!(request(&mut o, &send).refusal.is_some());
        take(&ev);
        // the user runs the command again, from its start
        assert!(request(&mut o, &command).refusal.is_none());
        let req = request(&mut o, &send);
        assert!(req.refusal.is_none(), "{:?}", req.refusal);
        let events = take(&ev);
        assert!(
            events.iter().any(|e| matches!(
                e,
                WinRmAuditEvent::CommandStarted {
                    continuation: true,
                    ..
                }
            )),
            "{events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, WinRmAuditEvent::RequestBlocked { .. }))
        );
    }

    #[test]
    fn a_retried_start_is_refused_once_and_a_retried_continuation_is_refused() {
        let (mut o, ev) = observer();
        let (command, send) = split_pipeline();
        assert!(request(&mut o, &command).refusal.is_none());
        // a second start of the object the target may hold: not what the audit holds any more
        let retried = request(&mut o, &command);
        assert_eq!(
            retried.refusal.map(|r| r.kind),
            Some(RefusalKind::Undecodable)
        );
        // the refusal started the decoder over: the user sends the message again
        assert!(request(&mut o, &command).refusal.is_none());
        assert!(request(&mut o, &send).refusal.is_none());
        take(&ev);
        // the message is complete: the same continuation again has no start to belong to
        let req = request(&mut o, &send);
        assert_eq!(
            req.refusal.map(|r| r.kind),
            Some(RefusalKind::ContinuationUnknown)
        );
    }

    #[test]
    fn a_shell_joined_at_a_message_boundary_is_noted_once_and_not_refused() {
        let (mut o, ev) = observer();
        // a whole command is a start: nothing of it is missing
        assert!(
            request(&mut o, &fixture("psrp_command_req.xml"))
                .refusal
                .is_none()
        );
        assert!(
            request(&mut o, &fixture("psrp_command_req.xml"))
                .refusal
                .is_none()
        );
        let events = take(&ev);
        assert_eq!(midway_notes(&events), 1, "{events:?}");
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, WinRmAuditEvent::RequestBlocked { .. }))
        );
        let chunks = o.inner.take_terminal();
        assert!(
            matches!(
                chunks.first(),
                Some(TerminalChunk::Start { partial: true, .. })
            ),
            "{chunks:?}"
        );
    }

    #[test]
    fn a_command_the_client_named_is_stored_with_its_request() {
        let (mut o, _) = observer();
        let who = o.owner();
        let effects = request_effects(&mut o, who, &fixture("psrp_command_req.xml"));
        assert!(
            effects.iter().any(|effect| matches!(
                effect,
                ShellEffect::CommandStarted { command_id, .. }
                    if command_id == "7D66535D-9471-4B38-B375-767F8B85EA08"
            )),
            "{effects:?}"
        );
        // the id of a command the target names is only in its answer
        let effects = request_effects(&mut o, who, &fixture("winrs_command_req.xml"));
        assert!(
            effects
                .iter()
                .all(|effect| !matches!(effect, ShellEffect::CommandStarted { .. })),
            "{effects:?}"
        );
    }

    #[test]
    fn a_command_whose_answer_never_arrives_is_audited_once() {
        let (mut o, ev) = observer();
        let req = request(&mut o, &fixture("winrs_command_req.xml"));
        assert_eq!(take(&ev).len(), 1);
        o.on_response_missing(&req);
        assert!(take(&ev).is_empty(), "no second row for the same command");
    }

    #[test]
    fn a_refused_answer_to_a_command_does_not_repeat_its_row() {
        let (mut o, ev) = observer();
        let req = request(&mut o, &fixture("winrs_command_req.xml"));
        take(&ev);
        o.inner.answer_refused(
            &req,
            &crate::audit_port::Refusal {
                why: crate::audit_port::RefusalReason::OverCap,
                status: Some(200),
                held_bytes: 0,
                before_headers: true,
                keepalives_forwarded: 0,
            },
        );
        let events = take(&ev);
        assert!(
            matches!(events.as_slice(), [WinRmAuditEvent::ResponseRefused { .. }]),
            "{events:?}"
        );
    }

    #[test]
    fn faults_are_rejections() {
        let (mut o, ev) = observer();
        let req = request(&mut o, &fixture("winrs_delete_req.xml"));
        o.on_response_status(&req, Some(500), &fixture("winrs_fault_resp.xml"));
        let events = take(&ev);
        assert!(matches!(
            events.as_slice(),
            [WinRmAuditEvent::RequestRejected {
                status: 500,
                fault: Some(_),
                ..
            }]
        ));
        o.on_response_status(&req, Some(401), b"");
        assert!(matches!(
            take(&ev).as_slice(),
            [WinRmAuditEvent::RequestRejected {
                status: 401,
                fault: None,
                ..
            }]
        ));
    }

    #[test]
    fn garbage_and_unknown_actions_are_unknown_requests() {
        let (mut o, ev) = observer();
        let req = request(&mut o, b"\x00\xff not xml");
        assert!(!req.known);
        assert!(matches!(
            take(&ev).as_slice(),
            [WinRmAuditEvent::UnknownRequest {
                body_length: 10,
                ..
            }]
        ));
        // an unrecognised action on a shell resource is an unclassifiable request: 400, one
        // unknown-request row with the reason, and no blocked row (nothing about the shell)
        let unknown_action = String::from_utf8(fixture("winrs_command_req.xml"))
            .unwrap()
            .replace("/shell/Command", "/shell/Frobnicate");
        let req = request(&mut o, unknown_action.as_bytes());
        assert_eq!(
            req.refusal.as_ref().map(|r| (r.kind, r.status)),
            Some((RefusalKind::Unauditable, 400))
        );
        assert!(!req.known);
        assert!(matches!(
            take(&ev).as_slice(),
            [WinRmAuditEvent::UnknownRequest {
                reason: "unrecognised WS-Man action",
                response_status: Some(400),
                ..
            }]
        ));
        // so is an action that differs from a known one only in the case of its operation
        let lowercase = String::from_utf8(fixture("winrs_command_req.xml"))
            .unwrap()
            .replace("/shell/Command", "/shell/command");
        let req = request(&mut o, lowercase.as_bytes());
        assert_eq!(
            req.refusal.as_ref().map(|r| (r.kind, r.status)),
            Some((RefusalKind::Unauditable, 400))
        );
        assert!(matches!(
            take(&ev).as_slice(),
            [WinRmAuditEvent::UnknownRequest { .. }]
        ));
        take(&ev);
        request(&mut o, &fixture("identify_req.xml"));
        assert!(take(&ev).is_empty());
    }

    /// Asserts that `xml` is refused as unauditable, with one unknown-request row.
    fn assert_refused_unlisted(
        o: &mut Observer,
        ev: &Arc<Mutex<Vec<WinRmAuditEvent>>>,
        xml: &str,
        why: &str,
    ) {
        let req = request(o, xml.as_bytes());
        assert_eq!(
            req.refusal.as_ref().map(|r| (r.kind, r.status)),
            Some((RefusalKind::Unauditable, 400)),
            "{why}"
        );
        assert!(!req.known, "{why}");
        assert!(
            matches!(
                take(ev).as_slice(),
                [WinRmAuditEvent::UnknownRequest {
                    response_status: Some(400),
                    ..
                }]
            ),
            "{why}"
        );
    }

    #[test]
    fn a_request_without_an_action_or_resource_uri_is_refused() {
        let command = String::from_utf8(fixture("winrs_command_req.xml")).unwrap();
        let strip = |from: &str, to: &str| {
            let start = command.find(from).unwrap();
            let end = start + command[start..].find(to).unwrap() + to.len();
            format!("{}{}", &command[..start], &command[end..])
        };
        let (mut o, ev) = observer();
        let no_action = strip("<a:Action", "</a:Action>");
        assert_refused_unlisted(&mut o, &ev, &no_action, "no action");
        let no_resource = strip("<w:ResourceURI", "</w:ResourceURI>");
        assert_refused_unlisted(&mut o, &ev, &no_resource, "no resource URI");
        // blank is as good as missing
        let blank = command.replace(
            "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command",
            " ",
        );
        assert_refused_unlisted(&mut o, &ev, &blank, "blank action");
        // and so is an unrecognised resource under the shell names
        let odd = command.replace("/windows/shell/cmd", "/windows/shell/frob");
        assert_refused_unlisted(&mut o, &ev, &odd, "unknown shell resource");
        // the complete request is forwarded
        assert!(request(&mut o, command.as_bytes()).refusal.is_none());
    }

    #[test]
    fn an_empty_repeat_of_the_action_or_command_is_refused() {
        let command = String::from_utf8(fixture("winrs_command_req.xml")).unwrap();
        let (mut o, ev) = observer();
        let action = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command</a:Action>";
        let twice = command.replace(
            action,
            &format!("{action}<a:Action mustUnderstand=\"true\"/>"),
        );
        assert_ne!(twice, command);
        assert_refused_unlisted(&mut o, &ev, &twice, "empty second action");
        let uri = "/windows/shell/cmd</w:ResourceURI>";
        let twice = command.replace(uri, &format!("{uri}<w:ResourceURI/>"));
        assert_ne!(twice, command);
        assert_refused_unlisted(&mut o, &ev, &twice, "empty second resource URI");
        let twice = command.replace("</rsp:Command>", "</rsp:Command><rsp:Command/>");
        assert_ne!(twice, command);
        assert_refused_unlisted(&mut o, &ev, &twice, "empty second command");
    }

    #[test]
    fn a_response_sent_as_a_request_is_refused() {
        let (mut o, ev) = observer();
        for name in [
            "winrs_command_resp.xml",
            "winrs_receive_resp_output.xml",
            "winrs_fault_resp.xml",
            "winrs_delete_resp.xml",
            "identify_resp.xml",
        ] {
            let xml = String::from_utf8(fixture(name)).unwrap();
            assert_refused_unlisted(&mut o, &ev, &xml, name);
        }
    }

    #[test]
    fn a_delete_with_a_shell_id_selector_is_still_gated_by_allow_wmi() {
        let delete = String::from_utf8(fixture("winrs_delete_req.xml")).unwrap();
        let wmi = delete.replace("/windows/shell/cmd", "/wmi/root/cimv2/Win32_Process");
        assert_ne!(wmi, delete);
        let (mut o, ev) = observer();
        let req = request(&mut o, wmi.as_bytes());
        assert_eq!(
            req.refusal.map(|r| r.kind),
            Some(RefusalKind::NonShellDenied)
        );
        assert!(matches!(
            take(&ev).as_slice(),
            [WinRmAuditEvent::RequestBlocked { status: 500, .. }]
        ));
        // a delete of the shell itself is a shell request
        assert!(request(&mut o, delete.as_bytes()).refusal.is_none());
        // and where WMI is allowed, the delete is audited as the WMI request it is
        let (o, ev) = observer();
        let mut o = o.with_allow_wmi(true);
        assert!(request(&mut o, wmi.as_bytes()).refusal.is_none());
        assert!(matches!(
            take(&ev).as_slice(),
            [WinRmAuditEvent::NonShellRequestAllowed { .. }]
        ));
    }

    #[test]
    fn a_windows_cancel_of_an_outstanding_operation_is_not_an_unknown_request() {
        let (mut o, ev) = observer();
        let req = request(&mut o, &fixture("ps51_end_req.xml"));
        assert!(req.known);
        assert!(take(&ev).is_empty());
    }

    #[test]
    fn windows_sends_a_cancel_and_an_end_in_one_body() {
        let (mut o, ev) = observer();
        let req = request(&mut o, &fixture("ps51_cancel_end_req.xml"));
        assert!(req.known && req.refusal.is_none());
        assert!(take(&ev).is_empty());
    }

    #[test]
    fn nothing_but_cancellations_may_ride_along_in_a_multi_document_body() {
        let cancel = fixture("ps51_end_req.xml");
        let delete = fixture("winrs_delete_req.xml");
        let ride_along = [cancel.clone(), delete].concat();
        let (mut o, ev) = observer();
        let req = request(&mut o, &ride_along);
        assert!(req.refusal.is_some());
        assert!(matches!(
            take(&ev).as_slice(),
            [WinRmAuditEvent::UnknownRequest { .. }]
        ));
        let junk = [cancel.clone(), b"junk".to_vec(), cancel.clone()].concat();
        assert!(request(&mut o, &junk).refusal.is_some());
        let many = cancel.repeat(MAX_CANCEL_DOCUMENTS + 1);
        assert!(request(&mut o, &many).refusal.is_some());
        assert!(
            request(&mut o, &cancel.repeat(MAX_CANCEL_DOCUMENTS))
                .refusal
                .is_none()
        );
    }

    #[test]
    fn every_fixture_is_handled_without_panicking() {
        let dir = format!(
            "{}/../warpgate-winrm-soap/tests/fixtures",
            env!("CARGO_MANIFEST_DIR")
        );
        let (mut o, _ev) = observer();
        for entry in std::fs::read_dir(dir).unwrap() {
            let xml = std::fs::read(entry.unwrap().path()).unwrap();
            let req = request(&mut o, &xml);
            o.on_response(&req, &xml);
            o.on_response_missing(&req);
        }
    }

    // ---- shell ownership ----

    const ALICE_SHELL: &str = "EA110C35-5B67-466C-986C-65DE909EB8E0";

    fn two_users() -> (SessionAuditContext, SessionAuditContext) {
        let target = TargetId(Uuid::new_v4());
        (
            context(UserId(Uuid::new_v4()), target, "alice"),
            context(UserId(Uuid::new_v4()), target, "bob"),
        )
    }

    #[test]
    fn a_shell_created_through_a_session_can_then_be_used_and_deleted() {
        let (alice, _) = two_users();
        let (mut o, ev) = bare_observer(alice, Arc::new(ShellRegistry::new()));
        // not yet created: refused
        let req = request(&mut o, &fixture("winrs_command_req.xml"));
        assert_eq!(req.refusal.as_ref().map(|r| r.status), Some(500));
        take(&ev);
        // created through this session
        let create = request(&mut o, &fixture("winrs_create_req.xml"));
        assert!(create.refusal.is_none());
        o.on_response(&create, &fixture("winrs_create_resp.xml"));
        let created =
            parse_envelope(&fixture("winrs_create_resp.xml"), &Limits::default()).unwrap();
        let Operation::ShellCreated(info) = created.classify() else {
            panic!("fixture is a Create response")
        };
        let shell_id = info.shell_id.unwrap();
        assert!(
            o.shells
                .is_owner(o.subject.user_id, o.subject.target_id, &shell_id)
        );
        take(&ev);
        // a request naming it is let through, then a successful Delete forgets it
        let del = request(&mut o, &fixture("winrs_delete_req.xml"));
        let del_shell = del.shell_id.clone().unwrap();
        assert_eq!(
            del_shell.to_uppercase(),
            shell_id.to_uppercase(),
            "fixtures agree"
        );
        assert!(del.refusal.is_none());
        o.on_response_status(&del, Some(200), &fixture("winrs_delete_resp.xml"));
        assert!(
            !o.shells
                .is_owner(o.subject.user_id, o.subject.target_id, &shell_id)
        );
    }

    #[test]
    fn another_user_cannot_touch_a_shell_even_on_the_same_target() {
        let (alice, bob) = two_users();
        let registry = Arc::new(ShellRegistry::new());
        registry.register(alice.user_id, alice.target_id, ALICE_SHELL);
        let (mut bob_o, ev) = bare_observer(bob, registry.clone());
        for fixture_name in [
            "winrs_command_req.xml",
            "winrs_receive_req.xml",
            "winrs_send_req.xml",
            "winrs_signal_req.xml",
            "winrs_delete_req.xml",
            "psrp_disconnect_req.xml",
            "psrp_reconnect_req.xml",
        ] {
            let req = request(&mut bob_o, &fixture(fixture_name));
            let refusal = req.refusal.expect(fixture_name);
            // a shell of the other user, or one that nothing knows
            assert!(
                matches!(
                    refusal.kind,
                    RefusalKind::ShellNotOwned | RefusalKind::ShellUnknown
                ),
                "{fixture_name}"
            );
        }
        let events = take(&ev);
        assert_eq!(events.len(), 7);
        assert!(
            events
                .iter()
                .all(|e| matches!(e, WinRmAuditEvent::RequestBlocked { status: 500, .. }))
        );
    }

    #[test]
    fn the_same_user_may_come_back_from_another_session() {
        let (alice, _) = two_users();
        let registry = Arc::new(ShellRegistry::new());
        registry.register(alice.user_id, alice.target_id, ALICE_SHELL);
        // a second observer (a later Warpgate session) for the same user and target
        let (mut again, _) =
            bare_observer(context(alice.user_id, alice.target_id, "alice"), registry);
        assert!(
            request(&mut again, &fixture("winrs_receive_req.xml"))
                .refusal
                .is_none()
        );
        assert!(
            request(&mut again, &fixture("winrs_command_req.xml"))
                .refusal
                .is_none()
        );
    }

    #[test]
    fn listing_shells_is_refused() {
        let (mut o, ev) = observer();
        let xml = String::from_utf8(fixture("wmi_enumerate_req.xml"))
            .unwrap()
            .replace(
                "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service",
                "http://schemas.microsoft.com/wbem/wsman/1/windows/shell",
            );
        let req = request(&mut o, xml.as_bytes());
        assert_eq!(
            req.refusal.map(|r| r.kind),
            Some(RefusalKind::ShellNotOwned)
        );
        assert!(matches!(
            take(&ev).as_slice(),
            [WinRmAuditEvent::RequestBlocked { .. }]
        ));
    }

    const WMI_SERVICE: &str =
        "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service";

    /// The WMI enumeration fixture with the resource URI and action replaced.
    fn wmi_request(resource: &str, action: &str) -> Vec<u8> {
        String::from_utf8(fixture("wmi_enumerate_req.xml"))
            .unwrap()
            .replace(WMI_SERVICE, resource)
            .replace(
                "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate",
                action,
            )
            .into_bytes()
    }

    #[test]
    fn wmi_and_other_non_shell_requests_are_refused_by_default() {
        const ENUMERATE: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate";
        const GET: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get";
        const DELETE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete";
        const CREATE_PROCESS: &str =
            "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Process/Create";
        const PROCESS: &str =
            "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Process";
        for (name, body) in [
            ("the WMI fixture", fixture("wmi_enumerate_req.xml")),
            ("Get of an instance", wmi_request(WMI_SERVICE, GET)),
            ("Delete of an instance", wmi_request(WMI_SERVICE, DELETE)),
            ("a method call", wmi_request(PROCESS, CREATE_PROCESS)),
            (
                "another resource",
                wmi_request(
                    "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_Foo",
                    ENUMERATE,
                ),
            ),
        ] {
            let (mut o, ev) = observer();
            let req = request(&mut o, &body);
            let refusal = req
                .refusal
                .unwrap_or_else(|| panic!("{name} was not refused"));
            assert_eq!(refusal.kind, RefusalKind::NonShellDenied, "{name}");
            assert_eq!(refusal.status, 500, "{name}");
            assert!(
                matches!(
                    take(&ev).as_slice(),
                    [WinRmAuditEvent::RequestBlocked { status: 500, .. }]
                ),
                "{name}"
            );
        }
    }

    #[test]
    fn a_target_that_allows_wmi_gets_it_forwarded_and_audited_once() {
        let (o, events) = bare_observer(
            context(UserId(Uuid::new_v4()), TargetId(Uuid::new_v4()), "alice"),
            Arc::new(ShellRegistry::new()),
        );
        let mut o = o.with_allow_wmi(true);
        let req = request(&mut o, &fixture("wmi_enumerate_req.xml"));
        assert!(req.refusal.is_none());
        let seen = take(&events);
        let [
            WinRmAuditEvent::NonShellRequestAllowed {
                action,
                resource_uri,
                ..
            },
        ] = seen.as_slice()
        else {
            panic!(
                "expected one WinRmNonShellRequestAllowed, got {} events",
                seen.len()
            );
        };
        assert!(action.as_deref().is_some_and(|a| a.ends_with("/Enumerate")));
        assert_eq!(resource_uri.as_deref(), Some(WMI_SERVICE));
        // listing shells stays refused, switch or not
        let shells = wmi_request(
            "http://schemas.microsoft.com/wbem/wsman/1/windows/shell",
            "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate",
        );
        let req = request(&mut o, &shells);
        assert_eq!(
            req.refusal.map(|r| r.kind),
            Some(RefusalKind::ShellNotOwned)
        );
    }

    #[test]
    fn a_certificate_that_is_not_the_pinned_one_is_audited() {
        let (o, ev) = observer();
        o.shared()
            .on_target_authentication(&crate::client::TargetAuthEvent {
                mechanism: None,
                kerberos_expected: false,
                ntlm_fallback: false,
                failure: Some("pin".into()),
                pin_mismatch: Some((
                    "dc.example.test".into(),
                    5986,
                    warpgate_tls::PinMismatch {
                        expected: vec!["AA".into(), "BB".into()],
                        actual: "CC".into(),
                    },
                )),
            });
        let events = take(&ev);
        let [
            WinRmAuditEvent::CertificateMismatch {
                host,
                port,
                presented_sha256,
                pinned_sha256,
                ..
            },
        ] = events.as_slice()
        else {
            panic!("expected one WinRmCertificateMismatch");
        };
        assert_eq!((host.as_str(), *port), ("dc.example.test", 5986));
        assert_eq!(presented_sha256, "CC");
        assert_eq!(pinned_sha256, "AA, BB");
    }

    #[test]
    fn identify_cancellations_and_shell_traffic_are_not_wmi() {
        let (mut o, ev) = observer();
        for name in [
            "identify_req.xml",
            "ps51_end_req.xml",
            "ps51_cancel_end_req.xml",
        ] {
            assert!(request(&mut o, &fixture(name)).refusal.is_none(), "{name}");
        }
        assert!(
            request(&mut o, &fixture("winrs_create_req.xml"))
                .refusal
                .is_none()
        );
        let _ = take(&ev);
    }

    #[test]
    fn input_to_a_command_is_audited_with_sizes_only() {
        let (mut o, ev) = observer();
        let req = request(&mut o, &fixture("winrs_send_req.xml"));
        assert!(take(&ev).is_empty(), "audited once the target accepted it");
        o.on_response_status(&req, Some(200), b"");
        let events = take(&ev);
        let [
            WinRmAuditEvent::InputSent {
                streams,
                stream_count,
                encoded_bytes,
                shell_id,
                ..
            },
        ] = events.as_slice()
        else {
            panic!("expected one WinRmInputSent, got {}", events.len());
        };
        assert!(streams.contains("stdin"));
        assert!(*stream_count >= 1);
        assert!(*encoded_bytes > 0);
        assert!(shell_id.is_some());
        // a refused Send leaves no input event
        o.on_response_status(&req, Some(500), b"");
        assert!(matches!(
            take(&ev).as_slice(),
            [WinRmAuditEvent::RequestRejected { .. }]
        ));
    }

    // ---- audit must not fail open ----

    fn command_request(command: &str, header_padding: usize) -> Vec<u8> {
        let xml = String::from_utf8(fixture("winrs_command_req.xml")).unwrap();
        let xml = xml.replace(
            "<rsp:Command>ipconfig</rsp:Command><rsp:Arguments>/all</rsp:Arguments>",
            &format!("<rsp:Command>{command}</rsp:Command>"),
        );
        xml.replace(
            "<env:Header>",
            &format!("<env:Header>{}", " ".repeat(header_padding)),
        )
        .into_bytes()
    }

    #[test]
    fn a_padded_command_is_still_audited_and_flagged() {
        let (mut o, ev) = observer();
        // the review's evasion: whitespace in front of the real command, in a
        // body that is under Windows' default envelope size
        let command = format!("cmd.exe /c{}net user evil P@ss /add", " ".repeat(4200));
        let body = command_request(&command, 300_000);
        assert!(body.len() < 512_000);
        let req = request(&mut o, &body);
        assert!(req.refusal.is_none());
        o.on_response_missing(&req);
        let events = take(&ev);
        let [
            WinRmAuditEvent::CommandStarted {
                command,
                command_truncated,
                body_length,
                body_sha256,
                ..
            },
        ] = events.as_slice()
        else {
            panic!("expected one CommandStarted");
        };
        assert!(
            command.contains("net user evil"),
            "the command is visible: {command:?}"
        );
        assert!(*command_truncated, "and the cut is flagged");
        assert_eq!(*body_length, body.len());
        assert_eq!(*body_sha256, sha256_hex(&body));
        assert_eq!(body_sha256.len(), 64);
    }

    #[test]
    fn a_command_longer_than_the_bound_exists_with_a_prefix_and_a_flag() {
        let (mut o, ev) = observer();
        let command = format!("echo {}", "x".repeat(MAX_AUDITED_COMMAND_CHARS * 2));
        let req = request(&mut o, &command_request(&command, 0));
        o.on_response_missing(&req);
        let events = take(&ev);
        let [
            WinRmAuditEvent::CommandStarted {
                command,
                command_truncated: true,
                ..
            },
        ] = events.as_slice()
        else {
            panic!("expected a truncated CommandStarted");
        };
        assert_eq!(command.chars().count(), MAX_AUDITED_COMMAND_CHARS);
    }

    #[test]
    fn requests_the_parser_cannot_read_are_refused_and_audited() {
        let good = String::from_utf8(fixture("winrs_command_req.xml")).unwrap();
        let utf16: Vec<u8> = good.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let doctype = good.replacen(
            "<env:Envelope",
            "<!DOCTYPE x [<!ENTITY a \"b\">]><env:Envelope",
            1,
        );
        let deep = format!(
            "{}{}",
            good.replacen(
                "<env:Header>",
                &format!("<env:Header>{}", "<x>".repeat(40)),
                1
            )
            .replacen(
                "</env:Header>",
                &format!("{}</env:Header>", "</x>".repeat(40)),
                1
            ),
            ""
        );
        let two_commands = good.replacen(
            "<rsp:Command>ipconfig</rsp:Command>",
            "<rsp:Command>ipconfig</rsp:Command><rsp:Command>evil.exe</rsp:Command>",
            1,
        );
        let huge = vec![b' '; 5 * 1024 * 1024];
        for (name, body) in [
            ("utf-16 without BOM", utf16),
            ("DOCTYPE", doctype.into_bytes()),
            ("deep nesting", deep.into_bytes()),
            ("duplicate Command", two_commands.into_bytes()),
            ("over the parser limit", huge),
            ("not XML", b"\x00\xff nope".to_vec()),
        ] {
            let (mut o, ev) = observer();
            let req = request(&mut o, &body);
            let refusal = req
                .refusal
                .unwrap_or_else(|| panic!("{name} was not refused"));
            assert_eq!(refusal.kind, RefusalKind::Unauditable, "{name}");
            assert_eq!(refusal.status, 400, "{name}");
            let events = take(&ev);
            let [
                WinRmAuditEvent::UnknownRequest {
                    reason,
                    response_status,
                    ..
                },
            ] = events.as_slice()
            else {
                panic!("{name}: expected one WinRmUnknownRequest");
            };
            assert_eq!(*response_status, Some(400), "{name}");
            assert_eq!(*reason, refusal.reason, "{name}");
        }
    }

    // ---- big PowerShell requests, aborted uploads, command lines, Connect -------------------

    const PS51_SHELL: &str = "56A99612-3BDE-48BF-9A5E-BFBB1C13BC8F";
    const PS51_COMMAND: &str = "B2DDBB2A-EB18-45EA-AC43-2BBFFC4BE7B5";

    /// The fragments of the real Windows PowerShell 5.1 `Command` message with `script` as its
    /// text, cut into pieces of at most `piece` bytes.
    fn ps51_fragments(script: &str, object_id: u64, piece: usize) -> Vec<Vec<u8>> {
        use base64::Engine as _;
        let xml = String::from_utf8(fixture("lab_ps51_psrp_command_req.xml")).unwrap();
        let start = xml.find("<rsp:Arguments>").unwrap() + "<rsp:Arguments>".len();
        let end = start + xml[start..].find('<').unwrap();
        let whole = base64::engine::general_purpose::STANDARD
            .decode(&xml[start..end])
            .unwrap();
        // object id, fragment id, flags, length, then the message: its header and the CLIXML
        let blob = &whole[8 + 8 + 1 + 4..];
        let (header, body) = blob.split_at(40);
        let clixml = std::str::from_utf8(&body[3..]).unwrap();
        let alive = r#"<S N="Cmd"> "alive" </S>"#;
        assert!(clixml.contains(alive));
        let clixml = clixml.replace(alive, &format!(r#"<S N="Cmd">{script}</S>"#));
        let mut message = header.to_vec();
        message.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        message.extend_from_slice(clixml.as_bytes());
        let pieces: Vec<&[u8]> = message.chunks(piece).collect();
        let last = pieces.len() - 1;
        pieces
            .iter()
            .enumerate()
            .map(|(i, chunk)| {
                warpgate_winrm_psrp::fragment::encode_fragment(
                    object_id,
                    i as u64,
                    i == 0,
                    i == last,
                    chunk,
                )
            })
            .collect()
    }

    /// The real `Command` request with `fragment` as its arguments and `text` as the text of
    /// the first command, which is where Windows puts it besides the pipeline.
    fn ps51_command(fragment: &[u8], command_id: &str, text: &str) -> Vec<u8> {
        use base64::Engine as _;
        let xml = String::from_utf8(fixture("lab_ps51_psrp_command_req.xml")).unwrap();
        let from = xml.find("<rsp:Command>").unwrap();
        let to = xml.find("</rsp:Command>").unwrap() + "</rsp:Command>".len();
        let escaped = text.replace('&', "&amp;").replace('<', "&lt;");
        let xml = format!(
            "{}<rsp:Command>{escaped}</rsp:Command>{}",
            &xml[..from],
            &xml[to..]
        );
        let start = xml.find("<rsp:Arguments>").unwrap() + "<rsp:Arguments>".len();
        let end = start + xml[start..].find('<').unwrap();
        format!(
            "{}{}{}",
            &xml[..start],
            base64::engine::general_purpose::STANDARD.encode(fragment),
            &xml[end..]
        )
        .replace(PS51_COMMAND, command_id)
        .into_bytes()
    }

    /// A `Send` of the real shape that carries `fragment` for the command `command_id`.
    fn ps51_send(fragment: &[u8], command_id: &str) -> Vec<u8> {
        use base64::Engine as _;
        let send = String::from_utf8(fixture("lab_ps51_psrp_send_req.xml"))
            .unwrap()
            .replace("3F4A1C50-3407-4412-AB90-56E74AD123C0", PS51_SHELL)
            .replace("5EA60B65-49D8-4D55-B30D-5C2E92191F82", command_id);
        let at = send.find("<rsp:Stream").unwrap();
        let from = at + send[at..].find('>').unwrap() + 1;
        let to = from + send[from..].find('<').unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(fragment);
        format!("{}{}{}", &send[..from], encoded, &send[to..])
            .replace("Name=\"pr\"", "Name=\"stdin\"")
            .into_bytes()
    }

    fn ps51_signal(command_id: &str) -> Vec<u8> {
        String::from_utf8(fixture("lab_ps51_psrp_signal_req.xml"))
            .unwrap()
            .replace("EA84D964-2A2A-4670-8A62-5BECD4640F54", PS51_SHELL)
            .replace("F7161AC2-FC7F-449E-921C-EAFB87BB5266", command_id)
            .into_bytes()
    }

    fn script_of(lines: usize) -> String {
        (0..lines)
            .map(|i| format!("# line {i:08} {}\n", "a".repeat(60)))
            .collect()
    }

    fn powershell_rows(events: &[WinRmAuditEvent]) -> Vec<usize> {
        events
            .iter()
            .filter_map(|e| match e {
                WinRmAuditEvent::CommandStarted {
                    kind: "powershell",
                    command_length: Some(n),
                    ..
                } => Some(*n),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_script_in_rsp_command_and_in_the_arguments_is_audited_not_refused() {
        // Windows PowerShell puts the text of the first command in rsp:Command as well; the
        // pipeline in the arguments is what is audited, whatever happens to that copy
        for (lines, cut) in [(300, false), (2000, true)] {
            let (mut o, ev) = observer();
            let script = script_of(lines);
            let fragments = ps51_fragments(&script, 5, 1024 * 1024);
            assert_eq!(fragments.len(), 1);
            let req = request(&mut o, &ps51_command(&fragments[0], PS51_COMMAND, &script));
            assert!(req.refusal.is_none(), "{lines}: {:?}", req.refusal);
            let events = take(&ev);
            let rows = powershell_rows(&events);
            assert_eq!(rows.len(), 1, "{events:?}");
            assert!(
                rows[0] + 2 >= script.len(),
                "the length is of the whole script"
            );
            let noted = events.iter().any(|e| {
                matches!(e, WinRmAuditEvent::PowerShellNote { note, .. } if note.contains("command text"))
            });
            assert_eq!(noted, cut, "{events:?}");
            if cut {
                // said once for the shell
                let again = ps51_command(
                    &fragments[0],
                    "11111111-1111-1111-1111-111111111111",
                    &script,
                );
                assert!(request(&mut o, &again).refusal.is_none());
                assert!(
                    !take(&ev)
                        .iter()
                        .any(|e| matches!(e, WinRmAuditEvent::PowerShellNote { .. }))
                );
            }
        }
    }

    /// Sends `script` as the `Command` and the `Send`s that complete its message, and returns
    /// the answer to the last request.
    fn upload(o: &mut Observer, script: &str, id: &str, object: u64) -> RequestInfo {
        let fragments = ps51_fragments(script, object, 330 * 1024);
        let mut req = request(o, &ps51_command(&fragments[0], id, &script[..100]));
        for fragment in &fragments[1..] {
            assert!(req.refusal.is_none(), "{:?}", req.refusal);
            req = request(o, &ps51_send(fragment, id));
        }
        req
    }

    fn message_len(script: &str) -> usize {
        ps51_fragments(script, 1, usize::MAX)
            .iter()
            .map(|f| f.len() - 21)
            .sum()
    }

    #[test]
    fn scripts_up_to_4_mib_pass_and_larger_ones_are_refused_with_the_reason_of_the_size() {
        let (mut o, ev) = observer();
        // about 480 KiB: two fragments, the second one in a Send
        let script = script_of(6000);
        let fragments = ps51_fragments(&script, 5, 250 * 1024);
        assert_eq!(fragments.len(), 2);
        let req = request(
            &mut o,
            &ps51_command(&fragments[0], PS51_COMMAND, &script[..100]),
        );
        assert!(req.refusal.is_none(), "{:?}", req.refusal);
        let req = request(&mut o, &ps51_send(&fragments[1], PS51_COMMAND));
        assert!(req.refusal.is_none(), "{:?}", req.refusal);
        let rows = powershell_rows(&take(&ev));
        assert_eq!(rows.len(), 1);
        assert!(rows[0] >= script.len());

        // the message that fills the limit to the byte is audited whole
        let base = message_len("");
        let fits = "a".repeat(MAX_MESSAGE_BYTES - base);
        assert_eq!(message_len(&fits), MAX_MESSAGE_BYTES);
        let id = "22222222-2222-2222-2222-222222222222";
        take(&ev);
        let req = upload(&mut o, &fits, id, 6);
        assert!(req.refusal.is_none(), "{:?}", req.refusal);
        let events = take(&ev);
        let rows = powershell_rows(&events);
        assert_eq!(rows.len(), 1, "{events:?}");
        assert!(
            rows[0] + 2 >= fits.len(),
            "the length is of the whole script"
        );

        // one byte more is refused when the message completes, with the reason of the size
        let over = "a".repeat(MAX_MESSAGE_BYTES - base + 1);
        assert_eq!(message_len(&over), MAX_MESSAGE_BYTES + 1);
        let req = upload(&mut o, &over, id, 7);
        assert!(undecodable(&req), "{:?}", req.refusal);
        let events = take(&ev);
        let reason = blocked_reason(&events).unwrap();
        assert!(
            reason.contains("larger than 4 MiB") && reason.contains("smaller pieces"),
            "{reason}"
        );
        assert!(powershell_rows(&events).is_empty());

        // the shell is usable: the next command is audited
        let normal = fixture("lab_ps51_psrp_command_req.xml");
        let req = request(&mut o, &normal);
        assert!(req.refusal.is_none(), "{:?}", req.refusal);
        assert_eq!(powershell_rows(&take(&ev)).len(), 1);
    }

    #[test]
    fn an_upload_the_client_gave_up_does_not_refuse_the_next_request() {
        let script = script_of(8500);
        let fragments = ps51_fragments(&script, 6, 330 * 1024);
        let id = "33333333-3333-3333-3333-333333333333";
        let normal = fixture("lab_ps51_psrp_command_req.xml");

        // control: nothing tells the audit that the upload is over, so a command of another
        // pipeline while the message is open is the interleaving that is refused
        let (mut o, ev) = observer();
        assert!(
            request(&mut o, &ps51_command(&fragments[0], id, "x"))
                .refusal
                .is_none()
        );
        let req = request(&mut o, &normal);
        assert!(undecodable(&req), "{:?}", req.refusal);
        assert!(
            blocked_reason(&take(&ev))
                .unwrap()
                .contains("another command or stream")
        );

        // a Signal for the command ends its message
        let (mut o, ev) = observer();
        assert!(
            request(&mut o, &ps51_command(&fragments[0], id, "x"))
                .refusal
                .is_none()
        );
        assert!(request(&mut o, &ps51_signal(id)).refusal.is_none());
        take(&ev);
        let req = request(&mut o, &normal);
        assert!(req.refusal.is_none(), "{:?}", req.refusal);
        assert_eq!(powershell_rows(&take(&ev)).len(), 1);

        // a Signal for another command does not
        let (mut o, _) = observer();
        assert!(
            request(&mut o, &ps51_command(&fragments[0], id, "x"))
                .refusal
                .is_none()
        );
        assert!(
            request(&mut o, &ps51_signal("44444444-4444-4444-4444-444444444444"))
                .refusal
                .is_none()
        );
        assert!(undecodable(&request(&mut o, &normal)));

        // so does the end of the shell, which may not happen (the target can fail the Delete)
        let (mut o, ev) = observer();
        assert!(
            request(&mut o, &ps51_command(&fragments[0], id, "x"))
                .refusal
                .is_none()
        );
        let delete = String::from_utf8(fixture("lab_ps51_psrp_delete_req.xml")).unwrap();
        let delete = delete.replace(
            delete
                .split("ShellId\">")
                .nth(1)
                .unwrap()
                .split('<')
                .next()
                .unwrap(),
            PS51_SHELL,
        );
        assert!(request(&mut o, delete.as_bytes()).refusal.is_none());
        take(&ev);
        let req = request(&mut o, &normal);
        assert!(req.refusal.is_none(), "{:?}", req.refusal);
    }

    #[test]
    fn a_disconnect_ends_what_the_client_had_begun_to_send() {
        let script = script_of(8500);
        let fragments = ps51_fragments(&script, 6, 330 * 1024);
        let (mut o, _) = observer();
        assert!(
            request(
                &mut o,
                &ps51_command(&fragments[0], "55555555-5555-5555-5555-555555555555", "x")
            )
            .refusal
            .is_none()
        );
        let disconnect = String::from_utf8(fixture("lab_ps51_psrp_disconnect_req.xml")).unwrap();
        let old = disconnect
            .split("ShellId\">")
            .nth(1)
            .unwrap()
            .split('<')
            .next()
            .unwrap()
            .to_owned();
        let disconnect = disconnect.replace(&old, PS51_SHELL);
        assert!(request(&mut o, disconnect.as_bytes()).refusal.is_none());
        assert!(
            request(&mut o, &fixture("lab_ps51_psrp_command_req.xml"))
                .refusal
                .is_none()
        );
    }

    /// The real pywinrm `Command` request with `command` and `arguments` as its command line.
    fn cmd_command(command: &str, arguments: &[String]) -> Vec<u8> {
        let extra: String = arguments
            .iter()
            .map(|a| format!("<rsp:Arguments>{a}</rsp:Arguments>"))
            .collect();
        String::from_utf8(fixture("lab_pywinrm_cmd_command_req.xml"))
            .unwrap()
            .replace(
                "<rsp:Command>hostname</rsp:Command>",
                &format!("<rsp:Command>{command}</rsp:Command>{extra}"),
            )
            .into_bytes()
    }

    #[test]
    fn a_cmd_command_with_seventy_arguments_is_audited_whole() {
        let (mut o, ev) = observer();
        let arguments: Vec<String> = (0..70).map(|i| format!("arg{i}")).collect();
        let req = request(&mut o, &cmd_command("cmd", &arguments));
        assert!(req.refusal.is_none(), "{:?}", req.refusal);
        let events = take(&ev);
        let [
            WinRmAuditEvent::CommandStarted {
                kind: "cmd",
                command_length: Some(n),
                ..
            },
        ] = events.as_slice()
        else {
            panic!("{events:?}");
        };
        assert_eq!(*n, "cmd ".len() + arguments.join(" ").len());
        // the cap is a number, not 64
        let many: Vec<String> = ["/c", "echo"]
            .into_iter()
            .map(str::to_owned)
            .chain((0..300).map(|_| "c".to_owned()))
            .collect();
        let req = request(&mut o, &cmd_command("cmd", &many));
        assert!(
            req.refusal.is_some(),
            "more than the argument cap is refused"
        );
    }

    #[test]
    fn a_command_line_up_to_the_windows_limit_is_audited_whole_and_above_it_refused() {
        use base64::Engine as _;
        let (mut o, ev) = observer();
        // powershell -EncodedCommand with a script of 11 000 characters: a line of 29 000
        let script = "Write-Output 1; ".repeat(700);
        let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let blob = base64::engine::general_purpose::STANDARD.encode(utf16);
        let line = format!("powershell -NoProfile -EncodedCommand {blob}");
        assert!(
            line.len() > 16 * 1024 && line.len() < 32_767,
            "{}",
            line.len()
        );
        let req = request(&mut o, &cmd_command(&line, &[]));
        assert!(req.refusal.is_none(), "{:?}", req.refusal);
        let events = take(&ev);
        let rows: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                WinRmAuditEvent::CommandStarted {
                    kind,
                    command_length,
                    command_truncated,
                    ..
                } => Some((*kind, *command_length, *command_truncated)),
                _ => None,
            })
            .collect();
        // the line as sent, whole in length and hash, and the script it decodes to
        assert_eq!(rows.len(), 2, "{events:?}");
        assert_eq!(rows[0].0, "cmd");
        assert!(
            rows[0].1.is_some_and(|n| n >= line.len() - blob.len()),
            "{rows:?}"
        );
        assert_eq!(rows[1].0, "powershell");
        assert_eq!(rows[1].1, Some(script.chars().count()));

        // over what Windows runs
        let too_long = format!("cmd /c echo {}", "x".repeat(33_000));
        let req = request(&mut o, &cmd_command(&too_long, &[]));
        assert!(undecodable(&req), "{:?}", req.refusal);
        let events = take(&ev);
        assert!(no_command_row(&events), "{events:?}");
        assert!(blocked_reason(&events).unwrap().contains("32,767"));
        // the same in arguments
        let args: Vec<String> = (0..4).map(|_| "y".repeat(9_000)).collect();
        let req = request(&mut o, &cmd_command("cmd", &args));
        assert!(undecodable(&req), "{:?}", req.refusal);
        // one the parser cuts is far over it
        let req = request(
            &mut o,
            &cmd_command(&format!("cmd /c {}", "z".repeat(200_000)), &[]),
        );
        assert!(undecodable(&req), "{:?}", req.refusal);
        assert!(no_command_row(&take(&ev)));
    }

    /// A `Connect` request of the real Windows PowerShell shape (the `Reconnect` of the
    /// fixture with the body of a Connect) that carries `fragment` in `connectXml`.
    fn connect_request(fragment: Option<&[u8]>) -> Vec<u8> {
        use base64::Engine as _;
        let xml = String::from_utf8(fixture("lab_ps51_psrp_reconnect_req.xml"))
            .unwrap()
            .replace("shell/Reconnect<", "shell/Connect<");
        let from = xml.find("<rsp:Reconnect").unwrap();
        let to = xml.find("</rsp:Reconnect>").unwrap() + "</rsp:Reconnect>".len();
        let body = fragment.map_or_else(String::new, |f| {
            format!(
                "<connectXml xmlns=\"http://schemas.microsoft.com/powershell\">{}</connectXml>",
                base64::engine::general_purpose::STANDARD.encode(f)
            )
        });
        format!(
            "{}<rsp:Connect xmlns:rsp=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell\">{body}</rsp:Connect>{}",
            &xml[..from],
            &xml[to..]
        )
        .into_bytes()
    }

    #[test]
    fn the_connect_xml_of_a_connect_holds_runspace_pool_messages_only() {
        use warpgate_winrm_psrp::fragment::{encode_fragment, encode_message};
        let (mut o, ev) = observer();
        let pool = encode_fragment(
            1,
            0,
            true,
            true,
            &encode_message(
                2,
                0x0001_0008,
                [1; 16],
                [0; 16],
                r#"<Obj RefId="0"><MS><Version N="protocolversion">2.3</Version></MS></Obj>"#,
            ),
        );
        let req = request(&mut o, &connect_request(Some(&pool)));
        assert!(req.refusal.is_none(), "{:?}", req.refusal);
        let req = request(&mut o, &connect_request(None));
        assert!(req.refusal.is_none(), "{:?}", req.refusal);
        take(&ev);

        // a pipeline in it would run unaudited
        let pipeline = encode_fragment(
            2,
            0,
            true,
            true,
            &encode_message(
                2,
                0x0002_1006,
                [1; 16],
                [2; 16],
                r#"<Obj><MS><Obj N="PowerShell"><MS><Obj N="Cmds"><LST><Obj><MS><S N="Cmd">Invoke-Evil</S></MS></Obj></LST></Obj></MS></Obj></MS></Obj>"#,
            ),
        );
        let req = request(&mut o, &connect_request(Some(&pipeline)));
        assert!(undecodable(&req), "{:?}", req.refusal);
        assert!(blocked_reason(&take(&ev)).is_some());
        // what cannot be decoded is refused as well
        let req = request(&mut o, &connect_request(Some(&[0xFF; 40])));
        assert!(undecodable(&req), "{:?}", req.refusal);
        // the same message that a Create may carry is no Connect
        let half = encode_fragment(
            3,
            0,
            true,
            false,
            &encode_message(2, 0x0001_0008, [1; 16], [0; 16], "<Obj/>"),
        );
        let req = request(&mut o, &connect_request(Some(&half)));
        assert!(undecodable(&req), "{:?}", req.refusal);
    }
}
