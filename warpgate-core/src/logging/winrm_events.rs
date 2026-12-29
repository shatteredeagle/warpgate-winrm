//! Audit events of the WinRM protocol, nested into [`AuditEvent::WinRm`].
//!
//! Every event renders as one `audit` tracing event whose `_type` carries the
//! `WinRm` prefix and a version suffix (`WinRmShellOpened1`).

use std::net::IpAddr;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tracing::info;
use uuid::Uuid;
use warpgate_common::helpers::logging::format_related_ids;
use warpgate_common::{TargetId, UserId, UserSessionId};

use super::AuditEvent;

/// Who acted, and on which target. Every WinRM audit event that belongs to a
/// session carries exactly this identity, built once per request.
#[derive(Clone, Debug)]
pub struct WinRmAuditSubject {
    pub session_id: Uuid,
    pub user_id: UserId,
    pub username: String,
    pub target_id: TargetId,
    pub target_name: String,
}

/// `outcome` of a [`WinRmAuditEvent::ShellCleanup`] row when nothing was tried
/// because the account the shell was made with is no longer held.
pub const CLEANUP_OUTCOME_IMPOSSIBLE: &str = "impossible";

/// `detail` of a cleanup row with outcome [`CLEANUP_OUTCOME_IMPOSSIBLE`].
pub const CLEANUP_IMPOSSIBLE_DETAIL: &str = "cleanup impossible: credential gone";

/// Why a credential a user supplied at connect time was wiped from memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WinRmCredentialWipeReason {
    /// The last session that used it ended
    SessionEnd,
    /// An administrator ended the session
    Kill,
    /// The node stopped
    Stop,
    /// Its time to live ran out
    Ttl,
    /// The user withdrew it
    Explicit,
    /// The target refused the account (401 or 403)
    TargetRefused,
    /// A second Warpgate node appeared
    Cluster,
    /// An administrator turned credentials supplied at connect time off
    Disabled,
    /// No session used it within the grace period after the supply
    Unclaimed,
}

impl WinRmCredentialWipeReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SessionEnd => "session_end",
            Self::Kill => "kill",
            Self::Stop => "stop",
            Self::Ttl => "ttl",
            Self::Explicit => "explicit",
            Self::TargetRefused => "target_refused",
            Self::Cluster => "cluster",
            Self::Disabled => "disabled",
            Self::Unclaimed => "unclaimed",
        }
    }
}

#[derive(Clone, Debug)]
pub enum WinRmAuditEvent {
    /// A WS-Man shell was created on the target (`Create` of a shell resource).
    ShellOpened {
        subject: WinRmAuditSubject,
        resource_uri: String,
        /// `None` when the target's response carried no shell id.
        shell_id: Option<String>,
        message_id: Option<String>,
    },
    /// Warpgate tried to close a shell on the target (the running commands
    /// signalled to terminate, then `Delete`), over a new connection with the
    /// target's stored account: for a shell an ended session left behind, or
    /// one whose creation was not delivered. One event per shell. Only
    /// `outcome` `ok` means the shell is gone; on `failed` and `timeout` it may
    /// still run on the target.
    ShellCleanup {
        subject: WinRmAuditSubject,
        shell_id: String,
        resource_uri: Option<String>,
        /// What caused the close: `kill`, `recording_failed`, `audit_failed`
        /// (Warpgate ended the session itself; the setting for kills governs
        /// these), `expiry`, `shutdown`, `node_lost`,
        /// `user_deleted` or `takeover` (the session ended), or `commit_failed`
        /// or `client_gone` (the shell was just created and its answer did not
        /// reach the client).
        trigger: &'static str,
        /// `ok`, `failed`, `timeout` or `impossible` (see
        /// [`CLEANUP_OUTCOME_IMPOSSIBLE`]); never fatal
        outcome: &'static str,
        /// Commands that were known to run and were signalled
        commands: usize,
        /// Why it did not work (bounded)
        detail: Option<String>,
    },
    /// Warpgate authenticated (or failed to) to a Negotiate WinRM target with
    /// the target's stored account.
    TargetAuthentication {
        subject: WinRmAuditSubject,
        /// `Kerberos` or `NTLM`; `None` when the handshake failed
        mechanism: Option<String>,
        /// The target has a KDC URL, so Kerberos was wanted
        kerberos_expected: bool,
        /// NTLM was used although Kerberos was wanted (target option
        /// `allow_ntlm_fallback`)
        ntlm_fallback: bool,
        /// Why the handshake failed
        failure: Option<String>,
    },
    /// A user who passed authentication named a target that does not exist,
    /// is not a WinRM target, or that the user may not use. The client is
    /// answered with the same 403 in all cases; only the audit log says which.
    /// Rate limited per client address (surplus ones are summed up in
    /// [`Self::RefusalsSummary`]).
    TargetRefused {
        session_id: UserSessionId,
        client_ip: Option<IpAddr>,
        user_id: UserId,
        username: String,
        /// As the client wrote it, shortened and with control characters
        /// escaped
        target_name: String,
        /// `unknown target`, `not a WinRM target`, `user not authorized for
        /// the target` or `ticket is for another target than the URL names`
        reason: String,
    },
    /// A user who passed authentication named a target while an administrator
    /// had just ended their session on it, and the login was refused so that
    /// the same session is not started again. The client is answered with a
    /// 503 and a retry hint. Rate limited like [`Self::TargetRefused`].
    SessionEndedRefused {
        session_id: UserSessionId,
        client_ip: Option<IpAddr>,
        user_id: UserId,
        username: String,
        /// As the client wrote it, shortened and with control characters
        /// escaped
        target_name: String,
    },
    /// A Kerberos ticket names its realm in another letter case than the keytab
    /// or the stored credentials, and was accepted because realms are compared
    /// ignoring case. Written for every such login.
    RealmCaseFolded {
        session_id: UserSessionId,
        client_ip: Option<IpAddr>,
        /// The principal as the ticket spelled it, with control characters
        /// escaped
        principal: String,
        /// The spelling the realm was matched with: the keytab's, or the upper
        /// case of the stored credentials
        matched_realm: String,
    },
    /// Refused logins and targets of one client address that were not audited
    /// one by one because of the per-address rate limit.
    RefusalsSummary {
        session_id: UserSessionId,
        client_ip: Option<IpAddr>,
        /// Refusals that were not written in the previous window
        suppressed: u32,
        /// Length of the window the limit applies to, in seconds
        window_seconds: u64,
    },
    /// A user supplied the account password for an ask-at-connect target. By
    /// construction the event has no field for the secret: not its value, its
    /// length or a hash of it.
    CredentialSupplied {
        subject: WinRmAuditSubject,
        client_ip: Option<IpAddr>,
        /// The account name the supply is for
        account: String,
        expires_at: OffsetDateTime,
        /// An earlier supply of the same user and target was replaced
        replaced: bool,
    },
    /// Summary of how a supplied credential was used, written at the wipe and
    /// periodically while it lives. Counts only.
    CredentialUsed {
        subject: WinRmAuditSubject,
        /// Requests that read the credential
        uses: u64,
        upstream_connections: u64,
        refusals: u64,
    },
    /// A supplied credential was wiped from memory.
    CredentialWiped {
        subject: WinRmAuditSubject,
        reason: WinRmCredentialWipeReason,
        /// A cleanup still holds the credential: the wipe is requested and happens, at once,
        /// when it is done. The row then says so instead of claiming the password is gone.
        pending: bool,
    },
    /// A supply was refused. Rate limited per client address like
    /// [`Self::TargetRefused`].
    CredentialRefused {
        session_id: UserSessionId,
        client_ip: Option<IpAddr>,
        user_id: UserId,
        username: String,
        /// As the client wrote it, shortened and with control characters
        /// escaped
        target_name: String,
        /// A fixed text, never taken from the request
        reason: &'static str,
        /// The HTTP status the client was answered with
        status: u16,
    },
    /// A WS-Man request that is not about a shell (WMI/CIM) was forwarded
    /// because the target has `allow_wmi` on. One event per request. The
    /// request itself is not decoded.
    NonShellRequestAllowed {
        subject: WinRmAuditSubject,
        action: Option<String>,
        resource_uri: Option<String>,
        message_id: Option<String>,
    },
    /// The TLS certificate a WinRM target presented is not the one pinned for
    /// it, and the connection was refused.
    CertificateMismatch {
        subject: WinRmAuditSubject,
        host: String,
        port: u16,
        /// SHA-256 fingerprint of the presented certificate, `AA:BB:..`
        presented_sha256: String,
        /// The pinned fingerprints, comma separated
        pinned_sha256: String,
    },
    /// A command or pipeline was submitted to a shell. It is audited when the
    /// request is read, before it is forwarded: for a PowerShell script that
    /// does not fit in the `Command` request, once more by the `Send` that
    /// completes it (`continuation`).
    CommandStarted {
        subject: WinRmAuditSubject,
        shell_id: Option<String>,
        /// The id the client chose. `None` when it left the choice to the
        /// target: [`WinRmAuditEvent::CommandAccepted`] carries the one the
        /// target assigned.
        command_id: Option<String>,
        /// `cmd` for a WinRS command, `powershell` for a decoded PowerShell
        /// command, `psrp` for a PowerShell remoting pipeline whose text is
        /// not complete in the request.
        kind: &'static str,
        /// The command line, bounded by the caller: a prefix when
        /// `command_truncated`. Empty for `psrp`.
        command: String,
        /// `command` is not the whole command line (it was longer than the
        /// audit bound, or the parser cut it). `body_length` and `body_sha256`
        /// identify the full request, which a recording keeps.
        command_truncated: bool,
        /// Characters of the full command text, when it was decoded.
        command_length: Option<usize>,
        /// SHA-256 (lowercase hex) of the full command text, when it was
        /// decoded.
        command_sha256: Option<String>,
        /// Length in bytes of the request body this row came from.
        body_length: usize,
        /// SHA-256 (lowercase hex) of that request body.
        body_sha256: String,
        message_id: Option<String>,
        /// The row is written by the `Send` that completed a PowerShell
        /// message begun in the `Command` request.
        continuation: bool,
        /// PowerShell remoting only: bytes of the PSRP message data (CLIXML)
        /// the command came from.
        payload_length: Option<u64>,
        /// PowerShell remoting only: SHA-256 of that message data, which holds the original
        /// script. Logged only when the command text is logged in full.
        payload_sha256: Option<String>,
        /// PowerShell remoting only: the pipeline runs a script block or
        /// script text.
        script: Option<bool>,
    },
    /// The target accepted a command and named it: the command id the target
    /// assigned, for clients that did not choose one.
    CommandAccepted {
        subject: WinRmAuditSubject,
        shell_id: Option<String>,
        command_id: String,
        /// The id of the `Command` request.
        message_id: String,
        /// `cmd`, `powershell` or `psrp`
        kind: &'static str,
    },
    /// Input was written to a command's standard input (`Send`). Counts only,
    /// never the content.
    InputSent {
        subject: WinRmAuditSubject,
        shell_id: Option<String>,
        command_id: Option<String>,
        /// Stream names, space separated (`stdin`, `pr`).
        streams: String,
        /// Number of `Stream` elements.
        stream_count: usize,
        /// Size of the base64 text of all streams, in bytes. The input is
        /// about three quarters of it.
        encoded_bytes: usize,
        /// Any stream was marked `End`.
        end: bool,
    },
    /// Warpgate refused a request itself and did not forward it: it named a
    /// shell the user does not own, or it could not be audited.
    RequestBlocked {
        subject: WinRmAuditSubject,
        action: Option<String>,
        shell_id: Option<String>,
        /// The request's `MessageID`: ties the row to the `CommandStarted`
        /// row of the same request, which is written before the request is
        /// forwarded and does not mean the command ran.
        message_id: Option<String>,
        /// The HTTP status Warpgate answered with.
        status: u16,
        /// Fixed strings only.
        reason: &'static str,
    },
    /// A request was sent to the target and the client left before the answer
    /// was delivered. The target may have acted on the request. A closing
    /// client does this to its pending `Receive` or `End`.
    ClientLeft {
        subject: WinRmAuditSubject,
        action: Option<String>,
        shell_id: Option<String>,
    },
    /// The audit of a session stopped working, so Warpgate ended the
    /// session: nothing could be audited any more, and nothing is forwarded
    /// that is not audited.
    AuditFailed {
        subject: WinRmAuditSubject,
        /// Fixed strings only.
        reason: &'static str,
    },
    /// A recording of the session could not be written, so Warpgate ended the
    /// session: a recorded session does not go on unrecorded. Not an
    /// administrator's kill, whatever the shells' cleanup rows say.
    RecordingFailed { subject: WinRmAuditSubject },
    /// The target's answer to a request was not forwarded: it could not be
    /// read for the audit, or the client stopped reading it. The shell stays
    /// usable and the answer is lost; PowerShell reports no error, so this
    /// event is the only visible trace of the loss.
    ResponseRefused {
        subject: WinRmAuditSubject,
        action: Option<String>,
        shell_id: Option<String>,
        message_id: Option<String>,
        /// The HTTP status the target answered with.
        status: Option<u16>,
        /// Bytes of the answer that were held when it was refused.
        held_bytes: u64,
        /// `over_cap`, `unparseable`, `upstream`, `extra_message`,
        /// `client_stalled`, `state`, `recording` or `permit_timeout`.
        reason: &'static str,
        /// `psrp`, `cmd`, `other` or `unknown`.
        shell_kind: &'static str,
        /// Warpgate could still answer with a fault instead of aborting the
        /// body.
        before_headers: bool,
        /// The target's Keepalive documents that reached the client before the
        /// answer was refused.
        keepalives_forwarded: u32,
    },
    /// A command ended: the target reported a terminal state in a `Receive`
    /// response.
    CommandFinished {
        subject: WinRmAuditSubject,
        shell_id: Option<String>,
        command_id: Option<String>,
        exit_code: Option<i32>,
        /// The command state URI the target reported, for example `.../CommandState/Done`.
        state: Option<String>,
    },
    /// The target answered a WS-Man request with a SOAP fault or an HTTP
    /// error.
    RequestRejected {
        subject: WinRmAuditSubject,
        action: Option<String>,
        shell_id: Option<String>,
        status: u16,
        /// The fault code and subcode, if the response had a parseable fault.
        fault: Option<String>,
    },
    /// A request the classifier could not place.
    UnknownRequest {
        subject: WinRmAuditSubject,
        method: String,
        path: String,
        action: Option<String>,
        content_type: Option<String>,
        body_length: usize,
        /// Fixed strings only. A parser's error message would quote the body,
        /// which can hold secrets.
        reason: &'static str,
        /// `None` if the target sent no response.
        response_status: Option<u16>,
    },
    /// A PowerShell pipeline changed state on the target.
    PowerShellPipelineState {
        subject: WinRmAuditSubject,
        shell_id: Option<String>,
        command_id: Option<String>,
        /// `Running`, `Completed`, `Failed`, `Stopped`, ...
        state: &'static str,
        /// The failure the target reported, bounded.
        error: Option<String>,
        /// Error records the pipeline wrote before this state.
        error_records: usize,
    },
    /// PowerShell traffic of a shell could not be fully decoded, so the audit
    /// of that shell is incomplete. The exchanges are still recorded whole.
    PowerShellNote {
        subject: WinRmAuditSubject,
        shell_id: Option<String>,
        command_id: Option<String>,
        /// Fixed strings only.
        note: &'static str,
    },
}

/// The `_type` of the row of a command that was submitted, which the audit stores before the
/// command is forwarded.
pub(super) const COMMAND_STARTED_TYPE: &str = "WinRmCommandStarted1";

impl From<WinRmAuditEvent> for AuditEvent {
    fn from(event: WinRmAuditEvent) -> Self {
        Self::WinRm(event)
    }
}

impl WinRmAuditEvent {
    pub fn emit(&self) {
        match self {
            Self::ShellOpened {
                subject,
                resource_uri,
                shell_id,
                message_id,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmShellOpened1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    resource_uri = %resource_uri,
                    shell_id = shell_id.as_deref(),
                    message_id = message_id.as_deref(),
                    "WinRM shell opened"
                );
            }
            Self::ShellCleanup {
                subject,
                shell_id,
                resource_uri,
                trigger,
                outcome,
                commands,
                detail,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmShellCleanup1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    shell_id = %shell_id,
                    resource_uri = resource_uri.as_deref(),
                    trigger = %trigger,
                    outcome = %outcome,
                    commands = %commands,
                    detail = detail.as_deref(),
                    "{}",
                    match *outcome {
                        "ok" => "WinRM shell closed on the target",
                        "timeout" => "WinRM shell was not confirmed closed on the target in time",
                        CLEANUP_OUTCOME_IMPOSSIBLE => {
                            "WinRM shell could not be closed on the target: its credential is gone"
                        }
                        _ => "WinRM shell could not be closed on the target",
                    }
                );
            }
            Self::CredentialSupplied {
                subject,
                client_ip,
                account,
                expires_at,
                replaced,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmCredentialSupplied1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    client_ip = %display_ip(*client_ip),
                    account = %account,
                    expires_at = %expires_at.format(&Rfc3339).unwrap_or_default(),
                    replaced = %replaced,
                    "WinRM credential supplied"
                );
            }
            Self::CredentialUsed {
                subject,
                uses,
                upstream_connections,
                refusals,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmCredentialUsed1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    uses = %uses,
                    upstream_connections = %upstream_connections,
                    refusals = %refusals,
                    "WinRM credential use summary"
                );
            }
            Self::CredentialWiped {
                subject,
                reason,
                pending: true,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmCredentialWiped1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    reason = %reason.as_str(),
                    pending = true,
                    "WinRM credential wipe pending while the cleanup of its shells finishes"
                );
            }
            Self::CredentialWiped {
                subject,
                reason,
                pending: false,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmCredentialWiped1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    reason = %reason.as_str(),
                    "WinRM credential wiped"
                );
            }
            Self::CredentialRefused {
                session_id,
                client_ip,
                user_id,
                username,
                target_name,
                reason,
                status,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmCredentialRefused1",
                    session = %session_id,
                    client_ip = %display_ip(*client_ip),
                    user_id = %user_id,
                    username = %username,
                    target_name = %target_name,
                    related_users = %format_related_ids(&[*user_id]),
                    reason = %reason,
                    status = %status,
                    "WinRM credential supply refused"
                );
            }
            Self::NonShellRequestAllowed {
                subject,
                action,
                resource_uri,
                message_id,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmNonShellRequestAllowed1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    action = action.as_deref(),
                    resource_uri = resource_uri.as_deref(),
                    message_id = message_id.as_deref(),
                    "WinRM non-shell (WMI/CIM) request forwarded"
                );
            }
            Self::CertificateMismatch {
                subject,
                host,
                port,
                presented_sha256,
                pinned_sha256,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmCertificateMismatch1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    host = %host,
                    port = *port,
                    presented_sha256 = %presented_sha256,
                    pinned_sha256 = %pinned_sha256,
                    "WinRM target certificate does not match the pinned fingerprint"
                );
            }
            Self::TargetAuthentication {
                subject,
                mechanism,
                kerberos_expected,
                ntlm_fallback,
                failure,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmTargetAuthentication1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    mechanism = mechanism.as_deref(),
                    kerberos_expected = *kerberos_expected,
                    ntlm_fallback = *ntlm_fallback,
                    failure = failure.as_deref().map(tracing::field::display),
                    "WinRM target authentication"
                );
            }
            Self::CommandStarted {
                subject,
                shell_id,
                command_id,
                kind,
                command,
                command_truncated,
                command_length,
                command_sha256,
                body_length,
                body_sha256,
                message_id,
                continuation,
                payload_length,
                payload_sha256,
                script,
            } => {
                info!(
                    target: "audit",
                    _type = COMMAND_STARTED_TYPE,
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    shell_id = shell_id.as_deref(),
                    command_id = command_id.as_deref(),
                    kind = %kind,
                    command = %command,
                    command_truncated = %command_truncated,
                    command_length = command_length.map(tracing::field::display),
                    command_sha256 = command_sha256.as_deref(),
                    body_length = %body_length,
                    body_sha256 = %body_sha256,
                    message_id = message_id.as_deref(),
                    continuation = %continuation,
                    payload_length = payload_length.map(tracing::field::display),
                    payload_sha256 = payload_sha256.as_deref(),
                    script = script.map(tracing::field::display),
                    "WinRM command"
                );
            }
            Self::CommandAccepted {
                subject,
                shell_id,
                command_id,
                message_id,
                kind,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmCommandAccepted1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    shell_id = shell_id.as_deref(),
                    command_id = %command_id,
                    message_id = %message_id,
                    kind = %kind,
                    "WinRM command accepted by the target"
                );
            }
            Self::InputSent {
                subject,
                shell_id,
                command_id,
                streams,
                stream_count,
                encoded_bytes,
                end,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmInputSent1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    shell_id = shell_id.as_deref(),
                    command_id = command_id.as_deref(),
                    streams = %streams,
                    stream_count = %stream_count,
                    encoded_bytes = %encoded_bytes,
                    end = %end,
                    "WinRM input sent"
                );
            }
            Self::TargetRefused {
                session_id,
                client_ip,
                user_id,
                username,
                target_name,
                reason,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmTargetRefused1",
                    session = %session_id,
                    client_ip = %display_ip(*client_ip),
                    user_id = %user_id,
                    username = %username,
                    target_name = %target_name,
                    related_users = %format_related_ids(&[*user_id]),
                    reason = %reason,
                    "WinRM target refused"
                );
            }
            Self::RealmCaseFolded {
                session_id,
                client_ip,
                principal,
                matched_realm,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmRealmCaseFolded1",
                    session = %session_id,
                    client_ip = %display_ip(*client_ip),
                    principal = %principal,
                    matched_realm = %matched_realm,
                    "WinRM Kerberos realm accepted ignoring letter case"
                );
            }
            Self::SessionEndedRefused {
                session_id,
                client_ip,
                user_id,
                username,
                target_name,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmSessionEndedRefused1",
                    session = %session_id,
                    client_ip = %display_ip(*client_ip),
                    user_id = %user_id,
                    username = %username,
                    target_name = %target_name,
                    related_users = %format_related_ids(&[*user_id]),
                    "WinRM login refused: the session was just ended by an administrator"
                );
            }
            Self::RefusalsSummary {
                session_id,
                client_ip,
                suppressed,
                window_seconds,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmRefusalsSummary1",
                    session = %session_id,
                    client_ip = %display_ip(*client_ip),
                    suppressed = *suppressed,
                    window_seconds = *window_seconds,
                    "WinRM refusals not logged one by one"
                );
            }
            Self::RequestBlocked {
                subject,
                action,
                shell_id,
                message_id,
                status,
                reason,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmRequestBlocked1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    action = action.as_deref(),
                    shell_id = shell_id.as_deref(),
                    message_id = message_id.as_deref(),
                    status = %status,
                    reason = %reason,
                    "WinRM request blocked by Warpgate"
                );
            }
            Self::ClientLeft {
                subject,
                action,
                shell_id,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmClientLeft1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    action = action.as_deref(),
                    shell_id = shell_id.as_deref(),
                    "WinRM client left before the answer was delivered"
                );
            }
            Self::AuditFailed { subject, reason } => {
                info!(
                    target: "audit",
                    _type = "WinRmAuditFailed1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    reason = %reason,
                    "WinRM session ended: it could no longer be audited"
                );
            }
            Self::RecordingFailed { subject } => {
                info!(
                    target: "audit",
                    _type = "WinRmRecordingFailed1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    "WinRM session ended: its recording could not be written"
                );
            }
            Self::ResponseRefused {
                subject,
                action,
                shell_id,
                message_id,
                status,
                held_bytes,
                reason,
                shell_kind,
                before_headers,
                keepalives_forwarded,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmResponseRefused1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    action = action.as_deref(),
                    shell_id = shell_id.as_deref(),
                    message_id = message_id.as_deref(),
                    status = status.map(tracing::field::display),
                    held_bytes = *held_bytes,
                    reason = %reason,
                    shell_kind = %shell_kind,
                    before_headers = *before_headers,
                    keepalives_forwarded = *keepalives_forwarded,
                    "A WinRM response was refused and not forwarded"
                );
            }
            Self::CommandFinished {
                subject,
                shell_id,
                command_id,
                exit_code,
                state,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmCommandFinished1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    shell_id = shell_id.as_deref(),
                    command_id = command_id.as_deref(),
                    exit_code = exit_code.map(tracing::field::display),
                    state = state.as_deref(),
                    "WinRM command finished"
                );
            }
            Self::RequestRejected {
                subject,
                action,
                shell_id,
                status,
                fault,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmRequestRejected1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    action = action.as_deref(),
                    shell_id = shell_id.as_deref(),
                    status = %status,
                    fault = fault.as_deref(),
                    "WinRM request rejected by the target"
                );
            }
            Self::UnknownRequest {
                subject,
                method,
                path,
                action,
                content_type,
                body_length,
                reason,
                response_status,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmUnknownRequest1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    method = %method,
                    path = %path,
                    action = action.as_deref(),
                    content_type = content_type.as_deref(),
                    body_length = %body_length,
                    reason = %reason,
                    response_status = response_status.map(tracing::field::display),
                    "WinRM request that could not be classified"
                );
            }
            Self::PowerShellPipelineState {
                subject,
                shell_id,
                command_id,
                state,
                error,
                error_records,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmPowerShellPipelineState1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    shell_id = shell_id.as_deref(),
                    command_id = command_id.as_deref(),
                    state = %state,
                    error = error.as_deref(),
                    error_records = %error_records,
                    "PowerShell pipeline state"
                );
            }
            Self::PowerShellNote {
                subject,
                shell_id,
                command_id,
                note,
            } => {
                info!(
                    target: "audit",
                    _type = "WinRmPowerShellNote1",
                    session = %subject.session_id,
                    user_id = %subject.user_id,
                    username = %subject.username,
                    target_id = %subject.target_id,
                    target_name = %subject.target_name,
                    related_users = %format_related_ids(&[subject.user_id]),
                    shell_id = shell_id.as_deref(),
                    command_id = command_id.as_deref(),
                    note = %note,
                    "PowerShell traffic not fully decoded"
                );
            }
        }
    }
}

/// How the audit log names a client address; `<unknown>` when there is none.
fn display_ip(ip: Option<IpAddr>) -> String {
    ip.map_or_else(|| "<unknown>".to_string(), |ip| ip.to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::layer::SubscriberExt;

    use super::*;
    use crate::logging::layer::ValuesLogLayer;
    use crate::logging::{CredentialChange, CredentialChangedVia};

    const SESSION: Uuid = Uuid::from_u128(1);
    const USER: Uuid = Uuid::from_u128(2);
    const TARGET: Uuid = Uuid::from_u128(3);

    trait SortedLines {
        fn sorted_lines(self) -> Vec<String>;
    }

    impl<I: Iterator<Item = String>> SortedLines for I {
        fn sorted_lines(self) -> Vec<String> {
            let mut lines: Vec<String> = self.collect();
            lines.sort();
            lines
        }
    }

    fn subject() -> WinRmAuditSubject {
        WinRmAuditSubject {
            session_id: SESSION,
            user_id: UserId(USER),
            username: "alice".into(),
            target_id: TargetId(TARGET),
            target_name: "dc".into(),
        }
    }

    fn client() -> Option<IpAddr> {
        Some("192.0.2.7".parse().unwrap())
    }

    /// The fields of the one `audit` tracing event `event` writes, sorted, as
    /// `name=value` lines (strings and `Debug`/`Display` values alike).
    fn render(event: impl Into<AuditEvent>) -> Vec<String> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        let subscriber =
            tracing_subscriber::registry().with(ValuesLogLayer::new(move |values, target| {
                assert_eq!(target, "audit");
                let fields: BTreeMap<_, _> = values.into_values().into_iter().collect();
                sink.lock().unwrap().push(fields);
            }));
        tracing::subscriber::with_default(subscriber, || event.into().emit());
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "exactly one audit event");
        let mut lines: Vec<String> = seen[0].iter().map(|(k, v)| format!("{k}={v}")).collect();
        lines.sort();
        lines
    }

    /// The fields every event with a [`WinRmAuditSubject`] starts with.
    fn with_subject(ty: &str, rest: &[&str]) -> Vec<String> {
        let mut lines: Vec<String> = [
            format!("_type={ty}"),
            format!("session={SESSION}"),
            format!("user_id={USER}"),
            "username=alice".into(),
            format!("target_id={TARGET}"),
            "target_name=dc".into(),
            format!("related_users=${USER}$"),
        ]
        .into();
        lines.extend(rest.iter().map(|line| (*line).to_owned()));
        lines.sort();
        lines
    }

    #[test]
    fn shell_events_keep_their_fields() {
        assert_eq!(
            render(WinRmAuditEvent::ShellOpened {
                subject: subject(),
                resource_uri: "http://schemas/cmd".into(),
                shell_id: Some("S1".into()),
                message_id: None,
            }),
            with_subject(
                "WinRmShellOpened1",
                &[
                    "resource_uri=http://schemas/cmd",
                    "shell_id=S1",
                    "message=WinRM shell opened",
                ]
            )
        );
        assert_eq!(
            render(WinRmAuditEvent::ShellCleanup {
                subject: subject(),
                shell_id: "S1".into(),
                resource_uri: None,
                trigger: "kill",
                outcome: "ok",
                commands: 2,
                detail: Some("late".into()),
            }),
            with_subject(
                "WinRmShellCleanup1",
                &[
                    "shell_id=S1",
                    "trigger=kill",
                    "outcome=ok",
                    "commands=2",
                    "detail=late",
                    "message=WinRM shell closed on the target",
                ]
            )
        );
    }

    #[test]
    fn a_cleanup_row_says_what_happened_to_the_shell() {
        let message = |outcome: &'static str| {
            let lines = render(WinRmAuditEvent::ShellCleanup {
                subject: subject(),
                shell_id: "S1".into(),
                resource_uri: None,
                trigger: "client_gone",
                outcome,
                commands: 0,
                detail: None,
            });
            lines
                .into_iter()
                .find_map(|l| l.strip_prefix("message=").map(str::to_owned))
                .unwrap()
        };
        assert_eq!(message("ok"), "WinRM shell closed on the target");
        assert_eq!(
            message("failed"),
            "WinRM shell could not be closed on the target"
        );
        assert_eq!(
            message("timeout"),
            "WinRM shell was not confirmed closed on the target in time"
        );
    }

    #[test]
    fn a_refused_login_of_a_known_user_is_listed_on_that_user() {
        let lines = |user_id| {
            render(AuditEvent::UserAuthenticationFailed {
                session_id: UserSessionId(SESSION),
                client_ip: client(),
                username: "alice@EXAMPLE.TEST".into(),
                credentials: "kerberos".into(),
                reason: "a credential bound to another SID".into(),
                user_id,
            })
        };
        let known = lines(Some(UserId(USER)));
        assert!(
            known.contains(&format!("related_users=${USER}$")),
            "{known:?}"
        );
        assert!(known.contains(&format!("user_id={USER}")), "{known:?}");
        let unknown = lines(None);
        assert!(!unknown.iter().any(|l| l.starts_with("related_users=")));
    }

    #[test]
    fn target_events_keep_their_fields() {
        assert_eq!(
            render(WinRmAuditEvent::TargetAuthentication {
                subject: subject(),
                mechanism: Some("Kerberos".into()),
                kerberos_expected: true,
                ntlm_fallback: false,
                failure: None,
            }),
            with_subject(
                "WinRmTargetAuthentication1",
                &[
                    "mechanism=Kerberos",
                    "kerberos_expected=true",
                    "ntlm_fallback=false",
                    "message=WinRM target authentication",
                ]
            )
        );
        assert_eq!(
            render(WinRmAuditEvent::CertificateMismatch {
                subject: subject(),
                host: "dc.example.test".into(),
                port: 5986,
                presented_sha256: "AA".into(),
                pinned_sha256: "BB, CC".into(),
            }),
            with_subject(
                "WinRmCertificateMismatch1",
                &[
                    "host=dc.example.test",
                    "port=5986",
                    "presented_sha256=AA",
                    "pinned_sha256=BB, CC",
                    "message=WinRM target certificate does not match the pinned fingerprint",
                ]
            )
        );
    }

    #[test]
    fn request_events_keep_their_fields() {
        assert_eq!(
            render(WinRmAuditEvent::NonShellRequestAllowed {
                subject: subject(),
                action: Some("Get".into()),
                resource_uri: None,
                message_id: Some("M1".into()),
            }),
            with_subject(
                "WinRmNonShellRequestAllowed1",
                &[
                    "action=Get",
                    "message_id=M1",
                    "message=WinRM non-shell (WMI/CIM) request forwarded",
                ]
            )
        );
        assert_eq!(
            render(WinRmAuditEvent::CommandStarted {
                subject: subject(),
                shell_id: Some("S1".into()),
                command_id: None,
                kind: "cmd",
                command: "dir".into(),
                command_truncated: false,
                command_length: None,
                command_sha256: None,
                body_length: 10,
                body_sha256: "ab".into(),
                message_id: Some("M1".into()),
                continuation: false,
                payload_length: None,
                payload_sha256: None,
                script: None,
            }),
            with_subject(
                "WinRmCommandStarted1",
                &[
                    "shell_id=S1",
                    "kind=cmd",
                    "command=dir",
                    "command_truncated=false",
                    "body_length=10",
                    "body_sha256=ab",
                    "message_id=M1",
                    "continuation=false",
                    "message=WinRM command",
                ]
            )
        );
        assert_eq!(
            render(WinRmAuditEvent::CommandStarted {
                subject: subject(),
                shell_id: Some("S1".into()),
                command_id: Some("C1".into()),
                kind: "powershell",
                command: "dir".into(),
                command_truncated: false,
                command_length: Some(3),
                command_sha256: Some("ab".into()),
                body_length: 10,
                body_sha256: "ef".into(),
                message_id: Some("M2".into()),
                continuation: true,
                payload_length: Some(9),
                payload_sha256: Some("cd".into()),
                script: Some(true),
            }),
            with_subject(
                "WinRmCommandStarted1",
                &[
                    "shell_id=S1",
                    "command_id=C1",
                    "kind=powershell",
                    "command=dir",
                    "command_truncated=false",
                    "command_length=3",
                    "command_sha256=ab",
                    "body_length=10",
                    "body_sha256=ef",
                    "message_id=M2",
                    "continuation=true",
                    "payload_length=9",
                    "payload_sha256=cd",
                    "script=true",
                    "message=WinRM command",
                ]
            )
        );
        assert_eq!(
            render(WinRmAuditEvent::InputSent {
                subject: subject(),
                shell_id: None,
                command_id: Some("C1".into()),
                streams: "stdin".into(),
                stream_count: 1,
                encoded_bytes: 8,
                end: true,
            }),
            with_subject(
                "WinRmInputSent1",
                &[
                    "command_id=C1",
                    "streams=stdin",
                    "stream_count=1",
                    "encoded_bytes=8",
                    "end=true",
                    "message=WinRM input sent",
                ]
            )
        );
        assert_eq!(
            render(WinRmAuditEvent::RequestBlocked {
                subject: subject(),
                action: None,
                shell_id: Some("S1".into()),
                message_id: Some("M1".into()),
                status: 403,
                reason: "not the owner",
            }),
            with_subject(
                "WinRmRequestBlocked1",
                &[
                    "shell_id=S1",
                    "message_id=M1",
                    "status=403",
                    "reason=not the owner",
                    "message=WinRM request blocked by Warpgate",
                ]
            )
        );
        assert_eq!(
            render(WinRmAuditEvent::ClientLeft {
                subject: subject(),
                action: None,
                shell_id: Some("S1".into()),
            }),
            with_subject(
                "WinRmClientLeft1",
                &[
                    "shell_id=S1",
                    "message=WinRM client left before the answer was delivered",
                ]
            )
        );
        assert_eq!(
            render(WinRmAuditEvent::AuditFailed {
                subject: subject(),
                reason: "observer_failed",
            }),
            with_subject(
                "WinRmAuditFailed1",
                &[
                    "reason=observer_failed",
                    "message=WinRM session ended: it could no longer be audited",
                ]
            )
        );
        assert_eq!(
            render(WinRmAuditEvent::RecordingFailed { subject: subject() }),
            with_subject(
                "WinRmRecordingFailed1",
                &["message=WinRM session ended: its recording could not be written"]
            )
        );
        assert_eq!(
            render(WinRmAuditEvent::UnknownRequest {
                subject: subject(),
                method: "POST".into(),
                path: "/wsman".into(),
                action: None,
                content_type: Some("text/plain".into()),
                body_length: 4,
                reason: "not SOAP",
                response_status: Some(400),
            }),
            with_subject(
                "WinRmUnknownRequest1",
                &[
                    "method=POST",
                    "path=/wsman",
                    "content_type=text/plain",
                    "body_length=4",
                    "reason=not SOAP",
                    "response_status=400",
                    "message=WinRM request that could not be classified",
                ]
            )
        );
    }

    #[test]
    fn answer_events_keep_their_fields() {
        assert_eq!(
            render(WinRmAuditEvent::CommandFinished {
                subject: subject(),
                shell_id: Some("S1".into()),
                command_id: Some("C1".into()),
                exit_code: Some(3),
                state: Some("Done".into()),
            }),
            with_subject(
                "WinRmCommandFinished1",
                &[
                    "shell_id=S1",
                    "command_id=C1",
                    "exit_code=3",
                    "state=Done",
                    "message=WinRM command finished",
                ]
            )
        );
        assert_eq!(
            render(WinRmAuditEvent::RequestRejected {
                subject: subject(),
                action: None,
                shell_id: None,
                status: 500,
                fault: Some("InvalidSelectors".into()),
            }),
            with_subject(
                "WinRmRequestRejected1",
                &[
                    "status=500",
                    "fault=InvalidSelectors",
                    "message=WinRM request rejected by the target",
                ]
            )
        );
    }

    #[test]
    fn powershell_events_keep_their_fields() {
        assert_eq!(
            render(WinRmAuditEvent::PowerShellPipelineState {
                subject: subject(),
                shell_id: None,
                command_id: Some("C1".into()),
                state: "Failed",
                error: Some("boom".into()),
                error_records: 2,
            }),
            with_subject(
                "WinRmPowerShellPipelineState1",
                &[
                    "command_id=C1",
                    "state=Failed",
                    "error=boom",
                    "error_records=2",
                    "message=PowerShell pipeline state",
                ]
            )
        );
    }

    #[test]
    fn a_note_names_its_command_only_when_it_has_one() {
        let note = |command_id: Option<&str>| {
            render(WinRmAuditEvent::PowerShellNote {
                subject: subject(),
                shell_id: Some("S1".into()),
                command_id: command_id.map(str::to_owned),
                note: "fragment dropped",
            })
        };
        let expected = |extra: &[&str]| {
            let mut rest = vec![
                "shell_id=S1",
                "note=fragment dropped",
                "message=PowerShell traffic not fully decoded",
            ];
            rest.extend(extra);
            with_subject("WinRmPowerShellNote1", &rest)
        };
        assert_eq!(note(None), expected(&[]));
        assert_eq!(note(Some("C1")), expected(&["command_id=C1"]));
    }

    #[test]
    fn a_case_folded_realm_renders_without_a_subject() {
        assert_eq!(
            render(WinRmAuditEvent::RealmCaseFolded {
                session_id: UserSessionId(SESSION),
                client_ip: client(),
                principal: "alice@example.test".into(),
                matched_realm: "EXAMPLE.TEST".into(),
            }),
            [
                "_type=WinRmRealmCaseFolded1".to_owned(),
                format!("session={SESSION}"),
                "client_ip=192.0.2.7".into(),
                "principal=alice@example.test".into(),
                "matched_realm=EXAMPLE.TEST".into(),
                "message=WinRM Kerberos realm accepted ignoring letter case".into(),
            ]
            .into_iter()
            .sorted_lines()
        );
    }

    #[test]
    fn login_refusals_render_without_a_subject() {
        assert_eq!(
            render(WinRmAuditEvent::TargetRefused {
                session_id: UserSessionId(SESSION),
                client_ip: client(),
                user_id: UserId(USER),
                username: "alice".into(),
                target_name: "nope".into(),
                reason: "unknown target".into(),
            }),
            [
                "_type=WinRmTargetRefused1".to_owned(),
                format!("session={SESSION}"),
                "client_ip=192.0.2.7".into(),
                format!("user_id={USER}"),
                "username=alice".into(),
                "target_name=nope".into(),
                format!("related_users=${USER}$"),
                "reason=unknown target".into(),
                "message=WinRM target refused".into(),
            ]
            .into_iter()
            .sorted_lines()
        );
        assert_eq!(
            render(WinRmAuditEvent::SessionEndedRefused {
                session_id: UserSessionId(SESSION),
                client_ip: None,
                user_id: UserId(USER),
                username: "alice".into(),
                target_name: "dc".into(),
            }),
            [
                "_type=WinRmSessionEndedRefused1".to_owned(),
                format!("session={SESSION}"),
                "client_ip=<unknown>".into(),
                format!("user_id={USER}"),
                "username=alice".into(),
                "target_name=dc".into(),
                format!("related_users=${USER}$"),
                "message=WinRM login refused: the session was just ended by an administrator"
                    .into(),
            ]
            .into_iter()
            .sorted_lines()
        );
        // no username, target or reason to leave empty
        assert_eq!(
            render(WinRmAuditEvent::RefusalsSummary {
                session_id: UserSessionId(SESSION),
                client_ip: client(),
                suppressed: 17,
                window_seconds: 60,
            }),
            [
                "_type=WinRmRefusalsSummary1".to_owned(),
                format!("session={SESSION}"),
                "client_ip=192.0.2.7".into(),
                "suppressed=17".into(),
                "window_seconds=60".into(),
                "message=WinRM refusals not logged one by one".into(),
            ]
            .into_iter()
            .sorted_lines()
        );
    }

    #[test]
    fn new_answer_events_render_their_fields() {
        assert_eq!(
            render(WinRmAuditEvent::CommandAccepted {
                subject: subject(),
                shell_id: Some("S1".into()),
                command_id: "C1".into(),
                message_id: "M1".into(),
                kind: "cmd",
            }),
            with_subject(
                "WinRmCommandAccepted1",
                &[
                    "shell_id=S1",
                    "command_id=C1",
                    "message_id=M1",
                    "kind=cmd",
                    "message=WinRM command accepted by the target",
                ]
            )
        );
        assert_eq!(
            render(WinRmAuditEvent::ResponseRefused {
                subject: subject(),
                action: Some("Receive".into()),
                shell_id: Some("S1".into()),
                message_id: None,
                status: Some(200),
                held_bytes: 1024,
                reason: "over_cap",
                shell_kind: "psrp",
                before_headers: true,
                keepalives_forwarded: 2,
            }),
            with_subject(
                "WinRmResponseRefused1",
                &[
                    "action=Receive",
                    "shell_id=S1",
                    "status=200",
                    "held_bytes=1024",
                    "reason=over_cap",
                    "shell_kind=psrp",
                    "before_headers=true",
                    "keepalives_forwarded=2",
                    "message=A WinRM response was refused and not forwarded",
                ]
            )
        );
    }

    fn credential(bound: Option<&str>, previous: Option<&str>) -> Vec<String> {
        render(AuditEvent::CredentialChanged {
            change: CredentialChange::Updated,
            credential_type: "Kerberos".into(),
            credential_name: Some("alice@EXAMPLE.TEST".into()),
            bound_sid: bound.map(str::to_owned),
            previous_bound_sid: previous.map(str::to_owned),
            via: CredentialChangedVia::Admin,
            user_id: UserId(USER),
            username: "alice".into(),
            actor_user_id: UserId(USER),
        })
    }

    #[test]
    fn credential_changes_carry_the_bound_sid_only_when_there_is_one() {
        let base = |extra: &[&str]| {
            let mut lines = vec![
                "_type=CredentialUpdated1".to_owned(),
                "credential_type=Kerberos".into(),
                "credential_name=alice@EXAMPLE.TEST".into(),
                "via=admin".into(),
                format!("user_id={USER}"),
                "username=alice".into(),
                format!("related_users=${USER}${USER}$"),
                "message=Updated credential".into(),
            ];
            lines.extend(extra.iter().map(|line| (*line).to_owned()));
            lines.sort();
            lines
        };
        // created with a binding, and a credential that has none
        assert_eq!(
            credential(Some("S-1-5-1"), None),
            base(&["bound_sid=S-1-5-1"])
        );
        assert_eq!(credential(None, None), base(&[]));
        // the binding changed, and was removed
        assert_eq!(
            credential(Some("S-1-5-2"), Some("S-1-5-1")),
            base(&["bound_sid=S-1-5-2", "previous_bound_sid=S-1-5-1"])
        );
        assert_eq!(
            credential(None, Some("S-1-5-1")),
            base(&["previous_bound_sid=S-1-5-1"])
        );
    }

    fn expiry() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    #[test]
    fn a_supply_names_the_account_and_when_it_ends() {
        let lines = |replaced| {
            render(WinRmAuditEvent::CredentialSupplied {
                subject: subject(),
                client_ip: client(),
                account: "CORP\\svc".into(),
                expires_at: expiry(),
                replaced,
            })
        };
        assert_eq!(
            lines(true),
            with_subject(
                "WinRmCredentialSupplied1",
                &[
                    "client_ip=192.0.2.7",
                    "account=CORP\\svc",
                    "expires_at=2027-01-15T08:00:00Z",
                    "replaced=true",
                    "message=WinRM credential supplied",
                ]
            )
        );
        assert!(lines(false).contains(&"replaced=false".to_owned()));
    }

    #[test]
    fn a_use_summary_holds_counts_only() {
        assert_eq!(
            render(WinRmAuditEvent::CredentialUsed {
                subject: subject(),
                uses: 12,
                upstream_connections: 3,
                refusals: 1,
            }),
            with_subject(
                "WinRmCredentialUsed1",
                &[
                    "uses=12",
                    "upstream_connections=3",
                    "refusals=1",
                    "message=WinRM credential use summary",
                ]
            )
        );
    }

    #[test]
    fn every_wipe_reason_renders_its_name() {
        use WinRmCredentialWipeReason as R;
        for (reason, name) in [
            (R::SessionEnd, "session_end"),
            (R::Kill, "kill"),
            (R::Stop, "stop"),
            (R::Ttl, "ttl"),
            (R::Explicit, "explicit"),
            (R::TargetRefused, "target_refused"),
            (R::Cluster, "cluster"),
            (R::Disabled, "disabled"),
            (R::Unclaimed, "unclaimed"),
        ] {
            assert_eq!(
                render(WinRmAuditEvent::CredentialWiped {
                    subject: subject(),
                    reason,
                    pending: false,
                }),
                with_subject(
                    "WinRmCredentialWiped1",
                    &[&format!("reason={name}"), "message=WinRM credential wiped"]
                )
            );
        }
    }

    #[test]
    fn a_wipe_that_waits_for_a_cleanup_does_not_claim_the_password_is_gone() {
        let text = render(WinRmAuditEvent::CredentialWiped {
            subject: subject(),
            reason: WinRmCredentialWipeReason::Explicit,
            pending: true,
        })
        .join(" ");
        assert!(text.contains("wipe pending"), "{text}");
        assert!(text.contains("pending=true"), "{text}");
        assert!(!text.contains("credential wiped"), "{text}");
    }

    #[test]
    fn a_refused_supply_says_why_and_with_which_status() {
        assert_eq!(
            render(WinRmAuditEvent::CredentialRefused {
                session_id: UserSessionId(SESSION),
                client_ip: None,
                user_id: UserId(USER),
                username: "alice".into(),
                target_name: "dc".into(),
                reason: "cluster mode",
                status: 409,
            }),
            vec![
                "_type=WinRmCredentialRefused1".to_owned(),
                format!("session={SESSION}"),
                "client_ip=<unknown>".into(),
                format!("user_id={USER}"),
                "username=alice".into(),
                "target_name=dc".into(),
                format!("related_users=${USER}$"),
                "reason=cluster mode".into(),
                "status=409".into(),
                "message=WinRM credential supply refused".into(),
            ]
            .into_iter()
            .sorted_lines()
        );
    }

    #[test]
    fn a_cleanup_that_cannot_run_says_the_credential_is_gone() {
        assert_eq!(
            render(WinRmAuditEvent::ShellCleanup {
                subject: subject(),
                shell_id: "S1".into(),
                resource_uri: None,
                trigger: "node_lost",
                outcome: CLEANUP_OUTCOME_IMPOSSIBLE,
                commands: 0,
                detail: Some(CLEANUP_IMPOSSIBLE_DETAIL.into()),
            }),
            with_subject(
                "WinRmShellCleanup1",
                &[
                    "shell_id=S1",
                    "trigger=node_lost",
                    "outcome=impossible",
                    "commands=0",
                    "detail=cleanup impossible: credential gone",
                    "message=WinRM shell could not be closed on the target: its credential is gone",
                ]
            )
        );
    }

    /// The credential events take no secret, so the rendered fields cannot
    /// hold one: with a canary standing for the password in scope, none of
    /// the events, rendered or in its `Debug` form, contains it, nor its
    /// length or a hash as a field.
    #[test]
    fn canary_credential_events_never_carry_the_secret() {
        let canary = "C4n:ary'\"%\u{e9}-p4ss";
        let events = [
            WinRmAuditEvent::CredentialSupplied {
                subject: subject(),
                client_ip: client(),
                account: "svc".into(),
                expires_at: expiry(),
                replaced: false,
            },
            WinRmAuditEvent::CredentialUsed {
                subject: subject(),
                uses: 0,
                upstream_connections: 1,
                refusals: 0,
            },
            WinRmAuditEvent::CredentialWiped {
                subject: subject(),
                reason: WinRmCredentialWipeReason::Explicit,
                pending: false,
            },
            WinRmAuditEvent::CredentialRefused {
                session_id: UserSessionId(SESSION),
                client_ip: client(),
                user_id: UserId(USER),
                username: "alice".into(),
                target_name: "dc".into(),
                reason: "body too large",
                status: 413,
            },
            WinRmAuditEvent::ShellCleanup {
                subject: subject(),
                shell_id: "S1".into(),
                resource_uri: None,
                trigger: "kill",
                outcome: CLEANUP_OUTCOME_IMPOSSIBLE,
                commands: 0,
                detail: Some(CLEANUP_IMPOSSIBLE_DETAIL.into()),
            },
        ];
        for event in events {
            let debug = format!("{event:?}");
            let lines = render(event);
            assert!(!debug.contains(canary));
            for line in &lines {
                assert!(!line.contains(canary), "secret in {line}");
                let name = line.split('=').next().unwrap();
                for forbidden in ["password", "secret", "length", "len", "hash", "sha"] {
                    assert!(
                        !name.contains(forbidden),
                        "field {name} may describe a secret"
                    );
                }
            }
        }
    }
}
