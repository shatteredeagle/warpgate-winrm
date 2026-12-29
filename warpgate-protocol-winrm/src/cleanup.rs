//! Closing the shells that a session leaves on the target.
//!
//! A WS-Man shell and the commands in it belong to the target, not to the
//! connection that made them: when Warpgate drops the connection of a killed
//! session, `Start-Sleep 300` keeps running in its `wsmprovhost.exe` until the
//! shell's own idle timeout. So when a session ends and the setting for the way it ended is on (Settings >
//! WinRM: when an administrator kills it, when it expires), a task opens a fresh connection to the target, with the target's stored
//! account and its own authentication handshake, and for every shell the
//! session was using sends `Signal terminate` for the commands it knows are
//! running and then `Delete`.
//!
//! Which shells: the rows of [`crate::shell_store`] whose last request came
//! from the ending session and that the client did not `Disconnect`. A shell
//! that a later session `Reconnect`ed, or that a client detached on purpose, is
//! left alone; so is a shell of the same user and target that this session
//! never used. The node that ends the session claims each row before it sends
//! anything, so that exactly one node closes a shell and nothing attaches to it
//! meanwhile; the row is deleted when the shell is closed. A claim that is never
//! finished (the node died) is taken over by the [`crate::sweeper`], which also
//! closes the shells of sessions that ended without a node to clean up after them.
//!
//! A session that ends by itself keeps its shells for the user's next session
//! unless the setting for expiry asks for their cleanup. The rows do not record
//! the commands of a shell: the node that saw them start sends a `Signal` for
//! each before the `Delete`, another node relies on the `Delete` alone.
//!
//! Best effort, never fatal: [`SHELL_TIMEOUT`] per shell and [`SESSION_BUDGET`]
//! per session, [`MAX_PARALLEL_SESSIONS`] sessions at a time, every shell
//! audited as `WinRmShellCleanup1` with its outcome. A shell that could not be
//! closed keeps its row, claimed, and is tried again by a sweeper; when the
//! target answered and refused it [`CLOSE_ATTEMPTS`] times it is reported as
//! `abandoned` and the row goes. A target that cannot be reached or does not
//! answer never uses up a try: the shell may well be running, so its row stays
//! until the row expires. This
//! runs after the kill has closed the client connections; it never delays them.
//!
//! The target password is not kept for this. The connection resolves it like
//! any other upstream connection does, from the target as it is configured
//! now (a rotated password is the one used) through the secret backends, so
//! nothing extra sits in memory for the life of a session.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::HeaderMap;
use http_body_util::{BodyExt, Limited};
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, warn};
use uuid::Uuid;
use warpgate_common::{NodeId, TargetOptions, TargetWinRmOptions};
use warpgate_core::logging::{
    CLEANUP_IMPOSSIBLE_DETAIL, CLEANUP_OUTCOME_IMPOSSIBLE, WinRmAuditEvent, WinRmAuditSubject,
};
use warpgate_core::{ConfigProvider, Services};
use warpgate_db_entities::Parameters::WinRmPolicy;
use warpgate_tls::TlsMode;

use crate::client::{AuthObserver, UpstreamClient, UpstreamRequest, WinRmClientError};
use crate::correlator::WinRmTargetSession;
use crate::ephemeral::{CredentialCell, CredentialLease, EphemeralVault, WipeReason};
use crate::lifecycle::{ActiveSessions, SessionRegistration};
use crate::session_handle::{EndReason, SessionEnd};
use crate::shell_store::DbState;
use crate::shells::AttachedShell;

/// Most time one shell may take (its `Signal`s and its `Delete`).
pub const SHELL_TIMEOUT: Duration = Duration::from_secs(10);
/// Most time for everything of one session, connecting included.
pub const SESSION_BUDGET: Duration = Duration::from_secs(60);
/// Sessions cleaned up at the same time, all listeners together.
pub const MAX_PARALLEL_SESSIONS: usize = 4;
/// Largest answer that is read.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

const SHELL_ACTION_ROOT: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell";
const ACTION_DELETE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete";
const SIGNAL_TERMINATE: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/terminate";
const CMD_RESOURCE_URI: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd";

/// How closing one shell went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleanupOutcome {
    /// The shell is gone (`already_gone`: the target no longer knew it)
    Ok {
        already_gone: bool,
    },
    /// The target answered and refused to close the shell
    Failed(String),
    /// The target could not be asked: no connection, or the exchange broke off
    NotAsked(String),
    Timeout,
    /// The time ran out before anything was asked of the target about this shell
    Unreached,
    /// Nothing was tried: the credential that made the shell is no longer held, so no
    /// connection to the target could close it, now or later
    Impossible,
    /// Closing it did not work in `attempts` tries; the row is given up
    Abandoned {
        attempts: u32,
        last: String,
    },
}

impl CleanupOutcome {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Ok { .. } => "ok",
            Self::Failed(_) | Self::NotAsked(_) => "failed",
            Self::Timeout => "timeout",
            Self::Unreached => "unreached",
            Self::Impossible => CLEANUP_OUTCOME_IMPOSSIBLE,
            Self::Abandoned { .. } => "abandoned",
        }
    }

    pub(crate) fn detail(&self) -> Option<String> {
        match self {
            Self::Ok { already_gone: true } => Some("the target no longer had the shell".into()),
            Self::Ok { .. } => None,
            Self::Failed(reason) | Self::NotAsked(reason) => Some(bounded(reason)),
            Self::Timeout => Some("the target did not answer in time".into()),
            Self::Unreached => {
                Some("the time for closing shells ran out before the target was asked".into())
            }
            Self::Impossible => Some(CLEANUP_IMPOSSIBLE_DETAIL.into()),
            Self::Abandoned { attempts, last } => Some(bounded(&format!(
                "given up after {attempts} tries, the last: {last}"
            ))),
        }
    }

    /// Whether this is a try the target actually answered, one that counts toward
    /// giving the shell up. A target that is down, hung or not reached says nothing
    /// about the shell: it may still be running there, so its row is kept until it expires.
    const fn counts_as_a_try(&self) -> bool {
        matches!(self, Self::Failed(_))
    }

    /// What is left of the outcome in a sentence, for the audit of an abandoned shell.
    fn summary(&self) -> String {
        self.detail().unwrap_or_else(|| self.name().to_owned())
    }
}

fn bounded(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(200).collect()
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn envelope(
    to: &str,
    resource_uri: &str,
    action: &str,
    shell: &AttachedShell,
    body: &str,
) -> String {
    format!(
        concat!(
            r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" "#,
            r#"xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" "#,
            r#"xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" "#,
            r#"xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd" "#,
            r#"xmlns:rsp="{root}"><s:Header>"#,
            r#"<a:To>{to}</a:To>"#,
            r#"<w:ResourceURI s:mustUnderstand="true">{resource}</w:ResourceURI>"#,
            r#"<a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>"#,
            r#"<a:Action s:mustUnderstand="true">{action}</a:Action>"#,
            r#"<w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>"#,
            r#"<a:MessageID>uuid:{message_id}</a:MessageID>"#,
            // Windows refuses a request without a session id (fault 2150858767)
            r#"<p:SessionId s:mustUnderstand="false">uuid:{session_id}</p:SessionId>"#,
            r#"<w:Locale xml:lang="en-US" s:mustUnderstand="false"/>"#,
            r#"<w:OperationTimeout>PT10S</w:OperationTimeout>"#,
            r#"<w:SelectorSet><w:Selector Name="ShellId">{shell}</w:Selector></w:SelectorSet>"#,
            r#"</s:Header><s:Body>{body}</s:Body></s:Envelope>"#,
        ),
        root = SHELL_ACTION_ROOT,
        to = xml_escape(to),
        resource = xml_escape(resource_uri),
        action = action,
        message_id = Uuid::new_v4().to_string().to_ascii_uppercase(),
        session_id = xml_escape(
            shell
                .client_session_id
                .as_deref()
                .map_or_else(
                    || Uuid::new_v4().to_string().to_ascii_uppercase(),
                    |id| id.trim_start_matches("uuid:").to_owned(),
                )
                .as_str()
        ),
        shell = xml_escape(&shell.shell_id),
        body = body,
    )
}

/// The `Signal` request that ends a command.
pub fn terminate_request(
    to: &str,
    resource_uri: &str,
    shell: &AttachedShell,
    command_id: &str,
) -> String {
    envelope(
        to,
        resource_uri,
        &format!("{SHELL_ACTION_ROOT}/Signal"),
        shell,
        &format!(
            r#"<rsp:Signal CommandId="{}"><rsp:Code>{SIGNAL_TERMINATE}</rsp:Code></rsp:Signal>"#,
            xml_escape(command_id)
        ),
    )
}

/// The `Delete` request that closes a shell.
pub fn delete_request(to: &str, resource_uri: &str, shell: &AttachedShell) -> String {
    envelope(to, resource_uri, ACTION_DELETE, shell, "")
}

/// The target's WS-Man address as the `To` header names it.
fn wsman_address(options: &TargetWinRmOptions) -> String {
    let scheme = if options.tls.mode == TlsMode::Disabled {
        "http"
    } else {
        "https"
    };
    let host = options.host.trim_matches(['[', ']']);
    if host.contains(':') {
        format!("{scheme}://[{host}]:{}/wsman", options.port)
    } else {
        format!("{scheme}://{host}:{}/wsman", options.port)
    }
}

async fn send(
    client: &mut UpstreamClient,
    xml: String,
) -> Result<(http::StatusCode, Bytes), WinRmClientError> {
    let response = client
        .send(UpstreamRequest {
            headers: HeaderMap::new(),
            body: Bytes::from(xml),
        })
        .await?;
    let (parts, body) = response.into_parts();
    let body = Limited::new(body, MAX_ANSWER_BYTES)
        .collect()
        .await
        .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
    Ok((parts.status, body))
}

/// The target says the shell (or command) does not exist.
fn is_not_found(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body);
    text.contains("InvalidSelectors") || text.contains("2150858843")
}

/// What the target's fault says, for the audit detail.
fn describe_fault(status: http::StatusCode, body: &[u8]) -> String {
    use warpgate_winrm_soap::{Limits, Operation, parse_envelope};
    if let Ok(envelope) = parse_envelope(body, &Limits::default())
        && let Operation::Fault(fault) = envelope.classify()
    {
        let parts: Vec<String> = [
            fault.subcode,
            fault.wsman_code,
            fault.wsman_message.or(fault.reason),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !parts.is_empty() {
            return format!("the target answered {status}: {}", parts.join(" "));
        }
    }
    format!("the target answered {status}")
}

/// Whether the target refused the credential of an ask-at-connect connection with `status`.
/// Then the credential is marked rejected (wiped, never sent again: a retry would count against
/// the account's lockout) and the refusal is counted on the cell. Stored accounts are not
/// touched: their refusals are a matter of the target's configuration, not of one user's password.
fn credential_refused(client: &UpstreamClient, status: http::StatusCode) -> bool {
    if status != http::StatusCode::UNAUTHORIZED && status != http::StatusCode::FORBIDDEN {
        return false;
    }
    let Some(cell) = client.credential_cell() else {
        return false;
    };
    if crate::lifecycle::reject_supplied(cell) {
        warn!(%status, "The target refused the supplied credential while closing shells; it is not sent again");
    }
    true
}

/// Ends the commands of `shell` that are known to run, then deletes it, over
/// `client`. Not time limited here: the caller bounds it.
///
/// With an ask-at-connect credential the first 401 or 403 from the target stops everything: the
/// credential is rejected (see [`credential_refused`]) and the shell is
/// [`CleanupOutcome::Impossible`], since no retry could ever succeed with a refused password.
pub async fn close_shell(
    client: &mut UpstreamClient,
    to: &str,
    shell: &AttachedShell,
) -> CleanupOutcome {
    let resource_uri = shell.resource_uri.as_deref().unwrap_or(CMD_RESOURCE_URI);
    for command_id in &shell.commands {
        // A failed Signal does not stop the Delete: it ends the commands too
        match send(
            client,
            terminate_request(to, resource_uri, shell, command_id),
        )
        .await
        {
            Ok((status, _)) if status.is_success() => {}
            Ok((status, _)) if credential_refused(client, status) => {
                return CleanupOutcome::Impossible;
            }
            Ok((status, body)) => {
                debug!(detail = %describe_fault(status, &body), "The target refused to terminate a command");
            }
            Err(error) => debug!(%error, "Terminating a command on the target failed"),
        }
    }
    match send(client, delete_request(to, resource_uri, shell)).await {
        Ok((status, _)) if status.is_success() => CleanupOutcome::Ok {
            already_gone: false,
        },
        Ok((status, _)) if credential_refused(client, status) => CleanupOutcome::Impossible,
        Ok((_, body)) if is_not_found(&body) => CleanupOutcome::Ok { already_gone: true },
        Ok((status, body)) => CleanupOutcome::Failed(describe_fault(status, &body)),
        Err(error) => CleanupOutcome::NotAsked(error.to_string()),
    }
}

/// Closes every shell of `shells` over `client` within `deadline`; one outcome per shell, in order.
pub async fn close_shells(
    client: &mut UpstreamClient,
    to: &str,
    shells: &[AttachedShell],
    deadline: Instant,
) -> Vec<CleanupOutcome> {
    let mut outcomes = Vec::with_capacity(shells.len());
    for shell in shells {
        let left = deadline.saturating_duration_since(Instant::now());
        let budget = left.min(SHELL_TIMEOUT);
        let outcome = if client
            .credential_cell()
            .is_some_and(|cell| cell.is_rejected())
        {
            // the target refused the credential (here or elsewhere): nothing more is sent
            CleanupOutcome::Impossible
        } else if budget.is_zero() {
            // nothing was sent: the shell is not reported as one the target did not answer for
            CleanupOutcome::Unreached
        } else {
            timeout(budget, close_shell(client, to, shell))
                .await
                .unwrap_or(CleanupOutcome::Timeout)
        };
        outcomes.push(outcome);
    }
    outcomes
}

/// How a session ended, as far as the cleanup setting distinguishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupTrigger {
    /// Ended from outside: an administrator, or Warpgate itself (a removed
    /// role, an expired ticket).
    Kill,
    /// The session ended because a recording of it could not be written. The
    /// setting "cleanup on kill" governs it like a kill; the audit row names the real cause.
    RecordingFailed,
    /// The session ended because its audit stopped working. Governed by the same
    /// setting as a kill; the audit row names the real cause.
    AuditFailed,
    /// A login of the session was looked up again and is no longer allowed (locked user,
    /// address ranges, ticket gone, password changed). Cleaned up whatever the setting "cleanup on
    /// kill" says: the shells of a login that is not allowed any more are not left running.
    LoginRevoked,
    /// The session ended by itself: idle for good, or `session_max_age`.
    Expiry,
    /// The node that owned the session was stopping. Its shells were claimed
    /// by the node in the transaction that ended the session.
    Shutdown,
    /// The session ended and nobody closed its shells, so a sweeper took them:
    /// the node that owned the session was lost (or never got to it).
    NodeLost,
    /// The user was deleted: their shells, detached ones included, are owed a close.
    UserDeleted,
    /// A claim that its claimer never finished was taken over by a sweeper.
    Takeover,
}

/// The trigger of the cleanup of a session that ended for `end`; `ending` says
/// the session ended by itself.
pub(crate) fn trigger_of_end(end: &SessionEnd, ending: bool) -> CleanupTrigger {
    match end.reason() {
        Some(EndReason::Shutdown) => CleanupTrigger::Shutdown,
        Some(EndReason::NodeLost) => CleanupTrigger::NodeLost,
        Some(EndReason::RecordingFailed) => CleanupTrigger::RecordingFailed,
        Some(EndReason::AuditFailed) => CleanupTrigger::AuditFailed,
        Some(EndReason::LoginRevoked) => CleanupTrigger::LoginRevoked,
        _ if ending => CleanupTrigger::Expiry,
        _ => CleanupTrigger::Kill,
    }
}

/// Whether the end of a view is a decision of this node alone. A view that
/// loses its recording or its audit (the recordings of a stopping node are
/// shut down while its views still serve) ends here only: the session goes on
/// at the node that owns it, and closing its shells would break it.
pub(crate) fn ended_by_this_view_alone(end: &SessionEnd) -> bool {
    matches!(
        end.reason(),
        Some(EndReason::RecordingFailed | EndReason::AuditFailed)
    )
}

/// Starts the cleanup tasks of sessions.
#[derive(Clone)]
pub struct ShellCleaner {
    pub(crate) services: Services,
    pub(crate) rows: DbState,
    pub(crate) node: NodeId,
    /// Sessions cleaned up at the same time, the sweeper's included
    pub(crate) slots: Arc<Semaphore>,
    /// What the cleanup tasks run on, so that they outlive the sessions they
    /// clean up after
    pub(crate) tasks: TaskTracker,
    /// The credentials that users supplied for their connections
    pub(crate) vault: &'static EphemeralVault,
    /// The sessions of this node that use a credential, until their cleanup is done
    pub(crate) active: ActiveSessions,
}

/// Most time a cleanup holds the credential of an ask-at-connect target: the wait for a slot
/// and then the session budget. The wipe does not wait longer; shells that are left are
/// reported as impossible by a sweeper.
pub const CREDENTIAL_HOLD: Duration = Duration::from_secs(2 * SESSION_BUDGET.as_secs());

impl ShellCleaner {
    pub fn new(services: Services, rows: DbState, tasks: TaskTracker) -> Self {
        Self {
            node: services.cluster.node_id,
            services,
            rows,
            tasks,
            slots: Arc::new(Semaphore::new(MAX_PARALLEL_SESSIONS)),
            vault: EphemeralVault::global(),
            active: ActiveSessions::default(),
        }
    }

    /// The sessions that use a credential, for the housekeeping of the vault.
    pub fn active_sessions(&self) -> ActiveSessions {
        self.active.clone()
    }

    /// Cleans up after `session` once `closed` is cancelled, if the config
    /// asks for it for the way the session ended: `ending` is set by the
    /// correlator before it ends a session by itself (idle, expired); a
    /// session that ends without it was ended from outside (an administrator,
    /// or Warpgate itself: a removed role, an expired ticket, a failed
    /// recording).
    pub fn watch(
        &self,
        session: Arc<WinRmTargetSession>,
        closed: CancellationToken,
        end: SessionEnd,
        ending: Arc<AtomicBool>,
    ) {
        self.spawn_watch(session, closed, end, ending, None);
    }

    /// Like [`Self::watch`], for a node's view of a session of another node:
    /// the watch ends without cleaning up when `released` is cancelled first
    /// (the node has no use for the session any more).
    pub fn watch_while_held(
        &self,
        session: Arc<WinRmTargetSession>,
        closed: CancellationToken,
        end: SessionEnd,
        ending: Arc<AtomicBool>,
        released: CancellationToken,
    ) {
        self.spawn_watch(session, closed, end, ending, Some(released));
    }

    /// `released` is set for a view of a session of another node.
    fn spawn_watch(
        &self,
        session: Arc<WinRmTargetSession>,
        closed: CancellationToken,
        end: SessionEnd,
        ending: Arc<AtomicBool>,
        released: Option<CancellationToken>,
    ) {
        let this = self.clone();
        // counted from here, not from when the task first runs: a vacuum that comes
        // between must find the credential in use
        let subject = session.observer.shared().subject();
        let registration = self.active.register(crate::lifecycle::key_of(&subject));
        if let Some(cell) = self.vault.get(registration.key()) {
            cell.mark_claimed();
        }
        self.tasks.spawn(async move {
            let view = released.is_some();
            let released = released.unwrap_or_default();
            if !ended_while_held(&closed, &released).await {
                return;
            }
            if view && ended_by_this_view_alone(&end) {
                return;
            }
            let trigger = trigger_of_end(&end, ending.load(Ordering::SeqCst));
            let cell = this.run_session(&session, trigger).await;
            this.session_over(&subject, registration, cell, trigger);
        });
    }

    /// The cleanup of the session is finished: see [`finish_session`].
    pub(crate) fn session_over(
        &self,
        subject: &WinRmAuditSubject,
        registration: SessionRegistration,
        cell: Option<Arc<CredentialCell>>,
        trigger: CleanupTrigger,
    ) {
        finish_session(self.vault, subject, registration, cell, trigger);
    }

    /// The cleanup of one ended session.
    pub async fn run(&self, session: &Arc<WinRmTargetSession>, trigger: CleanupTrigger) {
        self.run_session(session, trigger).await;
    }

    /// [`Self::run`]; for a target whose account the user supplied, the credential cell the
    /// cleanup held a lease on, so that the caller wipes it when the last session is over.
    async fn run_session(
        &self,
        session: &Arc<WinRmTargetSession>,
        trigger: CleanupTrigger,
    ) -> Option<Arc<CredentialCell>> {
        let subject = session.observer.shared().subject();
        let target = session_target(&self.services, session).await;
        if target.options.auth.ask_at_connect().is_some() {
            return self.run_with_credential(&subject, target, trigger).await;
        }
        // an unreadable setting is not read as "on": nothing is closed (a claimed
        // row is taken over by the sweeper, an unclaimed one is left alone)
        let Ok(policy) = crate::policy::read(&self.services.db).await else {
            return None;
        };
        clean_session_rows(
            &self.rows,
            self.node,
            &self.slots,
            subject.session_id,
            trigger,
            &policy,
            |shells, deadline| async move {
                close_on_target(&self.services, &target, &shells, deadline).await
            },
            |shell, outcome| report_outcome(&subject, shell, trigger, outcome),
        )
        .await;
        None
    }

    /// The cleanup of a target whose account the user supplied. It is always on, whatever the
    /// two settings say: the credential cannot come back, so shells that are not closed now
    /// can never be. It runs with a lease on the cell, so that the wipe waits for it, and
    /// for at most [`CREDENTIAL_HOLD`].
    async fn run_with_credential(
        &self,
        subject: &WinRmAuditSubject,
        target: CleanupTarget,
        trigger: CleanupTrigger,
    ) -> Option<Arc<CredentialCell>> {
        let address = wsman_address(&target.options);
        let target = Arc::new(target);
        clean_credential_session(
            self.vault,
            &self.rows,
            self.node,
            &self.slots,
            subject,
            trigger,
            CREDENTIAL_HOLD,
            move |shells, deadline, lease| async move {
                match lease {
                    Some(lease) => {
                        close_over(
                            connect_for_cleanup(&target, lease),
                            &address,
                            &shells,
                            deadline,
                        )
                        .await
                    }
                    None => vec![CleanupOutcome::Impossible; shells.len()],
                }
            },
            |shell, outcome| report_outcome(subject, shell, trigger, outcome),
        )
        .await
    }
}

/// A session is over and its shells are cleaned up. The last session of a user and target on
/// this node takes the credential with it, once nothing holds a lease on it: `cell` is the
/// one the cleanup used, so that a credential supplied again in the meantime stays.
pub(crate) fn finish_session(
    vault: &EphemeralVault,
    subject: &WinRmAuditSubject,
    registration: SessionRegistration,
    cell: Option<Arc<CredentialCell>>,
    trigger: CleanupTrigger,
) {
    let key = *registration.key();
    if !registration.finish() {
        return;
    }
    let Some(cell) = cell else {
        return;
    };
    if let Some(report) =
        crate::lifecycle::release_if_current(vault, key, &cell, trigger.wipe_reason())
    {
        crate::lifecycle::emit_wipe(subject, &report);
    }
}

/// The cleanup of the ended session of `subject` on a target whose account the user supplied,
/// with a lease on the credential held from before the first connection until the last
/// shell is settled (or `hold` has passed). `close` gets the lease, `None` when the
/// credential is gone: every shell is then reported as impossible and its row dropped. Returns
/// the cell the lease was on.
#[allow(
    clippy::too_many_arguments,
    reason = "every argument is a collaborator a test replaces"
)]
pub async fn clean_credential_session<Close, Closing>(
    vault: &EphemeralVault,
    rows: &DbState,
    node: NodeId,
    slots: &Semaphore,
    subject: &WinRmAuditSubject,
    trigger: CleanupTrigger,
    hold: Duration,
    close: Close,
    report: impl FnMut(&AttachedShell, &CleanupOutcome),
) -> Option<Arc<CredentialCell>>
where
    Close: FnOnce(Vec<AttachedShell>, Instant, Option<CredentialLease>) -> Closing,
    Closing: Future<Output = Vec<CleanupOutcome>>,
{
    let lease = vault.take_lease(&crate::lifecycle::key_of(subject));
    let cell = lease.as_ref().map(|lease| lease.cell().clone());
    // both settings are on for these targets
    let policy = WinRmPolicy {
        cleanup_on_kill: true,
        cleanup_on_expiry: true,
        ..WinRmPolicy::default()
    };
    let cleaned = timeout(
        hold,
        clean_session_rows(
            rows,
            node,
            slots,
            subject.session_id,
            trigger,
            &policy,
            // the lease sits in this closure until the close runs, and goes with the
            // connection (or with the future when the time is up)
            move |shells, deadline| close(shells, deadline, lease),
            report,
        ),
    )
    .await;
    if cleaned.is_err() {
        warn!(
            "The cleanup of the shells of an ended WinRM session ran out of time, its credential is wiped"
        );
    }
    cell
}

/// Connects to `target` with the credential in `lease`, for a cleanup. The lease keeps the
/// password usable after the cell was told to wipe, and stays with the connection.
pub async fn connect_for_cleanup(
    target: &CleanupTarget,
    lease: CredentialLease,
) -> Result<UpstreamClient, WinRmClientError> {
    UpstreamClient::connect_with_lease(&target.options, lease, Some(target.observer.clone())).await
}

/// Waits until the session has ended or the node has let go of it, and says
/// whether the session ended. An end that is there when the node lets go (the
/// entry of the session is dropped as soon as it is closed) is an end: the
/// shells the node holds are owed their close, so the end wins a tie.
pub(crate) async fn ended_while_held(
    closed: &CancellationToken,
    released: &CancellationToken,
) -> bool {
    tokio::select! {
        biased;
        () = closed.cancelled() => true,
        () = released.cancelled() => closed.is_cancelled(),
    }
}

/// Audits (and, when it failed, logs) how closing `shell` went.
pub(crate) fn report_outcome(
    subject: &WinRmAuditSubject,
    shell: &AttachedShell,
    trigger: CleanupTrigger,
    outcome: &CleanupOutcome,
) {
    if !matches!(
        outcome,
        CleanupOutcome::Ok { .. } | CleanupOutcome::Impossible
    ) {
        warn!(shell = %shell.shell_id, outcome = outcome.name(), detail = ?outcome.detail(), "Closing a WinRM shell on the target failed");
    }
    WinRmAuditEvent::ShellCleanup {
        subject: subject.clone(),
        shell_id: shell.shell_id.clone(),
        resource_uri: shell.resource_uri.clone(),
        trigger: trigger.name(),
        outcome: outcome.name(),
        commands: shell.commands.len(),
        detail: outcome.detail(),
    }
    .emit();
}

impl CleanupTrigger {
    /// Whether the session was ended from outside its own course (the setting "cleanup on
    /// kill" decides whether its shells are closed): a kill, the loss of its node, or an
    /// end Warpgate forced because the recording or the audit failed.
    pub const fn is_from_outside(self) -> bool {
        matches!(
            self,
            Self::Kill
                | Self::NodeLost
                | Self::RecordingFailed
                | Self::AuditFailed
                | Self::LoginRevoked
        )
    }

    /// Whether the shells are closed whatever the setting "cleanup on kill" says.
    pub const fn ignores_cleanup_setting(self) -> bool {
        matches!(self, Self::LoginRevoked)
    }

    /// Why the credential of the user's session is wiped when this ended it.
    pub const fn wipe_reason(self) -> WipeReason {
        match self {
            Self::Kill | Self::UserDeleted => WipeReason::AdminKill,
            Self::RecordingFailed => WipeReason::RecordingFailed,
            Self::AuditFailed => WipeReason::AuditFailed,
            Self::Expiry | Self::Takeover | Self::LoginRevoked => WipeReason::SessionEnded,
            Self::Shutdown => WipeReason::NodeStop,
            Self::NodeLost => WipeReason::SessionEnded,
        }
    }

    /// The name the audit event carries.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Kill => "kill",
            Self::RecordingFailed => "recording_failed",
            Self::AuditFailed => "audit_failed",
            Self::LoginRevoked => "login_revoked",
            Self::Expiry => "expiry",
            Self::Shutdown => "shutdown",
            Self::NodeLost => "node_lost",
            Self::UserDeleted => "user_deleted",
            Self::Takeover => "takeover",
        }
    }
}

/// The cleanup of the shell rows of the ended session `session`, by `node`.
///
/// A session that ended by itself (`Expiry`) or at the stop of its node
/// (`Shutdown`) decided in the transaction of its
/// end whether its shells are cleaned up (claimed for `node`, which this closes)
/// or kept for the next session of the user (released): the setting is not read
/// again. A session that was killed claims each row, so that exactly one node
/// closes each shell, and does nothing when the setting is off. `close` opens
/// the connection to the target and closes the shells; `report` sees the final
/// outcome of every shell. A shell that could not be closed keeps its row for
/// another try (see [`settle`]).
#[allow(
    clippy::too_many_arguments,
    reason = "every argument is a collaborator a test replaces"
)]
pub async fn clean_session_rows<Close, Closing>(
    rows: &DbState,
    node: NodeId,
    slots: &Semaphore,
    session: Uuid,
    trigger: CleanupTrigger,
    policy: &WinRmPolicy,
    close: Close,
    mut report: impl FnMut(&AttachedShell, &CleanupOutcome),
) where
    Close: FnOnce(Vec<AttachedShell>, Instant) -> Closing,
    Closing: Future<Output = Vec<CleanupOutcome>>,
{
    let from_outside = trigger.is_from_outside();
    if from_outside && !policy.cleanup_on_kill && !trigger.ignores_cleanup_setting() {
        return;
    }
    // A killed session's rows are claimed before the wait for a slot, so that no
    // sweeper takes them for the loss of a node while the cleanups ahead run;
    // the claim is renewed when the slot is there.
    let claimed_early = from_outside || trigger == CleanupTrigger::Takeover;
    let early = if claimed_early {
        let Ok(shells) = rows.claim_unclaimed(node, session).await else {
            warn!("The shells of an ended WinRM session could not be read for cleanup");
            return;
        };
        Some(shells)
    } else {
        None
    };
    if early.as_ref().is_some_and(Vec::is_empty) {
        return;
    }
    let Ok(_slot) = slots.acquire().await else {
        return;
    };
    let mut shells = if let Some(shells) = early {
        rows.renew_claims(node, &shells).await;
        shells
    } else {
        let shells = match trigger {
            CleanupTrigger::Expiry | CleanupTrigger::Shutdown => {
                rows.claimed_by(node, session).await
            }
            _ => rows.claim_unclaimed(node, session).await,
        };
        let Ok(shells) = shells else {
            warn!("The shells of an ended WinRM session could not be read for cleanup");
            return;
        };
        shells
    };
    if shells.is_empty() {
        return;
    }
    // shells never tried go first (the sort is stable)
    shells.sort_by_key(|shell| rows.was_tried(shell));
    let deadline = Instant::now() + SESSION_BUDGET;
    let outcomes = close(shells.clone(), deadline).await;
    for (shell, outcome) in shells.iter().zip(&outcomes) {
        settle(rows, node, shell, trigger, outcome, true, &mut report).await;
    }
}

/// Most refusals by the target for one shell that a node accepts before it gives the row up.
pub const CLOSE_ATTEMPTS: u32 = 4;

/// Reports how closing `shell` ended and deletes its row, or keeps the row for
/// another try. A shell that was not closed (the target did not answer, could
/// not be reached, or was not asked before the time ran out) stays in the table,
/// claimed. Only an answer that refuses the close counts toward the
/// [`CLOSE_ATTEMPTS`] after which the row is reported as `abandoned`; the rest
/// waits for the row's expiry. `retry` is false for a shell whose target is gone, which no try
/// would reach.
pub(crate) async fn settle(
    rows: &DbState,
    node: NodeId,
    shell: &AttachedShell,
    trigger: CleanupTrigger,
    outcome: &CleanupOutcome,
    retry: bool,
    report: &mut impl FnMut(&AttachedShell, &CleanupOutcome),
) {
    let closed = matches!(outcome, CleanupOutcome::Ok { .. });
    // a retry can never succeed once the credential is gone: reported once, the row dropped
    let impossible = matches!(outcome, CleanupOutcome::Impossible);
    let kept = !closed
        && !impossible
        && retry
        && if matches!(outcome, CleanupOutcome::Unreached) {
            // nothing was asked of the target: not a try, and the shell stays untried
            true
        } else {
            let failures = rows.note_failure(shell, outcome.counts_as_a_try());
            if outcome.counts_as_a_try() && failures >= CLOSE_ATTEMPTS {
                let abandoned = CleanupOutcome::Abandoned {
                    attempts: failures,
                    last: outcome.summary(),
                };
                report(shell, &abandoned);
                false
            } else {
                warn!(shell = %shell.shell_id, outcome = outcome.name(), failures, "A WinRM shell could not be closed, the row is kept for another try");
                true
            }
        };
    if kept {
        if rows
            .keep_for_retry(node, shell, trigger == CleanupTrigger::UserDeleted)
            .await
            .is_err()
        {
            // the claim stands as it was and is taken over in time
            warn!(shell = %shell.shell_id, "The row of a WinRM shell could not be kept for another try");
        }
        return;
    }
    if closed || impossible || !retry {
        report(shell, outcome);
    }
    if rows.finish_cleanup(node, shell).await.is_err() {
        warn!(shell = %shell.shell_id, "The row of a closed WinRM shell could not be deleted");
    }
}

/// What a cleanup needs to reach a target and to audit what it does there. It
/// does not need the session that opened the shells: the sweeper has none.
#[derive(Clone)]
pub struct CleanupTarget {
    pub subject: WinRmAuditSubject,
    /// The target as it is configured now, so that a rotated password applies
    pub options: TargetWinRmOptions,
    /// Told about every Negotiate handshake with the target
    pub observer: AuthObserver,
}

/// The target of `session`, as configured now; the options the session was
/// admitted with when the target cannot be read.
pub async fn session_target(
    services: &Services,
    session: &Arc<WinRmTargetSession>,
) -> CleanupTarget {
    let shared = session.observer.shared().clone();
    let subject = shared.subject();
    let options = match services
        .config_provider
        .get_target_by_id(subject.target_id)
        .await
    {
        Ok(Some(target)) => match target.options {
            TargetOptions::WinRm(options) => options,
            _ => session.admitted.options().clone(),
        },
        _ => session.admitted.options().clone(),
    };
    CleanupTarget {
        subject,
        options,
        observer: Arc::new(move |event| shared.on_target_authentication(&event)),
    }
}

/// Closes `shells` on `target`, over a connection of their own.
pub async fn close_on_target(
    services: &Services,
    target: &CleanupTarget,
    shells: &[AttachedShell],
    deadline: Instant,
) -> Vec<CleanupOutcome> {
    let address = wsman_address(&target.options);
    if target.options.auth.ask_at_connect().is_some() {
        // the lease is the credential for as long as this takes
        let Some(lease) =
            EphemeralVault::global().take_lease(&crate::lifecycle::key_of(&target.subject))
        else {
            return vec![CleanupOutcome::Impossible; shells.len()];
        };
        return close_over(
            connect_for_cleanup(target, lease),
            &address,
            shells,
            deadline,
        )
        .await;
    }
    close_over(
        UpstreamClient::connect_observed(&target.options, services, Some(target.observer.clone())),
        &address,
        shells,
        deadline,
    )
    .await
}

/// Connects with `connect` (within `deadline`) and closes `shells` over the
/// new connection. A connection that cannot be made fails every shell.
pub async fn close_over(
    connect: impl Future<Output = Result<UpstreamClient, WinRmClientError>>,
    to: &str,
    shells: &[AttachedShell],
    deadline: Instant,
) -> Vec<CleanupOutcome> {
    let all = |outcome: CleanupOutcome| vec![outcome; shells.len()];
    let budget = deadline.saturating_duration_since(Instant::now());
    let mut client = match timeout(budget, connect).await {
        Ok(Ok(client)) => client,
        Ok(Err(error)) => return all(CleanupOutcome::NotAsked(error.to_string())),
        Err(_) => return all(CleanupOutcome::Timeout),
    };
    close_shells(&mut client, to, shells, deadline).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod rows_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use tokio_util::sync::CancellationToken;

    use super::*;

    #[tokio::test]
    async fn an_end_that_is_ready_together_with_the_release_is_an_end() {
        for round in 0..500 {
            let (closed, released) = (CancellationToken::new(), CancellationToken::new());
            // the session ends and the node lets go of it before the watcher is polled
            closed.cancel();
            released.cancel();
            assert!(ended_while_held(&closed, &released).await, "round {round}");
        }
    }

    #[test]
    fn the_trigger_follows_the_reason_the_session_ended_for() {
        let ended = |reason| {
            let end = SessionEnd::new(CancellationToken::new());
            end.end(reason);
            end
        };
        for (reason, ending, expected) in [
            (EndReason::NodeLost, false, CleanupTrigger::NodeLost),
            (EndReason::NodeLost, true, CleanupTrigger::NodeLost),
            (EndReason::Shutdown, false, CleanupTrigger::Shutdown),
            (EndReason::AdminKill, false, CleanupTrigger::Kill),
            (
                EndReason::RecordingFailed,
                false,
                CleanupTrigger::RecordingFailed,
            ),
            (EndReason::AuditFailed, false, CleanupTrigger::AuditFailed),
            (EndReason::LoginRevoked, false, CleanupTrigger::LoginRevoked),
            (EndReason::Idle, true, CleanupTrigger::Expiry),
        ] {
            assert_eq!(
                trigger_of_end(&ended(reason), ending),
                expected,
                "{reason:?}"
            );
        }
        // a bare cancel is an end from outside
        let bare = SessionEnd::new(CancellationToken::new());
        bare.token().cancel();
        assert_eq!(trigger_of_end(&bare, false), CleanupTrigger::Kill);
    }

    #[test]
    fn a_view_that_lost_its_recording_does_not_clean_up_after_the_session() {
        let ended = |reason| {
            let end = SessionEnd::new(CancellationToken::new());
            end.end(reason);
            end
        };
        // the stop of a node shuts its recordings down while its views still serve
        assert!(ended_by_this_view_alone(&ended(EndReason::RecordingFailed)));
        assert!(ended_by_this_view_alone(&ended(EndReason::AuditFailed)));
        // an end that the session itself went through is everyone's
        assert!(!ended_by_this_view_alone(&ended(EndReason::AdminKill)));
        assert!(!ended_by_this_view_alone(&ended(EndReason::NodeLost)));
        assert!(!ended_by_this_view_alone(&ended(EndReason::Idle)));
        let bare = SessionEnd::new(CancellationToken::new());
        bare.token().cancel();
        assert!(!ended_by_this_view_alone(&bare));
    }

    #[test]
    fn an_outcome_that_was_never_asked_is_not_reported_as_unanswered() {
        assert_eq!(CleanupOutcome::Unreached.name(), "unreached");
        assert!(
            !CleanupOutcome::Unreached
                .detail()
                .unwrap()
                .contains("did not answer")
        );
        let abandoned = CleanupOutcome::Abandoned {
            attempts: 4,
            last: "the target did not answer in time".into(),
        };
        assert_eq!(abandoned.name(), "abandoned");
        assert!(abandoned.detail().unwrap().contains("4 tries"));
    }

    use warpgate_winrm_soap::{Limits, Operation, SignalKind, parse_envelope};

    fn shell(id: &str, session: Option<&str>) -> AttachedShell {
        AttachedShell {
            user: warpgate_common::UserId(Uuid::new_v4()),
            target: warpgate_common::TargetId(Uuid::new_v4()),
            shell_id: id.to_owned(),
            resource_uri: None,
            client_session_id: session.map(str::to_owned),
            commands: Vec::new(),
            needs_credential: false,
        }
    }

    #[test]
    fn the_requests_are_what_windows_parses() {
        let to = "https://target:5986/wsman";
        let signal = terminate_request(to, CMD_RESOURCE_URI, &shell("SHELL-1", None), "CMD-1");
        let envelope = parse_envelope(signal.as_bytes(), &Limits::default()).unwrap();
        assert_eq!(envelope.header.shell_id(), Some("SHELL-1"));
        match envelope.classify() {
            Operation::Signal(info) => {
                assert_eq!(info.command_id.as_deref(), Some("CMD-1"));
                assert_eq!(info.signal, Some(SignalKind::Terminate));
            }
            other => panic!("not a Signal: {other:?}"),
        }
        let delete = delete_request(
            to,
            "http://schemas.microsoft.com/powershell/Microsoft.PowerShell",
            &shell("SHELL-1", None),
        );
        let envelope = parse_envelope(delete.as_bytes(), &Limits::default()).unwrap();
        assert_eq!(envelope.header.shell_id(), Some("SHELL-1"));
        assert!(matches!(envelope.classify(), Operation::Delete { .. }));
        assert_eq!(
            envelope.header.resource_uri.as_deref(),
            Some("http://schemas.microsoft.com/powershell/Microsoft.PowerShell")
        );
    }

    #[test]
    fn requests_carry_the_session_id_that_windows_insists_on() {
        let request = delete_request("https://t/wsman", "uri", &shell("S", None));
        assert!(request.contains("<p:SessionId"), "{request}");
        // a shell is bound to the client session that made it: its id is reused
        let request = delete_request(
            "https://t/wsman",
            "uri",
            &shell("S", Some("uuid:0A0B0C0D-0000-4000-8000-000000000001")),
        );
        assert!(request.contains("uuid:0A0B0C0D-0000-4000-8000-000000000001</p:SessionId>"));
        assert!(
            request.contains(r#"xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd""#)
        );
    }

    #[test]
    fn ids_cannot_inject_markup() {
        let request = delete_request(
            "https://t/wsman",
            "uri",
            &shell("</w:Selector><evil/>", Some("<x/>")),
        );
        assert!(!request.contains("<evil/>"));
    }

    #[test]
    fn a_missing_shell_is_recognised() {
        assert!(is_not_found(b"<f>w:InvalidSelectors</f>"));
        assert!(is_not_found(b"<f>Code=\"2150858843\"</f>"));
        assert!(!is_not_found(b"<f>access denied</f>"));
    }

    #[test]
    fn the_audit_detail_is_bounded_and_clean() {
        let detail = CleanupOutcome::Failed(format!("a\nb{}", "x".repeat(1000)))
            .detail()
            .unwrap();
        assert!(detail.chars().count() <= 200);
        assert!(!detail.contains('\n'));
    }
}
