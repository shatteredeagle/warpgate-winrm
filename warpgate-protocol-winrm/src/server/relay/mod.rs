//! The relay: the target's answer to a request, audited before any of it reaches
//! the client, and failing closed.
//!
//! One answer passes three phases (see `commit` for the middle one):
//!
//! - **hold**: the answer is read into a bounded buffer. Nothing of it is
//!   committed, and everything here can be cancelled by the client or the
//!   session. The target's own Keepalive documents are forwarded as they
//!   complete.
//! - **commit**: audit, recording and state, on a task of the session that the
//!   client cannot cancel.
//! - **release**: the audited answer goes to the client, in the form of its leg.
//!
//! The relay is written against the traits of [`crate::audit_port`], [`crate::state`]
//! and [`record`], so that it runs without an observer, a database or a target.

pub mod adapters;
pub mod commit;
#[cfg(any(test, feature = "fuzzing"))]
mod doubles;
#[cfg(feature = "fuzzing")]
pub mod fuzz_support;
pub mod hold;
pub mod keepalive;
pub mod leg;
pub mod record;
pub mod source;
#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::Stream;
use tokio::sync::{Semaphore, oneshot};
use tokio::time::{Instant, sleep_until, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, error, warn};
use warpgate_core::logging::{WinRmAuditEvent, WinRmAuditSubject};

use self::commit::{CommitJob, Released};
use self::hold::{HeldBody, HoldPermits};
use self::keepalive::KeepaliveLog;
use self::leg::ClientLeg;
use self::record::RecordPort;
use self::source::{ResponseSource, UpstreamItem};
use crate::audit::RequestInfo;
use crate::audit_port::{AuditFailure, AuditPort, CompensatePort, Refusal, RefusalReason};
use crate::session_handle::{EndReason, SessionEnd};
use crate::state::{ShellAccess, ShellOwner, StatePort};

/// The most of one answer that is held (and recorded, where nothing else has it).
pub const MAX_HELD: usize = 4 * 1024 * 1024;

/// A hold above this takes one of the session's permits.
pub const PERMIT_THRESHOLD: usize = 64 * 1024;

/// Permits for large holds, per session.
pub const HOLD_PERMITS: usize = 4;

/// What a sealed message adds to the plaintext it carries.
pub const SEAL_OVERHEAD: usize = 64 * 1024;

/// Commit tasks that may be in flight for one session.
pub const COMMIT_TASKS: usize = 128;

/// No progress from the target for this long while an answer is being read.
pub const BODY_IDLE: Duration = Duration::from_secs(15);

/// The read time of one answer, from its first byte to its end.
pub const HOLD_DEADLINE: Duration = Duration::from_secs(60);

/// From the end of the answer message to the end of the event step.
pub const COMMIT_DEADLINE: Duration = Duration::from_secs(30);

/// What the recording, state and event steps get at least after the audit ended.
pub const RECORD_FLOOR: Duration = Duration::from_secs(5);

/// The bound on storing the shell state of an answer.
pub const PERSIST_BOUND: Duration = Duration::from_secs(15);

/// The bound on deleting an uncommitted shell on the target.
pub const COMPENSATE_DEADLINE: Duration = Duration::from_secs(15);

/// Window the client's operation timeout is taken in when a request has none.
const DEFAULT_OPERATION_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_OPERATION_TIMEOUT: Duration = Duration::from_hours(24);
const PREPARE_CAP: Duration = Duration::from_secs(10);
const HARD_MARGIN: Duration = Duration::from_secs(10);

/// The sizes the relay holds to.
#[derive(Debug, Clone, Copy)]
pub struct RelayLimits {
    pub max_held: usize,
    pub permit_threshold: usize,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_held: MAX_HELD,
            permit_threshold: PERMIT_THRESHOLD,
        }
    }
}

/// What a request's `w:OperationTimeout` means for the waits of its answer. A
/// client that sees no byte for its operation timeout plus about 15 s drops the
/// connection and retries, so no wait on its behalf may reach past that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientTimers {
    /// The client's operation timeout
    pub client_ot: Duration,
    /// The bound on looking up the shell state before the request is forwarded
    pub prepare_by: Duration,
    /// The last moment, counted from the request, at which a wait for a permit
    /// may end well
    pub hard_by: Duration,
}

impl ClientTimers {
    /// From the request's header: absent, empty, unparsable or not positive is
    /// 60 s, and more than a day is a day.
    pub fn of_request(operation_timeout: Option<Duration>) -> Self {
        Self::for_operation_timeout(operation_timeout.unwrap_or_default())
    }

    pub fn for_operation_timeout(operation_timeout: Duration) -> Self {
        let client_ot = if operation_timeout.is_zero() {
            DEFAULT_OPERATION_TIMEOUT
        } else {
            operation_timeout.min(MAX_OPERATION_TIMEOUT)
        };
        Self {
            client_ot,
            prepare_by: PREPARE_CAP.min(client_ot / 2),
            hard_by: client_ot + HARD_MARGIN,
        }
    }
}

/// How a bounded look-up of the shell state ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Prepared {
    Ready(ShellAccess),
    /// The state could not be read in time. Nothing was sent to the target.
    /// `fault_not_before` is the earliest moment at which the client is
    /// answered: a client re-polls at once, so a database that fails at once
    /// must not turn into a tight loop.
    Unavailable {
        fault_not_before: Instant,
    },
}

/// Looks up the shell the request names, for at most `prepare_by` after the
/// request was read.
pub async fn prepare_bounded<S: StatePort>(
    state: &S,
    who: ShellOwner,
    shell_id: Option<&str>,
    request_read: Instant,
    timers: &ClientTimers,
) -> Prepared {
    let fault_not_before = request_read + timers.prepare_by;
    match tokio::time::timeout_at(fault_not_before, state.prepare(who, shell_id)).await {
        Ok(Ok(access)) => Prepared::Ready(access),
        Ok(Err(_)) | Err(_) => Prepared::Unavailable { fault_not_before },
    }
}

/// Why an answer was not released (or why the body ends early).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    #[error("the answer is larger than the relay holds")]
    OverCap,
    #[error("the answer cannot be audited: {0}")]
    Unauditable(AuditFailure),
    #[error("the target's answer could not be read: {0}")]
    Upstream(String),
    #[error("the recording could not be written")]
    Recording,
    #[error("the shell state could not be stored")]
    State,
    #[error("the commit deadline expired")]
    CommitDeadline,
    #[error("the audit observer was busy until the deadline")]
    LockTimeout,
    #[error("the answer could not be sealed")]
    Seal,
    #[error("the target sent more than one answer")]
    ExtraAnswer,
    #[error("the client stopped reading")]
    Stalled,
    #[error("no room for the answer was free before the client would have given up")]
    PermitTimeout,
    #[error("the session ended")]
    SessionEnded,
    #[error("the client is gone")]
    ClientGone,
    #[error("the commit task ended without an answer")]
    CommitLost,
}

impl RelayError {
    /// The reason an event names for it, when the answer was refused. `None`
    /// for what is no refusal (the client or the session left).
    pub const fn refusal_reason(&self) -> Option<RefusalReason> {
        Some(match self {
            Self::OverCap => RefusalReason::OverCap,
            Self::Unauditable(AuditFailure::Unparseable) => RefusalReason::Unparseable,
            Self::Unauditable(_) | Self::State | Self::LockTimeout | Self::CommitLost => {
                RefusalReason::State
            }
            Self::Upstream(_) => RefusalReason::Upstream,
            Self::Recording | Self::CommitDeadline => RefusalReason::Recording,
            Self::ExtraAnswer => RefusalReason::ExtraMessage,
            Self::Stalled => RefusalReason::ClientStalled,
            Self::PermitTimeout => RefusalReason::PermitTimeout,
            Self::Seal | Self::SessionEnded | Self::ClientGone => return None,
        })
    }
}

impl From<RelayError> for std::io::Error {
    fn from(error: RelayError) -> Self {
        Self::other(error)
    }
}

/// Deletes the shell a `Create` named, for an answer that is refused before the relay starts.
/// Only a PowerShell client names its shell; a command shell's id is in the answer, which
/// nothing has read.
pub(super) fn undo_named_create<A, R, S, C>(
    ctx: &Arc<RelayCtx<A, R, S, C>>,
    info: &RequestInfo,
    named: Option<&str>,
    status: u16,
) where
    A: AuditPort + 'static,
    R: RecordPort + 'static,
    S: StatePort + 'static,
    C: CompensatePort + 'static,
{
    if !(200..300).contains(&status) {
        return;
    }
    if let Some(created) = commit::named_create(info, named) {
        let token = ctx.state.ending(ctx.who, &created.shell_id);
        commit::compensate(ctx.clone(), created, commit::Trigger::CommitFailed, token);
    }
}

/// What the relay of a session shares between its answers.
pub struct RelayCtx<A, R, S, C> {
    pub audit: A,
    pub record: R,
    pub state: S,
    pub compensate: C,
    /// The user and target of the session
    pub who: ShellOwner,
    pub subject: WinRmAuditSubject,
    /// Where the events the relay emits itself go
    pub events: Arc<dyn Fn(WinRmAuditEvent) + Send + Sync>,
    pub permits: HoldPermits,
    pub commit_slots: Arc<Semaphore>,
    pub session_end: SessionEnd,
    /// Tasks of this session: commit tasks and the recordings of what was held
    pub session_tasks: TaskTracker,
    /// Tasks that outlive the session: the compensation of a shell
    pub runtime_tasks: TaskTracker,
    pub limits: RelayLimits,
}

impl<A, R, S, C> RelayCtx<A, R, S, C> {
    /// Ends the session because a recording could not be written: the audit event naming
    /// the cause is written once per session, whichever path sees the failure first, and the
    /// end carries the reason the cleanup of the session's shells reads.
    pub fn end_for_recording_failure(&self) {
        self.session_end.end_once(EndReason::RecordingFailed, || {
            (self.events)(WinRmAuditEvent::RecordingFailed {
                subject: self.subject.clone(),
            });
        });
    }
}

/// What one request needs of its answer.
pub struct RelayRequest {
    pub info: RequestInfo,
    /// The shell id a `Create` chose in its body (it has no `ShellId` selector): that shell
    /// can be deleted without reading the answer
    pub named_shell: Option<String>,
    pub request_xml: Bytes,
    /// The HTTP status of the target's answer
    pub status: u16,
    /// When the request was read
    pub read_at: Instant,
    pub client: ClientTimers,
    /// The `MaxEnvelopeSize` the request was forwarded with, when it was lowered
    pub forwarded_max_envelope_size: Option<u32>,
    /// Cancelled when the client's connection ends
    pub connection: CancellationToken,
    /// Says when the release of the answer starts and ends
    pub release_clock: Option<Box<dyn ReleaseMark>>,
}

/// The connection's view of the release of an answer, so that a client that
/// stops reading can be told from a long poll that has nothing to read yet.
pub trait ReleaseMark: Send {
    fn start(&self);
    fn end(&self);
    /// The connection is being closed because the release did not go on (the client stopped
    /// reading, or took too long)
    fn overdue(&self) -> bool {
        false
    }
}

impl ReleaseMark for super::connection::ReleaseClock {
    fn start(&self) {
        Self::start(self);
    }

    fn end(&self) {
        Self::end(self);
    }

    fn overdue(&self) -> bool {
        Self::overdue(self)
    }
}

/// The body the client is sent: the frames of the answer, then its end. An error
/// aborts the body.
pub type RelayBody = Pin<Box<dyn Stream<Item = Result<Bytes, RelayError>> + Send>>;

/// Starts relaying the answer of the target. Returns before anything is read.
///
/// `Err` when the answer is known to be refused before its head is sent: the
/// refusal was reported, and the caller may answer with a fault instead of an
/// aborted body.
pub fn relay<A, R, S, C, Src, L>(
    ctx: Arc<RelayCtx<A, R, S, C>>,
    source: Src,
    leg: L,
    request: RelayRequest,
) -> Result<RelayBody, RelayError>
where
    A: AuditPort + 'static,
    R: RecordPort + 'static,
    S: StatePort + 'static,
    C: CompensatePort + 'static,
    Src: ResponseSource + 'static,
    L: ClientLeg + 'static,
    A::Ticket: 'static,
{
    let early = |why, error| {
        ctx.audit.refused(
            &request.info,
            Refusal {
                why,
                held_bytes: 0,
                status: Some(request.status),
                before_headers: true,
                keepalives_forwarded: 0,
            },
        );
        error
    };
    if source
        .expected_len()
        .is_some_and(|len| len > ctx.limits.max_held as u64 + source.framing_overhead())
    {
        return Err(early(RefusalReason::OverCap, RelayError::OverCap));
    }
    let ticket = ctx
        .audit
        .begin(&request.info, request.status)
        .map_err(|failure| {
            let error = RelayError::Unauditable(failure);
            let why = error.refusal_reason().unwrap_or(RefusalReason::State);
            early(why, error)
        })?;
    debug!(
        message_id = ?request.info.message_id,
        action = ?request.info.action,
        shell_id = ?request.info.shell_id,
        command_id = ?request.info.command_id,
        status = request.status,
        "Relaying the target's answer: it is read when the client's connection polls the body"
    );
    let relay = Relay {
        ctx,
        source,
        leg,
        request,
        ticket: Some(ticket),
        held: HeldBody::new(),
        keepalives: KeepaliveLog::default(),
        read: ReadTimers::default(),
        out: VecDeque::new(),
        deferred: None,
        phase: Phase::Hold,
        release_permit: None,
        committed: false,
        departed: false,
        keepalives_forwarded: 0,
        at_end: false,
    };
    Ok(Box::pin(futures::stream::unfold(
        Some(Departing(Some(relay))),
        |state| async move {
            let mut state = state?;
            let relay = state.0.as_mut()?;
            match relay.next_frame().await {
                Some(Ok(frame)) => Some((Ok(frame), Some(state))),
                Some(Err(error)) => Some((Err(error), None)),
                None => None,
            }
        },
    )))
}

/// The relay of an answer while its body is being read by the client. When the body is dropped
/// with the answer still being held (the client left), a `Create` is not abandoned: the target
/// has made a shell that nobody can name any more.
struct Departing<A, R, S, C, Src, L>(Option<Relay<A, R, S, C, Src, L>>)
where
    A: AuditPort + 'static,
    R: RecordPort + 'static,
    S: StatePort + 'static,
    C: CompensatePort + 'static,
    A::Ticket: 'static,
    Src: ResponseSource + 'static,
    L: ClientLeg + 'static;

impl<A, R, S, C, Src, L> Drop for Departing<A, R, S, C, Src, L>
where
    A: AuditPort + 'static,
    R: RecordPort + 'static,
    S: StatePort + 'static,
    C: CompensatePort + 'static,
    A::Ticket: 'static,
    Src: ResponseSource + 'static,
    L: ClientLeg + 'static,
{
    fn drop(&mut self) {
        if let Some(relay) = self.0.take() {
            relay.depart();
        }
    }
}

/// The read time an answer has used. Only time spent waiting for the target
/// counts: a wait for a permit, the commit and the release do not.
#[derive(Debug, Default)]
struct ReadTimers {
    /// A byte of the answer document has arrived
    armed: bool,
    used: Duration,
}

impl ReadTimers {
    /// How long the next read may take, `None` while nothing of the answer has
    /// arrived (a long poll waits for the target's own answer or fault).
    fn limit(&self) -> Result<Option<Duration>, RelayError> {
        if !self.armed {
            return Ok(None);
        }
        let left = HOLD_DEADLINE.saturating_sub(self.used);
        if left.is_zero() {
            return Err(RelayError::Upstream("the answer took too long".into()));
        }
        Ok(Some(BODY_IDLE.min(left)))
    }

    /// Restarts after Keepalives were forwarded: the idle timer from zero, the
    /// read time of the answer from zero, and armed again only at the first byte
    /// after them.
    const fn restart(&mut self, bytes_left: bool) {
        self.armed = bytes_left;
        self.used = Duration::ZERO;
    }
}

enum Phase {
    Hold,
    /// Handed to the commit task, which will answer
    Committing(oneshot::Receiver<Result<Released, RelayError>>),
    /// Frames are being handed out
    Releasing,
    Done,
}

struct Relay<A, R, S, C, Src, L>
where
    A: AuditPort + 'static,
    R: RecordPort + 'static,
    S: StatePort + 'static,
    C: CompensatePort + 'static,
    A::Ticket: 'static,
    Src: ResponseSource + 'static,
    L: ClientLeg + 'static,
{
    ctx: Arc<RelayCtx<A, R, S, C>>,
    source: Src,
    leg: L,
    request: RelayRequest,
    ticket: Option<A::Ticket>,
    held: HeldBody,
    keepalives: KeepaliveLog,
    read: ReadTimers,
    out: VecDeque<Bytes>,
    /// The failure of a hold step that queued frames: raised once they are out
    deferred: Option<RelayError>,
    phase: Phase,
    /// Kept until the last frame is out
    release_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    /// The audit and the recording of the answer belong to the commit task now
    committed: bool,
    /// The client left while the answer was held, and the answer is read on without it
    departed: bool,
    /// Keepalives forwarded, kept for a refusal after the log went to the commit task
    keepalives_forwarded: u32,
    /// The answer message is complete and is waiting for the end of the body or the hand-over
    at_end: bool,
}

enum Flow {
    Continue,
    HandedOver,
}

impl<A, R, S, C, Src, L> Relay<A, R, S, C, Src, L>
where
    A: AuditPort + 'static,
    R: RecordPort + 'static,
    S: StatePort + 'static,
    C: CompensatePort + 'static,
    Src: ResponseSource + 'static,
    L: ClientLeg + 'static,
    A::Ticket: 'static,
{
    async fn next_frame(&mut self) -> Option<Result<Bytes, RelayError>> {
        loop {
            if !self.out.is_empty() {
                // a release that has begun is raced with the end of the session and
                // of the connection: once either is over, nothing more is sent
                if matches!(self.phase, Phase::Releasing) {
                    if self.ctx.session_end.is_ended() {
                        self.out.clear();
                        self.end_release();
                        return Some(Err(RelayError::SessionEnded));
                    }
                    if self.request.connection.is_cancelled() {
                        self.out.clear();
                        self.end_release();
                        return Some(Err(RelayError::ClientGone));
                    }
                }
                return self.out.pop_front().map(Ok);
            }
            if let Some(error) = self.deferred.take() {
                return Some(Err(self.fail(error)));
            }
            match std::mem::replace(&mut self.phase, Phase::Done) {
                Phase::Done => {
                    self.end_release();
                    return None;
                }
                Phase::Hold => {
                    self.phase = Phase::Hold;
                    match self.hold_step().await {
                        Ok(Flow::Continue | Flow::HandedOver) => {}
                        // the Keepalives queued by this step go out before the answer is
                        // refused, as the count the refusal reports says they did
                        Err(error) if !self.out.is_empty() => self.deferred = Some(error),
                        // a `Create` whose session or client is gone is read on by its
                        // departure (see `depart`), which deletes the shell it made
                        Err(error @ (RelayError::SessionEnded | RelayError::ClientGone))
                            if self.can_depart() =>
                        {
                            return Some(Err(error));
                        }
                        Err(error) => return Some(Err(self.fail(error))),
                    }
                }
                Phase::Committing(mut reply) => {
                    debug!(
                        message_id = ?self.request.info.message_id,
                        action = ?self.request.info.action,
                        since_request_ms = self.request.read_at.elapsed().as_millis() as u64,
                        "The answer is held and waits for its commit"
                    );
                    let session = self.ctx.session_end.token().clone();
                    let connection = self.request.connection.clone();
                    // the commit task's own word comes first: it knows why
                    let released = tokio::select! {
                        biased;
                        released = &mut reply => released.unwrap_or_else(|_| {
                            error!("the commit task of an answer ended without a result");
                            Err(RelayError::CommitLost)
                        }),
                        () = session.cancelled() => Err(RelayError::SessionEnded),
                        () = connection.cancelled() => Err(RelayError::ClientGone),
                    };
                    match released {
                        Ok(released) => {
                            debug!(
                                message_id = ?self.request.info.message_id,
                                action = ?self.request.info.action,
                                since_request_ms = self.request.read_at.elapsed().as_millis() as u64,
                                "The answer is committed and goes to the client"
                            );
                            if let Some(clock) = &self.request.release_clock {
                                clock.start();
                            }
                            self.release_permit = released.permit;
                            match self.leg.release(released.chunks) {
                                Ok(frames) => {
                                    self.out.extend(frames);
                                    self.phase = Phase::Releasing;
                                }
                                Err(error) => {
                                    // the answer was audited: nothing more is reported
                                    warn!(%error, "an audited answer could not be sealed for the client");
                                    return Some(Err(RelayError::Seal));
                                }
                            }
                        }
                        Err(RelayError::CommitLost) => return Some(Err(self.commit_lost())),
                        // the commit task has done what the failure needs
                        Err(error) => return Some(Err(error)),
                    }
                }
                Phase::Releasing => {
                    // the frames are out
                    debug!(
                        message_id = ?self.request.info.message_id,
                        action = ?self.request.info.action,
                        since_request_ms = self.request.read_at.elapsed().as_millis() as u64,
                        "The answer's frames are all handed to the connection"
                    );
                    self.end_release();
                    return None;
                }
            }
        }
    }

    /// Whether the answer is a `Create`'s that is still being held for a client that is gone.
    fn can_depart(&self) -> bool {
        !self.committed
            && !self.departed
            && matches!(self.phase, Phase::Hold)
            && self.request.info.is_create()
    }

    /// The session's token, except for a departed `Create`: the session that ended is why it is
    /// read on, and the answer is the only place the shell's id may be.
    fn session_token(&self) -> CancellationToken {
        if self.departed {
            CancellationToken::new()
        } else {
            self.ctx.session_end.token().clone()
        }
    }

    /// The body was dropped. A `Create` that is still being held is read to its end on a task
    /// of the session, audited and recorded as any answer, and the shell it made is deleted;
    /// any other answer is closed without one.
    fn depart(mut self) {
        if !self.can_depart() {
            return;
        }
        self.departed = true;
        // nothing of the answer goes to the client any more
        self.out.clear();
        self.request.connection = CancellationToken::new();
        if let Some(clock) = self.request.release_clock.take() {
            clock.end();
        }
        let tasks = self.ctx.session_tasks.clone();
        tasks.spawn(async move { self.finish_departed().await });
    }

    /// The hold of the answer of a departed client, to the hand-over or to a failure.
    async fn finish_departed(mut self) {
        let finish = async {
            loop {
                match self.hold_step().await {
                    Ok(Flow::Continue) => self.out.clear(),
                    Ok(Flow::HandedOver) => return Ok(()),
                    Err(error) => return Err(error),
                }
            }
        };
        let error = match timeout(HOLD_DEADLINE, finish).await {
            Ok(Ok(())) => return,
            Ok(Err(error)) => error,
            Err(_) => RelayError::Upstream("the answer took too long".into()),
        };
        // what is held, or the id the client chose, names the shell for `fail` to undo
        self.fail(error);
    }

    fn end_release(&mut self) {
        self.release_permit = None;
        if let Some(clock) = self.request.release_clock.take() {
            clock.end();
        }
    }

    /// The commit task ended without a word, which only a panic does: what its failure paths
    /// would have done is done here, with what the request still holds. The held answer went
    /// with the task, so the recording says only that it was refused.
    fn commit_lost(&mut self) -> RelayError {
        self.phase = Phase::Done;
        self.end_release();
        self.ctx.audit.refused(
            &self.request.info,
            Refusal {
                why: RefusalReason::State,
                held_bytes: 0,
                status: Some(self.request.status),
                before_headers: false,
                keepalives_forwarded: self.keepalives_forwarded,
            },
        );
        self.record_held(Some(format!(
            "warpgate: answer refused: {}",
            RefusalReason::State.name()
        )));
        if let Some(created) = self.named_created() {
            self.undo(created, commit::Trigger::CommitFailed);
        }
        RelayError::CommitLost
    }

    /// The shell the request's `Create` named, when the client chose its id.
    fn named_created(&self) -> Option<crate::audit_port::CreatedShell> {
        commit::named_create(&self.request.info, self.request.named_shell.as_deref())
    }

    fn undo(&self, created: crate::audit_port::CreatedShell, trigger: commit::Trigger) {
        let token = self.ctx.state.ending(self.ctx.who, &created.shell_id);
        commit::compensate(self.ctx.clone(), created, trigger, token);
    }

    /// The answer to a `Create` failed to be held, so it will not be committed: the shell the
    /// target may have made is deleted. Its id is the one the held answer carries, when enough
    /// of it arrived to read; otherwise the one the client chose, which is deleted only when
    /// nobody else has it registered (the target may have used another id).
    fn undo_create(&mut self) {
        if !self.request.info.is_create() || !(200..300).contains(&self.request.status) {
            return;
        }
        let answered = self
            .ticket
            .take()
            .and_then(|ticket| self.ctx.audit.created_in(ticket, self.held.chunks()));
        let created = answered.or_else(|| self.named_created());
        if let Some(created) = created {
            let trigger = if self.departed {
                commit::Trigger::ClientGone
            } else {
                commit::Trigger::CommitFailed
            };
            self.undo(created, trigger);
        }
    }

    /// Records a failure of the hold and tells what to do with the body.
    fn fail(&mut self, error: RelayError) -> RelayError {
        self.phase = Phase::Done;
        self.end_release();
        if self.committed {
            return error;
        }
        self.committed = true;
        self.undo_create();
        if let Some(why) = error.refusal_reason() {
            self.ctx.audit.refused(
                &self.request.info,
                Refusal {
                    why,
                    held_bytes: self.held.len(),
                    status: Some(self.request.status),
                    before_headers: false,
                    keepalives_forwarded: self.keepalives.forwarded(),
                },
            );
            self.record_held(Some(format!("warpgate: answer refused: {}", why.name())));
        } else {
            self.ctx.audit.missing(&self.request.info);
            self.record_held(None);
        }
        error
    }

    /// Writes the exchange of what was held, on a task of the session, as the answer is not
    /// going on. The task keeps the hold's permit until the writer has taken the line, and
    /// gives the writer the same time as any other refused answer.
    fn record_held(&mut self, fault: Option<String>) {
        let exchange = record::answer_exchange(
            &record::ExchangeParts {
                info: &self.request.info,
                request_xml: &self.request.request_xml,
                status: self.request.status,
                held: &self.held,
                keepalives: &self.keepalives,
                forwarded_max_envelope_size: self.request.forwarded_max_envelope_size,
                fault,
            },
            crate::audit_port::ExchangeMeta::default(),
        );
        let (_, permit) = std::mem::take(&mut self.held).into_parts();
        let ctx = self.ctx.clone();
        self.ctx.session_tasks.spawn(async move {
            let _permit = permit;
            if timeout(RECORD_FLOOR, ctx.record.record(exchange))
                .await
                .map_or(true, |written| written.is_err())
            {
                error!("WinRM session recording failed, ending the session");
                ctx.end_for_recording_failure();
            }
        });
    }

    /// Reads the next item of the answer. The wait is raced with the end of the
    /// session and of the connection, and is bounded by the read timers once the
    /// answer has started.
    async fn read(&mut self) -> Result<Option<UpstreamItem>, RelayError> {
        let limit = self.read.limit()?;
        let started = Instant::now();
        let session = self.session_token();
        let connection = self.request.connection.clone();
        let next = self.source.next();
        let item = tokio::select! {
            biased;
            () = session.cancelled() => return Err(RelayError::SessionEnded),
            () = connection.cancelled() => return Err(RelayError::ClientGone),
            item = async {
                match limit {
                    Some(limit) => timeout(limit, next).await.map_err(|_| {
                        RelayError::Upstream("the target stopped sending".into())
                    }),
                    None => Ok(next.await),
                }
            } => item?,
        };
        let item = item.map_err(|error| RelayError::Upstream(error.to_string()))?;
        if self.read.armed {
            self.read.used += started.elapsed();
        } else if matches!(item, Some(UpstreamItem::Data(_))) {
            // the first byte of the answer document
            self.read.armed = true;
            self.read.used = Duration::ZERO;
        }
        Ok(item)
    }

    /// Waits for a permit, the target not being read meanwhile. The wait ends
    /// at the latest when the client would have given up.
    async fn take_permit(&mut self) -> Result<(), RelayError> {
        if self.held.has_permit() {
            return Ok(());
        }
        let hard_by = self.request.read_at + self.request.client.hard_by;
        let session = self.session_token();
        let connection = self.request.connection.clone();
        tokio::select! {
            biased;
            () = session.cancelled() => Err(RelayError::SessionEnded),
            () = connection.cancelled() => Err(RelayError::ClientGone),
            () = sleep_until(hard_by) => Err(RelayError::PermitTimeout),
            permit = self.ctx.permits.acquire() => {
                self.held.set_permit(permit);
                Ok(())
            }
        }
    }

    /// Passes a Keepalive on; says whether it was (a dropped one is no sign of life that
    /// restarts the read timers).
    fn forward(&mut self, document: Bytes) -> Result<bool, RelayError> {
        if self.keepalives.offer(Instant::now(), &document) {
            let frames = self.leg.keepalive(document).map_err(|error| {
                warn!(%error, "a keepalive of the target could not be sealed for the client");
                RelayError::Seal
            })?;
            self.out.extend(frames);
            Ok(true)
        } else {
            debug!(
                "a keepalive of the target is dropped: too soon after the last, or too many bytes"
            );
            Ok(false)
        }
    }

    /// One read of the hold phase.
    async fn hold_step(&mut self) -> Result<Flow, RelayError> {
        if self.at_end {
            // the answer message is complete; a step that was dropped while it waited for the
            // end of the body or for a commit slot goes on from there
            return self.finish_message().await;
        }
        if self.held.is_empty()
            && !self.held.has_permit()
            && self
                .source
                .expected_len()
                .is_some_and(|len| len > self.ctx.limits.permit_threshold as u64)
        {
            // the head says the answer is large: its room is awaited before the body is read
            self.take_permit().await?;
        }
        match self.read().await? {
            Some(UpstreamItem::Data(chunk)) => {
                if !self.held.push(chunk, self.ctx.limits.max_held) {
                    return Err(RelayError::OverCap);
                }
                if self.held.len() > self.ctx.limits.permit_threshold {
                    self.take_permit().await?;
                }
                let forwarded = keepalive::complete_keepalives(&mut self.held);
                if !forwarded.is_empty() {
                    let mut passed = false;
                    for document in forwarded {
                        passed |= self.forward(document)?;
                    }
                    if passed {
                        self.read.restart(!self.held.is_empty());
                    }
                }
                Ok(Flow::Continue)
            }
            Some(UpstreamItem::EndOfMessage) => {
                let leading = keepalive::take_leading(&mut self.held);
                let mut had_keepalives = false;
                for document in leading.keepalives {
                    had_keepalives |= self.forward(document)?;
                }
                if had_keepalives {
                    self.read.restart(false);
                }
                match leading.answers {
                    0 => Ok(Flow::Continue),
                    1 => {
                        self.at_end = true;
                        self.finish_message().await
                    }
                    _ => Err(RelayError::ExtraAnswer),
                }
            }
            None => {
                if !self.held.is_empty() {
                    // the target stopped inside a message: that is no answer
                    return Err(RelayError::Upstream(
                        "the answer ended inside a message".into(),
                    ));
                }
                if self.keepalives.forwarded() + self.keepalives.dropped() > 0 {
                    return Err(RelayError::Upstream(
                        "the target sent Keepalives and no answer".into(),
                    ));
                }
                // no answer at all: an empty one, which is audited and recorded
                self.hand_over().await?;
                Ok(Flow::HandedOver)
            }
        }
    }

    async fn finish_message(&mut self) -> Result<Flow, RelayError> {
        self.expect_end().await?;
        self.hand_over().await?;
        Ok(Flow::HandedOver)
    }

    /// After the answer message nothing may follow.
    async fn expect_end(&mut self) -> Result<(), RelayError> {
        // the read timers measure the wait for this too
        loop {
            match self.read().await? {
                None => return Ok(()),
                Some(UpstreamItem::EndOfMessage) => {}
                Some(UpstreamItem::Data(_)) => return Err(RelayError::ExtraAnswer),
            }
        }
    }

    /// Gives the answer to the commit task of the session and waits for it.
    async fn hand_over(&mut self) -> Result<(), RelayError> {
        let end_of_message = Instant::now();
        let hard_by = self.request.read_at + self.request.client.hard_by;
        let session = self.session_token();
        let connection = self.request.connection.clone();
        // the number of commit tasks of a session is bounded: beyond it the
        // request waits (no task is left behind for a client that is gone)
        let slot = tokio::select! {
            biased;
            () = session.cancelled() => return Err(RelayError::SessionEnded),
            () = connection.cancelled() => return Err(RelayError::ClientGone),
            () = sleep_until(hard_by) => return Err(RelayError::PermitTimeout),
            slot = self.ctx.commit_slots.clone().acquire_owned() => match slot {
                Ok(slot) => slot,
                Err(_) => return Err(RelayError::CommitLost),
            },
        };
        let Some(ticket) = self.ticket.take() else {
            return Err(RelayError::CommitLost);
        };
        let (reply, receiver) = oneshot::channel();
        let job = CommitJob::<A> {
            held: std::mem::take(&mut self.held),
            info: self.request.info.clone(),
            named_shell: self.request.named_shell.clone(),
            ticket,
            status: self.request.status,
            request_xml: self.request.request_xml.clone(),
            forwarded_max_envelope_size: self.request.forwarded_max_envelope_size,
            keepalives: {
                self.keepalives_forwarded = self.keepalives.forwarded();
                std::mem::take(&mut self.keepalives)
            },
            deadline: end_of_message + COMMIT_DEADLINE,
            departed: self.departed,
            slot,
            reply,
        };
        self.committed = true;
        let ctx = self.ctx.clone();
        self.ctx.session_tasks.spawn(commit::run(ctx, job));
        self.phase = Phase::Committing(receiver);
        Ok(())
    }
}

impl<A, R, S, C, Src, L> Drop for Relay<A, R, S, C, Src, L>
where
    A: AuditPort + 'static,
    R: RecordPort + 'static,
    S: StatePort + 'static,
    C: CompensatePort + 'static,
    A::Ticket: 'static,
    Src: ResponseSource + 'static,
    L: ClientLeg + 'static,
{
    fn drop(&mut self) {
        // The body was dropped while the answer was still being held (the
        // client left): nothing of it was audited, so the request is closed
        // without an answer, and what was held is recorded. After the hand-over
        // the commit task owns all that is left to do.
        if !self.committed {
            self.committed = true;
            self.ctx.audit.missing(&self.request.info);
            self.record_held(None);
        }
        if let Some(clock) = self.request.release_clock.take() {
            // the connection was closed by its watch with the answer still being released: the
            // client did not get the rest of an answer that was audited
            if self.committed && !self.out.is_empty() && !clock.overdue() {
                warn!(
                    "an audited answer was not delivered: the client or the session went away during its release"
                );
            }
            if self.committed && clock.overdue() {
                self.ctx.audit.refused(
                    &self.request.info,
                    Refusal {
                        why: RefusalReason::ClientStalled,
                        held_bytes: 0,
                        status: Some(self.request.status),
                        before_headers: false,
                        keepalives_forwarded: self.keepalives_forwarded,
                    },
                );
            }
            clock.end();
        }
    }
}
