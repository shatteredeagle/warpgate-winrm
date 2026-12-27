//! The commit phase of one answer: from the end of the answer message until its
//! first byte may be released.
//!
//! It runs as a task of the session that the client's connection cannot cancel.
//! The steps, in order: the audit (parse and hash outside the observer's lock,
//! then the lock wait bounded by the commit deadline, then the guard, the feed
//! and the emits under it, which run to their end), the recording, the state
//! effects, the events that must not exist without them, and the hand-over of
//! the held body to the body future.
//!
//! A `Create` that the target answered is never abandoned: the task reaches
//! either *opened* (the row is stored and `ShellOpened` emitted) or *compensated*
//! (no row, or a `Delete` after it, a `Delete` on the target, `ShellCleanup`),
//! whichever way the client, the session, the database and the deadline go.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, oneshot};
use tokio::time::{Instant, timeout, timeout_at};
use tracing::{debug, error, info, warn};
use warpgate_core::logging::WinRmAuditEvent;

use super::hold::HeldBody;
use super::keepalive::KeepaliveLog;
use super::record::{ExchangeParts, RecordPort, answer_exchange};
use super::{COMPENSATE_DEADLINE, PERSIST_BOUND, RECORD_FLOOR, RelayCtx, RelayError};
use crate::audit::RequestInfo;
use crate::audit_port::{
    AuditFailure, AuditPort, Audited, CompensateFailed, CompensatePort, CreatedShell, ExchangeMeta,
    Refusal, RefusalReason,
};
use crate::session_handle::EndReason;
use crate::state::{EndingToken, Ownership, ShellEffect, StatePort};

/// How often the removal of a row is tried when the store fails, and the pause
/// between two tries.
const ROW_REMOVAL_ATTEMPTS: u32 = 5;
const ROW_REMOVAL_PAUSE: Duration = Duration::from_secs(1);

/// What the commit task hands to the body future once it has finished.
#[derive(Debug)]
pub struct Released {
    pub chunks: Vec<Bytes>,
    /// Held until the last byte is out
    pub permit: Option<OwnedSemaphorePermit>,
}

/// Everything the task needs of the answer.
pub struct CommitJob<A: AuditPort> {
    pub held: HeldBody,
    pub info: RequestInfo,
    /// The shell id the `Create` request chose, if it is one and chose
    pub named_shell: Option<String>,
    pub ticket: A::Ticket,
    pub status: u16,
    pub request_xml: Bytes,
    pub forwarded_max_envelope_size: Option<u32>,
    pub keepalives: KeepaliveLog,
    /// `EndOfMessage` plus the commit deadline
    pub deadline: Instant,
    /// The client left while the answer was held: nobody is waiting for the result
    pub departed: bool,
    /// One of the session's commit slots, freed when the task ends
    pub slot: OwnedSemaphorePermit,
    pub reply: oneshot::Sender<Result<Released, RelayError>>,
}

type Created = CreatedShell;

/// Why a shell that was created is undone, as `ShellCleanup` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Trigger {
    /// The answer could not be committed
    CommitFailed,
    /// The client left before it could be given the answer
    ClientGone,
}

impl Trigger {
    const fn name(self) -> &'static str {
        match self {
            Self::CommitFailed => "commit_failed",
            Self::ClientGone => "client_gone",
        }
    }
}

/// How the `Delete` of an undone shell went on the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Ok,
    Timeout,
    Failed,
}

impl Outcome {
    const fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Timeout => "timeout",
            Self::Failed => "failed",
        }
    }
}

fn created_shell(effects: &[ShellEffect]) -> Option<Created> {
    effects.iter().find_map(|effect| match effect {
        ShellEffect::Register {
            shell_id,
            resource_uri,
            client_session_id,
            ..
        } => Some(Created {
            shell_id: shell_id.clone(),
            client_session_id: client_session_id.clone(),
            resource_uri: resource_uri.clone(),
            from_request: false,
        }),
        _ => None,
    })
}

/// Why an unaudited answer's refusal looks the way it does.
fn audit_refusal(failure: AuditFailure) -> (RefusalReason, RelayError, Option<Created>) {
    match failure {
        AuditFailure::Unparseable => (
            RefusalReason::Unparseable,
            RelayError::Unauditable(failure),
            None,
        ),
        AuditFailure::ObserverPoisoned => {
            (RefusalReason::State, RelayError::Unauditable(failure), None)
        }
        AuditFailure::LockTimeout(created) => {
            (RefusalReason::State, RelayError::LockTimeout, created)
        }
    }
}

/// The shell a `Create` request names, when the client chose its id: `named` is the id
/// the request carries in its body (a `Create` has no `ShellId` selector).
pub(super) fn named_create(info: &RequestInfo, named: Option<&str>) -> Option<Created> {
    let shell_id = named.filter(|_| info.is_create())?.to_owned();
    Some(Created {
        shell_id,
        client_session_id: info.client_session_id.clone(),
        resource_uri: info.resource_uri.clone(),
        from_request: true,
    })
}

/// Runs the commit phase of one answer to its end.
pub async fn run<A, R, S, C>(ctx: Arc<RelayCtx<A, R, S, C>>, job: CommitJob<A>)
where
    A: AuditPort + 'static,
    R: RecordPort + 'static,
    S: StatePort + 'static,
    C: CompensatePort + 'static,
{
    let CommitJob {
        held,
        info,
        named_shell,
        ticket,
        status,
        request_xml,
        forwarded_max_envelope_size,
        keepalives,
        deadline,
        departed,
        slot: _slot,
        reply,
    } = job;
    let task = Task {
        ctx: &ctx,
        info: &info,
        named_shell: named_shell.as_deref(),
        status,
        request_xml: &request_xml,
        forwarded_max_envelope_size,
        keepalives: &keepalives,
        held: &held,
    };

    // An answer whose audit had not begun when the session ended is closed without one
    if ctx.session_end.is_ended() {
        task.session_ended_unaudited(ticket, reply);
        return;
    }

    // Steps 0 and 1: the audit. Nothing wraps it in a timer once it holds the lock.
    let audited = match task.ctx.audit.audit(ticket, held.chunks(), deadline).await {
        Ok(audited) => audited,
        Err(failure) => {
            let (why, error, created) = audit_refusal(failure);
            task.refuse_unaudited(why, error, created, reply).await;
            return;
        }
    };
    let audit_ended = Instant::now();
    // a slow audit alone cannot end a session: the steps after it get a floor
    let steps_deadline = deadline.max(audit_ended + RECORD_FLOOR);
    let Audited {
        effects,
        after_state,
        exchange_meta,
        shell_kind: _,
    } = audited;
    let created = created_shell(&effects);

    // The session may have ended during the audit
    if ctx.session_end.is_ended() {
        task.session_ended(created, reply);
        return;
    }

    // Step 2: the recording
    let exchange = answer_exchange(&task.parts(None), exchange_meta.clone());
    let recorded = timeout_at(steps_deadline, async {
        ctx.record.flush_terminals().await?;
        ctx.record.record(exchange).await
    })
    .await;
    if !matches!(recorded, Ok(Ok(()))) {
        // The answer reached the observer and is not recorded: that is a
        // recording failure in every respect, and a recorded session does not go
        // on unrecorded. Its observer, replay guard and ring end with it.
        error!("WinRM session recording failed in the commit phase, ending the session");
        task.refuse_committed(
            RefusalReason::Recording,
            RelayError::Recording,
            created,
            reply,
            Some(EndReason::RecordingFailed),
        );
        return;
    }
    // checked again before the state is touched: a kill that came while the
    // recording was slow is seen here, and a `Create` is undone without a row
    // ever having been stored
    if ctx.session_end.is_ended() {
        task.session_ended(created, reply);
        return;
    }
    // The client left while the answer was held, so nothing will ever name the shell it made:
    // whichever kind of shell it is, it is deleted at once and no row is stored for it.
    if departed {
        if let Some(created) = created {
            let token = ctx.state.ending(ctx.who, &created.shell_id);
            compensate(ctx.clone(), created, Trigger::ClientGone, token);
        }
        return;
    }

    // Step 3: the shell state
    let bound = PERSIST_BOUND.min(steps_deadline.saturating_duration_since(Instant::now()));
    let persisted = timeout(bound, ctx.state.persist(ctx.who, effects)).await;
    if !matches!(persisted, Ok(Ok(()))) {
        warn!("WinRM shell state could not be stored in time, the answer is refused");
        task.refuse_committed(
            RefusalReason::State,
            RelayError::State,
            created,
            reply,
            None,
        );
        return;
    }
    if ctx.session_end.is_ended() {
        // The flag is read after the effects were stored: either this sees it
        // and compensates, or the cleaner (which runs after the flag is set)
        // finds the registered shell; a second `Delete` is harmless.
        task.session_ended(created, reply);
        return;
    }

    // Step 4: what must not exist without the state
    for event in after_state {
        (ctx.events)(event);
    }

    // Step 5: hand the answer to the body future. A kill that came while the events were
    // emitted is seen here: the shell was just opened and is undone like any other that cannot
    // be released.
    if ctx.session_end.is_ended() {
        task.session_ended(created, reply);
        return;
    }
    let (chunks, permit) = held.into_parts();
    match reply.send(Ok(Released { chunks, permit })) {
        Ok(()) => {}
        Err(_unsent) => {
            // `HeldBody`'s permit went with the unsent value and is returned
            info!(
                action = info.action.as_deref().unwrap_or_default(),
                "answer committed, client gone"
            );
            if let Some(created) = created {
                // the client never had the answer (a transport abort after the commit
                // included), so nothing it was told names the shell: whichever kind it is, it
                // is deleted at once
                let token = ctx.state.ending(ctx.who, &created.shell_id);
                compensate(ctx.clone(), created, Trigger::ClientGone, token);
            }
        }
    }
}

/// The parts of the commit that the failure paths share.
struct Task<'a, A: AuditPort, R, S, C> {
    ctx: &'a Arc<RelayCtx<A, R, S, C>>,
    info: &'a RequestInfo,
    named_shell: Option<&'a str>,
    status: u16,
    request_xml: &'a Bytes,
    forwarded_max_envelope_size: Option<u32>,
    keepalives: &'a KeepaliveLog,
    held: &'a HeldBody,
}

impl<A, R, S, C> Task<'_, A, R, S, C>
where
    A: AuditPort + 'static,
    R: RecordPort + 'static,
    S: StatePort + 'static,
    C: CompensatePort + 'static,
{
    const fn parts(&self, fault: Option<String>) -> ExchangeParts<'_> {
        ExchangeParts {
            info: self.info,
            request_xml: self.request_xml,
            status: self.status,
            held: self.held,
            keepalives: self.keepalives,
            forwarded_max_envelope_size: self.forwarded_max_envelope_size,
            fault,
        }
    }

    const fn refusal(&self, why: RefusalReason) -> Refusal {
        Refusal {
            why,
            held_bytes: self.held.len(),
            status: Some(self.status),
            before_headers: false,
            keepalives_forwarded: self.keepalives.forwarded(),
        }
    }

    /// The audit did not run to its end, so nothing of the answer is in the
    /// observer's state. The answer is refused and what was held is recorded. A
    /// `Create` whose shell the request named is deleted on the target.
    async fn refuse_unaudited(
        &self,
        why: RefusalReason,
        error: RelayError,
        created: Option<Created>,
        reply: oneshot::Sender<Result<Released, RelayError>>,
    ) {
        self.ctx.audit.refused(self.info, self.refusal(why));
        // A `Create` that the target answered with a success status made a shell, whether or
        // not the answer could be read: the audit names it from the first pass when it could
        // (a command shell's id is only in the answer), and the one the request named is
        // undone either way.
        let named = created.or_else(|| self.named_create());
        let token = named
            .as_ref()
            .filter(|_| {
                matches!(error, RelayError::LockTimeout) || (200..300).contains(&self.status)
            })
            .map(|created| self.ctx.state.ending(self.ctx.who, &created.shell_id));
        let _ = reply.send(Err(error));
        if let (Some(created), Some(token)) = (named, token) {
            compensate(self.ctx.clone(), created, Trigger::CommitFailed, token);
        }
        let exchange = answer_exchange(
            &self.parts(Some(format!("warpgate: answer refused: {}", why.name()))),
            ExchangeMeta::default(),
        );
        if timeout(RECORD_FLOOR, self.ctx.record.record(exchange))
            .await
            .map_or(true, |written| written.is_err())
        {
            error!("WinRM session recording failed, ending the session");
            self.ctx.end_for_recording_failure();
        }
    }

    /// The `Create` of a shell the client named, if this answer is to one.
    fn named_create(&self) -> Option<Created> {
        named_create(self.info, self.named_shell)
    }

    /// The session ended before the audit of the answer began. The answer is closed without
    /// one; the shell a `Create` made is undone, as no row or audit will ever know of it: the
    /// id the client chose, or else the one the target put in the answer.
    fn session_ended_unaudited(
        &self,
        ticket: A::Ticket,
        reply: oneshot::Sender<Result<Released, RelayError>>,
    ) {
        self.ctx.audit.missing(self.info);
        let made = self
            .ctx
            .audit
            .created_in(ticket, self.held.chunks())
            .or_else(|| self.named_create());
        if let Some(created) = made {
            let token = self.ctx.state.ending(self.ctx.who, &created.shell_id);
            compensate(self.ctx.clone(), created, Trigger::CommitFailed, token);
        }
        let _ = reply.send(Err(RelayError::SessionEnded));
    }

    /// The answer was audited and then could not be committed. A created shell
    /// is marked as being closed before the body is told to abort, and is then
    /// undone.
    fn refuse_committed(
        &self,
        why: RefusalReason,
        error: RelayError,
        created: Option<Created>,
        reply: oneshot::Sender<Result<Released, RelayError>>,
        end_session: Option<EndReason>,
    ) {
        self.ctx.audit.refused(self.info, self.refusal(why));
        let token = created
            .as_ref()
            .map(|created| self.ctx.state.ending(self.ctx.who, &created.shell_id));
        let _ = reply.send(Err(error));
        // after the body was told why: ending the session wakes it too
        match end_session {
            Some(EndReason::RecordingFailed) => self.ctx.end_for_recording_failure(),
            Some(reason) => self.ctx.session_end.end(reason),
            None => {}
        }
        if let (Some(created), Some(token)) = (created, token) {
            compensate(self.ctx.clone(), created, Trigger::CommitFailed, token);
        }
    }

    /// The session ended in the commit phase. An answer that made a shell is
    /// compensated and refused; any other answer is abandoned with the session.
    fn session_ended(
        &self,
        created: Option<Created>,
        reply: oneshot::Sender<Result<Released, RelayError>>,
    ) {
        if created.is_some() {
            self.refuse_committed(
                RefusalReason::State,
                RelayError::SessionEnded,
                created,
                reply,
                None,
            );
        } else {
            debug!("the session ended while an answer was committed, the answer is dropped");
            let _ = reply.send(Err(RelayError::SessionEnded));
        }
    }
}

/// Whether nobody has the shell `shell_id` registered: not another user or session, and not
/// this one (nothing of this `Create` was stored, as its answer was not read).
async fn named_shell_is_free<A, R, S, C>(ctx: &RelayCtx<A, R, S, C>, shell_id: &str) -> bool
where
    S: StatePort,
{
    matches!(
        timeout(PERSIST_BOUND, ctx.state.prepare(ctx.who, Some(shell_id))).await,
        Ok(Ok(access)) if access.ownership == Ownership::Unknown
    )
}

/// Undoes a created shell on a task of the runtime, which the end of the session
/// cannot abort: the row is removed, the shell is deleted on the target, and
/// `ShellCleanup` says how it went. `token` keeps the shell id marked as being
/// closed until the end.
pub(super) fn compensate<A, R, S, C>(
    ctx: Arc<RelayCtx<A, R, S, C>>,
    created: Created,
    trigger: Trigger,
    token: EndingToken,
) where
    A: AuditPort + 'static,
    R: RecordPort + 'static,
    S: StatePort + 'static,
    C: CompensatePort + 'static,
{
    let runtime = ctx.runtime_tasks.clone();
    runtime.spawn(async move {
        let _token = token;
        if created.from_request && !named_shell_is_free(&ctx, &created.shell_id).await {
            // the answer was not read, so the target may have made a shell under another
            // id; the id the client named may be somebody else's shell, which is not deleted
            error!(
                shell_id = created.shell_id,
                "a WinRM shell the client named is not deleted: it is registered, or the state cannot say"
            );
            return;
        }
        ctx.audit.forget_shell(&created.shell_id);
        let Created {
            shell_id,
            client_session_id,
            resource_uri,
            from_request: _,
        } = created;

        let mut row_removed = false;
        for attempt in 0..ROW_REMOVAL_ATTEMPTS {
            if ctx.state.remove(ctx.who, &shell_id).await.is_ok() {
                row_removed = true;
                break;
            }
            if attempt + 1 < ROW_REMOVAL_ATTEMPTS {
                tokio::time::sleep(ROW_REMOVAL_PAUSE).await;
            }
        }
        if !row_removed {
            error!(
                shell_id,
                "the row of an uncommitted WinRM shell could not be removed"
            );
        }

        let deleted = timeout(
            COMPENSATE_DEADLINE,
            ctx.compensate.delete_shell(
                &shell_id,
                resource_uri.as_deref(),
                client_session_id.as_deref(),
            ),
        )
        .await;
        let (outcome, detail) = match deleted {
            Ok(Ok(())) => (Outcome::Ok, None),
            Ok(Err(CompensateFailed::Timeout)) | Err(_) => (Outcome::Timeout, None),
            Ok(Err(CompensateFailed::Failed(reason))) => (Outcome::Failed, Some(reason)),
        };
        if outcome != Outcome::Ok {
            error!(
                shell_id,
                outcome = outcome.name(),
                "an uncommitted WinRM shell could not be deleted on the target"
            );
        }
        (ctx.events)(WinRmAuditEvent::ShellCleanup {
            subject: ctx.subject.clone(),
            shell_id,
            resource_uri,
            trigger: trigger.name(),
            outcome: outcome.name(),
            commands: 0,
            detail,
        });
    });
}
