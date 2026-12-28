//! What the relay is written against, over the real session: the audit over the
//! observer, the recording over the session's recorder, and the target's `Delete`
//! over a connection of its own.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;
use tokio_util::task::TaskTracker;
use warpgate_core::Services;

use super::record::{RecordPort, RecordingFailed};
use crate::audit::{ExchangeObserver, RequestInfo, ResponseAudit};
use crate::audit_port::{
    AuditFailure, AuditPort, Audited, CompensateFailed, CompensatePort, CreatedShell, Refusal,
};
use crate::cleanup::{CleanupOutcome, close_on_target, session_target};
use crate::correlator::{
    LockWait, ObserverCell, ObserverPoisoned, WinRmTargetSession, response_missing, scan_blocking,
};
use crate::recording::Exchange;
use crate::shells::AttachedShell;

/// An answer of at least this many bytes is scanned and audited on the blocking
/// pool; a smaller one inline, where the two passes cost less than the hand-over.
pub const SCAN_BLOCKING_THRESHOLD: usize = 256 * 1024;

/// How long the target is given to delete a shell that was not committed.
const COMPENSATE_CONNECT_BUDGET: Duration = Duration::from_secs(15);

/// The audit of a session's answers, over its observer.
pub struct ObserverAudit {
    cell: ObserverCell,
    /// Where a call that cannot wait for the observer is made from
    tasks: TaskTracker,
}

impl ObserverAudit {
    pub const fn new(cell: ObserverCell, tasks: TaskTracker) -> Self {
        Self { cell, tasks }
    }

    /// Runs `work` on the observer now if it is free, and otherwise from a task of the
    /// session that waits for it: the callers cannot await.
    fn call(&self, work: impl Fn(&mut ExchangeObserver) + Clone + Send + 'static) {
        match self.cell.try_with(work.clone()) {
            Ok(Some(())) | Err(ObserverPoisoned) => {}
            Ok(None) => {
                let cell = self.cell.clone();
                self.tasks.spawn(async move {
                    let _ = cell.with(work).await;
                });
            }
        }
    }
}

impl AuditPort for ObserverAudit {
    type Ticket = ResponseAudit;

    fn begin(&self, info: &RequestInfo, status: u16) -> Result<ResponseAudit, AuditFailure> {
        if self.cell.is_poisoned() {
            return Err(AuditFailure::ObserverPoisoned);
        }
        Ok(ResponseAudit::begin(info, status))
    }

    async fn audit(
        &self,
        ticket: ResponseAudit,
        chunks: &[Bytes],
        deadline: Instant,
    ) -> Result<Audited, AuditFailure> {
        let large = chunks.iter().map(Bytes::len).sum::<usize>() >= SCAN_BLOCKING_THRESHOLD;
        // pass 1 reads and digests the answer and needs no observer: outside the lock
        let ticket = if large {
            let owned = chunks.to_vec();
            scan_blocking(move || ticket.scan(&owned))
                .await
                .map_err(|ObserverPoisoned| AuditFailure::ObserverPoisoned)?
        } else {
            ticket.scan(chunks)
        };
        let created = ticket.created_shell();
        // pass 2 and the events, which run to their end once the observer is held
        if large {
            let owned = chunks.to_vec();
            return match self
                .cell
                .with_blocking_until(deadline, move |observer| {
                    observer.audit_answer(ticket, &owned)
                })
                .await
            {
                Ok(audited) => audited,
                Err(LockWait::Poisoned) => Err(AuditFailure::ObserverPoisoned),
                Err(LockWait::TimedOut) => Err(AuditFailure::LockTimeout(created)),
            };
        }
        let mut guard = match self.cell.lock_until(deadline).await {
            Ok(guard) => guard,
            Err(LockWait::Poisoned) => return Err(AuditFailure::ObserverPoisoned),
            Err(LockWait::TimedOut) => return Err(AuditFailure::LockTimeout(created)),
        };
        guard.audit_answer(ticket, chunks)
    }

    fn refused(&self, info: &RequestInfo, refusal: Refusal) {
        let info = info.clone();
        self.call(move |observer| observer.answer_refused(&info, &refusal));
    }

    fn missing(&self, info: &RequestInfo) {
        response_missing(&self.cell, &self.tasks, info.clone());
    }

    fn created_in(&self, ticket: ResponseAudit, chunks: &[Bytes]) -> Option<CreatedShell> {
        ticket.scan(chunks).created_shell()
    }

    fn forget_shell(&self, shell_id: &str) {
        let shell_id = shell_id.to_owned();
        self.call(move |observer| observer.forget_shell(&shell_id));
    }
}

/// The recording of a session.
pub struct SessionRecorder {
    session: Arc<WinRmTargetSession>,
    services: Services,
}

impl SessionRecorder {
    pub const fn new(session: Arc<WinRmTargetSession>, services: Services) -> Self {
        Self { session, services }
    }
}

impl RecordPort for SessionRecorder {
    async fn flush_terminals(&self) -> Result<(), RecordingFailed> {
        self.session
            .flush_terminals(&self.services.recordings)
            .await
    }

    async fn record(&self, exchange: Exchange) -> Result<(), RecordingFailed> {
        self.session
            .record(&self.services.recordings, exchange)
            .await
            .map(|_| ())
    }
}

/// Deletes a shell on the session's target, over a connection of its own.
pub struct TargetCompensator {
    session: Arc<WinRmTargetSession>,
    services: Services,
}

impl TargetCompensator {
    pub const fn new(session: Arc<WinRmTargetSession>, services: Services) -> Self {
        Self { session, services }
    }
}

impl CompensatePort for TargetCompensator {
    async fn delete_shell(
        &self,
        shell_id: &str,
        resource_uri: Option<&str>,
        client_session_id: Option<&str>,
    ) -> Result<(), CompensateFailed> {
        let subject = self.session.observer.shared().subject();
        let shell = AttachedShell {
            user: subject.user_id,
            target: subject.target_id,
            shell_id: shell_id.to_owned(),
            resource_uri: resource_uri.map(str::to_owned),
            client_session_id: client_session_id.map(str::to_owned),
            commands: Vec::new(),
            needs_credential: false,
        };
        let deadline = Instant::now() + COMPENSATE_CONNECT_BUDGET;
        let target = session_target(&self.services, &self.session).await;
        let outcomes = close_on_target(
            &self.services,
            &target,
            std::slice::from_ref(&shell),
            deadline,
        )
        .await;
        match outcomes.into_iter().next() {
            Some(CleanupOutcome::Ok { .. }) => Ok(()),
            Some(CleanupOutcome::Timeout | CleanupOutcome::Unreached) | None => {
                Err(CompensateFailed::Timeout)
            }
            Some(CleanupOutcome::Failed(reason) | CleanupOutcome::NotAsked(reason)) => {
                Err(CompensateFailed::Failed(reason))
            }
            Some(CleanupOutcome::Abandoned { last, .. }) => Err(CompensateFailed::Failed(last)),
            // the credential that made the shell is gone: nothing can undo the Create now
            Some(CleanupOutcome::Impossible) => Err(CompensateFailed::Failed(
                "the credential for the target is no longer held".into(),
            )),
        }
    }
}
