//! Stand-ins for what the relay is written against: the audit, the recording,
//! the shell state and the target's `Delete`. The audit and the compensation are
//! those of [`crate::audit_port::doubles`], wrapped where a test has to hold a
//! step back or make it fail.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Notify, Semaphore};
use tokio::time::Instant;
use tokio_util::task::TaskTracker;
use warpgate_common::{TargetId, UserId};
use warpgate_core::logging::{WinRmAuditEvent, WinRmAuditSubject};

use super::record::{RecordPort, RecordingFailed};
use super::{COMMIT_TASKS, HOLD_PERMITS, HoldPermits, RelayCtx, RelayLimits};
use crate::audit::RequestInfo;
use crate::audit_port::doubles::{AuditCall, AuditDouble, CompensateDouble};
use crate::audit_port::{
    AuditFailure, AuditPort, Audited, CompensateFailed, CompensatePort, Refusal,
};
use crate::recording::Exchange;
use crate::session_handle::SessionEnd;
use crate::state::{EndingToken, ShellAccess, ShellEffect, ShellOwner, StateFailed, StatePort};

pub fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What the doubles did, in the order they did it.
#[derive(Clone, Default)]
pub struct Trace(Arc<Mutex<Vec<String>>>);

impl Trace {
    pub fn push(&self, what: impl Into<String>) {
        locked(&self.0).push(what.into());
    }

    pub fn all(&self) -> Vec<String> {
        locked(&self.0).clone()
    }

    pub fn position(&self, what: &str) -> Option<usize> {
        locked(&self.0).iter().position(|entry| entry == what)
    }

    pub fn count(&self, what: &str) -> usize {
        locked(&self.0)
            .iter()
            .filter(|entry| *entry == what)
            .count()
    }
}

/// How a double step behaves.
#[derive(Clone, Default)]
pub enum Mode {
    #[default]
    Works,
    Fails,
    /// Waits for the notification, then works
    Held(Arc<Notify>),
    /// Never returns
    Hangs,
}

impl Mode {
    pub fn held() -> (Self, Arc<Notify>) {
        let gate = Arc::new(Notify::new());
        (Self::Held(gate.clone()), gate)
    }
}

/// The audit double, with a gate in front of `audit` and an option to panic.
pub struct AuditHarness {
    pub inner: AuditDouble,
    pub trace: Trace,
    pub gate: Mutex<Mode>,
    pub panics: Mutex<bool>,
}

impl AuditPort for AuditHarness {
    type Ticket = u32;

    fn begin(&self, info: &RequestInfo, status: u16) -> Result<u32, AuditFailure> {
        self.trace.push("begin");
        self.inner.begin(info, status)
    }

    async fn audit(
        &self,
        ticket: u32,
        chunks: &[Bytes],
        deadline: Instant,
    ) -> Result<Audited, AuditFailure> {
        self.trace.push("audit start");
        assert!(!*locked(&self.panics), "the audit panicked");
        let mode = locked(&self.gate).clone();
        match mode {
            Mode::Held(gate) => gate.notified().await,
            Mode::Hangs => std::future::pending().await,
            Mode::Works | Mode::Fails => {}
        }
        let result = self.inner.audit(ticket, chunks, deadline).await;
        self.trace.push("audit end");
        result
    }

    fn refused(&self, info: &RequestInfo, refusal: Refusal) {
        self.trace.push(format!("refused {}", refusal.why.name()));
        self.inner.refused(info, refusal);
    }

    fn missing(&self, info: &RequestInfo) {
        self.trace.push("missing");
        self.inner.missing(info);
    }

    fn created_in(&self, ticket: u32, chunks: &[Bytes]) -> Option<crate::audit_port::CreatedShell> {
        self.inner.created_in(ticket, chunks)
    }
}

impl AuditHarness {
    pub fn calls(&self) -> Vec<AuditCall> {
        self.inner.calls()
    }

    pub fn refusals(&self) -> Vec<Refusal> {
        self.calls()
            .into_iter()
            .filter_map(|call| match call {
                AuditCall::Refused(refusal) => Some(refusal),
                _ => None,
            })
            .collect()
    }

    pub fn audits(&self) -> usize {
        self.calls()
            .iter()
            .filter(|call| matches!(call, AuditCall::Audit { .. }))
            .count()
    }

    pub fn missings(&self) -> usize {
        self.calls()
            .iter()
            .filter(|call| matches!(call, AuditCall::Missing { .. }))
            .count()
    }
}

/// A recording that keeps what it is given.
pub struct RecordDouble {
    pub trace: Trace,
    pub exchanges: Mutex<Vec<Exchange>>,
    pub mode: Mutex<Mode>,
}

impl RecordDouble {
    pub fn exchanges(&self) -> Vec<Exchange> {
        locked(&self.exchanges).clone()
    }
}

impl RecordPort for RecordDouble {
    async fn flush_terminals(&self) -> Result<(), RecordingFailed> {
        self.trace.push("flush");
        Ok(())
    }

    async fn record(&self, exchange: Exchange) -> Result<(), RecordingFailed> {
        self.trace.push("record start");
        let mode = locked(&self.mode).clone();
        match mode {
            Mode::Works => {}
            Mode::Fails => return Err(RecordingFailed),
            Mode::Held(gate) => gate.notified().await,
            Mode::Hangs => std::future::pending().await,
        }
        locked(&self.exchanges).push(exchange);
        self.trace.push("record end");
        Ok(())
    }
}

/// The shell state of a session: what was stored, which ids are marked as being
/// closed, and how `persist` behaves for an answer that registers a shell.
pub struct StateDouble {
    pub trace: Trace,
    pub persisted: Mutex<Vec<Vec<ShellEffect>>>,
    pub marked: Arc<Mutex<BTreeSet<String>>>,
    pub ever_marked: Mutex<Vec<String>>,
    /// Applies to `persist` calls that carry a `Register`
    pub register_mode: Mutex<Mode>,
    pub access: Mutex<Option<ShellAccess>>,
    pub prepare_mode: Mutex<Mode>,
}

impl StateDouble {
    pub fn persisted(&self) -> Vec<Vec<ShellEffect>> {
        locked(&self.persisted).clone()
    }

    pub fn registered(&self) -> bool {
        self.persisted()
            .iter()
            .flatten()
            .any(|effect| matches!(effect, ShellEffect::Register { .. }))
    }

    pub fn deleted(&self, id: &str) -> bool {
        self.persisted()
            .iter()
            .flatten()
            .any(|effect| matches!(effect, ShellEffect::Delete { shell_id } if shell_id == id))
    }

    pub fn marks(&self) -> BTreeSet<String> {
        locked(&self.marked).clone()
    }
}

impl StatePort for StateDouble {
    async fn prepare(
        &self,
        _who: ShellOwner,
        _shell_id: Option<&str>,
    ) -> Result<ShellAccess, StateFailed> {
        let mode = locked(&self.prepare_mode).clone();
        match mode {
            Mode::Works => {}
            Mode::Fails => return Err(StateFailed),
            Mode::Held(gate) => gate.notified().await,
            Mode::Hangs => std::future::pending().await,
        }
        Ok(locked(&self.access).clone().unwrap_or(ShellAccess::UNKNOWN))
    }

    fn enqueue(&self, _who: ShellOwner, effects: Vec<ShellEffect>) {
        locked(&self.persisted).push(effects);
    }

    async fn persist(
        &self,
        _who: ShellOwner,
        effects: Vec<ShellEffect>,
    ) -> Result<(), StateFailed> {
        let registers = effects
            .iter()
            .any(|effect| matches!(effect, ShellEffect::Register { .. }));
        self.trace.push(if registers {
            "persist register"
        } else {
            "persist"
        });
        if registers {
            let mode = locked(&self.register_mode).clone();
            match mode {
                Mode::Works => {}
                Mode::Fails => return Err(StateFailed),
                Mode::Held(gate) => gate.notified().await,
                Mode::Hangs => std::future::pending().await,
            }
        }
        locked(&self.persisted).push(effects);
        self.trace.push("persisted");
        Ok(())
    }

    fn ending(&self, _who: ShellOwner, shell_id: &str) -> EndingToken {
        self.trace.push(format!("ending {shell_id}"));
        locked(&self.marked).insert(shell_id.to_owned());
        locked(&self.ever_marked).push(shell_id.to_owned());
        let marked = self.marked.clone();
        let id = shell_id.to_owned();
        EndingToken::new(move || {
            locked(&marked).remove(&id);
        })
    }
}

/// The target's `Delete`, which may be slow or never answer.
pub struct CompensateHarness {
    pub inner: CompensateDouble,
    pub trace: Trace,
    pub delay: Mutex<Option<Duration>>,
}

impl CompensatePort for CompensateHarness {
    async fn delete_shell(
        &self,
        shell_id: &str,
        resource_uri: Option<&str>,
        client_session_id: Option<&str>,
    ) -> Result<(), CompensateFailed> {
        self.trace.push(format!("target delete {shell_id}"));
        let delay = *locked(&self.delay);
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        self.inner
            .delete_shell(shell_id, resource_uri, client_session_id)
            .await
    }
}

/// What an event of the relay's own looked like.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    Opened(String),
    Cleanup {
        shell_id: String,
        trigger: &'static str,
        outcome: &'static str,
    },
    RecordingFailed,
    Other,
}

pub fn seen(event: &WinRmAuditEvent) -> Seen {
    match event {
        WinRmAuditEvent::ShellOpened { shell_id, .. } => {
            Seen::Opened(shell_id.clone().unwrap_or_default())
        }
        WinRmAuditEvent::ShellCleanup {
            shell_id,
            trigger,
            outcome,
            ..
        } => Seen::Cleanup {
            shell_id: shell_id.clone(),
            trigger,
            outcome,
        },
        WinRmAuditEvent::RecordingFailed { .. } => Seen::RecordingFailed,
        _ => Seen::Other,
    }
}

/// What runs when the relay emits an event of its own.
pub type EventHook = Box<dyn Fn(&Seen) + Send>;

pub type Ctx = RelayCtx<AuditHarness, RecordDouble, StateDouble, CompensateHarness>;

/// A session's relay with every double in reach.
pub struct Rig {
    pub ctx: Arc<Ctx>,
    pub trace: Trace,
    pub events: Arc<Mutex<Vec<Seen>>>,
    /// Runs when an event is emitted (a test can end the session at that point)
    pub on_event: Arc<Mutex<Option<EventHook>>>,
}

pub fn subject() -> WinRmAuditSubject {
    WinRmAuditSubject {
        session_id: uuid::Uuid::nil(),
        user_id: UserId(uuid::Uuid::nil()),
        username: "alice".into(),
        target_id: TargetId(uuid::Uuid::nil()),
        target_name: "dc".into(),
    }
}

impl Rig {
    pub fn new() -> Self {
        Self::with_limits(RelayLimits::default())
    }

    pub fn with_limits(limits: RelayLimits) -> Self {
        let trace = Trace::default();
        let events: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let on_event: Arc<Mutex<Option<EventHook>>> = Arc::default();
        let sink = {
            let events = events.clone();
            let on_event = on_event.clone();
            let trace = trace.clone();
            Arc::new(move |event: WinRmAuditEvent| {
                let seen = seen(&event);
                trace.push(format!("event {seen:?}"));
                locked(&events).push(seen.clone());
                if let Some(hook) = locked(&on_event).as_ref() {
                    hook(&seen);
                }
            })
        };
        let ctx = RelayCtx {
            audit: AuditHarness {
                inner: AuditDouble::default(),
                trace: trace.clone(),
                gate: Mutex::new(Mode::Works),
                panics: Mutex::new(false),
            },
            record: RecordDouble {
                trace: trace.clone(),
                exchanges: Mutex::default(),
                mode: Mutex::new(Mode::Works),
            },
            state: StateDouble {
                trace: trace.clone(),
                persisted: Mutex::default(),
                marked: Arc::default(),
                ever_marked: Mutex::default(),
                register_mode: Mutex::new(Mode::Works),
                access: Mutex::new(None),
                prepare_mode: Mutex::new(Mode::Works),
            },
            compensate: CompensateHarness {
                inner: CompensateDouble::default(),
                trace: trace.clone(),
                delay: Mutex::new(None),
            },
            who: ShellOwner {
                user: UserId(uuid::Uuid::nil()),
                target: TargetId(uuid::Uuid::nil()),
            },
            subject: subject(),
            events: sink,
            permits: HoldPermits::new(HOLD_PERMITS),
            commit_slots: Arc::new(Semaphore::new(COMMIT_TASKS)),
            session_end: SessionEnd::new(tokio_util::sync::CancellationToken::new()),
            session_tasks: TaskTracker::new(),
            runtime_tasks: TaskTracker::new(),
            limits,
        };
        Self {
            ctx: Arc::new(ctx),
            trace,
            events,
            on_event,
        }
    }

    pub fn events(&self) -> Vec<Seen> {
        locked(&self.events).clone()
    }

    /// Waits until both trackers have no task left, as the leak check of a
    /// session's end does.
    pub async fn drain(&self) {
        self.ctx.session_tasks.close();
        self.ctx.runtime_tasks.close();
        self.ctx.session_tasks.wait().await;
        self.ctx.runtime_tasks.wait().await;
    }

    /// Nothing is left that the relay took: permits, commit slots, marks.
    pub fn assert_conserved(&self) {
        assert_eq!(
            self.ctx.permits.available(),
            self.ctx.permits.total(),
            "hold permits"
        );
        assert_eq!(
            self.ctx.commit_slots.available_permits(),
            COMMIT_TASKS,
            "commit slots"
        );
        assert!(locked(&self.ctx.state.marked).is_empty(), "shell id marks");
        assert!(self.ctx.session_tasks.is_empty(), "session tasks");
        assert!(self.ctx.runtime_tasks.is_empty(), "runtime tasks");
    }
}
