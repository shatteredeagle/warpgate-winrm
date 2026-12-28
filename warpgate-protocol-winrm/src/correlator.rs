//! Folds the several client connections of one WinRM session into one Warpgate
//! session.
//!
//! PowerShell and the Python clients open more than one connection per remote
//! session. Each authenticates on its own (Basic is sent on every request), but
//! the admin UI should list one session and one recording per user, target,
//! client address and credential. The first connection to authenticate opens
//! the session; the others join it and wait for its approval instead of raising
//! their own.
//!
//! The map is in process memory. Every session also holds a claim row on its key
//! in the database (a [`ClusterLink`]), so that a node that did not open the
//! session can find it; a node other than the owner writes a presence row while
//! it serves the session. A session that has been without a
//! connection for [`IDLE_GRACE`] is ended by its owner in one short transaction
//! (the claim, the presence rows and the shells of the session), under the lock
//! of the session's row, which a connection joining at the same moment takes too.
//!
//! A session never ends because of its age. Past `session_max_age` it only
//! stops taking new connections (they open a session of their own); the
//! connections it has finish, and it ends when it has been idle.

use std::collections::{HashMap, HashMap as StdHashMap};
use std::net::IpAddr;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QuerySelect};
use time::OffsetDateTime;
use tokio::sync::{Mutex, OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, error, warn};
use warpgate_common::{
    NodeId, TargetId, TargetSessionId, TargetWinRmOptions, UserId, UserSessionId,
};
use warpgate_core::logging::WinRmAuditEvent;
use warpgate_core::recordings::{SessionRecordings, TerminalRecorder, TerminalRecordingStreamId};
use warpgate_core::{AdmittedTarget, ConfigProvider as _, WarpgateServerHandle};
use warpgate_db_entities::{Node, UserSession, WinRmSession, WinRmSessionPresence};

use crate::audit::{ExchangeObserver, ObserverShared};
use crate::constants::{
    CLOCK_MARGIN, IDS_PER_QUERY, MAX_CONNECTIONS_PER_SESSION, MAX_CONNECTIONS_PER_USER,
};
use crate::psrp::TerminalChunk;
use crate::recording::{TerminalRecordingMetadata, WinRmRecorder};
use crate::server::auth::TransportCredential;
use crate::server::relay::hold::HoldPermits;
use crate::server::relay::{COMMIT_TASKS, HOLD_PERMITS};
use crate::session_handle::{EndReason, SessionEnd, WinRmSessionHandle};
use crate::shell_store::DbState;
use crate::sweeper;

/// A session with no connection for this long ends (clients reconnect between
/// commands, so this must outlast that gap).
const IDLE_GRACE: Duration = Duration::from_secs(60);
const VACUUM_INTERVAL: Duration = Duration::from_secs(10);
/// How long a login that matches a session an administrator just ended is
/// refused. Clients reconnect within a second or two of a kill (and the
/// connections of the session notice it at slightly different moments), so
/// without this a kill is undone before it is noticed. Like the 5 s of
/// `warpgate-protocol-kubernetes` (`REFUSAL_MEMORY`), it covers a burst, it is
/// not a ban: lock or disable the user to keep them out.
const KILL_MEMORY: Duration = Duration::from_secs(10);
/// How long a login that matches the claim of a session that ended from outside
/// is refused: the kill memory of the claim row, which other nodes read. It
/// outlasts the time the sweeper of any node takes to claim the shells of the
/// session (its grace, one pass, the clock margin), so that a client cannot come
/// back and use a shell of a session that was killed before the shell is claimed:
/// the end of a session from outside, and a lost node, close its shells whatever
/// the client does next.
const KILL_WINDOW: Duration = Duration::from_secs(
    sweeper::ENDED_GRACE.as_secs()
        + sweeper::INTERVAL.as_secs()
        + sweeper::JITTER.as_secs()
        + CLOCK_MARGIN.as_secs(),
);
const _: () = assert!(KILL_WINDOW.as_secs() >= KILL_MEMORY.as_secs() + CLOCK_MARGIN.as_secs());
/// The sweeper and the cleaners take a while to claim the shells of a session
/// when their slots are busy with slow targets, so the window above is only
/// the least that the refusal lasts. Past it, the refusal goes on for as long
/// as the session left shells that nobody has claimed (when kills are cleaned
/// up), up to this long after the end.
const KILL_HOLD: Duration = Duration::from_mins(10);
/// The most that one statement or transaction of the claim loop may take. A
/// database that stalls fails the call, the same as one that errors.
const STATEMENT_BOUND: Duration = Duration::from_secs(10);
/// How far ahead of now the presence of other nodes is looked for when a node
/// that stops ends its sessions: far enough that no row counts.
const STOP_PRESENCE_HORIZON: Duration = Duration::from_hours(1);
/// How long a node that is not the owner of a session keeps it joinable after
/// its last connection closed. A connection in that time is a local hit; the
/// presence row it wrote when the count reached zero is then still fresh
/// enough (below [`IDLE_GRACE`]) to keep the owner from ending the session.
const LINGER: Duration = Duration::from_secs(20);
/// How long a connection that joins a session of another node waits between two
/// looks at the claim while the opener's approval is pending (doubling up to the maximum).
const CLAIM_POLL_INITIAL: Duration = Duration::from_millis(50);
const CLAIM_POLL_MAX: Duration = Duration::from_secs(1);
/// How often, and how long apart, an unadmitted claim that could not be
/// released is released again.
const RELEASE_RETRIES: u32 = 5;
const RELEASE_RETRY_DELAY: Duration = Duration::from_secs(2);
/// Every how many vacuum rounds the claims and presence rows that nothing
/// needs any more are deleted.
const SWEEP_EVERY: u32 = 3;
/// How much earlier than its age says a claim row counts as aged. The row is
/// dated when its statement runs, a little after the in-memory entry of the
/// same session started its own clock, so without this a connection that
/// arrives just after the entry aged would read the node's own claim as young
/// and be turned away as a foreign one.
const CLAIM_AGE_TOLERANCE: Duration = Duration::from_secs(2);

/// Whether a claim made at `created` has reached `max_age` at `now`.
fn claim_has_aged(now: OffsetDateTime, created: OffsetDateTime, max_age: Duration) -> bool {
    now - created + CLAIM_AGE_TOLERANCE >= max_age
}

/// Presence rows older than this belong to sessions that ended from outside
/// or to nodes that are gone.
const PRESENCE_KEPT: Duration = Duration::from_mins(10);

/// The sizes of correlated sessions. Read again by every login, so a change
/// of `session_max_age` applies to open sessions too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorrelatorLimits {
    /// Most connections of one session (one user, target, address, credential).
    pub max_connections_per_session: usize,
    /// Most connections of one user, across every session and address.
    pub max_connections_per_user: usize,
    /// How long a correlated session takes new connections
    /// (`winrm.session_max_age`; Kubernetes has the same setting). Past it a
    /// new connection opens a session of its own; the connections, shells and
    /// commands of the old one are not cut, and it ends once it has been idle.
    pub session_max_age: Duration,
}

impl CorrelatorLimits {
    pub fn from_config(config: &warpgate_common::WinRmConfig) -> Self {
        Self {
            max_connections_per_session: MAX_CONNECTIONS_PER_SESSION,
            max_connections_per_user: MAX_CONNECTIONS_PER_USER,
            session_max_age: config.session_max_age,
        }
    }
}

impl CorrelatorLimits {
    /// Whether a connection that joins a session holding `connections` of
    /// its own, and `user_connections` of its user across all sessions, is
    /// over a cap. Counts include the joining connection.
    const fn join_is_over_cap(&self, connections: usize, user_connections: usize) -> bool {
        connections > self.max_connections_per_session
            || user_connections > self.max_connections_per_user
    }

    /// Whether a user holding `user_connections` may not open one more session.
    const fn open_is_over_cap(&self, user_connections: usize) -> bool {
        user_connections >= self.max_connections_per_user
    }
}

impl Default for CorrelatorLimits {
    fn default() -> Self {
        Self::from_config(&warpgate_common::WinRmConfig::default())
    }
}

/// The limits as last read from the configuration, shared by the connections
/// and the vacuum task.
#[derive(Clone, Default)]
pub struct LiveLimits(Arc<RwLock<CorrelatorLimits>>);

impl LiveLimits {
    pub fn get(&self) -> CorrelatorLimits {
        self.0
            .read()
            .map_or_else(|poisoned| *poisoned.into_inner(), |limits| *limits)
    }

    pub fn set(&self, limits: CorrelatorLimits) {
        match self.0.write() {
            Ok(mut current) => *current = limits,
            Err(poisoned) => *poisoned.into_inner() = limits,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CorrelationKey {
    pub user_id: UserId,
    /// The id, so that a renamed target keeps its session and another target
    /// taking the name does not inherit it.
    pub target_id: TargetId,
    pub ip: IpAddr,
    pub credential: TransportCredential,
}

/// Shared by every connection of one correlated session.
pub struct WinRmTargetSession {
    pub admitted: AdmittedTarget<TargetWinRmOptions>,
    /// The audit classifier follows a shell across connections, so it is
    /// per session. Its methods are synchronous; the lock around it is not held across an await.
    pub observer: ObserverCell,
    /// The tasks that work for this session alone and may end with it. A task
    /// that must outlive the session runs on the runtime's tracker.
    pub tasks: TaskTracker,
    /// The room this session has for answers above the size a hold may take without asking
    pub permits: HoldPermits,
    /// Commit tasks of this session that may be in flight
    pub commit_slots: Arc<Semaphore>,
    /// The `Receive` long polls of the session that wait on the target
    pub receives: crate::pending_receives::PendingReceives,
    recorder: Mutex<RecorderState>,
    terminals: Terminals,
    /// The target's options as last read from the configuration, and when
    options: Mutex<Option<(std::time::Instant, TargetWinRmOptions)>>,
}

/// The audit observer of a session was left poisoned by a panic. Nothing can
/// be audited or checked for ownership any more, so the session must end.
#[derive(Debug, PartialEq, Eq)]
pub struct ObserverPoisoned;

/// Scans run on the blocking pool, which the recording writes share: only as many at a time as
/// there are processors.
fn scans() -> &'static Arc<Semaphore> {
    static SCANS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SCANS.get_or_init(|| {
        Arc::new(Semaphore::new(
            std::thread::available_parallelism().map_or(4, std::num::NonZero::get),
        ))
    })
}

/// Runs `work` on the blocking pool, as one of the scans that share it with the recording
/// writes: only as many at a time as there are processors.
pub async fn scan_blocking<R: Send + 'static>(
    work: impl FnOnce() -> R + Send + 'static,
) -> Result<R, ObserverPoisoned> {
    let permit = scans()
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ObserverPoisoned)?;
    tokio::task::spawn_blocking(move || {
        let result = work();
        drop(permit);
        result
    })
    .await
    .map_err(|_| {
        error!("An audit scan panicked");
        ObserverPoisoned
    })
}

/// Why the observer could not be had.
#[derive(Debug, PartialEq, Eq)]
pub enum LockWait {
    Poisoned,
    /// The deadline came first; nothing was done to the observer
    TimedOut,
}

/// Whether the observer of a session was left poisoned, and what that means for the session:
/// the first failure is audited once and ends the session.
struct Poison {
    poisoned: AtomicBool,
    reported: AtomicBool,
    /// A recording failed before the end of the session was known: the end is given its
    /// reason as soon as it is
    recording_failed: AtomicBool,
    /// The end of the session the observer belongs to, known once the session is open
    end: OnceLock<SessionEnd>,
    shared: Arc<ObserverShared>,
}

impl Poison {
    fn is_set(&self) -> bool {
        self.poisoned.load(Ordering::SeqCst)
    }

    fn set(&self) {
        self.poisoned.store(true, Ordering::SeqCst);
        self.report();
    }

    /// Audits the failure and ends the session, once, as soon as both are known.
    fn report(&self) {
        if !self.is_set() {
            return;
        }
        let Some(end) = self.end.get() else {
            return;
        };
        if !self.reported.swap(true, Ordering::SeqCst) {
            error!("The audit observer of the session failed: the session ends");
            self.shared.emit(WinRmAuditEvent::AuditFailed {
                subject: self.shared.subject(),
                reason: AUDIT_FAILED_OBSERVER,
            });
            end.end(EndReason::AuditFailed);
        }
    }
}

/// The `reason` of the audit event for an observer that was left poisoned.
const AUDIT_FAILED_OBSERVER: &str = "observer_failed";

/// The lock of an observer held by a caller. Dropping it while a panic unwinds poisons the
/// cell, whoever was running: the observer may have been left half way through an update.
pub struct ObserverGuard {
    guard: OwnedMutexGuard<ExchangeObserver>,
    poison: Arc<Poison>,
}

impl Deref for ObserverGuard {
    type Target = ExchangeObserver;

    fn deref(&self) -> &ExchangeObserver {
        &self.guard
    }
}

impl DerefMut for ObserverGuard {
    fn deref_mut(&mut self) -> &mut ExchangeObserver {
        &mut self.guard
    }
}

impl Drop for ObserverGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.poison.set();
        }
    }
}

/// Runs `work` with the observer on the blocking pool, holding the scan permit it was given.
/// The closure runs to its end whether or not the caller still waits for it: nothing about the
/// observer is left half done by a cancelled future.
async fn run_blocking<R: Send + 'static>(
    permit: OwnedSemaphorePermit,
    mut guard: ObserverGuard,
    work: impl FnOnce(&mut ExchangeObserver) -> R + Send + 'static,
) -> Result<R, ObserverPoisoned> {
    tokio::task::spawn_blocking(move || {
        let result = work(&mut guard);
        drop(guard);
        drop(permit);
        result
    })
    .await
    .map_err(|_| {
        // the closure panicked: its guard poisoned the cell while unwinding
        error!("An audit closure panicked");
        ObserverPoisoned
    })
}

/// Reports that the answer to `info` will not be audited, without awaiting: when the observer
/// is busy the call is made by a task of `tasks`, which waits for it.
pub fn response_missing(
    observer: &ObserverCell,
    tasks: &TaskTracker,
    info: crate::audit::RequestInfo,
) {
    match observer.try_with(|observer| observer.on_response_missing(&info)) {
        Ok(Some(())) | Err(ObserverPoisoned) => {}
        Ok(None) => {
            let observer = observer.clone();
            tasks.spawn(async move {
                let _ = observer
                    .with(|observer| observer.on_response_missing(&info))
                    .await;
            });
        }
    }
}

/// The audit observer of a session behind an async lock.
///
/// A task that waits for the observer yields; it does not park a worker of the runtime. What
/// the observer needs no lock for is in [`ObserverShared`]. A panic while the observer is held
/// poisons the cell for good, on the inline path and the blocking one alike, and every later
/// use fails with [`ObserverPoisoned`]: a request that cannot be audited is not forwarded, and
/// an answer that cannot be audited is not released.
#[derive(Clone)]
pub struct ObserverCell {
    inner: Arc<Mutex<ExchangeObserver>>,
    poison: Arc<Poison>,
    shared: Arc<ObserverShared>,
}

impl ObserverCell {
    pub fn new(observer: ExchangeObserver) -> Self {
        let shared = observer.shared();
        Self {
            inner: Arc::new(Mutex::new(observer)),
            poison: Arc::new(Poison {
                poisoned: AtomicBool::new(false),
                reported: AtomicBool::new(false),
                recording_failed: AtomicBool::new(false),
                end: OnceLock::new(),
                shared: shared.clone(),
            }),
            shared,
        }
    }

    /// Names the end of the session this observer audits. When the observer is poisoned (now
    /// or later) the session ends with [`EndReason::AuditFailed`] and one
    /// [`WinRmAuditEvent::AuditFailed`] is audited: a session that cannot be audited is not
    /// kept.
    pub fn end_session_on_failure(&self, end: SessionEnd) {
        if self.poison.recording_failed.load(Ordering::SeqCst) {
            // the event was written when the recording failed; the session is ended already
            // by that cancel, and must read as what it was and not as an administrator's kill
            end.end_once(EndReason::RecordingFailed, || {});
        }
        let _ = self.poison.end.set(end);
        self.poison.report();
    }

    /// Ends the session because a recording could not be written, with the end
    /// reason and the audit event that name the cause (a bare cancel would read
    /// as an administrator's kill). Once per session: later failures change
    /// nothing. `closed` is cancelled when the session's end is not known yet.
    pub fn end_for_recording_failure(&self, closed: &CancellationToken) {
        let subject = self.shared.subject();
        if let Some(end) = self.poison.end.get() {
            end.end_once(EndReason::RecordingFailed, || {
                self.shared
                    .emit(WinRmAuditEvent::RecordingFailed { subject });
            });
        } else if !self.poison.recording_failed.swap(true, Ordering::SeqCst) {
            // the flag is set before the cancel, so that whoever registers the end reads it
            self.shared
                .emit(WinRmAuditEvent::RecordingFailed { subject });
            closed.cancel();
        } else {
            closed.cancel();
        }
    }

    /// What the audit does not need the lock for.
    pub const fn shared(&self) -> &Arc<ObserverShared> {
        &self.shared
    }

    pub fn is_poisoned(&self) -> bool {
        self.poison.is_set()
    }

    fn check(&self) -> Result<(), ObserverPoisoned> {
        if self.is_poisoned() {
            error!(
                "The audit observer of the session is poisoned: the session can no longer be audited"
            );
            return Err(ObserverPoisoned);
        }
        Ok(())
    }

    fn guard(
        &self,
        guard: OwnedMutexGuard<ExchangeObserver>,
    ) -> Result<ObserverGuard, ObserverPoisoned> {
        let guard = ObserverGuard {
            guard,
            poison: self.poison.clone(),
        };
        // a panic may have poisoned it while this caller waited
        self.check()?;
        Ok(guard)
    }

    /// Waits for the observer. Use [`Self::with`] for short work.
    pub async fn lock(&self) -> Result<ObserverGuard, ObserverPoisoned> {
        self.check()?;
        self.guard(self.inner.clone().lock_owned().await)
    }

    /// Runs `work` on the observer, inline. For work that takes microseconds: the audit of a
    /// request.
    pub async fn with<R>(
        &self,
        work: impl FnOnce(&mut ExchangeObserver) -> R,
    ) -> Result<R, ObserverPoisoned> {
        let mut guard = self.lock().await?;
        Ok(work(&mut guard))
    }

    /// Waits for a scan permit and then for the observer. The permit comes first: the observer
    /// is never held while waiting for the pool that other sessions' scans share. Whoever holds
    /// the observer runs without waiting for anything else (inline work, or blocking work that
    /// has its permit), so a waiter that holds a permit does not wait for long.
    async fn acquire_blocking(
        &self,
    ) -> Result<(OwnedSemaphorePermit, ObserverGuard), ObserverPoisoned> {
        self.check()?;
        let permit = scans()
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ObserverPoisoned)?;
        Ok((permit, self.lock().await?))
    }

    /// Runs `work` on the blocking pool with the observer. The closure runs to its end whether
    /// or not the caller still waits for it: nothing about the observer is left half done by a
    /// cancelled future.
    pub async fn with_blocking<R: Send + 'static>(
        &self,
        work: impl FnOnce(&mut ExchangeObserver) -> R + Send + 'static,
    ) -> Result<R, ObserverPoisoned> {
        let (permit, guard) = self.acquire_blocking().await?;
        run_blocking(permit, guard, work).await
    }

    /// Like [`Self::with_blocking`], giving up when the permit and the observer have not been
    /// had by `deadline`; then nothing was done to the observer.
    pub async fn with_blocking_until<R: Send + 'static>(
        &self,
        deadline: tokio::time::Instant,
        work: impl FnOnce(&mut ExchangeObserver) -> R + Send + 'static,
    ) -> Result<R, LockWait> {
        let (permit, guard) = match tokio::time::timeout_at(deadline, self.acquire_blocking()).await
        {
            Ok(Ok(held)) => held,
            Ok(Err(ObserverPoisoned)) => return Err(LockWait::Poisoned),
            Err(_) => return Err(LockWait::TimedOut),
        };
        run_blocking(permit, guard, work)
            .await
            .map_err(|ObserverPoisoned| LockWait::Poisoned)
    }

    /// Waits for the observer until `deadline`.
    pub async fn lock_until(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<ObserverGuard, LockWait> {
        match tokio::time::timeout_at(deadline, self.lock()).await {
            Ok(Ok(guard)) => Ok(guard),
            Ok(Err(ObserverPoisoned)) => Err(LockWait::Poisoned),
            Err(_) => Err(LockWait::TimedOut),
        }
    }

    /// Runs `work` on the observer from code that cannot await. A holder is another task
    /// that runs synchronous work without awaiting, so the wait is short; the thread it parks
    /// is one the caller would have parked on a `std` mutex.
    ///
    /// Only a multi-threaded runtime (or a plain thread) can wait: on a single-threaded one the
    /// holder may itself be waiting for the thread that the caller would park, so a busy
    /// observer there is reported as unusable instead (and not poisoned).
    pub fn with_sync<R>(
        &self,
        work: impl FnOnce(&mut ExchangeObserver) -> R,
    ) -> Result<R, ObserverPoisoned> {
        self.check()?;
        let inner = self.inner.clone();
        let guard = match inner.clone().try_lock_owned() {
            Ok(guard) => guard,
            Err(_) => match tokio::runtime::Handle::try_current() {
                Ok(handle)
                    if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread =>
                {
                    tokio::task::block_in_place(|| inner.blocking_lock_owned())
                }
                Ok(_) => return Err(ObserverPoisoned),
                Err(_) => inner.blocking_lock_owned(),
            },
        };
        let mut guard = self.guard(guard)?;
        Ok(work(&mut guard))
    }

    /// Runs `work` if the observer is free now. `Ok(None)` when it is not.
    pub fn try_with<R>(
        &self,
        work: impl FnOnce(&mut ExchangeObserver) -> R,
    ) -> Result<Option<R>, ObserverPoisoned> {
        self.check()?;
        match self.inner.clone().try_lock_owned() {
            Ok(guard) => {
                let mut guard = self.guard(guard)?;
                Ok(Some(work(&mut guard)))
            }
            Err(_) => Ok(None),
        }
    }
}

/// How long the options read for a session are used before the target is read again.
const OPTIONS_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(1);

enum TerminalState {
    Running(TerminalRecorder),
    /// Recording is off or could not start for this shell.
    Unavailable,
}

/// Size of the terminal the PowerShell output is replayed in. Wider than 80 so that tables fit.
const TERMINAL_COLS: u32 = 160;
const TERMINAL_ROWS: u32 = 40;

enum RecorderState {
    NotStarted,
    Running(WinRmRecorder),
    /// Recording is off or could not start; not retried for this session.
    Unavailable,
}

impl WinRmTargetSession {
    pub fn new(
        admitted: AdmittedTarget<TargetWinRmOptions>,
        observer: ExchangeObserver,
    ) -> Arc<Self> {
        Arc::new(Self {
            admitted,
            observer: ObserverCell::new(observer),
            tasks: TaskTracker::new(),
            permits: HoldPermits::new(HOLD_PERMITS),
            commit_slots: Arc::new(Semaphore::new(COMMIT_TASKS)),
            receives: crate::pending_receives::PendingReceives::default(),
            recorder: Mutex::new(RecorderState::NotStarted),
            terminals: Terminals::default(),
            options: Mutex::new(None),
        })
    }

    /// Closes the session's task set and waits until its tasks are done.
    pub async fn wind_down(&self) {
        self.tasks.close();
        self.tasks.wait().await;
    }

    /// The request was forwarded and its answer will not be audited: the client left while the
    /// answer was held. Cannot await, so when the observer is busy the call waits for it on a
    /// task of the session.
    pub fn response_missing(&self, info: crate::audit::RequestInfo) {
        response_missing(&self.observer, &self.tasks, info);
    }

    /// The target's options as configured now, so that an edit applies to the
    /// next request of a session that is already open (the Kubernetes
    /// listener resolves its target for every request in the same way). When
    /// the target cannot be read, or is no longer a WinRM target, the
    /// options the session was admitted with (or last read) stay in force.
    pub async fn options_now(
        &self,
        provider: &warpgate_core::ConfigProviderEnum,
    ) -> TargetWinRmOptions {
        let mut cached = self.options.lock().await;
        if let Some((read_at, options)) = cached.as_ref()
            && read_at.elapsed() < OPTIONS_MAX_AGE
        {
            return options.clone();
        }
        let fresh = match provider.get_target_by_id(self.admitted.target().id).await {
            Ok(Some(target)) => match target.options {
                warpgate_common::TargetOptions::WinRm(options) => Some(options),
                _ => None,
            },
            _ => None,
        };
        let options = fresh
            .or_else(|| cached.as_ref().map(|(_, options)| options.clone()))
            .unwrap_or_else(|| self.admitted.options().clone());
        *cached = Some((std::time::Instant::now(), options.clone()));
        options
    }
}

impl WinRmTargetSession {
    /// Writes `exchange` to the session's recording, starting it on first use, and waits for
    /// room in the writer (backpressure). The terminal text decoded so far goes out first, so
    /// the two stay in step.
    pub async fn record(
        &self,
        recordings: &SessionRecordings,
        exchange: crate::recording::Exchange,
    ) -> Result<(), RecordingFailed> {
        let bodies = recordings.record_winrm_bodies().await;
        self.flush_terminals_with(recordings, bodies).await?;
        let mut state = self.recorder.lock().await;
        if matches!(*state, RecorderState::NotStarted) {
            *state = match WinRmRecorder::start(recordings, &self.admitted.id()).await {
                Ok(Some(recorder)) => RecorderState::Running(recorder),
                Ok(None) => RecorderState::Unavailable,
                Err(error) => {
                    tracing::error!(%error, "Failed to start the WinRM recording");
                    return Err(RecordingFailed);
                }
            };
        }
        if let RecorderState::Running(recorder) = &*state {
            recorder.set_record_bodies(bodies);
            return recorder.record(exchange).await.map_err(|error| {
                tracing::error!(%error, "Failed to write a WinRM recording entry");
                RecordingFailed
            });
        }
        Ok(())
    }
}

/// The recording of a session could not be started or written. Already logged.
#[derive(Debug, PartialEq, Eq)]
pub struct RecordingFailed;

/// The terminal text the observer decoded since the last call. A poisoned
/// observer fails the recording rather than silently recording nothing.
async fn take_terminal(observer: &ObserverCell) -> Result<Vec<TerminalChunk>, RecordingFailed> {
    observer
        .with(ExchangeObserver::take_terminal)
        .await
        .map_err(|ObserverPoisoned| RecordingFailed)
}

impl WinRmTargetSession {
    /// Writes the terminal text that the audit observer decoded from PowerShell shells since the
    /// last call to the terminal recording of each shell, starting it on first use. Waits for
    /// the writer: the terminal text is held back, never dropped, while storage is slow.
    ///
    /// With `record_winrm_bodies` off the text is dropped and no terminal recording is started:
    /// it is content, like the bodies.
    pub async fn flush_terminals(
        &self,
        recordings: &SessionRecordings,
    ) -> Result<(), RecordingFailed> {
        let bodies = recordings.record_winrm_bodies().await;
        self.flush_terminals_with(recordings, bodies).await
    }

    async fn flush_terminals_with(
        &self,
        recordings: &SessionRecordings,
        bodies: bool,
    ) -> Result<(), RecordingFailed> {
        self.terminals
            .flush(&self.observer, recordings, &self.admitted.id(), bodies)
            .await
    }
}

/// One terminal recording per PowerShell shell of a session, by upper-case shell id.
#[derive(Default)]
struct Terminals(Mutex<StdHashMap<String, TerminalState>>);

impl Terminals {
    /// Takes the terminal text the observer decoded and writes it. Taking and writing are one
    /// critical section: a flush that finds nothing pending has waited for the write of the one
    /// that took the text, so a caller that is released after its flush knows its text is
    /// written (or the session has failed).
    async fn flush(
        &self,
        observer: &ObserverCell,
        recordings: &SessionRecordings,
        session: &TargetSessionId,
        bodies: bool,
    ) -> Result<(), RecordingFailed> {
        let mut terminals = self.0.lock().await;
        let chunks = take_terminal(observer).await?;
        if !bodies {
            // finishes the recordings of shells that were being recorded
            terminals.clear();
            return Ok(());
        }
        for chunk in chunks {
            match chunk {
                TerminalChunk::Start {
                    shell_id,
                    resource_uri,
                    partial,
                } => {
                    if terminals.contains_key(&shell_id) {
                        continue;
                    }
                    let metadata = TerminalRecordingMetadata::PowerShell {
                        shell_id: shell_id.clone(),
                        resource_uri,
                        partial,
                    };
                    let state = match recordings
                        .start::<TerminalRecorder, _>(session, metadata)
                        .await
                    {
                        Ok(Some(recorder)) => {
                            if let Err(error) = recorder
                                .write_pty_resize(TERMINAL_COLS, TERMINAL_ROWS)
                                .await
                            {
                                tracing::error!(%error, "Failed to write the PowerShell recording size");
                                return Err(RecordingFailed);
                            }
                            TerminalState::Running(recorder)
                        }
                        Ok(None) => TerminalState::Unavailable,
                        Err(error) => {
                            tracing::error!(%error, "Failed to start the PowerShell recording");
                            return Err(RecordingFailed);
                        }
                    };
                    terminals.insert(shell_id, state);
                }
                TerminalChunk::Text { shell_id, text } => {
                    if let Some(TerminalState::Running(recorder)) = terminals.get(&shell_id)
                        && let Err(error) = recorder
                            .write(TerminalRecordingStreamId::Output, text.as_bytes())
                            .await
                    {
                        tracing::error!(%error, "Failed to write a PowerShell recording entry");
                        return Err(RecordingFailed);
                    }
                }
                TerminalChunk::End { shell_id } => {
                    // dropping the recorder finishes the recording
                    terminals.remove(&shell_id);
                }
            }
        }
        Ok(())
    }
}

enum Authorization {
    /// Still being resolved or, once the mutex is free again, abandoned by an
    /// opener that was dropped mid-approval.
    Pending,
    Authorized(Arc<WinRmTargetSession>),
    Denied,
}

type Slot = Arc<Mutex<Authorization>>;

struct Entry {
    key: CorrelationKey,
    /// The user session this entry stands for, the one the claim row names
    session: UserSessionId,
    /// Whether this node opened the session (and so decides when it ends)
    /// rather than serving a session of another node
    owner: bool,
    /// Keeps the user session alive between connections: the entry only holds it, so its type
    /// (an `Arc<Mutex<WarpgateServerHandle>>`) is erased.
    #[allow(dead_code, reason = "held for its Drop")]
    handle: Arc<dyn std::any::Any + Send + Sync>,
    created: Instant,
    slot: Slot,
    /// Cancelled when an admin ends the session or it expires; every connection
    /// of the session watches it.
    closed: CancellationToken,
    /// `closed` with the reason the session ended.
    end: SessionEnd,
    connections: Arc<AtomicUsize>,
    /// The connections of the whole user, across sessions.
    user_connections: Arc<AtomicUsize>,
    last_active: Arc<StdMutex<Instant>>,
    /// Set before the correlator itself ends the session (idle), so that a
    /// cancelled token that was not set is known to be an admin's kill.
    ending: Arc<AtomicBool>,
    /// The owner is ending the session (its transaction is under way): a
    /// connection that finds the entry in this state has to join through the
    /// database, where it meets the end in the order the lock decides.
    settling: bool,
    /// The claim is known to be gone: nothing may join this entry any more.
    gone: bool,
    /// Since when a session of another node has had no connection here
    quiet_since: Option<Instant>,
    /// Ends the task that watches for a kill when the entry goes away.
    #[allow(dead_code, reason = "held for its Drop")]
    watcher_stop: tokio_util::sync::DropGuard,
    /// The token `watcher_stop` cancels, for the stop of the node to cancel it
    /// too: the view of a session of another node has nothing left to watch
    /// for then.
    released: CancellationToken,
}

/// What a round of the vacuum decides about an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Keep,
    /// Drop it: the session ended from outside, or this node has no more use for it
    Drop,
}

/// What a round of the vacuum leaves to do outside the correlator's lock.
#[derive(Default)]
struct Plan {
    /// Sessions of other nodes to write a presence row for
    touch: Vec<UserSessionId>,
    /// Every session this node serves, to ask the database whether it ended
    watch: Vec<Watched>,
    /// Owned sessions that have been idle: to be ended in a transaction
    idle: Vec<Idle>,
}

/// A session this node serves, whose end in the database is looked for.
struct Watched {
    session: UserSessionId,
    end: SessionEnd,
    ending: Arc<AtomicBool>,
}

/// What [`RequestCorrelator::stop`] leaves to do.
pub struct Stopped {
    /// Every session this node holds: their work is wound down
    pub held: Vec<Arc<WinRmTargetSession>>,
    /// The sessions that ended in the database (claim and presence rows gone):
    /// the nodes that hold a view of them are told
    pub ended: Vec<UserSessionId>,
}

/// A session of this node that the stop of the node ends.
struct Stopping {
    target: TargetId,
    /// The claim key, unless a newer session replaced the claim of this one
    key: Option<String>,
    session: UserSessionId,
    end: SessionEnd,
    ending: Arc<AtomicBool>,
}

struct Idle {
    key: CorrelationKey,
    session: UserSessionId,
    slot: Slot,
    connections: Arc<AtomicUsize>,
    last_active: Arc<StdMutex<Instant>>,
    /// The claim is known to be gone: no wait for the grace
    gone: bool,
}

impl Idle {
    /// Nothing has used the session since the decision to end it.
    fn still_unused(&self) -> bool {
        self.connections.load(Ordering::SeqCst) == 0
            && (self.gone
                || self
                    .last_active
                    .lock()
                    .is_ok_and(|last| last.elapsed() >= IDLE_GRACE))
    }
}

impl Entry {
    fn is_live(&self, max_age: Duration) -> bool {
        !self.closed.is_cancelled()
            && !self.gone
            && self.created.elapsed() < max_age
            && !self.lingered_out()
    }

    /// A session of another node that this node has had no connection in for
    /// longer than the linger: a connection that arrives now is no free local
    /// hit, it joins through the database (which refreshes the presence row).
    fn lingered_out(&self) -> bool {
        !self.owner
            && self.connections.load(Ordering::SeqCst) == 0
            && self
                .quiet_since
                .is_some_and(|since| since.elapsed() >= LINGER)
    }

    /// One round of the vacuum for this entry. `joinable` is false for an
    /// entry of the draining map (past its maximum age).
    fn tick(&mut self, joinable: bool, plan: &mut Plan) -> Verdict {
        // An approval in flight holds the slot lock
        if self.slot.try_lock().is_err() {
            return Verdict::Keep;
        }
        if self.closed.is_cancelled() {
            return Verdict::Drop;
        }
        plan.watch.push(Watched {
            session: self.session,
            end: self.end.clone(),
            ending: self.ending.clone(),
        });
        let connections = self.connections.load(Ordering::SeqCst);
        if self.owner {
            let idle = connections == 0
                && (self.gone
                    || self
                        .last_active
                        .lock()
                        .is_ok_and(|last| last.elapsed() >= IDLE_GRACE));
            if !idle || self.settling {
                return Verdict::Keep;
            }
            self.settling = true;
            plan.idle.push(Idle {
                key: self.key.clone(),
                session: self.session,
                slot: self.slot.clone(),
                connections: self.connections.clone(),
                last_active: self.last_active.clone(),
                gone: self.gone,
            });
            return Verdict::Keep;
        }
        // A session of another node: the presence row says that this node is
        // in it. When the count reaches zero the row is written once more and
        // kept, and the entry stays joinable for the linger.
        if connections > 0 {
            self.quiet_since = None;
            plan.touch.push(self.session);
            return Verdict::Keep;
        }
        match self.quiet_since {
            None => {
                self.quiet_since = Some(Instant::now());
                plan.touch.push(self.session);
                if joinable {
                    Verdict::Keep
                } else {
                    Verdict::Drop
                }
            }
            Some(since) if joinable && since.elapsed() < LINGER => Verdict::Keep,
            Some(_) => Verdict::Drop,
        }
    }
}

/// Counts a connection as attached to its session. While any exists the session
/// is kept; the last one leaving starts the idle grace.
pub struct ConnectionLease {
    connections: Arc<AtomicUsize>,
    user_connections: Arc<AtomicUsize>,
    last_active: Arc<StdMutex<Instant>>,
}

impl ConnectionLease {
    fn new(entry: &Entry) -> Self {
        entry.connections.fetch_add(1, Ordering::SeqCst);
        entry.user_connections.fetch_add(1, Ordering::SeqCst);
        Self {
            connections: entry.connections.clone(),
            user_connections: entry.user_connections.clone(),
            last_active: entry.last_active.clone(),
        }
    }

    pub fn touch(&self) {
        if let Ok(mut last) = self.last_active.lock() {
            *last = Instant::now();
        }
    }
}

impl Drop for ConnectionLease {
    fn drop(&mut self) {
        self.touch();
        self.connections.fetch_sub(1, Ordering::SeqCst);
        self.user_connections.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct Joined {
    pub session: Arc<WinRmTargetSession>,
    pub closed: CancellationToken,
    /// Ends the session with a reason (and tells why it ended): the same token
    /// as `closed`.
    pub end: SessionEnd,
    pub lease: ConnectionLease,
    /// True if this connection opened the session rather than joining it.
    pub opened_here: bool,
    /// Set by the correlator before it ends the session by itself (idle), as
    /// opposed to an end from outside.
    pub ending: Arc<AtomicBool>,
    /// For the connection that made this node's entry for a session of another
    /// node: cancelled when the node lets go of the session (the entry is
    /// dropped), so that what watches the session for its end can stop.
    pub released: Option<CancellationToken>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Denied;

/// Why [`correlate`] gave no session.
#[derive(Debug, PartialEq, Eq)]
pub enum CorrelateError {
    Denied,
    /// The session, or the user, already has as many connections as allowed.
    TooManyConnections,
    /// An administrator ended this session a moment ago (see [`KILL_MEMORY`]).
    Killed,
    /// The database that holds the claims did not answer.
    Unavailable,
    /// The node is stopping: no session is opened or joined, and nothing is
    /// claimed (see [`RequestCorrelator::stop`]).
    Stopping,
}

impl From<Denied> for CorrelateError {
    fn from(_: Denied) -> Self {
        Self::Denied
    }
}

/// What a node needs to share its sessions with the others: the database that
/// holds the claims and the presence rows, and the node's own identity.
#[derive(Clone)]
pub struct ClusterLink {
    db: DatabaseConnection,
    node: NodeId,
    /// The shell rows, which the end of a session releases or claims
    rows: DbState,
}

impl ClusterLink {
    pub const fn new(db: DatabaseConnection, node: NodeId, rows: DbState) -> Self {
        Self { db, node, rows }
    }
}

/// The key of the claim row of `key`.
fn claim_key(key: &CorrelationKey) -> String {
    WinRmSession::key(
        key.user_id,
        key.target_id,
        &key.ip.to_string(),
        &key.credential.key_segment(),
    )
}

/// What the claim on a key says to a connection that finds no session of the key on this node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing {
    /// There is no claim that a connection can join: it is absent, or of a session that
    /// cannot take connections (too old, ended, abandoned). `replacing` is the one to replace.
    Free { replacing: Option<UserSessionId> },
    /// The opener of `claimant` waits for an approval
    Pending {
        claimant: UserSessionId,
        created: OffsetDateTime,
    },
    /// `claimant` is open and has the target session `target_session`
    Admitted {
        claimant: UserSessionId,
        target_session: TargetSessionId,
        /// When the claim was made: the session's age
        created: OffsetDateTime,
    },
}

/// What the claim on a key says about a new session for it.
#[derive(Debug, PartialEq, Eq)]
enum Claimed {
    /// This session holds the claim
    Held,
    /// Another session holds it and is open: it belongs to another node
    Foreign,
}

#[derive(Debug, PartialEq, Eq)]
enum ClaimFailure {
    /// The claim is of a session that ended from outside a moment ago
    Killed,
    Unavailable,
}

fn unavailable(error: impl std::fmt::Display) -> ClaimFailure {
    warn!(%error, "Could not read or write the claim of a WinRM session");
    ClaimFailure::Unavailable
}

/// Runs `work` for at most [`STATEMENT_BOUND`]; a timeout is as good as an error.
async fn bounded<T, E: std::fmt::Display>(
    work: impl Future<Output = Result<T, E>>,
) -> Result<T, ClaimFailure> {
    match tokio::time::timeout(STATEMENT_BOUND, work).await {
        Ok(result) => result.map_err(unavailable),
        Err(_) => Err(unavailable("the database did not answer in time")),
    }
}

impl ClusterLink {
    /// Reads the claim on `key`. A claim of a session that ended from outside
    /// less than [`KILL_WINDOW`] ago refuses the login; one that is older than
    /// `max_age`, whose session ended earlier, or that was abandoned, can be
    /// replaced (the old session keeps running, it only takes no more connections).
    async fn standing(
        &self,
        key: &CorrelationKey,
        max_age: Duration,
    ) -> Result<Standing, ClaimFailure> {
        let now = OffsetDateTime::now_utc();
        let Some((row, parent)) =
            bounded(WinRmSession::find_with_parent(&self.db, &claim_key(key))).await?
        else {
            return Ok(Standing::Free { replacing: None });
        };
        let claimant = row.user_session_id;
        let free = Standing::Free {
            replacing: Some(claimant),
        };
        let Some(parent) = parent.filter(|parent| parent.user_id == Some(key.user_id)) else {
            return Ok(free);
        };
        Ok(match parent.ended {
            Some(ended) if now - ended < KILL_WINDOW => return Err(ClaimFailure::Killed),
            Some(ended) if now - ended < KILL_HOLD && self.shells_owed(claimant).await? => {
                return Err(ClaimFailure::Killed);
            }
            Some(_) => free,
            None if claim_has_aged(now, row.created, max_age) => free,
            None => match row.target_session_id {
                Some(target_session) => Standing::Admitted {
                    claimant,
                    target_session,
                    created: row.created,
                },
                None => Standing::Pending {
                    claimant,
                    created: row.created,
                },
            },
        })
    }

    /// Whether the session that ended from outside still has shells that no node
    /// has claimed, and the setting for kills asks for them to be closed: a client
    /// that came back now would take them along into its new session.
    async fn shells_owed(&self, session: UserSessionId) -> Result<bool, ClaimFailure> {
        let policy = bounded(crate::policy::read(&self.db)).await?;
        if !policy.cleanup_on_kill {
            return Ok(false);
        }
        bounded(WinRmSession::owes_shells(&self.db, session)).await
    }

    /// Claims `key` for the new `session`, replacing a claim that cannot be joined.
    async fn claim(
        &self,
        key: &CorrelationKey,
        session: UserSessionId,
        max_age: Duration,
    ) -> Result<Claimed, ClaimFailure> {
        let db_key = claim_key(key);
        for _ in 0..3 {
            let now = OffsetDateTime::now_utc();
            let replacing = match self.standing(key, max_age).await? {
                Standing::Free { replacing } => replacing,
                Standing::Pending { claimant, .. } | Standing::Admitted { claimant, .. }
                    if claimant == session =>
                {
                    return Ok(Claimed::Held);
                }
                Standing::Pending { .. } | Standing::Admitted { .. } => {
                    return Ok(Claimed::Foreign);
                }
            };
            match bounded(WinRmSession::claim(
                &self.db, &db_key, session, now, replacing,
            ))
            .await?
            {
                WinRmSession::Claim::Won => return Ok(Claimed::Held),
                // lost to a concurrent claim: look at the winner
                WinRmSession::Claim::Lost(_) => {}
            }
        }
        Ok(Claimed::Foreign)
    }

    /// The joiner's transaction: whether `claimant` still holds the claim and is
    /// open, in which case this node's presence row has been written.
    async fn join(
        &self,
        key: &CorrelationKey,
        claimant: UserSessionId,
    ) -> Result<bool, ClaimFailure> {
        bounded(WinRmSession::join(
            &self.db,
            &claim_key(key),
            claimant,
            self.node,
            OffsetDateTime::now_utc(),
        ))
        .await
    }

    /// Waits until the claim of `claimant` is no longer pending, and says what became of it.
    async fn wait_for_admission(
        &self,
        key: &CorrelationKey,
        claimant: UserSessionId,
        max_age: Duration,
    ) -> Result<Standing, ClaimFailure> {
        let mut delay = CLAIM_POLL_INITIAL;
        loop {
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(CLAIM_POLL_MAX);
            match self.standing(key, max_age).await? {
                Standing::Pending {
                    claimant: current, ..
                } if current == claimant => {}
                other => return Ok(other),
            }
        }
    }

    /// Takes the claim of `session` back, trying again a few times when the
    /// database does not answer: a claim that stays unadmitted keeps the
    /// connections of other nodes waiting for it.
    fn release_until_gone(&self, key: &CorrelationKey, session: UserSessionId) {
        let (this, db_key) = (self.clone(), claim_key(key));
        tokio::spawn(async move {
            for attempt in 0..RELEASE_RETRIES {
                if bounded(WinRmSession::release(&this.db, &db_key, session))
                    .await
                    .is_ok()
                {
                    return;
                }
                tokio::time::sleep(RELEASE_RETRY_DELAY * (attempt + 1)).await;
            }
            warn!("Could not release the claim of a WinRM session");
        });
    }

    /// Takes this node's presence row in `session` back.
    async fn leave(&self, session: UserSessionId) {
        if bounded(WinRmSessionPresence::delete(&self.db, session, self.node))
            .await
            .is_err()
        {
            warn!("Could not take back the presence of this node in a WinRM session");
        }
    }

    async fn release(&self, key: &CorrelationKey, session: UserSessionId) {
        if bounded(WinRmSession::release(&self.db, &claim_key(key), session))
            .await
            .is_err()
        {
            warn!("Could not release the claim of a WinRM session");
        }
    }

    /// Whether `target` takes its account from the user when a connection starts. A target
    /// that cannot be read in time is taken as not doing so.
    async fn asks_at_connect(&self, target: TargetId) -> bool {
        tokio::time::timeout(STATEMENT_BOUND, self.rows.target_asks_at_connect(target))
            .await
            .unwrap_or(false)
    }

    /// Ends the owned session `idle` in one transaction: its claim, its presence
    /// rows and its shells (claimed for cleanup when the policy asks for it,
    /// otherwise released for the next session). Returns whether it was ended;
    /// otherwise nothing has changed and the next round tries again.
    async fn end_idle(&self, idle: &Idle) -> bool {
        // a setting that cannot be read is taken as "off": the shells are kept. A target
        // whose account the user supplied is always cleaned up: the credential cannot come
        // back for a later session to close what is kept.
        let cleanup = bounded(crate::policy::read(&self.db))
            .await
            .is_ok_and(|policy| policy.cleanup_on_expiry)
            || self.asks_at_connect(idle.key.target_id).await;
        let (node, session) = (self.node, idle.session);
        let ended = tokio::time::timeout(
            STATEMENT_BOUND,
            WinRmSession::end(
                &self.db,
                Some(&claim_key(&idle.key)),
                session,
                node,
                OffsetDateTime::now_utc() - IDLE_GRACE,
                || idle.still_unused(),
                if cleanup {
                    WinRmSession::Shells::Claim(node)
                } else {
                    WinRmSession::Shells::Release
                },
            ),
        )
        .await;
        match ended {
            Ok(Ok(WinRmSession::Ending::Ended)) => {
                self.rows.forget_owners();
                true
            }
            Ok(Ok(WinRmSession::Ending::Kept)) => false,
            Ok(Err(error)) => {
                warn!(%error, "Could not end an idle WinRM session");
                false
            }
            Err(_) => {
                warn!("Ending an idle WinRM session timed out");
                false
            }
        }
    }

    /// Ends `stopping` in the database at the stop of the node: the claim and
    /// the presence rows go, and the shells of the session are claimed for this
    /// node (or released, when the setting for kills asks for no cleanup),
    /// whoever else is in the session. Says whether it was ended.
    async fn end_at_stop(&self, stopping: &Stopping) -> bool {
        // a setting that cannot be read is taken as "off": the shells are kept (see
        // `end_idle` for the targets whose account the user supplied)
        let cleanup = bounded(crate::policy::read(&self.db))
            .await
            .is_ok_and(|policy| policy.cleanup_on_kill)
            || self.asks_at_connect(stopping.target).await;
        let (node, session) = (self.node, stopping.session);
        // no presence of another node is looked at: the session ends under them
        let nobody_counts = OffsetDateTime::now_utc() + STOP_PRESENCE_HORIZON;
        let ended = tokio::time::timeout(
            STATEMENT_BOUND,
            WinRmSession::end(
                &self.db,
                stopping.key.as_deref(),
                session,
                node,
                nobody_counts,
                || true,
                if cleanup {
                    WinRmSession::Shells::Claim(node)
                } else {
                    WinRmSession::Shells::Release
                },
            ),
        )
        .await;
        match ended {
            Ok(Ok(WinRmSession::Ending::Ended)) => {
                self.rows.forget_owners();
                true
            }
            Ok(Ok(WinRmSession::Ending::Kept)) => false,
            Ok(Err(error)) => {
                warn!(%error, "Could not end a WinRM session at the stop of the node");
                false
            }
            Err(_) => {
                warn!("Ending a WinRM session at the stop of the node timed out");
                false
            }
        }
    }

    /// Writes the presence rows of this node in the sessions of other nodes.
    async fn write_presence(&self, sessions: &[UserSessionId]) {
        if bounded(WinRmSessionPresence::touch_many(
            &self.db,
            self.node,
            sessions,
            OffsetDateTime::now_utc(),
        ))
        .await
        .is_err()
        {
            warn!("Could not write the presence of this node in WinRM sessions");
        }
    }

    /// Ends the local view of every session that has ended (or does not exist
    /// any more) in the database, whatever ended it and whichever node did: the
    /// connections of the session stop, and its shells are cleaned up as after a kill.
    ///
    /// A session whose claim is gone was ended by its owner (idle, or the owner
    /// stopping), not from outside: its view ends without the kill memory, so a
    /// client that reconnects here is served by a session of its own at once.
    async fn poll_ended(&self, watched: &[Watched]) {
        for chunk in watched.chunks(IDS_PER_QUERY) {
            let ids = || chunk.iter().map(|watched| watched.session);
            let open: Result<Vec<UserSessionId>, ClaimFailure> = bounded(
                UserSession::Entity::find()
                    .select_only()
                    .column(UserSession::Column::Id)
                    .filter(UserSession::Column::Id.is_in(ids()))
                    .filter(UserSession::Column::Ended.is_null())
                    .into_tuple()
                    .all(&self.db),
            )
            .await;
            let Ok(open) = open else {
                warn!("Could not ask whether WinRM sessions have ended");
                continue;
            };
            let ended: Vec<&Watched> = chunk
                .iter()
                .filter(|watched| !open.contains(&watched.session) && !watched.end.is_ended())
                .collect();
            if ended.is_empty() {
                continue;
            }
            let claimed: Result<Vec<UserSessionId>, ClaimFailure> = bounded(
                WinRmSession::Entity::find()
                    .select_only()
                    .column(WinRmSession::Column::UserSessionId)
                    .filter(
                        WinRmSession::Column::UserSessionId
                            .is_in(ended.iter().map(|watched| watched.session)),
                    )
                    .into_tuple()
                    .all(&self.db),
            )
            .await;
            let Ok(claimed) = claimed else {
                warn!("Could not ask whether the claims of ended WinRM sessions stand");
                continue;
            };
            let lost = if claimed.is_empty() {
                Vec::new()
            } else {
                self.owned_by_lost_nodes(&claimed).await
            };
            for watched in ended {
                debug!(session = %watched.session, "A WinRM session ended elsewhere");
                if lost.contains(&watched.session) {
                    watched.end.end(EndReason::NodeLost);
                } else if claimed.contains(&watched.session) {
                    watched.end.end(EndReason::AdminKill);
                } else {
                    watched.ending.store(true, Ordering::SeqCst);
                    watched.end.end(EndReason::Idle);
                }
            }
        }
    }

    /// The sessions of `sessions` whose node is not in the node list any more:
    /// the reaper ended them. A lookup that fails reads as an end from outside.
    async fn owned_by_lost_nodes(&self, sessions: &[UserSessionId]) -> Vec<UserSessionId> {
        let owners: Result<Vec<(UserSessionId, Option<NodeId>)>, ClaimFailure> = bounded(
            UserSession::Entity::find()
                .select_only()
                .column(UserSession::Column::Id)
                .column(UserSession::Column::NodeId)
                .filter(UserSession::Column::Id.is_in(sessions.iter().copied()))
                .into_tuple()
                .all(&self.db),
        )
        .await;
        let Ok(owners) = owners else {
            return Vec::new();
        };
        let nodes: Result<Vec<NodeId>, ClaimFailure> = bounded(
            Node::Entity::find()
                .select_only()
                .column(Node::Column::Id)
                .filter(Node::Column::Id.is_in(owners.iter().filter_map(|(_, node)| *node)))
                .into_tuple()
                .all(&self.db),
        )
        .await;
        let Ok(nodes) = nodes else {
            return Vec::new();
        };
        owners
            .into_iter()
            .filter_map(|(session, node)| {
                node.filter(|node| !nodes.contains(node)).map(|_| session)
            })
            .collect()
    }

    /// Deletes the claims and the presence rows that nothing needs any more.
    async fn sweep(&self) {
        let now = OffsetDateTime::now_utc();
        if bounded(WinRmSession::sweep(
            &self.db,
            now - KILL_WINDOW,
            now - KILL_HOLD,
        ))
        .await
        .is_err()
        {
            warn!("Could not sweep the claims of WinRM sessions");
        }
        if bounded(WinRmSessionPresence::sweep(&self.db, now - PRESENCE_KEPT))
            .await
            .is_err()
        {
            warn!("Could not sweep the presence rows of WinRM sessions");
        }
    }
}

pub struct RequestCorrelator {
    /// The session new connections of a key join
    entries: HashMap<CorrelationKey, Entry>,
    /// Sessions past their maximum age: no connection joins them, the ones they
    /// have finish. A replaced entry moves here instead of being dropped, so
    /// that the handle that keeps its session alive stays.
    draining: HashMap<UserSessionId, Entry>,
    limits: LiveLimits,
    /// Open connections per user, shared with the entries and leases.
    user_counts: HashMap<UserId, Arc<AtomicUsize>>,
    /// Sessions that an administrator ended, and when. Only what this node
    /// saw, for the moment before the database says it too.
    killed: HashMap<CorrelationKey, Instant>,
    cluster: ClusterLink,
    rounds: u32,
    /// Set by [`Self::stop`] under the lock that takes its inventory and that
    /// every new session is created under: no session is opened or joined
    /// after it.
    stopping: bool,
}

impl RequestCorrelator {
    /// A correlator whose sessions are claimed in the database, to be found by
    /// the other nodes.
    pub fn clustered(limits: LiveLimits, cluster: ClusterLink) -> Arc<Mutex<Self>> {
        let this = Arc::new(Mutex::new(Self {
            entries: HashMap::new(),
            draining: HashMap::new(),
            limits,
            user_counts: HashMap::new(),
            killed: HashMap::new(),
            cluster,
            rounds: 0,
            stopping: false,
        }));
        Self::spawn_vacuum(Arc::downgrade(&this));
        this
    }

    /// Whether a connection for `key` would join a session that is open or
    /// being opened, rather than open one itself. The answer can be stale by
    /// the time it is used; callers only use it to avoid duplicate approval
    /// requests, never to grant anything.
    pub fn would_join(&self, key: &CorrelationKey) -> bool {
        self.live(key)
            .is_some_and(|entry| match entry.slot.try_lock() {
                Ok(guard) => matches!(*guard, Authorization::Authorized(_)),
                // an opener is waiting for approval
                Err(_) => true,
            })
    }

    /// Whether a connection for `key` would join a session: one of this node, or,
    /// with a database, one that another node has claimed. Same caveats as
    /// [`Self::would_join`]; the database is asked only when this node has no
    /// session of the key.
    pub async fn joins(this: &Arc<Mutex<Self>>, key: &CorrelationKey) -> bool {
        let (cluster, max_age) = {
            let correlator = this.lock().await;
            if correlator.live(key).is_some() {
                return correlator.would_join(key);
            }
            (
                correlator.cluster.clone(),
                correlator.limits.get().session_max_age,
            )
        };
        matches!(
            cluster.standing(key, max_age).await,
            Ok(Standing::Pending { .. } | Standing::Admitted { .. })
        )
    }

    /// Ends the sessions that this node opened, at a stop of the process, and
    /// returns every session this node holds, so that the work they have
    /// running can be wound down, with the ids of the sessions that ended (the
    /// peers are told of those). Sessions of other nodes are left to their
    /// owners.
    ///
    /// A session ends for [`EndReason::Shutdown`] in the transaction that
    /// releases its claim, so that a client that comes back at once opens a
    /// session on another node instead of being refused as after a kill; its
    /// shells are claimed there (or left to the user's next session, as the
    /// setting for kills says) and closed by this node before it leaves. A
    /// session whose transaction fails ends as after a kill.
    #[cfg(test)]
    pub async fn stop(this: &Arc<Mutex<Self>>) -> Stopped {
        Self::stop_telling(this, |_| std::future::ready(())).await
    }

    /// [`Self::stop`], where `tell_peers` is run with the ids of the sessions that
    /// ended in the database before any of them is ended here: a client whose
    /// connections are spread over several nodes comes back at once through the
    /// balancer, and a peer's view of a session must not still serve it when the
    /// connections of its owner close.
    pub async fn stop_telling<Tell>(
        this: &Arc<Mutex<Self>>,
        tell_peers: impl FnOnce(Vec<UserSessionId>) -> Tell,
    ) -> Stopped
    where
        Tell: Future<Output = ()>,
    {
        let (cluster, owned, sessions) = {
            let mut correlator = this.lock().await;
            // from here no login creates an entry: every session there is
            // has been created before this lock and is in the inventory
            correlator.stopping = true;
            let mut owned = Vec::new();
            let mut sessions = Vec::new();
            let held = correlator
                .entries
                .values()
                .chain(correlator.draining.values());
            for entry in held {
                if !entry.owner {
                    // a view has nothing to watch for at the stop: its owner
                    // cleans up, and what waits for it must not hold the stop
                    entry.released.cancel();
                } else if !entry.closed.is_cancelled() {
                    // an entry that was closed (a kill, less than a vacuum round
                    // ago) is not ended again: its claim is the kill memory
                    owned.push(Stopping {
                        target: entry.key.target_id,
                        key: Some(claim_key(&entry.key)),
                        session: entry.session,
                        end: entry.end.clone(),
                        ending: entry.ending.clone(),
                    });
                }
                if let Ok(Authorization::Authorized(session)) = entry.slot.try_lock().as_deref() {
                    sessions.push(session.clone());
                }
            }
            (correlator.cluster.clone(), owned, sessions)
        };
        let results = futures::future::join_all(owned.into_iter().map(|stopping| {
            let cluster = &cluster;
            async move {
                let ended = cluster.end_at_stop(&stopping).await;
                (stopping, ended)
            }
        }))
        .await;
        let ended: Vec<UserSessionId> = results
            .iter()
            .filter(|(_, ended)| *ended)
            .map(|(stopping, _)| stopping.session)
            .collect();
        tell_peers(ended.clone()).await;
        for (stopping, ended) in results {
            if ended {
                stopping.ending.store(true, Ordering::SeqCst);
                stopping.end.end(EndReason::Shutdown);
            } else {
                stopping.end.end(EndReason::AdminKill);
            }
        }
        Stopped {
            held: sessions,
            ended,
        }
    }

    fn live(&self, key: &CorrelationKey) -> Option<&Entry> {
        let max_age = self.limits.get().session_max_age;
        self.entries.get(key).filter(|entry| entry.is_live(max_age))
    }

    fn was_killed(&self, key: &CorrelationKey) -> bool {
        self.killed
            .get(key)
            .is_some_and(|at| at.elapsed() < KILL_MEMORY)
    }

    fn user_counter(&mut self, user: UserId) -> Arc<AtomicUsize> {
        self.user_counts.entry(user).or_default().clone()
    }

    fn evict_slot(&mut self, key: &CorrelationKey, slot: &Slot) {
        if self
            .entries
            .get(key)
            .is_some_and(|entry| Arc::ptr_eq(&entry.slot, slot))
        {
            self.entries.remove(key);
        }
    }

    /// The entry that replaces `key`'s: what it replaces is still a session
    /// with connections (it only grew too old to take more), or one that is
    /// being ended, which then ends here.
    fn replace(&mut self, key: CorrelationKey, entry: Entry) {
        let Some(old) = self.entries.insert(key, entry) else {
            return;
        };
        if old.gone {
            old.ending.store(true, Ordering::SeqCst);
            if !old.closed.is_cancelled() {
                old.end.end(EndReason::Idle);
            }
        } else if old.lingered_out() {
            // nothing of it is left to finish, and its view of the session must
            // not outlive the one that takes its place
        } else {
            self.draining.insert(old.session, old);
        }
    }

    /// The claim of this entry is gone: the owner's end of the session won.
    fn mark_gone(&mut self, key: &CorrelationKey, slot: &Slot) {
        if let Some(entry) = self
            .entries
            .get_mut(key)
            .filter(|entry| Arc::ptr_eq(&entry.slot, slot))
        {
            entry.gone = true;
        }
    }

    fn spawn_vacuum(this: std::sync::Weak<Mutex<Self>>) {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(VACUUM_INTERVAL).await;
                let Some(this) = this.upgrade() else {
                    return;
                };
                Self::vacuum(&this).await;
            }
        });
    }

    /// Notes that an administrator ended the session of `key` when `end` is
    /// cancelled by anyone but the correlator (or the owner stopping). Ends with the session.
    ///
    /// A session that ended because its own recording or audit failed was not
    /// ended by anybody from outside: no kill is remembered for it, and the
    /// owner (`owned`, the session id) lets go of its claim, so that a client
    /// that comes back is not refused for a kill that did not happen.
    fn watch_kill(
        this: &Arc<Mutex<Self>>,
        key: CorrelationKey,
        end: SessionEnd,
        ending: Arc<AtomicBool>,
        stop: CancellationToken,
        owned: Option<UserSessionId>,
    ) {
        let this = Arc::downgrade(this);
        tokio::spawn(async move {
            tokio::select! {
                () = end.token().cancelled() => {}
                () = stop.cancelled() => return,
            }
            // the owner stopping and telling this node is its own end of the
            // session, as is the owner ending it (`ending`)
            if ending.load(Ordering::SeqCst) || end.reason() == Some(EndReason::Shutdown) {
                return;
            }
            let Some(this) = this.upgrade() else {
                return;
            };
            if matches!(
                end.reason(),
                Some(EndReason::RecordingFailed | EndReason::AuditFailed)
            ) {
                if let Some(session) = owned {
                    let cluster = this.lock().await.cluster.clone();
                    // retried: a claim left behind would read as a kill
                    cluster.release_until_gone(&key, session);
                }
                return;
            }
            this.lock().await.killed.insert(key, Instant::now());
        });
    }

    /// One round of the vacuum: drops the sessions that were closed, and ends
    /// the ones that have been without a connection for [`IDLE_GRACE`]
    /// (dropping the entry drops its handle, which ends the user session
    /// unless a connection still holds it). A session past its maximum age is
    /// not ended for that: it stops taking new connections and ends when idle.
    ///
    /// With a database, the owner ends an idle session in a transaction, which
    /// must not be held under the correlator's lock: the decision is taken
    /// under it, the transaction runs after it, and the entry goes when the
    /// transaction has committed.
    async fn vacuum(this: &Arc<Mutex<Self>>) {
        let (plan, cluster, sweep) = {
            let mut correlator = this.lock().await;
            correlator.rounds = correlator.rounds.wrapping_add(1);
            let sweep = correlator.rounds.is_multiple_of(SWEEP_EVERY);
            (correlator.plan(), correlator.cluster.clone(), sweep)
        };
        cluster.write_presence(&plan.touch).await;
        cluster.poll_ended(&plan.watch).await;
        for idle in &plan.idle {
            let ended = cluster.end_idle(idle).await;
            this.lock().await.settled(idle, ended);
        }
        if sweep {
            cluster.sweep().await;
        }
    }

    /// Decides, under the lock, what the vacuum does to every entry.
    fn plan(&mut self) -> Plan {
        let max_age = self.limits.get().session_max_age;
        self.killed.retain(|_, at| at.elapsed() < KILL_MEMORY);
        self.user_counts
            .retain(|_, count| Arc::strong_count(count) > 1 || count.load(Ordering::SeqCst) > 0);
        // Past its maximum age a session takes no more connections
        let aged: Vec<CorrelationKey> = self
            .entries
            .iter()
            .filter(|(_, entry)| {
                entry.created.elapsed() >= max_age && entry.slot.try_lock().is_ok()
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in aged {
            if let Some(entry) = self.entries.remove(&key) {
                self.draining.insert(entry.session, entry);
            }
        }
        let mut plan = Plan::default();
        self.entries
            .retain(|_, entry| entry.tick(true, &mut plan) == Verdict::Keep);
        self.draining
            .retain(|_, entry| entry.tick(false, &mut plan) == Verdict::Keep);
        plan
    }

    /// The owner's transaction for `idle` is over. If the session was ended,
    /// the correlator ends it here too: the cleaner finds its shells claimed.
    fn settled(&mut self, idle: &Idle, ended: bool) {
        let entry = self
            .entries
            .get_mut(&idle.key)
            .filter(|entry| Arc::ptr_eq(&entry.slot, &idle.slot))
            .or_else(|| {
                self.draining
                    .get_mut(&idle.session)
                    .filter(|entry| Arc::ptr_eq(&entry.slot, &idle.slot))
            });
        let Some(entry) = entry else {
            return;
        };
        if !ended {
            entry.settling = false;
            return;
        }
        debug!(user = %idle.key.user_id, "Ending an idle WinRM session");
        entry.ending.store(true, Ordering::SeqCst);
        if !entry.closed.is_cancelled() {
            entry.end.end(EndReason::Idle);
        }
        if self
            .entries
            .get(&idle.key)
            .is_some_and(|entry| Arc::ptr_eq(&entry.slot, &idle.slot))
        {
            self.entries.remove(&idle.key);
        } else {
            self.draining.remove(&idle.session);
        }
    }
}

/// What a node needs to start its own view of a session that another node opened.
pub struct JoinRequest {
    /// The user session of the opener, which the view stands for
    pub claimant: UserSessionId,
    pub target_session: TargetSessionId,
    /// Ends this node's connections of the session when the session is closed
    /// from outside
    pub handle: WinRmSessionHandle,
}

/// The view of a session of another node, and this node's target session in it.
pub struct JoinedView {
    pub view: Arc<Mutex<WarpgateServerHandle>>,
    pub session: Arc<WinRmTargetSession>,
}

/// Evicts the entry if the opening connection is dropped before it settles, e.g.
/// the client gave up during a web approval.
struct AbandonGuard {
    correlator: Arc<Mutex<RequestCorrelator>>,
    key: CorrelationKey,
    slot: Slot,
    session: UserSessionId,
    cluster: Option<ClusterLink>,
    armed: bool,
}

impl Drop for AbandonGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let correlator = self.correlator.clone();
        let key = self.key.clone();
        let slot = self.slot.clone();
        let (session, cluster) = (self.session, self.cluster.clone());
        tokio::spawn(async move {
            correlator.lock().await.evict_slot(&key, &slot);
            if let Some(cluster) = cluster {
                cluster.release(&key, session).await;
            }
        });
    }
}

/// Returns the correlated session for `key`, running `open` to create it if
/// this is the first connection. Concurrent connections for the key wait for the
/// opener's outcome, so one web approval covers all of them.
///
/// `handle` and `closed` are this connection's own user session, which the new
/// session adopts if `open` is run. When another node holds the session of
/// the key, `join` starts this node's view of it instead.
pub async fn correlate<F, J>(
    correlator: &Arc<Mutex<RequestCorrelator>>,
    key: CorrelationKey,
    handle: Arc<Mutex<WarpgateServerHandle>>,
    own_end: SessionEnd,
    open: F,
    join: J,
) -> Result<Joined, CorrelateError>
where
    F: AsyncFnOnce() -> Result<Arc<WinRmTargetSession>, Denied>,
    J: AsyncFnOnce(JoinRequest) -> Result<JoinedView, Denied>,
{
    let closed = own_end.token().clone();
    let mut open = Some(open);
    let mut join = Some(join);
    // Each pass either joins or opens; it repeats only after an abandoned or
    // concurrently created entry.
    for _ in 0..5 {
        let existing = {
            let mut correlator = correlator.lock().await;
            if correlator.stopping {
                return Err(CorrelateError::Stopping);
            }
            let limits = correlator.limits.get();
            let cluster = correlator.cluster.clone();
            // a connection arriving in the linger of a session of another node
            // starts the linger over: the next round writes the presence row again
            if correlator.live(&key).is_some()
                && let Some(entry) = correlator.entries.get_mut(&key)
                && !entry.owner
            {
                entry.quiet_since = None;
            }
            correlator.live(&key).map(|entry| {
                let lease = ConnectionLease::new(entry);
                let over = limits.join_is_over_cap(
                    entry.connections.load(Ordering::SeqCst),
                    entry.user_connections.load(Ordering::SeqCst),
                );
                (
                    entry.slot.clone(),
                    entry.closed.clone(),
                    entry.end.clone(),
                    entry.ending.clone(),
                    lease,
                    over,
                    // the owner is ending the session: the database says whether it still stands
                    entry.settling.then_some((entry.session, cluster)),
                )
            })
        };
        if let Some((slot, session_closed, session_end, session_ending, lease, over, settling)) =
            existing
        {
            if over {
                debug!(user = %key.user_id, "Too many connections for one WinRM session");
                return Err(CorrelateError::TooManyConnections);
            }
            if let Some((session, cluster)) = settling {
                match cluster.join(&key, session).await {
                    Ok(true) => {}
                    Ok(false) => {
                        // the owner's end came first: this connection opens a session of its own
                        drop(lease);
                        correlator.lock().await.mark_gone(&key, &slot);
                        continue;
                    }
                    Err(_) => return Err(CorrelateError::Unavailable),
                }
            }
            let outcome = {
                let guard = slot.lock().await;
                match &*guard {
                    Authorization::Authorized(session) => Some(Ok(session.clone())),
                    Authorization::Denied => Some(Err(Denied)),
                    Authorization::Pending => None,
                }
            };
            match outcome {
                Some(Ok(session)) => {
                    return Ok(Joined {
                        session,
                        closed: session_closed,
                        end: session_end,
                        lease,
                        opened_here: false,
                        ending: session_ending,
                        released: None,
                    });
                }
                Some(Err(Denied)) => return Err(CorrelateError::Denied),
                None => {
                    // abandoned by its opener
                    correlator.lock().await.evict_slot(&key, &slot);
                    continue;
                }
            }
        }

        // A session of this key that another node holds is joined, not opened
        let (cluster, max_age) = {
            let correlator = correlator.lock().await;
            (
                correlator.cluster.clone(),
                correlator.limits.get().session_max_age,
            )
        };
        match cluster.standing(&key, max_age).await {
            Ok(Standing::Free { .. }) => {}
            Ok(standing) => {
                match join_elsewhere(
                    correlator, &cluster, &key, standing, &closed, max_age, &mut join,
                )
                .await?
                {
                    Some(joined) => return Ok(joined),
                    None => continue,
                }
            }
            Err(ClaimFailure::Killed) => return Err(CorrelateError::Killed),
            Err(ClaimFailure::Unavailable) => return Err(CorrelateError::Unavailable),
        }

        let session_id = handle.lock().await.user_session_id();
        let slot: Slot = Arc::new(Mutex::new(Authorization::Pending));
        let mut guard: OwnedMutexGuard<Authorization> = slot.clone().lock_owned().await;
        let ending = Arc::new(AtomicBool::new(false));
        let stop = CancellationToken::new();
        let end = own_end.clone();
        let lease = {
            let mut correlator = correlator.lock().await;
            if correlator.stopping {
                return Err(CorrelateError::Stopping);
            }
            if correlator.live(&key).is_some() {
                continue;
            }
            if correlator.was_killed(&key) {
                debug!(user = %key.user_id, "A login for a WinRM session that was just ended");
                return Err(CorrelateError::Killed);
            }
            let user_connections = correlator.user_counter(key.user_id);
            if correlator
                .limits
                .get()
                .open_is_over_cap(user_connections.load(Ordering::SeqCst))
            {
                debug!(user = %key.user_id, "Too many connections for one WinRM user");
                return Err(CorrelateError::TooManyConnections);
            }
            let entry = Entry {
                key: key.clone(),
                session: session_id,
                owner: true,
                handle: handle.clone(),
                created: Instant::now(),
                slot: slot.clone(),
                closed: closed.clone(),
                end: end.clone(),
                connections: Arc::default(),
                user_connections,
                last_active: Arc::new(StdMutex::new(Instant::now())),
                ending: ending.clone(),
                settling: false,
                gone: false,
                quiet_since: None,
                watcher_stop: stop.clone().drop_guard(),
                released: stop.clone(),
            };
            let lease = ConnectionLease::new(&entry);
            correlator.replace(key.clone(), entry);
            lease
        };
        let session_ending = ending.clone();
        RequestCorrelator::watch_kill(
            correlator,
            key.clone(),
            end.clone(),
            ending,
            stop,
            Some(session_id),
        );
        let mut abandon = AbandonGuard {
            correlator: correlator.clone(),
            key: key.clone(),
            slot: slot.clone(),
            session: session_id,
            cluster: Some(cluster.clone()),
            armed: true,
        };

        // The claim: one that ended from outside a moment ago refuses the login
        match cluster.claim(&key, session_id, max_age).await {
            Ok(Claimed::Held) => {}
            Ok(Claimed::Foreign) => {
                // another node claimed the key since it was looked at: this
                // connection joins that session instead
                debug!(user = %key.user_id, "Another node holds the claim of this WinRM session");
                abandon.armed = false;
                drop(guard);
                correlator.lock().await.evict_slot(&key, &slot);
                continue;
            }
            Err(failure) => {
                abandon.armed = false;
                *guard = Authorization::Denied;
                drop(guard);
                correlator.lock().await.evict_slot(&key, &slot);
                return Err(match failure {
                    ClaimFailure::Killed => CorrelateError::Killed,
                    ClaimFailure::Unavailable => CorrelateError::Unavailable,
                });
            }
        }

        // A stop that began since the entry was made has this session in its
        // inventory, but its end may have come before the claim: nothing is
        // left claimed after it. A stop that begins after this check finds the
        // claim there and releases it.
        if correlator.lock().await.stopping {
            abandon.armed = false;
            *guard = Authorization::Denied;
            drop(guard);
            correlator.lock().await.evict_slot(&key, &slot);
            cluster.release(&key, session_id).await;
            return Err(CorrelateError::Stopping);
        }

        let Some(open) = open.take() else {
            break;
        };
        // An admin ending the session cancels a pending approval
        let result = closed
            .run_until_cancelled(open())
            .await
            .unwrap_or(Err(Denied));
        return if let Ok(session) = result {
            // armed until the claim is written: a connection dropped here
            // evicts the entry and takes the claim back with it, rather than
            // leaving a claim that names a session that then ends
            let admitted = bounded(WinRmSession::admit(
                &cluster.db,
                &claim_key(&key),
                session_id,
                session.admitted.id(),
            ))
            .await;
            abandon.armed = false;
            if admitted.is_err() {
                // Nodes that find the claim unadmitted would wait for it for ever
                warn!("Could not admit the claim of a WinRM session");
                cluster.release_until_gone(&key, session_id);
            }
            session.observer.end_session_on_failure(end.clone());
            *guard = Authorization::Authorized(session.clone());
            Ok(Joined {
                session,
                closed,
                end,
                lease,
                opened_here: true,
                ending: session_ending,
                released: None,
            })
        } else {
            abandon.armed = false;
            *guard = Authorization::Denied;
            drop(guard);
            // a stop cancels the pending open of its sessions: that is the stop's refusal, which a
            // client retries on a peer, not a denial of the login
            let stopping = {
                let mut correlator = correlator.lock().await;
                correlator.evict_slot(&key, &slot);
                correlator.stopping
            };
            cluster.release(&key, session_id).await;
            Err(if stopping {
                CorrelateError::Stopping
            } else {
                CorrelateError::Denied
            })
        };
    }
    Err(CorrelateError::Denied)
}

/// Gives up an entry that was made before a stop and is not served: nothing
/// is joined on a node that is leaving.
async fn refuse_at_stop(
    correlator: &Arc<Mutex<RequestCorrelator>>,
    key: &CorrelationKey,
    slot: &Slot,
    mut guard: OwnedMutexGuard<Authorization>,
    abandon: &mut AbandonGuard,
) -> CorrelateError {
    abandon.armed = false;
    *guard = Authorization::Denied;
    drop(guard);
    correlator.lock().await.evict_slot(key, slot);
    CorrelateError::Stopping
}

/// Joins the session of `key` that another node opened: waits for its approval
/// if that is still pending, then takes this node's place in it (the joiner's
/// transaction, which writes the presence row) and starts the node's view of
/// the session. `None` means that the claim is gone and the connection has to
/// look again.
async fn join_elsewhere<J>(
    correlator: &Arc<Mutex<RequestCorrelator>>,
    cluster: &ClusterLink,
    key: &CorrelationKey,
    standing: Standing,
    own_closed: &CancellationToken,
    max_age: Duration,
    join: &mut Option<J>,
) -> Result<Option<Joined>, CorrelateError>
where
    J: AsyncFnOnce(JoinRequest) -> Result<JoinedView, Denied>,
{
    let (claimant, claimed_at) = match standing {
        Standing::Pending { claimant, created }
        | Standing::Admitted {
            claimant, created, ..
        } => (claimant, created),
        Standing::Free { .. } => return Ok(None),
    };
    let (view_handle, end) = WinRmSessionHandle::new();
    let closed = end.token().clone();
    let slot: Slot = Arc::new(Mutex::new(Authorization::Pending));
    let mut guard: OwnedMutexGuard<Authorization> = slot.clone().lock_owned().await;
    let ending = Arc::new(AtomicBool::new(false));
    let stop = CancellationToken::new();
    // holds the view for as long as the entry lives
    let view: Arc<OnceLock<Arc<Mutex<WarpgateServerHandle>>>> = Arc::default();
    // the session is as old as its claim
    let age = (OffsetDateTime::now_utc() - claimed_at).unsigned_abs();
    let lease = {
        let mut correlator = correlator.lock().await;
        if correlator.stopping {
            return Err(CorrelateError::Stopping);
        }
        if correlator.live(key).is_some() {
            return Ok(None);
        }
        if correlator.was_killed(key) {
            debug!(user = %key.user_id, "A login for a WinRM session that was just ended");
            return Err(CorrelateError::Killed);
        }
        let user_connections = correlator.user_counter(key.user_id);
        if correlator
            .limits
            .get()
            .open_is_over_cap(user_connections.load(Ordering::SeqCst))
        {
            debug!(user = %key.user_id, "Too many connections for one WinRM user");
            return Err(CorrelateError::TooManyConnections);
        }
        let now = Instant::now();
        let entry = Entry {
            key: key.clone(),
            session: claimant,
            owner: false,
            handle: view.clone(),
            created: now.checked_sub(age).unwrap_or(now),
            slot: slot.clone(),
            closed: closed.clone(),
            end: end.clone(),
            connections: Arc::default(),
            user_connections,
            last_active: Arc::new(StdMutex::new(now)),
            ending: ending.clone(),
            settling: false,
            gone: false,
            quiet_since: None,
            watcher_stop: stop.clone().drop_guard(),
            released: stop.clone(),
        };
        let lease = ConnectionLease::new(&entry);
        correlator.replace(key.clone(), entry);
        lease
    };
    let session_ending = ending.clone();
    let released = stop.clone();
    RequestCorrelator::watch_kill(correlator, key.clone(), end.clone(), ending, stop, None);
    // the claim is not this connection's: only the entry goes with it
    let mut abandon = AbandonGuard {
        correlator: correlator.clone(),
        key: key.clone(),
        slot: slot.clone(),
        session: claimant,
        cluster: None,
        armed: true,
    };

    let target_session = if let Standing::Admitted { target_session, .. } = standing {
        target_session
    } else {
        // The opener's approval stands for this connection too. Wait for it.
        let waited = own_closed
            .run_until_cancelled(cluster.wait_for_admission(key, claimant, max_age))
            .await;
        match waited {
            Some(Ok(Standing::Admitted {
                claimant: current,
                target_session,
                ..
            })) if current == claimant => target_session,
            // gone: the opener was refused, gave up, or was replaced
            Some(Ok(_)) => {
                abandon.armed = false;
                drop(guard);
                correlator.lock().await.evict_slot(key, &slot);
                return Ok(None);
            }
            Some(Err(_)) | None => {
                abandon.armed = false;
                *guard = Authorization::Denied;
                drop(guard);
                correlator.lock().await.evict_slot(key, &slot);
                return Err(CorrelateError::Denied);
            }
        }
    };

    // a stop that began while this connection waited for the approval: no
    // presence row is written and no view is made on a node that is leaving
    if correlator.lock().await.stopping {
        return Err(refuse_at_stop(correlator, key, &slot, guard, &mut abandon).await);
    }
    match cluster.join(key, claimant).await {
        Ok(true) => {}
        Ok(false) => {
            // the owner's end of the session came first
            abandon.armed = false;
            drop(guard);
            correlator.lock().await.evict_slot(key, &slot);
            return Ok(None);
        }
        Err(failure) => {
            abandon.armed = false;
            *guard = Authorization::Denied;
            drop(guard);
            correlator.lock().await.evict_slot(key, &slot);
            return Err(match failure {
                ClaimFailure::Killed => CorrelateError::Killed,
                ClaimFailure::Unavailable => CorrelateError::Unavailable,
            });
        }
    }
    // a stop that began since the check above has this entry in its inventory
    // but not the presence row: take the row back and make no view
    if correlator.lock().await.stopping {
        cluster.leave(claimant).await;
        return Err(refuse_at_stop(correlator, key, &slot, guard, &mut abandon).await);
    }
    let Some(join) = join.take() else {
        return Err(CorrelateError::Denied);
    };
    let request = JoinRequest {
        claimant,
        target_session,
        handle: view_handle,
    };
    let joined = own_closed
        .run_until_cancelled(join(request))
        .await
        .unwrap_or(Err(Denied));
    abandon.armed = false;
    if let Ok(JoinedView {
        view: handle,
        session,
    }) = joined
    {
        let _ = view.set(handle);
        session.observer.end_session_on_failure(end.clone());
        *guard = Authorization::Authorized(session.clone());
        return Ok(Some(Joined {
            session,
            closed,
            end,
            lease,
            opened_here: false,
            ending: session_ending,
            released: Some(released),
        }));
    }
    *guard = Authorization::Denied;
    drop(guard);
    correlator.lock().await.evict_slot(key, &slot);
    Err(CorrelateError::Denied)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod cluster_tests;

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn user() -> UserId {
        UserId(Uuid::new_v4())
    }

    #[test]
    fn a_claim_dated_a_little_after_its_entry_has_aged_with_it() {
        let max_age = Duration::from_hours(12);
        let created = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let entry_ages = created + max_age;
        // the row is dated a few milliseconds after the entry's own clock
        let row = created + Duration::from_millis(40);
        assert!(claim_has_aged(entry_ages, row, max_age));
        assert!(claim_has_aged(
            entry_ages + Duration::from_secs(1),
            row,
            max_age
        ));
        // a claim that is clearly young stays young
        assert!(!claim_has_aged(
            entry_ages - CLAIM_AGE_TOLERANCE * 2,
            row,
            max_age
        ));
    }

    fn key(user_id: UserId, ip: [u8; 4]) -> CorrelationKey {
        CorrelationKey {
            user_id,
            target_id: TargetId(Uuid::nil()),
            ip: IpAddr::from(ip),
            credential: TransportCredential::Password,
        }
    }

    fn limits(max_age: Duration) -> LiveLimits {
        let live = LiveLimits::default();
        live.set(CorrelatorLimits {
            session_max_age: max_age,
            ..CorrelatorLimits::default()
        });
        live
    }

    /// A correlator over a database of its own, for what needs no other node.
    async fn test_correlator(limits: LiveLimits) -> Arc<Mutex<RequestCorrelator>> {
        let engine = crate::shell_store::testing::Engine::sqlite().await;
        let link = ClusterLink::new(
            engine.db.clone(),
            NodeId(Uuid::new_v4()),
            DbState::new(engine.db.clone()),
        );
        RequestCorrelator::clustered(limits, link)
    }

    /// An entry as `correlate` makes one, created `age` ago, with no real session behind it.
    fn entry(correlator: &mut RequestCorrelator, key: &CorrelationKey, age: Duration) -> Entry {
        let closed = CancellationToken::new();
        Entry {
            key: key.clone(),
            session: UserSessionId(Uuid::new_v4()),
            owner: true,
            handle: Arc::new(()),
            created: Instant::now().checked_sub(age).unwrap(),
            slot: Arc::new(Mutex::new(Authorization::Denied)),
            closed: closed.clone(),
            end: SessionEnd::new(closed),
            connections: Arc::default(),
            user_connections: correlator.user_counter(key.user_id),
            last_active: Arc::new(StdMutex::new(Instant::now())),
            ending: Arc::default(),
            settling: false,
            gone: false,
            quiet_since: None,
            watcher_stop: CancellationToken::new().drop_guard(),
            released: CancellationToken::new(),
        }
    }

    #[tokio::test]
    async fn a_session_lives_as_long_as_session_max_age_says_and_the_setting_is_read_live() {
        let live = limits(Duration::from_mins(30));
        let correlator = test_correlator(live.clone()).await;
        let mut correlator = correlator.lock().await;
        let k = key(user(), [10, 0, 0, 1]);
        let e = entry(&mut correlator, &k, Duration::from_mins(45));
        correlator.entries.insert(k.clone(), e);
        // 45 minutes old: over the default of 30
        assert!(correlator.live(&k).is_none());
        // the setting changes without a restart
        live.set(CorrelatorLimits {
            session_max_age: Duration::from_hours(2),
            ..live.get()
        });
        assert!(
            correlator.live(&k).is_some(),
            "no hard-coded 12 hours either way"
        );
        live.set(CorrelatorLimits {
            session_max_age: Duration::from_hours(24),
            ..live.get()
        });
        let e = entry(&mut correlator, &k, Duration::from_hours(20));
        correlator.entries.insert(k.clone(), e);
        assert!(
            correlator.live(&k).is_some(),
            "longer than the old 12 hours"
        );
        // the vacuum applies it too: the session takes no new connection, but
        // is not ended
        live.set(CorrelatorLimits {
            session_max_age: Duration::from_hours(1),
            ..live.get()
        });
        let (end, closed) = (
            correlator.entries[&k].end.clone(),
            correlator.entries[&k].closed.clone(),
        );
        correlator.plan();
        assert!(correlator.entries.is_empty());
        assert_eq!(correlator.draining.len(), 1);
        assert!(!end.is_ended() && !closed.is_cancelled());
        assert!(correlator.live(&k).is_none());
    }

    /// The caps are constants in production; a test injects small ones.
    #[test]
    fn the_connection_caps_come_from_the_limits() {
        let limits = CorrelatorLimits {
            max_connections_per_session: 100,
            max_connections_per_user: 3,
            ..CorrelatorLimits::default()
        };
        // a user with three connections may not open a fourth session or join
        // with a fourth connection, whatever the session cap says
        assert!(!limits.open_is_over_cap(2));
        assert!(limits.open_is_over_cap(3));
        assert!(!limits.join_is_over_cap(3, 3));
        assert!(limits.join_is_over_cap(1, 4));
        let defaults = CorrelatorLimits::default();
        assert_eq!(defaults.max_connections_per_session, 128);
        assert_eq!(defaults.max_connections_per_user, 512);
        assert!(!defaults.join_is_over_cap(128, 128));
        assert!(defaults.join_is_over_cap(129, 129));
    }

    #[tokio::test]
    async fn connections_of_one_user_count_together_across_addresses() {
        let correlator = test_correlator(LiveLimits::default()).await;
        let mut correlator = correlator.lock().await;
        let alice = user();
        let (k1, k2) = (key(alice, [10, 0, 0, 1]), key(alice, [10, 0, 0, 2]));
        let other = key(user(), [10, 0, 0, 1]);
        let mut leases = vec![];
        for k in [&k1, &k2, &other] {
            let e = entry(&mut correlator, k, Duration::ZERO);
            leases.push(ConnectionLease::new(&e));
            leases.push(ConnectionLease::new(&e));
            correlator.entries.insert(k.clone(), e);
        }
        let count = |c: &RequestCorrelator, k: &CorrelationKey| {
            c.entries[k].user_connections.load(Ordering::SeqCst)
        };
        assert_eq!(count(&correlator, &k1), 4, "two sessions, one user");
        assert_eq!(count(&correlator, &k2), 4);
        assert_eq!(count(&correlator, &other), 2);
        leases.clear();
        assert_eq!(count(&correlator, &k1), 0);
        // unused counters are swept
        correlator.entries.clear();
        correlator.plan();
        assert!(correlator.user_counts.is_empty());
    }

    #[tokio::test]
    async fn an_admin_kill_is_remembered_but_expiry_is_not() {
        let correlator = test_correlator(LiveLimits::default()).await;
        let k = key(user(), [10, 0, 0, 1]);
        let (killed, expired) = (CancellationToken::new(), CancellationToken::new());
        let ending = Arc::new(AtomicBool::new(false));
        RequestCorrelator::watch_kill(
            &correlator,
            k.clone(),
            SessionEnd::new(killed.clone()),
            ending.clone(),
            CancellationToken::new(),
            None,
        );
        let k2 = key(user(), [10, 0, 0, 2]);
        let ending2 = Arc::new(AtomicBool::new(true));
        RequestCorrelator::watch_kill(
            &correlator,
            k2.clone(),
            SessionEnd::new(expired.clone()),
            ending2,
            CancellationToken::new(),
            None,
        );
        assert!(!correlator.lock().await.was_killed(&k));
        killed.cancel();
        expired.cancel();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let correlator = correlator.lock().await;
        assert!(
            correlator.was_killed(&k),
            "a login moments after a kill is refused"
        );
        assert!(
            !correlator.was_killed(&k2),
            "the correlator's own end is no kill"
        );
        assert!(!correlator.was_killed(&key(k.user_id, [10, 0, 0, 9])));
    }

    #[tokio::test]
    async fn the_watcher_ends_with_its_entry() {
        let correlator = test_correlator(LiveLimits::default()).await;
        let stop = CancellationToken::new();
        let guard = stop.clone().drop_guard();
        RequestCorrelator::watch_kill(
            &correlator,
            key(user(), [10, 0, 0, 1]),
            SessionEnd::new(CancellationToken::new()),
            Arc::default(),
            stop,
            None,
        );
        // the entry goes away without the session ever being closed: nothing is left behind
        drop(guard);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(correlator.lock().await.killed.is_empty());
    }

    fn observer() -> ExchangeObserver {
        ExchangeObserver::new(crate::audit::SessionAuditContext {
            session_id: Uuid::nil(),
            user_id: user(),
            username: "user".into(),
            target_id: TargetId(Uuid::nil()),
            target_name: "target".into(),
            client_ip: None,
        })
    }

    #[tokio::test]
    async fn a_cell_that_was_not_poisoned_runs_the_work() {
        let cell = ObserverCell::new(observer());
        assert_eq!(cell.with(|_| 7).await, Ok(7));
        assert_eq!(cell.with_blocking(|_| 8).await, Ok(8));
        assert_eq!(cell.with_sync(|_| 9), Ok(9));
        assert_eq!(cell.try_with(|_| 10), Ok(Some(10)));
        assert!(!cell.is_poisoned());
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_for_a_busy_observer_ends_at_its_deadline() {
        let cell = ObserverCell::new(observer());
        let busy = cell.lock().await.unwrap();
        let started = tokio::time::Instant::now();
        let waited = cell
            .lock_until(started + Duration::from_secs(30))
            .await
            .err();
        assert_eq!(waited, Some(LockWait::TimedOut));
        assert_eq!(started.elapsed(), Duration::from_secs(30));
        drop(busy);
        assert!(cell.lock_until(started).await.is_ok());
    }

    #[tokio::test]
    async fn a_panic_inline_poisons_the_cell() {
        let cell = ObserverCell::new(observer());
        let inline = cell.clone();
        let task = tokio::spawn(async move {
            let _ = inline.with(|_| panic!("poison the observer")).await;
        });
        assert!(task.await.unwrap_err().is_panic());
        assert!(cell.is_poisoned());
        assert_eq!(cell.with(|_| ()).await, Err(ObserverPoisoned));
        assert_eq!(cell.with_blocking(|_| ()).await, Err(ObserverPoisoned));
        assert_eq!(cell.with_sync(|_| ()), Err(ObserverPoisoned));
        assert_eq!(cell.try_with(|_| ()), Err(ObserverPoisoned));
        assert!(cell.lock().await.is_err());
    }

    fn observer_with_events() -> (
        ExchangeObserver,
        Arc<StdMutex<Vec<warpgate_core::logging::WinRmAuditEvent>>>,
    ) {
        let events = Arc::new(StdMutex::new(Vec::new()));
        let sink = {
            let events = events.clone();
            Box::new(move |event| events.lock().unwrap().push(event))
        };
        let observer = ExchangeObserver::with_sink(
            crate::audit::SessionAuditContext {
                session_id: Uuid::nil(),
                user_id: user(),
                username: "user".into(),
                target_id: TargetId(Uuid::nil()),
                target_name: "target".into(),
                client_ip: None,
            },
            sink,
        );
        (observer, events)
    }

    fn audit_failures(events: &StdMutex<Vec<warpgate_core::logging::WinRmAuditEvent>>) -> usize {
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, WinRmAuditEvent::AuditFailed { .. }))
            .count()
    }

    #[tokio::test]
    async fn a_poisoned_observer_ends_its_session_and_is_audited_once() {
        let (observer, events) = observer_with_events();
        let cell = ObserverCell::new(observer);
        let end = SessionEnd::new(CancellationToken::new());
        cell.end_session_on_failure(end.clone());
        assert!(!end.is_ended());
        assert_eq!(
            cell.with_blocking(|_| panic!("poison the observer")).await,
            Err(ObserverPoisoned)
        );
        assert_eq!(end.reason(), Some(EndReason::AuditFailed));
        // every later use fails, and none of them audits the failure again
        for _ in 0..3 {
            assert_eq!(cell.with(|_| ()).await, Err(ObserverPoisoned));
            assert_eq!(cell.with_sync(|_| ()), Err(ObserverPoisoned));
        }
        assert_eq!(audit_failures(&events), 1);
    }

    #[tokio::test]
    async fn a_recording_failure_ends_its_session_with_its_own_reason_and_event_once() {
        let recording_failures = |events: &StdMutex<Vec<WinRmAuditEvent>>| {
            events
                .lock()
                .unwrap()
                .iter()
                .filter(|event| matches!(event, WinRmAuditEvent::RecordingFailed { .. }))
                .count()
        };
        let (observer, events) = observer_with_events();
        let cell = ObserverCell::new(observer);
        let end = SessionEnd::new(CancellationToken::new());
        cell.end_session_on_failure(end.clone());
        let closed = end.token().clone();
        cell.end_for_recording_failure(&closed);
        // not an administrator's kill, which is what a bare cancel reads as
        assert_eq!(end.reason(), Some(EndReason::RecordingFailed));
        cell.end_for_recording_failure(&closed);
        assert_eq!(recording_failures(&events), 1);

        // a session whose end is not known yet is still ended
        let (observer, events) = observer_with_events();
        let cell = ObserverCell::new(observer);
        let closed = CancellationToken::new();
        cell.end_for_recording_failure(&closed);
        assert!(closed.is_cancelled());
        assert_eq!(recording_failures(&events), 1);
        // the end is registered afterwards: it names the recording, not an administrator,
        // and the failure is not audited again
        let end = SessionEnd::new(closed.clone());
        cell.end_session_on_failure(end.clone());
        assert_eq!(end.reason(), Some(EndReason::RecordingFailed));
        cell.end_for_recording_failure(&closed);
        assert_eq!(recording_failures(&events), 1);
    }

    #[tokio::test]
    async fn an_observer_poisoned_inline_ends_its_session_too() {
        let (observer, events) = observer_with_events();
        let cell = ObserverCell::new(observer);
        let end = SessionEnd::new(CancellationToken::new());
        cell.end_session_on_failure(end.clone());
        let inline = cell.clone();
        let task = tokio::spawn(async move {
            let _ = inline.with(|_| panic!("poison the observer")).await;
        });
        assert!(task.await.unwrap_err().is_panic());
        assert_eq!(end.reason(), Some(EndReason::AuditFailed));
        assert_eq!(audit_failures(&events), 1);
    }

    #[tokio::test]
    async fn an_observer_poisoned_before_its_session_is_known_ends_it_when_it_is() {
        let (observer, events) = observer_with_events();
        let cell = ObserverCell::new(observer);
        let _ = cell.with_blocking(|_| panic!("poison the observer")).await;
        assert_eq!(audit_failures(&events), 0);
        let end = SessionEnd::new(CancellationToken::new());
        cell.end_session_on_failure(end.clone());
        assert_eq!(end.reason(), Some(EndReason::AuditFailed));
        assert_eq!(audit_failures(&events), 1);
    }

    /// While the scans of other sessions hold every permit, an observer that waits for one is
    /// not held: the session's other work goes on, and the wait ends at its deadline.
    #[tokio::test(start_paused = true)]
    async fn the_observer_is_not_held_while_waiting_for_a_scan_permit() {
        let limit = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
        let busy = scans()
            .clone()
            .acquire_many_owned(u32::try_from(limit).unwrap())
            .await
            .unwrap();
        let cell = ObserverCell::new(observer());
        let started = tokio::time::Instant::now();
        let mut waiting =
            std::pin::pin!(cell.with_blocking_until(started + Duration::from_secs(30), |_| ()));
        assert!(
            tokio::time::timeout(Duration::from_secs(1), &mut waiting)
                .await
                .is_err()
        );
        assert_eq!(cell.try_with(|_| 1), Ok(Some(1)), "the observer is free");
        assert_eq!(waiting.await, Err(LockWait::TimedOut));
        assert_eq!(started.elapsed(), Duration::from_secs(30));
        drop(busy);
        assert_eq!(cell.with_blocking(|_| 2).await, Ok(2));
    }

    #[tokio::test]
    async fn a_panic_on_the_blocking_pool_poisons_the_cell() {
        let cell = ObserverCell::new(observer());
        assert_eq!(
            cell.with_blocking(|_| panic!("poison the observer")).await,
            Err(ObserverPoisoned)
        );
        assert!(cell.is_poisoned());
        assert_eq!(cell.with(|_| ()).await, Err(ObserverPoisoned));
    }

    #[tokio::test]
    async fn a_waiter_that_was_queued_when_the_cell_was_poisoned_is_refused() {
        let cell = ObserverCell::new(observer());
        let holder = cell.lock().await.unwrap();
        let waiting = cell.clone();
        let waiter = tokio::spawn(async move { waiting.with(|_| ()).await });
        tokio::task::yield_now().await;
        let poisoner = std::thread::spawn(move || {
            let _guard = holder;
            panic!("poison the observer");
        });
        assert!(poisoner.join().is_err());
        assert_eq!(waiter.await.unwrap(), Err(ObserverPoisoned));
    }

    #[tokio::test]
    async fn what_needs_no_lock_works_while_the_observer_is_held() {
        let cell = ObserverCell::new(observer());
        let held = cell.lock().await.unwrap();
        let shared = cell.shared().clone();
        assert_eq!(shared.subject().username, "user");
        shared.on_target_authentication(&crate::client::TargetAuthEvent {
            mechanism: Some("NTLM".into()),
            kerberos_expected: false,
            ntlm_fallback: false,
            failure: None,
            pin_mismatch: None,
        });
        drop(held);
    }

    #[tokio::test]
    async fn a_missing_answer_is_reported_when_the_observer_is_busy() {
        let cell = ObserverCell::new(observer());
        let tasks = TaskTracker::new();
        let held = cell.lock().await.unwrap();
        // the call cannot wait, so a task of the session makes it
        response_missing(&cell, &tasks, crate::audit::RequestInfo::default());
        assert_eq!(tasks.len(), 1);
        drop(held);
        tasks.close();
        tasks.wait().await;
        assert!(!cell.is_poisoned());
        // and the call is made at once when the observer is free
        response_missing(&cell, &tasks, crate::audit::RequestInfo::default());
        assert_eq!(tasks.len(), 0);
    }

    #[tokio::test]
    async fn a_poisoned_observer_fails_the_terminal_flush() {
        let cell = ObserverCell::new(observer());
        let _ = cell.with_blocking(|_| panic!("poison the observer")).await;
        assert_eq!(take_terminal(&cell).await.err(), Some(RecordingFailed));
    }

    /// A flush that finds no text pending still waits for the flush that took the text and is
    /// writing it: the caller that is released after its flush knows its text is written.
    #[tokio::test]
    async fn a_flush_that_finds_nothing_waits_for_the_write_in_flight() {
        let engine = crate::shell_store::testing::Engine::sqlite().await;
        let root = tempfile::tempdir().unwrap();
        let params =
            warpgate_common::GlobalParams::new(root.path().join("warpgate.yaml"), false).unwrap();
        let recordings = SessionRecordings::new(engine.db.clone(), &params, NodeId(Uuid::new_v4()));
        let cell = ObserverCell::new(observer());
        let terminals = Terminals::default();
        let session = TargetSessionId(Uuid::new_v4());

        // another flush has taken the text and is writing it
        let writing = terminals.0.lock().await;
        let mut flush = std::pin::pin!(terminals.flush(&cell, &recordings, &session, true));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut flush)
                .await
                .is_err(),
            "the flush returned while a write was in flight"
        );
        drop(writing);
        assert_eq!(flush.await, Ok(()));
        // and without a write in flight it returns at once
        assert_eq!(
            terminals.flush(&cell, &recordings, &session, true).await,
            Ok(())
        );
        engine.finish().await;
    }

    /// A single-threaded runtime keeps making progress while many tasks wait for the observer:
    /// a waiter does not park the worker that the holder needs.
    #[tokio::test]
    async fn waiters_do_not_park_the_runtime() {
        let cell = ObserverCell::new(observer());
        let held = cell.lock().await.unwrap();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let waiters: Vec<_> = (0..64)
            .map(|_| {
                let (cell, counter) = (cell.clone(), counter.clone());
                tokio::spawn(async move {
                    cell.with(|_| counter.fetch_add(1, Ordering::SeqCst))
                        .await
                        .unwrap()
                })
            })
            .collect();
        // the waiters are queued; this task still runs
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        drop(held);
        for waiter in waiters {
            waiter.await.unwrap();
        }
        assert_eq!(counter.load(Ordering::SeqCst), 64);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_sync_accessor_waits_for_a_holder_on_a_multi_thread_runtime() {
        let cell = ObserverCell::new(observer());
        let holder = cell.clone();
        let hold = tokio::spawn(async move {
            holder
                .with_blocking(|_| std::thread::sleep(Duration::from_millis(100)))
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(cell.with_sync(|_| 1), Ok(1));
        hold.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn the_sync_accessor_does_not_wait_on_a_single_thread_runtime() {
        let cell = ObserverCell::new(observer());
        let held = cell.lock().await.unwrap();
        // it cannot know that the holder is not waiting for this thread
        assert_eq!(cell.with_sync(|_| 1), Err(ObserverPoisoned));
        assert!(!cell.is_poisoned());
        drop(held);
        assert_eq!(cell.with_sync(|_| 1), Ok(1));
    }

    #[test]
    fn the_sync_accessor_waits_for_a_holder_on_a_plain_thread() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let cell = ObserverCell::new(observer());
        let held = runtime.block_on(cell.lock()).unwrap();
        let waiting = cell.clone();
        let waiter = std::thread::spawn(move || waiting.with_sync(|_| 2));
        std::thread::sleep(Duration::from_millis(50));
        drop(held);
        assert_eq!(waiter.join().unwrap(), Ok(2));
    }

    /// The scans of every session share the blocking pool with the recording writes: only as
    /// many run at a time as there are processors.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn blocking_work_of_all_sessions_shares_one_limit() {
        let limit = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
        let running = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tasks: Vec<_> = (0..limit * 3)
            .map(|_| {
                let cell = ObserverCell::new(observer());
                let (running, peak) = (running.clone(), peak.clone());
                tokio::spawn(async move {
                    cell.with_blocking(move |_| {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(30));
                        running.fetch_sub(1, Ordering::SeqCst);
                    })
                    .await
                    .unwrap();
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }
        let peak = peak.load(Ordering::SeqCst);
        assert!(peak >= 2.min(limit), "{peak}");
        assert!(peak <= limit, "{peak} > {limit}");
    }

    /// An answer to a PowerShell `Receive` that carries `rows` output objects, one stream each.
    fn receive_answer(relates_to: &str, rows: usize) -> Vec<u8> {
        use base64::Engine as _;
        use warpgate_winrm_psrp::fragment::{encode_fragment, encode_message};
        let mut xml = format!(
            concat!(
                r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" "#,
                r#"xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" "#,
                r#"xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">"#,
                "<s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action>",
                "<a:RelatesTo>{}</a:RelatesTo></s:Header><s:Body><rsp:ReceiveResponse>"
            ),
            relates_to
        );
        for n in 0..rows {
            let message = encode_message(
                1,
                0x0004_1004,
                [9; 16],
                [7; 16],
                &format!("<S>row {n} padding-padding-padding-padding-padding</S>"),
            );
            let fragment = encode_fragment(n as u64, 0, true, true, &message);
            xml.push_str(&format!(
                r#"<rsp:Stream Name="stdout" CommandId="C">{}</rsp:Stream>"#,
                base64::engine::general_purpose::STANDARD.encode(fragment)
            ));
        }
        xml.push_str("</rsp:ReceiveResponse></s:Body></s:Envelope>");
        xml.into_bytes()
    }

    /// Records, for answers of 500 KiB and 4 MiB, how long each pass of the audit takes and how
    /// long the observer is held; these decide `SCAN_BLOCKING_THRESHOLD`. Run with
    /// `cargo test --release -p warpgate-protocol-winrm measure -- --ignored --nocapture`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "a measurement, not a test"]
    async fn measure_the_audit_of_large_answers() {
        use crate::audit::{HttpMeta, ParsedRequest, ResponseAudit};
        use crate::state::{Ownership, ShellAccess};

        let request = br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive</a:Action><a:MessageID>uuid:1</a:MessageID><w:ResourceURI>http://schemas.microsoft.com/powershell/Microsoft.PowerShell</w:ResourceURI><w:SelectorSet><w:Selector Name="ShellId">53B03B4E-009F-4455-B73D-66AD6096245B</w:Selector></w:SelectorSet></s:Header><s:Body><rsp:Receive><rsp:DesiredStream CommandId="C">stdout</rsp:DesiredStream></rsp:Receive></s:Body></s:Envelope>"#;
        let access = ShellAccess {
            ownership: Ownership::Owner,
            kind: Some(warpgate_winrm_soap::ShellKind::from_resource_uri(
                "http://schemas.microsoft.com/powershell/Microsoft.PowerShell",
            )),
            ending: false,
        };
        let request_info = |cell: &ObserverCell| {
            let info = futures::executor::block_on(cell.with(|observer| {
                observer
                    .on_request(
                        ParsedRequest::parse(bytes::Bytes::from_static(request)),
                        &HttpMeta::default(),
                        &access,
                    )
                    .0
            }))
            .unwrap();
            info
        };
        for (label, rows) in [("500 KiB", 2_000), ("4 MiB", 16_000)] {
            let answer = receive_answer("uuid:1", rows);
            let chunks: Vec<bytes::Bytes> = answer
                .chunks(16 * 1024)
                .map(bytes::Bytes::copy_from_slice)
                .collect();
            let cell = ObserverCell::new(observer());
            let info = request_info(&cell);
            let peak_kib = || {
                std::fs::read_to_string("/proc/self/status")
                    .ok()
                    .and_then(|status| {
                        status
                            .lines()
                            .find_map(|l| l.strip_prefix("VmHWM:"))
                            .map(|v| v.trim().to_owned())
                    })
                    .unwrap_or_default()
            };
            let peak_before = peak_kib();
            let started = Instant::now();
            let audit = ResponseAudit::begin(&info, 200).scan(&chunks);
            let scan = started.elapsed();
            let started = Instant::now();
            let audited = cell
                .with(|observer| observer.audit_answer(audit, &chunks))
                .await
                .unwrap()
                .unwrap();
            let feed = started.elapsed();
            println!(
                "{label}: {} bytes, {rows} streams: pass 1 {scan:?}, pass 2 and emits under the lock {feed:?}, \
                 terminal covered {}, peak resident set {peak_before} before and {} after",
                answer.len(),
                audited.exchange_meta.terminal_covered,
                peak_kib()
            );
        }

        // 32 answers of 500 KiB at once through one observer: how long each waits for the
        // observer, and how many wait at most
        let cell = ObserverCell::new(observer());
        let waiting = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for n in 0..32 {
            let (cell, waiting, peak) = (cell.clone(), waiting.clone(), peak.clone());
            let info = request_info(&cell);
            tasks.push(tokio::spawn(async move {
                let answer = receive_answer(&format!("uuid:{n}"), 2_000);
                let chunks: Vec<bytes::Bytes> = answer
                    .chunks(16 * 1024)
                    .map(bytes::Bytes::copy_from_slice)
                    .collect();
                let audit = tokio::task::spawn_blocking({
                    let chunks = chunks.clone();
                    move || ResponseAudit::begin(&info, 200).scan(&chunks)
                })
                .await
                .unwrap();
                let queued = Instant::now();
                let now = waiting.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                let held = cell
                    .with_blocking(move |observer| {
                        let started = Instant::now();
                        let result = observer.audit_answer(audit, &chunks);
                        (started.elapsed(), result.is_ok())
                    })
                    .await
                    .unwrap();
                waiting.fetch_sub(1, Ordering::SeqCst);
                (queued.elapsed(), held.0)
            }));
        }
        let mut waits = Vec::new();
        let mut holds = Vec::new();
        for task in tasks {
            let (total, held) = task.await.unwrap();
            waits.push(total);
            holds.push(held);
        }
        waits.sort();
        holds.sort();
        println!(
            "32 concurrent 500 KiB answers: observer held {:?} each (median), the last waited {:?}, \
             {} waiters at most",
            holds[holds.len() / 2],
            waits[waits.len() - 1],
            peak.load(Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn the_end_reason_tells_why_a_session_ended() {
        let correlator = test_correlator(limits(Duration::from_mins(30))).await;
        let mut correlator = correlator.lock().await;
        let mut add = |n: u8, age: Duration| {
            let k = key(user(), [10, 0, 0, n]);
            let e = entry(&mut correlator, &k, age);
            let handles = (e.end.clone(), e.closed.clone(), e.last_active.clone());
            correlator.entries.insert(k, e);
            handles
        };
        let idle = add(1, Duration::ZERO);
        let expired = add(2, Duration::from_mins(45));
        let killed = add(3, Duration::from_mins(45));
        let recording = add(4, Duration::ZERO);
        let live = add(5, Duration::ZERO);

        assert_eq!(idle.0.reason(), None);
        // the grace of the idle one has run out
        *idle.2.lock().unwrap() = Instant::now() - IDLE_GRACE;
        // an admin closes the user session: only the bare token is cancelled,
        // and the vacuum that finds the old entry afterwards keeps that reason
        killed.1.cancel();
        // the relay ends a session whose recording failed; a later reason
        // does not replace the first
        recording.0.end(EndReason::RecordingFailed);
        recording.0.end(EndReason::Idle);
        // the owner of an idle session ends it in the database, then the correlator follows
        let plan = correlator.plan();
        assert_eq!(plan.idle.len(), 1);
        correlator.settled(&plan.idle[0], true);

        assert_eq!(idle.0.reason(), Some(EndReason::Idle));
        assert!(idle.1.is_cancelled());
        // an old session is not ended for its age: it only takes no new connection
        assert_eq!(expired.0.reason(), None);
        assert!(!expired.1.is_cancelled());
        assert_eq!(correlator.draining.len(), 1);
        assert_eq!(killed.0.reason(), Some(EndReason::AdminKill));
        assert_eq!(recording.0.reason(), Some(EndReason::RecordingFailed));
        assert_eq!(live.0.reason(), None);
        assert!(!live.1.is_cancelled());
    }
}
