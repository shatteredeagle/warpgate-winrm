use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex as StdMutex};
use std::time::Duration;

use sea_orm::{ActiveModelTrait, ActiveValue, DatabaseConnection, DbErr, EntityTrait};
use tokio::sync::Notify;
use tokio::time::{Instant, timeout, timeout_at};
use tracing::{error, warn};
use warpgate_db_entities::LogEntry;

/// Entries that may be waiting before a request that needs an audit row first is
/// refused (see [`wait_for_audit_room`])
const QUEUE_BOUND: usize = 10_000;
/// Entries that may be waiting at all. Past it the tracing layer, which cannot wait,
/// drops the entry and counts it as lost. Only events of requests that were let in
/// before the queue filled, and other protocols' events, get this far.
const HARD_BOUND: usize = 2 * QUEUE_BOUND;
/// Insert attempts for an entry the database rejects, and the pause before the next
/// attempt (doubling, capped), so a database that fails over does not lose rows
const INSERT_ATTEMPTS: u32 = 12;
const RETRY_FIRST: Duration = Duration::from_millis(200);
const RETRY_CAP: Duration = Duration::from_secs(5);
/// One insert that does not end in this time counts as a database that cannot be reached
/// (a stalled server keeps the connection open and answers nothing)
const INSERT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the entry at the head is retried while the database cannot be reached. The
/// queue behind it is kept: the requests that need audit room are refused while it is
/// full, and the rows are stored when the database returns. After this time the head is
/// given up and counted, so that a database that is gone for good cannot hold one entry
/// forever.
const OUTAGE_GIVE_UP: Duration = Duration::from_mins(10);

/// How an entry is stored: the pauses and bounds, replaced by the tests.
#[derive(Clone, Copy)]
struct Policy {
    attempts: u32,
    first_pause: Duration,
    cap: Duration,
    insert_timeout: Duration,
    outage_give_up: Duration,
}

const POLICY: Policy = Policy {
    attempts: INSERT_ATTEMPTS,
    first_pause: RETRY_FIRST,
    cap: RETRY_CAP,
    insert_timeout: INSERT_TIMEOUT,
    outage_give_up: OUTAGE_GIVE_UP,
};

struct State {
    entries: VecDeque<LogEntry::ActiveModel>,
    /// The writer holds an entry it has not stored yet
    in_flight: bool,
}

/// Entries wait here until [`install_database_logger`] or
/// [`flush_database_logger`] stores them. Nothing here blocks the thread that
/// emitted an event. The queue has a soft bound: a request that must be audited
/// before it is forwarded asks [`wait_for_audit_room`] first and is refused when
/// there is none, so that a stalled database turns into refused requests and not into an
/// unbounded backlog. The bound does not make a row durable: a row that goes through the queue
/// exists only in memory until the writer has stored it, so up to [`QUEUE_BOUND`] rows can be
/// lost when the process is killed; a row that cannot be stored is counted by
/// [`audit_rows_lost`]. The one row that must exist before a command is forwarded, the start
/// of the command, does not go through the queue: see [`CapturedRows::store_before_forwarding`].
/// The writer retries a failed insert before it gives an entry up.
struct Queue {
    state: StdMutex<State>,
    /// Wakes the writer
    wake: Notify,
    /// Wakes [`drain_database_logger`]
    idle: Notify,
    /// Wakes [`wait_for_audit_room`]
    room: Notify,
    writer_installed: AtomicBool,
    /// The database the writer stores into, for the rows that are stored directly
    database: StdMutex<Option<DatabaseConnection>>,
    lost: AtomicU64,
    refused: AtomicU64,
    /// Command starts that were not stored in time (the command was refused)
    start_refused: AtomicU64,
}

static QUEUE: LazyLock<Queue> = LazyLock::new(|| Queue {
    state: StdMutex::new(State {
        entries: VecDeque::new(),
        in_flight: false,
    }),
    wake: Notify::new(),
    idle: Notify::new(),
    room: Notify::new(),
    writer_installed: AtomicBool::new(false),
    database: StdMutex::new(None),
    lost: AtomicU64::new(0),
    refused: AtomicU64::new(0),
    start_refused: AtomicU64::new(0),
});

thread_local! {
    /// Rows the tracing layer hands over on this thread are collected here instead of being
    /// queued, while [`capture_audit_rows`] runs. The work it wraps is synchronous, so no
    /// other task's row can land in it.
    static CAPTURE: RefCell<Option<Vec<LogEntry::ActiveModel>>> = const { RefCell::new(None) };
}

impl Queue {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queues an entry; never waits. Without a writer (a command that exits after
    /// [`flush_database_logger`]) nothing drains the queue, so every entry is kept.
    fn push(&self, entry: LogEntry::ActiveModel) {
        let mut state = self.lock();
        if state.entries.len() >= HARD_BOUND && self.writer_installed.load(Ordering::SeqCst) {
            drop(state);
            let lost = self.lost.fetch_add(1, Ordering::Relaxed) + 1;
            // once per thousand, so a stalled database is not also a flood of log lines
            if lost % 1000 == 1 {
                error!(
                    lost,
                    "The audit queue is full, an audit row is dropped (the database is not keeping up)"
                );
            }
            return;
        }
        state.entries.push_back(entry);
        drop(state);
        self.wake.notify_one();
    }

    /// Whether a request that needs an audit row may be let in.
    fn has_room(&self) -> bool {
        !self.writer_installed.load(Ordering::SeqCst) || self.lock().entries.len() < QUEUE_BOUND
    }

    fn take(&self) -> Option<LogEntry::ActiveModel> {
        let mut state = self.lock();
        let entry = state.entries.pop_front();
        if entry.is_some() {
            state.in_flight = true;
            let room = state.entries.len() < QUEUE_BOUND;
            drop(state);
            if room {
                self.room.notify_waiters();
            }
        }
        entry
    }

    fn done(&self) {
        let mut state = self.lock();
        state.in_flight = false;
        let idle = state.entries.is_empty();
        drop(state);
        if idle {
            self.idle.notify_waiters();
        }
    }

    fn is_idle(&self) -> bool {
        let state = self.lock();
        state.entries.is_empty() && !state.in_flight
    }
}

/// Queues an entry from the tracing layer in `database.rs`; never waits.
pub(super) fn push_entry(entry: LogEntry::ActiveModel) {
    let entry = CAPTURE.with(|capture| match capture.borrow_mut().as_mut() {
        Some(rows) => {
            rows.push(entry);
            None
        }
        None => Some(entry),
    });
    if let Some(entry) = entry {
        QUEUE.push(entry);
    }
}

/// Audit rows the writer gave up after its retries, or that were dropped because the queue
/// was full. Not zero means the log table is missing rows that were emitted.
pub fn audit_rows_lost() -> u64 {
    QUEUE.lost.load(Ordering::Relaxed)
}

/// Requests that were refused because the audit queue had no room (see [`wait_for_audit_room`]).
pub fn audit_requests_refused() -> u64 {
    QUEUE.refused.load(Ordering::Relaxed)
}

/// Waits up to `max` for room in the audit queue and says whether there is some. A request
/// that must be audited before it is forwarded asks this before it is let in; when the answer
/// is no it is refused (and counted, see [`audit_requests_refused`]) instead of being admitted
/// over the bound, so that a database that stalled turns into refused requests and not into an
/// unbounded backlog of rows that exist only in memory. It bounds the backlog; it does not wait
/// for any row to be stored (the start of a command is stored by
/// [`CapturedRows::store_before_forwarding`]). Never blocks a thread.
pub async fn wait_for_audit_room(max: Duration) -> bool {
    let deadline = Instant::now() + max;
    loop {
        let room = QUEUE.room.notified();
        tokio::pin!(room);
        room.as_mut().enable();
        if QUEUE.has_room() {
            return true;
        }
        if timeout_at(deadline, room).await.is_err() {
            let has_room = QUEUE.has_room();
            if !has_room {
                QUEUE.refused.fetch_add(1, Ordering::Relaxed);
            }
            return has_room;
        }
    }
}

/// Command starts that were refused because their row could not be stored in time (see
/// [`CapturedRows::store_before_forwarding`]).
pub fn audit_start_rows_refused() -> u64 {
    QUEUE.start_refused.load(Ordering::Relaxed)
}

/// The audit rows that the events emitted by one piece of synchronous work turned into, held
/// back from the queue. See [`capture_audit_rows`].
#[must_use = "captured rows are not stored until they are released or stored"]
pub struct CapturedRows {
    rows: Vec<LogEntry::ActiveModel>,
}

/// The rows could not be stored before the command was forwarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotStored {
    /// The insert did not answer in time or the connection broke while it was on its way, so
    /// the rows may exist all the same
    pub uncertain: bool,
}

/// Runs `work`, which must not wait, and holds back the audit rows its events produce on this
/// thread instead of queueing them. The caller then decides: [`CapturedRows::release`] queues
/// them in order (what would have happened), [`CapturedRows::store_before_forwarding`] stores
/// them before a command is forwarded. Without the database layer installed there are no rows.
pub fn capture_audit_rows<T>(work: impl FnOnce() -> T) -> (T, CapturedRows) {
    /// Puts back what was captured before (a nested capture) even when `work` panics
    struct Restore(Option<Vec<LogEntry::ActiveModel>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CAPTURE.with(|capture| *capture.borrow_mut() = self.0.take());
        }
    }
    let outer = CAPTURE.with(|capture| capture.borrow_mut().replace(Vec::new()));
    let restore = Restore(outer);
    let result = work();
    let rows = CAPTURE
        .with(|capture| capture.borrow_mut().take())
        .unwrap_or_default();
    drop(restore);
    (result, CapturedRows { rows })
}

impl CapturedRows {
    /// Whether one of the rows is the start of a command.
    pub fn holds_command_start(&self) -> bool {
        self.rows.iter().any(|row| {
            matches!(&row.values, ActiveValue::Set(values)
                if values.get("_type").and_then(|ty| ty.as_str())
                    == Some(super::winrm_events::COMMAND_STARTED_TYPE))
        })
    }

    pub const fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Hands the rows to the queue, in the order they were emitted.
    pub fn release(self) {
        for row in self.rows {
            QUEUE.push(row);
        }
    }

    /// Stores the rows in the database, in one statement, and waits up to `max` for the commit,
    /// bypassing the queue. Called for a request that may reach the target: it is forwarded only
    /// when this returns `Ok`, so a command never runs without its start row being committed.
    ///
    /// On failure nothing is queued (the rows belong to a request that is refused). When the
    /// insert did not answer in time or the connection broke, the rows may exist all the same
    /// (`uncertain`): they were never retried, so they are not stored twice. Rows emitted by
    /// earlier requests may still be in the queue behind this one; each row carries the time it
    /// was emitted, which is what the log is ordered by.
    ///
    /// When no writer is installed (a command that exits, a test) there is no database to
    /// store into and the rows are queued as usual.
    pub async fn store_before_forwarding(self, max: Duration) -> Result<(), NotStored> {
        let database = QUEUE
            .database
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(database) = database else {
            self.release();
            return Ok(());
        };
        let outcome = timeout(max, insert_group(&database, self.rows)).await;
        let uncertain = match outcome {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(error)) => {
                error!(%error, "A command start could not be stored, the command is refused");
                unreachable(&error)
            }
            Err(_) => {
                error!("A command start was not stored in time, the command is refused");
                true
            }
        };
        let refused = QUEUE.start_refused.fetch_add(1, Ordering::Relaxed) + 1;
        warn!(
            refused,
            uncertain, "Command starts refused for the audit log"
        );
        Err(NotStored { uncertain })
    }
}

/// One statement, so that the rows of a request are stored together or not at all.
async fn insert_group(
    database: &DatabaseConnection,
    rows: Vec<LogEntry::ActiveModel>,
) -> Result<(), DbErr> {
    #[cfg(feature = "test-hooks")]
    if test_hooks::STALL.load(Ordering::SeqCst) {
        std::future::pending::<()>().await;
    }
    if rows.is_empty() {
        return Ok(());
    }
    LogEntry::Entity::insert_many(rows)
        .exec_without_returning(database)
        .await
        .map(drop)
}

/// Whether `error` says the database cannot be reached, as opposed to refusing this entry.
/// The driver reports a dead connection as an execution error that wraps the I/O error, so the
/// text decides for those.
fn unreachable(error: &DbErr) -> bool {
    if matches!(error, DbErr::ConnectionAcquire(_) | DbErr::Conn(_)) {
        return true;
    }
    let text = error.to_string().to_ascii_lowercase();
    [
        "io error",
        "connection",
        "pool timed out",
        "pool closed",
        "broken pipe",
        "timed out",
        "refused",
        "reset by peer",
        "unexpected eof",
        "worker crashed",
    ]
    .iter()
    .any(|marker| text.contains(marker))
}

/// Whether `error` says a row with this entry's id exists already. The id is fixed when the
/// entry is made, so after an attempt that may have committed (it timed out, or the connection
/// broke while the answer was on its way) this means the earlier attempt stored it.
fn already_stored(error: &DbErr) -> bool {
    if matches!(
        error.sql_err(),
        Some(sea_orm::SqlErr::UniqueConstraintViolation(_))
    ) {
        return true;
    }
    let text = error.to_string().to_ascii_lowercase();
    text.contains("unique constraint failed")
        || text.contains("duplicate key")
        || text.contains("duplicate entry")
}

/// Stores one entry with `insert`, retrying. An entry the database rejects is given up
/// after `attempts` tries. While the database cannot be reached the entry stays at the head
/// of the queue (the pause between tries grows to the cap) and the rows behind it are kept,
/// until `outage_give_up` has passed. A given-up entry is counted. A retry that finds the entry
/// stored already, after an attempt that may have committed without the answer reaching us, is a
/// success and not a loss.
async fn store_entry<Insert, Inserting>(
    insert: Insert,
    entry: LogEntry::ActiveModel,
    policy: Policy,
) where
    Insert: Fn(LogEntry::ActiveModel) -> Inserting,
    Inserting: Future<Output = Result<(), DbErr>>,
{
    let started = Instant::now();
    let mut pause = policy.first_pause;
    let mut rejected = 0;
    // an earlier attempt ended without an answer: it may have been stored all the same
    let mut may_be_stored = false;
    loop {
        let (error, gone) = match timeout(policy.insert_timeout, insert(entry.clone())).await {
            Ok(Ok(())) => return,
            Ok(Err(error)) => {
                if may_be_stored && already_stored(&error) {
                    return;
                }
                let gone = unreachable(&error);
                (format!("{error}"), gone)
            }
            Err(_) => ("the insert did not end in time".to_owned(), true),
        };
        may_be_stored |= gone;
        let give_up = if gone {
            started.elapsed() >= policy.outage_give_up
        } else {
            rejected += 1;
            rejected >= policy.attempts
        };
        if give_up {
            QUEUE.lost.fetch_add(1, Ordering::Relaxed);
            error!(error, gone, "Failed to store log entry, giving it up");
            return;
        }
        warn!(error, gone, "Failed to store log entry, retrying");
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(policy.cap);
    }
}

async fn run_writer(database: DatabaseConnection, policy: Policy) {
    loop {
        // register before looking, so a push in between is not missed
        let wake = QUEUE.wake.notified();
        tokio::pin!(wake);
        wake.as_mut().enable();
        match QUEUE.take() {
            Some(entry) => {
                store_entry(
                    |entry| {
                        let database = &database;
                        async move { entry.insert(database).await.map(drop) }
                    },
                    entry,
                    policy,
                )
                .await;
                QUEUE.done();
            }
            None => wake.await,
        }
    }
}

pub fn install_database_logger(database: DatabaseConnection) {
    *QUEUE.database.lock().unwrap_or_else(|e| e.into_inner()) = Some(database.clone());
    QUEUE.writer_installed.store(true, Ordering::SeqCst);
    tokio::spawn(run_writer(database, POLICY));
}

/// Waits until the writer has stored everything queued so far, for a graceful
/// stop. Returns whether the queue was emptied inside `limit`.
pub async fn drain_database_logger(limit: Duration) -> bool {
    let wait = async {
        loop {
            let idle = QUEUE.idle.notified();
            tokio::pin!(idle);
            idle.as_mut().enable();
            if QUEUE.is_idle() {
                return;
            }
            idle.await;
        }
    };
    tokio::time::timeout(limit, wait).await.is_ok()
}

/// Stores the entries logged so far, for a command that exits without running
/// [`install_database_logger`].
pub async fn flush_database_logger(database: &DatabaseConnection) -> Result<(), DbErr> {
    // The logger task stores the entries itself
    if QUEUE.writer_installed.load(Ordering::SeqCst) {
        return Ok(());
    }
    while let Some(entry) = QUEUE.take() {
        let stored = entry.insert(database).await;
        QUEUE.done();
        stored?;
    }
    Ok(())
}

/// Test hook for other crates (feature `test-hooks`, off in releases): holds the queue full so
/// that a test can see a request refused at the audit gate. Nothing here is used outside tests.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub mod test_hooks {
    use super::*;

    /// The queue is process-wide, so users of the hook take turns
    static TURN: StdMutex<()> = StdMutex::new(());

    /// Direct inserts never answer while set
    pub(super) static STALL: AtomicBool = AtomicBool::new(false);

    /// Rows stored before a command is forwarded go into this database, until dropped.
    pub struct DirectDatabase {
        _turn: std::sync::MutexGuard<'static, ()>,
    }

    pub fn use_database_for_command_starts(database: DatabaseConnection) -> DirectDatabase {
        let turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        *QUEUE.database.lock().unwrap_or_else(|e| e.into_inner()) = Some(database);
        STALL.store(false, Ordering::SeqCst);
        DirectDatabase { _turn: turn }
    }

    /// Emits `event` so that it turns into an audit row on this thread (through the layer the
    /// server installs). The layer is installed only for the call: a span that a database driver
    /// opens later, on another thread, must not belong to this scoped subscriber.
    pub fn emit_as_audit_row(event: &crate::logging::WinRmAuditEvent) {
        use tracing_subscriber::layer::SubscriberExt;
        let subscriber =
            tracing_subscriber::registry().with(crate::logging::make_database_logger_layer());
        tracing::subscriber::with_default(subscriber, || event.emit());
    }

    impl DirectDatabase {
        /// The insert of a command start never answers (a stalled database)
        pub fn stall_inserts(&self, stall: bool) {
            let _ = self;
            STALL.store(stall, Ordering::SeqCst);
        }
    }

    impl Drop for DirectDatabase {
        fn drop(&mut self) {
            *QUEUE.database.lock().unwrap_or_else(|e| e.into_inner()) = None;
            STALL.store(false, Ordering::SeqCst);
        }
    }

    /// The queue is full and has a writer marker (so the bound applies), until this is dropped.
    pub struct FullQueue {
        _turn: std::sync::MutexGuard<'static, ()>,
    }

    pub fn fill_audit_queue() -> FullQueue {
        let turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        QUEUE.writer_installed.store(true, Ordering::SeqCst);
        let mut state = QUEUE.lock();
        state.entries.clear();
        while state.entries.len() < QUEUE_BOUND {
            state.entries.push_back(filler());
        }
        FullQueue { _turn: turn }
    }

    /// Takes one entry out, as the writer does when it stores one: room for one request.
    pub fn free_one_audit_slot(_full: &FullQueue) {
        QUEUE.take();
        QUEUE.done();
    }

    impl Drop for FullQueue {
        fn drop(&mut self) {
            QUEUE.lock().entries.clear();
            QUEUE.writer_installed.store(false, Ordering::SeqCst);
            QUEUE.room.notify_waiters();
        }
    }

    fn filler() -> LogEntry::ActiveModel {
        use sea_orm::ActiveValue::Set;
        LogEntry::ActiveModel {
            id: Set(uuid::Uuid::new_v4()),
            text: Set("filler".to_owned()),
            target: Set("audit".to_owned()),
            values: Set(sea_orm::JsonValue::default()),
            session_id: Set(None),
            username: Set(None),
            related_users: Set(None),
            related_access_roles: Set(None),
            related_admin_roles: Set(None),
            timestamp: Set(time::OffsetDateTime::now_utc()),
        }
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::sync::atomic::AtomicU32;

    use sea_orm::{EntityTrait, PaginatorTrait};
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::*;
    use crate::resources::tests::db;

    /// The queue is process-wide, so the tests that use it take turns
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Short pauses, for the tests whose insert is a closure (no real database): the clock bounds
    /// are what ends the entry there, and every count they assert is exact however slow the host
    const FAST: Policy = Policy {
        attempts: 2,
        first_pause: Duration::from_millis(1),
        cap: Duration::from_millis(2),
        insert_timeout: Duration::from_millis(50),
        outage_give_up: Duration::from_millis(60),
    };

    /// For the tests that use a real database on real time: the bounds are far above any
    /// scheduling delay of a loaded machine, so a slow insert is never taken for an outage and
    /// no entry is given up by the clock. What ends an entry is the number of rejected tries.
    const REAL_DB: Policy = Policy {
        attempts: 2,
        first_pause: Duration::from_millis(1),
        cap: Duration::from_millis(2),
        insert_timeout: Duration::from_secs(120),
        outage_give_up: Duration::from_secs(3600),
    };

    fn event(message: &str) -> LogEntry::ActiveModel {
        use sea_orm::ActiveValue::Set;
        LogEntry::ActiveModel {
            id: Set(Uuid::new_v4()),
            text: Set(message.to_owned()),
            target: Set("audit".to_owned()),
            values: Set(Default::default()),
            session_id: Set(None),
            username: Set(None),
            related_users: Set(None),
            related_access_roles: Set(None),
            related_admin_roles: Set(None),
            timestamp: Set(OffsetDateTime::now_utc()),
        }
    }

    fn refused() -> DbErr {
        DbErr::Exec(sea_orm::RuntimeErr::Internal("syntax error".into()))
    }

    fn gone() -> DbErr {
        DbErr::Exec(sea_orm::RuntimeErr::Internal(
            "error communicating with database: Connection refused (os error 111)".into(),
        ))
    }

    /// Takes the whole queue away and installs the "writer" marker, so that the bounds apply.
    fn empty_queue_with_writer() -> usize {
        QUEUE.writer_installed.store(true, Ordering::SeqCst);
        let mut state = QUEUE.lock();
        let had = state.entries.len();
        state.entries.clear();
        state.in_flight = false;
        had
    }

    fn fill(count: usize) {
        let mut state = QUEUE.lock();
        while state.entries.len() < count {
            state.entries.push_back(event("filler"));
        }
    }

    #[tokio::test]
    async fn flush_stores_every_queued_entry() {
        let _turn = SERIAL.lock().await;
        QUEUE.writer_installed.store(false, Ordering::SeqCst);
        let db = db().await;
        for _ in 0..2000 {
            QUEUE.push(event("event"));
        }
        flush_database_logger(&db).await.unwrap();
        assert_eq!(LogEntry::Entity::find().count(&db).await.unwrap(), 2000);
    }

    #[tokio::test]
    async fn drain_waits_for_the_writer_to_store_what_was_queued() {
        let _turn = SERIAL.lock().await;
        let db = db().await;
        let writer = tokio::spawn(run_writer(db.clone(), REAL_DB));
        for _ in 0..50 {
            QUEUE.push(event("event"));
        }
        assert!(drain_database_logger(Duration::from_secs(20)).await);
        assert_eq!(LogEntry::Entity::find().count(&db).await.unwrap(), 50);
        writer.abort();
    }

    #[tokio::test]
    async fn a_failed_insert_is_retried_and_a_given_up_row_is_counted() {
        use sea_orm::ConnectionTrait;

        let _turn = SERIAL.lock().await;
        let db = db().await;
        let lost_before = audit_rows_lost();
        db.execute_unprepared("ALTER TABLE log RENAME TO log_away")
            .await
            .unwrap();
        let writer = tokio::spawn(run_writer(
            db.clone(),
            // never gives the entry up by itself: the table comes back after this test saw
            // the entry held, however long that takes
            Policy {
                attempts: u32::MAX,
                first_pause: Duration::from_millis(5),
                cap: Duration::from_millis(5),
                ..REAL_DB
            },
        ));
        QUEUE.push(event("kept"));
        // the writer holds the entry, and cannot store it, until the table is back
        while !QUEUE.lock().in_flight {
            tokio::task::yield_now().await;
        }
        db.execute_unprepared("ALTER TABLE log_away RENAME TO log")
            .await
            .unwrap();
        assert!(drain_database_logger(Duration::from_secs(20)).await);
        assert_eq!(LogEntry::Entity::find().count(&db).await.unwrap(), 1);
        assert_eq!(audit_rows_lost(), lost_before);

        db.execute_unprepared("ALTER TABLE log RENAME TO log_away")
            .await
            .unwrap();
        writer.abort();
        store_entry(
            |entry| {
                let db = &db;
                async move { entry.insert(db).await.map(drop) }
            },
            event("lost"),
            REAL_DB,
        )
        .await;
        assert_eq!(audit_rows_lost(), lost_before + 1);
    }

    /// The producer of an event is never held: at the hard bound the entry is dropped and
    /// counted, below it the entry is queued, and the call returns at once either way.
    #[tokio::test]
    async fn a_full_queue_never_holds_the_producer() {
        let _turn = SERIAL.lock().await;
        empty_queue_with_writer();
        fill(HARD_BOUND);
        let lost_before = audit_rows_lost();
        QUEUE.push(event("over the bound"));
        assert_eq!(audit_rows_lost(), lost_before + 1);
        assert_eq!(QUEUE.lock().entries.len(), HARD_BOUND);
        empty_queue_with_writer();
        QUEUE.writer_installed.store(false, Ordering::SeqCst);
    }

    /// A request that needs an audit row is refused when the queue stays full past the wait,
    /// and let in as soon as the writer makes room.
    #[tokio::test]
    async fn a_request_waits_for_room_and_is_refused_when_there_is_none() {
        let _turn = SERIAL.lock().await;
        empty_queue_with_writer();
        assert!(wait_for_audit_room(Duration::ZERO).await);
        fill(QUEUE_BOUND);
        let refused_before = audit_requests_refused();
        assert!(!wait_for_audit_room(Duration::from_millis(20)).await);
        assert_eq!(audit_requests_refused(), refused_before + 1);

        // a waiter is let in when the writer takes an entry
        let waiting = tokio::spawn(wait_for_audit_room(Duration::from_secs(60)));
        tokio::task::yield_now().await;
        assert!(QUEUE.take().is_some());
        assert!(waiting.await.unwrap());
        assert_eq!(audit_requests_refused(), refused_before + 1);
        empty_queue_with_writer();
        QUEUE.writer_installed.store(false, Ordering::SeqCst);
    }

    /// The queue is bounded on a single worker thread as well: nothing here blocks it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn waiting_for_room_does_not_hold_the_worker() {
        let _turn = SERIAL.lock().await;
        empty_queue_with_writer();
        fill(QUEUE_BOUND);
        let waiters: Vec<_> = (0..64)
            .map(|_| tokio::spawn(wait_for_audit_room(Duration::from_millis(100))))
            .collect();
        // a task that needs the one worker still runs while they wait
        tokio::task::yield_now().await;
        for waiter in waiters {
            assert!(!waiter.await.unwrap());
        }
        empty_queue_with_writer();
        QUEUE.writer_installed.store(false, Ordering::SeqCst);
    }

    /// A database that does not answer holds the head entry without losing it, and the
    /// rows behind it stay queued; when it answers again the head is stored.
    #[tokio::test]
    async fn an_unreachable_database_keeps_the_head_until_it_returns() {
        let _turn = SERIAL.lock().await;
        let tries = AtomicU32::new(0);
        let lost_before = audit_rows_lost();
        let policy = Policy {
            outage_give_up: Duration::from_secs(60),
            ..FAST
        };
        store_entry(
            |_| {
                let n = tries.fetch_add(1, Ordering::SeqCst);
                async move {
                    match n {
                        // answers nothing: ended by the insert timeout
                        1 => std::future::pending().await,
                        0 | 2..=5 => Err(gone()),
                        _ => Ok(()),
                    }
                }
            },
            event("kept"),
            policy,
        )
        .await;
        // far more tries than the attempts for a rejected entry (2)
        assert_eq!(tries.load(Ordering::SeqCst), 7);
        assert_eq!(audit_rows_lost(), lost_before);
    }

    /// After the outage bound the head is given up and counted, and a rejected entry is
    /// given up after its attempts.
    #[tokio::test]
    async fn a_head_that_cannot_be_stored_is_given_up_and_counted() {
        let _turn = SERIAL.lock().await;
        let lost_before = audit_rows_lost();
        store_entry(|_| async { Err(gone()) }, event("gone"), FAST).await;
        assert_eq!(audit_rows_lost(), lost_before + 1);
        let tries = AtomicU32::new(0);
        store_entry(
            |_| {
                tries.fetch_add(1, Ordering::SeqCst);
                async { Err(refused()) }
            },
            event("rejected"),
            FAST,
        )
        .await;
        assert_eq!(tries.load(Ordering::SeqCst), FAST.attempts);
        assert_eq!(audit_rows_lost(), lost_before + 2);
    }

    /// An insert that committed but did not answer in time is retried, finds its own row, and is
    /// not counted as lost (and is stored once).
    #[tokio::test]
    async fn a_timed_out_insert_that_committed_is_not_a_lost_row() {
        let _turn = SERIAL.lock().await;
        let db = db().await;
        let lost_before = audit_rows_lost();
        let tries = AtomicU32::new(0);
        let policy = Policy {
            insert_timeout: Duration::from_millis(200),
            ..REAL_DB
        };
        store_entry(
            |entry| {
                let db = &db;
                let first = tries.fetch_add(1, Ordering::SeqCst) == 0;
                async move {
                    entry.insert(db).await.map(drop)?;
                    if first {
                        // committed, but the answer never comes
                        std::future::pending().await
                    }
                    Ok(())
                }
            },
            event("committed"),
            policy,
        )
        .await;
        assert_eq!(tries.load(Ordering::SeqCst), 2);
        assert_eq!(audit_rows_lost(), lost_before);
        assert_eq!(LogEntry::Entity::find().count(&db).await.unwrap(), 1);

        // a duplicate after an attempt that was refused, not lost in transit, is still a failure
        let entry = event("twice");
        entry.clone().insert(&db).await.unwrap();
        store_entry(
            |entry| {
                let db = &db;
                async move { entry.insert(db).await.map(drop) }
            },
            entry,
            REAL_DB,
        )
        .await;
        assert_eq!(audit_rows_lost(), lost_before + 1);
    }

    /// Emits the event so that it turns into an audit row (the layer is installed only for the
    /// call, see `test_hooks::emit_as_audit_row`)
    fn emit_row(event: crate::logging::WinRmAuditEvent) {
        use tracing_subscriber::layer::SubscriberExt;
        let subscriber =
            tracing_subscriber::registry().with(crate::logging::make_database_logger_layer());
        tracing::subscriber::with_default(subscriber, || event.emit());
    }

    fn subject() -> crate::logging::WinRmAuditSubject {
        crate::logging::WinRmAuditSubject {
            session_id: Uuid::new_v4(),
            user_id: warpgate_common::UserId(Uuid::new_v4()),
            username: "alice".into(),
            target_id: warpgate_common::TargetId(Uuid::new_v4()),
            target_name: "srv1".into(),
        }
    }

    fn command_started(message_id: &str) -> crate::logging::WinRmAuditEvent {
        crate::logging::WinRmAuditEvent::CommandStarted {
            subject: subject(),
            shell_id: Some("S".into()),
            command_id: None,
            kind: "cmd",
            command: "whoami".into(),
            command_truncated: false,
            command_length: None,
            command_sha256: None,
            body_length: 1,
            body_sha256: "00".into(),
            message_id: Some(message_id.into()),
            continuation: false,
            payload_length: None,
            payload_sha256: None,
            script: None,
        }
    }

    fn other_event() -> crate::logging::WinRmAuditEvent {
        crate::logging::WinRmAuditEvent::AuditFailed {
            subject: subject(),
            reason: "test",
        }
    }

    /// Takes the database to store directly into, as the writer's installation does
    fn set_database(db: Option<DatabaseConnection>) {
        *QUEUE.database.lock().unwrap() = db;
    }

    #[tokio::test]
    async fn captured_rows_are_held_back_and_released_in_order() {
        let _turn = SERIAL.lock().await;
        empty_queue_with_writer();
        let (_, rows) = capture_audit_rows(|| {
            emit_row(other_event());
            emit_row(command_started("m1"));
        });
        assert!(rows.holds_command_start());
        assert_eq!(rows.rows.len(), 2);
        assert_eq!(
            QUEUE.lock().entries.len(),
            0,
            "nothing is queued while held"
        );
        // outside a capture the same events are queued
        emit_row(other_event());
        assert_eq!(QUEUE.lock().entries.len(), 1);
        rows.release();
        let state = QUEUE.lock();
        assert_eq!(state.entries.len(), 3);
        let types: Vec<_> = state
            .entries
            .iter()
            .map(|e| match &e.values {
                ActiveValue::Set(v) => v["_type"].as_str().unwrap_or_default().to_owned(),
                _ => String::new(),
            })
            .collect();
        assert!(types[1].contains("AuditFailed") && types[2] == "WinRmCommandStarted1");
        drop(state);
        empty_queue_with_writer();
        QUEUE.writer_installed.store(false, Ordering::SeqCst);
    }

    #[tokio::test]
    async fn a_row_that_is_not_a_command_start_is_not_taken_for_one() {
        let _turn = SERIAL.lock().await;
        let (_, rows) = capture_audit_rows(|| emit_row(other_event()));
        assert!(!rows.holds_command_start());
        assert!(!rows.is_empty());
        let (_, nothing) = capture_audit_rows(|| ());
        assert!(nothing.is_empty() && !nothing.holds_command_start());
    }

    #[tokio::test]
    async fn a_command_start_is_committed_before_the_call_returns_and_skips_the_queue() {
        let _turn = SERIAL.lock().await;
        let db = db().await;
        set_database(Some(db.clone()));
        empty_queue_with_writer();
        let (_, rows) = capture_audit_rows(|| {
            emit_row(other_event());
            emit_row(command_started("m-stored"));
        });
        rows.store_before_forwarding(Duration::from_secs(5))
            .await
            .expect("stored");
        // committed by the time the call returns
        assert_eq!(LogEntry::Entity::find().count(&db).await.unwrap(), 2);
        assert_eq!(QUEUE.lock().entries.len(), 0, "the queue was not used");
        set_database(None);
        QUEUE.writer_installed.store(false, Ordering::SeqCst);
    }

    #[tokio::test]
    async fn a_database_that_refuses_the_row_refuses_the_command() {
        let _turn = SERIAL.lock().await;
        let db = db().await;
        db.clone().close().await.unwrap();
        set_database(Some(db));
        empty_queue_with_writer();
        let refused_before = audit_start_rows_refused();
        let (_, rows) = capture_audit_rows(|| emit_row(command_started("m-refused")));
        let failed = rows
            .store_before_forwarding(Duration::from_secs(5))
            .await
            .expect_err("a closed database stores nothing");
        assert_eq!(audit_start_rows_refused(), refused_before + 1);
        // nothing was handed to the queue behind the refusal's back
        assert_eq!(QUEUE.lock().entries.len(), 0);
        let _ = failed;
        set_database(None);
        QUEUE.writer_installed.store(false, Ordering::SeqCst);
    }

    #[tokio::test]
    async fn a_database_that_does_not_answer_refuses_the_command_after_the_wait() {
        let _turn = SERIAL.lock().await;
        let db = db().await;
        set_database(Some(db));
        #[cfg(feature = "test-hooks")]
        {
            test_hooks::STALL.store(true, Ordering::SeqCst);
            let (_, rows) = capture_audit_rows(|| emit_row(command_started("m-stalled")));
            let started = Instant::now();
            let failed = rows
                .store_before_forwarding(Duration::from_millis(300))
                .await
                .expect_err("a stalled insert is not waited for ever");
            assert!(
                failed.uncertain,
                "an insert without an answer may have committed"
            );
            assert!(started.elapsed() >= Duration::from_millis(300));
            test_hooks::STALL.store(false, Ordering::SeqCst);
        }
        set_database(None);
    }

    #[tokio::test]
    async fn without_a_writer_the_rows_are_queued_as_before() {
        let _turn = SERIAL.lock().await;
        set_database(None);
        empty_queue_with_writer();
        QUEUE.writer_installed.store(false, Ordering::SeqCst);
        let (_, rows) = capture_audit_rows(|| emit_row(command_started("m-no-writer")));
        rows.store_before_forwarding(Duration::from_secs(1))
            .await
            .expect("nothing to refuse for");
        assert_eq!(QUEUE.lock().entries.len(), 1);
        QUEUE.lock().entries.clear();
    }

    /// Measures what one command start costs on the request path: a direct insert of one row
    /// against sqlite, in memory and in a file (run with `--ignored --nocapture`).
    #[tokio::test]
    #[ignore = "a measurement"]
    async fn measure_the_direct_insert() {
        let _turn = SERIAL.lock().await;
        let memory = db().await;
        let dir = tempfile::tempdir().unwrap();
        let file = sea_orm::Database::connect(format!(
            "sqlite://{}?mode=rwc",
            dir.path().join("log.db").display()
        ))
        .await
        .unwrap();
        warpgate_db_migrations::migrate_database(&file)
            .await
            .unwrap();
        for (name, db) in [("memory", memory), ("file", file)] {
            set_database(Some(db));
            let mut micros = Vec::new();
            for i in 0..300 {
                let (_, rows) = capture_audit_rows(|| emit_row(command_started(&format!("m{i}"))));
                let at = std::time::Instant::now();
                rows.store_before_forwarding(Duration::from_secs(5))
                    .await
                    .unwrap();
                micros.push(at.elapsed().as_micros());
            }
            micros.sort_unstable();
            eprintln!(
                "sqlite {name}: median {} us, p95 {} us, max {} us",
                micros[150], micros[285], micros[299]
            );
        }
        set_database(None);
    }

    #[test]
    fn a_dead_connection_is_told_from_a_rejected_entry() {
        assert!(unreachable(&gone()));
        assert!(unreachable(&DbErr::ConnectionAcquire(
            sea_orm::error::ConnAcquireErr::Timeout
        )));
        assert!(!unreachable(&refused()));
    }
}
