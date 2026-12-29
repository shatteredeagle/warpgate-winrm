//! The shell table of a cluster: which user owns which shell on which target,
//! kept in the database every node shares.
//!
//! [`DbState`] is the [`StatePort`] over it. What it promises to the relay:
//!
//! - [`StatePort::prepare`] reads ownership from the database (a positive answer
//!   is cached for [`Timings::cache_ttl`]; ownership never changes hands and ids
//!   are not reused, so a stale positive is harmless). A database error is a
//!   [`StateFailed`], never "not the owner".
//! - A `Register` is a statement of its own, written by the caller of
//!   [`StatePort::persist`] before the answer is released. It is retried, and the
//!   whole call fails inside the bound the relay gives it. The removal of a
//!   shell that was not committed ([`StatePort::remove`]) is a statement of its
//!   own as well: nothing queued can be ahead of either.
//! - Every other effect goes through one bounded FIFO with one writer, so request
//!   effects are applied in the order they were produced. The refresh of the
//!   expiry may be lost: a full queue drops it and counts it. An `Attach`, a
//!   `Detach` and a `Delete` state what the client meant (a shell left disconnected
//!   must not be cleaned up with its session): on a full queue they wait for room in
//!   a task of their own, up to [`MAX_WAITING_INTENTS`] of them, and only beyond
//!   that are they dropped, counted and logged. `Attach`, `Detach` and the
//!   refresh of the expiry are conditional updates that never insert, so a pair
//!   of them for different requests commutes.
//! - `CommandStarted` and `CommandEnded` are not stored: the table has no
//!   storage for commands. The node remembers the commands it saw running, so
//!   that its own cleanup can end them with a `Signal`; another node's cleanup
//!   closes the shell and relies on the `Delete`.
//!
//! Two nodes that use one shell do not share their view of an exchange. The
//! replay guard and the ring of seen objects belong to the node's observer, so a
//! replayed answer that reaches the other node is audited and recorded as a
//! first answer: twice across the two nodes, never zero times. The audit does not
//! claim to prevent that. A continuation `Send` for an object that did not start
//! on the node is refused by the request side, not here.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, DbErr, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, QuerySelect, Set,
};
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tracing::{debug, error, warn};
use uuid::Uuid;
use warpgate_common::{TargetId, TargetOptions, UserSessionId};
use warpgate_db_entities::{Target, WinRmShell};
use warpgate_winrm_soap::ShellKind;

use crate::shells::{
    EndingSet, MAX_COMMANDS_PER_SHELL, MAX_SHELLS_PER_USER_TARGET, SHELL_TTL, normalise,
};
use crate::state::{
    EndingToken, Ownership, ShellAccess, ShellEffect, ShellOwner, StateFailed, StatePort,
};

/// Time and size limits of [`DbState`]. The defaults are the production values.
#[derive(Clone, Copy, Debug)]
pub struct Timings {
    /// One attempt at a statement
    pub statement: Duration,
    /// Attempts at a statement, with `backoff` doubling between them. Three
    /// attempts of 4 s and the pauses stay inside the 15 s the relay gives the
    /// state of an answer.
    pub attempts: u32,
    pub backoff: Duration,
    /// Entries of the queue for effects that may be lost
    pub queue: usize,
    /// How long an ownership found in the database is trusted
    pub cache_ttl: Duration,
    /// A shell whose expiry is closer than `SHELL_TTL` minus this is renewed
    /// when it is used
    pub refresh_after: Duration,
    /// An `Attach` that repeats the previous one of its session is not written
    /// again within this time
    pub attach_throttle: Duration,
    /// How long `persist` waits for the writer to acknowledge a `Delete`
    pub ack_wait: Duration,
    /// The pause after a failed close of a shell, per failure so far, before a sweeper tries
    /// again
    pub retry_pause: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            statement: Duration::from_secs(4),
            attempts: 3,
            backoff: Duration::from_millis(250),
            queue: 4096,
            cache_ttl: Duration::from_secs(30),
            refresh_after: Duration::from_hours(1),
            attach_throttle: Duration::from_secs(2),
            ack_wait: Duration::from_secs(15),
            retry_pause: Duration::from_secs(20),
        }
    }
}

/// Entries kept in each of the node's small tables (ownership cache, `Attach`
/// throttle) before the stale ones are dropped.
const TABLE_LIMIT: usize = 4096;

/// A shell id as Windows writes it: 36 characters, hyphenated GUID.
fn guid_shaped(shell_id: &str) -> bool {
    shell_id.len() == 36 && Uuid::try_parse(shell_id).is_ok()
}

/// Whether `target` is a WinRM target whose account the user supplies when the connection
/// starts. `false` when the target cannot be read: the shells of such a target are then
/// judged by the target as it is configured when they are swept.
pub(crate) async fn target_asks_at_connect(db: &DatabaseConnection, target: TargetId) -> bool {
    match Target::Entity::find_by_id(target).one(db).await {
        Ok(Some(row)) => serde_json::from_value::<TargetOptions>(row.options).is_ok_and(
            |options| matches!(options, TargetOptions::WinRm(options) if options.auth.ask_at_connect().is_some()),
        ),
        Ok(None) => false,
        Err(_) => {
            warn!("The target of a new WinRM shell could not be read");
            false
        }
    }
}

impl DbState {
    /// Whether `target` is an ask-at-connect target (see [`target_asks_at_connect`]).
    pub async fn target_asks_at_connect(&self, target: TargetId) -> bool {
        target_asks_at_connect(&self.shared.db, target).await
    }
}

/// A write that may be lost
enum Write {
    Attach {
        who: ShellOwner,
        shell_id: String,
        session: Uuid,
        client_session_id: Option<String>,
    },
    Detach {
        who: ShellOwner,
        shell_id: String,
    },
    Delete {
        who: ShellOwner,
        shell_id: String,
        /// When the request was made: a row registered after that is a later
        /// shell of the same id and stays
        queued: OffsetDateTime,
        done: Option<oneshot::Sender<()>>,
    },
    Renew {
        who: ShellOwner,
        shell_id: String,
    },
}

struct Cached {
    kind: Option<ShellKind>,
    expires_at: OffsetDateTime,
    loaded: Instant,
}

type Key = (ShellOwner, String);

struct Shared {
    db: DatabaseConnection,
    timings: Timings,
    ending: Arc<EndingSet>,
    owned: Mutex<HashMap<Key, Cached>>,
    attached: Mutex<HashMap<(Key, Uuid), (Instant, Option<String>)>>,
    /// Commands this node saw start and not end, per shell: the table has no
    /// storage for them, so a cleanup on another node cannot `Signal` them
    commands: Mutex<HashMap<Key, BTreeSet<String>>>,
    /// Cleanups of a shell that did not reach it or did not succeed, as this node saw them
    failures: Mutex<HashMap<Key, rows::Failures>>,
    queue: mpsc::Sender<Write>,
    queued: AtomicUsize,
    dropped: AtomicU64,
    /// Attach, Detach and Delete effects waiting for room in the queue
    waiting: AtomicUsize,
}

/// The most effects that state what a client meant that wait for room in a full queue.
const MAX_WAITING_INTENTS: usize = 1024;

/// The cluster's [`StatePort`]: shells are rows of `winrm_shells`.
///
/// Created inside a Tokio runtime, which it starts its writer on; the writer
/// ends with the last clone.
#[derive(Clone)]
pub struct DbState {
    shared: Arc<Shared>,
}

impl DbState {
    pub fn new(db: DatabaseConnection) -> Self {
        Self::with_timings(db, Timings::default())
    }

    pub fn with_timings(db: DatabaseConnection, timings: Timings) -> Self {
        let (queue, writes) = mpsc::channel(timings.queue.max(1));
        let shared = Arc::new(Shared {
            db,
            timings,
            ending: Arc::default(),
            owned: Mutex::default(),
            attached: Mutex::default(),
            commands: Mutex::default(),
            failures: Mutex::default(),
            queue,
            queued: AtomicUsize::new(0),
            dropped: AtomicU64::new(0),
            waiting: AtomicUsize::new(0),
        });
        tokio::spawn(write_queue(Arc::downgrade(&shared), writes));
        Self { shared }
    }

    /// Effects waiting for the writer
    pub fn queued(&self) -> usize {
        self.shared.queued.load(Ordering::SeqCst)
    }

    /// Effects dropped because the queue was full, since the start
    pub fn dropped(&self) -> u64 {
        self.shared.dropped.load(Ordering::SeqCst)
    }
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    /// Runs `statement` until it succeeds, for at most `attempts` tries of
    /// `statement` seconds each.
    async fn retried<T, F, Fut>(&self, mut statement: F) -> Result<T, StateFailed>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, DbErr>>,
    {
        let mut pause = self.timings.backoff;
        for attempt in 1..=self.timings.attempts.max(1) {
            match tokio::time::timeout(self.timings.statement, statement()).await {
                Ok(Ok(value)) => return Ok(value),
                Ok(Err(error)) if attempt >= self.timings.attempts => {
                    warn!(%error, attempt, "A WinRM shell statement failed");
                }
                Ok(Err(error)) => debug!(%error, attempt, "A WinRM shell statement failed"),
                Err(_) if attempt >= self.timings.attempts => {
                    warn!(attempt, "A WinRM shell statement timed out");
                }
                Err(_) => debug!(attempt, "A WinRM shell statement timed out"),
            }
            if attempt < self.timings.attempts {
                tokio::time::sleep(pause).await;
                pause *= 2;
            }
        }
        Err(StateFailed)
    }

    /// Runs the compare and swap `claim` (true when it changed a row), trying
    /// again after an error or a timeout. An attempt that failed may have been
    /// applied all the same, and the next one then changes nothing: `ours` says
    /// whether the row holds this caller's claim, so that a claim that took is
    /// not read as lost to somebody else.
    async fn retried_claim<F, Fut, G, Gut>(
        &self,
        mut claim: F,
        mut ours: G,
    ) -> Result<bool, StateFailed>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<u64, DbErr>>,
        G: FnMut() -> Gut,
        Gut: Future<Output = Result<bool, DbErr>>,
    {
        let mut pause = self.timings.backoff;
        let mut unsure = false;
        for attempt in 1..=self.timings.attempts.max(1) {
            match tokio::time::timeout(self.timings.statement, claim()).await {
                Ok(Ok(0)) if !unsure => return Ok(false),
                Ok(Ok(0)) => {
                    if let Ok(Ok(held)) = tokio::time::timeout(self.timings.statement, ours()).await
                    {
                        return Ok(held);
                    }
                }
                Ok(Ok(_)) => return Ok(true),
                Ok(Err(error)) => {
                    unsure = true;
                    debug!(%error, attempt, "A WinRM shell claim failed");
                }
                Err(_) => {
                    unsure = true;
                    debug!(attempt, "A WinRM shell claim timed out");
                }
            }
            if attempt < self.timings.attempts {
                tokio::time::sleep(pause).await;
                pause *= 2;
            }
        }
        warn!("A WinRM shell claim could not be made");
        Err(StateFailed)
    }

    fn expiry(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc() + SHELL_TTL
    }

    fn key(who: ShellOwner, shell_id: &str) -> Key {
        (who, normalise(shell_id))
    }

    fn remember(&self, key: Key, kind: Option<ShellKind>, expires_at: OffsetDateTime) {
        let mut owned = locked(&self.owned);
        if owned.len() >= TABLE_LIMIT {
            let ttl = self.timings.cache_ttl;
            owned.retain(|_, entry| entry.loaded.elapsed() < ttl);
            if owned.len() >= TABLE_LIMIT {
                owned.clear();
            }
        }
        owned.insert(
            key,
            Cached {
                kind,
                expires_at,
                loaded: Instant::now(),
            },
        );
    }

    fn forget(&self, key: &Key) {
        locked(&self.owned).remove(key);
        locked(&self.commands).remove(key);
    }

    /// The owner's own row, or whoever else's row of that id.
    async fn lookup(&self, who: ShellOwner, id: &str) -> Result<Found, StateFailed> {
        let now = OffsetDateTime::now_utc();
        self.retried(|| async {
            let mine = WinRmShell::Entity::find_by_id((who.user, who.target, id.to_owned()))
                .one(&self.db)
                .await?;
            if let Some(row) = mine {
                // an expired row is gone for the owner, and one being cleaned up is
                // not known at all
                return Ok(
                    if row.expires_at > now && row.cleanup_claimed_at.is_none() {
                        Found::Owner {
                            kind: row
                                .resource_uri
                                .as_deref()
                                .map(ShellKind::from_resource_uri),
                            expires_at: row.expires_at,
                        }
                    } else {
                        Found::Nobody
                    },
                );
            }
            // a row that is being cleaned up still belongs to someone
            let others = WinRmShell::Entity::find()
                .filter(WinRmShell::Column::ShellId.eq(id))
                .filter(WinRmShell::Column::ExpiresAt.gt(now))
                .limit(1)
                .all(&self.db)
                .await?;
            Ok(match others.into_iter().next() {
                Some(row) => Found::Stranger {
                    kind: row
                        .resource_uri
                        .as_deref()
                        .map(ShellKind::from_resource_uri),
                },
                None => Found::Nobody,
            })
        })
        .await
    }

    /// Inserts the row of a shell the target created. An id that is already
    /// there is left as it is, a `Register` that is tried again after an
    /// unknown outcome being the same row, unless the row has expired (the
    /// shell it stood for is gone, and the new one takes its place) or is being
    /// cleaned up (the shell it stands for is about to be closed, and the
    /// registration is refused).
    async fn register(&self, who: ShellOwner, effect: &Registration) -> Result<(), StateFailed> {
        if !guid_shaped(&effect.shell_id) {
            warn!("A WinRM shell id is not a GUID, the shell is not stored");
            return Err(StateFailed);
        }
        let id = normalise(&effect.shell_id);
        let now = OffsetDateTime::now_utc();
        let expires_at = now + SHELL_TTL;
        // read once per shell, not per attempt: a target that cannot be read is taken as not
        // asking, which leaves the sweeper to look at the target itself
        let needs_credential = target_asks_at_connect(&self.db, who.target).await;
        let being_cleaned_up = self
            .retried(|| async {
                WinRmShell::Entity::find()
                    .filter(Self::row(who, &id))
                    .filter(WinRmShell::Column::CleanupClaimedAt.is_not_null())
                    .filter(WinRmShell::Column::ExpiresAt.gt(now))
                    .count(&self.db)
                    .await
            })
            .await?;
        if being_cleaned_up > 0 {
            warn!("A WinRM shell id is registered while the row of that id is being cleaned up");
            return Err(StateFailed);
        }
        self.retried(|| async {
            // the row of a shell that expired is replaced
            WinRmShell::Entity::delete_many()
                .filter(Self::row(who, &id))
                .filter(WinRmShell::Column::ExpiresAt.lt(now))
                .exec(&self.db)
                .await?;
            let row = WinRmShell::ActiveModel {
                user_id: Set(who.user),
                target_id: Set(who.target),
                shell_id: Set(id.clone()),
                created: Set(now),
                expires_at: Set(expires_at),
                last_session_id: Set(effect.session.map(UserSessionId)),
                detached: Set(false),
                resource_uri: Set(effect.resource_uri.clone()),
                client_session_id: Set(effect.client_session_id.clone()),
                cleanup_node_id: Set(None),
                cleanup_claimed_at: Set(None),
                needs_credential: Set(needs_credential),
            };
            let key = [
                WinRmShell::Column::UserId,
                WinRmShell::Column::TargetId,
                WinRmShell::Column::ShellId,
            ];
            WinRmShell::Entity::insert(row)
                .on_conflict(
                    OnConflict::columns(key)
                        .update_column(WinRmShell::Column::ShellId)
                        .to_owned(),
                )
                .exec_without_returning(&self.db)
                .await?;
            self.make_room(who, &id).await
        })
        .await?;
        self.remember(
            Self::key(who, &id),
            effect
                .resource_uri
                .as_deref()
                .map(ShellKind::from_resource_uri),
            expires_at,
        );
        Ok(())
    }

    /// The oldest shells of the owner go when there are too many, never `keep`.
    async fn make_room(&self, who: ShellOwner, keep: &str) -> Result<(), DbErr> {
        let of_owner = || {
            WinRmShell::Entity::find()
                .filter(WinRmShell::Column::UserId.eq(who.user))
                .filter(WinRmShell::Column::TargetId.eq(who.target))
        };
        let count = of_owner().count(&self.db).await?;
        let limit = MAX_SHELLS_PER_USER_TARGET as u64;
        if count <= limit {
            return Ok(());
        }
        let oldest = of_owner()
            .filter(WinRmShell::Column::ShellId.ne(keep))
            .order_by_asc(WinRmShell::Column::Created)
            .order_by_asc(WinRmShell::Column::ShellId)
            .limit(count - limit)
            .all(&self.db)
            .await?;
        let ids: Vec<_> = oldest.into_iter().map(|row| row.shell_id).collect();
        if !ids.is_empty() {
            let deleted = WinRmShell::Entity::delete_many()
                .filter(WinRmShell::Column::UserId.eq(who.user))
                .filter(WinRmShell::Column::TargetId.eq(who.target))
                .filter(WinRmShell::Column::ShellId.is_in(ids))
                .exec(&self.db)
                .await?
                .rows_affected;
            // those shells stay open on the target and nobody can reach them again
            warn!(
                user = %who.user.0,
                target = %who.target.0,
                deleted,
                "A user has more WinRM shells on a target than are kept, the oldest rows were deleted"
            );
        }
        Ok(())
    }

    fn row(who: ShellOwner, id: &str) -> Condition {
        Condition::all()
            .add(WinRmShell::Column::UserId.eq(who.user))
            .add(WinRmShell::Column::TargetId.eq(who.target))
            .add(WinRmShell::Column::ShellId.eq(id))
    }

    /// Deletes the row, unless it was registered after `queued`.
    async fn delete(
        &self,
        who: ShellOwner,
        id: &str,
        queued: Option<OffsetDateTime>,
    ) -> Result<(), StateFailed> {
        self.forget(&Self::key(who, id));
        let id = normalise(id);
        self.retried(|| async {
            let mut delete = WinRmShell::Entity::delete_many().filter(Self::row(who, &id));
            if let Some(queued) = queued {
                // MySQL keeps whole seconds, rounded
                delete =
                    delete.filter(WinRmShell::Column::Created.lte(queued + Duration::from_secs(1)));
            }
            delete.exec(&self.db).await.map(drop)
        })
        .await
    }

    /// Writes nothing when the row already says what the request says, and
    /// never touches a row that is being cleaned up.
    async fn attach(
        &self,
        who: ShellOwner,
        id: &str,
        session: Uuid,
        client_session_id: Option<&str>,
    ) -> Result<(), StateFailed> {
        let session = UserSessionId(session);
        self.retried(|| async {
            let mut differs = Condition::any()
                .add(WinRmShell::Column::LastSessionId.is_null())
                .add(WinRmShell::Column::LastSessionId.ne(session))
                .add(WinRmShell::Column::Detached.eq(true));
            let mut update = WinRmShell::Entity::update_many()
                .col_expr(WinRmShell::Column::LastSessionId, Expr::value(session))
                .col_expr(WinRmShell::Column::Detached, Expr::value(false));
            if let Some(client) = client_session_id {
                differs = differs
                    .add(WinRmShell::Column::ClientSessionId.is_null())
                    .add(WinRmShell::Column::ClientSessionId.ne(client));
                update = update.col_expr(WinRmShell::Column::ClientSessionId, Expr::value(client));
            }
            update
                .filter(Self::row(who, id))
                .filter(WinRmShell::Column::CleanupClaimedAt.is_null())
                .filter(differs)
                .exec(&self.db)
                .await
                .map(drop)
        })
        .await
    }

    async fn detach(&self, who: ShellOwner, id: &str) -> Result<(), StateFailed> {
        self.retried(|| async {
            WinRmShell::Entity::update_many()
                .col_expr(WinRmShell::Column::Detached, Expr::value(true))
                .filter(Self::row(who, id))
                .filter(WinRmShell::Column::CleanupClaimedAt.is_null())
                .filter(WinRmShell::Column::Detached.eq(false))
                .exec(&self.db)
                .await
                .map(drop)
        })
        .await
    }

    async fn renew(&self, who: ShellOwner, id: &str) -> Result<(), StateFailed> {
        let expires_at = self.expiry();
        self.retried(|| async {
            WinRmShell::Entity::update_many()
                .col_expr(WinRmShell::Column::ExpiresAt, Expr::value(expires_at))
                .filter(Self::row(who, id))
                .filter(WinRmShell::Column::CleanupClaimedAt.is_null())
                .filter(WinRmShell::Column::ExpiresAt.lt(expires_at))
                .exec(&self.db)
                .await
                .map(drop)
        })
        .await
    }

    /// Hands an effect that states what the client meant (Attach, Detach, Delete) to the
    /// writer. A full queue does not lose it: it waits for room in a task of its own, and is
    /// lost (counted, logged) only when [`MAX_WAITING_INTENTS`] others are waiting already.
    fn push_intent(self: &Arc<Self>, write: Write) {
        let write = match self.queue.try_send(write) {
            Ok(()) => {
                self.queued.fetch_add(1, Ordering::SeqCst);
                return;
            }
            Err(mpsc::error::TrySendError::Full(write)) => write,
            Err(mpsc::error::TrySendError::Closed(_)) => return,
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            self.dropped.fetch_add(1, Ordering::SeqCst);
            return;
        };
        if self.waiting.fetch_add(1, Ordering::SeqCst) >= MAX_WAITING_INTENTS {
            self.waiting.fetch_sub(1, Ordering::SeqCst);
            let dropped = self.dropped.fetch_add(1, Ordering::SeqCst) + 1;
            warn!(
                dropped,
                "The WinRM shell state queue is full and too many effects wait: a detach, attach or delete is lost"
            );
            return;
        }
        warn!("The WinRM shell state queue is full: a detach, attach or delete waits for room");
        let shared = self.clone();
        runtime.spawn(async move {
            // counted before the wait, so that a caller that waits for the queue to drain
            // does not see it empty with this effect still to come
            shared.queued.fetch_add(1, Ordering::SeqCst);
            if shared.queue.send(write).await.is_err() {
                shared.queued.fetch_sub(1, Ordering::SeqCst);
            }
            shared.waiting.fetch_sub(1, Ordering::SeqCst);
        });
    }

    /// Hands a lossy effect to the writer. Never waits.
    fn push(&self, write: Write) -> bool {
        match self.queue.try_send(write) {
            Ok(()) => {
                self.queued.fetch_add(1, Ordering::SeqCst);
                true
            }
            Err(_) => {
                let dropped = self.dropped.fetch_add(1, Ordering::SeqCst) + 1;
                // the first, then every thousandth, so that a stuck database does
                // not fill the log
                if dropped == 1 || dropped % 1000 == 0 {
                    warn!(
                        dropped,
                        "The WinRM shell state queue is full, effects are dropped"
                    );
                }
                false
            }
        }
    }
}

enum Found {
    Owner {
        kind: Option<ShellKind>,
        expires_at: OffsetDateTime,
    },
    Stranger {
        kind: Option<ShellKind>,
    },
    Nobody,
}

struct Registration {
    shell_id: String,
    resource_uri: Option<String>,
    client_session_id: Option<String>,
    session: Option<Uuid>,
}

/// The one writer of the queue. It holds the state weakly, so that it ends with
/// the last [`DbState`].
async fn write_queue(shared: std::sync::Weak<Shared>, mut writes: mpsc::Receiver<Write>) {
    while let Some(write) = writes.recv().await {
        let Some(shared) = shared.upgrade() else {
            return;
        };
        let (what, outcome, done) = match write {
            Write::Attach {
                who,
                shell_id,
                session,
                client_session_id,
            } => (
                "attach",
                shared
                    .attach(who, &shell_id, session, client_session_id.as_deref())
                    .await,
                None,
            ),
            Write::Detach { who, shell_id } => {
                ("detach", shared.detach(who, &shell_id).await, None)
            }
            Write::Renew { who, shell_id } => ("renew", shared.renew(who, &shell_id).await, None),
            Write::Delete {
                who,
                shell_id,
                queued,
                done,
            } => (
                "delete",
                shared.delete(who, &shell_id, Some(queued)).await,
                done,
            ),
        };
        shared.queued.fetch_sub(1, Ordering::SeqCst);
        if outcome.is_err() {
            // the effect may be lost: a shell that stays attached to a session
            // that has gone, or one that expires early, or a row that outlives its
            // shell until its expiry (the target refuses the shell anyway)
            error!(what, "A WinRM shell effect could not be stored and is lost");
        }
        if let Some(done) = done {
            let _ = done.send(());
        }
    }
}

impl StatePort for DbState {
    async fn prepare(
        &self,
        who: ShellOwner,
        shell_id: Option<&str>,
    ) -> Result<ShellAccess, StateFailed> {
        let shared = &self.shared;
        let Some(shell_id) = shell_id else {
            return Ok(ShellAccess::UNKNOWN);
        };
        let ending = shared.ending.contains(shell_id);
        let unknown = ShellAccess {
            ending,
            ..ShellAccess::UNKNOWN
        };
        if !guid_shaped(&normalise(shell_id)) {
            // nothing can be stored under it, so nothing is known
            return Ok(unknown);
        }
        let key = Shared::key(who, shell_id);
        let cached = {
            let owned = locked(&shared.owned);
            owned
                .get(&key)
                .filter(|entry| entry.loaded.elapsed() < shared.timings.cache_ttl)
                .map(|entry| (entry.kind.clone(), entry.expires_at))
        };
        let (kind, expires_at) = match cached {
            Some(known) => known,
            None => match shared.lookup(who, &key.1).await? {
                Found::Owner { kind, expires_at } => {
                    shared.remember(key.clone(), kind.clone(), expires_at);
                    (kind, expires_at)
                }
                Found::Stranger { kind } => {
                    return Ok(ShellAccess {
                        ownership: Ownership::NotOwner,
                        kind,
                        ending,
                    });
                }
                Found::Nobody => return Ok(unknown),
            },
        };
        // a shell in use is renewed once its expiry is the interval closer
        if expires_at < OffsetDateTime::now_utc() + SHELL_TTL - shared.timings.refresh_after {
            if let Some(entry) = locked(&shared.owned).get_mut(&key) {
                entry.expires_at = shared.expiry();
            }
            shared.push(Write::Renew {
                who,
                shell_id: key.1,
            });
        }
        Ok(ShellAccess {
            ownership: Ownership::Owner,
            kind,
            ending,
        })
    }

    fn enqueue(&self, who: ShellOwner, effects: Vec<ShellEffect>) {
        let shared = &self.shared;
        for effect in effects {
            match effect {
                ShellEffect::Attach {
                    shell_id,
                    session_id,
                    client_session_id,
                } => {
                    let key = Shared::key(who, &shell_id);
                    {
                        let mut attached = locked(&shared.attached);
                        let now = Instant::now();
                        let slot = (key.clone(), session_id);
                        let repeat = attached.get(&slot).is_some_and(|(at, client)| {
                            now.duration_since(*at) < shared.timings.attach_throttle
                                && (client_session_id.is_none() || *client == client_session_id)
                        });
                        if repeat {
                            continue;
                        }
                        if attached.len() >= TABLE_LIMIT {
                            let window = shared.timings.attach_throttle;
                            attached.retain(|_, (at, _)| now.duration_since(*at) < window);
                        }
                        attached.insert(slot, (now, client_session_id.clone()));
                    }
                    shared.push_intent(Write::Attach {
                        who,
                        shell_id: key.1,
                        session: session_id,
                        client_session_id,
                    });
                }
                ShellEffect::Detach { shell_id } => {
                    // the next request that uses the shell must attach it again
                    let key = Shared::key(who, &shell_id);
                    locked(&shared.attached).retain(|(slot, _), _| *slot != key);
                    shared.push_intent(Write::Detach {
                        who,
                        shell_id: normalise(&shell_id),
                    });
                }
                ShellEffect::Delete { shell_id } => {
                    shared.forget(&Shared::key(who, &shell_id));
                    shared.push_intent(Write::Delete {
                        who,
                        shell_id: normalise(&shell_id),
                        queued: OffsetDateTime::now_utc(),
                        done: None,
                    });
                }
                // Not a request effect: a shell is stored by the answer that
                // created it, before the answer is released.
                ShellEffect::Register { .. } => {
                    warn!("A WinRM shell registration was enqueued and is ignored");
                }
                ShellEffect::CommandStarted {
                    shell_id,
                    command_id,
                } => {
                    let mut commands = locked(&shared.commands);
                    if commands.len() >= TABLE_LIMIT {
                        commands.clear();
                    }
                    let known = commands.entry(Shared::key(who, &shell_id)).or_default();
                    if known.len() < MAX_COMMANDS_PER_SHELL {
                        known.insert(command_id);
                    }
                }
                ShellEffect::CommandEnded {
                    shell_id,
                    command_id,
                } => {
                    let key = Shared::key(who, &shell_id);
                    let mut commands = locked(&shared.commands);
                    if let Some(known) = commands.get_mut(&key) {
                        known.remove(&command_id);
                        if known.is_empty() {
                            commands.remove(&key);
                        }
                    }
                }
            }
        }
    }

    async fn persist(&self, who: ShellOwner, effects: Vec<ShellEffect>) -> Result<(), StateFailed> {
        let shared = &self.shared;
        for effect in effects {
            match effect {
                ShellEffect::Register {
                    shell_id,
                    resource_uri,
                    client_session_id,
                    session,
                } => {
                    shared
                        .register(
                            who,
                            &Registration {
                                shell_id,
                                resource_uri,
                                client_session_id,
                                session,
                            },
                        )
                        .await?;
                }
                ShellEffect::Delete { shell_id } => {
                    shared.forget(&Shared::key(who, &shell_id));
                    let (done, acknowledged) = oneshot::channel();
                    let queued = shared.push(Write::Delete {
                        who,
                        shell_id: normalise(&shell_id),
                        queued: OffsetDateTime::now_utc(),
                        done: Some(done),
                    });
                    if queued
                        && tokio::time::timeout(shared.timings.ack_wait, acknowledged)
                            .await
                            .is_err()
                    {
                        warn!(
                            "The WinRM shell state did not acknowledge a delete in time, \
                             the row stays until it expires"
                        );
                    }
                }
                other => self.enqueue(who, vec![other]),
            }
        }
        Ok(())
    }

    fn ending(&self, who: ShellOwner, shell_id: &str) -> EndingToken {
        self.shared.ending.mark(who, shell_id)
    }

    async fn remove(&self, who: ShellOwner, shell_id: &str) -> Result<(), StateFailed> {
        self.shared.delete(who, shell_id, None).await
    }
}

mod rows;
pub use rows::StaleClaim;

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
