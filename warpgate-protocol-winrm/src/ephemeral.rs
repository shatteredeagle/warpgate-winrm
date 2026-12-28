//! Memory-only holder for a Windows account password that a user supplies
//! when a connection starts (ask-at-connect targets).
//!
//! The password never reaches the database, the configuration, a log line,
//! an audit row or an error text. It lives in one zeroizing allocation, is
//! reachable only through closures, and is overwritten in place the moment
//! the cell is wiped.
//!
//! # Public API (the contract the supply, upstream and lifecycle code build on)
//!
//! ```text
//! EphemeralSecret                      // no Clone / Debug / Display / Serialize / PartialEq
//!   ::from_string(String) -> Self      // takes ownership, no copy
//!   ::from_bytes(Vec<u8>) -> Result<Self, InvalidSecret>   // must be UTF-8
//!   .with_secret(|&str| -> R) -> R
//!
//! WipeReason                           // Copy enum, .as_str() is the audit text:
//!   SessionEnded session_ended, Idle idle, ClientClosed client_closed,
//!   AdminKill admin_kill, NodeStop node_stop, Ttl ttl,
//!   RejectedByTarget rejected_by_target, Explicit explicit, Replaced replaced,
//!   UserLocked user_locked, Unclaimed unclaimed, RecordingFailed
//!   recording_failed, AuditFailed audit_failed, Cluster cluster, Disabled disabled
//!
//! CredentialKey { user_id: Uuid, target_id: Uuid }        // Copy + Hash + Eq
//!   ::new(user_id, target_id)
//!
//! CredentialCell                       // always used as Arc<CredentialCell>
//!   .account() -> &str                 // not secret
//!   .supplied_at() / .expires_at() -> OffsetDateTime
//!   .with_secret(|&str| -> R) -> Option<R>
//!       // None once the cell is expired, rejected or has a wipe requested,
//!       // so a request path fails closed. The closure must not call back
//!       // into the same cell.
//!   .lease(self: &Arc<Self>) -> Option<CredentialLease>
//!       // None when a wipe was already requested or the cell is zeroized
//!   .wipe(reason)       // deferred: zeroizes now when no lease is out,
//!                       // otherwise when the last lease drops. First reason wins.
//!   .wipe_now(reason)   // zeroizes at once, leases or not
//!   .mark_rejected()    // the target refused the password: wipe_now(RejectedByTarget)
//!   .mark_claimed()     // a correlated session exists (vacuum bookkeeping)
//!   .is_live() / .is_expired() / .is_rejected() / .lease_count()
//!   .wipe_reason() -> Option<WipeReason>
//!   .note_use() / .note_upstream_connection() / .note_refusal()
//!   .stats() -> CellStats { uses, upstream_connections, refusals }
//!
//! CredentialLease                      // RAII; keeps the password usable for cleanup
//!   .cell() -> &Arc<CredentialCell>
//!   .with_secret(|&str| -> R) -> Option<R>
//!       // works after a deferred wipe and after the TTL, until zeroized
//!
//! EphemeralVault                       // node-wide; at most MAX_CELLS (256) cells
//!   ::global() -> &'static EphemeralVault       // OnceLock, real clock
//!   ::with_clock(Arc<dyn Clock>) -> Self        // tests
//!   .put(key, account: String, secret, ttl: Duration)
//!       -> Result<PutOutcome { cell: Arc<CredentialCell>, replaced: bool }, VaultFull>
//!       // a second put for the key replaces the cell; the old one is wiped
//!       // with Replaced (its bytes are zeroized at once unless it is leased)
//!   .get(&key) -> Option<Arc<CredentialCell>>   // live cells only; a dead one is zeroized
//!                                               // but kept for the vacuum to report
//!   .take_lease(&key) -> Option<CredentialLease>
//!   .remove(&key, reason) -> bool               // wipe + forget
//!   .remove_if_ptr_eq(&key, &cell, reason) -> bool  // the same, only if the key still holds `cell`
//!   .release_idle(&key, reason) -> bool         // same, named for "no session
//!                                               //  is left": the wipe waits
//!                                               //  for the cleanup lease
//!   .wipe_all(reason) -> Vec<WipeReport>        // node stop, cluster appearance
//!   .vacuum(&dyn Fn(&CredentialKey) -> bool /*has correlated session*/,
//!           unclaimed_grace: Duration) -> Vec<WipeReport>
//!       // wipes expired cells (Ttl), cells whose session is gone (SessionEnded),
//!       // and never-claimed cells older than the grace (Unclaimed)
//!   .len() / .is_empty()
//!   .keys() -> Vec<CredentialKey>               // for the lifecycle housekeeping
//!
//! WipeReport { key, account, reason, stats }     // for the audit rows, no secret
//!
//! Clock (trait: now() -> OffsetDateTime), SystemClock, FakeClock (tests and
//! the `test-support` feature: new(start), advance(Duration))
//! ```

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

/// Most cells one node holds at once.
pub const MAX_CELLS: usize = 256;

/// Source of the current time, replaceable in tests.
pub trait Clock: Send + Sync {
    fn now(&self) -> OffsetDateTime;
}

/// The wall clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// A clock that only moves when told to.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub struct FakeClock {
    now: Mutex<OffsetDateTime>,
}

#[cfg(any(test, feature = "test-support"))]
impl FakeClock {
    pub const fn new(start: OffsetDateTime) -> Self {
        Self {
            now: Mutex::new(start),
        }
    }

    pub fn advance(&self, by: Duration) {
        let mut now = lock(&self.now);
        *now = add(*now, by);
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        *lock(&self.now)
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic in a closure must not leave the password readable or the lock stuck.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn add(t: OffsetDateTime, by: Duration) -> OffsetDateTime {
    time::Duration::try_from(by)
        .ok()
        .and_then(|d| t.checked_add(d))
        .unwrap_or(OffsetDateTime::new_utc(
            time::Date::MAX,
            time::Time::MIDNIGHT,
        ))
}

/// The supplied bytes are not valid UTF-8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the secret is not valid UTF-8")]
pub struct InvalidSecret;

/// The vault holds [`MAX_CELLS`] cells already.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the credential vault is full")]
pub struct VaultFull;

/// Why [`EphemeralVault::put_for_account`] stored nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutError {
    Full,
    /// A live credential of another account is held for the key
    AccountConflict,
}

/// A password held in one zeroizing allocation.
///
/// Deliberately has no `Clone`, `Debug`, `Display`, `Serialize` or
/// `PartialEq`: the only way to see the value is [`EphemeralSecret::with_secret`].
pub struct EphemeralSecret {
    value: Zeroizing<String>,
}

impl EphemeralSecret {
    /// Takes ownership of the string; the allocation is the only copy.
    pub fn from_string(value: String) -> Self {
        Self {
            value: Zeroizing::new(value),
        }
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, InvalidSecret> {
        match String::from_utf8(bytes) {
            Ok(s) => Ok(Self::from_string(s)),
            Err(e) => {
                // The error owns the rejected bytes: wipe them too.
                #[allow(clippy::collection_is_never_read)]
                let mut bytes = e.into_bytes();
                bytes.zeroize();
                Err(InvalidSecret)
            }
        }
    }

    /// Runs `f` with the value. The reference must not be stored.
    pub fn with_secret<R>(&self, f: impl FnOnce(&str) -> R) -> R {
        f(self.value.as_str())
    }

    /// Overwrites the bytes in place. The allocation stays, so a test can
    /// look at it; `Drop` zeroizes again.
    fn wipe(&mut self) {
        self.value.zeroize();
    }
}

/// Why a cell was wiped. `as_str` is the text of the audit row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WipeReason {
    SessionEnded,
    Idle,
    ClientClosed,
    AdminKill,
    NodeStop,
    Ttl,
    RejectedByTarget,
    Explicit,
    Replaced,
    UserLocked,
    Unclaimed,
    RecordingFailed,
    AuditFailed,
    Cluster,
    /// The administrator turned credentials supplied at connect time off
    Disabled,
}

impl WipeReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionEnded => "session_ended",
            Self::Idle => "idle",
            Self::ClientClosed => "client_closed",
            Self::AdminKill => "admin_kill",
            Self::NodeStop => "node_stop",
            Self::Ttl => "ttl",
            Self::RejectedByTarget => "rejected_by_target",
            Self::Explicit => "explicit",
            Self::Replaced => "replaced",
            Self::UserLocked => "user_locked",
            Self::Unclaimed => "unclaimed",
            Self::RecordingFailed => "recording_failed",
            Self::AuditFailed => "audit_failed",
            Self::Cluster => "cluster",
            Self::Disabled => "disabled",
        }
    }
}

impl fmt::Display for WipeReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which cell: one per user and target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CredentialKey {
    pub user_id: Uuid,
    pub target_id: Uuid,
}

impl CredentialKey {
    pub const fn new(user_id: Uuid, target_id: Uuid) -> Self {
        Self { user_id, target_id }
    }
}

/// Counters for the summary audit row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CellStats {
    pub uses: u64,
    pub upstream_connections: u64,
    pub refusals: u64,
}

struct CellState {
    secret: EphemeralSecret,
    zeroized: bool,
    wipe_reason: Option<WipeReason>,
    leases: usize,
}

impl CellState {
    fn zeroize(&mut self) {
        self.secret.wipe();
        self.zeroized = true;
    }
}

/// One supplied credential. Shared as `Arc<CredentialCell>`.
pub struct CredentialCell {
    key: CredentialKey,
    account: String,
    supplied_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    clock: Arc<dyn Clock>,
    /// The vault's switch: false while the administrator has credentials at connect turned off
    enabled: Arc<AtomicBool>,
    rejected: AtomicBool,
    claimed: AtomicBool,
    uses: AtomicU64,
    upstream_connections: AtomicU64,
    refusals: AtomicU64,
    state: Mutex<CellState>,
}

impl CredentialCell {
    fn new(
        key: CredentialKey,
        account: String,
        secret: EphemeralSecret,
        ttl: Duration,
        clock: Arc<dyn Clock>,
        enabled: Arc<AtomicBool>,
    ) -> Arc<Self> {
        let supplied_at = clock.now();
        Arc::new(Self {
            key,
            account,
            supplied_at,
            expires_at: add(supplied_at, ttl),
            clock,
            enabled,
            rejected: AtomicBool::new(false),
            claimed: AtomicBool::new(false),
            uses: AtomicU64::new(0),
            upstream_connections: AtomicU64::new(0),
            refusals: AtomicU64::new(0),
            state: Mutex::new(CellState {
                secret,
                zeroized: false,
                wipe_reason: None,
                leases: 0,
            }),
        })
    }

    /// The user and target the credential was supplied for.
    pub const fn key(&self) -> CredentialKey {
        self.key
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    pub const fn supplied_at(&self) -> OffsetDateTime {
        self.supplied_at
    }

    pub const fn expires_at(&self) -> OffsetDateTime {
        self.expires_at
    }

    pub fn is_expired(&self) -> bool {
        self.clock.now() >= self.expires_at
    }

    pub fn is_rejected(&self) -> bool {
        self.rejected.load(Ordering::Acquire)
    }

    /// Still usable by new requests: not expired, not rejected, no wipe pending.
    pub fn is_live(&self) -> bool {
        if self.is_expired() || self.is_rejected() {
            return false;
        }
        let st = lock(&self.state);
        !st.zeroized && st.wipe_reason.is_none()
    }

    pub fn wipe_reason(&self) -> Option<WipeReason> {
        lock(&self.state).wipe_reason
    }

    /// A wipe waits for a lease: the password is still in memory.
    pub fn wipe_pending(&self) -> bool {
        let st = lock(&self.state);
        !st.zeroized && st.leases > 0
    }

    pub fn lease_count(&self) -> usize {
        lock(&self.state).leases
    }

    /// Runs `f` with the password; `None` when the cell may no longer serve
    /// new work (expired, rejected, wipe requested, zeroized, or the administrator turned
    /// credentials at connect off since: the switch is read here, on every request, so that
    /// the password stops being sent before the housekeeping has wiped it).
    pub fn with_secret<R>(&self, f: impl FnOnce(&str) -> R) -> Option<R> {
        if !self.enabled.load(Ordering::Acquire) || self.is_expired() || self.is_rejected() {
            return None;
        }
        let st = lock(&self.state);
        if st.zeroized || st.wipe_reason.is_some() {
            return None;
        }
        Some(st.secret.with_secret(f))
    }

    /// A lease keeps the password usable for end-of-session cleanup after a
    /// deferred wipe. `None` when a wipe was already requested.
    pub fn lease(self: &Arc<Self>) -> Option<CredentialLease> {
        let mut st = lock(&self.state);
        if st.zeroized || st.wipe_reason.is_some() || self.is_rejected() {
            return None;
        }
        st.leases += 1;
        Some(CredentialLease {
            cell: Arc::clone(self),
        })
    }

    /// Requests the wipe. Zeroizes now when no lease is out, otherwise when
    /// the last lease drops. The first reason is kept.
    pub fn wipe(&self, reason: WipeReason) {
        let mut st = lock(&self.state);
        st.wipe_reason.get_or_insert(reason);
        if st.leases == 0 {
            st.zeroize();
        }
    }

    /// Zeroizes at once, even under a lease.
    pub fn wipe_now(&self, reason: WipeReason) {
        let mut st = lock(&self.state);
        st.wipe_reason.get_or_insert(reason);
        st.zeroize();
    }

    /// The target refused the password: it must not be sent again.
    /// Returns whether it was rejected before.
    pub fn mark_rejected(&self) -> bool {
        let before = self.rejected.swap(true, Ordering::AcqRel);
        self.wipe_now(WipeReason::RejectedByTarget);
        before
    }

    /// A correlated session uses this cell.
    pub fn mark_claimed(&self) {
        self.claimed.store(true, Ordering::Release);
    }

    pub fn note_use(&self) {
        self.uses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn note_upstream_connection(&self) {
        self.upstream_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn note_refusal(&self) {
        self.refusals.fetch_add(1, Ordering::Relaxed);
    }

    pub fn stats(&self) -> CellStats {
        CellStats {
            uses: self.uses.load(Ordering::Relaxed),
            upstream_connections: self.upstream_connections.load(Ordering::Relaxed),
            refusals: self.refusals.load(Ordering::Relaxed),
        }
    }

    fn release_lease(&self) {
        let mut st = lock(&self.state);
        st.leases = st.leases.saturating_sub(1);
        if st.leases == 0 && st.wipe_reason.is_some() {
            st.zeroize();
        }
    }
}

// Shows the account (not secret) and state; never the value.
impl fmt::Debug for CredentialCell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialCell")
            .field("account", &self.account)
            .field("expires_at", &self.expires_at)
            .field("wipe_reason", &self.wipe_reason())
            .finish_non_exhaustive()
    }
}

/// Holds a cell's password usable until dropped.
pub struct CredentialLease {
    cell: Arc<CredentialCell>,
}

impl CredentialLease {
    pub const fn cell(&self) -> &Arc<CredentialCell> {
        &self.cell
    }

    /// Unlike the cell's own accessor this keeps working after a deferred
    /// wipe and after the TTL: cleanup must outrun the wipe.
    pub fn with_secret<R>(&self, f: impl FnOnce(&str) -> R) -> Option<R> {
        if self.cell.is_rejected() {
            return None;
        }
        let st = lock(&self.cell.state);
        if st.zeroized {
            return None;
        }
        Some(st.secret.with_secret(f))
    }
}

impl Drop for CredentialLease {
    fn drop(&mut self) {
        self.cell.release_lease();
    }
}

impl fmt::Debug for CredentialLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialLease")
            .field("cell", &self.cell)
            .finish()
    }
}

/// Result of [`EphemeralVault::put`].
#[derive(Debug)]
pub struct PutOutcome {
    pub cell: Arc<CredentialCell>,
    pub replaced: bool,
}

/// What a wipe removed, for the audit rows. Carries no secret.
#[derive(Debug, Clone)]
pub struct WipeReport {
    pub key: CredentialKey,
    pub account: String,
    pub reason: WipeReason,
    pub stats: CellStats,
    /// A lease still holds the password: it is zeroized when the lease drops, not yet
    pub pending: bool,
}

impl WipeReport {
    fn of(key: CredentialKey, cell: &CredentialCell, reason: WipeReason) -> Self {
        Self {
            key,
            account: cell.account.clone(),
            reason,
            stats: cell.stats(),
            pending: cell.wipe_pending(),
        }
    }
}

/// The node-wide set of cells.
pub struct EphemeralVault {
    clock: Arc<dyn Clock>,
    /// See [`EphemeralVault::set_enabled`]
    enabled: Arc<AtomicBool>,
    cells: Mutex<HashMap<CredentialKey, Arc<CredentialCell>>>,
    /// Dead cells that a `put` at the cap dropped, for the next [`Self::vacuum`] to report
    reclaimed: Mutex<Vec<WipeReport>>,
}

static GLOBAL: OnceLock<EphemeralVault> = OnceLock::new();

impl EphemeralVault {
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            enabled: Arc::new(AtomicBool::new(true)),
            cells: Mutex::new(HashMap::new()),
            reclaimed: Mutex::new(Vec::new()),
        }
    }

    pub fn global() -> &'static Self {
        GLOBAL.get_or_init(|| Self::with_clock(Arc::new(SystemClock)))
    }

    pub fn len(&self) -> usize {
        lock(&self.cells).len()
    }

    /// The kill switch as the housekeeping last read it. While it is off no cell serves a new
    /// request ([`CredentialCell::with_secret`]); leases still read their value, so that the
    /// cleanup of ended sessions finishes.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    /// The keys of the cells held now (some may be dead and not yet dropped).
    pub fn keys(&self) -> Vec<CredentialKey> {
        lock(&self.cells).keys().copied().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Stores a new cell, replacing and wiping an existing one for the key.
    pub fn put(
        &self,
        key: CredentialKey,
        account: String,
        secret: EphemeralSecret,
        ttl: Duration,
    ) -> Result<PutOutcome, VaultFull> {
        self.put_inner(key, account, secret, ttl, false)
            .map_err(|_| VaultFull)
    }

    /// Like [`Self::put`], but under the same lock that stores the cell it refuses to replace a
    /// live cell of another account (compared without regard to case): shells belong to the
    /// account that made them. The capacity is checked there too, so what a supply checked
    /// before its slow verification cannot have changed by the time it stores.
    pub fn put_for_account(
        &self,
        key: CredentialKey,
        account: String,
        secret: EphemeralSecret,
        ttl: Duration,
    ) -> Result<PutOutcome, PutError> {
        self.put_inner(key, account, secret, ttl, true)
    }

    fn put_inner(
        &self,
        key: CredentialKey,
        account: String,
        secret: EphemeralSecret,
        ttl: Duration,
        keep_account: bool,
    ) -> Result<PutOutcome, PutError> {
        let mut cells = lock(&self.cells);
        if keep_account
            && let Some(held) = cells.get(&key)
            && held.is_live()
            && held.account().to_lowercase() != account.to_lowercase()
        {
            return Err(PutError::AccountConflict);
        }
        if !cells.contains_key(&key) && cells.len() >= MAX_CELLS {
            // Room can come from cells nobody can use any more.
            let dead: Vec<_> = cells
                .iter()
                .filter(|(_, c)| !c.is_live())
                .map(|(k, c)| (*k, Arc::clone(c)))
                .collect();
            for (dead_key, dead_cell) in dead {
                cells.remove(&dead_key);
                let reason = if dead_cell.is_rejected() {
                    WipeReason::RejectedByTarget
                } else {
                    WipeReason::Ttl
                };
                dead_cell.wipe(reason);
                let report = WipeReport::of(
                    dead_key,
                    &dead_cell,
                    dead_cell.wipe_reason().unwrap_or(reason),
                );
                lock(&self.reclaimed).push(report);
            }
            if cells.len() >= MAX_CELLS {
                return Err(PutError::Full);
            }
        }
        let cell = CredentialCell::new(
            key,
            account,
            secret,
            ttl,
            Arc::clone(&self.clock),
            Arc::clone(&self.enabled),
        );
        let old = cells.insert(key, Arc::clone(&cell));
        drop(cells);
        let replaced = old.is_some();
        if let Some(old) = old {
            old.wipe(WipeReason::Replaced);
        }
        Ok(PutOutcome { cell, replaced })
    }

    /// The live cell for the key. A dead cell is zeroized (once its leases are gone) but
    /// stays in the map until [`Self::vacuum`] or a removal reports it, so that every wipe
    /// produces exactly one report for the audit.
    pub fn get(&self, key: &CredentialKey) -> Option<Arc<CredentialCell>> {
        let cell = Arc::clone(lock(&self.cells).get(key)?);
        if cell.is_live() {
            return Some(cell);
        }
        cell.wipe(if cell.is_rejected() {
            WipeReason::RejectedByTarget
        } else {
            WipeReason::Ttl
        });
        None
    }

    pub fn take_lease(&self, key: &CredentialKey) -> Option<CredentialLease> {
        self.get(key)?.lease()
    }

    /// Wipes and forgets the cell. The wipe waits for outstanding leases.
    pub fn remove(&self, key: &CredentialKey, reason: WipeReason) -> bool {
        let cell = lock(&self.cells).remove(key);
        match cell {
            Some(cell) => {
                cell.wipe(reason);
                true
            }
            None => false,
        }
    }

    /// Wipes and forgets the cell of `key` only if it is still `cell`, decided under the lock
    /// that removes it: a supply that replaced it in the meantime keeps its own cell.
    pub fn remove_if_ptr_eq(
        &self,
        key: &CredentialKey,
        cell: &Arc<CredentialCell>,
        reason: WipeReason,
    ) -> bool {
        let removed = {
            let mut cells = lock(&self.cells);
            if cells.get(key).is_some_and(|held| Arc::ptr_eq(held, cell)) {
                cells.remove(key)
            } else {
                None
            }
        };
        removed.is_some_and(|removed| {
            removed.wipe(reason);
            true
        })
    }

    /// Called when no correlated session of the key is left, after its cleanup
    /// took its lease: the password is zeroized when that lease drops.
    pub fn release_idle(&self, key: &CredentialKey, reason: WipeReason) -> bool {
        self.remove(key, reason)
    }

    /// Wipes every cell (node stop, a second node appearing).
    pub fn wipe_all(&self, reason: WipeReason) -> Vec<WipeReport> {
        // collected so the map lock is released before the cells are wiped
        #[allow(clippy::needless_collect)]
        let drained: Vec<_> = lock(&self.cells).drain().collect();
        drained
            .into_iter()
            .map(|(key, cell)| {
                cell.wipe(reason);
                WipeReport::of(key, &cell, cell.wipe_reason().unwrap_or(reason))
            })
            .collect()
    }

    /// Housekeeping, meant to run every 10 s. Wipes expired cells, cells whose
    /// session is gone, and never-claimed cells older than `unclaimed_grace`.
    pub fn vacuum(
        &self,
        has_session: &dyn Fn(&CredentialKey) -> bool,
        unclaimed_grace: Duration,
    ) -> Vec<WipeReport> {
        let now = self.clock.now();
        let mut reports = std::mem::take(&mut *lock(&self.reclaimed));
        let mut doomed = Vec::new();
        {
            let mut cells = lock(&self.cells);
            cells.retain(|key, cell| {
                let reason = if cell.is_rejected() {
                    Some(WipeReason::RejectedByTarget)
                } else if cell.is_expired() {
                    Some(WipeReason::Ttl)
                } else if has_session(key) {
                    None
                } else if cell.claimed.load(Ordering::Acquire) {
                    Some(WipeReason::SessionEnded)
                } else if now >= add(cell.supplied_at, unclaimed_grace) {
                    Some(WipeReason::Unclaimed)
                } else {
                    None
                };
                match reason {
                    Some(r) => {
                        doomed.push((*key, Arc::clone(cell), r));
                        false
                    }
                    None => true,
                }
            });
        }
        reports.extend(doomed.into_iter().map(|(key, cell, reason)| {
            cell.wipe(reason);
            WipeReport::of(key, &cell, cell.wipe_reason().unwrap_or(reason))
        }));
        reports
    }
}

impl fmt::Debug for EphemeralVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralVault")
            .field("cells", &self.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use serde::Serialize;

    use super::*;

    const CANARY: &str = "Cn!:\"'%é☃-7Q";

    // Compile-time check that a type implements none of the given traits: with
    // an implementation the inference of `_` becomes ambiguous and the
    // constant does not compile.
    macro_rules! assert_not_impl {
        ($ty:ty, $name:ident, $($tr:path),+) => {
            $(
                const _: () = {
                    trait $name<A> {
                        fn probe() {}
                    }
                    impl<T: ?Sized> $name<()> for T {}
                    impl<T: ?Sized + $tr> $name<u8> for T {}
                    let _ = <$ty as $name<_>>::probe;
                };
            )+
        };
    }

    assert_not_impl!(EphemeralSecret, NotClone, Clone);
    assert_not_impl!(EphemeralSecret, NotDebug, fmt::Debug);
    assert_not_impl!(EphemeralSecret, NotDisplay, fmt::Display);
    assert_not_impl!(EphemeralSecret, NotSerialize, Serialize);
    assert_not_impl!(EphemeralSecret, NotEq, PartialEq);
    assert_not_impl!(CredentialCell, CellNotClone, Clone);
    assert_not_impl!(CredentialCell, CellNotSerialize, Serialize);
    assert_not_impl!(CredentialCell, CellNotDisplay, fmt::Display);

    fn t0() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn vault() -> (EphemeralVault, Arc<FakeClock>) {
        let clock = Arc::new(FakeClock::new(t0()));
        (EphemeralVault::with_clock(clock.clone()), clock)
    }

    fn key(n: u128, m: u128) -> CredentialKey {
        CredentialKey::new(Uuid::from_u128(n), Uuid::from_u128(m))
    }

    fn secret(s: &str) -> EphemeralSecret {
        EphemeralSecret::from_string(s.to_owned())
    }

    const HOUR: Duration = Duration::from_secs(3600);

    /// Address and length of the live password allocation.
    fn probe(cell: &CredentialCell) -> (usize, usize) {
        cell.with_secret(|s| (s.as_ptr() as usize, s.len()))
            .unwrap()
    }

    /// Reads the allocation behind `probe` after the cell zeroized in place.
    /// The allocation is kept alive by the cell, so the read is valid.
    fn read(ptr: usize, len: usize) -> Vec<u8> {
        unsafe { std::slice::from_raw_parts(ptr as *const u8, len) }.to_vec()
    }

    #[test]
    fn with_secret_exposes_the_value_only_to_the_closure() {
        let s = secret(CANARY);
        assert_eq!(s.with_secret(|v| v.to_owned()), CANARY);
        assert!(EphemeralSecret::from_bytes(vec![0xff, 0xfe]).is_err());
        let ok = EphemeralSecret::from_bytes(CANARY.as_bytes().to_vec()).unwrap();
        assert_eq!(ok.with_secret(|v| v.len()), CANARY.len());
    }

    #[test]
    fn debug_of_everything_holding_a_cell_hides_the_value() {
        let (v, _) = vault();
        let k = key(1, 2);
        let out = v.put(k, "svc-admin".into(), secret(CANARY), HOUR).unwrap();
        let lease = out.cell.lease().unwrap();
        for text in [
            format!("{:?}", out),
            format!("{:#?}", out.cell),
            format!("{:?}", lease),
            format!("{:?}", v),
            format!("{:?}", v.get(&k)),
            format!("{:?}", v.vacuum(&|_| true, HOUR)),
            format!("{:?}", v.wipe_all(WipeReason::NodeStop)),
        ] {
            assert!(!text.contains("Cn!"), "{text}");
            assert!(!text.contains('☃'), "{text}");
        }
        assert!(format!("{:?}", out.cell).contains("svc-admin"));
    }

    #[test]
    fn api_hands_out_cells_and_closure_results_never_the_value() {
        // `get` and `take_lease` return handles whose only reader is a
        // closure: the value type is not nameable outside `with_secret`.
        let (v, _) = vault();
        let k = key(1, 2);
        v.put(k, "a".into(), secret(CANARY), HOUR).unwrap();
        let _: Option<Arc<CredentialCell>> = v.get(&k);
        let _: Option<CredentialLease> = v.take_lease(&k);
        let len = v.get(&k).unwrap().with_secret(|s| s.len());
        assert_eq!(len, Some(CANARY.len()));
    }

    #[test]
    fn wipe_zeroizes_the_allocation_in_place() {
        let (v, _) = vault();
        let k = key(1, 2);
        let cell = v.put(k, "a".into(), secret(CANARY), HOUR).unwrap().cell;
        let (p, n) = probe(&cell);
        assert_eq!(&read(p, n)[..], CANARY.as_bytes());
        cell.wipe(WipeReason::Explicit);
        assert!(read(p, n).iter().all(|b| *b == 0));
        assert!(cell.with_secret(|_| ()).is_none());
        assert_eq!(cell.wipe_reason(), Some(WipeReason::Explicit));
    }

    #[test]
    fn wipe_waits_for_the_last_lease() {
        let (v, _) = vault();
        let k = key(1, 2);
        let cell = v.put(k, "a".into(), secret(CANARY), HOUR).unwrap().cell;
        let (p, n) = probe(&cell);
        let l1 = cell.lease().unwrap();
        let l2 = cell.lease().unwrap();
        assert_eq!(cell.lease_count(), 2);
        cell.wipe(WipeReason::AdminKill);
        // new work is refused at once, the leases still read the value
        assert!(cell.with_secret(|_| ()).is_none());
        assert!(cell.lease().is_none());
        assert_eq!(l1.with_secret(|s| s.to_owned()).as_deref(), Some(CANARY));
        drop(l1);
        assert_eq!(&read(p, n)[..], CANARY.as_bytes());
        assert_eq!(l2.with_secret(|s| s.len()), Some(CANARY.len()));
        drop(l2);
        assert!(read(p, n).iter().all(|b| *b == 0));
        assert_eq!(cell.wipe_reason(), Some(WipeReason::AdminKill));
    }

    #[test]
    fn first_wipe_reason_wins() {
        let (v, _) = vault();
        let cell = v
            .put(key(1, 2), "a".into(), secret("x"), HOUR)
            .unwrap()
            .cell;
        cell.wipe(WipeReason::Ttl);
        cell.wipe(WipeReason::Explicit);
        assert_eq!(cell.wipe_reason(), Some(WipeReason::Ttl));
    }

    #[test]
    fn replacing_zeroizes_the_old_bytes_at_once() {
        let (v, _) = vault();
        let k = key(1, 2);
        let first = v.put(k, "a".into(), secret(CANARY), HOUR).unwrap();
        assert!(!first.replaced);
        let (p, n) = probe(&first.cell);
        let second = v.put(k, "b".into(), secret("new-pass"), HOUR).unwrap();
        assert!(second.replaced);
        assert!(read(p, n).iter().all(|b| *b == 0));
        assert_eq!(first.cell.wipe_reason(), Some(WipeReason::Replaced));
        assert_eq!(v.len(), 1);
        let got = v.get(&k).unwrap();
        assert_eq!(got.account(), "b");
        assert_eq!(
            got.with_secret(|s| s.to_owned()).as_deref(),
            Some("new-pass")
        );
    }

    #[test]
    fn replacing_a_leased_cell_defers_the_zeroize_to_the_lease() {
        let (v, _) = vault();
        let k = key(1, 2);
        let first = v.put(k, "a".into(), secret(CANARY), HOUR).unwrap().cell;
        let (p, n) = probe(&first);
        let lease = first.lease().unwrap();
        v.put(k, "a".into(), secret("other"), HOUR).unwrap();
        assert_eq!(&read(p, n)[..], CANARY.as_bytes());
        drop(lease);
        assert!(read(p, n).iter().all(|b| *b == 0));
    }

    #[test]
    fn cap_of_256_cells() {
        let (v, _) = vault();
        for i in 0..MAX_CELLS as u128 {
            v.put(key(i, 0), "a".into(), secret("x"), HOUR).unwrap();
        }
        assert_eq!(v.len(), MAX_CELLS);
        assert_eq!(
            v.put(key(999, 0), "a".into(), secret("x"), HOUR)
                .unwrap_err(),
            VaultFull
        );
        // replacing an existing key is allowed at the cap
        assert!(
            v.put(key(5, 0), "a".into(), secret("y"), HOUR)
                .unwrap()
                .replaced
        );
        // removing one makes room
        assert!(v.remove(&key(7, 0), WipeReason::Explicit));
        v.put(key(999, 0), "a".into(), secret("x"), HOUR).unwrap();
        assert_eq!(v.len(), MAX_CELLS);
    }

    #[test]
    fn cap_reclaims_expired_cells() {
        let (v, clock) = vault();
        for i in 0..MAX_CELLS as u128 {
            v.put(key(i, 0), "a".into(), secret("x"), Duration::from_secs(60))
                .unwrap();
        }
        clock.advance(Duration::from_secs(61));
        v.put(key(999, 0), "a".into(), secret("x"), HOUR).unwrap();
        assert_eq!(v.len(), 1);
    }

    #[test]
    fn an_expiry_found_by_a_lookup_is_reported_once_by_the_vacuum() {
        let (v, clock) = vault();
        let k = key(1, 2);
        let cell = v
            .put(k, "a".into(), secret(CANARY), Duration::from_secs(60))
            .unwrap()
            .cell;
        clock.advance(Duration::from_secs(61));
        assert!(v.get(&k).is_none());
        assert!(cell.with_secret(|_| ()).is_none());
        let r = v.vacuum(&|_| false, HOUR);
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].key, r[0].reason), (k, WipeReason::Ttl));
        assert!(v.vacuum(&|_| false, HOUR).is_empty());
    }

    #[test]
    fn expired_cells_dropped_at_the_cap_are_reported_by_the_next_vacuum() {
        let (v, clock) = vault();
        for i in 0..MAX_CELLS as u128 {
            v.put(key(i, 0), "a".into(), secret("x"), Duration::from_secs(60))
                .unwrap();
        }
        clock.advance(Duration::from_secs(61));
        v.put(key(999, 0), "a".into(), secret("x"), HOUR).unwrap();
        let r = v.vacuum(&|_| true, HOUR);
        assert_eq!(r.len(), MAX_CELLS);
        assert!(r.iter().all(|r| r.reason == WipeReason::Ttl));
    }

    #[test]
    fn ttl_expiry_with_the_fake_clock() {
        let (v, clock) = vault();
        let k = key(1, 2);
        let cell = v
            .put(k, "a".into(), secret(CANARY), Duration::from_secs(240 * 60))
            .unwrap()
            .cell;
        assert_eq!(cell.expires_at(), t0() + time::Duration::minutes(240));
        clock.advance(Duration::from_secs(239 * 60 + 59));
        assert!(v.get(&k).is_some());
        assert!(cell.with_secret(|_| ()).is_some());
        clock.advance(Duration::from_secs(1));
        assert!(cell.is_expired());
        assert!(cell.with_secret(|_| ()).is_none());
        assert!(v.get(&k).is_none());
        // the lookup does not forget the cell: the vacuum reports its wipe
        assert_eq!(v.len(), 1);
        assert_eq!(v.vacuum(&|_| true, HOUR).len(), 1);
        assert!(v.is_empty());
        assert_eq!(cell.wipe_reason(), Some(WipeReason::Ttl));
    }

    #[test]
    fn a_lease_taken_before_expiry_still_serves_cleanup_after_it() {
        let (v, clock) = vault();
        let k = key(1, 2);
        v.put(k, "a".into(), secret(CANARY), HOUR).unwrap();
        let lease = v.take_lease(&k).unwrap();
        clock.advance(HOUR * 2);
        assert!(lease.cell().with_secret(|_| ()).is_none());
        assert_eq!(lease.with_secret(|s| s.len()), Some(CANARY.len()));
        assert!(v.take_lease(&k).is_none());
    }

    #[test]
    fn rejected_wipes_immediately_even_under_a_lease() {
        let (v, _) = vault();
        let k = key(1, 2);
        let cell = v.put(k, "a".into(), secret(CANARY), HOUR).unwrap().cell;
        let (p, n) = probe(&cell);
        let lease = cell.lease().unwrap();
        cell.mark_rejected();
        assert!(read(p, n).iter().all(|b| *b == 0));
        assert!(lease.with_secret(|_| ()).is_none());
        assert!(v.get(&k).is_none());
        assert_eq!(cell.wipe_reason(), Some(WipeReason::RejectedByTarget));
    }

    #[test]
    fn keys_of_users_and_targets_are_isolated() {
        let (v, _) = vault();
        v.put(key(1, 1), "a".into(), secret("p11"), HOUR).unwrap();
        v.put(key(1, 2), "b".into(), secret("p12"), HOUR).unwrap();
        v.put(key(2, 1), "c".into(), secret("p21"), HOUR).unwrap();
        assert_eq!(v.len(), 3);
        for (k, want) in [(key(1, 1), "p11"), (key(1, 2), "p12"), (key(2, 1), "p21")] {
            let got = v.get(&k).unwrap().with_secret(|s| s.to_owned());
            assert_eq!(got.as_deref(), Some(want));
        }
        assert!(v.get(&key(2, 2)).is_none());
        v.remove(&key(1, 1), WipeReason::Explicit);
        assert!(v.get(&key(1, 1)).is_none());
        assert!(v.get(&key(1, 2)).is_some());
    }

    #[test]
    fn the_kill_switch_stops_a_cell_serving_but_not_a_lease() {
        let (v, _) = vault();
        let cell = v
            .put(key(1, 2), "a".into(), secret("x"), HOUR)
            .unwrap()
            .cell;
        let lease = cell.lease().unwrap();
        v.set_enabled(false);
        assert!(cell.with_secret(|_| ()).is_none());
        assert!(lease.with_secret(|_| ()).is_some());
        v.set_enabled(true);
        assert!(cell.with_secret(|_| ()).is_some());
    }

    #[test]
    fn remove_if_ptr_eq_leaves_a_cell_that_replaced_it() {
        let (v, _) = vault();
        let k = key(1, 2);
        let first = v.put(k, "a".into(), secret("x"), HOUR).unwrap().cell;
        let second = v.put(k, "a".into(), secret("y"), HOUR).unwrap().cell;
        assert!(!v.remove_if_ptr_eq(&k, &first, WipeReason::SessionEnded));
        assert!(v.get(&k).is_some_and(|held| Arc::ptr_eq(&held, &second)));
        assert!(v.remove_if_ptr_eq(&k, &second, WipeReason::SessionEnded));
        assert!(v.get(&k).is_none());
    }

    #[test]
    fn put_for_account_decides_account_and_capacity_under_the_lock() {
        let (v, _) = vault();
        let k = key(1, 2);
        v.put_for_account(k, "Alice".into(), secret("x"), HOUR)
            .unwrap();
        // the same account without regard to case replaces
        let again = v
            .put_for_account(k, "alice".into(), secret("y"), HOUR)
            .unwrap();
        assert!(again.replaced);
        assert_eq!(
            v.put_for_account(k, "bob".into(), secret("z"), HOUR)
                .unwrap_err(),
            PutError::AccountConflict
        );
        assert_eq!(v.get(&k).unwrap().account(), "alice");
        for i in 0..MAX_CELLS as u128 {
            let _ = v.put(key(i + 10, 0), "a".into(), secret("x"), HOUR);
        }
        assert_eq!(
            v.put_for_account(key(999, 9), "a".into(), secret("x"), HOUR)
                .unwrap_err(),
            PutError::Full
        );
    }

    #[test]
    fn release_idle_waits_for_the_cleanup_lease() {
        let (v, _) = vault();
        let k = key(1, 2);
        let cell = v.put(k, "a".into(), secret(CANARY), HOUR).unwrap().cell;
        let (p, n) = probe(&cell);
        let cleanup = v.take_lease(&k).unwrap();
        assert!(v.release_idle(&k, WipeReason::SessionEnded));
        assert!(v.get(&k).is_none());
        assert_eq!(cleanup.with_secret(|s| s.len()), Some(CANARY.len()));
        assert_eq!(&read(p, n)[..], CANARY.as_bytes());
        drop(cleanup);
        assert!(read(p, n).iter().all(|b| *b == 0));
        assert!(!v.release_idle(&k, WipeReason::SessionEnded));
    }

    #[test]
    fn vacuum_wipes_expired_unclaimed_and_sessionless_cells() {
        let (v, clock) = vault();
        let expired = key(1, 1);
        let orphan = key(2, 2);
        let ended = key(3, 3);
        let busy = key(4, 4);
        v.put(expired, "a".into(), secret("x"), Duration::from_secs(30))
            .unwrap();
        v.put(orphan, "b".into(), secret("x"), HOUR).unwrap();
        let c = v.put(ended, "c".into(), secret("x"), HOUR).unwrap().cell;
        c.mark_claimed();
        let c = v.put(busy, "d".into(), secret("x"), HOUR).unwrap().cell;
        c.mark_claimed();

        let sessions = |k: &CredentialKey| *k == busy;
        let grace = Duration::from_secs(120);

        // within the grace only the never-claimed cell is spared
        clock.advance(Duration::from_secs(10));
        let r = v.vacuum(&sessions, grace);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].key, ended);
        assert_eq!(r[0].reason, WipeReason::SessionEnded);

        clock.advance(Duration::from_secs(25));
        let r = v.vacuum(&sessions, grace);
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].key, r[0].reason), (expired, WipeReason::Ttl));

        clock.advance(Duration::from_secs(100));
        let r = v.vacuum(&sessions, grace);
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].key, r[0].reason), (orphan, WipeReason::Unclaimed));
        assert_eq!(r[0].account, "b");

        assert_eq!(v.len(), 1);
        assert!(v.get(&busy).is_some());
    }

    #[test]
    fn wipe_all_reports_and_empties() {
        let (v, _) = vault();
        let a = v
            .put(key(1, 1), "a".into(), secret("x"), HOUR)
            .unwrap()
            .cell;
        v.put(key(2, 2), "b".into(), secret("x"), HOUR).unwrap();
        a.note_use();
        a.note_use();
        a.note_upstream_connection();
        a.note_refusal();
        let mut reports = v.wipe_all(WipeReason::NodeStop);
        reports.sort_by_key(|r| r.account.clone());
        assert_eq!(reports.len(), 2);
        assert!(reports.iter().all(|r| r.reason == WipeReason::NodeStop));
        assert_eq!(
            reports[0].stats,
            CellStats {
                uses: 2,
                upstream_connections: 1,
                refusals: 1
            }
        );
        assert!(v.is_empty());
        assert!(a.with_secret(|_| ()).is_none());
    }

    #[test]
    fn wipe_reasons_have_audit_texts() {
        use WipeReason::*;
        let all = [
            (SessionEnded, "session_ended"),
            (Idle, "idle"),
            (ClientClosed, "client_closed"),
            (AdminKill, "admin_kill"),
            (NodeStop, "node_stop"),
            (Ttl, "ttl"),
            (RejectedByTarget, "rejected_by_target"),
            (Explicit, "explicit"),
            (Replaced, "replaced"),
            (UserLocked, "user_locked"),
            (Unclaimed, "unclaimed"),
            (RecordingFailed, "recording_failed"),
            (AuditFailed, "audit_failed"),
            (Cluster, "cluster"),
            (Disabled, "disabled"),
        ];
        for (r, s) in all {
            assert_eq!(r.as_str(), s);
            assert_eq!(r.to_string(), s);
        }
    }

    #[test]
    fn global_vault_is_one_instance() {
        assert!(std::ptr::eq(
            EphemeralVault::global(),
            EphemeralVault::global()
        ));
    }
}
