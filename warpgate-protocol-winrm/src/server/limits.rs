//! Limits on Kerberos logins per client address.
//!
//! A Kerberos login cannot be guessed, so failed ones do not feed the IP
//! block that password guessing does (a client with a wrong service name or a
//! skewed clock would lock itself out). They still cost something: every
//! valid authenticator is remembered by the replay cache (bounded in size, but
//! a full cache refuses logins, so what fills it is limited here), and every
//! failure writes an audit row. Any domain user can
//! produce valid authenticators for the service as fast as a connection
//! carries them, and anyone who can reach the port can produce failures.
//! These limits are per address (an IPv6 /64 counts as one) and per minute and
//! are generous for real clients (Windows logs in again on almost every
//! request).

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::constants::{
    KERBEROS_AUDITED_FAILURES_PER_MINUTE, KERBEROS_FAILURES_PER_MINUTE, KERBEROS_LOGINS_PER_MINUTE,
};

/// The limits per address and window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Login tokens one address may present per window.
    pub max_attempts: u32,
    /// Failed logins (bad token, replay, unknown principal) per window; further
    /// tokens are refused with 429 until the window ends.
    pub max_failures: u32,
    /// Failure audit events written per address and window; the rest are counted
    /// and summed up in one event when the next window begins.
    pub audited_failures: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_attempts: KERBEROS_LOGINS_PER_MINUTE,
            max_failures: KERBEROS_FAILURES_PER_MINUTE,
            audited_failures: KERBEROS_AUDITED_FAILURES_PER_MINUTE,
        }
    }
}

/// Addresses tracked at once. When full, the oldest window is dropped.
pub const MAX_TRACKED_ADDRESSES: usize = 10_000;
/// How long a per-address count lasts before it starts over.
pub const WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Too many logins or failures from this address: answer 429 and close
    Limited,
}

/// What to write to the audit log for a failed login.
#[derive(Debug, PartialEq, Eq)]
pub enum FailureAudit {
    /// The failure itself; `suppressed` earlier ones (from the previous
    /// window) were not written
    Write {
        suppressed: u32,
    },
    Skip,
}

struct Entry {
    window_start: Instant,
    attempts: u32,
    failures: u32,
    audited: u32,
    /// Failures not audited in the previous window
    suppressed: u32,
    /// Refusals of authenticated users (unknown or forbidden target, login
    /// protection) in this window; they never limit anything, only the audit
    refusals: u32,
    refusals_audited: u32,
    refusals_suppressed: u32,
}

impl Entry {
    const fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            attempts: 0,
            failures: 0,
            audited: 0,
            suppressed: 0,
            refusals: 0,
            refusals_audited: 0,
            refusals_suppressed: 0,
        }
    }

    fn roll(&mut self, now: Instant) {
        if now.duration_since(self.window_start) >= WINDOW {
            self.suppressed = self.failures.saturating_sub(self.audited);
            self.refusals_suppressed = self.refusals.saturating_sub(self.refusals_audited);
            self.refusals = 0;
            self.refusals_audited = 0;
            self.window_start = now;
            self.attempts = 0;
            self.failures = 0;
            self.audited = 0;
        }
    }
}

#[derive(Default)]
pub struct LoginGuard {
    entries: Mutex<HashMap<IpAddr, Entry>>,
}

/// What one source is for the login limits: an address, or for IPv6 its /64 (what one host or
/// link gets), so that rotating through the addresses of one prefix does not give a fresh
/// budget. IPv4-mapped addresses count as the IPv4 address.
pub(super) fn login_source(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(ip) & (u128::MAX << 64))),
        ip @ IpAddr::V4(_) => ip,
    }
}

impl LoginGuard {
    fn with_entry<T>(&self, ip: IpAddr, now: Instant, f: impl FnOnce(&mut Entry) -> T) -> T {
        let ip = login_source(ip);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !entries.contains_key(&ip) && entries.len() >= MAX_TRACKED_ADDRESSES {
            entries.retain(|_, entry| now.duration_since(entry.window_start) < WINDOW);
            if entries.len() >= MAX_TRACKED_ADDRESSES {
                let oldest = entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.window_start)
                    .map(|(ip, _)| *ip);
                if let Some(oldest) = oldest {
                    entries.remove(&oldest);
                }
            }
        }
        let entry = entries.entry(ip).or_insert_with(|| Entry::new(now));
        entry.roll(now);
        f(entry)
    }

    /// Counts a login token from `ip` and says whether to look at it.
    pub fn check(&self, ip: IpAddr, limits: &Limits) -> Verdict {
        self.check_at(ip, limits, Instant::now())
    }

    fn check_at(&self, ip: IpAddr, limits: &Limits, now: Instant) -> Verdict {
        self.with_entry(ip, now, |entry| {
            entry.attempts = entry.attempts.saturating_add(1);
            if entry.attempts > limits.max_attempts || entry.failures >= limits.max_failures {
                Verdict::Limited
            } else {
                Verdict::Allow
            }
        })
    }

    /// Counts a failed login from `ip`.
    pub fn failure(&self, ip: IpAddr, limits: &Limits) -> FailureAudit {
        self.failure_at(ip, limits, Instant::now())
    }

    fn failure_at(&self, ip: IpAddr, limits: &Limits, now: Instant) -> FailureAudit {
        self.with_entry(ip, now, |entry| {
            entry.failures = entry.failures.saturating_add(1);
            if entry.audited < limits.audited_failures {
                entry.audited += 1;
                FailureAudit::Write {
                    suppressed: std::mem::take(&mut entry.suppressed),
                }
            } else {
                FailureAudit::Skip
            }
        })
    }

    /// Counts a refusal of an authenticated (or otherwise understood) request
    /// from `ip`, for the audit log only: it does not feed the 429 limit.
    pub fn refusal(&self, ip: IpAddr, limits: &Limits) -> FailureAudit {
        self.refusal_at(ip, limits, Instant::now())
    }

    fn refusal_at(&self, ip: IpAddr, limits: &Limits, now: Instant) -> FailureAudit {
        self.with_entry(ip, now, |entry| {
            entry.refusals = entry.refusals.saturating_add(1);
            if entry.refusals_audited < limits.audited_failures {
                entry.refusals_audited += 1;
                FailureAudit::Write {
                    suppressed: std::mem::take(&mut entry.refusals_suppressed),
                }
            } else {
                FailureAudit::Skip
            }
        })
    }
}

/// How many password checks one source address may have running at once
/// ([`MAX_CONCURRENT_AUTH_PER_ADDRESS`](crate::constants::MAX_CONCURRENT_AUTH_PER_ADDRESS)).
///
/// Login protection counts a password failure when the check ends. A failure
/// that ends while its block is already in force does not escalate the block
/// (a burst of parallel clients with one wrong password must not earn a 24 h
/// block). That is only safe if the number of checks that can be in flight is
/// small: with hundreds of connections per address, an attacker could
/// otherwise have hundreds of guesses checked before the first failure
/// blocks the address, and again after every block. Waiting here, before the
/// block check, means the attempts behind the first few find the address
/// blocked and are refused without being verified.
#[derive(Default)]
pub struct AuthGate {
    sources: Mutex<HashMap<IpAddr, (Arc<Semaphore>, usize)>>,
}

/// A check in progress. Dropping it lets the next one for the address run.
pub struct AuthPermit {
    _permit: OwnedSemaphorePermit,
}

/// Longest wait for a turn. A check takes milliseconds; a connection that
/// waits this long is refused with 429 instead of piling up.
pub const AUTH_GATE_WAIT: Duration = Duration::from_secs(30);

impl AuthGate {
    /// Waits for a turn for `ip` (IPv6: its /56), at most `wait`; `None` when it did not come.
    pub async fn acquire(&self, ip: IpAddr, max: usize, wait: Duration) -> Option<AuthPermit> {
        let max = max.max(1);
        let semaphore = {
            let mut sources = self
                .sources
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if sources.len() >= MAX_TRACKED_ADDRESSES {
                // only the ones with nobody running or waiting
                sources.retain(|_, (semaphore, _)| Arc::strong_count(semaphore) > 1);
            }
            let entry = sources
                .entry(warpgate_common::helpers::net::source_of(ip))
                .or_insert_with(|| (Arc::new(Semaphore::new(max)), max));
            // The setting was changed: later checks use the new size, the running ones finish
            // under the old one.
            if entry.1 != max {
                *entry = (Arc::new(Semaphore::new(max)), max);
            }
            let semaphore = &entry.0;
            semaphore.clone()
        };
        let permit = tokio::time::timeout(wait, semaphore.acquire_owned())
            .await
            .ok()?
            .ok()?;
        Some(AuthPermit { _permit: permit })
    }
}

/// The largest body the supply route reads. A password and an account name are far smaller.
pub const SUPPLY_BODY_LIMIT: usize = 4096;
/// Supplies one user may make for one target per [`SUPPLY_WINDOW`].
pub const SUPPLIES_PER_WINDOW: usize = 10;
pub const SUPPLY_WINDOW: Duration = Duration::from_mins(1);
/// Refusals by the target within [`REFUSAL_WINDOW`] that block further supplies for
/// [`SUPPLY_BLOCK`]: the account on the target is locked out by a few wrong passwords.
pub const REFUSALS_BEFORE_BLOCK: usize = 3;
pub const REFUSAL_WINDOW: Duration = Duration::from_mins(10);
pub const SUPPLY_BLOCK: Duration = Duration::from_mins(10);

/// What the supply limits say about one more supply.
#[derive(Debug, PartialEq, Eq)]
pub enum SupplyVerdict {
    /// More than [`SUPPLIES_PER_WINDOW`] in the window
    RateLimited { retry_after: Duration },
    /// The target refused the account [`REFUSALS_BEFORE_BLOCK`] times in a row of supplies
    Blocked { retry_after: Duration },
    /// Supplies that are still being checked against the target, together with the refusals
    /// already counted, would reach [`REFUSALS_BEFORE_BLOCK`]: this one waits until they are
    /// settled, so that however many arrive at once the target sees at most that many wrong
    /// passwords
    Busy { retry_after: Duration },
}

/// How long a supply that found the budget reserved is told to wait.
pub const BUSY_RETRY: Duration = Duration::from_secs(5);

#[derive(Default)]
struct SupplyEntry {
    supplies: VecDeque<Instant>,
    refusals: VecDeque<Instant>,
    /// Checks against the target that were started and not settled: each holds one place of
    /// the refusal budget, as if it were refused, until it is settled
    pending: usize,
    blocked_until: Option<Instant>,
}

impl SupplyEntry {
    fn roll(&mut self, now: Instant) {
        let older = |at: &Instant, window: Duration| now.duration_since(*at) >= window;
        while self
            .supplies
            .front()
            .is_some_and(|at| older(at, SUPPLY_WINDOW))
        {
            self.supplies.pop_front();
        }
        while self
            .refusals
            .front()
            .is_some_and(|at| older(at, REFUSAL_WINDOW))
        {
            self.refusals.pop_front();
        }
        if self.blocked_until.is_some_and(|until| until <= now) {
            self.blocked_until = None;
        }
    }

    fn is_idle(&self) -> bool {
        self.supplies.is_empty()
            && self.refusals.is_empty()
            && self.pending == 0
            && self.blocked_until.is_none()
    }
}

/// What a supply budget is kept for: one Warpgate user on one target, or one Windows account
/// on one target (whoever supplies for it).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum SupplyKey {
    UserTarget(uuid::Uuid, uuid::Uuid),
    /// The account is lowercased: Windows does not tell `Admin` from `admin`
    Account(uuid::Uuid, String),
}

impl SupplyKey {
    pub fn account(target: uuid::Uuid, account: &str) -> Self {
        Self::Account(target, account.to_lowercase())
    }
}

/// Limits on the supplies per node. They protect the account on the target (a wrong password
/// sent again and again locks it out) and the node (every supply is a password check and a
/// request to the target). Keyed by the Warpgate user and the target, and also by the target and
/// the Windows account (several users can be told to use the same account, and the target
/// counts every wrong password against that one), not by address, so that the limit holds
/// whichever way the client comes in.
#[derive(Default)]
pub struct SupplyGuard {
    entries: Mutex<HashMap<SupplyKey, SupplyEntry>>,
}

impl SupplyGuard {
    /// The guard of the node.
    pub fn global() -> &'static Self {
        static GLOBAL: std::sync::OnceLock<SupplyGuard> = std::sync::OnceLock::new();
        GLOBAL.get_or_init(Self::default)
    }

    fn with_entry<T>(
        &self,
        key: &SupplyKey,
        now: Instant,
        f: impl FnOnce(&mut SupplyEntry) -> T,
    ) -> T {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !entries.contains_key(key) && entries.len() >= MAX_TRACKED_ADDRESSES {
            entries.retain(|_, entry| {
                entry.roll(now);
                !entry.is_idle()
            });
        }
        let entry = entries.entry(key.clone()).or_default();
        entry.roll(now);
        let result = f(entry);
        if entry.is_idle() {
            entries.remove(key);
        }
        result
    }

    /// Counts a supply and says whether it may go on. A supply that may holds a place of the
    /// refusal budget from here until the [`SupplyPermit`] is settled, so that wrong passwords
    /// sent at the same time cannot reach the target more often than the budget allows. A
    /// permit that is dropped without a word gives its place back (the supply never reached the
    /// target).
    pub fn check(
        &self,
        user: uuid::Uuid,
        target: uuid::Uuid,
    ) -> Result<SupplyPermit<'_>, SupplyVerdict> {
        self.check_at(&SupplyKey::UserTarget(user, target), Instant::now())
    }

    /// Like [`check`](Self::check), for the budget of the Windows account on the target
    pub fn check_account(
        &self,
        target: uuid::Uuid,
        account: &str,
    ) -> Result<SupplyPermit<'_>, SupplyVerdict> {
        self.check_at(&SupplyKey::account(target, account), Instant::now())
    }

    fn check_at(&self, key: &SupplyKey, now: Instant) -> Result<SupplyPermit<'_>, SupplyVerdict> {
        self.with_entry(key, now, |entry| {
            if let Some(until) = entry.blocked_until {
                return Err(SupplyVerdict::Blocked {
                    retry_after: until.duration_since(now),
                });
            }
            if entry.supplies.len() >= SUPPLIES_PER_WINDOW {
                let first = entry.supplies.front().copied().unwrap_or(now);
                return Err(SupplyVerdict::RateLimited {
                    retry_after: (first + SUPPLY_WINDOW).duration_since(now),
                });
            }
            if entry.refusals.len() + entry.pending >= REFUSALS_BEFORE_BLOCK {
                return Err(SupplyVerdict::Busy {
                    retry_after: BUSY_RETRY,
                });
            }
            entry.supplies.push_back(now);
            entry.pending += 1;
            Ok(SupplyPermit {
                guard: self,
                key: key.clone(),
                settled: false,
            })
        })
    }

    /// The target refused a credential that had passed the check at supply (in a session or in
    /// the cleanup after it): one more refusal of the account, without a permit.
    pub fn refused_by_target(&self, user: uuid::Uuid, target: uuid::Uuid, account: &str) {
        let now = Instant::now();
        self.settle_at(
            &SupplyKey::UserTarget(user, target),
            now,
            Settled::CountedWithoutPermit,
        );
        self.settle_at(
            &SupplyKey::account(target, account),
            now,
            Settled::CountedWithoutPermit,
        );
    }

    fn settle_at(&self, key: &SupplyKey, now: Instant, outcome: Settled) {
        self.with_entry(key, now, |entry| {
            if outcome != Settled::CountedWithoutPermit {
                entry.pending = entry.pending.saturating_sub(1);
            }
            if outcome != Settled::Refunded {
                entry.refusals.push_back(now);
                if entry.refusals.len() >= REFUSALS_BEFORE_BLOCK {
                    entry.blocked_until = Some(now + SUPPLY_BLOCK);
                    entry.refusals.clear();
                }
            }
        });
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Settled {
    /// The place goes back
    Refunded,
    /// The place stays as a refusal for the refusal window
    Counted,
    /// A refusal that never held a place
    CountedWithoutPermit,
}

/// One supply that may go to the target, holding a place of the refusal budget until it says
/// how the check went. Dropped unsettled, the place is given back.
#[must_use]
pub struct SupplyPermit<'a> {
    guard: &'a SupplyGuard,
    key: SupplyKey,
    settled: bool,
}

impl SupplyPermit<'_> {
    fn settle(mut self, outcome: Settled) {
        self.settled = true;
        self.guard.settle_at(&self.key, Instant::now(), outcome);
    }

    /// The target accepted the login (or answered without refusing it): the place goes back.
    pub fn accepted(self) {
        self.settle(Settled::Refunded);
    }

    /// The target refused the password: the place stays, as a refusal.
    pub fn refused(self) {
        self.settle(Settled::Counted);
    }

    /// The check timed out. The target may have received the password and counted it as a
    /// failed logon, so the place stays as a refusal (a target that is down or slow does not
    /// get more guesses than one that refuses). A check that failed before anything reached
    /// the target (no connection, a certificate that does not match) gives its place back.
    pub fn timed_out(self) {
        self.settle(Settled::Counted);
    }

    /// Nothing reached the target: the place goes back.
    pub fn not_sent(self) {
        self.settle(Settled::Refunded);
    }
}

/// The places of a supply in both budgets: the user's and, once the account is known, the
/// account's. Settled together, one way.
#[must_use]
pub struct SupplyPermits<'a> {
    user: SupplyPermit<'a>,
    account: Option<SupplyPermit<'a>>,
}

impl<'a> SupplyPermits<'a> {
    pub const fn new(user: SupplyPermit<'a>) -> Self {
        Self {
            user,
            account: None,
        }
    }

    /// Takes the place in the budget of the Windows account the supply is for. On refusal the
    /// places held so far are given back with `self`.
    pub fn with_account(
        mut self,
        guard: &'a SupplyGuard,
        target: uuid::Uuid,
        account: &str,
    ) -> Result<Self, SupplyVerdict> {
        self.account = Some(guard.check_account(target, account)?);
        Ok(self)
    }

    pub fn accepted(self) {
        self.user.accepted();
        if let Some(account) = self.account {
            account.accepted();
        }
    }

    pub fn refused(self) {
        self.user.refused();
        if let Some(account) = self.account {
            account.refused();
        }
    }

    pub fn timed_out(self) {
        self.user.timed_out();
        if let Some(account) = self.account {
            account.timed_out();
        }
    }

    pub fn not_sent(self) {
        self.user.not_sent();
        if let Some(account) = self.account {
            account.not_sent();
        }
    }
}

impl Drop for SupplyPermit<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.guard
                .settle_at(&self.key, Instant::now(), Settled::Refunded);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The defaults
    const L: Limits = Limits {
        max_attempts: 1200,
        max_failures: 30,
        audited_failures: 5,
    };

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    #[test]
    fn failures_beyond_the_limit_are_refused_until_the_window_ends() {
        let guard = LoginGuard::default();
        let start = Instant::now();
        for _ in 0..L.max_failures {
            assert_eq!(guard.check_at(ip(1), &L, start), Verdict::Allow);
            guard.failure_at(ip(1), &L, start);
        }
        assert_eq!(guard.check_at(ip(1), &L, start), Verdict::Limited);
        // another address is not affected
        assert_eq!(guard.check_at(ip(2), &L, start), Verdict::Allow);
        // the window passes
        let later = start + WINDOW;
        assert_eq!(guard.check_at(ip(1), &L, later), Verdict::Allow);
    }

    #[test]
    fn a_flood_of_tokens_is_limited_even_when_they_succeed() {
        let guard = LoginGuard::default();
        let now = Instant::now();
        for _ in 0..L.max_attempts {
            assert_eq!(guard.check_at(ip(1), &L, now), Verdict::Allow);
        }
        assert_eq!(guard.check_at(ip(1), &L, now), Verdict::Limited);
    }

    #[test]
    fn failure_audit_is_capped_and_summed_up_later() {
        let guard = LoginGuard::default();
        let start = Instant::now();
        let mut written = 0;
        for _ in 0..20 {
            if matches!(
                guard.failure_at(ip(1), &L, start),
                FailureAudit::Write { .. }
            ) {
                written += 1;
            }
        }
        assert_eq!(written, L.audited_failures);
        // the next window's first failure carries the count of the unwritten
        assert_eq!(
            guard.failure_at(ip(1), &L, start + WINDOW),
            FailureAudit::Write {
                suppressed: 20 - L.audited_failures
            }
        );
    }

    #[test]
    fn refusal_audit_is_capped_summed_up_and_never_limits() {
        let guard = LoginGuard::default();
        let start = Instant::now();
        let mut written = 0;
        for _ in 0..100 {
            if matches!(
                guard.refusal_at(ip(1), &L, start),
                FailureAudit::Write { .. }
            ) {
                written += 1;
            }
            // a refused target never counts toward the 429 limit
            assert_eq!(guard.check_at(ip(1), &L, start), Verdict::Allow);
        }
        assert_eq!(written, L.audited_failures);
        // other addresses have their own budget
        assert!(matches!(
            guard.refusal_at(ip(2), &L, start),
            FailureAudit::Write { suppressed: 0 }
        ));
        assert_eq!(
            guard.refusal_at(ip(1), &L, start + WINDOW),
            FailureAudit::Write {
                suppressed: 100 - L.audited_failures
            }
        );
    }

    #[test]
    fn configured_limits_replace_the_defaults() {
        let guard = LoginGuard::default();
        let now = Instant::now();
        let tight = Limits {
            max_attempts: 3,
            max_failures: 2,
            audited_failures: 1,
        };
        assert_eq!(guard.check_at(ip(1), &tight, now), Verdict::Allow);
        guard.failure_at(ip(1), &tight, now);
        guard.failure_at(ip(1), &tight, now);
        assert_eq!(guard.check_at(ip(1), &tight, now), Verdict::Limited);
        // the same address under the default limits is far from any
        assert_eq!(guard.check_at(ip(1), &L, now), Verdict::Allow);
        let mut written = 0;
        for _ in 0..4 {
            if matches!(
                guard.failure_at(ip(2), &tight, now),
                FailureAudit::Write { .. }
            ) {
                written += 1;
            }
        }
        assert_eq!(written, 1);
        assert_eq!(Limits::default(), L);
    }

    #[test]
    fn the_table_does_not_grow_without_bound() {
        let guard = LoginGuard::default();
        let now = Instant::now();
        for n in 0..(MAX_TRACKED_ADDRESSES as u32 + 500) {
            let address = IpAddr::from(n.to_be_bytes());
            guard.check_at(address, &L, now);
        }
        assert!(guard.entries.lock().unwrap().len() <= MAX_TRACKED_ADDRESSES);
    }

    #[test]
    fn the_addresses_of_one_ipv6_prefix_share_a_budget() {
        let guard = LoginGuard::default();
        let now = Instant::now();
        let limits = Limits {
            max_attempts: 3,
            ..L
        };
        // 100 addresses of one /64: the fourth token is already over the limit
        let verdicts: Vec<Verdict> = (0..100u128)
            .map(|n| {
                let ip = IpAddr::V6(std::net::Ipv6Addr::from(
                    0x2001_0db8_0000_0001_0000_0000_0000_0000u128 + n,
                ));
                guard.check_at(ip, &limits, now)
            })
            .collect();
        assert_eq!(verdicts.iter().filter(|v| **v == Verdict::Allow).count(), 3);
        // another /64 has a budget of its own, and so has an IPv4 address
        let other = IpAddr::V6(std::net::Ipv6Addr::from(
            0x2001_0db8_0000_0002_0000_0000_0000_0001u128,
        ));
        assert_eq!(guard.check_at(other, &limits, now), Verdict::Allow);
        assert_eq!(guard.check_at(ip(7), &limits, now), Verdict::Allow);
        // an IPv4-mapped address is the IPv4 address
        let mapped = IpAddr::V6(std::net::Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped());
        assert_eq!(login_source(mapped), ip(7));
    }

    /// The model of `submit_credential`: wait for a turn, look at the block, check, and count a
    /// failure that blocks the address after `LIMIT` of them.
    async fn guesses_checked(gate: Option<Arc<AuthGate>>, connections: usize) -> usize {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const LIMIT: usize = 5;
        let failures = Arc::new(AtomicUsize::new(0));
        let checked = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..connections {
            let (gate, failures, checked) = (gate.clone(), failures.clone(), checked.clone());
            tasks.push(tokio::spawn(async move {
                let _turn = match &gate {
                    Some(gate) => Some(
                        gate.acquire(ip(9), 8, Duration::from_secs(5))
                            .await
                            .unwrap(),
                    ),
                    None => None,
                };
                if failures.load(Ordering::SeqCst) >= LIMIT {
                    return; // blocked at the door
                }
                checked.fetch_add(1, Ordering::SeqCst);
                // the password check takes a while (a hash), the failure is counted at its end
                tokio::time::sleep(Duration::from_millis(20)).await;
                failures.fetch_add(1, Ordering::SeqCst);
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        checked.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn without_the_gate_every_parallel_guess_is_checked() {
        // what the attacker had before: all 256 connections pass the block check at once
        assert_eq!(guesses_checked(None, 256).await, 256);
    }

    #[tokio::test]
    async fn the_gate_keeps_a_burst_of_guesses_to_the_attempt_limit_plus_the_gate_size() {
        let checked = guesses_checked(Some(Arc::default()), 256).await;
        assert!(
            (5..=5 + 8).contains(&checked),
            "{checked} guesses were checked before the block"
        );
    }

    #[tokio::test]
    async fn a_burst_of_legitimate_clients_is_only_slowed_down() {
        // 32 clients with the right password: all of them get their turn
        let gate = Arc::new(AuthGate::default());
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let gate = gate.clone();
            tasks.push(tokio::spawn(async move {
                let _turn = gate
                    .acquire(ip(9), 8, Duration::from_secs(5))
                    .await
                    .expect("a turn");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn the_gate_is_per_address_and_never_wider_than_the_setting() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let gate = Arc::new(AuthGate::default());
        let (running, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let mut tasks = Vec::new();
        for _ in 0..50 {
            let (gate, running, most) = (gate.clone(), running.clone(), most.clone());
            tasks.push(tokio::spawn(async move {
                let _turn = gate
                    .acquire(ip(1), 3, Duration::from_secs(5))
                    .await
                    .unwrap();
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                most.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(5)).await;
                running.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(most.load(Ordering::SeqCst), 3);

        // another address is not held up by a full one
        let _a = gate
            .acquire(ip(2), 1, Duration::from_millis(50))
            .await
            .unwrap();
        assert!(
            gate.acquire(ip(2), 1, Duration::from_millis(50))
                .await
                .is_none()
        );
        assert!(
            gate.acquire(ip(3), 1, Duration::from_millis(50))
                .await
                .is_some()
        );
    }

    fn pair(user: u128, target: u128) -> SupplyKey {
        SupplyKey::UserTarget(uuid::Uuid::from_u128(user), uuid::Uuid::from_u128(target))
    }

    #[test]
    fn the_eleventh_supply_in_a_minute_is_limited_and_the_window_passes() {
        let guard = SupplyGuard::default();
        let start = Instant::now();
        for _ in 0..SUPPLIES_PER_WINDOW {
            assert!(guard.check_at(&pair(1, 1), start).is_ok());
        }
        assert!(matches!(
            guard.check_at(&pair(1, 1), start),
            Err(SupplyVerdict::RateLimited { .. })
        ));
        // another user and another target have their own count
        assert!(guard.check_at(&pair(2, 1), start).is_ok());
        assert!(guard.check_at(&pair(1, 2), start).is_ok());
        assert!(guard.check_at(&pair(1, 1), start + SUPPLY_WINDOW).is_ok());
    }

    /// A refusal by the target without a permit in between, at a chosen time.
    fn refused_at(guard: &SupplyGuard, key: SupplyKey, now: Instant) {
        guard.settle_at(&key, now, Settled::Counted);
    }

    #[test]
    fn three_refusals_by_the_target_block_supplies_for_ten_minutes() {
        let guard = SupplyGuard::default();
        let start = Instant::now();
        refused_at(&guard, pair(1, 1), start);
        refused_at(&guard, pair(1, 1), start + Duration::from_secs(60));
        assert!(
            guard
                .check_at(&pair(1, 1), start + Duration::from_secs(61))
                .is_ok()
        );
        let third = start + Duration::from_secs(120);
        refused_at(&guard, pair(1, 1), third);
        assert!(matches!(
            guard.check_at(&pair(1, 1), third + Duration::from_secs(1)),
            Err(SupplyVerdict::Blocked { .. })
        ));
        // not for another user or target
        assert!(guard.check_at(&pair(2, 1), third).is_ok());
        assert!(guard.check_at(&pair(1, 2), third).is_ok());
        assert!(guard.check_at(&pair(1, 1), third + SUPPLY_BLOCK).is_ok());
    }

    #[test]
    fn refusals_spread_over_more_than_ten_minutes_do_not_block() {
        let guard = SupplyGuard::default();
        let start = Instant::now();
        refused_at(&guard, pair(1, 1), start);
        refused_at(&guard, pair(1, 1), start + Duration::from_secs(400));
        refused_at(&guard, pair(1, 1), start + Duration::from_secs(800));
        assert!(
            guard
                .check_at(&pair(1, 1), start + Duration::from_secs(801))
                .is_ok()
        );
    }

    #[test]
    fn supplies_in_flight_hold_places_of_the_refusal_budget() {
        let guard = SupplyGuard::default();
        let now = Instant::now();
        let permits: Vec<_> = (0..REFUSALS_BEFORE_BLOCK)
            .map(|_| guard.check_at(&pair(1, 1), now).unwrap())
            .collect();
        assert!(matches!(
            guard.check_at(&pair(1, 1), now),
            Err(SupplyVerdict::Busy { .. })
        ));
        // another pair is not held up
        assert!(guard.check_at(&pair(1, 2), now).is_ok());
        drop(permits);
        // dropped unsettled: the places are back
        assert!(guard.check_at(&pair(1, 1), now).is_ok());
    }

    #[test]
    fn accepted_and_unsent_give_the_place_back_refused_and_timeouts_keep_it() {
        let guard = SupplyGuard::default();
        guard
            .check(uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(1))
            .unwrap()
            .accepted();
        guard
            .check(uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(1))
            .unwrap()
            .not_sent();
        let (user, target) = (uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(1));
        // two places are free again: three attempts reserve, a fourth is busy
        let held: Vec<_> = (0..REFUSALS_BEFORE_BLOCK)
            .map(|_| guard.check(user, target).unwrap())
            .collect();
        assert!(guard.check(user, target).is_err());
        let mut held = held.into_iter();
        held.next().unwrap().refused();
        held.next().unwrap().timed_out();
        held.next().unwrap().accepted();
        // two counted, none pending: one more may go, the third refusal blocks
        let last = guard.check(user, target).unwrap();
        assert!(matches!(
            guard.check(user, target),
            Err(SupplyVerdict::Busy { .. })
        ));
        last.refused();
        assert!(matches!(
            guard.check(user, target),
            Err(SupplyVerdict::Blocked { .. })
        ));
    }

    #[test]
    fn the_account_budget_is_shared_by_users_and_ignores_case() {
        let guard = SupplyGuard::default();
        let target = uuid::Uuid::from_u128(1);
        // three different users each refused once for the same account: the account is blocked
        for user in 1..=REFUSALS_BEFORE_BLOCK as u128 {
            let permit = guard.check(uuid::Uuid::from_u128(user), target).unwrap();
            let permits = SupplyPermits::new(permit)
                .with_account(&guard, target, if user == 2 { "ADMIN" } else { "admin" })
                .unwrap();
            permits.refused();
        }
        // a fourth user is still under their own budget, but the account is spent
        let fourth = guard.check(uuid::Uuid::from_u128(4), target).unwrap();
        assert!(matches!(
            SupplyPermits::new(fourth).with_account(&guard, target, "Admin"),
            Err(SupplyVerdict::Blocked { .. })
        ));
        // another account on the target, and the same account on another target, are free
        let fifth = guard.check(uuid::Uuid::from_u128(5), target).unwrap();
        assert!(
            SupplyPermits::new(fifth)
                .with_account(&guard, target, "other")
                .is_ok()
        );
        assert!(
            guard
                .check_account(uuid::Uuid::from_u128(2), "admin")
                .is_ok()
        );
    }

    #[test]
    fn a_refusal_in_a_session_counts_against_the_user_and_the_account() {
        let guard = SupplyGuard::default();
        let target = uuid::Uuid::from_u128(1);
        for user in 1..=REFUSALS_BEFORE_BLOCK as u128 {
            guard.refused_by_target(uuid::Uuid::from_u128(user), target, "Admin");
        }
        assert!(matches!(
            guard.check_account(target, "admin"),
            Err(SupplyVerdict::Blocked { .. })
        ));
    }

    #[test]
    fn a_refused_account_check_gives_back_the_users_place() {
        let guard = SupplyGuard::default();
        let target = uuid::Uuid::from_u128(1);
        let held: Vec<_> = (0..REFUSALS_BEFORE_BLOCK)
            .map(|_| guard.check_account(target, "a").unwrap())
            .collect();
        let user = uuid::Uuid::from_u128(9);
        let first = guard.check(user, target).unwrap();
        assert!(
            SupplyPermits::new(first)
                .with_account(&guard, target, "a")
                .is_err()
        );
        // the user's place is back: all places of the user are free
        let again: Vec<_> = (0..REFUSALS_BEFORE_BLOCK)
            .map(|_| guard.check(user, target).unwrap())
            .collect();
        drop((held, again));
    }

    /// Ten wrong supplies at once reach the target at most [`REFUSALS_BEFORE_BLOCK`] times,
    /// however the tasks interleave: the target here counts what reaches it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn simultaneous_wrong_supplies_do_not_exceed_the_refusal_budget() {
        let guard = Arc::new(SupplyGuard::default());
        let reached = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (user, target) = (uuid::Uuid::from_u128(7), uuid::Uuid::from_u128(8));
        let barrier = Arc::new(tokio::sync::Barrier::new(10));
        let mut tasks = Vec::new();
        for _ in 0..10 {
            let (guard, reached, barrier) = (guard.clone(), reached.clone(), barrier.clone());
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                let Ok(permit) = guard.check(user, target) else {
                    return;
                };
                // the fake target: counts the attempt, takes its time, refuses
                reached.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(50)).await;
                permit.refused();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert!(reached.load(std::sync::atomic::Ordering::SeqCst) <= REFUSALS_BEFORE_BLOCK);
        assert!(matches!(
            guard.check(user, target),
            Err(SupplyVerdict::Blocked { .. })
        ));
    }
}
