//! Closing the shells that nobody is left to close.
//!
//! The node that ends a session cleans up after it (see [`crate::cleanup`]).
//! When that node is gone, or never got to it, the rows stay behind: a shell
//! row whose last session ended from outside (an administrator, the reaper of
//! a node that died) and that nobody is closing. Every node runs a sweeper
//! that finds these, claims them with the same per-row compare and swap the
//! cleanup uses, and closes them on the target, so that of several nodes
//! exactly one closes each shell.
//!
//! What a pass takes:
//!
//! - rows whose session ended more than [`ENDED_GRACE`] ago and that nobody
//!   claimed, when the setting for kills asks for cleanup: the grace leaves the
//!   node that ended the session its turn. A session whose row is gone counts
//!   as ended. A node that dies counts as a kill: its sessions are ended by the
//!   reaper, and their shells are closed here. A pass claims these rows before
//!   a client that was refused for the kill window can come back, so that a
//!   shell of a killed session is closed whatever the client does next (the
//!   window is derived from the ages here).
//! - rows whose claim is older than [`CLAIM_AGE`] and was never finished (the
//!   claimer died, or the user was deleted and the row is owed a close),
//!   whatever the setting says and whichever session used the shell last: the
//!   claim was made because it asked for cleanup. The takeover is a compare
//!   and swap on the old claim.
//!
//! A pass lists what it will take, claims it at once (a claim is cheap, and the
//! refusal a client meets after a kill lasts until some sweeper has the rows) and
//! closes it with up to [`crate::cleanup::MAX_PARALLEL_SESSIONS`] sessions at a time, one group at a
//! time per target: a target that hangs makes only its own shells wait. A claim that
//! waits for its turn is renewed, so that a peer does not take over what this node is
//! queued to close. A shell that could not be closed keeps its row for another try (the
//! pause grows with each); once the target has refused it [`crate::cleanup::CLOSE_ATTEMPTS`] times it
//! is audited as `abandoned` and the row goes. A target that cannot be reached or
//! does not answer does not count: those rows stay until they expire. The count
//! is this node's: a peer that takes the claim over counts for itself.
//!
//! The audit of a closed shell names what brought it here: `node_lost` for the
//! rows of an ended session that nobody claimed (the node that owned it was
//! lost, or died before it got to them), `user_deleted` for the rows that
//! deleting their user owes a close, `takeover` for the claim of a node that
//! never finished.
//!
//! Rows that expired are deleted every [`EXPIRED_INTERVAL`]. Detached shells
//! and rows of a session that is still open are never taken for the end of a
//! session.
//!
//! The sweeper has no session of the target to borrow a connection from: it
//! resolves the target and its account from the configuration, like any other
//! cleanup connection, and audits as the ended session.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use futures::StreamExt;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use time::OffsetDateTime;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::{Instant, sleep};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, warn};
use uuid::Uuid;
use warpgate_common::{NodeId, TargetId, TargetOptions, UserId, UserSessionId};
use warpgate_core::ConfigProvider;
use warpgate_core::logging::WinRmAuditSubject;
use warpgate_db_entities::Parameters::WinRmPolicy;
use warpgate_db_entities::WinRmShell::OWED;
use warpgate_db_entities::{Target, UserSession};

use crate::audit::target_authentication_event;
use crate::cleanup::{
    CleanupOutcome, CleanupTarget, CleanupTrigger, SESSION_BUDGET, ShellCleaner, close_on_target,
    report_outcome, settle,
};
use crate::constants::{CLOCK_MARGIN, IDS_PER_QUERY};
use crate::shells::AttachedShell;

/// Time between two passes of a node, plus up to [`JITTER`].
pub const INTERVAL: Duration = Duration::from_secs(15);
/// The most a pass is delayed so that the nodes of a cluster do not sweep together.
pub const JITTER: Duration = Duration::from_secs(5);
/// How long a session must have been over before its shells are taken: the
/// node that ended it claims them within moments, this is the time it gets.
pub const ENDED_GRACE: Duration = Duration::from_secs(10);
/// How old an unfinished claim must be before another node takes it over.
pub const CLAIM_AGE: Duration = Duration::from_secs(2 * SESSION_BUDGET.as_secs());
/// Time between two deletions of expired rows.
pub const EXPIRED_INTERVAL: Duration = Duration::from_mins(10);
/// Sessions and unfinished claims taken in one pass.
const PER_PASS: u64 = 200;
/// Sessions and groups of a pass that are claimed or closed side by side (most of them
/// wait for their target's gate or for a slot).
const IN_FLIGHT: usize = 64;
/// Claims made at the same time: they are one statement each, but the pool is shared.
const CLAIMERS: usize = 4;
/// How often a claim that is waiting for its turn is refreshed.
const RENEW_EVERY: Duration = Duration::from_secs(CLAIM_AGE.as_secs() / 4);

/// The ages that decide what a pass takes.
#[derive(Clone, Copy, Debug)]
pub struct Ages {
    pub ended: Duration,
    pub claim: Duration,
}

impl Default for Ages {
    fn default() -> Self {
        Self {
            ended: ENDED_GRACE,
            claim: CLAIM_AGE,
        }
    }
}

/// The sweeper of one node.
#[derive(Clone)]
pub struct Sweeper {
    cleaner: ShellCleaner,
}

impl Sweeper {
    pub const fn new(cleaner: ShellCleaner) -> Self {
        Self { cleaner }
    }

    /// Runs passes until `stop`, on the tasks that outlive sessions.
    pub fn spawn(self, stop: CancellationToken) {
        let tasks = self.cleaner.tasks.clone();
        tasks.spawn(async move {
            let mut expired_at = Instant::now();
            loop {
                let jitter = Duration::from_millis(
                    u64::try_from(Uuid::new_v4().as_u128() % JITTER.as_millis()).unwrap_or(0),
                );
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = sleep(INTERVAL + jitter) => {}
                }
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = self.pass() => {}
                }
                if expired_at.elapsed() >= EXPIRED_INTERVAL {
                    expired_at = Instant::now();
                    self.delete_expired().await;
                }
            }
        });
    }

    /// One pass: closes what the sessions that ended left.
    pub async fn pass(&self) {
        let cleaner = &self.cleaner;
        // an unreadable setting is not read as "on": nothing is closed, and the
        // next pass tries again
        let Ok(policy) = crate::policy::read(&cleaner.services.db).await else {
            return;
        };
        let services = &cleaner.services;
        let closed = sweep_ended_sessions(
            &cleaner.rows,
            &services.db,
            cleaner.node,
            &cleaner.slots,
            &policy,
            Ages::default(),
            |template| async move { resolve_target(services, template).await },
            |target, shells, deadline| async move {
                close_on_target(services, &target, &shells, deadline).await
            },
            |subject, shell, trigger, outcome| {
                report_outcome(subject, shell, trigger, outcome);
            },
        )
        .await;
        if closed > 0 {
            debug!(closed, "Closed the shells of ended WinRM sessions");
        }
    }

    async fn delete_expired(&self) {
        let cutoff = OffsetDateTime::now_utc() - CLOCK_MARGIN;
        match self.cleaner.rows.delete_expired(cutoff).await {
            Ok(0) => {}
            Ok(deleted) => debug!(deleted, "Deleted the rows of expired WinRM shells"),
            Err(_) => warn!("The rows of expired WinRM shells could not be deleted"),
        }
    }
}

/// What the configuration says about the target of a group of shells.
pub enum Resolved<Target> {
    /// The subject that names the target and what `close` needs to reach it
    Found(WinRmAuditSubject, Target),
    /// The account of its shells was supplied by the user and is held in memory of the node
    /// that took the connection, if at all: a sweeper has none, so the shells are reported
    /// and dropped without a connection
    CredentialGone(WinRmAuditSubject),
    /// It was deleted, or is no WinRM target any more
    Gone,
    /// The configuration could not be read: the claims stay and are taken over
    /// later
    Unreadable,
}

/// The target as configured now, with the subject that names it.
async fn resolve_target(
    services: &warpgate_core::Services,
    template: WinRmAuditSubject,
) -> Resolved<CleanupTarget> {
    let target = match services
        .config_provider
        .get_target_by_id(template.target_id)
        .await
    {
        Ok(Some(target)) => target,
        // A WinRM row whose options no longer decode is left out by the configuration
        // too: it reads as no target at all, and the row is looked at itself.
        Ok(None) => {
            let row = Target::Entity::find_by_id(template.target_id)
                .one(&services.db)
                .await
                .map(|row| row.is_some());
            return missing(template.target_id, row);
        }
        Err(error) => {
            warn!(%error, "Could not read the target of an ended WinRM session");
            return Resolved::Unreadable;
        }
    };
    let TargetOptions::WinRm(options) = target.options else {
        return Resolved::Gone;
    };
    let subject = WinRmAuditSubject {
        target_name: target.name,
        ..template
    };
    if options.auth.ask_at_connect().is_some() {
        return Resolved::CredentialGone(subject);
    }
    let observed = subject.clone();
    Resolved::Found(
        subject.clone(),
        CleanupTarget {
            subject,
            options,
            observer: Arc::new(move |event| target_authentication_event(&observed, &event).emit()),
        },
    )
}

/// What a target the configuration does not return is: gone when it has no row, and one that
/// cannot be read when it has (its options did not decode, or the row could not be looked
/// at). The shells of the second are not closed or deleted: the claims stay for a later pass.
fn missing<Target>(target: TargetId, row: Result<bool, sea_orm::DbErr>) -> Resolved<Target> {
    match row {
        Ok(false) => Resolved::Gone,
        Ok(true) => {
            error!(target = %target.0, "The WinRM target of ended sessions cannot be read, its shells are not closed");
            Resolved::Unreadable
        }
        Err(error) => {
            warn!(%error, "Could not look up the target of an ended WinRM session");
            Resolved::Unreadable
        }
    }
}

/// The user names of `sessions` that still have a row.
async fn usernames(
    db: &DatabaseConnection,
    sessions: &[Uuid],
) -> Result<HashMap<Uuid, String>, sea_orm::DbErr> {
    let mut names = HashMap::new();
    for chunk in sessions.chunks(IDS_PER_QUERY) {
        let ids: Vec<UserSessionId> = chunk.iter().copied().map(UserSessionId).collect();
        let rows = UserSession::Entity::find()
            .filter(UserSession::Column::Id.is_in(ids))
            .all(db)
            .await?;
        names.extend(
            rows.into_iter()
                .filter_map(|row| Some((row.id.0, row.username?))),
        );
    }
    Ok(names)
}

/// Most shells of one target that are claimed and closed together, over one
/// connection and within one budget.
const CHUNK: usize = 20;

/// Shells that `node` has claimed, with the session that last used them.
struct Taken {
    session: Option<Uuid>,
    /// What brought these shells here
    trigger: CleanupTrigger,
    shells: Vec<AttachedShell>,
}

/// One pass of the sweeper of `node`: closes the shells of sessions that ended
/// and that nobody closed, and returns how many it closed.
///
/// What a pass looks at is listed first, and nothing is claimed until its group
/// holds a slot and is about to be closed, so that a claim is never older than
/// the group that made it. `resolve` turns the audit subject of a target (named
/// by its id) into the subject that names it and what `close` needs to reach
/// it. A target that is gone has its rows deleted with one audit event per
/// shell; one that cannot be read keeps its claims for a later pass. `close`
/// closes a group of shells of one target within the deadline, and `report`
/// sees every final outcome.
#[allow(
    clippy::too_many_arguments,
    reason = "every argument is a collaborator a test replaces"
)]
pub async fn sweep_ended_sessions<Target, Resolve, Resolving, Close, Closing>(
    rows: &crate::shell_store::DbState,
    db: &DatabaseConnection,
    node: NodeId,
    slots: &Semaphore,
    policy: &WinRmPolicy,
    ages: Ages,
    resolve: Resolve,
    close: Close,
    report: impl FnMut(&WinRmAuditSubject, &AttachedShell, CleanupTrigger, &CleanupOutcome),
) -> usize
where
    Resolve: Fn(WinRmAuditSubject) -> Resolving,
    Resolving: Future<Output = Resolved<Target>>,
    Close: Fn(Target, Vec<AttachedShell>, Instant) -> Closing,
    Closing: Future<Output = Vec<CleanupOutcome>>,
{
    let now = OffsetDateTime::now_utc();
    let mut ended = if policy.cleanup_on_kill {
        list_ended(rows, now - ages.ended).await
    } else {
        Vec::new()
    };
    // The rows that only a credential in memory could close are not subject to the setting
    // (there is nothing to close them with, and they are only reported), and the node that
    // holds the credential has its time first: the grace for it, and then the time its
    // cleanup may take.
    for session in list_ended_needing_credential(rows, now - ages.ended - SESSION_BUDGET).await {
        if !ended.contains(&session) {
            ended.push(session);
        }
    }
    let stale = list_stale(rows, now - ages.claim).await;
    let sessions: Vec<Uuid> = ended
        .iter()
        .copied()
        .chain(stale.iter().filter_map(|group| group.session))
        .collect();
    let names = match usernames(db, &sessions).await {
        Ok(names) => names,
        Err(error) => {
            // the audit names the user by id instead
            warn!(%error, "The users of ended WinRM sessions could not be read");
            HashMap::new()
        }
    };
    let claimers = Semaphore::new(CLAIMERS);
    let report = StdMutex::new(report);
    let pass = Pass {
        rows,
        node,
        slots,
        claimers: &claimers,
        resolve: &resolve,
        close: &close,
        names: &names,
        report: &report,
        gates: StdMutex::default(),
    };
    let reclaim_before = now - ages.claim;
    let mut work: Vec<Work> = ended.into_iter().map(Work::Ended).collect();
    for group in stale {
        let (session, trigger) = (group.session, group.trigger);
        let mut claims = group.shells;
        while !claims.is_empty() {
            let rest = claims.split_off(CHUNK.min(claims.len()));
            work.push(Work::Stale(session, trigger, claims));
            claims = rest;
        }
    }
    // Sessions are worked on side by side: the claim of one never waits for the close
    // of another, and a target that hangs holds up only its own shells (see `Pass::gate`).
    futures::stream::iter(work)
        .map(|work| pass.work(work, reclaim_before))
        .buffer_unordered(IN_FLIGHT)
        .fold(0, |closed, settled| async move { closed + settled })
        .await
}

/// What a pass does for one session or group of shells.
enum Work {
    /// A session that ended and whose shells nobody claimed
    Ended(Uuid),
    /// Claims that were never finished, with the session and cause they belong to
    Stale(
        Option<Uuid>,
        CleanupTrigger,
        Vec<crate::shell_store::StaleClaim>,
    ),
}

/// The sessions whose shells nobody claimed, that ended before `cutoff`.
async fn list_ended(rows: &crate::shell_store::DbState, cutoff: OffsetDateTime) -> Vec<Uuid> {
    rows.ended_sessions_with_shells(cutoff, PER_PASS)
        .await
        .unwrap_or_else(|_| {
            warn!("The WinRM shells of ended sessions could not be listed");
            Vec::new()
        })
}

/// The sessions whose shells nobody claimed and that no credential could close, that ended
/// before `cutoff`.
async fn list_ended_needing_credential(
    rows: &crate::shell_store::DbState,
    cutoff: OffsetDateTime,
) -> Vec<Uuid> {
    rows.ended_sessions_needing_credential(cutoff, PER_PASS)
        .await
        .unwrap_or_else(|_| {
            warn!("The WinRM shells that need a credential could not be listed");
            Vec::new()
        })
}

/// Stale claims, as groups of one session and one cause. Shells that failed to
/// close a moment ago are left for later.
struct StaleGroup {
    session: Option<Uuid>,
    trigger: CleanupTrigger,
    shells: Vec<crate::shell_store::StaleClaim>,
}

async fn list_stale(rows: &crate::shell_store::DbState, cutoff: OffsetDateTime) -> Vec<StaleGroup> {
    let Ok(stale) = rows.stale_claims(cutoff, PER_PASS).await else {
        warn!("The unfinished claims on WinRM shells could not be read");
        return Vec::new();
    };
    let mut groups: Vec<StaleGroup> = Vec::new();
    for claim in stale
        .into_iter()
        .filter(|claim| rows.retry_due(&claim.shell))
    {
        let trigger = if claim.node == OWED {
            CleanupTrigger::UserDeleted
        } else {
            CleanupTrigger::Takeover
        };
        match groups
            .iter_mut()
            .find(|group| group.session == claim.session && group.trigger == trigger)
        {
            Some(group) => group.shells.push(claim),
            None => groups.push(StaleGroup {
                session: claim.session,
                trigger,
                shells: vec![claim],
            }),
        }
    }
    groups
}

/// What closing a claimed group needs, kept together.
struct Pass<'a, Resolve, Close, Report> {
    rows: &'a crate::shell_store::DbState,
    node: NodeId,
    slots: &'a Semaphore,
    claimers: &'a Semaphore,
    resolve: &'a Resolve,
    close: &'a Close,
    names: &'a HashMap<Uuid, String>,
    report: &'a StdMutex<Report>,
    /// One close at a time per target
    gates: StdMutex<HashMap<TargetId, Arc<Semaphore>>>,
}

impl<Target, Resolve, Resolving, Close, Closing, Report> Pass<'_, Resolve, Close, Report>
where
    Resolve: Fn(WinRmAuditSubject) -> Resolving,
    Resolving: Future<Output = Resolved<Target>>,
    Close: Fn(Target, Vec<AttachedShell>, Instant) -> Closing,
    Closing: Future<Output = Vec<CleanupOutcome>>,
    Report: FnMut(&WinRmAuditSubject, &AttachedShell, CleanupTrigger, &CleanupOutcome),
{
    /// Claims what `work` names and closes it. Returns how many shells were settled.
    async fn work(&self, work: Work, reclaim_before: OffsetDateTime) -> usize {
        let taken = match work {
            Work::Ended(session) => {
                let Ok(_claiming) = self.claimers.acquire().await else {
                    return 0;
                };
                match self.rows.claim_unclaimed(self.node, session).await {
                    Ok(shells) if !shells.is_empty() => Taken {
                        session: Some(session),
                        trigger: CleanupTrigger::NodeLost,
                        shells,
                    },
                    Ok(_) => return 0,
                    Err(_) => {
                        warn!("The shells of an ended WinRM session could not be claimed");
                        return 0;
                    }
                }
            }
            Work::Stale(session, trigger, claims) => {
                let Ok(_claiming) = self.claimers.acquire().await else {
                    return 0;
                };
                let mut shells = Vec::new();
                for claim in &claims {
                    if self
                        .rows
                        .reclaim(self.node, &claim.shell, claim.node, reclaim_before)
                        .await
                        .unwrap_or(false)
                    {
                        shells.push(claim.shell.clone());
                    }
                }
                if shells.is_empty() {
                    return 0;
                }
                Taken {
                    session,
                    trigger,
                    shells,
                }
            }
        };
        self.close_taken(taken).await
    }

    /// The gate of `target`: shells of a target are closed one group at a time, so that a
    /// target that hangs makes its own groups wait for its 60 s each and nobody else's.
    fn gate(&self, target: TargetId) -> Arc<Semaphore> {
        self.gates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(target)
            .or_insert_with(|| Arc::new(Semaphore::new(1)))
            .clone()
    }

    /// Waits for `semaphore` and keeps the claim on `group` fresh meanwhile, so that no
    /// peer takes over what this node is queued to close. `None` when the node is stopping.
    async fn acquire_renewing<'s>(
        &self,
        semaphore: &'s Semaphore,
        group: &[AttachedShell],
    ) -> Option<SemaphorePermit<'s>> {
        loop {
            tokio::select! {
                permit = semaphore.acquire() => return permit.ok(),
                () = sleep(RENEW_EVERY) => self.rows.renew_claims(self.node, group).await,
            }
        }
    }

    /// Closes the claimed shells of `taken` by target, each group under its target's gate and
    /// one of the slots. Returns how many shells were settled.
    async fn close_taken(&self, taken: Taken) -> usize {
        let Taken {
            session,
            trigger,
            shells,
        } = taken;
        let mut by_target: Vec<(TargetId, UserId, Vec<AttachedShell>)> = Vec::new();
        for shell in shells {
            match by_target
                .iter_mut()
                .find(|(target, user, _)| *target == shell.target && *user == shell.user)
            {
                Some((_, _, group)) => group.push(shell),
                None => by_target.push((shell.target, shell.user, vec![shell])),
            }
        }
        let mut settled = 0;
        for (target, user, mut group) in by_target {
            // shells never tried go first, so that one that never answers cannot use
            // up the time of every pass (the sort is stable)
            group.sort_by_key(|shell| self.rows.was_tried(shell));
            let template = WinRmAuditSubject {
                session_id: session.unwrap_or_else(Uuid::nil),
                user_id: user,
                username: session
                    .and_then(|session| self.names.get(&session).cloned())
                    .unwrap_or_else(|| user.0.to_string()),
                target_id: target,
                target_name: target.0.to_string(),
            };
            let gate = self.gate(target);
            let Some(_gate) = self.acquire_renewing(&gate, &group).await else {
                return settled;
            };
            let Some(_slot) = self.acquire_renewing(self.slots, &group).await else {
                return settled;
            };
            // a group that waited for its turn is claimed afresh
            self.rows.renew_claims(self.node, &group).await;
            let (subject, outcomes, retry) = match (self.resolve)(template.clone()).await {
                Resolved::Found(subject, target) => {
                    // a shell made with a credential that was in memory is not tried
                    // whatever the target is now: the account that made it is gone
                    let trying: Vec<AttachedShell> = group
                        .iter()
                        .filter(|shell| !shell.needs_credential)
                        .cloned()
                        .collect();
                    let closed = if trying.is_empty() {
                        Vec::new()
                    } else {
                        (self.close)(target, trying, Instant::now() + SESSION_BUDGET).await
                    };
                    let mut closed = closed.into_iter();
                    let outcomes = group
                        .iter()
                        .map(|shell| {
                            if shell.needs_credential {
                                CleanupOutcome::Impossible
                            } else {
                                closed.next().unwrap_or(CleanupOutcome::Unreached)
                            }
                        })
                        .collect();
                    (subject, outcomes, true)
                }
                Resolved::CredentialGone(subject) => {
                    (subject, vec![CleanupOutcome::Impossible; group.len()], true)
                }
                Resolved::Gone => {
                    let outcome = CleanupOutcome::Failed(
                        "the target no longer exists, or is not a WinRM target".into(),
                    );
                    (template, vec![outcome; group.len()], false)
                }
                Resolved::Unreadable => continue,
            };
            for (shell, outcome) in group.iter().zip(&outcomes) {
                settle(
                    self.rows,
                    self.node,
                    shell,
                    trigger,
                    outcome,
                    retry,
                    &mut |shell: &AttachedShell, outcome: &CleanupOutcome| {
                        let mut report = self
                            .report
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        (*report)(&subject, shell, trigger, outcome);
                    },
                )
                .await;
                settled += 1;
            }
        }
        settled
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests;
