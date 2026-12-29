//! The life of a credential cell from the lifecycle side: when it is wiped
//! and what is audited about it.
//!
//! A cell is wiped when
//!
//! - the last correlated session of its user and target on this node has
//!   ended and the cleanup of its shells has finished (see
//!   [`crate::cleanup::ShellCleaner`]),
//! - an administrator kills the session or the node stops (the same path: the
//!   session ends, the cleanup runs with a lease, the last session leaving
//!   wipes),
//! - the node stops, for what is left after the cleanups ([`wipe_for_stop`]),
//! - the user is deleted, the kill switch is turned off, or a second live node
//!   appears ([`Round`]),
//! - its time to live runs out, or nobody used it within the grace period
//!   ([`Round`], through the vault's own vacuum).
//!
//! Every wipe is audited with the use summary of the cell and the reason. The
//! secret never takes part: reports carry the account name and counters only.
//!
//! The time to live does not end sessions: the wipe makes the next request
//! answer that no credential is held.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::{TargetId, UserId};
use warpgate_core::logging::{
    WinRmAuditEvent, WinRmAuditSubject, WinRmCredentialWipeReason as AuditReason,
};
use warpgate_core::{ConfigProvider, Services};
use warpgate_db_entities::User;

use crate::ephemeral::{CredentialCell, CredentialKey, EphemeralVault, WipeReason, WipeReport};

/// How often the housekeeping runs.
pub const VACUUM_INTERVAL: Duration = Duration::from_secs(10);
/// How long a supplied credential may wait for its first session.
pub const UNCLAIMED_GRACE: Duration = Duration::from_secs(120);
/// How often the use summary of the cells that are held is written.
pub const SUMMARY_INTERVAL: Duration = Duration::from_mins(10);

/// The cell key of the user and target of `subject`.
pub fn key_of(subject: &WinRmAuditSubject) -> CredentialKey {
    CredentialKey::new(subject.user_id.0, subject.target_id.0)
}

/// How the vault's reasons read in the audit. `None` for a replacement: the
/// supply that made it writes its own row.
pub const fn audit_reason(reason: WipeReason) -> Option<AuditReason> {
    Some(match reason {
        WipeReason::SessionEnded
        | WipeReason::Idle
        | WipeReason::ClientClosed
        | WipeReason::UserLocked => AuditReason::SessionEnd,
        WipeReason::AdminKill | WipeReason::RecordingFailed | WipeReason::AuditFailed => {
            AuditReason::Kill
        }
        WipeReason::NodeStop => AuditReason::Stop,
        WipeReason::Ttl => AuditReason::Ttl,
        WipeReason::RejectedByTarget => AuditReason::TargetRefused,
        WipeReason::Explicit => AuditReason::Explicit,
        WipeReason::Unclaimed => AuditReason::Unclaimed,
        WipeReason::Cluster => AuditReason::Cluster,
        WipeReason::Disabled => AuditReason::Disabled,
        WipeReason::Replaced => return None,
    })
}

/// The correlated sessions of this node, per cell key, from when a session is
/// opened until its cleanup has finished. A cell with an entry here is in use.
#[derive(Clone, Default)]
pub struct ActiveSessions(Arc<Mutex<HashMap<CredentialKey, usize>>>);

impl ActiveSessions {
    /// Counts a session of `key` until the registration is finished or dropped.
    pub fn register(&self, key: CredentialKey) -> SessionRegistration {
        *self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(key)
            .or_default() += 1;
        SessionRegistration {
            sessions: Some(self.clone()),
            key,
        }
    }

    pub fn contains(&self, key: &CredentialKey) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(key)
    }

    /// Takes one session of `key` off and says whether that was the last.
    fn leave(&self, key: &CredentialKey) -> bool {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match map.get_mut(key) {
            Some(count) if *count > 1 => {
                *count -= 1;
                false
            }
            Some(_) => {
                map.remove(key);
                true
            }
            None => true,
        }
    }
}

/// One session in [`ActiveSessions`].
pub struct SessionRegistration {
    sessions: Option<ActiveSessions>,
    key: CredentialKey,
}

impl SessionRegistration {
    pub const fn key(&self) -> &CredentialKey {
        &self.key
    }

    /// The session is over and cleaned up. True when no other session of the
    /// key is left on this node.
    pub fn finish(mut self) -> bool {
        self.sessions
            .take()
            .is_none_or(|sessions| sessions.leave(&self.key))
    }
}

impl Drop for SessionRegistration {
    fn drop(&mut self) {
        if let Some(sessions) = self.sessions.take() {
            sessions.leave(&self.key);
        }
    }
}

/// The report of a cell that is about to be wiped.
pub fn report_of(key: CredentialKey, cell: &CredentialCell, reason: WipeReason) -> WipeReport {
    WipeReport {
        key,
        account: cell.account().to_owned(),
        reason,
        stats: cell.stats(),
        pending: cell.wipe_pending(),
    }
}

/// Wipes the cell of `key` if it is still `cell` (a supply may have replaced it
/// while a cleanup ran), once its leases are gone. The report is for the audit.
pub fn release_if_current(
    vault: &EphemeralVault,
    key: CredentialKey,
    cell: &Arc<CredentialCell>,
    reason: WipeReason,
) -> Option<WipeReport> {
    if !cell.is_live() {
        // dead already (expired, rejected): the vacuum reports it with its own reason
        return None;
    }
    // whether the cell is still the key's is decided by the removal itself, under the vault's
    // lock; the report says whether a lease still defers the zeroizing
    vault
        .remove_if_ptr_eq(&key, cell, reason)
        .then(|| report_of(key, cell, reason))
}

/// The target answered 401 or 403 to the credential a user supplied, in a session or in the
/// cleanup after it. The cell is rejected (wiped at once, never sent again: a retry would count
/// against the account's lockout), the refusal is counted on the cell and in the supply guard of
/// the user and target (the same budget as a refusal at supply). True for the first caller only:
/// the one that has to say so in the audit.
pub fn reject_supplied(cell: &CredentialCell) -> bool {
    if cell.is_rejected() {
        return false;
    }
    cell.note_refusal();
    if cell.mark_rejected() {
        return false;
    }
    let key = cell.key();
    crate::server::limits::SupplyGuard::global().refused_by_target(
        key.user_id,
        key.target_id,
        cell.account(),
    );
    true
}

/// Audits a wipe the way a session did it, with the session's own subject.
pub fn emit_wipe(subject: &WinRmAuditSubject, report: &WipeReport) {
    let Some(reason) = audit_reason(report.reason) else {
        return;
    };
    WinRmAuditEvent::CredentialUsed {
        subject: subject.clone(),
        uses: report.stats.uses,
        upstream_connections: report.stats.upstream_connections,
        refusals: report.stats.refusals,
    }
    .emit();
    WinRmAuditEvent::CredentialWiped {
        subject: subject.clone(),
        reason,
        pending: report.pending,
    }
    .emit();
}

/// The subject that names the user and target of `key`, as far as they can be
/// read; the ids stand in for names that cannot.
pub async fn subject_of(services: &Services, key: CredentialKey) -> WinRmAuditSubject {
    let username = match User::Entity::find()
        .filter(User::Column::Id.eq(UserId(key.user_id)))
        .one(&services.db)
        .await
    {
        Ok(Some(user)) => user.username,
        _ => key.user_id.to_string(),
    };
    let target_name = match services
        .config_provider
        .get_target_by_id(TargetId(key.target_id))
        .await
    {
        Ok(Some(target)) => target.name,
        _ => key.target_id.to_string(),
    };
    WinRmAuditSubject {
        session_id: Uuid::nil(),
        user_id: UserId(key.user_id),
        username,
        target_id: TargetId(key.target_id),
        target_name,
    }
}

/// Audits wipes that no session caused (the vacuum, the stop of the node).
pub async fn emit_wipes(services: &Services, reports: &[WipeReport]) {
    for report in reports {
        emit_wipe(&subject_of(services, report.key).await, report);
    }
}

/// What a round of housekeeping needs to know, gathered before it runs.
#[derive(Default)]
pub struct Round {
    /// The setting `winrm.ask_at_connect_enabled`
    pub enabled: bool,
    /// More than one live node: cells are not valid in a cluster
    pub cluster: bool,
    /// Users that held a cell and no longer exist
    pub missing_users: HashSet<Uuid>,
}

impl Round {
    /// Wipes what is due and returns the reports. Nothing here waits: a cell
    /// that a cleanup holds a lease on is zeroized when the lease drops.
    pub fn run(
        &self,
        vault: &EphemeralVault,
        active: &ActiveSessions,
        grace: Duration,
    ) -> Vec<WipeReport> {
        let mut reports = self.run_local(vault, active, grace);
        reports.extend(self.run_database_facts(vault));
        reports
    }

    /// The part that needs nothing from the database: the kill switch, the time to live and
    /// the cells nobody claimed. It runs before the database is asked anything, so that a slow
    /// database cannot delay a wipe that is already due.
    pub fn run_local(
        &self,
        vault: &EphemeralVault,
        active: &ActiveSessions,
        grace: Duration,
    ) -> Vec<WipeReport> {
        vault.set_enabled(self.enabled);
        if !self.enabled {
            return vault.wipe_all(WipeReason::Disabled);
        }
        vault.vacuum(&|key| active.contains(key), grace)
    }

    /// The part that depends on what was read from the database: a second live node, users
    /// that no longer exist.
    pub fn run_database_facts(&self, vault: &EphemeralVault) -> Vec<WipeReport> {
        if self.cluster {
            return vault.wipe_all(WipeReason::Cluster);
        }
        let mut reports = Vec::new();
        for key in vault.keys() {
            if !self.missing_users.contains(&key.user_id) {
                continue;
            }
            if let Some(cell) = vault.get(&key) {
                let report = report_of(key, &cell, WipeReason::UserLocked);
                if vault.remove_if_ptr_eq(&key, &cell, WipeReason::UserLocked) {
                    reports.push(report);
                }
            }
        }
        reports
    }
}

/// The users among those that hold a cell that have no row any more. A
/// database that cannot be read says nobody is missing.
async fn missing_users(services: &Services, vault: &EphemeralVault) -> HashSet<Uuid> {
    let wanted: HashSet<Uuid> = vault.keys().iter().map(|key| key.user_id).collect();
    if wanted.is_empty() {
        return HashSet::new();
    }
    let ids: Vec<UserId> = wanted.iter().copied().map(UserId).collect();
    match User::Entity::find()
        .filter(User::Column::Id.is_in(ids))
        .all(&services.db)
        .await
    {
        Ok(found) => {
            let found: HashSet<Uuid> = found.into_iter().map(|user| user.id.0).collect();
            wanted.difference(&found).copied().collect()
        }
        Err(error) => {
            warn!(%error, "Could not check whether the users of WinRM credentials still exist");
            HashSet::new()
        }
    }
}

/// The setting `winrm.ask_at_connect_enabled`, read from memory (no database).
async fn switch_is_on(services: &Services) -> bool {
    services
        .config
        .lock()
        .await
        .store
        .winrm
        .ask_at_connect_enabled
}

/// How long a round waits for the database before it goes on without the answer (a node list
/// or user list that cannot be read is no reason to wipe).
const DATABASE_WAIT: Duration = Duration::from_secs(8);

/// What the database says, with `enabled` as the switch was read. Each question has its own
/// time limit.
async fn gather(services: &Services, vault: &EphemeralVault, enabled: bool) -> Round {
    let cluster = tokio::time::timeout(
        DATABASE_WAIT,
        warpgate_core::cluster::alive_nodes(&services.db),
    )
    .await
    .is_ok_and(|nodes| nodes.is_ok_and(|nodes| nodes.len() > 1));
    let missing_users = tokio::time::timeout(DATABASE_WAIT, missing_users(services, vault))
        .await
        .unwrap_or_default();
    Round {
        enabled,
        cluster,
        missing_users,
    }
}

/// Writes the use summary of every cell that is held.
async fn summarise(services: &Services, vault: &EphemeralVault) {
    for key in vault.keys() {
        let Some(cell) = vault.get(&key) else {
            continue;
        };
        let stats = cell.stats();
        WinRmAuditEvent::CredentialUsed {
            subject: subject_of(services, key).await,
            uses: stats.uses,
            upstream_connections: stats.upstream_connections,
            refusals: stats.refusals,
        }
        .emit();
    }
}

/// How often the kill switch is read. It costs a memory read, so it is far more often than the
/// housekeeping: turning the feature off stops the password being sent within this time.
pub const SWITCH_INTERVAL: Duration = Duration::from_secs(1);

/// Reads the kill switch every [`SWITCH_INTERVAL`] and, once it is off, wipes every cell.
fn spawn_switch_watch(services: Services, vault: &'static EphemeralVault, stop: CancellationToken) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(SWITCH_INTERVAL) => {}
            }
            let enabled = switch_is_on(&services).await;
            vault.set_enabled(enabled);
            if !enabled && !vault.is_empty() {
                let reports = vault.wipe_all(WipeReason::Disabled);
                emit_wipes(&services, &reports).await;
            }
        }
    });
}

/// Runs the housekeeping every [`VACUUM_INTERVAL`] until `stop`.
pub fn spawn_vacuum(
    services: Services,
    vault: &'static EphemeralVault,
    active: ActiveSessions,
    stop: CancellationToken,
) {
    spawn_switch_watch(services.clone(), vault, stop.clone());
    tokio::spawn(async move {
        let mut summary_at = Instant::now();
        loop {
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(VACUUM_INTERVAL) => {}
            }
            // What is due without the database comes first (the switch, expiry, unclaimed
            // cells), so that a slow database cannot hold a wipe back
            let enabled = switch_is_on(&services).await;
            let local = Round {
                enabled,
                ..Round::default()
            };
            let reports = local.run_local(vault, &active, UNCLAIMED_GRACE);
            emit_wipes(&services, &reports).await;
            if vault.is_empty() {
                continue;
            }
            let round = gather(&services, vault, enabled).await;
            let reports = round.run_database_facts(vault);
            emit_wipes(&services, &reports).await;
            if summary_at.elapsed() >= SUMMARY_INTERVAL {
                summary_at = Instant::now();
                summarise(&services, vault).await;
            }
        }
    });
}

/// Wipes what is left when the node stops, after the cleanups of its sessions
/// have finished.
pub async fn wipe_for_stop(services: &Services, vault: &EphemeralVault) {
    let reports = vault.wipe_all(WipeReason::NodeStop);
    emit_wipes(services, &reports).await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
pub(crate) mod tests;
