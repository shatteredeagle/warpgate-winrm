//! The rows of shells that a session leaves behind, claimed for cleanup.
//!
//! A shell is cleaned up by one node. The node claims the row with a
//! conditional update, closes the shell on the target, and deletes the row. A
//! claimed row is not owned by anyone while the claim stands (reads treat it as
//! unknown), so nothing attaches to a shell that is being torn down. A node that
//! died between the claim and the delete leaves a claim that another node takes
//! over with [`DbState::reclaim`], once the claim is older than the cutoff.
//!
//! Cleanup is at least once: a slow first claimer and a reclaim can both send
//! `Delete`. The second finds the shell gone, which counts as closed.

use sea_orm::sea_query::{Expr, Query};
use sea_orm::{
    ColumnTrait, Condition, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect,
};
use time::OffsetDateTime;
use tokio::time::Instant;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::{NodeId, UserSessionId};
use warpgate_db_entities::{UserSession, WinRmShell};

use super::{DbState, Shared};
use crate::shells::AttachedShell;
use crate::state::{ShellOwner, StateFailed};

/// What this node saw of failed closes of one shell.
pub(super) struct Failures {
    pub(super) count: u32,
    pub(super) retry_at: Instant,
}

/// A claim that its claimer never finished.
pub struct StaleClaim {
    pub shell: AttachedShell,
    /// The node that made the claim
    pub node: NodeId,
    /// The session that last used the shell, if the row still names one
    pub session: Option<Uuid>,
}

impl From<WinRmShell::Model> for AttachedShell {
    fn from(row: WinRmShell::Model) -> Self {
        Self {
            user: row.user_id,
            target: row.target_id,
            shell_id: row.shell_id,
            resource_uri: row.resource_uri,
            client_session_id: row.client_session_id,
            commands: Vec::new(),
            needs_credential: row.needs_credential,
        }
    }
}

impl AttachedShell {
    fn state_key(&self) -> super::Key {
        Shared::key(
            ShellOwner {
                user: self.user,
                target: self.target,
            },
            &self.shell_id,
        )
    }
}

fn of_shell(shell: &AttachedShell) -> Condition {
    Shared::row(
        ShellOwner {
            user: shell.user,
            target: shell.target,
        },
        &shell.shell_id,
    )
}

impl Shared {
    /// The commands this node saw running in `shells`.
    fn with_commands(&self, mut shells: Vec<AttachedShell>) -> Vec<AttachedShell> {
        let commands = super::locked(&self.commands);
        for shell in &mut shells {
            let key = Self::key(
                ShellOwner {
                    user: shell.user,
                    target: shell.target,
                },
                &shell.shell_id,
            );
            if let Some(known) = commands.get(&key) {
                shell.commands = known.iter().cloned().collect();
            }
        }
        shells
    }

    fn forget_all(&self, shells: &[AttachedShell]) {
        for shell in shells {
            self.forget(&Self::key(
                ShellOwner {
                    user: shell.user,
                    target: shell.target,
                },
                &shell.shell_id,
            ));
        }
    }
}

impl DbState {
    /// The session ended by itself and shells are not cleaned up for that:
    /// every row of the session is let go, to be used by the next session of
    /// the user. Returns how many rows were released.
    pub async fn release_session(&self, session: Uuid) -> Result<u64, StateFailed> {
        let shared = &self.shared;
        let released = shared
            .retried(|| async {
                WinRmShell::release_rows(&shared.db, UserSessionId(session)).await
            })
            .await?;
        locked_clear(shared);
        Ok(released)
    }

    /// Drops what this node remembers of who owns which shell, after rows were
    /// changed in a transaction of the caller's.
    pub(crate) fn forget_owners(&self) {
        locked_clear(&self.shared);
    }

    /// Claims every row of `session` for `node` in one statement (the end of a
    /// session that ended by itself, where the claim is part of the end).
    pub async fn claim_session(&self, node: NodeId, session: Uuid) -> Result<u64, StateFailed> {
        let shared = &self.shared;
        let claimed = shared
            .retried(|| async {
                WinRmShell::claim_rows(&shared.db, node, UserSessionId(session)).await
            })
            .await?;
        // the ownership caches of this node must not trust the rows any more
        locked_clear(shared);
        Ok(claimed)
    }

    /// The rows that `node` holds a claim on and that were last used by
    /// `session`.
    pub async fn claimed_by(
        &self,
        node: NodeId,
        session: Uuid,
    ) -> Result<Vec<AttachedShell>, StateFailed> {
        let shared = &self.shared;
        let rows = shared
            .retried(|| async {
                WinRmShell::Entity::find()
                    .filter(WinRmShell::Column::LastSessionId.eq(UserSessionId(session)))
                    .filter(WinRmShell::Column::CleanupNodeId.eq(node))
                    .filter(WinRmShell::Column::CleanupClaimedAt.is_not_null())
                    .order_by_asc(WinRmShell::Column::Created)
                    .all(&shared.db)
                    .await
            })
            .await?;
        Ok(shared.with_commands(rows.into_iter().map(Into::into).collect()))
    }

    /// Claims the unclaimed rows of `session` for `node`, one by one. A row
    /// that another node claimed first is not returned, so that exactly one
    /// node closes each shell.
    pub async fn claim_unclaimed(
        &self,
        node: NodeId,
        session: Uuid,
    ) -> Result<Vec<AttachedShell>, StateFailed> {
        let shared = &self.shared;
        let rows = shared
            .retried(|| async {
                WinRmShell::Entity::find()
                    .filter(WinRmShell::of_session(UserSessionId(session)))
                    .filter(WinRmShell::Column::CleanupClaimedAt.is_null())
                    .order_by_asc(WinRmShell::Column::Created)
                    .all(&shared.db)
                    .await
            })
            .await?;
        let mut claimed = Vec::new();
        for shell in rows.into_iter().map(AttachedShell::from) {
            let now = OffsetDateTime::now_utc();
            let done = shared
                .retried_claim(
                    || async {
                        // the conditions of the listing again: a shell that was detached
                        // or has expired since is not taken
                        WinRmShell::Entity::update_many()
                            .col_expr(WinRmShell::Column::CleanupNodeId, Expr::value(node))
                            .col_expr(WinRmShell::Column::CleanupClaimedAt, Expr::value(now))
                            .filter(of_shell(&shell))
                            .filter(WinRmShell::of_session(UserSessionId(session)))
                            .filter(WinRmShell::Column::CleanupClaimedAt.is_null())
                            .exec(&shared.db)
                            .await
                            .map(|done| done.rows_affected)
                    },
                    || async {
                        WinRmShell::Entity::find()
                            .filter(of_shell(&shell))
                            .filter(WinRmShell::Column::LastSessionId.eq(UserSessionId(session)))
                            .filter(WinRmShell::Column::CleanupNodeId.eq(node))
                            .filter(WinRmShell::Column::CleanupClaimedAt.is_not_null())
                            .count(&shared.db)
                            .await
                            .map(|found| found == 1)
                    },
                )
                .await?;
            if done {
                claimed.push(shell);
            }
        }
        let claimed = shared.with_commands(claimed);
        shared.forget_all(&claimed);
        Ok(claimed)
    }

    /// Takes over a claim that `previous` made before `cutoff` and never
    /// finished. A compare and swap on the node and the time of the old claim:
    /// of several nodes that try, one wins, and a claim that was renewed or
    /// finished in the meantime is left alone.
    pub async fn reclaim(
        &self,
        node: NodeId,
        shell: &AttachedShell,
        previous: NodeId,
        cutoff: OffsetDateTime,
    ) -> Result<bool, StateFailed> {
        let shared = &self.shared;
        let now = OffsetDateTime::now_utc();
        shared
            .retried_claim(
                || async {
                    WinRmShell::Entity::update_many()
                        .col_expr(WinRmShell::Column::CleanupNodeId, Expr::value(node))
                        .col_expr(WinRmShell::Column::CleanupClaimedAt, Expr::value(now))
                        .filter(of_shell(shell))
                        .filter(WinRmShell::Column::CleanupNodeId.eq(previous))
                        .filter(WinRmShell::Column::CleanupClaimedAt.lt(cutoff))
                        .exec(&shared.db)
                        .await
                        .map(|done| done.rows_affected)
                },
                // the claim made before the cutoff is gone: ours is newer than it
                || async {
                    WinRmShell::Entity::find()
                        .filter(of_shell(shell))
                        .filter(WinRmShell::Column::CleanupNodeId.eq(node))
                        .filter(WinRmShell::Column::CleanupClaimedAt.gte(cutoff))
                        .count(&shared.db)
                        .await
                        .map(|found| found == 1)
                },
            )
            .await
    }

    /// Renews the claims `node` holds on `shells`, so that they count as made
    /// now: a claim that waited for its turn is not taken over by a peer.
    pub async fn renew_claims(&self, node: NodeId, shells: &[AttachedShell]) {
        let shared = &self.shared;
        let now = OffsetDateTime::now_utc();
        for shell in shells {
            let renewed = shared
                .retried(|| async {
                    WinRmShell::Entity::update_many()
                        .col_expr(WinRmShell::Column::CleanupClaimedAt, Expr::value(now))
                        .filter(of_shell(shell))
                        .filter(WinRmShell::Column::CleanupNodeId.eq(node))
                        .exec(&shared.db)
                        .await
                        .map(drop)
                })
                .await;
            if renewed.is_err() {
                warn!(shell = %shell.shell_id, "A claim on a WinRM shell could not be renewed");
            }
        }
    }

    /// Keeps the row of a shell that could not be closed for another try: a row
    /// that is owed a close goes back to being owed, any other stays claimed by
    /// `node` as of now, so that the sweeper of some node takes it over once the
    /// claim is old enough.
    pub async fn keep_for_retry(
        &self,
        node: NodeId,
        shell: &AttachedShell,
        owed: bool,
    ) -> Result<(), StateFailed> {
        let shared = &self.shared;
        let (claimer, at) = if owed {
            (
                WinRmShell::OWED,
                OffsetDateTime::UNIX_EPOCH + time::Duration::days(1),
            )
        } else {
            (node, OffsetDateTime::now_utc())
        };
        shared
            .retried(|| async {
                WinRmShell::Entity::update_many()
                    .col_expr(WinRmShell::Column::CleanupNodeId, Expr::value(claimer))
                    .col_expr(WinRmShell::Column::CleanupClaimedAt, Expr::value(at))
                    .filter(of_shell(shell))
                    .filter(WinRmShell::Column::CleanupNodeId.eq(node))
                    .exec(&shared.db)
                    .await
                    .map(drop)
            })
            .await
    }

    /// Notes that closing `shell` did not succeed on this node; returns how
    /// many times the target refused it. `counted` is false for a try that the
    /// target never answered: the shell is then only marked as tried, with a
    /// pause that does not grow. The pause before the next try grows with the count.
    pub fn note_failure(&self, shell: &AttachedShell, counted: bool) -> u32 {
        let shared = &self.shared;
        let key = shell.state_key();
        let mut failures = super::locked(&shared.failures);
        if failures.len() >= super::TABLE_LIMIT {
            failures.clear();
        }
        let entry = failures.entry(key).or_insert(Failures {
            count: 0,
            retry_at: Instant::now(),
        });
        if counted {
            entry.count += 1;
        }
        entry.retry_at = Instant::now() + shared.timings.retry_pause * entry.count.max(1);
        entry.count
    }

    /// Whether a close of `shell` has already failed on this node. Shells that
    /// were never tried go first, so that one that never answers cannot keep
    /// the others out of the time of a pass.
    pub fn was_tried(&self, shell: &AttachedShell) -> bool {
        super::locked(&self.shared.failures).contains_key(&shell.state_key())
    }

    /// Whether the pause after the last failed close of `shell` is over.
    pub fn retry_due(&self, shell: &AttachedShell) -> bool {
        super::locked(&self.shared.failures)
            .get(&shell.state_key())
            .is_none_or(|failures| failures.retry_at <= Instant::now())
    }

    /// Forgets the failed closes of `shell`.
    pub fn forget_failures(&self, shell: &AttachedShell) {
        super::locked(&self.shared.failures).remove(&shell.state_key());
    }

    /// The sessions that ended before `ended_before` (or whose row is gone) and
    /// that last used a shell nobody has claimed: not detached, not expired.
    /// In the order of the session ids, so that a long list is worked off from
    /// the front, and the ones that were claimed drop out of the next listing.
    pub async fn ended_sessions_with_shells(
        &self,
        ended_before: OffsetDateTime,
        limit: u64,
    ) -> Result<Vec<Uuid>, StateFailed> {
        self.ended_sessions_listing(ended_before, limit, false)
            .await
    }

    /// [`Self::ended_sessions_with_shells`] for the rows that only a credential held in
    /// memory could close.
    pub async fn ended_sessions_needing_credential(
        &self,
        ended_before: OffsetDateTime,
        limit: u64,
    ) -> Result<Vec<Uuid>, StateFailed> {
        self.ended_sessions_listing(ended_before, limit, true).await
    }

    async fn ended_sessions_listing(
        &self,
        ended_before: OffsetDateTime,
        limit: u64,
        needs_credential: bool,
    ) -> Result<Vec<Uuid>, StateFailed> {
        let shared = &self.shared;
        let sessions = shared
            .retried(|| async {
                let still_needed = Query::select()
                    .column(UserSession::Column::Id)
                    .from(UserSession::Entity)
                    .cond_where(
                        Condition::any()
                            .add(UserSession::Column::Ended.is_null())
                            .add(UserSession::Column::Ended.gte(ended_before)),
                    )
                    .to_owned();
                WinRmShell::Entity::find()
                    .select_only()
                    .column(WinRmShell::Column::LastSessionId)
                    .distinct()
                    .filter(WinRmShell::Column::LastSessionId.is_not_null())
                    .filter(WinRmShell::Column::LastSessionId.not_in_subquery(still_needed))
                    .filter(WinRmShell::Column::Detached.eq(false))
                    .filter(WinRmShell::Column::NeedsCredential.eq(needs_credential))
                    .filter(WinRmShell::Column::ExpiresAt.gt(OffsetDateTime::now_utc()))
                    .filter(WinRmShell::Column::CleanupClaimedAt.is_null())
                    .order_by_asc(WinRmShell::Column::LastSessionId)
                    .limit(limit)
                    .into_tuple::<Option<UserSessionId>>()
                    .all(&shared.db)
                    .await
            })
            .await?;
        Ok(sessions.into_iter().flatten().map(|id| id.0).collect())
    }

    /// The claims that were made before `cutoff` and never finished, oldest
    /// first, whichever session the rows were last used by.
    pub async fn stale_claims(
        &self,
        cutoff: OffsetDateTime,
        limit: u64,
    ) -> Result<Vec<StaleClaim>, StateFailed> {
        let shared = &self.shared;
        let rows = shared
            .retried(|| async {
                WinRmShell::Entity::find()
                    .filter(WinRmShell::Column::CleanupNodeId.is_not_null())
                    .filter(WinRmShell::Column::CleanupClaimedAt.lt(cutoff))
                    .filter(WinRmShell::Column::ExpiresAt.gt(OffsetDateTime::now_utc()))
                    .order_by_asc(WinRmShell::Column::CleanupClaimedAt)
                    .limit(limit)
                    .all(&shared.db)
                    .await
            })
            .await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                Some(StaleClaim {
                    node: row.cleanup_node_id?,
                    session: row.last_session_id.map(|id| id.0),
                    shell: AttachedShell::from(row),
                })
            })
            .collect())
    }

    /// Deletes the rows that expired before `cutoff`. The target dropped those
    /// shells on its own, and nothing reads an expired row.
    pub async fn delete_expired(&self, cutoff: OffsetDateTime) -> Result<u64, StateFailed> {
        let shared = &self.shared;
        shared
            .retried(|| async {
                WinRmShell::Entity::delete_many()
                    .filter(WinRmShell::Column::ExpiresAt.lt(cutoff))
                    .exec(&shared.db)
                    .await
                    .map(|done| done.rows_affected)
            })
            .await
    }

    /// Removes the row of a shell that `node` closed.
    pub async fn finish_cleanup(
        &self,
        node: NodeId,
        shell: &AttachedShell,
    ) -> Result<(), StateFailed> {
        let shared = &self.shared;
        shared.forget_all(std::slice::from_ref(shell));
        self.forget_failures(shell);
        shared
            .retried(|| async {
                WinRmShell::Entity::delete_many()
                    .filter(of_shell(shell))
                    .filter(WinRmShell::Column::CleanupNodeId.eq(node))
                    .exec(&shared.db)
                    .await
                    .map(drop)
            })
            .await
    }
}

fn locked_clear(shared: &Shared) {
    super::locked(&shared.owned).clear();
}
