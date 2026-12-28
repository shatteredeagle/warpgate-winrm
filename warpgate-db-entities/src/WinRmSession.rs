use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{ExprTrait, Query};
use sea_orm::{Condition, Set};
use time::OffsetDateTime;
use warpgate_common::{NodeId, TargetId, TargetSessionId, UserId, UserSessionId, WarpgateError};

/// Cluster-wide claim on a WinRM correlation key: the user session that
/// serves every connection of one client, whichever node receives it.
///
/// Per-node liveness is in `winrm_session_presence`, not here. Denial and
/// abandonment are read from the parent `user_sessions` row: ended, or
/// deleted while provisional.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "winrm_sessions")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "String(StringLen::N(255))"
    )]
    pub key: String,
    pub user_session_id: UserSessionId,
    pub created: OffsetDateTime,
    /// `None` while admission is pending.
    pub target_session_id: Option<TargetSessionId>,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    UserSession,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            // No FK: a deleted parent is how waiting nodes detect an abandoned claim.
            Self::UserSession => Entity::belongs_to(super::UserSession::Entity)
                .from(Column::UserSessionId)
                .to(super::UserSession::Column::Id)
                .into(),
        }
    }
}

impl Related<super::UserSession::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::UserSession.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

/// Ids, not names, so a rename doesn't split a live session. `credential`
/// names the transport credential the session was admitted for, so another
/// credential of the same user from the same address gets a session of its own.
pub fn key(user_id: UserId, target_id: TargetId, ip: &str, credential: &str) -> String {
    format!("{user_id}|{target_id}|{ip}|{credential}")
}

pub async fn find_with_parent(
    db: &impl ConnectionTrait,
    key: &str,
) -> Result<Option<(Model, Option<super::UserSession::Model>)>, WarpgateError> {
    Ok(Entity::find_by_id(key)
        .find_also_related(super::UserSession::Entity)
        .one(db)
        .await?)
}

pub enum Claim {
    Won,
    Lost(Model),
}

/// `replacing` is a claim the caller has inspected and found stale. Its
/// deletion is scoped to that session id so a concurrent fresh claim survives.
///
/// `created` is stored in whole seconds, cut down, on every engine: MySQL keeps
/// whole seconds and rounds, which could date a claim up to half a second
/// after it was made, and so make an aged claim of the caller's own read as
/// younger than its age limit.
///
/// The winner is the row that is there afterwards: rows affected says nothing
/// about who won, because the insert is a self-assigning upsert.
pub async fn claim(
    db: &impl ConnectionTrait,
    key: &str,
    user_session_id: UserSessionId,
    created: OffsetDateTime,
    replacing: Option<UserSessionId>,
) -> Result<Claim, WarpgateError> {
    if let Some(stale) = replacing {
        release(db, key, stale).await?;
    }

    crate::insert_unless_exists(
        ActiveModel {
            key: Set(key.to_owned()),
            user_session_id: Set(user_session_id),
            created: Set(created.replace_nanosecond(0).unwrap_or(created)),
            target_session_id: Set(None),
        },
        [Column::Key],
    )
    .try_insert()
    .exec_without_returning(db)
    .await?;

    let row = Entity::find_by_id(key)
        .one(db)
        .await?
        .ok_or_else(|| WarpgateError::InconsistentState("WinRM session claim not found".into()))?;
    if row.user_session_id == user_session_id {
        Ok(Claim::Won)
    } else {
        Ok(Claim::Lost(row))
    }
}

/// No-op if the claim has been replaced since.
pub async fn admit(
    db: &impl ConnectionTrait,
    key: &str,
    user_session_id: UserSessionId,
    target_session_id: TargetSessionId,
) -> Result<(), WarpgateError> {
    Entity::update_many()
        .col_expr(Column::TargetSessionId, Expr::value(target_session_id))
        .filter(Column::Key.eq(key))
        .filter(Column::UserSessionId.eq(user_session_id))
        .exec(db)
        .await?;
    Ok(())
}

/// Deletes the claim of `user_session_id` on `key`. Nothing is deleted if the
/// claim has been replaced, which is fine.
pub async fn release(
    db: &impl ConnectionTrait,
    key: &str,
    user_session_id: UserSessionId,
) -> Result<(), WarpgateError> {
    Entity::delete_many()
        .filter(Column::Key.eq(key))
        .filter(Column::UserSessionId.eq(user_session_id))
        .exec(db)
        .await?;
    Ok(())
}

/// Whether `session` ended leaving shells that no node has claimed for
/// cleanup yet: rows it used last, not detached, not expired.
pub async fn owes_shells(
    db: &impl ConnectionTrait,
    session: UserSessionId,
) -> Result<bool, WarpgateError> {
    Ok(super::WinRmShell::Entity::find()
        .filter(super::WinRmShell::of_session(session))
        .filter(super::WinRmShell::Column::CleanupClaimedAt.is_null())
        .one(db)
        .await?
        .is_some())
}

/// Deletes the claims whose session ended before `ended` or does not exist any
/// more, except that a claim whose session ended after `held` and left shells
/// that nobody has claimed yet stays (it is the refusal that keeps the client
/// from taking those shells along, see `owes_shells`). The claim of a session
/// that is open is never deleted, however old: the session keeps running past
/// its maximum age, and a kill or the loss of its node must still be
/// refused. It never ends a session.
pub async fn sweep(
    db: &impl ConnectionTrait,
    ended: OffsetDateTime,
    held: OffsetDateTime,
) -> Result<u64, WarpgateError> {
    // the sessions that are open or ended after `cutoff`
    let alive = |cutoff| {
        Query::select()
            .column(super::UserSession::Column::Id)
            .from(super::UserSession::Entity)
            .and_where(
                Expr::col(super::UserSession::Column::Ended)
                    .is_null()
                    .or(Expr::col(super::UserSession::Column::Ended).gt(cutoff)),
            )
            .to_owned()
    };
    // a NULL in the list would make `NOT IN` match nothing
    let owing = Query::select()
        .column(super::WinRmShell::Column::LastSessionId)
        .from(super::WinRmShell::Entity)
        .and_where(Expr::col(super::WinRmShell::Column::LastSessionId).is_not_null())
        .and_where(Expr::col(super::WinRmShell::Column::CleanupClaimedAt).is_null())
        .and_where(Expr::col(super::WinRmShell::Column::Detached).eq(false))
        .and_where(
            Expr::col(super::WinRmShell::Column::ExpiresAt).gt(OffsetDateTime::now_utc()),
        )
        .to_owned();
    Ok(Entity::delete_many()
        .filter(
            Condition::all()
                .add(Column::UserSessionId.not_in_subquery(alive(ended)))
                .add(
                    Condition::any()
                        .add(Column::UserSessionId.not_in_subquery(alive(held)))
                        .add(Column::UserSessionId.not_in_subquery(owing)),
                ),
        )
        .exec(db)
        .await?
        .rows_affected)
}

/// The joiner's transaction (and the owner's own, while it is ending the
/// session): under the lock of the parent session row, `claimant` must still
/// be open and still hold the claim on `key`; if so, `node` records its
/// presence at once. Returns whether the session can be joined. Both sides of
/// the race against [`end`] take the same lock first, so whichever comes second
/// sees the other's committed effect.
pub async fn join(
    db: &DatabaseConnection,
    key: &str,
    claimant: UserSessionId,
    node: NodeId,
    now: OffsetDateTime,
) -> Result<bool, WarpgateError> {
    retried(|| async {
        let transaction = crate::begin_write(db).await?;
        let parent = super::UserSession::lock_for_update(&transaction, claimant).await?;
        let open = parent.is_some_and(|parent| parent.ended.is_none());
        let claimed = open
            && Entity::find_by_id(key)
                .one(&transaction)
                .await?
                .is_some_and(|row| row.user_session_id == claimant);
        if claimed {
            super::WinRmSessionPresence::touch(&transaction, claimant, node, now).await?;
        }
        transaction.commit().await?;
        Ok(claimed)
    })
    .await
}

/// What the end of a session does to the rows of its shells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shells {
    /// Claims them for cleanup by this node
    Claim(NodeId),
    /// Lets them go, to be used by the next session of the user
    Release,
}

/// What [`end`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Ending {
    /// The claim and the presence rows are gone and the shells were dealt with
    Ended,
    /// Another node has been in the session since `foreign_since`, or
    /// `still_unused` says the session is in use again: nothing was changed
    Kept,
}

/// The owner's end of its idle session, in one short transaction under the
/// lock of the parent row: deletes the claim of `claimant` on `key` (if the
/// session has one), deletes every presence row of the session and runs
/// the claim or release of the session's shells (`shells`) before it commits. The
/// session is kept if a node other than `owner` was present after
/// `foreign_since`, or if `still_unused` is false when the lock is held.
///
/// Nothing slow may run inside: the transaction holds the write lock of
/// SQLite and the parent row on the other engines.
pub async fn end(
    db: &DatabaseConnection,
    key: Option<&str>,
    claimant: UserSessionId,
    owner: NodeId,
    foreign_since: OffsetDateTime,
    still_unused: impl Fn() -> bool,
    shells: Shells,
) -> Result<Ending, WarpgateError> {
    retried(|| async {
        let transaction = crate::begin_write(db).await?;
        super::UserSession::lock_for_update(&transaction, claimant).await?;
        let kept = !still_unused()
            || super::WinRmSessionPresence::fresh_elsewhere(
                &transaction,
                claimant,
                owner,
                foreign_since,
            )
            .await?
                > 0;
        if kept {
            transaction.rollback().await?;
            return Ok(Ending::Kept);
        }
        if let Some(key) = key {
            release(&transaction, key, claimant).await?;
        }
        super::WinRmSessionPresence::delete_session(&transaction, claimant).await?;
        match shells {
            Shells::Claim(node) => super::WinRmShell::claim_rows(&transaction, node, claimant).await?,
            Shells::Release => super::WinRmShell::release_rows(&transaction, claimant).await?,
        };
        transaction.commit().await?;
        Ok(Ending::Ended)
    })
    .await
}

/// Runs a transaction again (up to three times) if the database picked it as
/// the victim of a deadlock or a serialization failure, or was busy.
async fn retried<T, Fut>(mut attempt: impl FnMut() -> Fut) -> Result<T, WarpgateError>
where
    Fut: Future<Output = Result<T, WarpgateError>>,
{
    let mut tries = 1;
    loop {
        match attempt().await {
            Err(error) if tries < 3 && is_contention(&error) => tries += 1,
            other => return other,
        }
    }
}

/// Deadlock (PostgreSQL `40P01`, MySQL `40001`), serialization failure
/// (`40001`) or lock wait (MySQL 1205, SQLite busy or locked), as the driver
/// reports it.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
fn is_contention(error: &WarpgateError) -> bool {
    use std::ops::Deref;

    let WarpgateError::DatabaseError(
        sea_orm::DbErr::Exec(sea_orm::RuntimeErr::SqlxError(error))
        | sea_orm::DbErr::Query(sea_orm::RuntimeErr::SqlxError(error)),
    ) = error
    else {
        return false;
    };
    let sqlx::Error::Database(error) = error.deref() else {
        return false;
    };
    let code = error.code().unwrap_or_default();
    // SQLite's codes are numbers, whose low byte is the primary code (5 busy, 6 locked)
    let sqlite = code.parse::<u32>().is_ok_and(|code| matches!(code & 0xff, 5 | 6));
    sqlite
        || matches!(code.deref(), "40P01" | "40001")
        || error.message().starts_with("Lock wait timeout exceeded")
}

#[cfg(not(any(feature = "postgres", feature = "mysql", feature = "sqlite")))]
fn is_contention(_error: &WarpgateError) -> bool {
    false
}
