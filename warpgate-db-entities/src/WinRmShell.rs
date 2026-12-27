use sea_orm::entity::prelude::*;
use sea_orm::Condition;
use sea_orm::sea_query::Expr;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{NodeId, TargetId, UserId, UserSessionId};

/// A persistent WinRM shell on a target, owned by a user. Shells outlive the
/// session that created them and are closed on the target by whichever node
/// claims the row for cleanup.
///
/// No FKs to users or targets: deleting either must not be blocked. The rows of
/// a deleted target are removed with it, those of a deleted user are handed to
/// the nodes with [`owe_close`].
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "winrm_shells")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: UserId,
    #[sea_orm(primary_key, auto_increment = false)]
    pub target_id: TargetId,
    /// Upper-cased GUID
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "String(StringLen::N(64))"
    )]
    pub shell_id: String,
    pub created: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub last_session_id: Option<UserSessionId>,
    pub detached: bool,
    #[sea_orm(column_type = "Text", nullable)]
    pub resource_uri: Option<String>,
    /// Windows refuses `Delete` without the creator's `SessionId`.
    pub client_session_id: Option<String>,
    pub cleanup_node_id: Option<NodeId>,
    pub cleanup_claimed_at: Option<OffsetDateTime>,
    /// The shell was made with a credential that the user supplied for the
    /// connection and that only memory held. Once that is gone nothing can
    /// close the shell, so no node connects to the target for it: the sweeper
    /// reports it and drops the row.
    pub needs_credential: bool,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

/// The claimer of a row that is owed a close but that no node has taken yet.
/// No node has this id.
pub const OWED: NodeId = NodeId(Uuid::nil());

/// Marks every shell of `user` that is not being cleaned up as owed a close:
/// the row is claimed by [`OWED`], long ago, so that it reads as unknown to the
/// user's sessions and the next sweep of any node takes it over, closes the
/// shell on the target and deletes the row. Detached shells are included.
pub async fn owe_close(db: &impl ConnectionTrait, user: UserId) -> Result<u64, DbErr> {
    Ok(Entity::update_many()
        .col_expr(Column::CleanupNodeId, Expr::value(OWED))
        .col_expr(
            Column::CleanupClaimedAt,
            Expr::value(OffsetDateTime::UNIX_EPOCH + time::Duration::days(1)),
        )
        .filter(Column::UserId.eq(user))
        .filter(Column::CleanupClaimedAt.is_null())
        .exec(db)
        .await?
        .rows_affected)
}

/// The rows of `session` that a cleanup takes: in use by it, not detached, not
/// expired.
pub fn of_session(session: UserSessionId) -> Condition {
    Condition::all()
        .add(Column::LastSessionId.eq(session))
        .add(Column::Detached.eq(false))
        .add(Column::ExpiresAt.gt(OffsetDateTime::now_utc()))
}

/// Lets go of every row of `session` that nobody is cleaning up: a claimed row
/// keeps its session, which is what finds it again if the claimer dies.
pub async fn release_rows(
    db: &impl ConnectionTrait,
    session: UserSessionId,
) -> Result<u64, DbErr> {
    Ok(Entity::update_many()
        .col_expr(
            Column::LastSessionId,
            Expr::value(Option::<UserSessionId>::None),
        )
        .filter(Column::LastSessionId.eq(session))
        .filter(Column::CleanupClaimedAt.is_null())
        .exec(db)
        .await?
        .rows_affected)
}

/// Claims every row of `session` for `node` that nobody has claimed yet.
pub async fn claim_rows(
    db: &impl ConnectionTrait,
    node: NodeId,
    session: UserSessionId,
) -> Result<u64, DbErr> {
    Ok(Entity::update_many()
        .col_expr(Column::CleanupNodeId, Expr::value(node))
        .col_expr(
            Column::CleanupClaimedAt,
            Expr::value(OffsetDateTime::now_utc()),
        )
        .filter(of_session(session))
        .filter(Column::CleanupClaimedAt.is_null())
        .exec(db)
        .await?
        .rows_affected)
}
