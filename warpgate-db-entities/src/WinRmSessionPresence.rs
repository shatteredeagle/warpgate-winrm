use sea_orm::entity::prelude::*;
use sea_orm::sea_query::OnConflict;
use sea_orm::Set;
use time::OffsetDateTime;
use warpgate_common::{NodeId, UserSessionId, WarpgateError};

/// A node's last sign of life in a WinRM user session. A node other than the
/// session's owner writes its row while it has connections in the session
/// (and once more when the last one closes), so the owner can tell whether
/// another node is still using it. The row is not deleted when the node's
/// connections are gone: it ages out, is removed by the owner's end of the
/// session, or by the sweep.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "winrm_session_presence")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_session_id: UserSessionId,
    #[sea_orm(primary_key, auto_increment = false)]
    pub node_id: NodeId,
    pub last_active: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    UserSession,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            // No FK: rows of a deleted session are removed by the nodes' sweep.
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

/// Records that `node` was in `session` at `now`.
pub async fn touch(
    db: &impl ConnectionTrait,
    session: UserSessionId,
    node: NodeId,
    now: OffsetDateTime,
) -> Result<(), WarpgateError> {
    touch_many(db, node, &[session], now).await
}

/// [`touch`] for every one of `sessions`, in one statement.
pub async fn touch_many(
    db: &impl ConnectionTrait,
    node: NodeId,
    sessions: &[UserSessionId],
    now: OffsetDateTime,
) -> Result<(), WarpgateError> {
    if sessions.is_empty() {
        return Ok(());
    }
    Entity::insert_many(sessions.iter().map(|session| ActiveModel {
        user_session_id: Set(*session),
        node_id: Set(node),
        last_active: Set(now),
    }))
    .on_conflict(
        OnConflict::columns([Column::UserSessionId, Column::NodeId])
            .update_column(Column::LastActive)
            .to_owned(),
    )
    .exec_without_returning(db)
    .await?;
    Ok(())
}

/// How many nodes other than `except` were in `session` after `since`.
pub async fn fresh_elsewhere(
    db: &impl ConnectionTrait,
    session: UserSessionId,
    except: NodeId,
    since: OffsetDateTime,
) -> Result<u64, WarpgateError> {
    Ok(Entity::find()
        .filter(Column::UserSessionId.eq(session))
        .filter(Column::NodeId.ne(except))
        .filter(Column::LastActive.gt(since))
        .count(db)
        .await?)
}

/// Deletes every row of `session`.
pub async fn delete_session(
    db: &impl ConnectionTrait,
    session: UserSessionId,
) -> Result<u64, WarpgateError> {
    Ok(Entity::delete_many()
        .filter(Column::UserSessionId.eq(session))
        .exec(db)
        .await?
        .rows_affected)
}

/// Deletes the row of `node` in `session`.
pub async fn delete(
    db: &impl ConnectionTrait,
    session: UserSessionId,
    node: NodeId,
) -> Result<(), WarpgateError> {
    Entity::delete_many()
        .filter(Column::UserSessionId.eq(session))
        .filter(Column::NodeId.eq(node))
        .exec(db)
        .await?;
    Ok(())
}

/// Deletes the rows that have not been written since `before`: those of
/// sessions that ended from outside and of nodes that are gone.
pub async fn sweep(
    db: &impl ConnectionTrait,
    before: OffsetDateTime,
) -> Result<u64, WarpgateError> {
    Ok(Entity::delete_many()
        .filter(Column::LastActive.lt(before))
        .exec(db)
        .await?
        .rows_affected)
}
