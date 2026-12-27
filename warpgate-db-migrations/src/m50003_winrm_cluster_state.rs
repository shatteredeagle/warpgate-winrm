use sea_orm::Schema;
use sea_orm_migration::prelude::*;

/// No foreign keys: deleting a user or target must not be blocked by WinRM
/// state, and a claim whose parent session is gone is how waiting nodes
/// detect an abandoned admission.
pub mod winrm_session {
    use sea_orm::entity::prelude::*;
    use time::OffsetDateTime;
    use uuid::Uuid;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "winrm_sessions")]
    pub struct Model {
        #[sea_orm(
            primary_key,
            auto_increment = false,
            column_type = "String(StringLen::N(255))"
        )]
        pub key: String,
        pub user_session_id: Uuid,
        pub created: OffsetDateTime,
        pub target_session_id: Option<Uuid>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod winrm_session_presence {
    use sea_orm::entity::prelude::*;
    use time::OffsetDateTime;
    use uuid::Uuid;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "winrm_session_presence")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub user_session_id: Uuid,
        #[sea_orm(primary_key, auto_increment = false)]
        pub node_id: Uuid,
        pub last_active: OffsetDateTime,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod winrm_shell {
    use sea_orm::entity::prelude::*;
    use time::OffsetDateTime;
    use uuid::Uuid;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "winrm_shells")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub user_id: Uuid,
        #[sea_orm(primary_key, auto_increment = false)]
        pub target_id: Uuid,
        #[sea_orm(
            primary_key,
            auto_increment = false,
            column_type = "String(StringLen::N(64))"
        )]
        pub shell_id: String,
        pub created: OffsetDateTime,
        pub expires_at: OffsetDateTime,
        pub last_session_id: Option<Uuid>,
        pub detached: bool,
        #[sea_orm(column_type = "Text", nullable)]
        pub resource_uri: Option<String>,
        pub client_session_id: Option<String>,
        pub cleanup_node_id: Option<Uuid>,
        pub cleanup_claimed_at: Option<OffsetDateTime>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let schema = Schema::new(manager.get_database_backend());
        manager
            .create_table(schema.create_table_from_entity(winrm_session::Entity))
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_winrm_sessions_created")
                    .table(winrm_session::Entity)
                    .col(winrm_session::Column::Created)
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(schema.create_table_from_entity(winrm_session_presence::Entity))
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_winrm_session_presence_last_active")
                    .table(winrm_session_presence::Entity)
                    .col(winrm_session_presence::Column::LastActive)
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(schema.create_table_from_entity(winrm_shell::Entity))
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_winrm_shells_expires_at")
                    .table(winrm_shell::Entity)
                    .col(winrm_shell::Column::ExpiresAt)
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_winrm_shells_last_session_id")
                    .table(winrm_shell::Entity)
                    .col(winrm_shell::Column::LastSessionId)
                    .to_owned(),
            )
            .await?;
        // the lookup of an id that the asking user does not own
        manager
            .create_index(
                Index::create()
                    .name("idx_winrm_shells_shell_id")
                    .table(winrm_shell::Entity)
                    .col(winrm_shell::Column::ShellId)
                    .to_owned(),
            )
            .await?;
        // the sweep for claims that nobody finished
        manager
            .create_index(
                Index::create()
                    .name("idx_winrm_shells_cleanup_claimed_at")
                    .table(winrm_shell::Entity)
                    .col(winrm_shell::Column::CleanupClaimedAt)
                    .to_owned(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(winrm_shell::Entity).to_owned())
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(winrm_session_presence::Entity)
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(Table::drop().table(winrm_session::Entity).to_owned())
            .await
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::{
        ActiveModelTrait, ConnectionTrait, DatabaseConnection, EntityTrait, PaginatorTrait, Set,
        Statement,
    };
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;
    use warpgate_common::{NodeId, TargetId, TargetSessionId, UserId, UserSessionId};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::{UserSession, WinRmSession, WinRmSessionPresence, WinRmShell};

    use crate::test_db::TestDb;
    use crate::{migrate_database, migrate_database_down, migrate_database_up};

    /// Whole seconds: the narrowest timestamp precision of the supported engines
    fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc().replace_nanosecond(0).unwrap()
    }

    fn id() -> Uuid {
        Uuid::new_v4()
    }

    async fn table_exists(db: &DatabaseConnection, table: &str) -> bool {
        db.execute_unprepared(&format!("SELECT COUNT(*) FROM {table}"))
            .await
            .is_ok()
    }

    async fn index_names(db: &DatabaseConnection, table: &str) -> Vec<String> {
        let sql = match db.get_database_backend() {
            sea_orm::DbBackend::Sqlite => format!(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = '{table}' \
                 AND name LIKE 'idx_%'"
            ),
            sea_orm::DbBackend::Postgres => format!(
                "SELECT indexname AS name FROM pg_indexes WHERE tablename = '{table}' \
                 AND indexname LIKE 'idx_%'"
            ),
            _ => format!(
                "SELECT DISTINCT index_name AS name FROM information_schema.statistics \
                 WHERE table_schema = DATABASE() AND table_name = '{table}' \
                 AND index_name LIKE 'idx_%'"
            ),
        };
        let mut names = db
            .query_all_raw(Statement::from_string(db.get_database_backend(), sql))
            .await
            .unwrap()
            .iter()
            .map(|row| row.try_get::<String>("", "name").unwrap())
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    async fn insert_user_session(db: &DatabaseConnection) -> UserSessionId {
        let session = UserSession::ActiveModel {
            id: Set(UserSessionId(id())),
            username: Set(Some("alice".into())),
            user_id: Set(Some(UserId(id()))),
            remote_address: Set("10.0.0.1".into()),
            started: Set(now()),
            ended: Set(None),
            protocol: Set("WinRM".into()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
        };
        UserSession::Entity::insert(session.clone())
            .exec_without_returning(db)
            .await
            .unwrap();
        session.id.unwrap()
    }

    fn claim(key: &str, user_session_id: UserSessionId) -> WinRmSession::ActiveModel {
        WinRmSession::ActiveModel {
            key: Set(key.into()),
            user_session_id: Set(user_session_id),
            created: Set(now()),
            target_session_id: Set(None),
        }
    }

    fn presence(
        user_session_id: UserSessionId,
        node_id: NodeId,
    ) -> WinRmSessionPresence::ActiveModel {
        WinRmSessionPresence::ActiveModel {
            user_session_id: Set(user_session_id),
            node_id: Set(node_id),
            last_active: Set(now()),
        }
    }

    fn shell(user_id: UserId, target_id: TargetId, shell_id: &str) -> WinRmShell::ActiveModel {
        let created = now();
        WinRmShell::ActiveModel {
            user_id: Set(user_id),
            target_id: Set(target_id),
            shell_id: Set(shell_id.into()),
            created: Set(created),
            expires_at: Set(created + Duration::hours(1)),
            last_session_id: Set(None),
            detached: Set(false),
            resource_uri: Set(None),
            client_session_id: Set(None),
            cleanup_node_id: Set(None),
            cleanup_claimed_at: Set(None),
            needs_credential: Set(false),
        }
    }

    async fn check(db: &DatabaseConnection) {
        set_config_migration_values(ConfigMigrationValues::default());
        migrate_database(db).await.unwrap();

        // Claims: one per key, with the pending state and the admitted one
        let session = insert_user_session(db).await;
        let target_session = TargetSessionId(id());
        WinRmSession::Entity::insert(claim("k1", session))
            .exec_without_returning(db)
            .await
            .unwrap();
        let stored = WinRmSession::Entity::find_by_id("k1")
            .one(db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.user_session_id, session);
        assert_eq!(stored.target_session_id, None);

        let mut admitted: WinRmSession::ActiveModel = stored.clone().into();
        admitted.target_session_id = Set(Some(target_session));
        admitted.update(db).await.unwrap();
        let stored = WinRmSession::Entity::find_by_id("k1")
            .one(db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.target_session_id, Some(target_session));

        // A second claim on the same key is refused, from any session
        let other = insert_user_session(db).await;
        assert!(
            WinRmSession::Entity::insert(claim("k1", other))
                .exec_without_returning(db)
                .await
                .is_err()
        );
        assert!(
            WinRmSession::Entity::insert(claim("k1", session))
                .exec_without_returning(db)
                .await
                .is_err()
        );
        assert_eq!(
            WinRmSession::Entity::find_by_id("k1")
                .one(db)
                .await
                .unwrap()
                .unwrap()
                .user_session_id,
            session
        );

        // The longest key the column holds
        let long_key = "k".repeat(255);
        WinRmSession::Entity::insert(claim(&long_key, session))
            .exec_without_returning(db)
            .await
            .unwrap();
        assert!(
            WinRmSession::Entity::find_by_id(long_key)
                .one(db)
                .await
                .unwrap()
                .is_some()
        );

        // Presence: one row per (session, node)
        let (node_a, node_b) = (NodeId(id()), NodeId(id()));
        for node in [node_a, node_b] {
            WinRmSessionPresence::Entity::insert(presence(session, node))
                .exec_without_returning(db)
                .await
                .unwrap();
        }
        assert!(
            WinRmSessionPresence::Entity::insert(presence(session, node_a))
                .exec_without_returning(db)
                .await
                .is_err()
        );
        WinRmSessionPresence::Entity::insert(presence(other, node_a))
            .exec_without_returning(db)
            .await
            .unwrap();
        assert_eq!(
            WinRmSessionPresence::Entity::find()
                .count(db)
                .await
                .unwrap(),
            3
        );

        // Shells: keyed by (user, target, shell id), the id compared as given
        let (user_id, target_id) = (UserId(id()), TargetId(id()));
        let guid = "6F1D0C4E-5F50-4E0B-8E27-0C3D1D5A1B7A";
        let mut full = shell(user_id, target_id, guid);
        full.last_session_id = Set(Some(session));
        full.detached = Set(true);
        full.resource_uri = Set(Some(
            "http://schemas.microsoft.com/powershell/Microsoft.PowerShell".repeat(20),
        ));
        full.client_session_id = Set(Some("uuid:5C8E1C2A-0000-0000-0000-000000000000".into()));
        full.cleanup_node_id = Set(Some(node_a));
        full.cleanup_claimed_at = Set(Some(now()));
        WinRmShell::Entity::insert(full.clone())
            .exec_without_returning(db)
            .await
            .unwrap();
        let stored = WinRmShell::Entity::find_by_id((user_id, target_id, guid.to_owned()))
            .one(db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            stored,
            WinRmShell::Model {
                user_id,
                target_id,
                shell_id: guid.into(),
                created: full.created.clone().unwrap(),
                expires_at: full.expires_at.clone().unwrap(),
                last_session_id: Some(session),
                detached: true,
                resource_uri: full.resource_uri.clone().unwrap(),
                client_session_id: full.client_session_id.clone().unwrap(),
                cleanup_node_id: Some(node_a),
                cleanup_claimed_at: full.cleanup_claimed_at.clone().unwrap(),
                needs_credential: false,
            }
        );
        assert!(
            WinRmShell::Entity::insert(shell(user_id, target_id, guid))
                .exec_without_returning(db)
                .await
                .is_err()
        );
        // Same id on another target or for another user is another shell
        WinRmShell::Entity::insert(shell(user_id, TargetId(id()), guid))
            .exec_without_returning(db)
            .await
            .unwrap();
        WinRmShell::Entity::insert(shell(UserId(id()), target_id, guid))
            .exec_without_returning(db)
            .await
            .unwrap();
        // Optional columns default to unset
        let bare = WinRmShell::Entity::find()
            .all(db)
            .await
            .unwrap()
            .into_iter()
            .find(|row| row.cleanup_node_id.is_none())
            .unwrap();
        assert!(!bare.detached);
        assert_eq!(bare.resource_uri, None);
        assert_eq!(bare.client_session_id, None);
        assert_eq!(bare.cleanup_claimed_at, None);

        // Nothing here has a foreign key: deleting the parent session (or a
        // user, or a target) is not blocked and leaves the rows to their sweeps
        UserSession::Entity::delete_by_id(session)
            .exec(db)
            .await
            .unwrap();
        assert!(
            WinRmSession::Entity::find_by_id("k1")
                .one(db)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            WinRmSessionPresence::Entity::find()
                .count(db)
                .await
                .unwrap(),
            3
        );
        assert_eq!(WinRmShell::Entity::find().count(db).await.unwrap(), 3);

        // Rows go away one by one
        WinRmSession::Entity::delete_by_id("k1")
            .exec(db)
            .await
            .unwrap();
        assert_eq!(WinRmSession::Entity::find().count(db).await.unwrap(), 1);

        assert_eq!(
            index_names(db, "winrm_sessions").await,
            ["idx_winrm_sessions_created"]
        );
        assert_eq!(
            index_names(db, "winrm_session_presence").await,
            ["idx_winrm_session_presence_last_active"]
        );
        assert_eq!(
            index_names(db, "winrm_shells").await,
            [
                "idx_winrm_shells_cleanup_claimed_at",
                "idx_winrm_shells_expires_at",
                "idx_winrm_shells_last_session_id",
                "idx_winrm_shells_shell_id"
            ]
        );

        // Down drops the tables, up recreates them empty and usable
        migrate_database_down(db, 2).await.unwrap();
        for table in ["winrm_sessions", "winrm_session_presence", "winrm_shells"] {
            assert!(!table_exists(db, table).await, "{table} survived");
        }
        // earlier migrations are untouched
        assert!(table_exists(db, "kubernetes_sessions").await);
        assert!(table_exists(db, "user_sessions").await);

        migrate_database_up(db, 2).await.unwrap();
        for table in ["winrm_sessions", "winrm_session_presence", "winrm_shells"] {
            assert!(table_exists(db, table).await, "{table} missing");
        }
        assert_eq!(WinRmSession::Entity::find().count(db).await.unwrap(), 0);
        assert_eq!(WinRmShell::Entity::find().count(db).await.unwrap(), 0);
        WinRmSession::Entity::insert(claim("k1", other))
            .exec_without_returning(db)
            .await
            .unwrap();
        assert_eq!(
            index_names(db, "winrm_shells").await,
            [
                "idx_winrm_shells_cleanup_claimed_at",
                "idx_winrm_shells_expires_at",
                "idx_winrm_shells_last_session_id",
                "idx_winrm_shells_shell_id"
            ]
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sqlite() {
        let test_db = TestDb::sqlite().await;
        check(&test_db.db).await;
        test_db.finish().await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn postgres() {
        let Some(test_db) = TestDb::on_server("WARPGATE_TEST_POSTGRES_URL").await else {
            return;
        };
        check(&test_db.db).await;
        test_db.finish().await;
    }

    #[cfg(feature = "mysql")]
    #[tokio::test]
    async fn mysql() {
        let Some(test_db) = TestDb::on_server("WARPGATE_TEST_MYSQL_URL").await else {
            return;
        };
        check(&test_db.db).await;
        test_db.finish().await;
    }
}
