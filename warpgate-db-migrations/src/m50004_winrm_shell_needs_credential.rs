use sea_orm_migration::prelude::*;

const TABLE: &str = "winrm_shells";
const COLUMN: &str = "needs_credential";

/// Marks the shells that only a credential held in memory could close (the
/// account was supplied by the user when the connection started): once that
/// credential is gone no node can close them, and the sweeper reports them
/// instead of connecting.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Alias::new(TABLE))
                    .add_column(
                        ColumnDef::new(Alias::new(COLUMN))
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Alias::new(TABLE))
                    .drop_column(Alias::new(COLUMN))
                    .to_owned(),
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::sea_query::{Alias, Query};
    use sea_orm::{
        ActiveModelTrait, ConnectionTrait, DatabaseConnection, EntityTrait, Set, Statement,
    };
    use sea_orm_migration::MigratorTrait as _;
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;
    use warpgate_common::{TargetId, UserId};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::WinRmShell;

    use crate::test_db::TestDb;
    use crate::{Migrator, migrate_database_down, migrate_database_up};

    const GUID_A: &str = "6F1D0C4E-5F50-4E0B-8E27-0C3D1D5A1B7A";
    const GUID_B: &str = "6F1D0C4E-5F50-4E0B-8E27-0C3D1D5A1B7B";

    async fn column_exists(db: &DatabaseConnection) -> bool {
        db.execute_unprepared("SELECT needs_credential FROM winrm_shells")
            .await
            .is_ok()
    }

    fn shell(guid: &str, needs_credential: bool) -> WinRmShell::ActiveModel {
        let created = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
        WinRmShell::ActiveModel {
            user_id: Set(UserId(Uuid::new_v4())),
            target_id: Set(TargetId(Uuid::new_v4())),
            shell_id: Set(guid.into()),
            created: Set(created),
            expires_at: Set(created + Duration::hours(1)),
            last_session_id: Set(None),
            detached: Set(false),
            resource_uri: Set(None),
            client_session_id: Set(None),
            cleanup_node_id: Set(None),
            cleanup_claimed_at: Set(None),
            needs_credential: Set(needs_credential),
        }
    }

    async fn raw_insert(db: &DatabaseConnection, guid: &str) {
        // the shape of a row written before the column existed
        let created = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
        let insert = Query::insert()
            .into_table(Alias::new("winrm_shells"))
            .columns([
                Alias::new("user_id"),
                Alias::new("target_id"),
                Alias::new("shell_id"),
                Alias::new("created"),
                Alias::new("expires_at"),
                Alias::new("detached"),
            ])
            .values_panic([
                Uuid::new_v4().into(),
                Uuid::new_v4().into(),
                guid.into(),
                created.into(),
                (created + Duration::hours(1)).into(),
                false.into(),
            ])
            .to_owned();
        db.execute(&insert).await.unwrap();
    }

    async fn needs_flags(db: &DatabaseConnection) -> Vec<(String, bool)> {
        let mut rows: Vec<_> = WinRmShell::Entity::find()
            .all(db)
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.shell_id, row.needs_credential))
            .collect();
        rows.sort();
        rows
    }

    async fn check(db: &DatabaseConnection) {
        set_config_migration_values(ConfigMigrationValues::default());
        let this = Migrator::migrations()
            .iter()
            .position(|migration| migration.name() == "m50004_winrm_shell_needs_credential")
            .unwrap();
        // everything before this one: the column is not there yet
        migrate_database_up(db, this.try_into().unwrap())
            .await
            .unwrap();
        assert!(!column_exists(db).await);
        raw_insert(db, GUID_A).await;

        // a row that exists when the column is added reads as "not needed"
        migrate_database_up(db, 1).await.unwrap();
        assert!(column_exists(db).await);
        assert_eq!(needs_flags(db).await, [(GUID_A.to_owned(), false)]);

        // and the flag is written and read back
        shell(GUID_B, true).insert(db).await.unwrap();
        assert_eq!(
            needs_flags(db).await,
            [(GUID_A.to_owned(), false), (GUID_B.to_owned(), true)]
        );

        // down drops the column and keeps the rows
        migrate_database_down(db, 1).await.unwrap();
        assert!(!column_exists(db).await);
        let left = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) AS n FROM winrm_shells",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<i64>("", "n")
            .unwrap();
        assert_eq!(left, 2);

        // up again: every surviving row reads as "not needed"
        migrate_database_up(db, 1).await.unwrap();
        assert_eq!(
            needs_flags(db).await,
            [(GUID_A.to_owned(), false), (GUID_B.to_owned(), false)]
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
