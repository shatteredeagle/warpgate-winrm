use sea_orm_migration::prelude::*;

use crate::m00010_parameters::parameters;

const COLUMNS: [&str; 5] = [
    "record_winrm_bodies",
    "winrm_command_text",
    "winrm_auto_map_username",
    "winrm_cleanup_shells_on_kill",
    "winrm_cleanup_shells_on_expiry",
];

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // SQLite adds only one column per `ALTER TABLE`
        for column in [
            ColumnDef::new(Alias::new(COLUMNS[0]))
                .boolean()
                .not_null()
                .default(true)
                .to_owned(),
            ColumnDef::new(Alias::new(COLUMNS[1]))
                .string_len(32)
                .not_null()
                .default("Redacted")
                .to_owned(),
            ColumnDef::new(Alias::new(COLUMNS[2]))
                .boolean()
                .not_null()
                .default(false)
                .to_owned(),
            ColumnDef::new(Alias::new(COLUMNS[3]))
                .boolean()
                .not_null()
                .default(true)
                .to_owned(),
            ColumnDef::new(Alias::new(COLUMNS[4]))
                .boolean()
                .not_null()
                .default(false)
                .to_owned(),
        ] {
            manager
                .alter_table(
                    Table::alter()
                        .table(parameters::Entity)
                        .add_column(column)
                        .to_owned(),
                )
                .await?;
        }

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in COLUMNS.iter().rev() {
            manager
                .alter_table(
                    Table::alter()
                        .table(parameters::Entity)
                        .drop_column(Alias::new(*column))
                        .to_owned(),
                )
                .await?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::{ConnectionTrait, Database, DatabaseConnection, EntityTrait};
    use sea_orm_migration::MigratorTrait as _;
    use warpgate_db_entities::Parameters::{
        self, ConfigMigrationValues, WinRmCommandText, WinRmPolicy, set_config_migration_values,
    };

    use crate::test_db::TestDb;
    use crate::{Migrator, migrate_database_down, migrate_database_up};

    async fn check(db: &DatabaseConnection) {
        set_config_migration_values(ConfigMigrationValues::default());
        let this = Migrator::migrations()
            .iter()
            .position(|migration| migration.name() == "m50002_winrm_parameters")
            .unwrap();
        migrate_database_up(db, this.try_into().unwrap())
            .await
            .unwrap();
        assert!(Parameters::Entity::find().one(db).await.is_err());

        // The existing row picks up the defaults
        migrate_database_up(db, 1).await.unwrap();
        assert_eq!(
            Parameters::Entity::winrm_policy(db).await.unwrap(),
            WinRmPolicy::default()
        );
        assert!(
            Parameters::Entity::get(db)
                .await
                .unwrap()
                .record_winrm_bodies
        );

        db.execute_unprepared(
            "UPDATE parameters SET winrm_command_text = 'Full', winrm_auto_map_username = TRUE, \
             winrm_cleanup_shells_on_kill = FALSE, winrm_cleanup_shells_on_expiry = TRUE",
        )
        .await
        .unwrap();
        assert_eq!(
            Parameters::Entity::winrm_policy(db).await.unwrap(),
            WinRmPolicy {
                command_text: WinRmCommandText::Full,
                auto_map_username: true,
                cleanup_on_kill: false,
                cleanup_on_expiry: true,
            }
        );

        migrate_database_down(db, 1).await.unwrap();
        assert!(Parameters::Entity::winrm_policy(db).await.is_err());
        migrate_database_up(db, 1).await.unwrap();
        assert_eq!(
            Parameters::Entity::winrm_policy(db).await.unwrap(),
            WinRmPolicy::default()
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sqlite() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        check(&db).await;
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
