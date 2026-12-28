use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_query::ForeignKeyAction;

const INDEX: &str = "idx_credentials_kerberos_user_id";

/// Kerberos principals a user may log in to WinRM targets with. `principal_key`
/// is the principal in the form it is compared in (user part lower-case, realm
/// upper-case). A credential can be bound to the account's SID (from the PAC of
/// the ticket), so that an account recreated under the same name does not
/// inherit it.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(Iden)]
enum CredentialsKerberos {
    Table,
    Id,
    UserId,
    Principal,
    PrincipalKey,
    DateAdded,
    BoundSid,
    BindOnNextLogin,
}

#[derive(Iden)]
enum Users {
    Table,
    Id,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(CredentialsKerberos::Table)
                    .col(
                        ColumnDef::new(CredentialsKerberos::Id)
                            .uuid()
                            .not_null()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(CredentialsKerberos::UserId)
                            .uuid()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(CredentialsKerberos::Principal)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(CredentialsKerberos::PrincipalKey)
                            .string()
                            .not_null()
                            .unique_key(),
                    )
                    .col(
                        ColumnDef::new(CredentialsKerberos::DateAdded)
                            .timestamp_with_time_zone()
                            .null(),
                    )
                    .col(
                        ColumnDef::new(CredentialsKerberos::BoundSid)
                            .string()
                            .null(),
                    )
                    .col(
                        ColumnDef::new(CredentialsKerberos::BindOnNextLogin)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .from(CredentialsKerberos::Table, CredentialsKerberos::UserId)
                            .to(Users::Table, Users::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name(INDEX)
                    .table(CredentialsKerberos::Table)
                    .col(CredentialsKerberos::UserId)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(CredentialsKerberos::Table).to_owned())
            .await
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "sqlite")]
    use sea_orm::Database;
    use sea_orm::{ConnectionTrait, Statement};
    #[cfg(feature = "sqlite")]
    use sea_orm_migration::MigratorTrait as _;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    #[cfg(feature = "sqlite")]
    use crate::Migrator;

    const USER: &str = "00000000-0000-0000-0000-000000000001";

    async fn count(db: &sea_orm::DatabaseConnection, sql: &str) -> i64 {
        db.query_one_raw(Statement::from_string(db.get_database_backend(), sql))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index(0)
            .unwrap()
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn credentials_are_unique_per_principal_and_go_with_their_user() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrate_up_to(&db, "m50002_winrm_parameters").await;
        db.execute_unprepared("PRAGMA foreign_keys = ON")
            .await
            .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO users (id, username, description, credential_policy) \
             VALUES ('{USER}', 'alice', '', 'null');
             INSERT INTO credentials_kerberos (id, user_id, principal, principal_key) \
             VALUES ('00000000-0000-0000-0000-0000000000aa', '{USER}', \
             'alice@EXAMPLE.COM', 'alice@EXAMPLE.COM');"
        ))
        .await
        .unwrap();

        // new credentials are unbound
        let row = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT bound_sid, bind_on_next_login FROM credentials_kerberos",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            row.try_get::<Option<String>>("", "bound_sid").unwrap(),
            None
        );
        assert!(!row.try_get::<bool>("", "bind_on_next_login").unwrap());

        assert!(
            db.execute_unprepared(&format!(
                "INSERT INTO credentials_kerberos (id, user_id, principal, principal_key) \
                 VALUES ('00000000-0000-0000-0000-0000000000ab', '{USER}', \
                 'Alice@EXAMPLE.COM', 'alice@EXAMPLE.COM')"
            ))
            .await
            .is_err()
        );

        db.execute_unprepared(&format!("DELETE FROM users WHERE id = '{USER}'"))
            .await
            .unwrap();
        assert_eq!(
            count(&db, "SELECT COUNT(*) FROM credentials_kerberos").await,
            0
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn the_user_is_indexed_and_the_migration_reverses() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let indexes = "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' \
                       AND name = 'idx_credentials_kerberos_user_id'";
        assert_eq!(count(&db, indexes).await, 1);

        let this = Migrator::migrations()
            .iter()
            .position(|migration| migration.name() == "m50001_kerberos_credentials")
            .unwrap();
        let steps = Migrator::migrations().len() - this;
        Migrator::down(&db, Some(steps.try_into().unwrap()))
            .await
            .unwrap();
        assert_eq!(count(&db, indexes).await, 0);
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'credentials_kerberos'"
            )
            .await,
            0
        );
    }

    async fn down_and_up_with_rows(db: &sea_orm::DatabaseConnection) {
        set_config_migration_values(ConfigMigrationValues::default());
        crate::migrate_database(db).await.unwrap();
        // MySQL stores UUIDs as BINARY(16)
        let lit = |uuid: &str| match db.get_database_backend() {
            sea_orm::DatabaseBackend::MySql => {
                format!("UNHEX('{}')", uuid.replace('-', ""))
            }
            _ => format!("'{uuid}'"),
        };
        let user = lit(USER);
        let cred_a = lit("00000000-0000-0000-0000-0000000000aa");
        let cred_c = lit("00000000-0000-0000-0000-0000000000ac");
        db.execute_unprepared(&format!(
            "INSERT INTO users (id, username, description, credential_policy) \
             VALUES ({user}, 'alice', '', 'null')"
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO credentials_kerberos (id, user_id, principal, principal_key) \
             VALUES ({cred_a}, {user}, \
             'alice@EXAMPLE.COM', 'alice@EXAMPLE.COM')"
        ))
        .await
        .unwrap();

        // m50001..m50004 down, with rows in place, then up again
        crate::migrate_database_down(db, 4).await.unwrap();
        assert!(
            db.execute_unprepared("SELECT 1 FROM credentials_kerberos")
                .await
                .is_err()
        );
        assert_eq!(count(db, "SELECT COUNT(*) FROM users").await, 1);
        crate::migrate_database_up(db, 4).await.unwrap();
        assert_eq!(
            count(db, "SELECT COUNT(*) FROM credentials_kerberos").await,
            0
        );
        assert_eq!(count(db, "SELECT COUNT(*) FROM users").await, 1);
        db.execute_unprepared(&format!(
            "INSERT INTO credentials_kerberos (id, user_id, principal, principal_key) \
             VALUES ({cred_c}, {user}, \
             'alice@EXAMPLE.COM', 'alice@EXAMPLE.COM')"
        ))
        .await
        .unwrap();
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn down_and_up_with_rows_sqlite() {
        let test_db = crate::test_db::TestDb::sqlite().await;
        down_and_up_with_rows(&test_db.db).await;
        test_db.finish().await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn down_and_up_with_rows_postgres() {
        let Some(test_db) = crate::test_db::TestDb::on_server("WARPGATE_TEST_POSTGRES_URL").await
        else {
            return;
        };
        down_and_up_with_rows(&test_db.db).await;
        test_db.finish().await;
    }

    #[cfg(feature = "mysql")]
    #[tokio::test]
    async fn down_and_up_with_rows_mysql() {
        let Some(test_db) = crate::test_db::TestDb::on_server("WARPGATE_TEST_MYSQL_URL").await
        else {
            return;
        };
        down_and_up_with_rows(&test_db.db).await;
        test_db.finish().await;
    }
}
