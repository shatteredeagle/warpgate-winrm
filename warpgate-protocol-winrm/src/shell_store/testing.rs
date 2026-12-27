//! Databases for the tests of the shell store: SQLite always, PostgreSQL and
//! MySQL when `WARPGATE_TEST_POSTGRES_URL` / `WARPGATE_TEST_MYSQL_URL` name a
//! server on which the user may create databases.

use sea_orm::{ConnectionTrait, Database, DatabaseConnection};
use uuid::Uuid;
use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

/// The server in `variable`. When it is not set the database tests of that engine do not
/// run: say so on stderr (a passing test's own output is hidden), and fail instead when
/// `WARPGATE_REQUIRE_DB_TESTS` is set, as CI does.
pub(crate) fn server_url(variable: &str) -> Option<String> {
    if let Ok(url) = std::env::var(variable) {
        return Some(url);
    }
    if std::env::var("WARPGATE_REQUIRE_DB_TESTS").is_ok_and(|v| !v.is_empty() && v != "0") {
        panic!(
            "{variable} is not set but WARPGATE_REQUIRE_DB_TESTS is: the database tests must run"
        );
    }
    {
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr(),
            "SKIPPED: {variable} is not set, so the tests on that database do not run"
        );
    }
    None
}

pub(crate) struct Engine {
    pub name: &'static str,
    pub db: DatabaseConnection,
    server: Option<(DatabaseConnection, String)>,
}

impl Engine {
    pub(crate) async fn sqlite() -> Self {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        Self {
            name: "sqlite",
            db,
            server: None,
        }
    }

    async fn on_server(name: &'static str, variable: &str) -> Option<Self> {
        let url = server_url(variable)?;
        set_config_migration_values(ConfigMigrationValues::default());
        let server = Database::connect(&url).await.unwrap();
        let database = format!("wgtest_{}", Uuid::new_v4().simple());
        server
            .execute_unprepared(&format!("CREATE DATABASE {database}"))
            .await
            .unwrap();
        let (base, query) = url.split_once('?').unwrap_or((&url, ""));
        let (server_url, _) = base.rsplit_once('/').unwrap();
        let mut own_url = format!("{server_url}/{database}");
        if !query.is_empty() {
            own_url.push('?');
            own_url.push_str(query);
        }
        let db = Database::connect(own_url).await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        Some(Self {
            name,
            db,
            server: Some((server, database)),
        })
    }

    pub(crate) async fn finish(self) {
        self.db.close().await.unwrap();
        if let Some((server, database)) = self.server {
            server
                .execute_unprepared(&format!("DROP DATABASE {database}"))
                .await
                .unwrap();
        }
    }
}

/// Every engine that is configured
pub(crate) async fn engines() -> Vec<Engine> {
    let mut engines = vec![Engine::sqlite().await];
    engines.extend(Engine::on_server("postgres", "WARPGATE_TEST_POSTGRES_URL").await);
    engines.extend(Engine::on_server("mysql", "WARPGATE_TEST_MYSQL_URL").await);
    engines
}
