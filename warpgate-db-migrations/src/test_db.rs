//! Databases for tests that have to run on every supported engine. SQLite is
//! always available; PostgreSQL and MySQL are used when
//! `WARPGATE_TEST_POSTGRES_URL` / `WARPGATE_TEST_MYSQL_URL` point at a server
//! on which the user may create databases. Each test gets a database of its
//! own, dropped by `finish`.

use sea_orm::{ConnectionTrait, Database, DatabaseConnection};
use uuid::Uuid;

/// The server in `variable`. When it is not set the database tests of that engine do not
/// run: say so on stderr (a passing test's own output is hidden), and fail instead when
/// `WARPGATE_REQUIRE_DB_TESTS` is set, as CI does.
fn server_url(variable: &str) -> Option<String> {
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

pub struct TestDb {
    pub db: DatabaseConnection,
    server: Option<(DatabaseConnection, String)>,
}

impl TestDb {
    pub async fn sqlite() -> Self {
        Self {
            db: Database::connect("sqlite::memory:").await.unwrap(),
            server: None,
        }
    }

    /// `None` when no server is configured in `variable`
    pub async fn on_server(variable: &str) -> Option<Self> {
        let url = server_url(variable)?;
        let server = Database::connect(&url).await.unwrap();
        let name = format!("wgtest_{}", Uuid::new_v4().simple());
        server
            .execute_unprepared(&format!("CREATE DATABASE {name}"))
            .await
            .unwrap();

        let (base, query) = url.split_once('?').unwrap_or((&url, ""));
        let (server_url, _) = base.rsplit_once('/').unwrap();
        let mut own_url = format!("{server_url}/{name}");
        if !query.is_empty() {
            own_url.push('?');
            own_url.push_str(query);
        }
        Some(Self {
            db: Database::connect(own_url).await.unwrap(),
            server: Some((server, name)),
        })
    }

    pub async fn finish(self) {
        self.db.close().await.unwrap();
        if let Some((server, name)) = self.server {
            server
                .execute_unprepared(&format!("DROP DATABASE {name}"))
                .await
                .unwrap();
        }
    }
}
