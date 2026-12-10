//! Database connections for SQLite and PostgreSQL.

use std::path::Path;
use std::time::Duration;

use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode};
use sea_orm::{ConnectOptions, Database, DatabaseConnection, DbErr};

/// SQLite file used by [`connect_from_env`] when `DATABASE_URL` is not set.
pub const DEFAULT_SQLITE_PATH: &str = "mild_auth.db";

/// How long a SQLite connection waits for a lock before failing with `SQLITE_BUSY`.
pub const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Connects to `url`, e.g. `postgres://user:pass@host/db`, `sqlite://./file.db?mode=rwc`
/// or `sqlite::memory:`.
///
/// SQLite connections get WAL journaling, a 5 second busy timeout and foreign keys enabled.
pub async fn connect(url: &str) -> Result<DatabaseConnection, DbErr> {
    let mut options = ConnectOptions::new(url);
    options.map_sqlx_sqlite_opts(sqlite_settings);
    Database::connect(options).await
}

/// Connects to `DATABASE_URL` when it is set and not empty (normally PostgreSQL).
///
/// Otherwise it falls back to the SQLite file `./mild_auth.db`, creates it if missing and
/// logs one warning that names the file.
pub async fn connect_from_env() -> Result<DatabaseConnection, DbErr> {
    let url = std::env::var("DATABASE_URL").ok();
    connect_or_sqlite_file(url.as_deref(), Path::new(DEFAULT_SQLITE_PATH)).await
}

/// Connects to `url` when it is `Some` and not blank, otherwise to the SQLite file at
/// `sqlite_path` (created if missing), logging one warning that names the file.
///
/// This is [`connect_from_env`] without reading the environment.
pub async fn connect_or_sqlite_file(
    url: Option<&str>,
    sqlite_path: &Path,
) -> Result<DatabaseConnection, DbErr> {
    if let Some(url) = url.map(str::trim).filter(|url| !url.is_empty()) {
        return connect(url).await;
    }
    let shown = std::path::absolute(sqlite_path).unwrap_or_else(|_| sqlite_path.to_path_buf());
    tracing::warn!(
        "DATABASE_URL is not set; using SQLite database file {}",
        shown.display()
    );
    connect(&sqlite_file_url(sqlite_path)).await
}

fn sqlite_settings(options: SqliteConnectOptions) -> SqliteConnectOptions {
    options
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(SQLITE_BUSY_TIMEOUT)
        .foreign_keys(true)
}

/// `sqlite://<path>?mode=rwc`; sqlx percent-decodes the path, so escape `%`, `?` and `#`.
fn sqlite_file_url(path: &Path) -> String {
    let path = path
        .to_string_lossy()
        .replace('%', "%25")
        .replace('?', "%3F")
        .replace('#', "%23");
    format!("sqlite://{path}?mode=rwc")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_file_url_escapes_special_characters() {
        assert_eq!(
            sqlite_file_url(Path::new("./mild_auth.db")),
            "sqlite://./mild_auth.db?mode=rwc"
        );
        assert_eq!(
            sqlite_file_url(Path::new("/data/a%b?c#d.db")),
            "sqlite:///data/a%25b%3Fc%23d.db?mode=rwc"
        );
    }
}
