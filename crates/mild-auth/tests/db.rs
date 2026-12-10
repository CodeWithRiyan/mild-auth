use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use mild_auth::db::{SQLITE_BUSY_TIMEOUT, connect_or_sqlite_file};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement};

/// Collects log output so tests can assert on it.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    /// Installs a WARN-and-above subscriber for the current thread.
    fn capture(&self) -> tracing::subscriber::DefaultGuard {
        let logs = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .without_time()
            .with_writer(move || logs.clone())
            .finish();
        tracing::subscriber::set_default(subscriber)
    }

    fn lines(&self) -> Vec<String> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// An empty scratch directory under target/tmp for this test.
fn scratch_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn pragma(db: &DatabaseConnection, name: &str) -> String {
    let row = db
        .query_one(Statement::from_string(
            DbBackend::Sqlite,
            format!("PRAGMA {name}"),
        ))
        .await
        .unwrap()
        .unwrap();
    row.try_get_by_index::<String>(0)
        .or_else(|_| row.try_get_by_index::<i64>(0).map(|v| v.to_string()))
        .unwrap()
}

#[tokio::test]
async fn falls_back_to_sqlite_file_and_warns_once() {
    let dir = scratch_dir("falls_back_to_sqlite_file");
    let path = dir.join("mild_auth.db");
    let logs = Logs::default();
    let _guard = logs.capture();

    for unset in [None, Some(""), Some("   ")] {
        let db = connect_or_sqlite_file(unset, &path).await.unwrap();
        assert_eq!(db.get_database_backend(), DbBackend::Sqlite);
        db.close().await.unwrap();
    }

    assert!(path.exists(), "SQLite file was not created");
    let lines = logs.lines();
    assert_eq!(
        lines.len(),
        3,
        "expected one warning per connect: {lines:?}"
    );
    for line in &lines {
        assert!(line.contains("WARN"), "{line}");
        assert!(
            line.contains(&path.display().to_string()),
            "warning does not name the file: {line}"
        );
    }
}

#[tokio::test]
async fn uses_url_when_set_without_warning() {
    let dir = scratch_dir("uses_url_when_set");
    let fallback = dir.join("mild_auth.db");
    let logs = Logs::default();
    let _guard = logs.capture();

    let db = connect_or_sqlite_file(Some("sqlite::memory:"), &fallback)
        .await
        .unwrap();
    db.execute_unprepared("SELECT 1").await.unwrap();

    assert!(!fallback.exists(), "fallback file should not be created");
    assert!(logs.lines().is_empty(), "{:?}", logs.lines());
}

#[tokio::test]
async fn sqlite_uses_wal_busy_timeout_and_foreign_keys() {
    let dir = scratch_dir("sqlite_settings");
    let url = format!("sqlite://{}?mode=rwc", dir.join("settings.db").display());
    let db = mild_auth::db::connect(&url).await.unwrap();

    assert_eq!(pragma(&db, "journal_mode").await, "wal");
    assert_eq!(
        pragma(&db, "busy_timeout").await,
        SQLITE_BUSY_TIMEOUT.as_millis().to_string()
    );
    assert_eq!(pragma(&db, "foreign_keys").await, "1");
}
