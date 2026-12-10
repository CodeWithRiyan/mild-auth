//! `cargo run -p starter`, then open <http://localhost:3000>.
//!
//! Settings (environment):
//! - `PORT`: default 3000;
//! - `STARTER_DATABASE_URL`: default a SQLite file `target/starter/starter.db`;
//! - `STARTER_DATA_DIR`: default `target/starter` in the workspace (database, mail, keys);
//! - `MILD_ENCRYPTION_KEY`: default a development key created once in the data folder.

use std::net::SocketAddr;
use std::path::PathBuf;

use mild_auth::crypto::EncryptionKey;

type Error = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> Result<(), Error> {
    use tracing_subscriber::prelude::*;
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer())
        .with(
            tracing_subscriber::filter::Targets::new()
                .with_default(tracing::Level::INFO)
                .with_target("sqlx", tracing::Level::WARN),
        )
        .init();

    let port: u16 = match std::env::var("PORT") {
        Ok(port) => port.parse()?,
        Err(_) => 3000,
    };
    // Browsers keep the Secure session cookie on plain HTTP only for `localhost`.
    let base = format!("http://localhost:{port}");
    let data_dir = std::env::var("STARTER_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/starter"));
    std::fs::create_dir_all(&data_dir)?;
    let data_dir = data_dir.canonicalize()?;

    let url = match std::env::var("STARTER_DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => url.trim().to_owned(),
        _ => format!(
            "sqlite://{}?mode=rwc",
            data_dir.join("starter.db").display()
        ),
    };
    let db = mild_auth::db::connect(&url).await?;
    tracing::info!(
        "database: {}",
        url.split('@').next_back().unwrap_or_default()
    );
    let mut config = starter::config(&base);
    config.encryption_key = Some(encryption_key(&data_dir)?);
    let mail_dir = data_dir.join("mail");
    let app = starter::app(config, db, mail_dir.clone()).await?;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    tracing::info!("open {base}  (mail is written to {})", mail_dir.display());
    // The client address goes to sessions, rate limits and the security log.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

/// `MILD_ENCRYPTION_KEY`, or a development key kept in the data folder (created once).
fn encryption_key(data_dir: &std::path::Path) -> Result<EncryptionKey, Error> {
    if let Some(key) = EncryptionKey::from_env()? {
        return Ok(key);
    }
    let path = data_dir.join("encryption-key");
    if let Ok(saved) = std::fs::read_to_string(&path) {
        return Ok(EncryptionKey::from_base64(&saved)?);
    }
    let key = EncryptionKey::generate()?;
    std::fs::write(&path, key.to_base64())?;
    tracing::warn!(
        "MILD_ENCRYPTION_KEY is not set; using a development key saved in {}",
        path.display()
    );
    Ok(key)
}
