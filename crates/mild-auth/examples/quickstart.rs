use mild_auth::mailer::FileMailer;
use mild_auth::permission::RequirePermission;
use mild_auth::{Auth, AuthConfig};

// A permission code of your app: `resource:action` in lowercase.
mild_auth::permission!(pub BookingsRead = "bookings:read");

// 401 without a session, 403 without `bookings:read` in the current unit.
async fn list_bookings(principal: RequirePermission<BookingsRead>) -> String {
    format!(
        "bookings of organization {} in unit {}",
        principal.organization_id(),
        principal.unit_id()
    )
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // SQLite here; a postgres:// URL works the same.
    let db = mild_auth::db::connect("sqlite://app.db?mode=rwc").await?;
    let mut config = AuthConfig::new();
    // Optional here; needed for access tokens: 32 random bytes, `openssl rand -base64 32`.
    config.encryption_key = mild_auth::crypto::EncryptionKey::from_env()?;
    // Mails (verification links, codes) are written as .eml files into ./mail.
    let auth = Auth::new(config, db, FileMailer::new("mail"));
    // Creates the auth_* tables and the first organization; safe to run on every start.
    auth.setup().await?;

    let app = axum::Router::new()
        .route("/bookings", axum::routing::get(list_bookings))
        .merge(mild_auth::router(&auth)) // the JSON routes under /auth
        .layer(mild_auth::layer(&auth)); // resolves the signed-in user for every request

    let port = std::env::var("PORT").unwrap_or_else(|_| "3000".to_owned());
    let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}")).await?;
    // The client address is used for rate limits and the security log.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await?;
    Ok(())
}
