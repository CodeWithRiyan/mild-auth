//! A local server for trying the auth routes in a browser.
//!
//!     cargo run --example dev_server
//!
//! - <http://localhost:3000/docs>: Swagger UI for every route ("Try it out");
//! - <http://localhost:3000/dev/mail>: the mails sent so far (codes and links), newest first;
//! - <http://localhost:3000/dev/verify-email?token=...>: where verification links point; it
//!   POSTs the token to `/auth/verify-email` like a real front end would.
//! - <http://localhost:3000/dev/login>: a login page for `/oauth/authorize` (run with
//!   `--features oidc` or `--all-features` for the OpenID Connect provider).
//!
//! Uses `DATABASE_URL` (from the environment or `.env`), or `./mild_auth.db` when unset.
//! Mail goes over SMTP when `MILD_SMTP_URL` is set (e.g. Mailpit from `./dev-db.sh`), otherwise
//! to `.eml` files in `target/dev-mail`. `PORT` changes the port (default 3000).
//! `MILD_ENCRYPTION_KEY` (and `MILD_PREVIOUS_ENCRYPTION_KEY` while rotating it) and
//! `MILD_ADMIN_TOKEN` are read from the environment; when missing, a
//! development value is created once in `target/` (the admin token is in `target/dev-admin-token`).
//! Use `localhost`, not `127.0.0.1`: browsers accept the Secure session cookie over plain
//! HTTP only on localhost.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use axum::Router;
use axum::extract::State;
use axum::response::{Html, Redirect};
use axum::routing::get;
use mild_auth::crypto::EncryptionKey;
use mild_auth::mailer::{AuthMailer, FileMailer, MailError, SmtpMailer};
use mild_auth::{Auth, AuthConfig};
use utoipa_swagger_ui::SwaggerUi;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let _ = dotenvy::dotenv();
    // INFO, without sqlx's line per SQL statement.
    use tracing_subscriber::prelude::*;
    let filter = tracing_subscriber::filter::Targets::new()
        .with_default(tracing::Level::INFO)
        .with_target("sqlx", tracing::Level::WARN);
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer())
        .with(filter)
        .init();

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);
    let base = format!("http://localhost:{port}");
    let mail_dir = PathBuf::from("target/dev-mail");

    let db = mild_auth::db::connect_from_env().await?;

    let mut config = AuthConfig::new();
    config.verify_email_url = format!("{base}/dev/verify-email");
    config.magic_link_url = format!("{base}/auth/magic-link/verify");
    config.encryption_key = Some(dev_encryption_key()?);
    config.previous_encryption_key = EncryptionKey::previous_from_env()?;
    // OpenID Connect (feature `oidc`): this server is the issuer; /oauth/authorize sends
    // signed-out users to the small login page below.
    config.issuer_url = base.clone();
    config.oidc_login_url = Some(format!("{base}/dev/login"));
    // Passkeys (feature `passkey`): this server's origin; browsers allow http only on localhost.
    #[cfg(feature = "passkey")]
    {
        config.passkey_rp_id = "localhost".to_owned();
        config.passkey_origin = base.clone();
    }
    // Google / GitHub (feature `social`) when MILD_{GOOGLE,GITHUB}_CLIENT_ID/_SECRET are set.
    #[cfg(feature = "social")]
    {
        config.social = mild_auth::social::SocialProviders::from_env(&base);
    }
    config.admin_token = Some(dev_admin_token()?);
    // Mailpit (or any SMTP server) when MILD_SMTP_URL is set, else .eml files for /dev/mail.
    let mailer = match SmtpMailer::from_env()? {
        Some(smtp) => {
            tracing::info!("sending mail over SMTP ({smtp:?})");
            DevMailer::Smtp(smtp)
        }
        None => DevMailer::File(FileMailer::new(&mail_dir)),
    };
    let auth = Auth::new(config, db, mailer);
    // Migrations, plus the first organization and its "Head Office" unit on a fresh database.
    auth.setup().await?;

    let mut openapi = mild_auth::openapi();
    openapi.merge(mild_auth::admin_openapi());
    let app = Router::new()
        .route("/", get(|| async { Redirect::to("/docs") }))
        .route("/dev/mail", get(mail_page).with_state(mail_dir.clone()))
        .route("/dev/verify-email", get(verify_email_page))
        .route("/dev/login", get(login_page))
        .merge(SwaggerUi::new("/docs").url("/api-docs/openapi.json", openapi))
        .merge(mild_auth::router(&auth))
        .merge(mild_auth::admin_router(&auth))
        .layer(mild_auth::layer(&auth));

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    tracing::info!("listening on {base}  (docs: {base}/docs, mails: {base}/dev/mail)");
    // Connect info gives the routes the client IP for sessions and rate limits.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Escapes `text` and turns http(s) URLs into links.
fn linkify(text: &str) -> String {
    text.split_inclusive(char::is_whitespace)
        .map(|word| {
            let trimmed = word.trim_end();
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                let url = escape(trimmed);
                format!("<a href=\"{url}\">{url}</a>{}", &word[trimmed.len()..])
            } else {
                escape(word)
            }
        })
        .collect()
}

async fn mail_page(State(dir): State<PathBuf>) -> Html<String> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|e| e == "eml"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files.reverse();

    let mut html = String::from(
        "<!doctype html><meta charset=utf-8><title>Dev mail</title>\
         <style>body{font-family:sans-serif;max-width:900px;margin:2em auto}\
         article{border:1px solid #ccc;border-radius:6px;padding:1em;margin:1em 0}\
         pre{white-space:pre-wrap;font-size:1.05em}</style>\
         <h1>Mails sent by the dev server</h1>\
         <p><a href=\"/docs\">API docs</a> · newest first · reload for new mail</p>",
    );
    if files.is_empty() {
        html.push_str("<p>No mail yet.</p>");
    }
    for file in files.iter().take(50) {
        html.push_str(&render_mail(file));
    }
    Html(html)
}

fn render_mail(file: &Path) -> String {
    let raw = std::fs::read_to_string(file).unwrap_or_default();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let header = |name: &str| {
        head.split("\r\n")
            .find_map(|line| line.strip_prefix(&format!("{name}: ")))
            .unwrap_or_default()
            .to_owned()
    };
    format!(
        "<article><b>{}</b><br>To: {} · {}<pre>{}</pre></article>",
        escape(&header("Subject")),
        escape(&header("To")),
        escape(&header("Date")),
        linkify(&body.replace("\r\n", "\n")),
    )
}

/// Stand-in for the app's "verify email" page: POSTs the token and shows the answer.
async fn verify_email_page() -> Html<&'static str> {
    Html(
        r#"<!doctype html><meta charset=utf-8><title>Verify email</title>
<body style="font-family:sans-serif;max-width:700px;margin:2em auto">
<h1>Verify email</h1><pre id=out>Verifying…</pre>
<p><a href="/docs">API docs</a> · <a href="/dev/mail">Dev mail</a></p>
<script>
const token = new URLSearchParams(location.search).get("token") || "";
fetch("/auth/verify-email", {
  method: "POST",
  headers: {"content-type": "application/json"},
  body: JSON.stringify({token}),
}).then(async r => {
  document.getElementById("out").textContent = r.status + "\n" + JSON.stringify(await r.json(), null, 2);
});
</script>"#,
    )
}

/// The file mailer or SMTP, chosen at start.
enum DevMailer {
    File(FileMailer),
    Smtp(SmtpMailer),
}

impl AuthMailer for DevMailer {
    async fn send(&self, to: &str, subject: &str, body: &str) -> Result<(), MailError> {
        match self {
            Self::File(mailer) => mailer.send(to, subject, body).await,
            Self::Smtp(mailer) => mailer.send(to, subject, body).await,
        }
    }
}

/// `MILD_ENCRYPTION_KEY`, or for local development a key kept in `target/dev-encryption-key`
/// (created once). Real deployments must set the variable and keep it safe: without the same
/// key, stored private keys cannot be decrypted.
fn dev_encryption_key() -> Result<EncryptionKey, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(key) = EncryptionKey::from_env()? {
        return Ok(key);
    }
    let path = std::path::Path::new("target/dev-encryption-key");
    if let Ok(saved) = std::fs::read_to_string(path) {
        return Ok(EncryptionKey::from_base64(&saved)?);
    }
    let key = EncryptionKey::generate()?;
    std::fs::create_dir_all("target")?;
    std::fs::write(path, key.to_base64())?;
    tracing::warn!(
        "MILD_ENCRYPTION_KEY is not set; using a development key saved in {}",
        path.display()
    );
    Ok(key)
}

/// `MILD_ADMIN_TOKEN`, or for local development a token kept in `target/dev-admin-token`.
fn dev_admin_token() -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    if let Ok(token) = std::env::var("MILD_ADMIN_TOKEN")
        && !token.trim().is_empty()
    {
        return Ok(token.trim().to_owned());
    }
    let path = std::path::Path::new("target/dev-admin-token");
    if let Ok(saved) = std::fs::read_to_string(path) {
        return Ok(saved.trim().to_owned());
    }
    let token = mild_auth::token::generate().map_err(|err| err.to_string())?;
    std::fs::create_dir_all("target")?;
    std::fs::write(path, &token)?;
    tracing::warn!(
        "MILD_ADMIN_TOKEN is not set; using a development token saved in {}",
        path.display()
    );
    Ok(token)
}

/// Stand-in for the app's login page: signs in with `/auth/sign-in`, then goes back to
/// `return_to` (only paths on this site, so it cannot be used to redirect elsewhere).
async fn login_page() -> Html<&'static str> {
    Html(
        r#"<!doctype html><meta charset=utf-8><title>Sign in</title>
<body style="font-family:sans-serif;max-width:28em;margin:3em auto">
<h1>Sign in</h1>
<form id=f><p><label>Email<br><input name=email type=email required></label></p>
<p><label>Password<br><input name=password type=password required></label></p>
<button>Sign in</button></form><pre id=out></pre>
<p><a href="/docs">API docs</a> · <a href="/dev/mail">Dev mail</a></p>
<script>
const params = new URLSearchParams(location.search);
let back = params.get("return_to") || "/docs";
if (!back.startsWith("/") || back.startsWith("//")) back = "/docs";
document.getElementById("f").onsubmit = async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  const r = await fetch("/auth/sign-in", {
    method: "POST",
    headers: {"content-type": "application/json"},
    body: JSON.stringify({email: form.get("email"), password: form.get("password")}),
  });
  if (r.ok) { location.href = back; return; }
  document.getElementById("out").textContent = r.status + "\n" + JSON.stringify(await r.json(), null, 2);
};
</script>"#,
    )
}
