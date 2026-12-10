# Getting started

This page takes the [quick start](crate#quick-start) to a real app: what your pages do, how
handlers check permissions, how to test them, and what to set before going live.

## The three pieces

```rust,no_run
# async fn run(auth: mild_auth::Auth) {
let app: axum::Router = axum::Router::new()
    // your routes
    .merge(mild_auth::router(&auth)) // 1. the JSON routes under /auth
    .layer(mild_auth::layer(&auth)); // 2. the layer: who is calling, for every request
// 3. extractors in your handlers: RequirePermission, Principal, CurrentUser
# }
```

1. [`router`](crate::router) adds the routes under `/auth` (sign-up, sign-in, codes, links,
   organizations, tokens, API keys). They answer JSON. The [HTTP API](crate::guide::http_api) page
   lists them all.
2. [`layer`](crate::layer) puts the [`Auth`](crate::Auth) into every request. For requests with
   a session cookie, an access token or an API key, it also resolves the
   [`Principal`](crate::Principal): the user, the organization, the unit and the permissions.
3. The extractors read what the layer found. They answer 401 (not signed in) or 403 (not
   allowed) in the same JSON format as the auth routes.

The operator routes ([`admin_router`](crate::admin_router): plans, keys, the security log) are
separate: mount them only where operators can reach them. See [operations](crate::guide::operations).

## Your pages

The routes take JSON, so your pages call them with `fetch` (or a form handler of your server
does). A browser app needs these pages:

| Page | What it does |
|------|--------------|
| Sign up | `POST /auth/sign-up` with `email`, `password` and an optional `name` |
| Verify email | The link in the verification mail points here ([`AuthConfig::verify_email_url`](crate::AuthConfig::verify_email_url), with `?token=...`). Show a button that posts the token to `POST /auth/verify-email`: mail scanners open links, so opening the page must not confirm by itself. |
| Sign in | `POST /auth/sign-in` with `email` and `password`. The answer sets the session cookie. |
| Email code (optional) | `POST /auth/otp/request`, then `POST /auth/otp/verify` with the 6-digit code |
| Magic link (optional) | `POST /auth/magic-link/request`. The link opens mild-auth's own page ([`magic_link_url`](crate::AuthConfig::magic_link_url)), whose button signs in and goes to [`after_sign_in_url`](crate::AuthConfig::after_sign_in_url). |
| Reset password | `POST /auth/reset/request`, then `POST /auth/reset/confirm` with the code and `new_password` |
| Sign out | `POST /auth/sign-out` |

The session is an HttpOnly, Secure, SameSite=Lax cookie (`mild_session`). Browsers keep a
Secure cookie on plain HTTP only for `localhost`, so use `http://localhost:...` while
developing and HTTPS in production. Serve your pages and the routes from the same site. Apps
on other sites (or native apps) use [access tokens](crate::guide::tokens) instead of the cookie.

The repository's `starter/` app has all these pages as plain HTML forms, without JavaScript.

## Protecting your routes

Declare your permission codes once, then ask for them in the handler's arguments:

```rust
use mild_auth::Principal;
use mild_auth::error::ApiError;
use mild_auth::permission::RequirePermission;
use mild_auth::session::CurrentUser;

mild_auth::permission!(pub BookingsCreate = "bookings:create");

// 403 `forbidden` unless the caller holds bookings:create in the current unit.
async fn create_booking(principal: RequirePermission<BookingsCreate>) -> String {
    // RequirePermission dereferences to the Principal.
    format!("created in unit {}", principal.unit_id())
}

// A code known only at run time.
async fn export(principal: Principal) -> Result<String, ApiError> {
    principal.require_permission("reports:export")?;
    Ok(format!("export of {}", principal.organization.name))
}

// Signed in, organization or not (e.g. an account page).
async fn me(current: CurrentUser) -> String {
    current.user.email
}

let app: axum::Router = axum::Router::new()
    .route("/bookings", axum::routing::post(create_booking))
    .route("/reports/export", axum::routing::get(export))
    .route("/me", axum::routing::get(me));
```

- [`RequirePermission<P>`](crate::permission::RequirePermission) checks one code and gives you
  the principal. An invalid code in `permission!` is a compile error.
- [`Principal`](crate::Principal) has [`allows`](crate::Principal::allows),
  [`require_permission`](crate::Principal::require_permission) and
  [`allows_in`](crate::Principal::allows_in) (for another unit), plus the user, the
  organization, the unit and the membership.
- [`CurrentUser`](crate::session::CurrentUser) is only the signed-in user, for routes that do
  not depend on an organization. It accepts the session cookie and access tokens, not API keys.

Which organization and unit a request is for, and which codes the caller holds there, is
explained in [organizations and permissions](crate::guide::organizations). In short: the path
parameters `organization_id` / `unit_id`, then the headers `x-organization-id` / `x-unit-id`,
then the user's own organization and unit.

Scope your own tables the same way: give them `organization_id` (and `unit_id` where rows belong
to a unit) and filter every query with `principal.organization_id()` / `principal.unit_id()`.

If your routes have `organization_id` or `unit_id` path parameters, add the layer with
`route_layer` so it already sees them. With `layer` it runs before routing; the extractors then
read the path themselves.

## Testing your routes

Run the app in-process with an in-memory SQLite database and a mailer that keeps the mails. Add
`tower` (with the `util` feature) and `serde_json` to your dev-dependencies. This is a complete
test: sign up, follow the link, sign in, call a protected route.

```rust
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use mild_auth::mailer::{AuthMailer, MailError};
use mild_auth::permission::RequirePermission;
use mild_auth::{Auth, AuthConfig, PasswordParams};
use tower::ServiceExt;

mild_auth::permission!(pub BookingsRead = "bookings:read");

/// Keeps the mails in memory, so the test can read the links and codes.
#[derive(Clone, Default)]
struct Inbox(Arc<Mutex<Vec<String>>>);

impl AuthMailer for Inbox {
    async fn send(&self, _to: &str, _subject: &str, body: &str) -> Result<(), MailError> {
        self.0.lock().unwrap().push(body.to_owned());
        Ok(())
    }
}

fn app(auth: &Auth) -> axum::Router {
    axum::Router::new()
        .route(
            "/bookings",
            axum::routing::get(|p: RequirePermission<BookingsRead>| async move {
                format!("bookings of {}", p.organization.name)
            }),
        )
        .merge(mild_auth::router(auth))
        .layer(mild_auth::layer(auth))
}

/// POSTs JSON; returns the status and the `mild_session` cookie, if one was set.
async fn post(app: &axum::Router, path: &str, json: serde_json::Value) -> (StatusCode, Option<String>) {
    let request = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::to_owned);
    (response.status(), cookie)
}

#[tokio::main] // in your tests: #[tokio::test]
async fn main() {
    let mut config = AuthConfig::new();
    // Cheap password hashing: tests only!
    config.password = PasswordParams { memory_kib: 64, iterations: 1, parallelism: 1 };
    let db = mild_auth::db::connect("sqlite::memory:").await.unwrap();
    let inbox = Inbox::default();
    let auth = Auth::new(config, db, inbox.clone());
    auth.setup().await.unwrap();
    let app = app(&auth);

    let account = serde_json::json!({ "email": "alice@example.com", "password": "Correct-Horse-9" });
    assert_eq!(post(&app, "/auth/sign-up", account.clone()).await.0, StatusCode::ACCEPTED);
    let mail = inbox.0.lock().unwrap().last().cloned().unwrap();
    let token = mail.split("token=").nth(1).unwrap().split_whitespace().next().unwrap();
    let verify = serde_json::json!({ "token": token });
    assert_eq!(post(&app, "/auth/verify-email", verify).await.0, StatusCode::OK);
    let (status, cookie) = post(&app, "/auth/sign-in", account).await;
    assert_eq!(status, StatusCode::OK);

    let request = Request::get("/bookings")
        .header(header::COOKIE, cookie.unwrap())
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024).await.unwrap();
    assert_eq!(body, "bookings of My Organization");

    let anonymous = Request::get("/bookings").body(Body::empty()).unwrap();
    let response = app.clone().oneshot(anonymous).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
```

To move time forward in tests (expire codes, end rate-limit windows), give the
[`Auth`](crate::Auth) a [`FakeClock`](crate::clock::FakeClock) with
[`Auth::with_clock`](crate::Auth::with_clock).

## Before going live

```rust,no_run
use mild_auth::crypto::EncryptionKey;
use mild_auth::mailer::SmtpMailer;
use mild_auth::{Auth, AuthConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // DATABASE_URL, e.g. postgres://user:password@host/app
    let db = mild_auth::db::connect_from_env().await?;

    let mut config = AuthConfig::new();
    // Where the links in mails point: your site, over HTTPS.
    config.verify_email_url = "https://app.example.com/verify-email".to_owned();
    config.magic_link_url = "https://app.example.com/auth/magic-link/verify".to_owned();
    config.after_sign_in_url = "/dashboard".to_owned();
    // MILD_ENCRYPTION_KEY: 32 random bytes in base64 (openssl rand -base64 32).
    config.encryption_key = EncryptionKey::from_env()?;
    config.previous_encryption_key = EncryptionKey::previous_from_env()?;
    // MILD_ADMIN_TOKEN: the bearer token of the operator routes.
    config.admin_token = std::env::var("MILD_ADMIN_TOKEN").ok();

    // MILD_SMTP_URL (e.g. smtps://user:password@smtp.example.com:465) and MILD_MAIL_FROM.
    let mailer = SmtpMailer::from_env()?.ok_or("MILD_SMTP_URL is not set")?;
    let auth = Auth::new(config, db, mailer);
    auth.setup().await?;
    // ... router, layer and serve as in the quick start
    Ok(())
}
```

Check before launch:

- **HTTPS.** The session cookie is `Secure`.
- **`MILD_ENCRYPTION_KEY`.** It encrypts the signing keys and TOTP secrets. Without it, access
  tokens, the JWKS and TOTP do not work. Keep it safe and keep it: without it the stored
  secrets cannot be read. See [security](crate::guide::security) for replacing it.
- **A real mailer.** Use [`SmtpMailer`](crate::mailer::SmtpMailer), or implement
  [`AuthMailer`](crate::mailer::AuthMailer) for your mail API.
- **The URLs** in [`AuthConfig`](crate::AuthConfig) point to your site.
- **Client addresses.** Rate limits and the security log use the connection's address (serve
  with `into_make_service_with_connect_info::<SocketAddr>()`). Behind a reverse proxy or load
  balancer, list it in [`AuthConfig::trusted_proxies`](crate::AuthConfig), e.g.
  `config.trusted_proxies = vec!["10.0.0.0/8".parse()?];`. mild-auth then reads the client from
  `X-Forwarded-For`, from the right, and never believes the part the client wrote itself. Without
  it every request comes from the proxy's address and the per-IP limits count all clients
  together. List only proxies you run: a trusted address can name any client.
- **The operator routes** are mounted only where operators reach them, with a long random
  `MILD_ADMIN_TOKEN`.
- **`auth.setup()`** runs on every start. It applies new migrations and creates the first
  organization if the database has none.
