# mild-auth

Authentication and authorization you embed in an [axum](https://crates.io/crates/axum) app,
with its data in your own SQLite or PostgreSQL database.

mild-auth gives your app:

- **Sign-up and sign-in**: email and password (Argon2id), email verification, 6-digit sign-in
  codes, magic links and password reset. Sessions use an HttpOnly cookie.
- **Organizations, units, roles and permissions**: every user acts within an organization and a
  unit (a branch, a store, ...). Their role decides which permission codes such as
  `bookings:create` they hold there. Plans can unlock codes per organization.
- **One extractor for your handlers**: [`RequirePermission`] answers 401 or 403 for you.
  [`Principal`] tells the handler who is calling, in which organization and unit, with which
  permissions.
- **Tokens for other clients**: RS256 access tokens with refresh-token rotation, a JWKS
  endpoint, and API keys (`mild_<prefix>_<secret>`) with their own permission codes.
- **Security built in**: rate limits, a security log (sign-ins, failures, lockouts, role
  changes, API-key use; never passwords, codes or tokens), secrets encrypted at rest with key
  rotation without downtime, and consistent JSON errors with a request id.
- **Optional features**: authenticator app codes (TOTP), passkeys, Google and GitHub sign-in, an
  OpenID Connect provider, and several organizations per user.
- **An OpenAPI document** of every route, ready for Swagger UI.

The routes are JSON under `/auth`. You bring the pages (or use them from a single-page app),
and mild-auth brings the rules.

## Quick start

Add the crates:

```toml
[dependencies]
mild-auth = "0.1"
axum = "0.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Put this in `src/main.rs`. It is also in the repository as `examples/quickstart.rs`.

```rust,no_run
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
```

Run it:

```bash
cargo run
```

In another terminal, in the same folder, sign up:

```sh
curl -s -X POST http://localhost:3000/auth/sign-up \
  -H 'content-type: application/json' \
  -d '{"email": "alice@example.com", "password": "Correct-Horse-9", "name": "Alice"}'
```

```text
{"status":"check_email","message":"Check your inbox to continue."}
```

The verification mail is a file in `mail/`. In a real app the link in it opens a page of yours
(`AuthConfig::verify_email_url`) that posts the token. Here, post it with curl:

```sh
TOKEN=$(grep -ho 'token=[A-Za-z0-9_-]*' mail/*.eml | tail -n 1 | cut -d= -f2)
curl -s -X POST http://localhost:3000/auth/verify-email \
  -H 'content-type: application/json' -d "{\"token\": \"$TOKEN\"}"
```

```text
{"status":"email_verified"}
```

Sign in. The session cookie goes into `cookies.txt`:

```sh
curl -s -c cookies.txt -X POST http://localhost:3000/auth/sign-in \
  -H 'content-type: application/json' \
  -d '{"email": "alice@example.com", "password": "Correct-Horse-9"}'
```

```text
{"user":{"id":"…","email":"alice@example.com","name":"Alice","email_verified_at":"…","created_at":"…"}}
```

Call your route with the cookie, then without it:

```sh
curl -s -b cookies.txt http://localhost:3000/bookings
echo
curl -s http://localhost:3000/bookings
```

```text
bookings of organization … in unit …
{"error":{"code":"unauthenticated","message":"Sign in first.","request_id":"…"}}
```

Alice was the first account, so she owns the first organization and holds every permission
(`*:*`). Later accounts belong to no organization until a member with `members:create` adds
them (`POST /auth/organizations/{id}/members`). Until then they get 403 `no_organization`.

## Features

Everything above works with the default features. Turn on more in `Cargo.toml`:

```toml
[dependencies]
mild-auth = { version = "0.1", features = ["totp", "oidc"] }
```

| Feature     | Adds | Guide |
|-------------|------|-------|
| `totp`      | Authenticator app codes (TOTP) with recovery codes, asked after the password | [TOTP][guide-totp] |
| `passkey`   | Passkeys (WebAuthn) for sign-in | [Passkeys][guide-passkey] |
| `social`    | Sign in with Google and GitHub | [Social sign-in][guide-social] |
| `oidc`      | An OpenID Connect provider (authorization code flow with PKCE) for your other apps | [OpenID Connect][guide-oidc] |
| `multi-org` | Several organizations: users create them and belong to more than one | [Several organizations][guide-multi-org] |
| `redis`     | Nothing: not used by any code; it only adds the `redis` dependency | |
| `live`      | Nothing: not used by any code | |

## Guides

The guides are part of the API documentation on docs.rs, with examples that are compiled and
run as tests:

- [Getting started][guide-getting-started]: from the quick start to a real app (pages,
  protecting routes, production settings).
- [Configuration][guide-configuration]: every setting, environment variables, databases,
  mailers.
- [Organizations and permissions][guide-organizations]: organizations, units, roles,
  permission codes, plans, and how the principal is chosen.
- [Tokens and API keys][guide-tokens]: access and refresh tokens, the JWKS, verifying
  tokens in another service, API keys.
- [Security][guide-security]: what is stored and how, encryption keys and their rotation, the
  security log, rate limits.
- [Operations][guide-operations]: the operator routes (`admin_router`), migrations, plans,
  key rotation.
- [HTTP API][guide-http-api]: every route, the error format, and a walk-through with curl.
- [Code structure][guide-architecture]: the modules, the tables and what happens in a request.

## Examples

In the repository:

- `examples/quickstart.rs`: the quick start above (`cargo run --example quickstart`).
- `examples/dev_server.rs`: every route with Swagger UI at `/docs`, a mailbox page at
  `/dev/mail` and the operator routes
  (`cargo run --example dev_server --all-features`).
- `examples/migrate.rs`: applies the migrations to `DATABASE_URL`
  (`cargo run --example migrate`).
- `starter/`: a small app with plain HTML pages for sign-in, sign-up, email codes, password
  reset, profile, users, units and roles (`cargo run -p starter`).

## Requirements

- Rust 1.91.1 or newer, and a Tokio runtime (axum's).
- SQLite or PostgreSQL. mild-auth creates its own `auth_*` tables; your tables can reference
  `auth_users.id`, and can scope their rows with `organization_id` and `unit_id` columns like
  mild-auth's.
- mild-auth builds OpenSSL bindings (through `lettre`'s `native-tls`, for SMTP) and aws-lc
  (through `aws-lc-rs`, for signing keys). On Linux that needs a C compiler, `pkg-config`
  and the OpenSSL headers (Debian/Ubuntu: `build-essential pkg-config libssl-dev`). aws-lc
  may also need CMake on some platforms.

## License

Licensed under either of the Apache License, Version 2.0 (`LICENSE-APACHE`)
or the MIT license (`LICENSE-MIT`), at your option.

[`RequirePermission`]: https://docs.rs/mild-auth/latest/mild_auth/permission/struct.RequirePermission.html
[`Principal`]: https://docs.rs/mild-auth/latest/mild_auth/principal/struct.Principal.html
[guide-getting-started]: https://docs.rs/mild-auth/latest/mild_auth/guide/getting_started/index.html
[guide-configuration]: https://docs.rs/mild-auth/latest/mild_auth/guide/configuration/index.html
[guide-organizations]: https://docs.rs/mild-auth/latest/mild_auth/guide/organizations/index.html
[guide-tokens]: https://docs.rs/mild-auth/latest/mild_auth/guide/tokens/index.html
[guide-security]: https://docs.rs/mild-auth/latest/mild_auth/guide/security/index.html
[guide-operations]: https://docs.rs/mild-auth/latest/mild_auth/guide/operations/index.html
[guide-http-api]: https://docs.rs/mild-auth/latest/mild_auth/guide/http_api/index.html
[guide-architecture]: https://docs.rs/mild-auth/latest/mild_auth/guide/architecture/index.html
[guide-totp]: https://docs.rs/mild-auth/latest/mild_auth/guide/totp/index.html
[guide-passkey]: https://docs.rs/mild-auth/latest/mild_auth/guide/passkey/index.html
[guide-social]: https://docs.rs/mild-auth/latest/mild_auth/guide/social/index.html
[guide-oidc]: https://docs.rs/mild-auth/latest/mild_auth/guide/oidc/index.html
[guide-multi-org]: https://docs.rs/mild-auth/latest/mild_auth/guide/multi_org/index.html
