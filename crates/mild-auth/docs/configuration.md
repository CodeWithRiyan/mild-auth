# Configuration

Everything is set on an [`AuthConfig`](crate::AuthConfig): start from
[`AuthConfig::new`](crate::AuthConfig::new) (the defaults below) and change the public fields.
The struct is `#[non_exhaustive]`: new fields come with defaults, so your code keeps
compiling.

```rust
use std::time::Duration;

use mild_auth::{AuthConfig, AutoJoin, RateLimit, RateLimits};

let mut config = AuthConfig::new();
config.session_ttl = Duration::from_secs(7 * 24 * 60 * 60); // one week
config.auto_join = AutoJoin::EveryUser;
config.sign_in_rate_limits = RateLimits::both(RateLimit::per_minutes(20, 15));
config.organization_name = "Acme".to_owned();
config.organization_slug = "acme".to_owned();
assert_eq!(config.session_cookie_name, "mild_session");
```

## Every setting

| Field | Default | What it does |
|-------|---------|--------------|
| `password` | Argon2id, 19 MiB, 2 iterations, parallelism 1 | Cost of new password hashes ([`PasswordParams`](crate::PasswordParams)). Older hashes keep working and are upgraded at the next sign-in. |
| `session_ttl` | 14 days | Lifetime of a session and its cookie |
| `session_cookie_name` | `mild_session` | Name of the session cookie |
| `verify_email_url` | `http://localhost:3000/verify-email` | Your page that the verification link opens (`?token=...` is added) |
| `verify_email_ttl` | 24 hours | Lifetime of a verification link |
| `require_verified_email` | `true` | Refuse password sign-in (403 `email_not_verified`) until the email is verified |
| `challenge_ttl` | 10 minutes | Lifetime of sign-in codes, reset codes and magic links |
| `max_code_attempts` | 5 | Wrong guesses before a code stops working |
| `code_rate_limits` | 5 per 15 minutes per email and per IP | Requests for codes and links (sign-in code, magic link, reset, together) |
| `sign_in_rate_limits` | 10 per 15 minutes per email, 100 per IP | Sign-in attempts, right or wrong |
| `sign_up_rate_limits` | 5 per hour per email, 20 per IP | Sign-ups (each one sends a mail) |
| `magic_link_url` | `http://localhost:3000/auth/magic-link/verify` | Where magic links point: mild-auth's page on your server, as the browser sees it |
| `organization_name` | `My Organization` | Name of the organization created in an empty database |
| `organization_slug` | `my-organization` | Its slug (lowercase letters, digits, `-`) |
| `auto_join` | [`AutoJoin::FirstUser`](crate::AutoJoin) | Who joins the first organization when signing up: only the first user (as owner), or [`EveryUser`](crate::AutoJoin::EveryUser) (later users without a role) |
| `encryption_key` | none | The key-encryption key for secrets at rest (from `MILD_ENCRYPTION_KEY`). Needed for access tokens, the JWKS and TOTP. |
| `previous_encryption_key` | none | The old key while replacing `MILD_ENCRYPTION_KEY` (from `MILD_PREVIOUS_ENCRYPTION_KEY`) |
| `admin_token` | none | Bearer token of the operator routes; none refuses every operator request |
| `trusted_proxies` | none | Reverse proxies (IP networks) whose `X-Forwarded-For` names the client, read from the right; none ignores the header |
| `access_token_ttl` | 15 minutes | Lifetime of an access token (JWT) |
| `refresh_token_ttl` | 30 days | Lifetime of a refresh token (each refresh issues a new one) |
| `token_issuer` | `mild-auth` | `iss` claim of access tokens |
| `after_sign_in_url` | `/` | Where the magic link's page goes after signing in |
| `signing_key_grace` | 24 hours | How long replaced signing keys stay in the JWKS |
| `issuer_url` | `http://localhost:3000` | Public base URL of the OpenID Connect provider (used by the `oidc` feature) |
| `oidc_login_url` | none | Your sign-in page for signed-out users of `/oauth/authorize` (used by the `oidc` feature) |
| `authorization_code_ttl` | 5 minutes | Lifetime of an OpenID Connect authorization code (used by the `oidc` feature) |
| `totp_issuer` | `mild-auth` | Name authenticator apps show (feature `totp`) |
| `passkey_rp_id` | `localhost` | Your domain, e.g. `example.com` (feature `passkey`) |
| `passkey_origin` | `http://localhost:3000` | Your site's origin, e.g. `https://example.com` (feature `passkey`) |
| `passkey_rp_name` | `mild-auth` | Site name in the browser's passkey dialog (feature `passkey`) |
| `social` | no providers | Google and GitHub credentials (feature `social`) |

The fields marked "(feature ...)" exist only when that feature is on. The defaults, in code:

```rust
use std::time::Duration;

use mild_auth::{AuthConfig, AutoJoin, PasswordParams, RateLimit, RateLimits};

let config = AuthConfig::new();
let minutes = |m: u64| Duration::from_secs(m * 60);
let hours = |h: u64| minutes(h * 60);
assert_eq!(config.password, PasswordParams { memory_kib: 19 * 1024, iterations: 2, parallelism: 1 });
assert_eq!(config.session_ttl, hours(14 * 24));
assert_eq!(config.session_cookie_name, "mild_session");
assert_eq!(config.verify_email_url, "http://localhost:3000/verify-email");
assert_eq!(config.verify_email_ttl, hours(24));
assert!(config.require_verified_email);
assert_eq!(config.challenge_ttl, minutes(10));
assert_eq!(config.max_code_attempts, 5);
assert_eq!(config.code_rate_limits, RateLimits::both(RateLimit::per_minutes(5, 15)));
assert_eq!(config.sign_in_rate_limits, RateLimits {
    per_email: RateLimit::per_minutes(10, 15),
    per_ip: RateLimit::per_minutes(100, 15),
});
assert_eq!(config.sign_up_rate_limits, RateLimits {
    per_email: RateLimit::per_minutes(5, 60),
    per_ip: RateLimit::per_minutes(20, 60),
});
assert_eq!(config.magic_link_url, "http://localhost:3000/auth/magic-link/verify");
assert_eq!(config.organization_name, "My Organization");
assert_eq!(config.organization_slug, "my-organization");
assert_eq!(config.auto_join, AutoJoin::FirstUser);
assert!(config.encryption_key.is_none() && config.previous_encryption_key.is_none());
assert!(config.admin_token.is_none());
assert!(config.trusted_proxies.is_empty());
assert_eq!(config.access_token_ttl, minutes(15));
assert_eq!(config.refresh_token_ttl, hours(30 * 24));
assert_eq!(config.token_issuer, "mild-auth");
assert_eq!(config.after_sign_in_url, "/");
assert_eq!(config.signing_key_grace, hours(24));
assert_eq!(config.issuer_url, "http://localhost:3000");
assert!(config.oidc_login_url.is_none());
assert_eq!(config.authorization_code_ttl, minutes(5));
#[cfg(feature = "totp")]
assert_eq!(config.totp_issuer, "mild-auth");
#[cfg(feature = "passkey")]
assert_eq!(
    (config.passkey_rp_id.as_str(), config.passkey_origin.as_str(), config.passkey_rp_name.as_str()),
    ("localhost", "http://localhost:3000", "mild-auth")
);
#[cfg(feature = "social")]
assert!(config.social.google.is_none() && config.social.github.is_none());
```

## Environment variables

mild-auth reads no environment variable by itself. These helpers read them when you call them:

| Variable | Read by | Meaning |
|----------|---------|---------|
| `DATABASE_URL` | [`db::connect_from_env`](crate::db::connect_from_env) | `postgres://...` or `sqlite://...`; unset: the SQLite file `mild_auth.db` (with a warning in the log) |
| `MILD_ENCRYPTION_KEY` | [`EncryptionKey::from_env`](crate::crypto::EncryptionKey::from_env) | 32 random bytes in base64 (`openssl rand -base64 32`) |
| `MILD_PREVIOUS_ENCRYPTION_KEY` | [`EncryptionKey::previous_from_env`](crate::crypto::EncryptionKey::previous_from_env) | The old key, only while replacing it |
| `MILD_SMTP_URL` | [`SmtpMailer::from_env`](crate::mailer::SmtpMailer::from_env) | e.g. `smtp://127.0.0.1:1025`, `smtp://host:587?tls=required`, `smtps://user:password@host:465` |
| `MILD_MAIL_FROM` | [`SmtpMailer::from_env`](crate::mailer::SmtpMailer::from_env) | Sender address; default `mild-auth@localhost` |
| `MILD_GOOGLE_CLIENT_ID`, `MILD_GOOGLE_CLIENT_SECRET` | `social::SocialProviders::from_env` (feature `social`) | Google sign-in |
| `MILD_GITHUB_CLIENT_ID`, `MILD_GITHUB_CLIENT_SECRET` | `social::SocialProviders::from_env` (feature `social`) | GitHub sign-in |

The admin token has no helper: read `MILD_ADMIN_TOKEN` (or any name you like) yourself, as in
[getting started](crate::guide::getting_started#before-going-live).

```rust
use mild_auth::crypto::EncryptionKey;

// A new key, e.g. for a test; in production, generate it once and keep it in the environment.
let key = EncryptionKey::generate().unwrap();
let text = key.to_base64();
assert_eq!(EncryptionKey::from_base64(&text).unwrap(), key);
```

## Database

SQLite and PostgreSQL, through SeaORM and sqlx. mild-auth creates and migrates its own tables,
all named `auth_*`. [`Auth::setup`](crate::Auth::setup) runs the migrations. You can also run
them yourself with [`Migrator`](crate::Migrator).

```rust
# #[tokio::main] async fn main() -> Result<(), Box<dyn std::error::Error>> {
// In memory (tests); a file: "sqlite://app.db?mode=rwc"; PostgreSQL: "postgres://user:password@host/db"
let db = mild_auth::db::connect("sqlite::memory:").await?;
let auth = mild_auth::Auth::new(
    mild_auth::AuthConfig::new(),
    db,
    mild_auth::mailer::FileMailer::new("target/mail"),
);
auth.setup().await?;
# Ok(()) }
```

[`db::connect`](crate::db::connect) turns on WAL journaling, a 5-second busy timeout and
foreign keys for SQLite. Use the returned connection (`sea_orm::DatabaseConnection`) for your
own tables too, or keep a separate pool.

## Mail

mild-auth sends plain-text mails (verification links, codes, magic links, "you already have an
account") through an [`AuthMailer`](crate::mailer::AuthMailer):

- [`FileMailer`](crate::mailer::FileMailer) writes each mail as an `.eml` file into a folder.
  It is meant for development and tests.
- [`SmtpMailer`](crate::mailer::SmtpMailer) sends over SMTP (plain, STARTTLS or TLS).
- Your own type: implement the trait for your mail API.

```rust
use mild_auth::mailer::{AuthMailer, MailError};

struct LogMailer;

impl AuthMailer for LogMailer {
    async fn send(&self, to: &str, subject: &str, _body: &str) -> Result<(), MailError> {
        println!("mail to {to}: {subject}");
        Ok(())
    }
}

# #[tokio::main] async fn main() {
let db = mild_auth::db::connect("sqlite::memory:").await.unwrap();
let auth = mild_auth::Auth::new(mild_auth::AuthConfig::new(), db, LogMailer);
# let _ = auth;
# }
```

When sending fails, the route answers 500 `internal_error` and the error is logged with
`tracing`.

## Logging

mild-auth logs with [`tracing`](https://crates.io/crates/tracing): warnings for refused
tokens and replays, errors for failures, never passwords, codes or tokens. Install a
subscriber (e.g. `tracing-subscriber`) to see them. Security events also go to the database
table `auth_security_events` (see [security](crate::guide::security)).
