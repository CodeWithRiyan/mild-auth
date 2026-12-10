# Authenticator app codes (feature `totp`)

```toml
mild-auth = { version = "0.1", features = ["totp"] }
```

Users can add a second step to their **password** sign-in: a 6-digit code from an
authenticator app (Google Authenticator, 1Password, Authy, ...). Each user gets 10 recovery
codes for when the phone is lost. TOTP needs
[`AuthConfig::encryption_key`](crate::AuthConfig::encryption_key): the secret is stored
encrypted, since the server must read it back to check codes.

Settings: [`totp_issuer`](crate::AuthConfig::totp_issuer), the name the app shows next to the
account (default `mild-auth`).

## The flow

| Step | Route | Answer |
|------|-------|--------|
| Set up (signed in) | `POST /auth/totp/enroll` | `otpauth_uri` (show it as a QR code), `secret` (to type in), `recovery_codes` (show once), `expires_in` |
| Confirm with a code from the app | `POST /auth/totp/confirm` `{"code"}` | `{"status": "totp_enabled"}` |
| Sign in: password | `POST /auth/sign-in` | `{"status": "totp_required", "mfa_token", "expires_in"}`, and no cookie yet |
| Sign in: code | `POST /auth/sign-in/totp` `{"mfa_token", "code"}` or `{"mfa_token", "recovery_code"}` | The user and the session cookie, like `/auth/sign-in` |
| Turn off (signed in) | `DELETE /auth/totp` `{"code"}` or `{"recovery_code"}` | `{"status": "totp_disabled"}` |

Codes are 6 digits, 30 seconds, SHA-1 (what every app supports), with one step of clock drift
either way. A code is accepted once (never twice, never an older one). 5 attempts per 15
minutes per user. The `mfa_token` lasts 5 minutes. Sign-ins by email code, magic link, passkey
or Google/GitHub do not ask for TOTP.

## Example

The whole flow, in-process (as in a test of your app):

```rust
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use totp_rs::{Algorithm, Builder, Secret};

/// POSTs JSON; returns the status, the JSON answer and the session cookie (if set).
async fn post(app: &axum::Router, path: &str, body: Value, cookie: Option<&str>) -> (StatusCode, Value, Option<String>) {
    let mut request = Request::post(path).header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app.clone().oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = response.status();
    let cookie = response.headers().get(header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned());
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), cookie)
}

# #[tokio::main] async fn main() {
let mut config = mild_auth::AuthConfig::new();
config.encryption_key = Some(mild_auth::crypto::EncryptionKey::generate().unwrap());
# config.password = mild_auth::PasswordParams { memory_kib: 64, iterations: 1, parallelism: 1 };
# config.require_verified_email = false;
# let db = mild_auth::db::connect("sqlite::memory:").await.unwrap();
# let auth = mild_auth::Auth::new(config, db, mild_auth::mailer::FileMailer::new(std::env::temp_dir().join("mild-auth-doc-mail")));
# auth.setup().await.unwrap();
let app: axum::Router = mild_auth::router(&auth);
let account = json!({ "email": "alice@example.com", "password": "Correct-Horse-9" });
# post(&app, "/auth/sign-up", account.clone(), None).await;
let (_, _, cookie) = post(&app, "/auth/sign-in", account.clone(), None).await;
let cookie = cookie.unwrap();

// 1. Set up: the app would show `otpauth_uri` as a QR code.
let (_, enroll, _) = post(&app, "/auth/totp/enroll", json!({}), Some(&cookie)).await;
// The authenticator app (here: the totp-rs crate) reads the base32 secret.
let secret = Secret::try_from_base32(enroll["secret"].as_str().unwrap()).unwrap();
let authenticator = Builder::new()
    .with_algorithm(Algorithm::SHA1)
    .with_secret(secret)
    .with_account_name("alice@example.com")
    .build_noncompliant();
let recovery_code = enroll["recovery_codes"][0].as_str().unwrap().to_owned();

// 2. Confirm with the app's current code.
let code = authenticator.generate_current().to_string();
let (status, answer, _) = post(&app, "/auth/totp/confirm", json!({ "code": code }), Some(&cookie)).await;
assert_eq!((status, answer), (StatusCode::OK, json!({ "status": "totp_enabled" })));

// 3. From now on the password alone gives an mfa_token, not a session.
let (_, first, no_cookie) = post(&app, "/auth/sign-in", account, None).await;
assert_eq!(first["status"], "totp_required");
assert!(no_cookie.is_none());

// 4. The second step, here with a recovery code (the current code was just used).
let second = json!({ "mfa_token": first["mfa_token"], "recovery_code": recovery_code });
let (status, signed_in, session) = post(&app, "/auth/sign-in/totp", second, None).await;
assert_eq!(status, StatusCode::OK);
assert_eq!(signed_in["user"]["email"], "alice@example.com");
assert!(session.is_some());
# }
```

[`totp::is_enabled`](crate::totp::is_enabled) tells whether a user has TOTP on, e.g. to show it
on a profile page.
