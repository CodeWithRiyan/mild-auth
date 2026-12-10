# Tokens and API keys

Browsers use the session cookie. Other clients use one of these:

| Credential | For | Lifetime | Sent as |
|------------|-----|----------|---------|
| Access token (RS256 JWT) | Single-page apps on another site, mobile apps, your other services | 15 minutes ([`access_token_ttl`](crate::AuthConfig::access_token_ttl)) | `Authorization: Bearer <jwt>` |
| Refresh token | Getting new access tokens | 30 days ([`refresh_token_ttl`](crate::AuthConfig::refresh_token_ttl)), works once | `POST /auth/token` body |
| API key | Scripts, integrations, machines | Until it expires or is revoked | `Authorization: Bearer mild_...` |

Access tokens and API keys go through the same [`layer`](crate::layer) and extractors as the
cookie: your handlers do not change.

Access tokens, the JWKS and TOTP need [`AuthConfig::encryption_key`](crate::AuthConfig::encryption_key),
because the private signing keys are stored encrypted.

## Access and refresh tokens

`POST /auth/token` with `{"grant_type": "session"}` and the session cookie issues both. The
token is for the organization and unit of that request (the `x-organization-id` / `x-unit-id`
headers, or the user's own):

```json
{
  "access_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 900,
  "refresh_token": "...",
  "refresh_token_expires_in": 2592000
}
```

Before the access token expires, `POST /auth/token` with
`{"grant_type": "refresh_token", "refresh_token": "..."}` returns new tokens. The refresh token
is used up. Presenting it again counts as theft: the whole family of tokens is revoked and the
browser session that started it is signed out. Signing out and password resets end the
families of that session too.

The access token's claims ([`AccessClaims`](crate::jwt::AccessClaims)): `sub` (user), `org`,
`unit`, `perms` (the role's codes in that unit), `plan_locked` / `plan_unlocked` (the plan
rules), `sid` (the family), `iss`, `iat`, `exp`, `jti`.
[`AccessClaims::allows`](crate::jwt::AccessClaims::allows) answers like the server's guard at
issue time.

When the server receives an access token, it checks the signature and expiry, that the family
is not revoked, and **the database as it is now**. A token never grants more than the user's
current role: if the role lost a code, the token lost it too.

### Verifying tokens in another service

Another service can verify tokens without the database, with the public keys from
`GET /.well-known/jwks.json` (cache them; refetch when a token has an unknown `kid`). With
[`jsonwebtoken`](https://crates.io/crates/jsonwebtoken) (and its `aws_lc_rs` or `rust_crypto`
feature):

```rust
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use mild_auth::jwt::AccessClaims;

/// Verifies `token` with a JWKS document (`{"keys": [...]}`); `None` if invalid or expired.
fn verify(token: &str, jwks: &serde_json::Value) -> Option<AccessClaims> {
    let kid = decode_header(token).ok()?.kid?;
    let key = jwks["keys"].as_array()?.iter().find(|k| k["kid"] == kid.as_str())?;
    let key = DecodingKey::from_rsa_components(key["n"].as_str()?, key["e"].as_str()?).ok()?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&["mild-auth"]); // AuthConfig::token_issuer
    validation.validate_aud = false; // access tokens have no audience
    decode::<AccessClaims>(token, &key, &validation).ok().map(|data| data.claims)
}
# use axum::body::Body;
# use axum::http::{Request, header};
# use tower::ServiceExt;
# #[tokio::main] async fn main() {
# let mut config = mild_auth::AuthConfig::new();
# config.password = mild_auth::PasswordParams { memory_kib: 64, iterations: 1, parallelism: 1 };
# config.encryption_key = Some(mild_auth::crypto::EncryptionKey::generate().unwrap());
# config.require_verified_email = false;
# let db = mild_auth::db::connect("sqlite::memory:").await.unwrap();
# let auth = mild_auth::Auth::new(config, db, mild_auth::mailer::FileMailer::new(std::env::temp_dir().join("mild-auth-doc-mail")));
# auth.setup().await.unwrap();
# let app: axum::Router = mild_auth::router(&auth);
# let call = |request: Request<Body>| { let app = app.clone(); async move {
#     let response = app.oneshot(request).await.unwrap();
#     let cookie = response.headers().get(header::SET_COOKIE).map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned());
#     let body = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
#     (cookie, serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_default())
# }};
# let json = |path: &str, body: serde_json::Value, cookie: Option<&str>| {
#     let mut request = Request::post(path).header(header::CONTENT_TYPE, "application/json");
#     if let Some(cookie) = cookie { request = request.header(header::COOKIE, cookie); }
#     request.body(Body::from(body.to_string())).unwrap()
# };
# let account = serde_json::json!({ "email": "alice@example.com", "password": "Correct-Horse-9" });
# call(json("/auth/sign-up", account.clone(), None)).await;
# let (cookie, _) = call(json("/auth/sign-in", account, None)).await;
# let (_, tokens) = call(json("/auth/token", serde_json::json!({ "grant_type": "session" }), cookie.as_deref())).await;
# let (_, jwks) = call(Request::get("/.well-known/jwks.json").body(Body::empty()).unwrap()).await;
# let access_token = tokens["access_token"].as_str().unwrap();

// `access_token` from POST /auth/token, `jwks` from GET /.well-known/jwks.json:
let claims = verify(access_token, &jwks).expect("a valid token");
assert!(claims.allows("bookings:create")); // the first user is the owner: *:*
assert!(verify("not a token", &jwks).is_none());
# }
```

This checks what the token said when it was issued (up to 15 minutes ago). For decisions that
must see revocations at once, send the request to the app that has the database, or verify
there with [`jwt::verify`](crate::jwt::verify).

## API keys

Members create keys for scripts and integrations:

```text
POST /auth/organizations/{organization_id}/api-keys
{"name": "CI deploys", "permissions": ["bookings:read"], "expires_at": "2027-01-01T00:00:00Z"}
```

The answer contains the key, `mild_<prefix>_<secret>`, once. Only the prefix and a SHA-256
hash are stored: a lost key cannot be shown again, only replaced.

- The key acts for the member who created it, in the key's organization and unit (or another
  unit named by the request).
- On every request it may do what the member's role allows **now**, limited by the
  organization's plans **and** by the key's own codes. Creating a key needs `api_keys:create`
  and every code of the key.
- It stops working when it expires, when it is revoked
  (`DELETE /auth/organizations/{organization_id}/api-keys/{id}`), or while its creator is not a
  member of the organization. If the creator is added back, the key works again, with their
  new role.
- API keys cannot create API keys, cannot get access tokens, and do not work on account routes
  (those answer 401 `api_key_not_accepted`).
- Uses, failures, creation and revocation go to the security log: a use at most once a minute
  per key, or whenever the IP address changes.

In a handler, [`Principal::api_key_id`](crate::Principal::api_key_id) tells whether the
request came with an API key, and [`Principal::access_token`](crate::Principal::access_token)
gives the claims of an access token.

The [HTTP API walk-through](crate::guide::http_api#walk-through) creates and uses both kinds.
