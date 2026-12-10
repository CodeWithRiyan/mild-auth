# OpenID Connect provider (feature `oidc`)

```toml
mild-auth = { version = "0.1", features = ["oidc"] }
```

Your server becomes an OpenID Connect provider: your other apps ("clients", e.g. a wiki, a
dashboard, a mobile app) let users sign in with their account on your server. It supports the
authorization code flow with PKCE (S256), as in OpenID Connect Core 1.0, Discovery 1.0,
RFC 6749, RFC 7636 and RFC 9207. Any standard OpenID Connect client library works with it.

## Setting it up

- [`issuer_url`](crate::AuthConfig::issuer_url): your server's public base URL, e.g.
  `https://auth.example.com`. The discovery document is
  `{issuer_url}/.well-known/openid-configuration`.
- [`oidc_login_url`](crate::AuthConfig::oidc_login_url): your sign-in page. A signed-out user
  of `/oauth/authorize` is sent there with `?return_to=<the authorize URL>`; after signing in,
  send the browser back to `return_to`. Without it, clients get the error `login_required`.
- [`encryption_key`](crate::AuthConfig::encryption_key): ID tokens are signed with the same
  keys as access tokens.
- Register each client, with the operator route `POST /admin/oauth/clients` or with
  [`oidc::create_client`](crate::oidc::create_client). The answer contains the client secret
  once. Public clients (mobile and single-page apps) get no secret and rely on PKCE.

```text
POST /admin/oauth/clients
Authorization: Bearer <admin token>

{"name": "Wiki", "redirect_uris": ["https://wiki.example.com/callback"],
 "allowed_scopes": ["openid", "email", "profile"],
 "post_logout_redirect_uris": ["https://wiki.example.com/"], "public": false}
```

Redirect URIs must match exactly. They are `https`, `http` on localhost, or an app's private
scheme (`com.example.app:/callback`).

## What clients see

| Endpoint | |
|----------|---|
| `GET /.well-known/openid-configuration` | Discovery |
| `GET /oauth/authorize` | The browser signs in (your page) and consents (mild-auth's page, once per client and scopes) |
| `POST /oauth/token` | Code + PKCE verifier → `id_token`, `access_token` (client authentication: `client_secret_basic`, `client_secret_post`, or none for public clients) |
| `GET /oauth/userinfo` | The user's claims, with the access token |
| `GET /oauth/logout` | Sign-out started by the client (RP-Initiated Logout), with a confirmation page |
| `GET /.well-known/jwks.json` | The public keys of the tokens |

Scopes: `openid` (always), `email` (`email`, `email_verified`), `profile` (`name`). The `sub`
claim is the user's id. Errors of `/oauth/*` use the OAuth format
(`{"error", "error_description"}`) that client libraries expect.

## Example

Registering a client and reading the discovery document, in-process:

```rust
use axum::body::Body;
use axum::http::Request;
use mild_auth::oidc::{self, NewClient};
use tower::ServiceExt;

# #[tokio::main] async fn main() {
let mut config = mild_auth::AuthConfig::new();
config.issuer_url = "https://auth.example.com".to_owned();
config.oidc_login_url = Some("https://auth.example.com/sign-in".to_owned());
# let db = mild_auth::db::connect("sqlite::memory:").await.unwrap();
# let auth = mild_auth::Auth::new(config, db, mild_auth::mailer::FileMailer::new(std::env::temp_dir().join("mild-auth-doc-mail")));
# auth.setup().await.unwrap();

let (client, secret) = oidc::create_client(
    auth.db(),
    NewClient {
        name: "Wiki".to_owned(),
        redirect_uris: vec!["https://wiki.example.com/callback".to_owned()],
        allowed_scopes: vec!["openid".to_owned(), "email".to_owned()],
        post_logout_redirect_uris: vec![],
        public: false,
    },
    auth.now(),
)
.await
.unwrap();
assert!(secret.is_some()); // give it to the wiki with client.client_id; it is not stored

let app: axum::Router = mild_auth::router(&auth);
let request = Request::get("/.well-known/openid-configuration").body(Body::empty()).unwrap();
let response = app.oneshot(request).await.unwrap();
let body = axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap();
let discovery: serde_json::Value = serde_json::from_slice(&body).unwrap();
assert_eq!(discovery["issuer"], "https://auth.example.com");
assert_eq!(discovery["token_endpoint"], "https://auth.example.com/oauth/token");
assert_eq!(discovery["code_challenge_methods_supported"], serde_json::json!(["S256"]));
# let _ = client;
# }
```

The whole flow, with the `openidconnect` client library, is in the crate's tests
(`tests/oidc.rs`).
