# Sign in with Google and GitHub (feature `social`)

```toml
mild-auth = { version = "0.1", features = ["social"] }
```

## Setting it up

1. Register an OAuth app at the provider
   ([Google Cloud console](https://console.cloud.google.com/apis/credentials),
   [GitHub developer settings](https://github.com/settings/developers)) with the callback URL
   `https://<your site>/auth/social/google/callback` or
   `https://<your site>/auth/social/github/callback`.
2. Give mild-auth the client id and secret, from the environment
   (`MILD_GOOGLE_CLIENT_ID`, `MILD_GOOGLE_CLIENT_SECRET`, `MILD_GITHUB_CLIENT_ID`,
   `MILD_GITHUB_CLIENT_SECRET`):

   ```rust
   let mut config = mild_auth::AuthConfig::new();
   // Providers whose variables are not set stay off.
   config.social = mild_auth::social::SocialProviders::from_env("https://app.example.com");
   ```

   or in code:

   ```rust
   use mild_auth::social::OAuthProvider;

   let mut config = mild_auth::AuthConfig::new();
   config.social.google = Some(OAuthProvider::google(
       "client-id.apps.googleusercontent.com",
       "client-secret",
       "https://app.example.com/auth/social/google/callback",
   ));
   ```

3. Link to `/auth/social/google/start?return_to=/dashboard` (or `github`) from your sign-in
   page. It is a plain link, not a `fetch`: the browser goes to the provider and comes back.

## The flow

- `GET /auth/social/{provider}/start?return_to=/path` stores a random `state`, PKCE values and,
  for Google, a `nonce` on the server (10 minutes, once). It puts the `state` into a short-lived
  cookie too, so the flow must finish in the same browser. Then it redirects to the provider.
- `GET /auth/social/{provider}/callback` checks the `state` against the cookie and the stored
  one, and exchanges the code with the PKCE verifier. For Google it verifies the ID token
  (signature from Google's JWKS, issuer, audience, expiry, nonce). For GitHub it reads the user
  and their primary verified email from the API. Then it signs in and redirects to `return_to`
  (only paths on your site; default [`after_sign_in_url`](crate::AuthConfig::after_sign_in_url)).
- Problems (cancelled, expired, another browser, email not verified at the provider) show a
  small HTML page and are written to the security log.

Which account signs in:

- An identity used before signs in to the same account. Accounts are matched by the provider's
  stable id (Google `sub`, GitHub `id`), never by email alone.
- A new identity whose **verified** email belongs to an account is linked to it. If that
  account had never verified its email, its password is removed, because whoever set it never
  proved the mailbox.
- Otherwise a new account is created, with the email already verified.

## Example

The start of the flow, in-process. No request goes to Google here:

```rust
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use mild_auth::social::OAuthProvider;
use tower::ServiceExt;

# #[tokio::main] async fn main() {
let mut config = mild_auth::AuthConfig::new();
config.social.google = Some(OAuthProvider::google(
    "client-id",
    "client-secret",
    "https://app.example.com/auth/social/google/callback",
));
# let db = mild_auth::db::connect("sqlite::memory:").await.unwrap();
# let auth = mild_auth::Auth::new(config, db, mild_auth::mailer::FileMailer::new(std::env::temp_dir().join("mild-auth-doc-mail")));
# auth.setup().await.unwrap();
let app: axum::Router = mild_auth::router(&auth);

let request = Request::get("/auth/social/google/start?return_to=/dashboard")
    .body(Body::empty())
    .unwrap();
let response = app.oneshot(request).await.unwrap();
assert_eq!(response.status(), StatusCode::SEE_OTHER);
let location = response.headers()[header::LOCATION].to_str().unwrap();
assert!(location.starts_with("https://accounts.google.com/o/oauth2/v2/auth?client_id=client-id&"));
assert!(location.contains("code_challenge_method=S256"));
let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
assert!(cookie.starts_with("mild_social_state="));
# }
```
