# Several organizations (feature `multi-org`)

```toml
mild-auth = { version = "0.1", features = ["multi-org"] }
```

Without this feature there is exactly one organization, and `POST /auth/organizations`
answers 409 `single_organization`. With it:

- any signed-in user can create an organization (`POST /auth/organizations`
  `{"name", "slug"}`) and becomes its owner, in its Head Office;
- a user can be a member of several organizations (added by their members, as usual);
- `GET /auth/organizations` lists the user's organizations, with
  `"single_organization": false` so a user interface knows to show a switcher.

A user with several organizations chooses one per request, with the `x-organization-id` header
or an `organization_id` path parameter. Without one, requests that need an organization answer
400 `organization_required`. An access token or API key is always for one organization.

Slugs are lowercase letters, digits and `-`, unique across the server.

## Example

```rust
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;

/// Sends a request; returns the status, the JSON answer and the session cookie (if set).
async fn send(app: &axum::Router, request: Request<Body>) -> (StatusCode, Value, Option<String>) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cookie = response.headers().get(header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned());
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), cookie)
}

fn post(path: &str, body: Value, cookie: Option<&str>) -> Request<Body> {
    let mut request = Request::post(path).header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    request.body(Body::from(body.to_string())).unwrap()
}

# #[tokio::main] async fn main() {
# let mut config = mild_auth::AuthConfig::new();
# config.password = mild_auth::PasswordParams { memory_kib: 64, iterations: 1, parallelism: 1 };
# config.require_verified_email = false;
# let db = mild_auth::db::connect("sqlite::memory:").await.unwrap();
# let auth = mild_auth::Auth::new(config, db, mild_auth::mailer::FileMailer::new(std::env::temp_dir().join("mild-auth-doc-mail")));
# auth.setup().await.unwrap();
let app: axum::Router = mild_auth::router(&auth);
# let account = json!({ "email": "alice@example.com", "password": "Correct-Horse-9" });
# send(&app, post("/auth/sign-up", account.clone(), None)).await;
# let (_, _, cookie) = send(&app, post("/auth/sign-in", account, None)).await;
# let cookie = cookie.unwrap();
// Alice owns "My Organization" (the first one) and creates a second one.
let second = json!({ "name": "Second Company", "slug": "second-company" });
let (status, created, _) = send(&app, post("/auth/organizations", second, Some(&cookie))).await;
assert_eq!(status, StatusCode::CREATED);
let second_id = created["id"].as_str().unwrap().to_owned();

let list = Request::get("/auth/organizations").header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
let (_, organizations, _) = send(&app, list).await;
assert_eq!(organizations["single_organization"], false);
assert_eq!(organizations["organizations"].as_array().unwrap().len(), 2);

// Which one? Without a choice: 400 organization_required.
let current = Request::get("/auth/organizations/current").header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
let (status, error, _) = send(&app, current).await;
assert_eq!(status, StatusCode::BAD_REQUEST);
assert_eq!(error["error"]["code"], "organization_required");

let current = Request::get("/auth/organizations/current")
    .header(header::COOKIE, &cookie)
    .header("x-organization-id", &second_id)
    .body(Body::empty())
    .unwrap();
let (_, current, _) = send(&app, current).await;
assert_eq!(current["organization"]["name"], "Second Company");
assert_eq!(current["role"]["name"], "Owner");
# }
```
