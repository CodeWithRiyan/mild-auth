# Operations

## The operator routes

[`admin_router`](crate::admin_router) holds the routes for whoever runs the service: plans,
entitlements, signing keys, data keys, the security log (and OpenID Connect clients with the
`oidc` feature). They are not part of [`router`](crate::router). Mount them where operators
can reach them, e.g. on an internal port, or under the same server if the token is strong.

Every request needs `Authorization: Bearer <token>` with
[`AuthConfig::admin_token`](crate::AuthConfig::admin_token). Without a configured token every
request is refused. A session cookie, even the owner's, is not enough.

```rust
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt;

# #[tokio::main] async fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut config = mild_auth::AuthConfig::new();
config.admin_token = Some("a-long-random-token".to_owned()); // e.g. from MILD_ADMIN_TOKEN
let db = mild_auth::db::connect("sqlite::memory:").await?;
let auth = mild_auth::Auth::new(config, db, mild_auth::mailer::FileMailer::new("mail"));
auth.setup().await?;

let operators: axum::Router = mild_auth::admin_router(&auth);

let request = Request::get("/admin/plans")
    .header(header::AUTHORIZATION, "Bearer a-long-random-token")
    .body(Body::empty())?;
assert_eq!(operators.clone().oneshot(request).await?.status(), StatusCode::OK);

let without_token = Request::get("/admin/plans").body(Body::empty())?;
assert_eq!(operators.oneshot(without_token).await?.status(), StatusCode::UNAUTHORIZED);
# Ok(()) }
```

| Route | What it does |
|-------|--------------|
| `GET /admin/plans` | Every plan and the codes it unlocks |
| `PUT /admin/plans/{plan_code}` | Set the codes a plan unlocks: `{"permissions": ["reports:export"]}` |
| `GET /admin/organizations/{organization_id}/entitlements` | An organization's plans |
| `PUT /admin/organizations/{organization_id}/entitlements/{plan_code}` | Give a plan: `{"until": null}` or a date |
| `DELETE /admin/organizations/{organization_id}/entitlements/{plan_code}` | End a plan now |
| `GET /admin/signing-keys` | The signing keys (no private material) |
| `POST /admin/signing-keys` | Rotate the signing key |
| `DELETE /admin/signing-keys/{kid}` | Retire a signing key at once |
| `GET /admin/data-keys` | The data keys and how many secrets each encrypts |
| `POST /admin/data-keys/rotate` | Rotate the data key; re-encrypts in the background |
| `POST /admin/data-keys/reencrypt` | Re-encrypt what is left and retire unused data keys |
| `POST /admin/data-keys/rewrap` | After replacing `MILD_ENCRYPTION_KEY` |
| `GET /admin/security-events` | The security log; filters `kind`, `user_id`, `organization_id`, `before`, `limit` |
| `GET /admin/oauth/clients` | OpenID Connect clients (feature `oidc`) |
| `POST /admin/oauth/clients` | Register a client; the secret is shown once (feature `oidc`) |
| `DELETE /admin/oauth/clients/{client_id}` | Delete a client (feature `oidc`) |

[`admin_openapi`](crate::admin_openapi) describes them, separately from
[`openapi`](crate::openapi()).

## OpenAPI and Swagger UI

[`openapi()`](crate::openapi()) returns the OpenAPI document of the routes of
[`router`](crate::router), with the routes of the features that are on. Serve it with any
viewer, e.g. [`utoipa-swagger-ui`](https://crates.io/crates/utoipa-swagger-ui) (with its `axum`
feature):

```rust
use utoipa_swagger_ui::SwaggerUi;

# fn run(auth: mild_auth::Auth) {
let mut document = mild_auth::openapi();
document.merge(mild_auth::admin_openapi()); // only if you also mount admin_router
let app: axum::Router = axum::Router::new()
    .merge(SwaggerUi::new("/docs").url("/api-docs/openapi.json", document))
    .merge(mild_auth::router(&auth));
# }
```

The repository's `examples/dev_server.rs` does this, with a page showing the mails.

## Migrations and upgrades

[`Auth::setup`](crate::Auth::setup) applies the migrations that are missing and creates the
first organization if there is none. Call it at every start: it is safe to run from several
servers at once. After upgrading mild-auth, the next start applies the new migrations.

To run the migrations on their own (e.g. in a deploy step):

```rust
use mild_auth::Migrator;
use sea_orm_migration::MigratorTrait;

# #[tokio::main] async fn main() -> Result<(), Box<dyn std::error::Error>> {
let db = mild_auth::db::connect("sqlite::memory:").await?;
Migrator::up(&db, None).await?;
assert!(Migrator::get_pending_migrations(&db).await?.is_empty());
# Ok(()) }
```

(This needs the `sea-orm-migration` crate in your dependencies, for the `MigratorTrait`.)

The tables are all named `auth_*`. Back them up with the rest of your database. Keep
`MILD_ENCRYPTION_KEY` somewhere else: a backup without it cannot decrypt the signing keys and
TOTP secrets, which is the point.

## Routine tasks

| Task | How |
|------|-----|
| Rotate the signing key | `POST /admin/signing-keys` (old keys keep verifying for 24 hours) |
| Rotate the data key | `POST /admin/data-keys/rotate`, then watch `GET /admin/data-keys` |
| Replace `MILD_ENCRYPTION_KEY` | See [security](crate::guide::security#replacing-mild_encryption_key) |
| Revoke a stolen device's tokens | [`jwt::revoke_family`](crate::jwt::revoke_family) with the token's `sid` |
| Look into a suspicious account | `GET /admin/security-events?user_id=...` |
| Give or end a plan | `PUT` / `DELETE /admin/organizations/{id}/entitlements/{plan}` |
