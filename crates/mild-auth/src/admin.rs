//! Operator routes: plans, entitlements, signing keys, data keys and the security log.
//!
//! These change what organizations may do, so they are **not** part of [`router`](crate::router):
//! mount [`admin_router`] where operators can reach it. Every request needs
//! `Authorization: Bearer <admin token>` with [`AuthConfig::admin_token`](crate::AuthConfig);
//! without a configured token every request is refused. A session cookie (even the owner's)
//! does not grant access.

use std::collections::BTreeMap;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use chrono::{DateTime, Utc};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::entity::{entitlement, plan_permission, signing_key};
use crate::error::{ApiError, ApiJson, ErrorResponse, request_context};
use crate::keyring::{self, DataKeyStatus, KeyringError};
use crate::plan::{self, PlanError};
use crate::security::{self, EventFilter, SecurityEvent};
use crate::signing::{self, SigningError};
use crate::{Auth, token};

/// The operator routes under `/admin`. They need [`AuthConfig::admin_token`](crate::AuthConfig).
pub fn admin_router<S>(auth: &Auth) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let router = Router::new()
        .route("/admin/plans", get(list_plans))
        .route("/admin/plans/{plan_code}", put(set_plan))
        .route(
            "/admin/organizations/{organization_id}/entitlements",
            get(list_entitlements),
        )
        .route(
            "/admin/organizations/{organization_id}/entitlements/{plan_code}",
            put(grant).delete(revoke),
        )
        .route(
            "/admin/signing-keys",
            get(list_signing_keys).post(rotate_signing_key),
        )
        .route(
            "/admin/signing-keys/{kid}",
            axum::routing::delete(retire_signing_key),
        )
        .route("/admin/data-keys", get(list_data_keys))
        .route("/admin/data-keys/rotate", post(rotate_data_key))
        .route("/admin/data-keys/reencrypt", post(reencrypt))
        .route("/admin/data-keys/rewrap", post(rewrap))
        .route("/admin/security-events", get(list_security_events));
    #[cfg(feature = "oidc")]
    let router = crate::oidc::add_admin_routes(router);
    router
        .layer(axum::middleware::from_fn_with_state(
            auth.clone(),
            require_admin,
        ))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(axum::middleware::from_fn(request_context))
        .with_state(auth.clone())
}

async fn require_admin(State(auth): State<Auth>, request: Request, next: Next) -> Response {
    let presented = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    let allowed = match (auth.config().admin_token.as_deref(), presented) {
        // Compare hashes so the comparison time does not depend on the token.
        (Some(expected), Some(presented)) if !expected.is_empty() => {
            token::hash(expected) == token::hash(presented)
        }
        _ => false,
    };
    if allowed {
        return next.run(request).await;
    }
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_admin_token",
        "This route needs the operator token.",
    )
    .with_header(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"))
    .into_response()
}

fn plan_error(err: PlanError) -> ApiError {
    let invalid = |field: &str, code: &str, message: String| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
            "Some fields are invalid.",
        )
        .with_details(json!({ "fields": { field: [{ "code": code, "message": message }] } }))
    };
    match err {
        PlanError::InvalidPlanCode(code) => invalid(
            "plan_code",
            "invalid_plan_code",
            format!("{code:?} is not a lowercase slug such as pro"),
        ),
        PlanError::InvalidPermission(code) => invalid(
            "permissions",
            "invalid_permission",
            format!(
                "{code:?} is not resource:action or resource:* in lowercase (*:* cannot be in a plan)"
            ),
        ),
        PlanError::EndsInPast => {
            invalid("until", "in_the_past", "must be in the future".to_owned())
        }
        PlanError::OrganizationNotFound => ApiError::new(
            StatusCode::NOT_FOUND,
            "organization_not_found",
            "No such organization.",
        ),
        PlanError::Db(err) => err.into(),
    }
}

fn signing_error(err: SigningError) -> ApiError {
    ApiError::internal(err)
}

// ---------------------------------------------------------------------------------------------
// Plans

#[derive(Serialize, ToSchema)]
pub(crate) struct PlanResponse {
    #[schema(example = "pro")]
    plan_code: String,
    #[schema(example = json!(["reports:export", "analytics:*"]))]
    permissions: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
#[schema(example = json!({"permissions": ["reports:export", "analytics:*"]}))]
pub(crate) struct SetPlanRequest {
    /// `resource:action` or `resource:*`; replaces the plan's list. Empty removes the plan.
    permissions: Vec<String>,
}

/// Every plan and the codes it unlocks.
#[utoipa::path(get, path = "/admin/plans", tag = "admin", security(("admin_token" = [])),
    responses((status = 200, body = Vec<PlanResponse>), (status = 401, description = "`invalid_admin_token`", body = ErrorResponse)))]
pub(crate) async fn list_plans(State(auth): State<Auth>) -> Result<Response, ApiError> {
    let mut plans: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in plan_permission::Entity::find()
        .order_by_asc(plan_permission::Column::Code)
        .all(auth.db())
        .await?
    {
        plans.entry(row.plan_code).or_default().push(row.code);
    }
    let plans: Vec<PlanResponse> = plans
        .into_iter()
        .map(|(plan_code, permissions)| PlanResponse {
            plan_code,
            permissions,
        })
        .collect();
    Ok(axum::Json(plans).into_response())
}

/// Set the codes a plan unlocks (replaces the list).
#[utoipa::path(put, path = "/admin/plans/{plan_code}", tag = "admin", security(("admin_token" = [])),
    params(("plan_code" = String, Path, description = "Lowercase slug such as pro")),
    request_body = SetPlanRequest,
    responses((status = 200, body = PlanResponse), (status = 401, description = "`invalid_admin_token`", body = ErrorResponse),
        (status = 422, description = "`validation_failed`", body = ErrorResponse)))]
pub(crate) async fn set_plan(
    State(auth): State<Auth>,
    Path(plan_code): Path<String>,
    ApiJson(request): ApiJson<SetPlanRequest>,
) -> Result<Response, ApiError> {
    auth.set_plan_permissions(&plan_code, &request.permissions)
        .await
        .map_err(plan_error)?;
    let permissions = plan::plan_permissions(auth.db(), &plan_code)
        .await?
        .iter()
        .map(str::to_owned)
        .collect();
    Ok(axum::Json(PlanResponse {
        plan_code,
        permissions,
    })
    .into_response())
}

// ---------------------------------------------------------------------------------------------
// Entitlements

#[derive(Serialize, ToSchema)]
pub(crate) struct EntitlementResponse {
    #[schema(example = "pro")]
    plan_code: String,
    starts_at: DateTime<Utc>,
    /// `null`: no end.
    ends_at: Option<DateTime<Utc>>,
    /// Whether the plan is held right now.
    active: bool,
}

impl EntitlementResponse {
    pub(crate) fn new(row: entitlement::Model, now: DateTime<Utc>) -> Self {
        let active = row.is_active(now);
        Self {
            plan_code: row.plan_code,
            starts_at: row.starts_at,
            ends_at: row.ends_at,
            active,
        }
    }
}

pub(crate) async fn entitlements_of(
    auth: &Auth,
    organization_id: Uuid,
) -> Result<Vec<EntitlementResponse>, ApiError> {
    let now = auth.now();
    Ok(entitlement::Entity::find()
        .filter(entitlement::Column::OrganizationId.eq(organization_id))
        .order_by_asc(entitlement::Column::PlanCode)
        .all(auth.db())
        .await?
        .into_iter()
        .map(|row| EntitlementResponse::new(row, now))
        .collect())
}

#[derive(Deserialize, ToSchema)]
#[schema(example = json!({"until": null}))]
pub(crate) struct GrantRequest {
    /// When the plan ends; `null` or missing: no end.
    #[serde(default)]
    until: Option<DateTime<Utc>>,
}

/// An organization's plans, active or not.
#[utoipa::path(get, path = "/admin/organizations/{organization_id}/entitlements", tag = "admin",
    security(("admin_token" = [])), params(("organization_id" = Uuid, Path)),
    responses((status = 200, body = Vec<EntitlementResponse>), (status = 401, description = "`invalid_admin_token`", body = ErrorResponse)))]
pub(crate) async fn list_entitlements(
    State(auth): State<Auth>,
    Path(organization_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    Ok(axum::Json(entitlements_of(&auth, organization_id).await?).into_response())
}

/// Give an organization a plan from now until `until`; if the plan is active, its end moves.
#[utoipa::path(put, path = "/admin/organizations/{organization_id}/entitlements/{plan_code}", tag = "admin",
    security(("admin_token" = [])), params(("organization_id" = Uuid, Path), ("plan_code" = String, Path)),
    request_body = GrantRequest,
    responses((status = 200, body = EntitlementResponse), (status = 401, description = "`invalid_admin_token`", body = ErrorResponse),
        (status = 404, description = "`organization_not_found`", body = ErrorResponse),
        (status = 422, description = "`validation_failed`: bad plan code or `until` in the past", body = ErrorResponse)))]
pub(crate) async fn grant(
    State(auth): State<Auth>,
    Path((organization_id, plan_code)): Path<(Uuid, String)>,
    ApiJson(request): ApiJson<GrantRequest>,
) -> Result<Response, ApiError> {
    let row = auth
        .grant(organization_id, &plan_code, request.until)
        .await
        .map_err(plan_error)?;
    Ok(axum::Json(EntitlementResponse::new(row, auth.now())).into_response())
}

/// End an organization's plan now; its codes stop working on the next request.
#[utoipa::path(delete, path = "/admin/organizations/{organization_id}/entitlements/{plan_code}", tag = "admin",
    security(("admin_token" = [])), params(("organization_id" = Uuid, Path), ("plan_code" = String, Path)),
    responses((status = 200, description = "`revoked`: whether the plan was active", body = Object,
        example = json!({"revoked": true})), (status = 401, description = "`invalid_admin_token`", body = ErrorResponse)))]
pub(crate) async fn revoke(
    State(auth): State<Auth>,
    Path((organization_id, plan_code)): Path<(Uuid, String)>,
) -> Result<Response, ApiError> {
    let revoked = auth
        .revoke(organization_id, &plan_code)
        .await
        .map_err(plan_error)?;
    Ok(axum::Json(json!({ "revoked": revoked })).into_response())
}

// ---------------------------------------------------------------------------------------------
// Signing keys

#[derive(Serialize, ToSchema)]
pub(crate) struct SigningKeyResponse {
    kid: String,
    #[schema(example = "RS256")]
    algorithm: String,
    created_at: DateTime<Utc>,
    /// When the key retired or will retire; `null` while it is the signing key.
    retired_at: Option<DateTime<Utc>>,
    /// Whether the key is in the JWKS now.
    published: bool,
}

impl SigningKeyResponse {
    fn new(key: signing_key::Model, now: DateTime<Utc>) -> Self {
        let published = signing::is_published(&key, now);
        Self {
            kid: key.kid,
            algorithm: key.algorithm,
            created_at: key.created_at,
            retired_at: key.retired_at,
            published,
        }
    }
}

/// Every signing key, newest first (no private material).
#[utoipa::path(get, path = "/admin/signing-keys", tag = "admin", security(("admin_token" = [])),
    responses((status = 200, body = Vec<SigningKeyResponse>), (status = 401, description = "`invalid_admin_token`", body = ErrorResponse)))]
pub(crate) async fn list_signing_keys(State(auth): State<Auth>) -> Result<Response, ApiError> {
    let keys: Vec<SigningKeyResponse> = signing::all(auth.db())
        .await?
        .into_iter()
        .map(|key| SigningKeyResponse::new(key, auth.now()))
        .collect();
    Ok(axum::Json(keys).into_response())
}

/// Create a new signing key; new tokens are signed with it. Older keys keep verifying until retired.
#[utoipa::path(post, path = "/admin/signing-keys", tag = "admin", security(("admin_token" = [])),
    responses((status = 201, body = SigningKeyResponse), (status = 401, description = "`invalid_admin_token`", body = ErrorResponse)))]
pub(crate) async fn rotate_signing_key(State(auth): State<Auth>) -> Result<Response, ApiError> {
    let key = signing::rotate(
        auth.db(),
        auth.keyring(),
        auth.now(),
        auth.config().signing_key_grace,
    )
    .await
    .map_err(signing_error)?;
    Ok((
        StatusCode::CREATED,
        axum::Json(SigningKeyResponse::new(key, auth.now())),
    )
        .into_response())
}

/// Retire a signing key: it leaves the JWKS and its tokens stop verifying.
#[utoipa::path(delete, path = "/admin/signing-keys/{kid}", tag = "admin", security(("admin_token" = [])),
    params(("kid" = String, Path)),
    responses((status = 200, description = "`retired`: whether the key was published", body = Object,
        example = json!({"retired": true})), (status = 401, description = "`invalid_admin_token`", body = ErrorResponse)))]
pub(crate) async fn retire_signing_key(
    State(auth): State<Auth>,
    Path(kid): Path<String>,
) -> Result<Response, ApiError> {
    let retired = signing::retire(auth.db(), &kid, auth.now()).await?;
    Ok(axum::Json(json!({ "retired": retired })).into_response())
}

// ---------------------------------------------------------------------------------------------
// Data keys (see `crate::keyring`)

/// Secrets re-encrypted per batch.
const REENCRYPT_BATCH: u64 = 100;

fn keyring_error(err: KeyringError) -> ApiError {
    match err {
        KeyringError::NotConfigured => ApiError::new(
            StatusCode::CONFLICT,
            "encryption_key_missing",
            "MILD_ENCRYPTION_KEY is not set.",
        ),
        err => ApiError::internal(err),
    }
}

#[derive(Serialize, ToSchema)]
pub(crate) struct DataKeysResponse {
    /// Newest first; the `current` one encrypts new secrets.
    keys: Vec<DataKeyStatus>,
    /// Secrets from before the keyring (sealed directly with `MILD_ENCRYPTION_KEY`); the next
    /// re-encryption moves them to the current data key.
    legacy_secrets: u64,
}

async fn data_keys(auth: &Auth) -> Result<DataKeysResponse, ApiError> {
    let (keys, legacy_secrets) = keyring::status(auth).await.map_err(keyring_error)?;
    Ok(DataKeysResponse {
        keys,
        legacy_secrets,
    })
}

/// The data keys and how many secrets each one encrypts (no key material).
#[utoipa::path(get, path = "/admin/data-keys", tag = "admin", security(("admin_token" = [])),
    responses((status = 200, body = DataKeysResponse), (status = 401, description = "`invalid_admin_token`", body = ErrorResponse)))]
pub(crate) async fn list_data_keys(State(auth): State<Auth>) -> Result<Response, ApiError> {
    Ok(axum::Json(data_keys(&auth).await?).into_response())
}

/// Rotate the data key: a new data key encrypts from now on, and the existing secrets are
/// re-encrypted with it in the background, in batches of 100. Every data key keeps decrypting
/// meanwhile, so nothing stops; an old key is marked retired once nothing uses it. Follow the
/// progress with `GET /admin/data-keys`.
#[utoipa::path(post, path = "/admin/data-keys/rotate", tag = "admin", security(("admin_token" = [])),
    responses((status = 202, description = "Rotated; re-encryption runs in the background", body = DataKeysResponse),
        (status = 401, description = "`invalid_admin_token`", body = ErrorResponse),
        (status = 409, description = "`encryption_key_missing`", body = ErrorResponse)))]
pub(crate) async fn rotate_data_key(State(auth): State<Auth>) -> Result<Response, ApiError> {
    keyring::rotate(&auth).await.map_err(keyring_error)?;
    let background = auth.clone();
    tokio::spawn(async move {
        match keyring::reencrypt_all(&background, REENCRYPT_BATCH).await {
            Ok(count) => tracing::info!(count, "data key rotation: secrets re-encrypted"),
            Err(err) => tracing::error!(%err, "data key rotation: re-encryption stopped; \
                POST /admin/data-keys/reencrypt resumes it"),
        }
    });
    Ok((StatusCode::ACCEPTED, axum::Json(data_keys(&auth).await?)).into_response())
}

/// Re-encrypt every secret that is not under the current data key yet, and retire the unused
/// data keys; answers when done. Resumes a rotation whose background job was interrupted.
#[utoipa::path(post, path = "/admin/data-keys/reencrypt", tag = "admin", security(("admin_token" = [])),
    responses((status = 200, description = "`reencrypted`: how many secrets moved", body = Object,
        example = json!({"reencrypted": 42})),
        (status = 401, description = "`invalid_admin_token`", body = ErrorResponse),
        (status = 409, description = "`encryption_key_missing`", body = ErrorResponse)))]
pub(crate) async fn reencrypt(State(auth): State<Auth>) -> Result<Response, ApiError> {
    let count = keyring::reencrypt_all(&auth, REENCRYPT_BATCH)
        .await
        .map_err(keyring_error)?;
    Ok(axum::Json(json!({ "reencrypted": count })).into_response())
}

/// After changing `MILD_ENCRYPTION_KEY` (with the old one in `MILD_PREVIOUS_ENCRYPTION_KEY`):
/// re-encrypt the data keys with the new key. Then the old key can be removed.
#[utoipa::path(post, path = "/admin/data-keys/rewrap", tag = "admin", security(("admin_token" = [])),
    responses((status = 200, description = "`rewrapped`: how many data keys changed", body = Object,
        example = json!({"rewrapped": 2})),
        (status = 401, description = "`invalid_admin_token`", body = ErrorResponse),
        (status = 409, description = "`encryption_key_missing`", body = ErrorResponse)))]
pub(crate) async fn rewrap(State(auth): State<Auth>) -> Result<Response, ApiError> {
    let count = keyring::rewrap(&auth).await.map_err(keyring_error)?;
    Ok(axum::Json(json!({ "rewrapped": count })).into_response())
}

// ---------------------------------------------------------------------------------------------
// Security log

/// The security log, newest first: sign-ins, failures, lockouts, role changes and API-key use.
#[utoipa::path(get, path = "/admin/security-events", tag = "admin", security(("admin_token" = [])),
    params(EventFilter),
    responses((status = 200, body = Vec<SecurityEvent>), (status = 401, description = "`invalid_admin_token`", body = ErrorResponse)))]
pub(crate) async fn list_security_events(
    State(auth): State<Auth>,
    Query(filter): Query<EventFilter>,
) -> Result<Response, ApiError> {
    Ok(axum::Json(security::list(&auth, &filter).await?).into_response())
}
