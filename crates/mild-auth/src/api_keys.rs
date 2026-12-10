//! API keys: `mild_<prefix>_<secret>`, sent as `Authorization: Bearer mild_...`.
//!
//! - `<prefix>`: 12 random base32 characters (lowercase), stored as is to find the key;
//! - `<secret>`: 52 random base32 characters (260 bits); only the SHA-256 of the whole key is
//!   stored, so the key cannot be read back: it is shown once, when created.
//!
//! A key belongs to an organization and a unit and acts for the member who created it. Its
//! permission codes only narrow what that member may do: on each request the key may do what
//! the member's role allows **now** (in the unit of the request), what the organization's plans
//! allow, and what the key's codes allow. A key stops working when it expires, is revoked, or
//! its creator leaves the organization.
//!
//! Routes (under `/auth/organizations/{organization_id}/api-keys`): create (`api_keys:create`
//! in the key's unit; only codes you hold yourself; not with an API key), list (your own keys
//! and those of units where you hold `api_keys:read`), revoke (your own, or `api_keys:delete`).

use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use sea_orm::sea_query::{Condition, Expr};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QueryOrder,
    Set,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;
use validator::Validate;

use crate::entity::{api_key, membership, unit};
use crate::error::{ApiError, ApiJson, ErrorResponse};
use crate::permission::{self, Permissions, forbidden};
use crate::principal::Principal;
use crate::routes::ClientInfo;
use crate::security::{self, Details, Event};
use crate::{Auth, token};

/// Every key starts with this.
pub const KEY_PREFIX: &str = "mild_";
/// Length of the `<prefix>` part.
pub const PREFIX_LEN: usize = 12;
/// Length of the `<secret>` part (52 × 5 = 260 bits).
pub const SECRET_LEN: usize = 52;

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Use of a key is logged again after this long (or at once from a new IP address).
const USE_LOG_INTERVAL: chrono::Duration = chrono::Duration::seconds(60);

/// `len` random base32 characters (each byte's low 5 bits: uniform, since 256 = 8 × 32).
fn random_base32(len: usize) -> Result<String, getrandom::Error> {
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes)?;
    Ok(bytes
        .iter()
        .map(|b| BASE32[usize::from(b & 31)] as char)
        .collect())
}

/// A new key and its prefix.
pub fn generate() -> Result<(String, String), getrandom::Error> {
    let prefix = random_base32(PREFIX_LEN)?;
    let secret = random_base32(SECRET_LEN)?;
    Ok((format!("{KEY_PREFIX}{prefix}_{secret}"), prefix))
}

/// Whether a bearer token is meant as an API key (rather than a JWT).
pub fn is_api_key(bearer: &str) -> bool {
    bearer.starts_with(KEY_PREFIX)
}

fn is_base32(part: &str, len: usize) -> bool {
    part.len() == len && part.bytes().all(|b| BASE32.contains(&b))
}

/// The `<prefix>` of a well-formed key.
pub fn parse_prefix(key: &str) -> Option<&str> {
    let (prefix, secret) = key.strip_prefix(KEY_PREFIX)?.split_once('_')?;
    (is_base32(prefix, PREFIX_LEN) && is_base32(secret, SECRET_LEN)).then_some(prefix)
}

/// Compares two hashes without stopping at the first difference.
fn same_hash(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

pub(crate) fn invalid_api_key() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "The API key is invalid, expired or revoked.",
    )
    .with_header(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer error=\"invalid_token\""),
    )
}

async fn is_member(
    db: &impl ConnectionTrait,
    user_id: Uuid,
    organization_id: Uuid,
) -> Result<bool, DbErr> {
    Ok(membership::Entity::find()
        .filter(membership::Column::UserId.eq(user_id))
        .filter(membership::Column::OrganizationId.eq(organization_id))
        .one(db)
        .await?
        .is_some())
}

/// Checks an API key from a request (`request`: method and path, for the log). Logs failures,
/// and uses (from a new IP, or at most once a minute per key).
pub(crate) async fn authenticate(
    auth: &Auth,
    key: &str,
    client: &ClientInfo,
    request: &str,
) -> Result<api_key::Model, ApiError> {
    let db = auth.db();
    let now = auth.now();
    let prefix = parse_prefix(key);
    let row = match prefix {
        Some(prefix) => {
            api_key::Entity::find()
                .filter(api_key::Column::Prefix.eq(prefix))
                .one(db)
                .await?
        }
        None => None,
    };
    let reason = match &row {
        None if prefix.is_none() => Some("malformed_key"),
        None => Some("unknown_key"),
        Some(row) if !same_hash(&row.key_hash, &token::hash(key)) => Some("wrong_secret"),
        Some(row) if row.revoked_at.is_some() => Some("revoked"),
        Some(row) if !row.is_usable(now) => Some("expired"),
        Some(row) if !is_member(db, row.created_by, row.organization_id).await? => {
            Some("creator_not_member")
        }
        Some(_) => None,
    };
    if let Some(reason) = reason {
        let mut details = Details {
            reason: Some(reason),
            api_key_prefix: prefix.map(str::to_owned),
            request: Some(request.to_owned()),
            ..Details::default()
        };
        let mut event = Event::new(security::kind::API_KEY_FAILED, client);
        if let Some(row) = &row {
            details.api_key_id = Some(row.id);
            event = event.user(row.created_by).organization(row.organization_id);
        }
        security::record_failure(auth, event.details(details)).await;
        return Err(invalid_api_key());
    }
    let row = row.ok_or_else(invalid_api_key)?;
    if mark_used(db, &row, client.ip.as_deref(), now).await? {
        let event = Event::new(security::kind::API_KEY_USED, client)
            .user(row.created_by)
            .organization(row.organization_id)
            .details(Details {
                api_key_id: Some(row.id),
                api_key_prefix: Some(row.prefix.clone()),
                request: Some(request.to_owned()),
                ..Details::default()
            });
        security::record(auth, event).await;
    }
    Ok(row)
}

/// Sets `last_used_at` / `last_used_ip` when the last logged use is older than a minute or came
/// from another IP. Returns whether it did (then the use is logged); compare-and-swap, so
/// parallel requests log it once.
async fn mark_used(
    db: &impl ConnectionTrait,
    row: &api_key::Model,
    ip: Option<&str>,
    now: DateTime<Utc>,
) -> Result<bool, DbErr> {
    let stale = Condition::any()
        .add(api_key::Column::LastUsedAt.is_null())
        .add(api_key::Column::LastUsedAt.lte(now - USE_LOG_INTERVAL));
    let other_ip = match ip {
        Some(ip) => Condition::any()
            .add(api_key::Column::LastUsedIp.is_null())
            .add(api_key::Column::LastUsedIp.ne(ip)),
        None => Condition::all().add(api_key::Column::LastUsedIp.is_not_null()),
    };
    let updated = api_key::Entity::update_many()
        .col_expr(api_key::Column::LastUsedAt, Expr::value(now))
        .col_expr(
            api_key::Column::LastUsedIp,
            Expr::value(ip.map(str::to_owned)),
        )
        .filter(api_key::Column::Id.eq(row.id))
        .filter(Condition::any().add(stale).add(other_ip))
        .exec(db)
        .await?;
    Ok(updated.rows_affected == 1)
}

// ---------------------------------------------------------------------------------------------
// Routes

#[derive(Deserialize, Validate, ToSchema)]
#[schema(example = json!({"name": "CI deploys", "permissions": ["bookings:read"], "expires_at": "2027-01-01T00:00:00Z"}))]
pub(crate) struct CreateApiKeyRequest {
    /// 1 to 100 characters, no line breaks.
    #[validate(
        length(
            min = 1,
            max = 100,
            code = "length",
            message = "must be 1 to 100 characters"
        ),
        custom(function = "crate::validation::no_control_characters")
    )]
    name: String,
    /// 1 to 100 permission codes, each one you hold yourself in the key's unit.
    #[validate(length(
        min = 1,
        max = 100,
        code = "length",
        message = "must list 1 to 100 codes"
    ))]
    permissions: Vec<String>,
    /// The unit the key works in by default; your current unit when left out.
    unit_id: Option<Uuid>,
    /// When the key stops working; must be in the future. No expiry when left out.
    expires_at: Option<DateTime<Utc>>,
}

/// An API key, without its secret.
#[derive(Serialize, ToSchema)]
pub(crate) struct ApiKeyResponse {
    id: Uuid,
    #[schema(example = "CI deploys")]
    name: String,
    /// The public part: the key starts with `mild_<prefix>_`.
    #[schema(example = "k3j5x7q2m4n6")]
    prefix: String,
    #[schema(example = json!(["bookings:read"]))]
    permissions: Vec<String>,
    unit_id: Uuid,
    /// The member the key acts for.
    created_by: Uuid,
    expires_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<api_key::Model> for ApiKeyResponse {
    fn from(row: api_key::Model) -> Self {
        Self {
            permissions: row.codes(),
            id: row.id,
            name: row.name,
            prefix: row.prefix,
            unit_id: row.unit_id,
            created_by: row.created_by,
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
            last_used_at: row.last_used_at,
            created_at: row.created_at,
        }
    }
}

/// A new key: `key` is shown only in this answer.
#[derive(Serialize, ToSchema)]
pub(crate) struct CreatedApiKeyResponse {
    /// Send as `Authorization: Bearer <key>`. Store it now: it cannot be shown again.
    #[schema(example = "mild_k3j5x7q2m4n6_abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv")]
    key: String,
    api_key: ApiKeyResponse,
}

fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        "No such API key or unit in this organization.",
    )
}

fn invalid_field(field: &str, code: &str, message: String) -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "validation_failed",
        "Some fields are invalid.",
    )
    .with_details(json!({ "fields": { field: [{ "code": code, "message": message }] } }))
}

/// Create an API key. Needs `api_keys:create` in the key's unit, and every code of the key
/// (you cannot give a key more than you have). Not allowed with an API key.
#[utoipa::path(
    post,
    path = "/auth/organizations/{organization_id}/api-keys",
    tag = "api_keys",
    security(("session_cookie" = [])),
    params(("organization_id" = Uuid, Path)),
    request_body = CreateApiKeyRequest,
    responses(
        (status = 201, description = "Created; `key` is shown only now", body = CreatedApiKeyResponse),
        (status = 403, description = "`forbidden`: needs `api_keys:create`, or a code you do not hold; `api_key_not_allowed`: called with an API key", body = ErrorResponse),
        (status = 404, description = "`not_found`: no such unit", body = ErrorResponse),
        (status = 422, description = "`validation_failed`: name, permission codes or `expires_at` in the past", body = ErrorResponse),
    )
)]
pub(crate) async fn create(
    State(auth): State<Auth>,
    principal: Principal,
    client: ClientInfo,
    ApiJson(mut request): ApiJson<CreateApiKeyRequest>,
) -> Result<Response, ApiError> {
    if principal.api_key_id().is_some() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "api_key_not_allowed",
            "API keys cannot create API keys. Sign in as a member.",
        ));
    }
    request.name = request.name.trim().to_owned();
    request
        .validate()
        .map_err(|errors| ApiError::validation(&errors))?;
    let codes: Vec<String> = request
        .permissions
        .iter()
        .map(|c| c.trim().to_owned())
        .collect();
    if let Err(bad) = permission::validate_codes(codes.iter().map(String::as_str)) {
        return Err(invalid_field(
            "permissions",
            "invalid_permission",
            format!("{:?} is not resource:action in lowercase (or *:*)", bad.0),
        ));
    }
    let now = auth.now();
    if request.expires_at.is_some_and(|at| at <= now) {
        return Err(invalid_field(
            "expires_at",
            "in_the_past",
            "must be in the future".to_owned(),
        ));
    }
    let db = auth.db();
    let org_id = principal.organization_id();
    let unit_id = request.unit_id.unwrap_or(principal.unit_id());
    unit::Entity::find_by_id(unit_id)
        .one(db)
        .await?
        .filter(|u| u.organization_id == org_id)
        .ok_or_else(not_found)?;
    if !principal.allows_in(unit_id, permission::API_KEYS_CREATE) {
        return Err(forbidden(permission::API_KEYS_CREATE));
    }
    let held = principal.permissions_in(unit_id);
    let wanted = Permissions::new(codes.iter().cloned());
    if let Some(code) = wanted.iter().find(|code| {
        !held.allows(code) || principal.access_token().is_some_and(|t| !t.allows(code))
    }) {
        return Err(forbidden(code));
    }

    let (key, prefix) = generate().map_err(ApiError::internal)?;
    let permissions: Vec<String> = wanted.iter().map(str::to_owned).collect();
    let row = api_key::ActiveModel {
        id: Set(Uuid::now_v7()),
        organization_id: Set(org_id),
        unit_id: Set(unit_id),
        created_by: Set(principal.user.id),
        name: Set(request.name),
        prefix: Set(prefix.clone()),
        key_hash: Set(token::hash(&key)),
        permissions: Set(json!(permissions)),
        expires_at: Set(request.expires_at),
        revoked_at: Set(None),
        last_used_at: Set(None),
        last_used_ip: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await?;
    let event = Event::new(security::kind::API_KEY_CREATED, &client)
        .user(principal.user.id)
        .organization(org_id)
        .details(Details {
            api_key_id: Some(row.id),
            api_key_prefix: Some(prefix),
            unit_id: Some(unit_id),
            permissions: Some(permissions),
            expires_at: row.expires_at,
            ..Details::default()
        });
    security::record(&auth, event).await;
    Ok((
        StatusCode::CREATED,
        axum::Json(CreatedApiKeyResponse {
            key,
            api_key: row.into(),
        }),
    )
        .into_response())
}

/// Your own API keys and those of units where you hold `api_keys:read`, newest first. Never
/// the keys themselves.
#[utoipa::path(
    get,
    path = "/auth/organizations/{organization_id}/api-keys",
    tag = "api_keys",
    security(("session_cookie" = [])),
    params(("organization_id" = Uuid, Path)),
    responses((status = 200, body = Vec<ApiKeyResponse>))
)]
pub(crate) async fn list(
    State(auth): State<Auth>,
    principal: Principal,
) -> Result<Response, ApiError> {
    let rows = api_key::Entity::find()
        .filter(api_key::Column::OrganizationId.eq(principal.organization_id()))
        .order_by_desc(api_key::Column::CreatedAt)
        .order_by_desc(api_key::Column::Id)
        .all(auth.db())
        .await?;
    let own = |row: &api_key::Model| {
        principal.api_key_id().is_none() && row.created_by == principal.user.id
    };
    let visible: Vec<ApiKeyResponse> = rows
        .into_iter()
        .filter(|row| own(row) || principal.allows_in(row.unit_id, permission::API_KEYS_READ))
        .map(ApiKeyResponse::from)
        .collect();
    Ok(axum::Json(visible).into_response())
}

/// Revoke an API key: it stops working at once. Your own keys, or any key of a unit where you
/// hold `api_keys:delete`. Revoking twice answers the same.
#[utoipa::path(
    delete,
    path = "/auth/organizations/{organization_id}/api-keys/{api_key_id}",
    tag = "api_keys",
    security(("session_cookie" = [])),
    params(("organization_id" = Uuid, Path), ("api_key_id" = Uuid, Path)),
    responses(
        (status = 200, description = "Revoked", body = ApiKeyResponse),
        (status = 403, description = "`forbidden`: needs `api_keys:delete`", body = ErrorResponse),
        (status = 404, description = "`not_found`", body = ErrorResponse),
    )
)]
pub(crate) async fn revoke(
    State(auth): State<Auth>,
    principal: Principal,
    client: ClientInfo,
    Path((_, key_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let db = auth.db();
    let row = api_key::Entity::find_by_id(key_id)
        .one(db)
        .await?
        .filter(|k| k.organization_id == principal.organization_id())
        .ok_or_else(not_found)?;
    let own = principal.api_key_id().is_none() && row.created_by == principal.user.id;
    if !own && !principal.allows_in(row.unit_id, permission::API_KEYS_DELETE) {
        return Err(forbidden(permission::API_KEYS_DELETE));
    }
    if row.revoked_at.is_some() {
        return Ok(axum::Json(ApiKeyResponse::from(row)).into_response());
    }
    let now = auth.now();
    let mut active: api_key::ActiveModel = row.into();
    active.revoked_at = Set(Some(now));
    active.updated_at = Set(now);
    let row = active.update(db).await?;
    let event = Event::new(security::kind::API_KEY_REVOKED, &client)
        .user(row.created_by)
        .organization(row.organization_id)
        .details(Details {
            actor_id: Some(principal.user.id),
            api_key_id: Some(row.id),
            api_key_prefix: Some(row.prefix.clone()),
            ..Details::default()
        });
    security::record(&auth, event).await;
    Ok(axum::Json(ApiKeyResponse::from(row)).into_response())
}

pub(crate) fn add_routes(router: axum::Router<Auth>) -> axum::Router<Auth> {
    router
        .route(
            "/auth/organizations/{organization_id}/api-keys",
            axum::routing::get(list).post(create),
        )
        .route(
            "/auth/organizations/{organization_id}/api-keys/{api_key_id}",
            axum::routing::delete(revoke),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_have_the_documented_shape() {
        let (key, prefix) = generate().unwrap();
        assert_eq!(key.len(), KEY_PREFIX.len() + PREFIX_LEN + 1 + SECRET_LEN);
        assert_eq!(parse_prefix(&key), Some(prefix.as_str()));
        assert!(is_api_key(&key));
        let (other, _) = generate().unwrap();
        assert_ne!(key, other);
        assert_eq!(parse_prefix("mild_short_secret"), None);
        assert_eq!(parse_prefix(&key.to_uppercase()), None);
        assert_eq!(parse_prefix(&format!("{key}x")), None);
    }

    #[test]
    fn hashes_compare_fully() {
        assert!(same_hash("abc", "abc"));
        assert!(!same_hash("abc", "abd"));
        assert!(!same_hash("abc", "abcd"));
    }
}
