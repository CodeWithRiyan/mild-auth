//! `GET /.well-known/jwks.json` and `POST /auth/token`.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, Set,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::expires_at;
use crate::entity::{refresh_token, session};
use crate::error::{ApiError, ApiJson, ErrorResponse};
use crate::principal::{Principal, for_member};
use crate::signing::SigningError;
use crate::{Auth, jwt, signing, token};

/// The public signing keys (RFC 7517).
#[derive(Serialize, ToSchema)]
#[schema(example = json!({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "0198f0c2a1b27c3d9e4f5a6b7c8d9e0f", "n": "u1SU1Lfl...", "e": "AQAB"}]}))]
pub(crate) struct Jwks {
    #[schema(value_type = Vec<Object>)]
    keys: Vec<serde_json::Value>,
}

/// How to get tokens.
#[derive(Deserialize, ToSchema)]
#[serde(tag = "grant_type", rename_all = "snake_case")]
pub(crate) enum TokenRequest {
    /// Uses the session cookie. The token is for the organization and unit of the request
    /// (`x-organization-id` / `x-unit-id` headers, or the user's own).
    Session,
    /// Exchanges a refresh token for new tokens. The refresh token is used up; using it again
    /// revokes its whole family.
    RefreshToken { refresh_token: String },
}

#[derive(Serialize, ToSchema)]
pub(crate) struct TokenResponse {
    /// RS256 JWT with `sub`, `org`, `unit`, `perms` (see `AccessClaims`).
    access_token: String,
    #[schema(example = "Bearer")]
    token_type: &'static str,
    /// Seconds until the access token expires.
    #[schema(example = 900)]
    expires_in: u64,
    /// Opaque; send it back with `grant_type: refresh_token` before it expires. Works once.
    refresh_token: String,
    /// Seconds until the refresh token expires.
    #[schema(example = 2592000)]
    refresh_token_expires_in: u64,
}

fn invalid_grant() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "The refresh token is invalid, expired or already used. Sign in again.",
    )
}

fn signing_error(err: SigningError) -> ApiError {
    ApiError::internal(err)
}

/// The keys that verify access tokens: every signing key that is not retired.
#[utoipa::path(
    get,
    path = "/.well-known/jwks.json",
    tag = "token",
    responses((status = 200, body = Jwks))
)]
pub(crate) async fn jwks(State(auth): State<Auth>) -> Result<Response, ApiError> {
    let mut keys = signing::published(auth.db(), auth.now()).await?;
    if keys.is_empty() {
        // Publish a key before the first token is signed with it.
        signing::current(
            auth.db(),
            auth.keyring(),
            auth.now(),
            auth.config().signing_key_grace,
        )
        .await
        .map_err(signing_error)?;
        keys = signing::published(auth.db(), auth.now()).await?;
    }
    Ok(axum::Json(Jwks {
        keys: keys.iter().map(signing::jwk).collect(),
    })
    .into_response())
}

/// Issue an access token (15 minutes) and a refresh token (30 days).
///
/// `{"grant_type": "session"}` uses the session cookie; `{"grant_type": "refresh_token",
/// "refresh_token": "..."}` rotates a refresh token. Each refresh returns a new refresh token in
/// the same family; presenting a used one again revokes the whole family and signs out the
/// browser session that started it.
#[utoipa::path(
    post,
    path = "/auth/token",
    tag = "token",
    security((), ("session_cookie" = [])),
    params(
        ("x-organization-id" = Option<String>, Header, description = "For grant_type session: the token's organization"),
        ("x-unit-id" = Option<String>, Header, description = "For grant_type session: the token's unit"),
    ),
    request_body(content = TokenRequest, examples(
        ("session" = (value = json!({"grant_type": "session"}))),
        ("refresh_token" = (value = json!({"grant_type": "refresh_token", "refresh_token": "paste the refresh_token here"}))),
    )),
    responses(
        (status = 200, body = TokenResponse),
        (status = 400, description = "`invalid_grant`: refresh token unknown, expired, revoked or reused", body = ErrorResponse),
        (status = 401, description = "`unauthenticated`: grant_type session without a valid session", body = ErrorResponse),
    )
)]
pub(crate) async fn token(
    State(auth): State<Auth>,
    principal: Result<Principal, ApiError>,
    ApiJson(request): ApiJson<TokenRequest>,
) -> Result<Response, ApiError> {
    let now = auth.now();
    let (principal, family_id, session_id) = match request {
        TokenRequest::Session => {
            let principal = principal?;
            // Only a browser session starts a family; an access token cannot mint refresh tokens.
            let Some(session_id) = principal.session_id() else {
                return Err(ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "unauthenticated",
                    "grant_type session needs the session cookie, not an access token.",
                ));
            };
            (principal, Uuid::now_v7(), Some(session_id))
        }
        TokenRequest::RefreshToken { refresh_token } => refresh(&auth, &refresh_token, now).await?,
    };
    let refresh_token = issue_refresh_token(&auth, &principal, family_id, session_id, now).await?;
    // A concurrent replay may have revoked the family while this request ran: then the new
    // token must not work either.
    if family_is_revoked(auth.db(), family_id).await? {
        revoke_family(auth.db(), family_id, now).await?;
        return Err(invalid_grant());
    }
    let (access_token, _) = jwt::issue(&auth, &principal, family_id).await?;
    Ok(axum::Json(TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: auth.config().access_token_ttl.as_secs(),
        refresh_token,
        refresh_token_expires_in: auth.config().refresh_token_ttl.as_secs(),
    })
    .into_response())
}

async fn issue_refresh_token(
    auth: &Auth,
    principal: &Principal,
    family_id: Uuid,
    session_id: Option<Uuid>,
    now: DateTime<Utc>,
) -> Result<String, ApiError> {
    let token = token::generate().map_err(ApiError::internal)?;
    refresh_token::ActiveModel {
        id: Set(Uuid::now_v7()),
        family_id: Set(family_id),
        user_id: Set(principal.user.id),
        organization_id: Set(principal.organization_id()),
        unit_id: Set(principal.unit_id()),
        session_id: Set(session_id),
        token_hash: Set(token::hash(&token)),
        expires_at: Set(expires_at(now, auth.config().refresh_token_ttl)?),
        used_at: Set(None),
        revoked_at: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(auth.db())
    .await?;
    Ok(token)
}

/// Uses up `presented` and returns the principal to issue the next tokens for.
async fn refresh(
    auth: &Auth,
    presented: &str,
    now: DateTime<Utc>,
) -> Result<(Principal, Uuid, Option<Uuid>), ApiError> {
    let db = auth.db();
    let row = refresh_token::Entity::find()
        .filter(refresh_token::Column::TokenHash.eq(token::hash(presented.trim())))
        .one(db)
        .await?
        .ok_or_else(invalid_grant)?;
    // A family is revoked as soon as any of its tokens is: a token issued by a request that
    // raced with the revocation is refused too.
    if row.revoked_at.is_some() || family_is_revoked(db, row.family_id).await? {
        revoke_family(db, row.family_id, now).await?;
        return Err(invalid_grant());
    }
    if row.used_at.is_some() {
        tracing::warn!(family_id = %row.family_id, user_id = %row.user_id, "refresh token reused: revoking its family");
        revoke_family(db, row.family_id, now).await?;
        return Err(invalid_grant());
    }
    if row.expires_at <= now {
        return Err(invalid_grant());
    }
    // Use it up; losing this race means someone else presented the same token: a replay.
    let used = refresh_token::Entity::update_many()
        .col_expr(refresh_token::Column::UsedAt, Expr::value(now))
        .col_expr(refresh_token::Column::UpdatedAt, Expr::value(now))
        .filter(refresh_token::Column::Id.eq(row.id))
        .filter(refresh_token::Column::UsedAt.is_null())
        .filter(refresh_token::Column::RevokedAt.is_null())
        .exec(db)
        .await?;
    if used.rows_affected != 1 {
        revoke_family(db, row.family_id, now).await?;
        return Err(invalid_grant());
    }
    // Permissions are computed again: role or plan changes apply from this refresh on.
    let Some(principal) = for_member(auth, row.user_id, row.organization_id, row.unit_id).await?
    else {
        revoke_family(db, row.family_id, now).await?;
        return Err(invalid_grant());
    };
    Ok((principal, row.family_id, row.session_id))
}

/// Revokes every family started from one of `session_ids`.
pub(crate) async fn revoke_families_of_sessions(
    db: &impl ConnectionTrait,
    session_ids: &[Uuid],
    now: DateTime<Utc>,
) -> Result<(), DbErr> {
    let families: std::collections::BTreeSet<Uuid> = refresh_token::Entity::find()
        .filter(refresh_token::Column::SessionId.is_in(session_ids.iter().copied()))
        .all(db)
        .await?
        .into_iter()
        .map(|row| row.family_id)
        .collect();
    for family in families {
        revoke_family(db, family, now).await?;
    }
    Ok(())
}

/// Whether any token of the family was revoked.
pub(crate) async fn family_is_revoked(
    db: &impl ConnectionTrait,
    family_id: Uuid,
) -> Result<bool, DbErr> {
    Ok(refresh_token::Entity::find()
        .filter(refresh_token::Column::FamilyId.eq(family_id))
        .filter(refresh_token::Column::RevokedAt.is_not_null())
        .one(db)
        .await?
        .is_some())
}

/// Revokes every refresh token of the family and signs out the browser session(s) that started
/// it. Returns the number of tokens revoked.
pub async fn revoke_family(
    db: &impl ConnectionTrait,
    family_id: Uuid,
    now: DateTime<Utc>,
) -> Result<u64, DbErr> {
    let sessions: Vec<Uuid> = refresh_token::Entity::find()
        .filter(refresh_token::Column::FamilyId.eq(family_id))
        .all(db)
        .await?
        .into_iter()
        .filter_map(|row| row.session_id)
        .collect();
    let revoked = refresh_token::Entity::update_many()
        .col_expr(refresh_token::Column::RevokedAt, Expr::value(now))
        .col_expr(refresh_token::Column::UpdatedAt, Expr::value(now))
        .filter(refresh_token::Column::FamilyId.eq(family_id))
        .filter(refresh_token::Column::RevokedAt.is_null())
        .exec(db)
        .await?;
    if !sessions.is_empty() {
        session::Entity::delete_many()
            .filter(session::Column::Id.is_in(sessions))
            .exec(db)
            .await?;
    }
    Ok(revoked.rows_affected)
}
