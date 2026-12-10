//! The [`CurrentUser`] extractor: the signed-in user, for routes that need no organization.
//! For organization, unit and permissions use [`Principal`](crate::Principal).

use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use uuid::Uuid;

use crate::entity::{session, user};
use crate::error::{ApiError, request_id_of};
use crate::principal::{auth_of, bearer_token, bearer_user};
use crate::routes::session_token;
use crate::token;

fn unauthenticated() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "Sign in first.",
    )
}

/// The signed-in user, from a valid session cookie or `Authorization: Bearer` access token.
/// Rejects with 401 `unauthenticated`.
#[derive(Debug, Clone)]
pub struct CurrentUser {
    pub user: user::Model,
    /// The browser session; `None` for a bearer token.
    pub session_id: Option<Uuid>,
}

impl CurrentUser {
    async fn load(parts: &Parts) -> Result<Self, ApiError> {
        let auth = auth_of(parts)?;
        if let Some(bearer) = bearer_token(&parts.headers) {
            let (_, user) = bearer_user(&auth, &bearer).await?;
            return Ok(Self {
                user,
                session_id: None,
            });
        }
        let token = session_token(&parts.headers, &auth.config().session_cookie_name)
            .ok_or_else(unauthenticated)?;
        let session = session::Entity::find()
            .filter(session::Column::TokenHash.eq(token::hash(&token)))
            .one(auth.db())
            .await?
            .filter(|s| s.expires_at > auth.now())
            .ok_or_else(unauthenticated)?;
        let user = user::Entity::find_by_id(session.user_id)
            .one(auth.db())
            .await?
            .ok_or_else(unauthenticated)?;
        Ok(Self {
            user,
            session_id: Some(session.id),
        })
    }
}

impl<S: Send + Sync> FromRequestParts<S> for CurrentUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Self::load(parts)
            .await
            .map_err(|err| err.with_request_id(request_id_of(parts)))
    }
}
