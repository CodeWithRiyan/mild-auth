//! Single-use steps between two requests, stored in `auth_flow_states`.
//!
//! [`create`] stores a step and returns a random handle (only its SHA-256 is stored);
//! [`take`] uses it up: the first `take` of an unexpired handle gets the step, any later one
//! gets nothing. A new step for the same user and kind replaces the previous one.

// Some helpers are only used by optional features (totp, passkey, social, oidc).
#![allow(dead_code)]

use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, Set,
};
use uuid::Uuid;

use crate::entity::flow_state;
use crate::token;

/// Stores a step of `kind` for `user_id` holding `data`; returns the handle for the client.
pub(crate) async fn create(
    db: &impl ConnectionTrait,
    kind: &str,
    user_id: Option<Uuid>,
    data: String,
    ttl: std::time::Duration,
    now: DateTime<Utc>,
) -> Result<String, DbErr> {
    if let Some(user_id) = user_id {
        flow_state::Entity::delete_many()
            .filter(flow_state::Column::Kind.eq(kind))
            .filter(flow_state::Column::UserId.eq(user_id))
            .exec(db)
            .await?;
    }
    let handle = token::generate().map_err(|err| DbErr::Custom(err.to_string()))?;
    let ttl = chrono::Duration::from_std(ttl).map_err(|err| DbErr::Custom(err.to_string()))?;
    flow_state::ActiveModel {
        id: Set(Uuid::now_v7()),
        kind: Set(kind.to_owned()),
        user_id: Set(user_id),
        token_hash: Set(token::hash(&handle)),
        data: Set(data),
        expires_at: Set(now + ttl),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await?;
    Ok(handle)
}

/// Uses up the step of `kind` with `handle`: `Some` once, while it is not expired.
pub(crate) async fn take(
    db: &impl ConnectionTrait,
    kind: &str,
    handle: &str,
    now: DateTime<Utc>,
) -> Result<Option<flow_state::Model>, DbErr> {
    let Some(row) = flow_state::Entity::find()
        .filter(flow_state::Column::TokenHash.eq(token::hash(handle.trim())))
        .filter(flow_state::Column::Kind.eq(kind))
        .one(db)
        .await?
    else {
        return Ok(None);
    };
    let deleted = flow_state::Entity::delete_by_id(row.id).exec(db).await?;
    Ok((deleted.rows_affected == 1 && row.expires_at > now).then_some(row))
}

/// Like [`take`], but only for the step's own user: another user's attempt neither gets nor
/// uses up the step.
pub(crate) async fn take_for_user(
    db: &impl ConnectionTrait,
    kind: &str,
    handle: &str,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Option<flow_state::Model>, DbErr> {
    let Some(row) = flow_state::Entity::find()
        .filter(flow_state::Column::TokenHash.eq(token::hash(handle.trim())))
        .filter(flow_state::Column::Kind.eq(kind))
        .filter(flow_state::Column::UserId.eq(user_id))
        .one(db)
        .await?
    else {
        return Ok(None);
    };
    let deleted = flow_state::Entity::delete_by_id(row.id).exec(db).await?;
    Ok((deleted.rows_affected == 1 && row.expires_at > now).then_some(row))
}

/// The unexpired step of `kind` with `handle`, without using it up.
pub(crate) async fn find(
    db: &impl ConnectionTrait,
    kind: &str,
    handle: &str,
    now: DateTime<Utc>,
) -> Result<Option<flow_state::Model>, DbErr> {
    Ok(flow_state::Entity::find()
        .filter(flow_state::Column::TokenHash.eq(token::hash(handle.trim())))
        .filter(flow_state::Column::Kind.eq(kind))
        .one(db)
        .await?
        .filter(|row| row.expires_at > now))
}

/// The newest unexpired step of `kind` for `user_id`, without using it up.
pub(crate) async fn find_for_user(
    db: &impl ConnectionTrait,
    kind: &str,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Option<flow_state::Model>, DbErr> {
    Ok(flow_state::Entity::find()
        .filter(flow_state::Column::Kind.eq(kind))
        .filter(flow_state::Column::UserId.eq(user_id))
        .all(db)
        .await?
        .into_iter()
        .filter(|row| row.expires_at > now)
        .max_by_key(|row| row.created_at))
}

/// Deletes a step after it was completed; `false` when another request completed it first.
pub(crate) async fn delete(db: &impl ConnectionTrait, id: Uuid) -> Result<bool, DbErr> {
    Ok(flow_state::Entity::delete_by_id(id)
        .exec(db)
        .await?
        .rows_affected
        == 1)
}
