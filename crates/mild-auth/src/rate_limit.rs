//! Fixed-window rate limiting stored in `auth_rate_limits`.
//!
//! Each bucket (`email:<address>`, `ip:<address>`) allows [`RateLimit::max_requests`] hits per
//! [`RateLimit::window`]; the window starts with the first hit. Updates are compare-and-swap on
//! `(hits, window_started_at)`, so concurrent requests cannot both take the last slot, on
//! SQLite and PostgreSQL alike, without table locks.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, Set, SqlErr,
};
use uuid::Uuid;

use crate::entity::rate_limit;

/// How many requests a bucket allows per window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    pub max_requests: u32,
    pub window: Duration,
}

impl RateLimit {
    /// `max_requests` per `minutes` minutes.
    pub const fn per_minutes(max_requests: u32, minutes: u64) -> Self {
        Self {
            max_requests,
            window: Duration::from_secs(minutes * 60),
        }
    }
}

impl Default for RateLimit {
    /// 5 requests per 15 minutes.
    fn default() -> Self {
        Self::per_minutes(5, 15)
    }
}

/// Limits for one kind of request, counted separately per email address and per client IP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimits {
    pub per_email: RateLimit,
    pub per_ip: RateLimit,
}

impl RateLimits {
    /// The same limit per email address and per IP.
    pub const fn both(limit: RateLimit) -> Self {
        Self {
            per_email: limit,
            per_ip: limit,
        }
    }
}

/// Result of [`hit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    /// Over the limit; the window ends after this long. `first` is true for the first refused
    /// request of the window (when a lockout starts), so it can be logged once.
    Limited {
        retry_after: Duration,
        first: bool,
    },
}

/// Counts one request against `bucket` at time `now`.
pub async fn hit(
    db: &impl ConnectionTrait,
    bucket: &str,
    limit: RateLimit,
    now: DateTime<Utc>,
) -> Result<Decision, DbErr> {
    let window = chrono::Duration::from_std(limit.window)
        .map_err(|_| DbErr::Custom("rate limit window is out of range".into()))?;
    let max = i32::try_from(limit.max_requests).unwrap_or(i32::MAX);

    // A few rounds in case another request changes the row between our read and write.
    for _ in 0..8 {
        let Some(row) = rate_limit::Entity::find()
            .filter(rate_limit::Column::Bucket.eq(bucket))
            .one(db)
            .await?
        else {
            let inserted = rate_limit::ActiveModel {
                id: Set(Uuid::now_v7()),
                bucket: Set(bucket.to_owned()),
                window_started_at: Set(now),
                hits: Set(1),
                created_at: Set(now),
                updated_at: Set(now),
            }
            .insert(db)
            .await;
            match inserted {
                Ok(_) => {
                    return Ok(if max >= 1 {
                        Decision::Allowed
                    } else {
                        limited(now + window, now, true)
                    });
                }
                Err(err) if matches!(err.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) => {
                    continue;
                }
                Err(err) => return Err(err),
            }
        };

        let window_end = row.window_started_at + window;
        let (started, hits) = if now >= window_end {
            (now, 1) // the old window is over: start a new one
        } else if row.hits >= max {
            // The first refusal moves the count past the limit, which marks the lockout.
            let first = row.hits == max
                && match max.checked_add(1) {
                    Some(marked) => {
                        rate_limit::Entity::update_many()
                            .col_expr(rate_limit::Column::Hits, Expr::value(marked))
                            .col_expr(rate_limit::Column::UpdatedAt, Expr::value(now))
                            .filter(rate_limit::Column::Id.eq(row.id))
                            .filter(rate_limit::Column::Hits.eq(row.hits))
                            .filter(rate_limit::Column::WindowStartedAt.eq(row.window_started_at))
                            .exec(db)
                            .await?
                            .rows_affected
                            == 1
                    }
                    None => false,
                };
            return Ok(limited(window_end, now, first));
        } else {
            (row.window_started_at, row.hits + 1)
        };
        let updated = rate_limit::Entity::update_many()
            .col_expr(rate_limit::Column::WindowStartedAt, Expr::value(started))
            .col_expr(rate_limit::Column::Hits, Expr::value(hits))
            .col_expr(rate_limit::Column::UpdatedAt, Expr::value(now))
            .filter(rate_limit::Column::Id.eq(row.id))
            .filter(rate_limit::Column::Hits.eq(row.hits))
            .filter(rate_limit::Column::WindowStartedAt.eq(row.window_started_at))
            .exec(db)
            .await?;
        if updated.rows_affected == 1 {
            return Ok(Decision::Allowed);
        }
    }
    Err(DbErr::Custom(format!(
        "rate limit bucket {bucket} is too contended"
    )))
}

fn limited(window_end: DateTime<Utc>, now: DateTime<Utc>, first: bool) -> Decision {
    let retry_after = (window_end - now)
        .to_std()
        .unwrap_or_default()
        .max(Duration::from_secs(1));
    Decision::Limited { retry_after, first }
}
