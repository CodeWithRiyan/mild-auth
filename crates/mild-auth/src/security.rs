//! The security log, `auth_security_events`: sign-ins, failed sign-ins, lockouts, role changes
//! and API-key use, each with the client's IP address and User-Agent.
//!
//! What an event holds is a fixed set of fields: names of methods and reasons chosen by
//! mild-auth, ids, role names and permission codes. There is no field for free text from a
//! request, so passwords, codes, links and tokens cannot end up in the log. The email address
//! of a sign-in attempt is kept only when it is a valid address.
//!
//! Writing an event never fails a request: a database error is logged with `tracing` instead.
//! Failures (`sign_in_failed`, `api_key_failed`) are logged up to 250 per client IP per 20
//! minutes, so a flood of bad requests cannot fill the table; the event that reaches the cap
//! says so (`details.log_capped`). Use of an API key is logged when the key is used from a new
//! IP address, or at most once a minute per key.

use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DbErr, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
use validator::ValidateEmail;

use crate::Auth;
use crate::entity::security_event;
use crate::rate_limit::{self, Decision, RateLimit};
use crate::routes::ClientInfo;

/// The kinds of events.
pub mod kind {
    /// A session started (`details.method`: how).
    pub const SIGN_IN: &str = "sign_in";
    /// A sign-in attempt failed (`details.method`, `details.reason`).
    pub const SIGN_IN_FAILED: &str = "sign_in_failed";
    /// A rate limit started refusing requests (`details.scope`, `details.bucket`).
    pub const LOCKOUT: &str = "lockout";
    /// Roles and memberships: `details.change` is `role_created`, `role_updated`,
    /// `member_added`, `member_updated` or `member_removed`; `user_id` is the member concerned.
    pub const ROLE_CHANGED: &str = "role_changed";
    pub const API_KEY_CREATED: &str = "api_key_created";
    pub const API_KEY_REVOKED: &str = "api_key_revoked";
    /// A request authenticated with an API key.
    pub const API_KEY_USED: &str = "api_key_used";
    /// A request with an unknown, wrong, expired or revoked API key.
    pub const API_KEY_FAILED: &str = "api_key_failed";
}

/// How many failures per client IP are logged per window.
const FAILURE_LOG_LIMIT: RateLimit = RateLimit::per_minutes(250, 20);

/// The fields an event may carry. Strings from requests are limited to role names and
/// permission codes (validated before they get here).
#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct Details {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) method: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) provider: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) scope: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) bucket: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) retry_after_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) change: Option<&'static str>,
    /// Who made a change (the signed-in user).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) actor_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) role_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) role_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) previous_role_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) unit_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) previous_unit_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) permissions: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) previous_permissions: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) api_key_id: Option<Uuid>,
    /// The public part of an API key (`mild_<prefix>_...`), never the secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) api_key_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expires_at: Option<DateTime<Utc>>,
    /// HTTP method and path (without the query string) of an API-key request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) request: Option<String>,
    /// Set on the failure that reached the logging cap for this IP.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) log_capped: bool,
}

/// One event, before it is written.
#[derive(Debug, Clone)]
pub(crate) struct Event {
    kind: &'static str,
    user_id: Option<Uuid>,
    organization_id: Option<Uuid>,
    email: Option<String>,
    ip: Option<String>,
    user_agent: Option<String>,
    pub(crate) details: Details,
}

impl Event {
    pub(crate) fn new(kind: &'static str, client: &ClientInfo) -> Self {
        Self {
            kind,
            user_id: None,
            organization_id: None,
            email: None,
            ip: client.ip.clone(),
            user_agent: client.user_agent.clone(),
            details: Details::default(),
        }
    }

    pub(crate) fn user(mut self, user_id: impl Into<Option<Uuid>>) -> Self {
        self.user_id = user_id.into();
        self
    }

    pub(crate) fn organization(mut self, organization_id: impl Into<Option<Uuid>>) -> Self {
        self.organization_id = organization_id.into();
        self
    }

    /// The address a sign-in was attempted with; dropped unless it is a valid email address
    /// (someone may type a password into the email field).
    pub(crate) fn email(mut self, email: &str) -> Self {
        let email = email.trim().to_lowercase();
        self.email = (email.len() <= 254 && email.validate_email()).then_some(email);
        self
    }

    pub(crate) fn details(mut self, details: Details) -> Self {
        self.details = details;
        self
    }
}

/// Writes `event`. Errors are logged, never returned: the log must not break sign-in.
pub(crate) async fn record(auth: &Auth, event: Event) {
    if let Err(err) = insert(auth, event).await {
        tracing::error!(%err, "could not write the security log");
    }
}

async fn insert(auth: &Auth, event: Event) -> Result<(), DbErr> {
    let now = auth.now();
    let details = serde_json::to_value(&event.details).map_err(|e| DbErr::Custom(e.to_string()))?;
    security_event::ActiveModel {
        id: Set(Uuid::now_v7()),
        kind: Set(event.kind.to_owned()),
        user_id: Set(event.user_id),
        organization_id: Set(event.organization_id),
        email: Set(event.email),
        ip: Set(event.ip),
        user_agent: Set(event.user_agent),
        details: Set(details),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(auth.db())
    .await
    .map(|_| ())
}

/// Writes a failure event, unless this IP already reached the logging cap.
pub(crate) async fn record_failure(auth: &Auth, mut event: Event) {
    let bucket = format!(
        "security_log:ip:{}",
        event.ip.as_deref().unwrap_or("unknown")
    );
    match rate_limit::hit(auth.db(), &bucket, FAILURE_LOG_LIMIT, auth.now()).await {
        Ok(Decision::Allowed) => {}
        Ok(Decision::Limited { first: true, .. }) => event.details.log_capped = true,
        Ok(Decision::Limited { first: false, .. }) => return,
        Err(err) => tracing::error!(%err, "security log cap"),
    }
    record(auth, event).await;
}

/// A failed sign-in.
pub(crate) async fn sign_in_failed(
    auth: &Auth,
    client: &ClientInfo,
    method: &'static str,
    reason: &'static str,
    user_id: Option<Uuid>,
    email: Option<&str>,
) {
    let mut event = Event::new(kind::SIGN_IN_FAILED, client)
        .user(user_id)
        .details(Details {
            method: Some(method),
            reason: Some(reason),
            ..Details::default()
        });
    if let Some(email) = email {
        event = event.email(email);
    }
    record_failure(auth, event).await;
}

// ---------------------------------------------------------------------------------------------
// Reading the log

/// Filters for [`list`]; every field is optional.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EventFilter {
    /// One kind, e.g. `sign_in_failed`.
    pub kind: Option<String>,
    pub user_id: Option<Uuid>,
    pub organization_id: Option<Uuid>,
    /// Only events before this time (for paging: the `created_at` of the last event seen).
    pub before: Option<DateTime<Utc>>,
    /// At most this many (default 100, at most 1000).
    pub limit: Option<u64>,
}

/// One logged event.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SecurityEvent {
    pub id: Uuid,
    #[schema(example = "sign_in_failed")]
    pub kind: String,
    pub user_id: Option<Uuid>,
    pub organization_id: Option<Uuid>,
    #[schema(example = "alice@example.com")]
    pub email: Option<String>,
    #[schema(example = "203.0.113.7")]
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// Depends on the kind: `method`, `reason`, `scope`, `change`, `role_id`, `api_key_id`, ...
    #[schema(value_type = Object, example = json!({"method": "password", "reason": "wrong_password"}))]
    pub details: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

impl From<security_event::Model> for SecurityEvent {
    fn from(row: security_event::Model) -> Self {
        Self {
            id: row.id,
            kind: row.kind,
            user_id: row.user_id,
            organization_id: row.organization_id,
            email: row.email,
            ip: row.ip,
            user_agent: row.user_agent,
            details: row.details,
            created_at: row.created_at,
        }
    }
}

/// Events matching `filter`, newest first.
pub async fn list(auth: &Auth, filter: &EventFilter) -> Result<Vec<SecurityEvent>, DbErr> {
    let mut query = security_event::Entity::find();
    if let Some(kind) = &filter.kind {
        query = query.filter(security_event::Column::Kind.eq(kind.as_str()));
    }
    if let Some(id) = filter.user_id {
        query = query.filter(security_event::Column::UserId.eq(id));
    }
    if let Some(id) = filter.organization_id {
        query = query.filter(security_event::Column::OrganizationId.eq(id));
    }
    if let Some(before) = filter.before {
        query = query.filter(security_event::Column::CreatedAt.lt(before));
    }
    Ok(query
        .order_by_desc(security_event::Column::CreatedAt)
        .order_by_desc(security_event::Column::Id)
        .limit(filter.limit.unwrap_or(100).clamp(1, 1000))
        .all(auth.db())
        .await?
        .into_iter()
        .map(SecurityEvent::from)
        .collect())
}
