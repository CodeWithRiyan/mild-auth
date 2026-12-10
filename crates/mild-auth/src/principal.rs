//! The [`Principal`]: who is calling, for which organization and unit, with which permissions.
//!
//! [`layer`](crate::layer) resolves it for every request that carries a session cookie and puts
//! it into the request extensions (the auth routes under `/auth/` resolve it only when needed).
//! The organization and unit come from, in order:
//! 1. the path parameters `organization_id` / `unit_id` (visible when the layer is added with
//!    `Router::route_layer`, and always to the extractor);
//! 2. the headers `x-organization-id` / `x-unit-id`;
//! 3. the session's user: their only organization, and their own unit in it.
//!
//! The caller is the session cookie's user, or the user of an `Authorization: Bearer` access
//! token from `POST /auth/token` (the bearer token wins when both are sent). A bearer token
//! fixes the organization; its permissions are what the database grants now **and** what the
//! token allows, and a token whose refresh family was revoked (sign-out, replay) is refused.
//!
//! `Authorization: Bearer mild_...` is an [API key](crate::api_keys): the caller is the member
//! who created it, in the key's organization and (unless the request names another) unit;
//! the permissions are the member's role now **and** the key's codes.
//! [`Principal::api_key_id`] tells such requests apart.
//!
//! Permissions come from the member's role. A role holding `*:*` (the owner) applies in every
//! unit of the organization. A role marked `all_units` applies in every unit when the member
//! sits in the head office. Any other role applies only in the member's own unit, so a role
//! held in Branch A grants nothing in Branch B. On top of that, a code that belongs to a plan
//! needs the organization to hold one of its plans (see [`crate::plan`]).

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{FromRequestParts, RawPathParams};
use axum::http::StatusCode;
use axum::http::request::Parts;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde::Serialize;
use serde_json::json;
use uuid::Uuid;

use crate::api_keys;
use crate::entity::{
    api_key, membership, organization, role, role_permission, session, unit, user,
};
use crate::error::{ApiError, request_id_of};
use crate::jwt::{self, AccessClaims, JwtError};
use crate::organization::HEAD_OFFICE_KIND;
use crate::organization::{ORGANIZATION_HEADER, memberships_of};
use crate::permission::{ALL, Permissions, forbidden};
use crate::plan::PlanGate;
use crate::routes::tokens::family_is_revoked;
use crate::routes::{ClientInfo, session_token};
use crate::{Auth, token};

/// Request header choosing the unit (its id).
pub const UNIT_HEADER: &str = "x-unit-id";

/// The signed-in user with the organization and unit of this request and what they may do there.
#[derive(Debug, Clone)]
pub struct Principal {
    pub user: user::Model,
    pub organization: organization::Model,
    pub unit: unit::Model,
    /// What the principal may do in `unit`: the role's codes there, limited by the
    /// organization's plans. Check codes with [`EffectivePermissions::allows`].
    pub permissions: EffectivePermissions,
    membership: membership::Model,
    role: Option<role::Model>,
    role_permissions: Permissions,
    home_is_head_office: bool,
    session_id: Option<Uuid>,
}

/// The role's codes in one unit together with the organization's plans (and, for a bearer
/// token, what the token allows).
#[derive(Debug, Clone, Default, Serialize)]
#[serde(transparent)]
pub struct EffectivePermissions {
    /// Serialized as the list of role codes.
    role: Permissions,
    #[serde(skip)]
    plans: PlanGate,
    #[serde(skip)]
    token: Option<Arc<AccessClaims>>,
    #[serde(skip)]
    api_key: Option<Arc<ApiKeyGrant>>,
}

/// The API key a request came with and the codes it allows.
#[derive(Debug, Clone)]
struct ApiKeyGrant {
    id: Uuid,
    codes: Permissions,
}

impl EffectivePermissions {
    /// True when the role holds `code` here and, if `code` belongs to any plan, the
    /// organization holds one of those plans.
    pub fn allows(&self, code: &str) -> bool {
        self.role.allows(code) && self.plans.allows(code) && self.credential_allows(code)
    }

    /// What the bearer token or API key allows (everything for a session).
    fn credential_allows(&self, code: &str) -> bool {
        self.token.as_ref().is_none_or(|t| t.allows(code))
            && self.api_key.as_ref().is_none_or(|k| k.codes.allows(code))
    }

    /// The role's codes in this unit, before plans are applied.
    pub fn role_codes(&self) -> &Permissions {
        &self.role
    }

    /// The organization's plans and plan rules.
    pub fn plans(&self) -> &PlanGate {
        &self.plans
    }

    /// The role's codes (may contain `resource:*` and `*:*`).
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.role.iter()
    }
}

impl Principal {
    pub fn organization_id(&self) -> Uuid {
        self.organization.id
    }

    pub fn unit_id(&self) -> Uuid {
        self.unit.id
    }

    /// The user's membership of the organization (their own unit and role).
    pub fn membership(&self) -> &membership::Model {
        &self.membership
    }

    /// The browser session the request came with (`None` for principals rebuilt from a
    /// refresh token).
    pub fn session_id(&self) -> Option<Uuid> {
        self.session_id
    }

    /// The user's role in the organization, if any.
    pub fn role(&self) -> Option<&role::Model> {
        self.role.as_ref()
    }

    /// The role's codes, wherever they apply.
    pub fn role_permissions(&self) -> &Permissions {
        &self.role_permissions
    }

    /// True when the principal holds `*:*`.
    pub fn is_owner(&self) -> bool {
        self.role_permissions.allows(ALL)
    }

    /// True when the role applies in every unit: the owner, or an `all_units` role held by a
    /// member of the head office.
    pub fn reaches_all_units(&self) -> bool {
        self.is_owner()
            || (self.home_is_head_office && self.role.as_ref().is_some_and(|r| r.all_units))
    }

    /// The role's codes in `unit_id` (before plans): everywhere when
    /// [`reaches_all_units`](Self::reaches_all_units), otherwise only in the member's own unit.
    pub fn permissions_in(&self, unit_id: Uuid) -> Permissions {
        if self.reaches_all_units() || unit_id == self.membership.unit_id {
            self.role_permissions.clone()
        } else {
            Permissions::default()
        }
    }

    /// Whether the principal may do `code` in the current unit (role and plans).
    pub fn allows(&self, code: &str) -> bool {
        self.permissions.allows(code)
    }

    /// Whether the principal may do `code` in `unit_id` (role and plans).
    pub fn allows_in(&self, unit_id: Uuid, code: &str) -> bool {
        self.permissions_in(unit_id).allows(code)
            && self.permissions.plans.allows(code)
            && self.permissions.credential_allows(code)
    }

    /// The API key the request came with, if any.
    pub fn api_key_id(&self) -> Option<Uuid> {
        self.permissions.api_key.as_ref().map(|k| k.id)
    }

    /// The claims of the bearer token the request came with, if any.
    pub fn access_token(&self) -> Option<&AccessClaims> {
        self.permissions.token.as_deref()
    }

    /// `Err(403 forbidden)` unless the principal may do `code` in the current unit. When only a
    /// plan is missing, `details.required_plans` lists the plans that would unlock it.
    pub fn require_permission(&self, code: &str) -> Result<(), ApiError> {
        if self.allows(code) {
            return Ok(());
        }
        let mut error = forbidden(code);
        if self.permissions.role.allows(code) && self.permissions.credential_allows(code) {
            let plans: Vec<&str> = self.permissions.plans.plans_for(code).into_iter().collect();
            error = error.with_details(json!({ "permission": code, "required_plans": plans }));
        }
        Err(error)
    }
}

/// Why no principal could be resolved; what the extractors answer.
#[derive(Debug, Clone)]
pub(crate) struct PrincipalRejection(pub(crate) ApiError);

/// What a resolution was based on, to avoid resolving the same request twice.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedFor {
    bearer: Option<String>,
    token: Option<String>,
    organization: Option<String>,
    unit: Option<String>,
}

fn unauthenticated() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "Sign in first.",
    )
}

fn header(parts: &Parts, name: &str) -> Option<String> {
    parts
        .headers
        .get(name)
        .map(|v| v.to_str().unwrap_or("\u{fffd}").trim().to_owned())
}

async fn path_params(parts: &mut Parts) -> HashMap<String, String> {
    match RawPathParams::from_request_parts(parts, &()).await {
        Ok(params) => params
            .iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        Err(_) => HashMap::new(), // not routed yet (outer layer) or no parameters
    }
}

async fn resolved_for(auth: &Auth, parts: &mut Parts) -> ResolvedFor {
    let path = path_params(parts).await;
    ResolvedFor {
        bearer: bearer_token(&parts.headers),
        token: session_token(&parts.headers, &auth.config().session_cookie_name),
        organization: path
            .get("organization_id")
            .cloned()
            .or_else(|| header(parts, ORGANIZATION_HEADER)),
        unit: path
            .get("unit_id")
            .cloned()
            .or_else(|| header(parts, UNIT_HEADER)),
    }
}

/// Resolves the principal of `parts` (unless already done for the same inputs) and stores it,
/// or the reason it failed, in the extensions.
pub(crate) async fn resolve_into(auth: &Auth, parts: &mut Parts) {
    let key = resolved_for(auth, parts).await;
    if parts.extensions.get::<ResolvedFor>() == Some(&key) {
        return;
    }
    parts.extensions.remove::<Principal>();
    parts.extensions.remove::<PrincipalRejection>();
    let api_key = match key.bearer.as_deref() {
        Some(bearer) if api_keys::is_api_key(bearer) => {
            Some(checked_api_key(auth, parts, bearer).await)
        }
        _ => None,
    };
    match resolve(auth, &key, api_key).await {
        Ok(principal) => {
            parts.extensions.insert(principal);
        }
        Err(err) => {
            parts.extensions.insert(PrincipalRejection(err));
        }
    }
    parts.extensions.insert(key);
}

/// The outcome of checking a request's API key, kept so that resolving the principal twice
/// (layer, then extractor) checks and logs the key once.
#[derive(Clone)]
struct CheckedApiKey {
    bearer_hash: String,
    result: Result<api_key::Model, ApiError>,
}

async fn checked_api_key(
    auth: &Auth,
    parts: &mut Parts,
    bearer: &str,
) -> Result<api_key::Model, ApiError> {
    let bearer_hash = token::hash(bearer);
    if let Some(checked) = parts.extensions.get::<CheckedApiKey>()
        && checked.bearer_hash == bearer_hash
    {
        return checked.result.clone();
    }
    let client = ClientInfo::from_parts(parts, &auth.config().trusted_proxies);
    let path: String = parts.uri.path().chars().take(200).collect();
    let request = format!("{} {path}", parts.method);
    let result = api_keys::authenticate(auth, bearer, &client, &request).await;
    parts.extensions.insert(CheckedApiKey {
        bearer_hash,
        result: result.clone(),
    });
    result
}

fn parse_id(raw: &str, code: &'static str, message: &'static str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw).map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, code, message))
}

fn unit_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "unit_not_found",
        "This unit does not exist in the organization.",
    )
}

/// The token of an `Authorization: Bearer` header.
pub(crate) fn bearer_token(headers: &axum::http::HeaderMap) -> Option<String> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty())
        .then(|| token.trim().to_owned())
}

fn invalid_bearer() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "The access token is invalid, expired or revoked.",
    )
    .with_header(
        axum::http::header::WWW_AUTHENTICATE,
        axum::http::HeaderValue::from_static("Bearer error=\"invalid_token\""),
    )
}

/// Verifies a bearer access token and returns its claims and user, or 401.
pub(crate) async fn bearer_user(
    auth: &Auth,
    token: &str,
) -> Result<(AccessClaims, user::Model), ApiError> {
    if api_keys::is_api_key(token) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "api_key_not_accepted",
            "API keys work for organization routes, not for your account. Sign in instead.",
        ));
    }
    let claims = match jwt::verify(auth, token).await {
        Ok(claims) => claims,
        Err(JwtError::Db(err)) => return Err(err.into()),
        Err(_) => return Err(invalid_bearer()),
    };
    if family_is_revoked(auth.db(), claims.sid).await? {
        return Err(invalid_bearer());
    }
    let user = user::Entity::find_by_id(claims.sub)
        .one(auth.db())
        .await?
        .ok_or_else(invalid_bearer)?;
    Ok((claims, user))
}

async fn resolve_bearer(
    auth: &Auth,
    key: &ResolvedFor,
    token: &str,
) -> Result<Principal, ApiError> {
    let db = auth.db();
    let (claims, user) = bearer_user(auth, token).await?;
    // The token is for one organization; a different one in the path or header is not reachable.
    if let Some(raw) = &key.organization
        && parse_id(
            raw,
            "invalid_organization",
            "The organization id is not valid.",
        )? != claims.org
    {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "organization_not_found",
            "The access token is not for this organization.",
        ));
    }
    let unit_id = match &key.unit {
        Some(raw) => parse_id(raw, "invalid_unit", "The unit id is not valid.")?,
        None => claims.unit,
    };
    let unit = unit::Entity::find_by_id(unit_id)
        .one(db)
        .await?
        .filter(|u| u.organization_id == claims.org)
        .ok_or_else(unit_not_found)?;
    let (membership, organization) = memberships_of(db, user.id)
        .await?
        .into_iter()
        .find(|(_, org)| org.id == claims.org)
        .ok_or_else(invalid_bearer)?;
    let mut principal = build(auth, user, organization, membership, Some(unit), None).await?;
    principal.permissions.token = Some(Arc::new(claims));
    Ok(principal)
}

async fn resolve_api_key(
    auth: &Auth,
    key: &ResolvedFor,
    row: api_key::Model,
) -> Result<Principal, ApiError> {
    let db = auth.db();
    // The key is for one organization; a different one in the path or header is not reachable.
    if let Some(raw) = &key.organization
        && parse_id(
            raw,
            "invalid_organization",
            "The organization id is not valid.",
        )? != row.organization_id
    {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "organization_not_found",
            "The API key is not for this organization.",
        ));
    }
    let unit_id = match &key.unit {
        Some(raw) => parse_id(raw, "invalid_unit", "The unit id is not valid.")?,
        None => row.unit_id,
    };
    let unit = unit::Entity::find_by_id(unit_id)
        .one(db)
        .await?
        .filter(|u| u.organization_id == row.organization_id)
        .ok_or_else(unit_not_found)?;
    let user = user::Entity::find_by_id(row.created_by)
        .one(db)
        .await?
        .ok_or_else(api_keys::invalid_api_key)?;
    let (membership, organization) = memberships_of(db, user.id)
        .await?
        .into_iter()
        .find(|(_, org)| org.id == row.organization_id)
        .ok_or_else(api_keys::invalid_api_key)?;
    let mut principal = build(auth, user, organization, membership, Some(unit), None).await?;
    principal.permissions.api_key = Some(Arc::new(ApiKeyGrant {
        id: row.id,
        codes: Permissions::new(row.codes()),
    }));
    Ok(principal)
}

async fn resolve(
    auth: &Auth,
    key: &ResolvedFor,
    api_key: Option<Result<api_key::Model, ApiError>>,
) -> Result<Principal, ApiError> {
    if let Some(api_key) = api_key {
        return resolve_api_key(auth, key, api_key?).await;
    }
    if let Some(bearer) = &key.bearer {
        return resolve_bearer(auth, key, bearer).await;
    }
    let db = auth.db();
    let token = key.token.as_deref().ok_or_else(unauthenticated)?;
    let session = session::Entity::find()
        .filter(session::Column::TokenHash.eq(token::hash(token)))
        .one(db)
        .await?
        .filter(|s| s.expires_at > auth.now())
        .ok_or_else(unauthenticated)?;
    let user = user::Entity::find_by_id(session.user_id)
        .one(db)
        .await?
        .ok_or_else(unauthenticated)?;

    let organization_hint = match &key.organization {
        Some(raw) => Some(parse_id(
            raw,
            "invalid_organization",
            "The organization id is not valid.",
        )?),
        None => None,
    };
    let unit_hint = match &key.unit {
        Some(raw) => Some(parse_id(raw, "invalid_unit", "The unit id is not valid.")?),
        None => None,
    };
    // A unit without an organization implies the unit's organization.
    let requested_unit = match unit_hint {
        Some(id) => Some(
            unit::Entity::find_by_id(id)
                .one(db)
                .await?
                .ok_or_else(unit_not_found)?,
        ),
        None => None,
    };
    let organization_hint =
        organization_hint.or(requested_unit.as_ref().map(|u| u.organization_id));

    let mut memberships = memberships_of(db, user.id).await?;
    let (membership, organization) = match organization_hint {
        Some(id) => memberships
            .into_iter()
            .find(|(_, org)| org.id == id)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "organization_not_found",
                    "You are not a member of this organization.",
                )
            })?,
        None if memberships.len() == 1 => memberships.remove(0),
        None if memberships.is_empty() => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "no_organization",
                "Your account does not belong to an organization yet.",
            ));
        }
        None => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "organization_required",
                "You belong to several organizations: choose one with the x-organization-id header.",
            ));
        }
    };

    if let Some(unit) = &requested_unit
        && unit.organization_id != organization.id
    {
        return Err(unit_not_found());
    }
    build(
        auth,
        user,
        organization,
        membership,
        requested_unit,
        Some(session.id),
    )
    .await
}

/// The principal of `user` as a member of `organization`, in `unit` (their own unit when `None`).
pub(crate) async fn build(
    auth: &Auth,
    user: user::Model,
    organization: organization::Model,
    membership: membership::Model,
    unit: Option<unit::Model>,
    session_id: Option<Uuid>,
) -> Result<Principal, ApiError> {
    let db = auth.db();
    let home_unit = unit::Entity::find_by_id(membership.unit_id)
        .one(db)
        .await?
        .ok_or_else(|| ApiError::internal("membership unit is missing"))?;
    let unit = unit.unwrap_or_else(|| home_unit.clone());
    let role = match membership.role_id {
        Some(role_id) => role::Entity::find_by_id(role_id).one(db).await?,
        None => None,
    };
    let role_permissions = match &role {
        Some(role) => Permissions::new(
            role_permission::Entity::find()
                .filter(role_permission::Column::RoleId.eq(role.id))
                .all(db)
                .await?
                .into_iter()
                .map(|p| p.code),
        ),
        None => Permissions::default(),
    };
    let plans = PlanGate::load(db, organization.id, auth.now()).await?;
    let mut principal = Principal {
        user,
        organization,
        unit,
        permissions: EffectivePermissions::default(),
        membership,
        role,
        role_permissions,
        home_is_head_office: home_unit.kind == HEAD_OFFICE_KIND,
        session_id,
    };
    principal.permissions = EffectivePermissions {
        role: principal.permissions_in(principal.unit.id),
        plans,
        token: None,
        api_key: None,
    };
    Ok(principal)
}

/// Rebuilds the principal of `user_id` in `organization_id` / `unit_id`, or `None` if the user,
/// their membership or the unit no longer exists.
pub(crate) async fn for_member(
    auth: &Auth,
    user_id: Uuid,
    organization_id: Uuid,
    unit_id: Uuid,
) -> Result<Option<Principal>, ApiError> {
    let db = auth.db();
    let Some(user) = user::Entity::find_by_id(user_id).one(db).await? else {
        return Ok(None);
    };
    let Some((membership, organization)) = memberships_of(db, user.id)
        .await?
        .into_iter()
        .find(|(_, org)| org.id == organization_id)
    else {
        return Ok(None);
    };
    let Some(unit) = unit::Entity::find_by_id(unit_id)
        .one(db)
        .await?
        .filter(|u| u.organization_id == organization_id)
    else {
        return Ok(None);
    };
    build(auth, user, organization, membership, Some(unit), None)
        .await
        .map(Some)
}

pub(crate) fn auth_of(parts: &Parts) -> Result<Auth, ApiError> {
    parts.extensions.get::<Auth>().cloned().ok_or_else(|| {
        ApiError::internal("mild_auth::layer is not installed; the Principal extractor needs it")
    })
}

/// Rejects with 401 `unauthenticated`, 400 `invalid_organization` / `invalid_unit` /
/// `organization_required`, 403 `no_organization`, or 404 `organization_not_found` /
/// `unit_not_found`.
impl<S: Send + Sync> FromRequestParts<S> for Principal {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let auth = auth_of(parts).map_err(|err| err.with_request_id(request_id_of(parts)))?;
        // Re-resolves only if the layer saw different inputs (e.g. it ran before routing and
        // the path names a unit).
        resolve_into(&auth, parts).await;
        if let Some(principal) = parts.extensions.get::<Principal>() {
            return Ok(principal.clone());
        }
        let err = parts
            .extensions
            .get::<PrincipalRejection>()
            .map(|r| r.0.clone())
            .unwrap_or_else(unauthenticated);
        Err(err.with_request_id(request_id_of(parts)))
    }
}
