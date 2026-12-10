//! `/auth/organizations`: organizations, the current one, units, roles and members.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;
use validator::Validate;

use super::{ClientInfo, normalize_email};
use crate::entity::{membership, organization, role, unit, user};
use crate::error::{ApiError, ApiJson, ErrorResponse};
use crate::organization::{OrgError, SINGLE_ORGANIZATION, memberships_of};
use crate::permission::{self, Permissions, forbidden};
use crate::principal::Principal;
use crate::security::{self, Details, Event};
use crate::session::CurrentUser;
use crate::{Auth, organization as orgs};

// ---------------------------------------------------------------------------------------------
// Bodies

#[derive(Serialize, ToSchema)]
pub(crate) struct OrganizationResponse {
    id: Uuid,
    #[schema(example = "My Organization")]
    name: String,
    #[schema(example = "my-organization")]
    slug: String,
}

impl From<organization::Model> for OrganizationResponse {
    fn from(org: organization::Model) -> Self {
        Self {
            id: org.id,
            name: org.name,
            slug: org.slug,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub(crate) struct UnitResponse {
    id: Uuid,
    #[schema(example = "Jakarta Branch")]
    name: String,
    #[schema(example = "branch")]
    kind: String,
}

impl From<unit::Model> for UnitResponse {
    fn from(unit: unit::Model) -> Self {
        Self {
            id: unit.id,
            name: unit.name,
            kind: unit.kind,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub(crate) struct RoleRef {
    id: Uuid,
    #[schema(example = "Owner")]
    name: String,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct RoleResponse {
    id: Uuid,
    #[schema(example = "Branch Staff")]
    name: String,
    /// When held by a member of the head office, the role applies in every unit.
    all_units: bool,
    #[schema(example = json!(["bookings:create", "bookings:read"]))]
    permissions: Vec<String>,
}

fn role_response(role: role::Model, permissions: &Permissions) -> RoleResponse {
    RoleResponse {
        id: role.id,
        all_units: role.all_units,
        name: role.name,
        permissions: permissions.iter().map(str::to_owned).collect(),
    }
}

#[derive(Serialize, ToSchema)]
pub(crate) struct OrganizationsResponse {
    /// True when the server runs without the `multi-org` feature: there is one organization
    /// and a UI can hide any organization switcher.
    single_organization: bool,
    /// The organizations the user belongs to.
    organizations: Vec<OrganizationResponse>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct CurrentOrganizationResponse {
    organization: OrganizationResponse,
    /// The unit of this request. Only present once the organization has more than one unit,
    /// so an app without branches never sees units.
    #[serde(skip_serializing_if = "Option::is_none")]
    unit: Option<UnitResponse>,
    /// The user's role in the organization, if any.
    role: Option<RoleRef>,
    /// Permission codes the user holds in this unit (`*:*` means all).
    #[schema(example = json!(["*:*"]))]
    permissions: Vec<String>,
    /// Plans the organization holds now. Codes that belong to a plan need one of its plans.
    #[schema(example = json!(["pro"]))]
    plans: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct MemberResponse {
    user_id: Uuid,
    #[schema(example = "budi@example.com")]
    email: String,
    name: Option<String>,
    role: Option<RoleRef>,
    /// The member's unit; only present once the organization has more than one unit.
    #[serde(skip_serializing_if = "Option::is_none")]
    unit_id: Option<Uuid>,
}

#[derive(Deserialize, Validate, ToSchema)]
#[schema(example = json!({"name": "Second Company", "slug": "second-company"}))]
pub(crate) struct CreateOrganizationRequest {
    #[validate(
        length(
            min = 3,
            max = 100,
            code = "length",
            message = "must be 3 to 100 characters"
        ),
        custom(function = "crate::validation::no_control_characters")
    )]
    name: String,
    /// Lowercase letters, digits and `-`; unique.
    #[validate(custom(function = "crate::validation::slug"))]
    slug: String,
}

#[derive(Deserialize, Validate, ToSchema)]
#[schema(example = json!({"name": "Jakarta Branch", "kind": "branch"}))]
pub(crate) struct CreateUnitRequest {
    /// Unique inside the organization.
    #[validate(
        length(
            min = 3,
            max = 100,
            code = "length",
            message = "must be 3 to 100 characters"
        ),
        custom(function = "crate::validation::no_control_characters")
    )]
    name: String,
    /// Free text such as `branch`, `warehouse` or `store`.
    #[validate(
        length(
            min = 1,
            max = 50,
            code = "length",
            message = "must be 1 to 50 characters"
        ),
        custom(function = "crate::validation::no_control_characters")
    )]
    kind: String,
}

#[derive(Deserialize, Validate, ToSchema)]
#[schema(example = json!({"name": "Branch Staff", "permissions": ["bookings:create", "bookings:read"], "all_units": false}))]
pub(crate) struct RoleRequest {
    /// Unique inside the organization.
    #[validate(
        length(
            min = 3,
            max = 100,
            code = "length",
            message = "must be 3 to 100 characters"
        ),
        custom(function = "crate::validation::no_control_characters")
    )]
    name: String,
    /// `resource:action` codes in lowercase (e.g. `bookings:create`), or `*:*` for everything.
    /// You can only give codes you hold yourself.
    #[validate(length(max = 200, code = "length", message = "must have at most 200 codes"))]
    permissions: Vec<String>,
    /// When held by a member of the head office, the role applies in every unit of the
    /// organization (default `false`: only in the member's own unit). Only someone whose role
    /// reaches every unit can set it.
    #[serde(default)]
    all_units: bool,
}

#[derive(Deserialize, ToSchema)]
#[schema(example = json!({"email": "budi@example.com", "role_id": null, "unit_id": null}))]
pub(crate) struct AddMemberRequest {
    /// Email of an existing account.
    email: String,
    /// Defaults to no role (no permissions).
    role_id: Option<Uuid>,
    /// Defaults to the head office.
    unit_id: Option<Uuid>,
}

#[derive(Deserialize, ToSchema)]
#[schema(example = json!({"role_id": null, "unit_id": null}))]
pub(crate) struct UpdateMemberRequest {
    /// New role; omit or `null` to keep the current one.
    role_id: Option<Uuid>,
    /// New unit; omit or `null` to keep the current one.
    unit_id: Option<Uuid>,
}

// ---------------------------------------------------------------------------------------------
// Helpers

fn org_error(err: OrgError) -> ApiError {
    match err {
        OrgError::SingleOrganization => ApiError::new(
            StatusCode::CONFLICT,
            "single_organization",
            "This server has a single organization; another one cannot be created.",
        ),
        OrgError::SlugTaken => ApiError::new(
            StatusCode::CONFLICT,
            "slug_taken",
            "Another organization already uses this slug.",
        ),
        OrgError::UnitExists => ApiError::new(
            StatusCode::CONFLICT,
            "unit_exists",
            "The organization already has a unit with this name.",
        ),
        OrgError::RoleExists => ApiError::new(
            StatusCode::CONFLICT,
            "role_exists",
            "The organization already has a role with this name.",
        ),
        OrgError::MemberExists => ApiError::new(
            StatusCode::CONFLICT,
            "member_exists",
            "This user is already a member of the organization.",
        ),
        OrgError::OwnerRoleLocked => ApiError::new(
            StatusCode::CONFLICT,
            "owner_role_locked",
            "The owner role (holding *:*) cannot be changed.",
        ),
        OrgError::InvalidPermission(code) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
            "Some fields are invalid.",
        )
        .with_details(json!({ "fields": { "permissions": [{
            "code": "invalid_permission",
            "message": format!("{code:?} is not resource:action in lowercase (or *:*)"),
        }]}})),
        OrgError::NotFound => not_found(),
        OrgError::Db(err) => err.into(),
    }
}

fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        "No such unit, role or member in this organization.",
    )
}

fn codes_of(permissions: &Permissions) -> Vec<String> {
    permissions.iter().map(str::to_owned).collect()
}

/// Logs a `role_changed` event made by `principal` (`member`: the member concerned).
async fn log_role_change(
    auth: &Auth,
    principal: &Principal,
    client: &ClientInfo,
    member: Option<Uuid>,
    mut details: Details,
) {
    details.actor_id = Some(principal.user.id);
    details.api_key_id = principal.api_key_id();
    let event = Event::new(security::kind::ROLE_CHANGED, client)
        .user(member)
        .organization(principal.organization_id())
        .details(details);
    security::record(auth, event).await;
}

/// 403 unless `held` includes every code of `wanted`: nobody hands out more than they have.
fn require_covers(held: &Permissions, wanted: &Permissions) -> Result<(), ApiError> {
    match wanted.iter().find(|code| !held.allows(code)) {
        Some(code) => Err(forbidden(code)),
        None => Ok(()),
    }
}

async fn units_visible(auth: &Auth, organization_id: Uuid) -> Result<bool, ApiError> {
    let units = unit::Entity::find()
        .filter(unit::Column::OrganizationId.eq(organization_id))
        .count(auth.db())
        .await?;
    Ok(units > 1)
}

async fn role_ref(auth: &Auth, role_id: Option<Uuid>) -> Result<Option<RoleRef>, ApiError> {
    Ok(match role_id {
        Some(id) => role::Entity::find_by_id(id)
            .one(auth.db())
            .await?
            .map(|r| RoleRef {
                id: r.id,
                name: r.name,
            }),
        None => None,
    })
}

async fn permissions_of_role(auth: &Auth, role_id: Option<Uuid>) -> Result<Permissions, ApiError> {
    Ok(match role_id {
        Some(id) => orgs::role_permissions(auth.db(), id).await?,
        None => Permissions::default(),
    })
}

// ---------------------------------------------------------------------------------------------
// Organizations

/// The organizations of the signed-in user.
#[utoipa::path(
    get,
    path = "/auth/organizations",
    tag = "organization",
    security(("session_cookie" = [])),
    responses(
        (status = 200, body = OrganizationsResponse),
        (status = 401, description = "`unauthenticated`", body = ErrorResponse),
    )
)]
pub(crate) async fn list(
    State(auth): State<Auth>,
    user: CurrentUser,
) -> Result<Response, ApiError> {
    let organizations = memberships_of(auth.db(), user.user.id)
        .await?
        .into_iter()
        .map(|(_, org)| org.into())
        .collect();
    Ok(axum::Json(OrganizationsResponse {
        single_organization: SINGLE_ORGANIZATION,
        organizations,
    })
    .into_response())
}

/// Create an organization; the signed-in user becomes its owner (in its "Head Office" unit).
///
/// Without the `multi-org` feature there is only one organization: this answers 409
/// `single_organization`.
#[utoipa::path(
    post,
    path = "/auth/organizations",
    tag = "organization",
    security(("session_cookie" = [])),
    request_body = CreateOrganizationRequest,
    responses(
        (status = 201, body = OrganizationResponse),
        (status = 401, description = "`unauthenticated`", body = ErrorResponse),
        (status = 409, description = "`single_organization` or `slug_taken`", body = ErrorResponse),
        (status = 422, description = "`validation_failed`", body = ErrorResponse),
    )
)]
pub(crate) async fn create(
    State(auth): State<Auth>,
    user: CurrentUser,
    ApiJson(mut request): ApiJson<CreateOrganizationRequest>,
) -> Result<Response, ApiError> {
    request.name = request.name.trim().to_owned();
    request.slug = request.slug.trim().to_owned();
    request
        .validate()
        .map_err(|errors| ApiError::validation(&errors))?;
    let org = orgs::create_organization(
        auth.db(),
        &request.name,
        &request.slug,
        Some(user.user.id),
        auth.now(),
    )
    .await
    .map_err(org_error)?;
    Ok((
        StatusCode::CREATED,
        axum::Json(OrganizationResponse::from(org)),
    )
        .into_response())
}

/// The organization and unit of this request, with the user's role and permissions there.
///
/// Chosen by the `x-organization-id` / `x-unit-id` headers, or the user's only organization
/// and their own unit.
#[utoipa::path(
    get,
    path = "/auth/organizations/current",
    tag = "organization",
    security(("session_cookie" = [])),
    params(
        ("x-organization-id" = Option<String>, Header,
            description = "Organization id; required when the user belongs to several organizations"),
        ("x-unit-id" = Option<String>, Header, description = "Unit id; defaults to the user's own unit"),
    ),
    responses(
        (status = 200, body = CurrentOrganizationResponse),
        (status = 400, description = "`organization_required`, `invalid_organization` or `invalid_unit`", body = ErrorResponse),
        (status = 401, description = "`unauthenticated`", body = ErrorResponse),
        (status = 403, description = "`no_organization`: the user belongs to none", body = ErrorResponse),
        (status = 404, description = "`organization_not_found` or `unit_not_found`", body = ErrorResponse),
    )
)]
pub(crate) async fn current(
    State(auth): State<Auth>,
    principal: Principal,
) -> Result<Response, ApiError> {
    let unit = units_visible(&auth, principal.organization_id())
        .await?
        .then(|| principal.unit.clone().into());
    let role = role_ref(&auth, principal.membership().role_id).await?;
    Ok(axum::Json(CurrentOrganizationResponse {
        organization: principal.organization.clone().into(),
        unit,
        role,
        permissions: principal.permissions.iter().map(str::to_owned).collect(),
        plans: principal
            .permissions
            .plans()
            .active()
            .map(str::to_owned)
            .collect(),
    })
    .into_response())
}

// ---------------------------------------------------------------------------------------------
// Units

/// The units of an organization the user belongs to, oldest first.
#[utoipa::path(
    get,
    path = "/auth/organizations/{organization_id}/units",
    tag = "organization",
    security(("session_cookie" = [])),
    params(("organization_id" = Uuid, Path)),
    responses(
        (status = 200, body = Vec<UnitResponse>),
        (status = 401, description = "`unauthenticated`", body = ErrorResponse),
        (status = 404, description = "`organization_not_found`: not a member", body = ErrorResponse),
    )
)]
pub(crate) async fn list_units(
    State(auth): State<Auth>,
    principal: Principal,
) -> Result<Response, ApiError> {
    let units: Vec<UnitResponse> = unit::Entity::find()
        .filter(unit::Column::OrganizationId.eq(principal.organization_id()))
        .order_by_asc(unit::Column::CreatedAt)
        .order_by_asc(unit::Column::Id)
        .all(auth.db())
        .await?
        .into_iter()
        .map(Into::into)
        .collect();
    Ok(axum::Json(units).into_response())
}

/// Add a unit (a branch, a warehouse, ...). Needs `units:create`.
/// `kind` is free text: new kinds of units need no migration.
#[utoipa::path(
    post,
    path = "/auth/organizations/{organization_id}/units",
    tag = "organization",
    security(("session_cookie" = [])),
    params(("organization_id" = Uuid, Path)),
    request_body = CreateUnitRequest,
    responses(
        (status = 201, body = UnitResponse),
        (status = 401, description = "`unauthenticated`", body = ErrorResponse),
        (status = 403, description = "`forbidden`: needs `units:create`", body = ErrorResponse),
        (status = 404, description = "`organization_not_found`: not a member", body = ErrorResponse),
        (status = 409, description = "`unit_exists`: the name is taken in this organization", body = ErrorResponse),
        (status = 422, description = "`validation_failed`", body = ErrorResponse),
    )
)]
pub(crate) async fn create_unit(
    State(auth): State<Auth>,
    principal: Principal,
    ApiJson(mut request): ApiJson<CreateUnitRequest>,
) -> Result<Response, ApiError> {
    principal.require_permission(permission::UNITS_CREATE)?;
    request.name = request.name.trim().to_owned();
    request.kind = request.kind.trim().to_owned();
    request
        .validate()
        .map_err(|errors| ApiError::validation(&errors))?;
    let unit = orgs::create_unit(
        auth.db(),
        principal.organization_id(),
        &request.name,
        &request.kind,
        auth.now(),
    )
    .await
    .map_err(org_error)?;
    Ok((StatusCode::CREATED, axum::Json(UnitResponse::from(unit))).into_response())
}

// ---------------------------------------------------------------------------------------------
// Roles

/// The organization's roles with their permission codes. Needs `roles:read`.
#[utoipa::path(
    get,
    path = "/auth/organizations/{organization_id}/roles",
    tag = "organization",
    security(("session_cookie" = [])),
    params(("organization_id" = Uuid, Path)),
    responses(
        (status = 200, body = Vec<RoleResponse>),
        (status = 403, description = "`forbidden`: needs `roles:read`", body = ErrorResponse),
    )
)]
pub(crate) async fn list_roles(
    State(auth): State<Auth>,
    principal: Principal,
) -> Result<Response, ApiError> {
    principal.require_permission(permission::ROLES_READ)?;
    let roles: Vec<RoleResponse> = orgs::roles_of(auth.db(), principal.organization_id())
        .await?
        .into_iter()
        .map(|(role, permissions)| role_response(role, &permissions))
        .collect();
    Ok(axum::Json(roles).into_response())
}

fn checked_role_request(
    principal: &Principal,
    mut request: RoleRequest,
) -> Result<(String, Permissions, Vec<String>, bool), ApiError> {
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
        return Err(org_error(OrgError::InvalidPermission(bad.0)));
    }
    if request.all_units && !principal.reaches_all_units() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Only a member whose role reaches every unit can give a role all_units.",
        )
        .with_details(json!({ "field": "all_units" })));
    }
    Ok((
        request.name,
        Permissions::new(codes.clone()),
        codes,
        request.all_units,
    ))
}

/// Create a role. Needs `roles:create`; you can only give codes you hold yourself.
/// Codes are validated: `resource:action` in lowercase, or `*:*`.
#[utoipa::path(
    post,
    path = "/auth/organizations/{organization_id}/roles",
    tag = "organization",
    security(("session_cookie" = [])),
    params(("organization_id" = Uuid, Path)),
    request_body = RoleRequest,
    responses(
        (status = 201, body = RoleResponse),
        (status = 403, description = "`forbidden`: needs `roles:create`, or a code you do not hold", body = ErrorResponse),
        (status = 409, description = "`role_exists`", body = ErrorResponse),
        (status = 422, description = "`validation_failed`, e.g. an invalid permission code", body = ErrorResponse),
    )
)]
pub(crate) async fn create_role(
    State(auth): State<Auth>,
    principal: Principal,
    client: ClientInfo,
    ApiJson(request): ApiJson<RoleRequest>,
) -> Result<Response, ApiError> {
    principal.require_permission(permission::ROLES_CREATE)?;
    let (name, wanted, codes, all_units) = checked_role_request(&principal, request)?;
    require_covers(principal.permissions.role_codes(), &wanted)?;
    let role = orgs::create_role(
        auth.db(),
        principal.organization_id(),
        &name,
        &codes,
        all_units,
        auth.now(),
    )
    .await
    .map_err(org_error)?;
    let permissions = orgs::role_permissions(auth.db(), role.id).await?;
    log_role_change(
        &auth,
        &principal,
        &client,
        None,
        Details {
            change: Some("role_created"),
            role_id: Some(role.id),
            role_name: Some(role.name.clone()),
            permissions: Some(codes_of(&permissions)),
            ..Details::default()
        },
    )
    .await;
    Ok((
        StatusCode::CREATED,
        axum::Json(role_response(role, &permissions)),
    )
        .into_response())
}

/// Rename a role and replace its codes. Needs `roles:update` and every code of the role
/// before and after. The owner role cannot be changed.
#[utoipa::path(
    put,
    path = "/auth/organizations/{organization_id}/roles/{role_id}",
    tag = "organization",
    security(("session_cookie" = [])),
    params(("organization_id" = Uuid, Path), ("role_id" = Uuid, Path)),
    request_body = RoleRequest,
    responses(
        (status = 200, body = RoleResponse),
        (status = 403, description = "`forbidden`", body = ErrorResponse),
        (status = 404, description = "`not_found`: no such role in the organization", body = ErrorResponse),
        (status = 409, description = "`role_exists` or `owner_role_locked`", body = ErrorResponse),
        (status = 422, description = "`validation_failed`", body = ErrorResponse),
    )
)]
pub(crate) async fn update_role(
    State(auth): State<Auth>,
    principal: Principal,
    client: ClientInfo,
    Path((_, role_id)): Path<(Uuid, Uuid)>,
    ApiJson(request): ApiJson<RoleRequest>,
) -> Result<Response, ApiError> {
    principal.require_permission(permission::ROLES_UPDATE)?;
    let (name, wanted, codes, all_units) = checked_role_request(&principal, request)?;
    let existing = orgs::role_in(auth.db(), principal.organization_id(), role_id)
        .await
        .map_err(org_error)?;
    let before = orgs::role_permissions(auth.db(), existing.id).await?;
    if !before.allows(permission::ALL) {
        require_covers(principal.permissions.role_codes(), &before)?;
        require_covers(principal.permissions.role_codes(), &wanted)?;
    }
    let role = orgs::update_role(
        auth.db(),
        principal.organization_id(),
        role_id,
        &name,
        &codes,
        all_units,
        auth.now(),
    )
    .await
    .map_err(org_error)?;
    let permissions = orgs::role_permissions(auth.db(), role.id).await?;
    log_role_change(
        &auth,
        &principal,
        &client,
        None,
        Details {
            change: Some("role_updated"),
            role_id: Some(role.id),
            role_name: Some(role.name.clone()),
            permissions: Some(codes_of(&permissions)),
            previous_permissions: Some(codes_of(&before)),
            ..Details::default()
        },
    )
    .await;
    Ok(axum::Json(role_response(role, &permissions)).into_response())
}

// ---------------------------------------------------------------------------------------------
// Members

async fn member_response(
    auth: &Auth,
    membership: membership::Model,
    show_unit: bool,
) -> Result<MemberResponse, ApiError> {
    let user = user::Entity::find_by_id(membership.user_id)
        .one(auth.db())
        .await?
        .ok_or_else(not_found)?;
    Ok(MemberResponse {
        user_id: user.id,
        email: user.email,
        name: user.name,
        role: role_ref(auth, membership.role_id).await?,
        unit_id: show_unit.then_some(membership.unit_id),
    })
}

/// The organization's members. Needs `members:read`.
#[utoipa::path(
    get,
    path = "/auth/organizations/{organization_id}/members",
    tag = "organization",
    security(("session_cookie" = [])),
    params(("organization_id" = Uuid, Path)),
    responses(
        (status = 200, body = Vec<MemberResponse>),
        (status = 403, description = "`forbidden`: needs `members:read`", body = ErrorResponse),
    )
)]
pub(crate) async fn list_members(
    State(auth): State<Auth>,
    principal: Principal,
) -> Result<Response, ApiError> {
    principal.require_permission(permission::MEMBERS_READ)?;
    let show_unit = units_visible(&auth, principal.organization_id()).await?;
    let memberships = membership::Entity::find()
        .filter(membership::Column::OrganizationId.eq(principal.organization_id()))
        .order_by_asc(membership::Column::CreatedAt)
        .order_by_asc(membership::Column::Id)
        .all(auth.db())
        .await?;
    let mut members = Vec::with_capacity(memberships.len());
    for membership in memberships {
        members.push(member_response(&auth, membership, show_unit).await?);
    }
    Ok(axum::Json(members).into_response())
}

/// Add an existing account to the organization. Needs `members:create` in the target unit, and
/// every code of the given role.
#[utoipa::path(
    post,
    path = "/auth/organizations/{organization_id}/members",
    tag = "organization",
    security(("session_cookie" = [])),
    params(("organization_id" = Uuid, Path)),
    request_body = AddMemberRequest,
    responses(
        (status = 201, body = MemberResponse),
        (status = 403, description = "`forbidden`", body = ErrorResponse),
        (status = 404, description = "`not_found`: no such account, unit or role", body = ErrorResponse),
        (status = 409, description = "`member_exists`", body = ErrorResponse),
    )
)]
pub(crate) async fn add_member(
    State(auth): State<Auth>,
    principal: Principal,
    client: ClientInfo,
    ApiJson(request): ApiJson<AddMemberRequest>,
) -> Result<Response, ApiError> {
    let org_id = principal.organization_id();
    let unit_id = match request.unit_id {
        Some(id) => id,
        None => {
            orgs::head_office(auth.db(), org_id)
                .await?
                .ok_or_else(not_found)?
                .id
        }
    };
    if !principal.allows_in(unit_id, permission::MEMBERS_CREATE) {
        return Err(forbidden(permission::MEMBERS_CREATE));
    }
    require_covers(
        &principal.permissions_in(unit_id),
        &permissions_of_role(&auth, request.role_id).await?,
    )?;
    let user = user::Entity::find()
        .filter(user::Column::Email.eq(normalize_email(&request.email)))
        .one(auth.db())
        .await?
        .ok_or_else(not_found)?;
    let membership = orgs::add_member(
        auth.db(),
        user.id,
        org_id,
        Some(unit_id),
        request.role_id,
        auth.now(),
    )
    .await
    .map_err(org_error)?;
    log_role_change(
        &auth,
        &principal,
        &client,
        Some(user.id),
        Details {
            change: Some("member_added"),
            role_id: membership.role_id,
            unit_id: Some(membership.unit_id),
            ..Details::default()
        },
    )
    .await;
    let show_unit = units_visible(&auth, org_id).await?;
    Ok((
        StatusCode::CREATED,
        axum::Json(member_response(&auth, membership, show_unit).await?),
    )
        .into_response())
}

/// Change a member's role and/or unit. Needs `members:update` in the member's current and new
/// unit, and every code of the old and new role. You cannot change your own membership.
#[utoipa::path(
    put,
    path = "/auth/organizations/{organization_id}/members/{user_id}",
    tag = "organization",
    security(("session_cookie" = [])),
    params(("organization_id" = Uuid, Path), ("user_id" = Uuid, Path)),
    request_body = UpdateMemberRequest,
    responses(
        (status = 200, body = MemberResponse),
        (status = 403, description = "`forbidden`", body = ErrorResponse),
        (status = 404, description = "`not_found`: no such member, unit or role", body = ErrorResponse),
        (status = 409, description = "`cannot_change_self`", body = ErrorResponse),
    )
)]
pub(crate) async fn update_member(
    State(auth): State<Auth>,
    principal: Principal,
    client: ClientInfo,
    Path((_, user_id)): Path<(Uuid, Uuid)>,
    ApiJson(request): ApiJson<UpdateMemberRequest>,
) -> Result<Response, ApiError> {
    if user_id == principal.user.id {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "cannot_change_self",
            "Ask another member to change your own role or unit.",
        ));
    }
    let org_id = principal.organization_id();
    let db = auth.db();
    let current = membership::Entity::find()
        .filter(membership::Column::UserId.eq(user_id))
        .filter(membership::Column::OrganizationId.eq(org_id))
        .one(db)
        .await?
        .ok_or_else(not_found)?;
    let new_unit = request.unit_id.unwrap_or(current.unit_id);
    for unit_id in [current.unit_id, new_unit] {
        if !principal.allows_in(unit_id, permission::MEMBERS_UPDATE) {
            return Err(forbidden(permission::MEMBERS_UPDATE));
        }
    }
    let held = principal.permissions_in(new_unit);
    require_covers(&held, &permissions_of_role(&auth, current.role_id).await?)?;
    require_covers(&held, &permissions_of_role(&auth, request.role_id).await?)?;

    let now = auth.now();
    if let Some(role_id) = request.role_id {
        orgs::set_member_role(db, user_id, org_id, Some(role_id), now)
            .await
            .map_err(org_error)?;
    }
    if let Some(unit_id) = request.unit_id {
        orgs::move_member(db, user_id, org_id, unit_id, now)
            .await
            .map_err(org_error)?;
    }
    let membership = membership::Entity::find_by_id(current.id)
        .one(db)
        .await?
        .ok_or_else(not_found)?;
    if membership.role_id != current.role_id || membership.unit_id != current.unit_id {
        log_role_change(
            &auth,
            &principal,
            &client,
            Some(user_id),
            Details {
                change: Some("member_updated"),
                role_id: membership.role_id,
                previous_role_id: current.role_id,
                unit_id: Some(membership.unit_id),
                previous_unit_id: Some(current.unit_id),
                ..Details::default()
            },
        )
        .await;
    }
    let show_unit = units_visible(&auth, org_id).await?;
    Ok(axum::Json(member_response(&auth, membership, show_unit).await?).into_response())
}

/// Remove a member from the organization. Needs `members:delete` in the member's unit and every
/// code of their role. You cannot remove yourself. Their access tokens and API keys for this
/// organization stop working at once (the keys work again if they are added back).
#[utoipa::path(
    delete,
    path = "/auth/organizations/{organization_id}/members/{user_id}",
    tag = "organization",
    security(("session_cookie" = [])),
    params(("organization_id" = Uuid, Path), ("user_id" = Uuid, Path)),
    responses(
        (status = 200, description = "Removed", body = crate::routes::StatusResponse,
            example = json!({"status": "member_removed"})),
        (status = 403, description = "`forbidden`", body = ErrorResponse),
        (status = 404, description = "`not_found`: not a member", body = ErrorResponse),
        (status = 409, description = "`cannot_change_self`", body = ErrorResponse),
    )
)]
pub(crate) async fn remove_member(
    State(auth): State<Auth>,
    principal: Principal,
    client: ClientInfo,
    Path((_, user_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    if user_id == principal.user.id {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "cannot_change_self",
            "Ask another member to remove you from the organization.",
        ));
    }
    let db = auth.db();
    let current = membership::Entity::find()
        .filter(membership::Column::UserId.eq(user_id))
        .filter(membership::Column::OrganizationId.eq(principal.organization_id()))
        .one(db)
        .await?
        .ok_or_else(not_found)?;
    if !principal.allows_in(current.unit_id, permission::MEMBERS_DELETE) {
        return Err(forbidden(permission::MEMBERS_DELETE));
    }
    require_covers(
        &principal.permissions_in(current.unit_id),
        &permissions_of_role(&auth, current.role_id).await?,
    )?;
    let deleted = membership::Entity::delete_by_id(current.id)
        .exec(db)
        .await?;
    if deleted.rows_affected == 1 {
        log_role_change(
            &auth,
            &principal,
            &client,
            Some(user_id),
            Details {
                change: Some("member_removed"),
                previous_role_id: current.role_id,
                previous_unit_id: Some(current.unit_id),
                ..Details::default()
            },
        )
        .await;
    }
    Ok(crate::routes::status("member_removed"))
}

// ---------------------------------------------------------------------------------------------
// Plans (read-only for members; operators change them through `admin_router`)

/// The organization's plans, active or not. Any member may read them.
#[utoipa::path(
    get,
    path = "/auth/organizations/{organization_id}/entitlements",
    tag = "organization",
    security(("session_cookie" = [])),
    params(("organization_id" = Uuid, Path)),
    responses(
        (status = 200, body = Vec<crate::admin::EntitlementResponse>),
        (status = 404, description = "`organization_not_found`: not a member", body = ErrorResponse),
    )
)]
pub(crate) async fn list_entitlements(
    State(auth): State<Auth>,
    principal: Principal,
) -> Result<Response, ApiError> {
    Ok(
        axum::Json(crate::admin::entitlements_of(&auth, principal.organization_id()).await?)
            .into_response(),
    )
}
