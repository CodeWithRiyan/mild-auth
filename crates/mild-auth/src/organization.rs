//! Organizations, their units and memberships.
//!
//! - A fresh database gets one organization (named by [`AuthConfig::organization_name`]) with one
//!   unit, "Head Office", when [`Auth::setup`](crate::Auth::setup) runs. The first user joins it.
//! - Every membership sits in a unit; when none is given it is the organization's head office,
//!   so an app that never needs branches never has to deal with units.
//! - Without the `multi-org` feature ([`SINGLE_ORGANIZATION`]) there is exactly one
//!   organization: creating a second one fails with [`OrgError::SingleOrganization`] (HTTP 409).
//! - With `multi-org`, users can belong to several organizations and pick one per request with
//!   the [`ORGANIZATION_HEADER`] header.
//! - Every organization has an "Owner" role holding `*:*`; its creator (for the first
//!   organization: the first user) gets it. Other roles are made with [`create_role`].
//!
//! Scope columns are always named `organization_id` and `unit_id`, so the app's own tables can
//! use the same names.

use std::fmt;

use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, PaginatorTrait,
    QueryFilter, QueryOrder, Set, SqlErr, TransactionTrait,
};
use uuid::Uuid;

use crate::entity::{membership, organization, role, role_permission, unit, user};
use crate::permission::{ALL, OWNER_ROLE, Permissions, validate_codes};
use crate::{AuthConfig, AutoJoin};

/// Name of the unit every organization starts with.
pub const HEAD_OFFICE: &str = "Head Office";
/// `kind` of the head office unit.
pub const HEAD_OFFICE_KIND: &str = "head_office";
/// True unless the crate is built with the `multi-org` feature.
pub const SINGLE_ORGANIZATION: bool = !cfg!(feature = "multi-org");
/// Request header choosing the organization (its id) when a user belongs to several.
pub const ORGANIZATION_HEADER: &str = "x-organization-id";

#[derive(Debug)]
pub enum OrgError {
    /// Built without `multi-org` and an organization already exists.
    SingleOrganization,
    /// Another organization has this slug.
    SlugTaken,
    /// The organization already has a unit with this name.
    UnitExists,
    /// No such organization, unit, role or member (or it belongs to another organization).
    NotFound,
    /// A permission code is not `resource:action` in lowercase (or `*:*`).
    InvalidPermission(String),
    /// The organization already has a role with this name.
    RoleExists,
    /// Roles holding `*:*` (the owner role) cannot be changed.
    OwnerRoleLocked,
    /// The user is already a member of the organization.
    MemberExists,
    Db(DbErr),
}

impl fmt::Display for OrgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SingleOrganization => {
                f.write_str("only one organization is allowed without the multi-org feature")
            }
            Self::SlugTaken => f.write_str("organization slug is taken"),
            Self::UnitExists => f.write_str("the organization already has a unit with this name"),
            Self::NotFound => f.write_str("organization, unit, role or member not found"),
            Self::InvalidPermission(code) => write!(f, "invalid permission code {code:?}"),
            Self::RoleExists => f.write_str("the organization already has a role with this name"),
            Self::OwnerRoleLocked => f.write_str("roles holding *:* cannot be changed"),
            Self::MemberExists => f.write_str("the user is already a member of the organization"),
            Self::Db(err) => write!(f, "database: {err}"),
        }
    }
}

impl std::error::Error for OrgError {}

impl From<DbErr> for OrgError {
    fn from(err: DbErr) -> Self {
        Self::Db(err)
    }
}

fn is_unique_violation(err: &DbErr) -> bool {
    matches!(err.sql_err(), Some(SqlErr::UniqueConstraintViolation(_)))
}

fn is_foreign_key_violation(err: &DbErr) -> bool {
    matches!(
        err.sql_err(),
        Some(SqlErr::ForeignKeyConstraintViolation(_))
    )
}

/// Whether the database itself guarantees that a membership's role belongs to the membership's
/// organization. PostgreSQL does (foreign key on `(role_id, organization_id)`, migration 15), so
/// its error is mapped to [`OrgError::NotFound`]; SQLite cannot add that key to an existing
/// table, so there the code checks it before writing.
fn database_checks_role_organization(db: &impl ConnectionTrait) -> bool {
    db.get_database_backend() == sea_orm::DbBackend::Postgres
}

/// The oldest organization, if any.
pub async fn first_organization(
    db: &impl ConnectionTrait,
) -> Result<Option<organization::Model>, DbErr> {
    organization::Entity::find()
        .order_by_asc(organization::Column::CreatedAt)
        .order_by_asc(organization::Column::Id)
        .one(db)
        .await
}

/// The organization's head office unit (the oldest unit of kind `head_office`).
pub async fn head_office(
    db: &impl ConnectionTrait,
    organization_id: Uuid,
) -> Result<Option<unit::Model>, DbErr> {
    unit::Entity::find()
        .filter(unit::Column::OrganizationId.eq(organization_id))
        .filter(unit::Column::Kind.eq(HEAD_OFFICE_KIND))
        .order_by_asc(unit::Column::CreatedAt)
        .order_by_asc(unit::Column::Id)
        .one(db)
        .await
}

/// Makes sure the database has its first organization with a "Head Office" unit, and that the
/// first user belongs to it. Does nothing when that is already so; safe to run on every start
/// and from several servers at once.
pub async fn seed(
    db: &impl ConnectionTrait,
    config: &AuthConfig,
    now: DateTime<Utc>,
) -> Result<organization::Model, DbErr> {
    let organization = match first_organization(db).await? {
        Some(organization) => organization,
        None => {
            let inserted = organization::ActiveModel {
                id: Set(Uuid::now_v7()),
                name: Set(config.organization_name.clone()),
                slug: Set(config.organization_slug.clone()),
                created_at: Set(now),
                updated_at: Set(now),
            }
            .insert(db)
            .await;
            match inserted {
                Ok(organization) => organization,
                // Another server seeded at the same moment.
                Err(err) if is_unique_violation(&err) => first_organization(db)
                    .await?
                    .ok_or_else(|| DbErr::Custom("seeded organization disappeared".into()))?,
                Err(err) => return Err(err),
            }
        }
    };
    ensure_head_office(db, organization.id, now).await?;
    let (owner, owner_created) = ensure_owner_role(db, organization.id, now).await?;

    if membership::Entity::find().count(db).await? == 0 {
        // The first user joins the first organization as its owner.
        let first_user = user::Entity::find()
            .order_by_asc(user::Column::CreatedAt)
            .order_by_asc(user::Column::Id)
            .one(db)
            .await?;
        if let Some(first_user) = first_user {
            match add_member(
                db,
                first_user.id,
                organization.id,
                None,
                Some(owner.id),
                now,
            )
            .await
            {
                Ok(_) | Err(OrgError::MemberExists) => {}
                Err(OrgError::Db(err)) => return Err(err),
                Err(other) => return Err(DbErr::Custom(other.to_string())),
            }
        }
    } else if owner_created {
        // A database from before roles existed: its first member becomes the owner.
        let first_member = membership::Entity::find()
            .filter(membership::Column::OrganizationId.eq(organization.id))
            .filter(membership::Column::RoleId.is_null())
            .order_by_asc(membership::Column::CreatedAt)
            .order_by_asc(membership::Column::Id)
            .one(db)
            .await?;
        if let Some(first_member) = first_member {
            let mut active: membership::ActiveModel = first_member.into();
            active.role_id = Set(Some(owner.id));
            active.updated_at = Set(now);
            active.update(db).await?;
        }
    }
    Ok(organization)
}

async fn ensure_head_office(
    db: &impl ConnectionTrait,
    organization_id: Uuid,
    now: DateTime<Utc>,
) -> Result<unit::Model, DbErr> {
    if let Some(unit) = head_office(db, organization_id).await? {
        return Ok(unit);
    }
    let inserted = unit::ActiveModel {
        id: Set(Uuid::now_v7()),
        organization_id: Set(organization_id),
        name: Set(HEAD_OFFICE.to_owned()),
        kind: Set(HEAD_OFFICE_KIND.to_owned()),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await;
    match inserted {
        Ok(unit) => Ok(unit),
        Err(err) if is_unique_violation(&err) => {
            head_office(db, organization_id).await?.ok_or_else(|| {
                DbErr::Custom("a unit named Head Office exists but is not the head office".into())
            })
        }
        Err(err) => Err(err),
    }
}

/// Called when a user is created. The very first user joins the first organization as its
/// owner; with [`AutoJoin::EveryUser`] every later user joins it too, without a role.
pub(crate) async fn on_user_created(
    db: &impl ConnectionTrait,
    config: &AuthConfig,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(), DbErr> {
    let first = user::Entity::find().count(db).await? == 1;
    if !first && config.auto_join != AutoJoin::EveryUser {
        return Ok(());
    }
    let Some(organization) = first_organization(db).await? else {
        return Ok(()); // not seeded yet: `seed` adds the first user later
    };
    let role = if first {
        Some(ensure_owner_role(db, organization.id, now).await?.0.id)
    } else {
        None
    };
    match add_member(db, user_id, organization.id, None, role, now).await {
        Ok(_) | Err(OrgError::MemberExists) => Ok(()),
        Err(OrgError::Db(err)) => Err(err),
        Err(_) => Ok(()), // no head office unit: `seed` repairs it and adds the first user
    }
}

/// The organization's owner role (holding `*:*`), created if missing; `true` when created.
pub async fn ensure_owner_role(
    db: &impl ConnectionTrait,
    organization_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(role::Model, bool), DbErr> {
    let existing = role::Entity::find()
        .filter(role::Column::OrganizationId.eq(organization_id))
        .filter(role::Column::Name.eq(OWNER_ROLE))
        .one(db)
        .await?;
    if let Some(role) = existing {
        return Ok((role, false));
    }
    let inserted = role::ActiveModel {
        id: Set(Uuid::now_v7()),
        organization_id: Set(organization_id),
        name: Set(OWNER_ROLE.to_owned()),
        all_units: Set(false),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await;
    match inserted {
        Ok(role) => {
            role_permission::ActiveModel {
                role_id: Set(role.id),
                code: Set(ALL.to_owned()),
                created_at: Set(now),
                updated_at: Set(now),
            }
            .insert(db)
            .await?;
            Ok((role, true))
        }
        Err(err) if is_unique_violation(&err) => {
            let role = role::Entity::find()
                .filter(role::Column::OrganizationId.eq(organization_id))
                .filter(role::Column::Name.eq(OWNER_ROLE))
                .one(db)
                .await?
                .ok_or_else(|| DbErr::Custom("owner role disappeared".into()))?;
            Ok((role, false))
        }
        Err(err) => Err(err),
    }
}

/// The permission codes of a role.
pub async fn role_permissions(
    db: &impl ConnectionTrait,
    role_id: Uuid,
) -> Result<Permissions, DbErr> {
    Ok(Permissions::new(
        role_permission::Entity::find()
            .filter(role_permission::Column::RoleId.eq(role_id))
            .all(db)
            .await?
            .into_iter()
            .map(|p| p.code),
    ))
}

/// The organization's roles with their permissions, by name.
pub async fn roles_of(
    db: &impl ConnectionTrait,
    organization_id: Uuid,
) -> Result<Vec<(role::Model, Permissions)>, DbErr> {
    let roles = role::Entity::find()
        .filter(role::Column::OrganizationId.eq(organization_id))
        .order_by_asc(role::Column::Name)
        .all(db)
        .await?;
    let mut result = Vec::with_capacity(roles.len());
    for role in roles {
        let permissions = role_permissions(db, role.id).await?;
        result.push((role, permissions));
    }
    Ok(result)
}

/// Checks and de-duplicates codes (no other change: `Bookings:create` is refused, not lowercased).
fn checked_codes(codes: &[String]) -> Result<Vec<String>, OrgError> {
    validate_codes(codes.iter().map(String::as_str))
        .map_err(|bad| OrgError::InvalidPermission(bad.0))?;
    let mut codes: Vec<String> = codes.to_vec();
    codes.sort();
    codes.dedup();
    Ok(codes)
}

/// Creates a role. Every code is validated first. With `all_units`, the role applies in
/// every unit when held by a member of the head office.
pub async fn create_role<C>(
    db: &C,
    organization_id: Uuid,
    name: &str,
    codes: &[String],
    all_units: bool,
    now: DateTime<Utc>,
) -> Result<role::Model, OrgError>
where
    C: ConnectionTrait + TransactionTrait,
{
    let codes = checked_codes(codes)?;
    if organization::Entity::find_by_id(organization_id)
        .one(db)
        .await?
        .is_none()
    {
        return Err(OrgError::NotFound);
    }
    let txn = db.begin().await?;
    let role = role::ActiveModel {
        id: Set(Uuid::now_v7()),
        organization_id: Set(organization_id),
        name: Set(name.to_owned()),
        all_units: Set(all_units),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await
    .map_err(|err| {
        if is_unique_violation(&err) {
            OrgError::RoleExists
        } else {
            OrgError::Db(err)
        }
    })?;
    for code in codes {
        role_permission::ActiveModel {
            role_id: Set(role.id),
            code: Set(code),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&txn)
        .await?;
    }
    txn.commit().await?;
    Ok(role)
}

/// Renames a role, sets `all_units` and replaces its codes. Every code is validated first; roles holding `*:*`
/// cannot be changed.
pub async fn update_role<C>(
    db: &C,
    organization_id: Uuid,
    role_id: Uuid,
    name: &str,
    codes: &[String],
    all_units: bool,
    now: DateTime<Utc>,
) -> Result<role::Model, OrgError>
where
    C: ConnectionTrait + TransactionTrait,
{
    let codes = checked_codes(codes)?;
    let role = role_in(db, organization_id, role_id).await?;
    if role_permissions(db, role.id).await?.allows(ALL) {
        return Err(OrgError::OwnerRoleLocked);
    }
    let txn = db.begin().await?;
    let mut active: role::ActiveModel = role.into();
    active.name = Set(name.to_owned());
    active.all_units = Set(all_units);
    active.updated_at = Set(now);
    let role = active.update(&txn).await.map_err(|err| {
        if is_unique_violation(&err) {
            OrgError::RoleExists
        } else {
            OrgError::Db(err)
        }
    })?;
    role_permission::Entity::delete_many()
        .filter(role_permission::Column::RoleId.eq(role.id))
        .exec(&txn)
        .await?;
    for code in codes {
        role_permission::ActiveModel {
            role_id: Set(role.id),
            code: Set(code),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&txn)
        .await?;
    }
    txn.commit().await?;
    Ok(role)
}

/// `role_id` if it is a role of `organization_id`.
pub async fn role_in(
    db: &impl ConnectionTrait,
    organization_id: Uuid,
    role_id: Uuid,
) -> Result<role::Model, OrgError> {
    role::Entity::find_by_id(role_id)
        .one(db)
        .await?
        .filter(|r| r.organization_id == organization_id)
        .ok_or(OrgError::NotFound)
}

/// Sets (or with `None` removes) a member's role; the role must belong to the organization.
pub async fn set_member_role(
    db: &impl ConnectionTrait,
    user_id: Uuid,
    organization_id: Uuid,
    role_id: Option<Uuid>,
    now: DateTime<Utc>,
) -> Result<membership::Model, OrgError> {
    if let Some(role_id) = role_id
        && !database_checks_role_organization(db)
    {
        role_in(db, organization_id, role_id).await?;
    }
    let membership = membership::Entity::find()
        .filter(membership::Column::UserId.eq(user_id))
        .filter(membership::Column::OrganizationId.eq(organization_id))
        .one(db)
        .await?
        .ok_or(OrgError::NotFound)?;
    let mut active: membership::ActiveModel = membership.into();
    active.role_id = Set(role_id);
    active.updated_at = Set(now);
    active.update(db).await.map_err(|err| {
        if is_foreign_key_violation(&err) {
            OrgError::NotFound
        } else {
            OrgError::Db(err)
        }
    })
}

/// Creates an organization with its "Head Office" unit; `owner` (if given) becomes a member.
///
/// Without the `multi-org` feature this fails with [`OrgError::SingleOrganization`] once an
/// organization exists.
pub async fn create_organization<C>(
    db: &C,
    name: &str,
    slug: &str,
    owner: Option<Uuid>,
    now: DateTime<Utc>,
) -> Result<organization::Model, OrgError>
where
    C: ConnectionTrait + TransactionTrait,
{
    if SINGLE_ORGANIZATION && organization::Entity::find().count(db).await? > 0 {
        return Err(OrgError::SingleOrganization);
    }
    let txn = db.begin().await?;
    let organization = organization::ActiveModel {
        id: Set(Uuid::now_v7()),
        name: Set(name.to_owned()),
        slug: Set(slug.to_owned()),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await
    .map_err(|err| {
        if is_unique_violation(&err) {
            OrgError::SlugTaken
        } else {
            OrgError::Db(err)
        }
    })?;
    ensure_head_office(&txn, organization.id, now).await?;
    let (owner_role, _) = ensure_owner_role(&txn, organization.id, now).await?;
    if let Some(owner) = owner {
        add_member(&txn, owner, organization.id, None, Some(owner_role.id), now).await?;
    }
    txn.commit().await?;
    Ok(organization)
}

/// Adds a unit such as a branch. `kind` is free text: new kinds need no migration.
pub async fn create_unit(
    db: &impl ConnectionTrait,
    organization_id: Uuid,
    name: &str,
    kind: &str,
    now: DateTime<Utc>,
) -> Result<unit::Model, OrgError> {
    if organization::Entity::find_by_id(organization_id)
        .one(db)
        .await?
        .is_none()
    {
        return Err(OrgError::NotFound);
    }
    unit::ActiveModel {
        id: Set(Uuid::now_v7()),
        organization_id: Set(organization_id),
        name: Set(name.to_owned()),
        kind: Set(kind.to_owned()),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await
    .map_err(|err| {
        if is_unique_violation(&err) {
            OrgError::UnitExists
        } else {
            OrgError::Db(err)
        }
    })
}

/// Adds `user_id` to the organization in `unit_id` (its head office when `None`) with
/// `role_id` (none: no permissions). The unit and role must belong to the organization.
pub async fn add_member(
    db: &impl ConnectionTrait,
    user_id: Uuid,
    organization_id: Uuid,
    unit_id: Option<Uuid>,
    role_id: Option<Uuid>,
    now: DateTime<Utc>,
) -> Result<membership::Model, OrgError> {
    if let Some(role_id) = role_id
        && !database_checks_role_organization(db)
    {
        role_in(db, organization_id, role_id).await?;
    }
    let unit = match unit_id {
        Some(unit_id) => unit::Entity::find_by_id(unit_id)
            .one(db)
            .await?
            .filter(|unit| unit.organization_id == organization_id),
        None => head_office(db, organization_id).await?,
    }
    .ok_or(OrgError::NotFound)?;
    membership::ActiveModel {
        id: Set(Uuid::now_v7()),
        user_id: Set(user_id),
        organization_id: Set(organization_id),
        unit_id: Set(unit.id),
        role_id: Set(role_id),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await
    .map_err(|err| {
        if is_unique_violation(&err) {
            OrgError::MemberExists
        } else if is_foreign_key_violation(&err) {
            OrgError::NotFound // PostgreSQL: the role is not in this organization
        } else {
            OrgError::Db(err)
        }
    })
}

/// Moves an existing membership to another unit of the same organization.
pub async fn move_member(
    db: &impl ConnectionTrait,
    user_id: Uuid,
    organization_id: Uuid,
    unit_id: Uuid,
    now: DateTime<Utc>,
) -> Result<membership::Model, OrgError> {
    let unit = unit::Entity::find_by_id(unit_id)
        .one(db)
        .await?
        .filter(|unit| unit.organization_id == organization_id)
        .ok_or(OrgError::NotFound)?;
    let membership = membership::Entity::find()
        .filter(membership::Column::UserId.eq(user_id))
        .filter(membership::Column::OrganizationId.eq(organization_id))
        .one(db)
        .await?
        .ok_or(OrgError::NotFound)?;
    let mut active: membership::ActiveModel = membership.into();
    active.unit_id = Set(unit.id);
    active.updated_at = Set(now);
    Ok(active.update(db).await?)
}

/// The user's memberships with their organizations, oldest first.
pub async fn memberships_of(
    db: &impl ConnectionTrait,
    user_id: Uuid,
) -> Result<Vec<(membership::Model, organization::Model)>, DbErr> {
    let memberships = membership::Entity::find()
        .filter(membership::Column::UserId.eq(user_id))
        .order_by_asc(membership::Column::CreatedAt)
        .order_by_asc(membership::Column::Id)
        .all(db)
        .await?;
    let mut result = Vec::with_capacity(memberships.len());
    for membership in memberships {
        if let Some(organization) = organization::Entity::find_by_id(membership.organization_id)
            .one(db)
            .await?
        {
            result.push((membership, organization));
        }
    }
    Ok(result)
}
