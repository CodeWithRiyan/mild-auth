//! Plans: which permission codes a plan unlocks, and which organizations hold which plan.
//!
//! The app chooses the plan codes (lowercase slugs such as `pro` or `basic`), which codes each
//! plan unlocks ([`set_plan_permissions`]) and when an organization's plan starts and ends
//! ([`grant`], [`revoke`]). mild-auth only maps plan codes to permission codes.
//!
//! The permission guard allows a code only when the role has it and, if the code belongs to
//! any plan, the organization holds an active entitlement for one of those plans. Codes that
//! belong to no plan are unaffected. Entitlements are read on every request, so a revoke
//! applies from the next request on.

use std::collections::BTreeSet;
use std::fmt;

use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, Set, SqlErr,
    TransactionTrait,
};
use serde::Serialize;
use uuid::Uuid;

use crate::entity::{entitlement, organization, plan_permission};
use crate::permission::{self, ALL, Permissions};

/// Longest plan code.
pub const MAX_PLAN_CODE_LEN: usize = 64;

/// A plan code: a lowercase slug such as `pro`, `basic` or `enterprise-2` (letters, digits and
/// `-`, starting with a letter, not ending with `-`, at most 64 characters).
pub fn is_valid_plan_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= MAX_PLAN_CODE_LEN
        && code.starts_with(|c: char| c.is_ascii_lowercase())
        && !code.ends_with('-')
        && code
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

#[derive(Debug)]
pub enum PlanError {
    /// Not a lowercase slug.
    InvalidPlanCode(String),
    /// Not `resource:action` or `resource:*` in lowercase (`*:*` cannot belong to a plan).
    InvalidPermission(String),
    /// `until` is not after now.
    EndsInPast,
    OrganizationNotFound,
    Db(DbErr),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPlanCode(code) => write!(
                f,
                "invalid plan code {code:?}: expected a lowercase slug such as pro"
            ),
            Self::InvalidPermission(code) => {
                write!(
                    f,
                    "invalid plan permission {code:?}: expected resource:action or resource:* in lowercase"
                )
            }
            Self::EndsInPast => f.write_str("the entitlement would end before it starts"),
            Self::OrganizationNotFound => f.write_str("organization not found"),
            Self::Db(err) => write!(f, "database: {err}"),
        }
    }
}

impl std::error::Error for PlanError {}

impl From<DbErr> for PlanError {
    fn from(err: DbErr) -> Self {
        Self::Db(err)
    }
}

fn check_plan_code(plan_code: &str) -> Result<(), PlanError> {
    if is_valid_plan_code(plan_code) {
        Ok(())
    } else {
        Err(PlanError::InvalidPlanCode(plan_code.to_owned()))
    }
}

/// Sets the permission codes `plan_code` unlocks, replacing the previous list. Codes may be
/// `resource:action` or `resource:*`; an empty list removes the plan's codes.
pub async fn set_plan_permissions<C, S>(
    db: &C,
    plan_code: &str,
    codes: &[S],
    now: DateTime<Utc>,
) -> Result<(), PlanError>
where
    C: ConnectionTrait + TransactionTrait,
    S: AsRef<str>,
{
    check_plan_code(plan_code)?;
    let mut checked = BTreeSet::new();
    for code in codes {
        let code = code.as_ref();
        if code == ALL || !permission::is_valid_code(code) {
            return Err(PlanError::InvalidPermission(code.to_owned()));
        }
        checked.insert(code.to_owned());
    }
    let txn = db.begin().await?;
    plan_permission::Entity::delete_many()
        .filter(plan_permission::Column::PlanCode.eq(plan_code))
        .exec(&txn)
        .await?;
    for code in checked {
        plan_permission::ActiveModel {
            plan_code: Set(plan_code.to_owned()),
            code: Set(code),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&txn)
        .await?;
    }
    txn.commit().await?;
    Ok(())
}

/// The permission codes `plan_code` unlocks.
pub async fn plan_permissions(
    db: &impl ConnectionTrait,
    plan_code: &str,
) -> Result<Permissions, DbErr> {
    Ok(Permissions::new(
        plan_permission::Entity::find()
            .filter(plan_permission::Column::PlanCode.eq(plan_code))
            .all(db)
            .await?
            .into_iter()
            .map(|p| p.code),
    ))
}

/// Gives `organization_id` the plan from `now` until `until` (`None`: no end). If the plan is
/// already active its end is moved to `until`; otherwise it starts again at `now`.
pub async fn grant(
    db: &impl ConnectionTrait,
    organization_id: Uuid,
    plan_code: &str,
    until: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<entitlement::Model, PlanError> {
    check_plan_code(plan_code)?;
    if until.is_some_and(|until| until <= now) {
        return Err(PlanError::EndsInPast);
    }
    if organization::Entity::find_by_id(organization_id)
        .one(db)
        .await?
        .is_none()
    {
        return Err(PlanError::OrganizationNotFound);
    }
    // Two rounds: a concurrent grant may insert the row between our read and insert.
    for _ in 0..2 {
        let existing = entitlement::Entity::find_by_id((organization_id, plan_code.to_owned()))
            .one(db)
            .await?;
        match existing {
            Some(current) => {
                let active = current.is_active(now);
                let mut row: entitlement::ActiveModel = current.into();
                if !active {
                    row.starts_at = Set(now);
                }
                row.ends_at = Set(until);
                row.updated_at = Set(now);
                return Ok(row.update(db).await?);
            }
            None => {
                let inserted = entitlement::ActiveModel {
                    organization_id: Set(organization_id),
                    plan_code: Set(plan_code.to_owned()),
                    starts_at: Set(now),
                    ends_at: Set(until),
                    created_at: Set(now),
                    updated_at: Set(now),
                }
                .insert(db)
                .await;
                match inserted {
                    Ok(row) => return Ok(row),
                    Err(err)
                        if matches!(err.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) =>
                    {
                        continue;
                    }
                    Err(err) => return Err(err.into()),
                }
            }
        }
    }
    Err(PlanError::Db(DbErr::Custom(
        "entitlement changed concurrently".into(),
    )))
}

/// Ends the organization's plan now. Returns whether it was active. Its codes stop working on
/// the next request.
pub async fn revoke(
    db: &impl ConnectionTrait,
    organization_id: Uuid,
    plan_code: &str,
    now: DateTime<Utc>,
) -> Result<bool, PlanError> {
    check_plan_code(plan_code)?;
    let Some(current) = entitlement::Entity::find_by_id((organization_id, plan_code.to_owned()))
        .one(db)
        .await?
    else {
        return Ok(false);
    };
    if !current.is_active(now) {
        return Ok(false);
    }
    let mut row: entitlement::ActiveModel = current.into();
    row.ends_at = Set(Some(now));
    row.updated_at = Set(now);
    row.update(db).await?;
    Ok(true)
}

/// The plans the organization holds at `now`.
pub async fn active_plans(
    db: &impl ConnectionTrait,
    organization_id: Uuid,
    now: DateTime<Utc>,
) -> Result<BTreeSet<String>, DbErr> {
    Ok(entitlement::Entity::find()
        .filter(entitlement::Column::OrganizationId.eq(organization_id))
        .all(db)
        .await?
        .into_iter()
        .filter(|e| e.is_active(now))
        .map(|e| e.plan_code)
        .collect())
}

/// The plan rules and an organization's active plans, as seen by one request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PlanGate {
    /// (plan code, permission code or `resource:*`) for every plan.
    rules: Vec<(String, String)>,
    /// Plans the organization holds now.
    active: BTreeSet<String>,
}

impl PlanGate {
    /// Loads every plan rule and the organization's active plans.
    pub async fn load(
        db: &impl ConnectionTrait,
        organization_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Self, DbErr> {
        let rules = plan_permission::Entity::find()
            .all(db)
            .await?
            .into_iter()
            .map(|p| (p.plan_code, p.code))
            .collect();
        Ok(Self {
            rules,
            active: active_plans(db, organization_id, now).await?,
        })
    }

    /// The plans `code` belongs to (empty: the code is not part of any plan).
    pub fn plans_for(&self, code: &str) -> BTreeSet<&str> {
        self.rules
            .iter()
            .filter(|(_, pattern)| permission::matches(pattern, code))
            .map(|(plan, _)| plan.as_str())
            .collect()
    }

    /// True when `code` belongs to no plan, or the organization holds one of its plans.
    pub fn allows(&self, code: &str) -> bool {
        let plans = self.plans_for(code);
        plans.is_empty() || plans.iter().any(|plan| self.active.contains(*plan))
    }

    /// The organization's active plans.
    pub fn active(&self) -> impl Iterator<Item = &str> {
        self.active.iter().map(String::as_str)
    }

    /// Codes (or `resource:*`) of plans the organization does not hold.
    pub fn locked_patterns(&self) -> BTreeSet<&str> {
        self.rules
            .iter()
            .filter(|(plan, _)| !self.active.contains(plan))
            .map(|(_, code)| code.as_str())
            .collect()
    }

    /// Codes (or `resource:*`) of plans the organization holds.
    pub fn unlocked_patterns(&self) -> BTreeSet<&str> {
        self.rules
            .iter()
            .filter(|(plan, _)| self.active.contains(plan))
            .map(|(_, code)| code.as_str())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_codes_are_lowercase_slugs() {
        for ok in ["pro", "basic", "enterprise-2", "b"] {
            assert!(is_valid_plan_code(ok), "{ok}");
        }
        for bad in [
            "",
            "Pro",
            "pro plan",
            "-pro",
            "pro-",
            "2pro",
            "pro_plan",
            "pró",
            &"p".repeat(65),
        ] {
            assert!(!is_valid_plan_code(bad), "{bad:?}");
        }
    }

    fn gate(rules: &[(&str, &str)], active: &[&str]) -> PlanGate {
        PlanGate {
            rules: rules
                .iter()
                .map(|(p, c)| (p.to_string(), c.to_string()))
                .collect(),
            active: active.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn codes_in_no_plan_are_unaffected() {
        let g = gate(&[("pro", "reports:export")], &[]);
        assert!(g.allows("bookings:create"));
        assert!(!g.allows("reports:export"));
    }

    #[test]
    fn any_active_plan_containing_the_code_unlocks_it() {
        let g = gate(
            &[
                ("basic", "reports:read"),
                ("pro", "reports:read"),
                ("pro", "analytics:*"),
            ],
            &["basic"],
        );
        assert!(g.allows("reports:read"));
        assert!(!g.allows("analytics:view"), "analytics:* belongs to pro");
        assert_eq!(g.plans_for("analytics:view"), BTreeSet::from(["pro"]));
        assert_eq!(
            g.plans_for("reports:read"),
            BTreeSet::from(["basic", "pro"])
        );
    }
}
