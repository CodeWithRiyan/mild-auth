//! `auth_plan_permissions`: which permission codes a plan unlocks.
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "auth_plan_permissions")]
pub struct Model {
    /// Lowercase slug chosen by the app, e.g. `pro`.
    #[sea_orm(primary_key, auto_increment = false)]
    pub plan_code: String,
    /// `resource:action` or `resource:*`.
    #[sea_orm(primary_key, auto_increment = false)]
    pub code: String,
    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
