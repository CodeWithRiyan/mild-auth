//! `auth_security_events`: the security log.
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "auth_security_events")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// See [`crate::security::kind`].
    pub kind: String,
    pub user_id: Option<Uuid>,
    pub organization_id: Option<Uuid>,
    /// The address a sign-in was attempted with.
    pub email: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// JSON from a fixed set of fields (method, reason, ...); never passwords, codes or tokens.
    pub details: Json,
    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
