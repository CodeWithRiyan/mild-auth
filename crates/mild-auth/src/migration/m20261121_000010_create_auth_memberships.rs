use sea_orm_migration::prelude::*;

use super::m20261121_000001_create_auth_users::AuthUsers;
use super::m20261121_000008_create_auth_organizations::AuthOrganizations;
use super::m20261121_000009_create_auth_units::AuthUnits;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthMemberships {
    Table,
    Id,
    UserId,
    OrganizationId,
    UnitId,
}

/// A user's membership of an organization, placed in one of its units
/// (the "Head Office" unit unless the app says otherwise).
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthMemberships::Table)
            .col(
                ColumnDef::new(AuthMemberships::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(ColumnDef::new(AuthMemberships::UserId).uuid().not_null())
            .col(
                ColumnDef::new(AuthMemberships::OrganizationId)
                    .uuid()
                    .not_null(),
            )
            .col(ColumnDef::new(AuthMemberships::UnitId).uuid().not_null())
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_memberships_user_id")
                    .from(AuthMemberships::Table, AuthMemberships::UserId)
                    .to(AuthUsers::Table, AuthUsers::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_memberships_organization_id")
                    .from(AuthMemberships::Table, AuthMemberships::OrganizationId)
                    .to(AuthOrganizations::Table, AuthOrganizations::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            )
            // The unit must belong to the same organization. A unit with members cannot be
            // deleted; move the members first.
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_memberships_unit_id_organization_id")
                    .from_tbl(AuthMemberships::Table)
                    .from_col(AuthMemberships::UnitId)
                    .from_col(AuthMemberships::OrganizationId)
                    .to_tbl(AuthUnits::Table)
                    .to_col(AuthUnits::Id)
                    .to_col(AuthUnits::OrganizationId),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await?;

        // One membership per user and organization.
        manager
            .create_index(
                Index::create()
                    .name("idx_auth_memberships_user_id_organization_id")
                    .table(AuthMemberships::Table)
                    .col(AuthMemberships::UserId)
                    .col(AuthMemberships::OrganizationId)
                    .unique()
                    .to_owned(),
            )
            .await?;
        for (name, column) in [
            (
                "idx_auth_memberships_organization_id",
                AuthMemberships::OrganizationId,
            ),
            ("idx_auth_memberships_unit_id", AuthMemberships::UnitId),
        ] {
            manager
                .create_index(
                    Index::create()
                        .name(name)
                        .table(AuthMemberships::Table)
                        .col(column)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthMemberships::Table).to_owned())
            .await
    }
}
