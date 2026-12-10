use sea_orm_migration::prelude::*;

use super::m20261121_000008_create_auth_organizations::AuthOrganizations;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
pub enum AuthUnits {
    Table,
    Id,
    OrganizationId,
    Name,
    Kind,
}

/// Units inside an organization (head office, branches, ...). `kind` is free text, so a new
/// kind of unit is just a row: no migration.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthUnits::Table)
            .col(
                ColumnDef::new(AuthUnits::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(ColumnDef::new(AuthUnits::OrganizationId).uuid().not_null())
            .col(ColumnDef::new(AuthUnits::Name).string_len(100).not_null())
            .col(ColumnDef::new(AuthUnits::Kind).string_len(50).not_null())
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_units_organization_id")
                    .from(AuthUnits::Table, AuthUnits::OrganizationId)
                    .to(AuthOrganizations::Table, AuthOrganizations::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await?;

        // Unit names are unique inside an organization.
        manager
            .create_index(
                Index::create()
                    .name("idx_auth_units_organization_id_name")
                    .table(AuthUnits::Table)
                    .col(AuthUnits::OrganizationId)
                    .col(AuthUnits::Name)
                    .unique()
                    .to_owned(),
            )
            .await?;
        // Target of the (unit_id, organization_id) foreign key in auth_memberships, which
        // guarantees a membership's unit belongs to the membership's organization.
        manager
            .create_index(
                Index::create()
                    .name("idx_auth_units_id_organization_id")
                    .table(AuthUnits::Table)
                    .col(AuthUnits::Id)
                    .col(AuthUnits::OrganizationId)
                    .unique()
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthUnits::Table).to_owned())
            .await
    }
}
