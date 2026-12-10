use sea_orm_migration::prelude::*;

use super::m20261121_000008_create_auth_organizations::AuthOrganizations;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
pub enum AuthRoles {
    Table,
    Id,
    OrganizationId,
    Name,
}

/// Roles belong to an organization; their permissions are in `auth_role_permissions`.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(AuthRoles::Table)
                    .col(
                        ColumnDef::new(AuthRoles::Id)
                            .uuid()
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(AuthRoles::OrganizationId).uuid().not_null())
                    .col(ColumnDef::new(AuthRoles::Name).string_len(100).not_null())
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_auth_roles_organization_id")
                            .from(AuthRoles::Table, AuthRoles::OrganizationId)
                            .to(AuthOrganizations::Table, AuthOrganizations::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        // Role names are unique inside an organization.
        manager
            .create_index(
                Index::create()
                    .name("idx_auth_roles_organization_id_name")
                    .table(AuthRoles::Table)
                    .col(AuthRoles::OrganizationId)
                    .col(AuthRoles::Name)
                    .unique()
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthRoles::Table).to_owned())
            .await
    }
}
