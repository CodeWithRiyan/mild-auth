use sea_orm_migration::prelude::*;

use super::m20261121_000011_create_auth_roles::AuthRoles;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthRolePermissions {
    Table,
    RoleId,
    Code,
}

/// One row per permission code of a role, e.g. `bookings:create` or `*:*`.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(AuthRolePermissions::Table)
                    .col(
                        ColumnDef::new(AuthRolePermissions::RoleId)
                            .uuid()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(AuthRolePermissions::Code)
                            .string_len(100)
                            .not_null()
                            .check(
                                Expr::col(AuthRolePermissions::Code)
                                    .eq(Func::lower(Expr::col(AuthRolePermissions::Code))),
                            ),
                    )
                    .primary_key(
                        Index::create()
                            .col(AuthRolePermissions::RoleId)
                            .col(AuthRolePermissions::Code),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_auth_role_permissions_role_id")
                            .from(AuthRolePermissions::Table, AuthRolePermissions::RoleId)
                            .to(AuthRoles::Table, AuthRoles::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthRolePermissions::Table).to_owned())
            .await
    }
}
