use sea_orm_migration::prelude::*;

use super::m20261121_000008_create_auth_organizations::AuthOrganizations;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthEntitlements {
    Table,
    OrganizationId,
    PlanCode,
    StartsAt,
    EndsAt,
}

/// Which plan an organization holds, and when. One row per organization and plan; granting
/// again reuses it. `ends_at` null means no end.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthEntitlements::Table)
            .col(
                ColumnDef::new(AuthEntitlements::OrganizationId)
                    .uuid()
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthEntitlements::PlanCode)
                    .string_len(64)
                    .not_null()
                    .check(
                        Expr::col(AuthEntitlements::PlanCode)
                            .eq(Func::lower(Expr::col(AuthEntitlements::PlanCode))),
                    ),
            )
            .col(
                ColumnDef::new(AuthEntitlements::StartsAt)
                    .timestamp_with_time_zone()
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthEntitlements::EndsAt)
                    .timestamp_with_time_zone()
                    .null(),
            )
            .primary_key(
                Index::create()
                    .col(AuthEntitlements::OrganizationId)
                    .col(AuthEntitlements::PlanCode),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_entitlements_organization_id")
                    .from(AuthEntitlements::Table, AuthEntitlements::OrganizationId)
                    .to(AuthOrganizations::Table, AuthOrganizations::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthEntitlements::Table).to_owned())
            .await
    }
}
