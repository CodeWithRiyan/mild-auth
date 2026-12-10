use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthPlanPermissions {
    Table,
    PlanCode,
    Code,
}

/// Which permission codes a plan unlocks, e.g. (`pro`, `reports:export`). The app chooses the
/// plan codes; a code listed here needs an active entitlement for one of its plans.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(AuthPlanPermissions::Table)
                    .col(
                        ColumnDef::new(AuthPlanPermissions::PlanCode)
                            .string_len(64)
                            .not_null()
                            .check(
                                Expr::col(AuthPlanPermissions::PlanCode)
                                    .eq(Func::lower(Expr::col(AuthPlanPermissions::PlanCode))),
                            ),
                    )
                    .col(
                        ColumnDef::new(AuthPlanPermissions::Code)
                            .string_len(100)
                            .not_null()
                            .check(
                                Expr::col(AuthPlanPermissions::Code)
                                    .eq(Func::lower(Expr::col(AuthPlanPermissions::Code))),
                            ),
                    )
                    .primary_key(
                        Index::create()
                            .col(AuthPlanPermissions::PlanCode)
                            .col(AuthPlanPermissions::Code),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthPlanPermissions::Table).to_owned())
            .await
    }
}
