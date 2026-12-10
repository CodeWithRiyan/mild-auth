use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthCredentials {
    Table,
    LastUsedStep,
}

/// `last_used_step`: for TOTP, the 30-second time step of the last accepted code. A code is
/// only accepted for a later step, so the same code cannot be used twice.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(AuthCredentials::Table)
                    .add_column(
                        ColumnDef::new(AuthCredentials::LastUsedStep)
                            .big_integer()
                            .null(),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(AuthCredentials::Table)
                    .drop_column(AuthCredentials::LastUsedStep)
                    .to_owned(),
            )
            .await
    }
}
