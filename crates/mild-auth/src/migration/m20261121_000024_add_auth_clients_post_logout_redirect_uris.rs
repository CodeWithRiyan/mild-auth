use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthClients {
    Table,
    PostLogoutRedirectUris,
}

/// Where a client may send the browser after RP-initiated logout (JSON array of strings).
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(AuthClients::Table)
                    .add_column(
                        ColumnDef::new(AuthClients::PostLogoutRedirectUris)
                            .json()
                            .not_null()
                            .default("[]"),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(AuthClients::Table)
                    .drop_column(AuthClients::PostLogoutRedirectUris)
                    .to_owned(),
            )
            .await
    }
}
