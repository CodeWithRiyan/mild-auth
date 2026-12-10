use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthSigningKeys {
    Table,
    Kid,
    Algorithm,
    PublicN,
    PublicE,
    PrivateKey,
    RetiredAt,
}

/// RS256 key pairs for access tokens. The public part (`n`, `e`) is published in
/// `/.well-known/jwks.json`; the private key is stored encrypted with AES-256-GCM under
/// `MILD_ENCRYPTION_KEY`. Retired keys stay for the record but are no longer published.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthSigningKeys::Table)
            .col(
                ColumnDef::new(AuthSigningKeys::Kid)
                    .string_len(64)
                    .not_null()
                    .primary_key(),
            )
            .col(
                ColumnDef::new(AuthSigningKeys::Algorithm)
                    .string_len(16)
                    .not_null()
                    .default("RS256"),
            )
            .col(ColumnDef::new(AuthSigningKeys::PublicN).text().not_null())
            .col(
                ColumnDef::new(AuthSigningKeys::PublicE)
                    .string_len(64)
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthSigningKeys::PrivateKey)
                    .text()
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthSigningKeys::RetiredAt)
                    .timestamp_with_time_zone()
                    .null(),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthSigningKeys::Table).to_owned())
            .await
    }
}
