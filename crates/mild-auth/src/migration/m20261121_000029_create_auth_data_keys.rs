use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthDataKeys {
    Table,
    Id,
    WrappedKey,
    RetiredAt,
}

/// The keyring's data keys: random AES-256-GCM keys that encrypt secrets, each stored encrypted
/// ("wrapped") by the key-encryption key from `MILD_ENCRYPTION_KEY`. The newest key that is not
/// retired encrypts; every key decrypts. A key is retired when no secret uses it any more.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthDataKeys::Table)
            .col(
                ColumnDef::new(AuthDataKeys::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(ColumnDef::new(AuthDataKeys::WrappedKey).text().not_null())
            .col(
                ColumnDef::new(AuthDataKeys::RetiredAt)
                    .timestamp_with_time_zone()
                    .null(),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthDataKeys::Table).to_owned())
            .await
    }
}
