use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
pub enum AuthClients {
    Table,
    ClientId,
    Name,
    SecretHash,
    RedirectUris,
    AllowedScopes,
}

/// OpenID Connect / OAuth clients. `secret_hash` is the SHA-256 of the client secret (secrets
/// are 256 random bits); it is null for public clients (apps that cannot keep a secret), which
/// rely on PKCE. `redirect_uris` and `allowed_scopes` are JSON arrays of strings.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthClients::Table)
            .col(
                ColumnDef::new(AuthClients::ClientId)
                    .string_len(64)
                    .not_null()
                    .primary_key(),
            )
            .col(ColumnDef::new(AuthClients::Name).string_len(100).not_null())
            .col(
                ColumnDef::new(AuthClients::SecretHash)
                    .string_len(128)
                    .null(),
            )
            .col(ColumnDef::new(AuthClients::RedirectUris).json().not_null())
            .col(ColumnDef::new(AuthClients::AllowedScopes).json().not_null());
        super::timestamps(&mut table);
        manager.create_table(table).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthClients::Table).to_owned())
            .await
    }
}
