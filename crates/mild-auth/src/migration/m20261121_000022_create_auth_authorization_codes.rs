use sea_orm_migration::prelude::*;

use super::m20261121_000001_create_auth_users::AuthUsers;
use super::m20261121_000021_create_auth_clients::AuthClients;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthAuthorizationCodes {
    Table,
    Id,
    CodeHash,
    ClientId,
    UserId,
    RedirectUri,
    Scope,
    Nonce,
    CodeChallenge,
    AuthTime,
    ExpiresAt,
    UsedAt,
}

/// One-time authorization codes of `GET /oauth/authorize`, stored as hashes, with what the
/// token request must match: the client, the exact redirect URI and the PKCE challenge (S256).
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthAuthorizationCodes::Table)
            .col(
                ColumnDef::new(AuthAuthorizationCodes::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(
                ColumnDef::new(AuthAuthorizationCodes::CodeHash)
                    .string_len(128)
                    .not_null()
                    .unique_key(),
            )
            .col(
                ColumnDef::new(AuthAuthorizationCodes::ClientId)
                    .string_len(64)
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthAuthorizationCodes::UserId)
                    .uuid()
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthAuthorizationCodes::RedirectUri)
                    .text()
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthAuthorizationCodes::Scope)
                    .string_len(500)
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthAuthorizationCodes::Nonce)
                    .string_len(500)
                    .null(),
            )
            .col(
                ColumnDef::new(AuthAuthorizationCodes::CodeChallenge)
                    .string_len(128)
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthAuthorizationCodes::AuthTime)
                    .timestamp_with_time_zone()
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthAuthorizationCodes::ExpiresAt)
                    .timestamp_with_time_zone()
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthAuthorizationCodes::UsedAt)
                    .timestamp_with_time_zone()
                    .null(),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_authorization_codes_client_id")
                    .from(
                        AuthAuthorizationCodes::Table,
                        AuthAuthorizationCodes::ClientId,
                    )
                    .to(AuthClients::Table, AuthClients::ClientId)
                    .on_delete(ForeignKeyAction::Cascade),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_authorization_codes_user_id")
                    .from(
                        AuthAuthorizationCodes::Table,
                        AuthAuthorizationCodes::UserId,
                    )
                    .to(AuthUsers::Table, AuthUsers::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(AuthAuthorizationCodes::Table)
                    .to_owned(),
            )
            .await
    }
}
