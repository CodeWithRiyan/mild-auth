use sea_orm_migration::prelude::*;

use super::m20261121_000001_create_auth_users::AuthUsers;
use super::m20261121_000008_create_auth_organizations::AuthOrganizations;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthRefreshTokens {
    Table,
    Id,
    FamilyId,
    UserId,
    OrganizationId,
    UnitId,
    SessionId,
    TokenHash,
    ExpiresAt,
    UsedAt,
    RevokedAt,
}

#[derive(DeriveIden)]
enum AuthSessions {
    Table,
    Id,
}

/// Refresh tokens, stored as hashes. Every refresh uses a token up (`used_at`) and issues the
/// next one in the same `family_id`; presenting a used token again revokes the whole family
/// (`revoked_at`) and signs out the browser session that started it (`session_id`).
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthRefreshTokens::Table)
            .col(
                ColumnDef::new(AuthRefreshTokens::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(
                ColumnDef::new(AuthRefreshTokens::FamilyId)
                    .uuid()
                    .not_null(),
            )
            .col(ColumnDef::new(AuthRefreshTokens::UserId).uuid().not_null())
            .col(
                ColumnDef::new(AuthRefreshTokens::OrganizationId)
                    .uuid()
                    .not_null(),
            )
            .col(ColumnDef::new(AuthRefreshTokens::UnitId).uuid().not_null())
            .col(ColumnDef::new(AuthRefreshTokens::SessionId).uuid().null())
            .col(
                ColumnDef::new(AuthRefreshTokens::TokenHash)
                    .string_len(128)
                    .not_null()
                    .unique_key(),
            )
            .col(
                ColumnDef::new(AuthRefreshTokens::ExpiresAt)
                    .timestamp_with_time_zone()
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthRefreshTokens::UsedAt)
                    .timestamp_with_time_zone()
                    .null(),
            )
            .col(
                ColumnDef::new(AuthRefreshTokens::RevokedAt)
                    .timestamp_with_time_zone()
                    .null(),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_refresh_tokens_user_id")
                    .from(AuthRefreshTokens::Table, AuthRefreshTokens::UserId)
                    .to(AuthUsers::Table, AuthUsers::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_refresh_tokens_organization_id")
                    .from(AuthRefreshTokens::Table, AuthRefreshTokens::OrganizationId)
                    .to(AuthOrganizations::Table, AuthOrganizations::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_refresh_tokens_session_id")
                    .from(AuthRefreshTokens::Table, AuthRefreshTokens::SessionId)
                    .to(AuthSessions::Table, AuthSessions::Id)
                    .on_delete(ForeignKeyAction::SetNull),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_auth_refresh_tokens_family_id")
                    .table(AuthRefreshTokens::Table)
                    .col(AuthRefreshTokens::FamilyId)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthRefreshTokens::Table).to_owned())
            .await
    }
}
