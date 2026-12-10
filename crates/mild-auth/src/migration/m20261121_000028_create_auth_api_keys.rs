use sea_orm_migration::prelude::*;

use super::m20261121_000001_create_auth_users::AuthUsers;
use super::m20261121_000008_create_auth_organizations::AuthOrganizations;
use super::m20261121_000009_create_auth_units::AuthUnits;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthApiKeys {
    Table,
    Id,
    OrganizationId,
    UnitId,
    CreatedBy,
    Name,
    Prefix,
    KeyHash,
    Permissions,
    ExpiresAt,
    RevokedAt,
    LastUsedAt,
    LastUsedIp,
}

/// API keys `mild_<prefix>_<secret>`: only the prefix (for lookup) and the SHA-256 of the whole
/// key are stored. A key acts for its creator in one organization and unit, limited to its
/// permission codes (JSON array). `last_used_at` / `last_used_ip` decide when a use is logged.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthApiKeys::Table)
            .col(
                ColumnDef::new(AuthApiKeys::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(
                ColumnDef::new(AuthApiKeys::OrganizationId)
                    .uuid()
                    .not_null(),
            )
            .col(ColumnDef::new(AuthApiKeys::UnitId).uuid().not_null())
            .col(ColumnDef::new(AuthApiKeys::CreatedBy).uuid().not_null())
            .col(ColumnDef::new(AuthApiKeys::Name).string_len(100).not_null())
            .col(
                ColumnDef::new(AuthApiKeys::Prefix)
                    .string_len(32)
                    .not_null()
                    .unique_key(),
            )
            .col(
                ColumnDef::new(AuthApiKeys::KeyHash)
                    .string_len(128)
                    .not_null(),
            )
            .col(ColumnDef::new(AuthApiKeys::Permissions).json().not_null())
            .col(
                ColumnDef::new(AuthApiKeys::ExpiresAt)
                    .timestamp_with_time_zone()
                    .null(),
            )
            .col(
                ColumnDef::new(AuthApiKeys::RevokedAt)
                    .timestamp_with_time_zone()
                    .null(),
            )
            .col(
                ColumnDef::new(AuthApiKeys::LastUsedAt)
                    .timestamp_with_time_zone()
                    .null(),
            )
            .col(
                ColumnDef::new(AuthApiKeys::LastUsedIp)
                    .string_len(45)
                    .null(),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_api_keys_organization_id")
                    .from(AuthApiKeys::Table, AuthApiKeys::OrganizationId)
                    .to(AuthOrganizations::Table, AuthOrganizations::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_api_keys_unit_id")
                    .from(AuthApiKeys::Table, AuthApiKeys::UnitId)
                    .to(AuthUnits::Table, AuthUnits::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_api_keys_created_by")
                    .from(AuthApiKeys::Table, AuthApiKeys::CreatedBy)
                    .to(AuthUsers::Table, AuthUsers::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_auth_api_keys_organization_id")
                    .table(AuthApiKeys::Table)
                    .col(AuthApiKeys::OrganizationId)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthApiKeys::Table).to_owned())
            .await
    }
}
