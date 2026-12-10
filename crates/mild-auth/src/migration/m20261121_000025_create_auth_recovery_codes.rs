use sea_orm_migration::prelude::*;

use super::m20261121_000001_create_auth_users::AuthUsers;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthRecoveryCodes {
    Table,
    Id,
    UserId,
    CodeHash,
    UsedAt,
}

/// TOTP recovery codes, stored as SHA-256 hashes (the codes carry 80 random bits); each works once.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthRecoveryCodes::Table)
            .col(
                ColumnDef::new(AuthRecoveryCodes::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(ColumnDef::new(AuthRecoveryCodes::UserId).uuid().not_null())
            .col(
                ColumnDef::new(AuthRecoveryCodes::CodeHash)
                    .string_len(128)
                    .not_null()
                    .unique_key(),
            )
            .col(
                ColumnDef::new(AuthRecoveryCodes::UsedAt)
                    .timestamp_with_time_zone()
                    .null(),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_recovery_codes_user_id")
                    .from(AuthRecoveryCodes::Table, AuthRecoveryCodes::UserId)
                    .to(AuthUsers::Table, AuthUsers::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_auth_recovery_codes_user_id")
                    .table(AuthRecoveryCodes::Table)
                    .col(AuthRecoveryCodes::UserId)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthRecoveryCodes::Table).to_owned())
            .await
    }
}
