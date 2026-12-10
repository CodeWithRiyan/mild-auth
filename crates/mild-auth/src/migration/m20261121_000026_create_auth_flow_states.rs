use sea_orm_migration::prelude::*;

use super::m20261121_000001_create_auth_users::AuthUsers;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthFlowStates {
    Table,
    Id,
    Kind,
    UserId,
    TokenHash,
    Data,
    ExpiresAt,
}

/// Short-lived, single-use steps between two requests: a pending TOTP enrolment, the sign-in
/// step after the password, a passkey ceremony, a social sign-in `state`, a consent request.
/// `token_hash` is the SHA-256 of the handle the client holds; `data` is JSON (encrypted when it
/// holds secrets). `kind` is free text so new flows need no migration.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthFlowStates::Table)
            .col(
                ColumnDef::new(AuthFlowStates::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(
                ColumnDef::new(AuthFlowStates::Kind)
                    .string_len(32)
                    .not_null(),
            )
            .col(ColumnDef::new(AuthFlowStates::UserId).uuid().null())
            .col(
                ColumnDef::new(AuthFlowStates::TokenHash)
                    .string_len(128)
                    .not_null()
                    .unique_key(),
            )
            .col(ColumnDef::new(AuthFlowStates::Data).text().not_null())
            .col(
                ColumnDef::new(AuthFlowStates::ExpiresAt)
                    .timestamp_with_time_zone()
                    .not_null(),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_flow_states_user_id")
                    .from(AuthFlowStates::Table, AuthFlowStates::UserId)
                    .to(AuthUsers::Table, AuthUsers::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthFlowStates::Table).to_owned())
            .await
    }
}
