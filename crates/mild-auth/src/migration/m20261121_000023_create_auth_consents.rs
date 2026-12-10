use sea_orm_migration::prelude::*;

use super::m20261121_000001_create_auth_users::AuthUsers;
use super::m20261121_000021_create_auth_clients::AuthClients;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthConsents {
    Table,
    Id,
    UserId,
    ClientId,
    Scope,
}

/// Scopes a user allowed an OpenID Connect client on the consent screen (space-separated).
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthConsents::Table)
            .col(
                ColumnDef::new(AuthConsents::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(ColumnDef::new(AuthConsents::UserId).uuid().not_null())
            .col(
                ColumnDef::new(AuthConsents::ClientId)
                    .string_len(64)
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthConsents::Scope)
                    .string_len(500)
                    .not_null(),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_consents_user_id")
                    .from(AuthConsents::Table, AuthConsents::UserId)
                    .to(AuthUsers::Table, AuthUsers::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_consents_client_id")
                    .from(AuthConsents::Table, AuthConsents::ClientId)
                    .to(AuthClients::Table, AuthClients::ClientId)
                    .on_delete(ForeignKeyAction::Cascade),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_auth_consents_user_id_client_id")
                    .table(AuthConsents::Table)
                    .col(AuthConsents::UserId)
                    .col(AuthConsents::ClientId)
                    .unique()
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthConsents::Table).to_owned())
            .await
    }
}
