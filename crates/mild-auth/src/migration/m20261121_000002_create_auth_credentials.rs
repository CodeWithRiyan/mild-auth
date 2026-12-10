use sea_orm_migration::prelude::*;

use super::m20261121_000001_create_auth_users::AuthUsers;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthCredentials {
    Table,
    Id,
    UserId,
    Kind,
    SecretHash,
}

/// Allowed values of `auth_credentials.kind`.
const KINDS: [&str; 3] = ["password", "totp", "passkey"];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthCredentials::Table)
            .col(
                ColumnDef::new(AuthCredentials::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(ColumnDef::new(AuthCredentials::UserId).uuid().not_null())
            .col(
                ColumnDef::new(AuthCredentials::Kind)
                    .string_len(32)
                    .not_null()
                    .check(Expr::col(AuthCredentials::Kind).is_in(KINDS)),
            )
            .col(
                ColumnDef::new(AuthCredentials::SecretHash)
                    .text()
                    .not_null(),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_credentials_user_id")
                    .from(AuthCredentials::Table, AuthCredentials::UserId)
                    .to(AuthUsers::Table, AuthUsers::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await?;

        manager
            .create_index(
                Index::create()
                    .name("idx_auth_credentials_user_id")
                    .table(AuthCredentials::Table)
                    .col(AuthCredentials::UserId)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthCredentials::Table).to_owned())
            .await
    }
}
