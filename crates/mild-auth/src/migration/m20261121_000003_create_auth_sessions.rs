use sea_orm_migration::prelude::*;

use super::m20261121_000001_create_auth_users::AuthUsers;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthSessions {
    Table,
    Id,
    UserId,
    TokenHash,
    ExpiresAt,
    Ip,
    UserAgent,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthSessions::Table)
            .col(
                ColumnDef::new(AuthSessions::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(ColumnDef::new(AuthSessions::UserId).uuid().not_null())
            .col(
                ColumnDef::new(AuthSessions::TokenHash)
                    .string_len(128)
                    .not_null()
                    .unique_key(),
            )
            .col(
                ColumnDef::new(AuthSessions::ExpiresAt)
                    .timestamp_with_time_zone()
                    .not_null(),
            )
            // Long enough for any IPv6 address in text form.
            .col(ColumnDef::new(AuthSessions::Ip).string_len(45).null())
            .col(ColumnDef::new(AuthSessions::UserAgent).text().null())
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_sessions_user_id")
                    .from(AuthSessions::Table, AuthSessions::UserId)
                    .to(AuthUsers::Table, AuthUsers::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await?;

        for (name, column) in [
            ("idx_auth_sessions_user_id", AuthSessions::UserId),
            ("idx_auth_sessions_expires_at", AuthSessions::ExpiresAt),
        ] {
            manager
                .create_index(
                    Index::create()
                        .name(name)
                        .table(AuthSessions::Table)
                        .col(column)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthSessions::Table).to_owned())
            .await
    }
}
