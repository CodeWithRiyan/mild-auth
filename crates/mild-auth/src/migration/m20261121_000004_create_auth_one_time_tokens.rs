use sea_orm_migration::prelude::*;

use super::m20261121_000001_create_auth_users::AuthUsers;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthOneTimeTokens {
    Table,
    Id,
    UserId,
    Purpose,
    TokenHash,
    ExpiresAt,
}

/// Allowed values of `auth_one_time_tokens.purpose`.
const PURPOSES: [&str; 1] = ["verify_email"];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthOneTimeTokens::Table)
            .col(
                ColumnDef::new(AuthOneTimeTokens::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(ColumnDef::new(AuthOneTimeTokens::UserId).uuid().not_null())
            .col(
                ColumnDef::new(AuthOneTimeTokens::Purpose)
                    .string_len(32)
                    .not_null()
                    .check(Expr::col(AuthOneTimeTokens::Purpose).is_in(PURPOSES)),
            )
            .col(
                ColumnDef::new(AuthOneTimeTokens::TokenHash)
                    .string_len(128)
                    .not_null()
                    .unique_key(),
            )
            .col(
                ColumnDef::new(AuthOneTimeTokens::ExpiresAt)
                    .timestamp_with_time_zone()
                    .not_null(),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_one_time_tokens_user_id")
                    .from(AuthOneTimeTokens::Table, AuthOneTimeTokens::UserId)
                    .to(AuthUsers::Table, AuthUsers::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await?;

        manager
            .create_index(
                Index::create()
                    .name("idx_auth_one_time_tokens_user_id")
                    .table(AuthOneTimeTokens::Table)
                    .col(AuthOneTimeTokens::UserId)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthOneTimeTokens::Table).to_owned())
            .await
    }
}
