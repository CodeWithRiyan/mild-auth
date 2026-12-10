use sea_orm_migration::prelude::*;

use super::m20261121_000001_create_auth_users::AuthUsers;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthChallenges {
    Table,
    Id,
    UserId,
    Email,
    Purpose,
    CodeHash,
    ExpiresAt,
    Attempts,
    UsedAt,
}

/// Allowed values of `auth_challenges.purpose`.
const PURPOSES: [&str; 3] = ["sign_in", "magic_link", "reset_password"];

/// Codes and links sent by email: a sign-in code, a magic sign-in link or a password reset code.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthChallenges::Table)
            .col(
                ColumnDef::new(AuthChallenges::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(ColumnDef::new(AuthChallenges::UserId).uuid().null())
            .col(
                ColumnDef::new(AuthChallenges::Email)
                    .string_len(254)
                    .null()
                    .check(
                        Expr::col(AuthChallenges::Email)
                            .eq(Func::lower(Expr::col(AuthChallenges::Email))),
                    ),
            )
            .col(
                ColumnDef::new(AuthChallenges::Purpose)
                    .string_len(32)
                    .not_null()
                    .check(Expr::col(AuthChallenges::Purpose).is_in(PURPOSES)),
            )
            .col(
                ColumnDef::new(AuthChallenges::CodeHash)
                    .string_len(255)
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthChallenges::ExpiresAt)
                    .timestamp_with_time_zone()
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthChallenges::Attempts)
                    .integer()
                    .not_null()
                    .default(0),
            )
            .col(
                ColumnDef::new(AuthChallenges::UsedAt)
                    .timestamp_with_time_zone()
                    .null(),
            )
            // A challenge belongs to a user, an email address, or both.
            .check(
                Expr::col(AuthChallenges::UserId)
                    .is_not_null()
                    .or(Expr::col(AuthChallenges::Email).is_not_null()),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_challenges_user_id")
                    .from(AuthChallenges::Table, AuthChallenges::UserId)
                    .to(AuthUsers::Table, AuthUsers::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await?;

        for (name, columns) in [
            (
                "idx_auth_challenges_email_purpose",
                vec![AuthChallenges::Email, AuthChallenges::Purpose],
            ),
            ("idx_auth_challenges_user_id", vec![AuthChallenges::UserId]),
            (
                "idx_auth_challenges_code_hash",
                vec![AuthChallenges::CodeHash],
            ),
        ] {
            let mut index = Index::create();
            index.name(name).table(AuthChallenges::Table);
            for column in columns {
                index.col(column);
            }
            manager.create_index(index).await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthChallenges::Table).to_owned())
            .await
    }
}
