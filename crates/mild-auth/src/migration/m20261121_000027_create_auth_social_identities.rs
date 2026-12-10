use sea_orm_migration::prelude::*;

use super::m20261121_000001_create_auth_users::AuthUsers;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthSocialIdentities {
    Table,
    Id,
    UserId,
    Provider,
    Subject,
    Email,
}

/// Accounts at Google / GitHub linked to a user: the provider's stable user id (`subject`:
/// Google `sub`, GitHub numeric `id`), unique per provider.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthSocialIdentities::Table)
            .col(
                ColumnDef::new(AuthSocialIdentities::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(
                ColumnDef::new(AuthSocialIdentities::UserId)
                    .uuid()
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthSocialIdentities::Provider)
                    .string_len(32)
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthSocialIdentities::Subject)
                    .string_len(255)
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthSocialIdentities::Email)
                    .string_len(254)
                    .null(),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_social_identities_user_id")
                    .from(AuthSocialIdentities::Table, AuthSocialIdentities::UserId)
                    .to(AuthUsers::Table, AuthUsers::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_auth_social_identities_provider_subject")
                    .table(AuthSocialIdentities::Table)
                    .col(AuthSocialIdentities::Provider)
                    .col(AuthSocialIdentities::Subject)
                    .unique()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_auth_social_identities_user_id")
                    .table(AuthSocialIdentities::Table)
                    .col(AuthSocialIdentities::UserId)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthSocialIdentities::Table).to_owned())
            .await
    }
}
