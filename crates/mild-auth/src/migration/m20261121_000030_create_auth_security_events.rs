use sea_orm_migration::prelude::*;

use super::m20261121_000001_create_auth_users::AuthUsers;
use super::m20261121_000008_create_auth_organizations::AuthOrganizations;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthSecurityEvents {
    Table,
    Id,
    Kind,
    UserId,
    OrganizationId,
    Email,
    Ip,
    UserAgent,
    Details,
}

/// Security log: sign-ins, failures, lockouts, role changes and API-key use, with IP and user
/// agent. `details` is JSON built from a fixed set of fields: never passwords, codes or tokens.
/// Events outlive the user (`user_id` becomes null when the user is deleted).
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthSecurityEvents::Table)
            .col(
                ColumnDef::new(AuthSecurityEvents::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(
                ColumnDef::new(AuthSecurityEvents::Kind)
                    .string_len(32)
                    .not_null(),
            )
            .col(ColumnDef::new(AuthSecurityEvents::UserId).uuid().null())
            .col(
                ColumnDef::new(AuthSecurityEvents::OrganizationId)
                    .uuid()
                    .null(),
            )
            .col(
                ColumnDef::new(AuthSecurityEvents::Email)
                    .string_len(254)
                    .null(),
            )
            .col(ColumnDef::new(AuthSecurityEvents::Ip).string_len(45).null())
            .col(ColumnDef::new(AuthSecurityEvents::UserAgent).text().null())
            .col(
                ColumnDef::new(AuthSecurityEvents::Details)
                    .json()
                    .not_null(),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_security_events_user_id")
                    .from(AuthSecurityEvents::Table, AuthSecurityEvents::UserId)
                    .to(AuthUsers::Table, AuthUsers::Id)
                    .on_delete(ForeignKeyAction::SetNull),
            )
            .foreign_key(
                ForeignKey::create()
                    .name("fk_auth_security_events_organization_id")
                    .from(
                        AuthSecurityEvents::Table,
                        AuthSecurityEvents::OrganizationId,
                    )
                    .to(AuthOrganizations::Table, AuthOrganizations::Id)
                    .on_delete(ForeignKeyAction::SetNull),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await?;
        for (name, column) in [
            (
                "idx_auth_security_events_user_id",
                AuthSecurityEvents::UserId,
            ),
            ("idx_auth_security_events_kind", AuthSecurityEvents::Kind),
        ] {
            manager
                .create_index(
                    Index::create()
                        .name(name)
                        .table(AuthSecurityEvents::Table)
                        .col(column)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthSecurityEvents::Table).to_owned())
            .await
    }
}
