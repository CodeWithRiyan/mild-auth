use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::DbBackend;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthRoles {
    Table,
    Id,
    OrganizationId,
}

#[derive(DeriveIden)]
enum AuthMemberships {
    Table,
    RoleId,
    OrganizationId,
}

const INDEX: &str = "idx_auth_roles_id_organization_id";
const FOREIGN_KEY: &str = "fk_auth_memberships_role_id_organization_id";

/// PostgreSQL: the database guarantees a membership's role belongs to the membership's
/// organization, like it does for the unit. SQLite cannot add this foreign key to an existing
/// table; there `organization::add_member` / `set_member_role` check it in code (they do on
/// PostgreSQL too).
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_index(
                Index::create()
                    .name(INDEX)
                    .table(AuthRoles::Table)
                    .col(AuthRoles::Id)
                    .col(AuthRoles::OrganizationId)
                    .unique()
                    .to_owned(),
            )
            .await?;
        if manager.get_database_backend() == DbBackend::Postgres {
            manager
                .create_foreign_key(
                    ForeignKey::create()
                        .name(FOREIGN_KEY)
                        .from_tbl(AuthMemberships::Table)
                        .from_col(AuthMemberships::RoleId)
                        .from_col(AuthMemberships::OrganizationId)
                        .to_tbl(AuthRoles::Table)
                        .to_col(AuthRoles::Id)
                        .to_col(AuthRoles::OrganizationId)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() == DbBackend::Postgres {
            manager
                .drop_foreign_key(
                    ForeignKey::drop()
                        .name(FOREIGN_KEY)
                        .table(AuthMemberships::Table)
                        .to_owned(),
                )
                .await?;
        }
        manager
            .drop_index(Index::drop().name(INDEX).table(AuthRoles::Table).to_owned())
            .await
    }
}
