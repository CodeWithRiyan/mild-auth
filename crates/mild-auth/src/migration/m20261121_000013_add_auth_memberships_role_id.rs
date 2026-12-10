use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthMemberships {
    Table,
    RoleId,
}

/// `auth_memberships.role_id`: the member's role (none: no permissions).
///
/// The foreign key is written as a column `REFERENCES` clause because SQLite cannot add
/// table-level foreign keys to an existing table. That the role belongs to the membership's
/// organization is checked by `organization::set_member_role`.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(AuthMemberships::Table)
                    .add_column(
                        ColumnDef::new(AuthMemberships::RoleId)
                            .uuid()
                            .null()
                            .extra(r#"REFERENCES "auth_roles" ("id")"#),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_auth_memberships_role_id")
                    .table(AuthMemberships::Table)
                    .col(AuthMemberships::RoleId)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_index(
                Index::drop()
                    .name("idx_auth_memberships_role_id")
                    .table(AuthMemberships::Table)
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(AuthMemberships::Table)
                    .drop_column(AuthMemberships::RoleId)
                    .to_owned(),
            )
            .await
    }
}
