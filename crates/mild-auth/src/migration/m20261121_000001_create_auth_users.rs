use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
pub enum AuthUsers {
    Table,
    Id,
    Email,
    EmailVerifiedAt,
    Name,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthUsers::Table)
            .col(
                ColumnDef::new(AuthUsers::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(
                ColumnDef::new(AuthUsers::Email)
                    .string_len(254)
                    .not_null()
                    .unique_key()
                    // Emails are stored lowercase so the unique key is case-insensitive.
                    .check(
                        Expr::col(AuthUsers::Email).eq(Func::lower(Expr::col(AuthUsers::Email))),
                    ),
            )
            .col(
                ColumnDef::new(AuthUsers::EmailVerifiedAt)
                    .timestamp_with_time_zone()
                    .null(),
            )
            .col(ColumnDef::new(AuthUsers::Name).text().null());
        super::timestamps(&mut table);
        manager.create_table(table).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthUsers::Table).to_owned())
            .await
    }
}
