use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
pub enum AuthOrganizations {
    Table,
    Id,
    Name,
    Slug,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthOrganizations::Table)
            .col(
                ColumnDef::new(AuthOrganizations::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(
                ColumnDef::new(AuthOrganizations::Name)
                    .string_len(100)
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthOrganizations::Slug)
                    .string_len(64)
                    .not_null()
                    .unique_key()
                    .check(
                        Expr::col(AuthOrganizations::Slug)
                            .eq(Func::lower(Expr::col(AuthOrganizations::Slug))),
                    ),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthOrganizations::Table).to_owned())
            .await
    }
}
