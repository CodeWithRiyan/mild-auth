use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthRateLimits {
    Table,
    Id,
    Bucket,
    WindowStartedAt,
    Hits,
}

/// Fixed-window counters, one row per bucket such as `email:alice@example.com` or `ip:203.0.113.7`.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut table = Table::create();
        table
            .table(AuthRateLimits::Table)
            .col(
                ColumnDef::new(AuthRateLimits::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(
                ColumnDef::new(AuthRateLimits::Bucket)
                    .string_len(300)
                    .not_null()
                    .unique_key(),
            )
            .col(
                ColumnDef::new(AuthRateLimits::WindowStartedAt)
                    .timestamp_with_time_zone()
                    .not_null(),
            )
            .col(
                ColumnDef::new(AuthRateLimits::Hits)
                    .integer()
                    .not_null()
                    .default(0),
            );
        super::timestamps(&mut table);
        manager.create_table(table).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuthRateLimits::Table).to_owned())
            .await
    }
}
