use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const TABLES: [&str; 2] = ["auth_role_permissions", "auth_plan_permissions"];

/// `created_at` / `updated_at` on the mapping tables, like every other table.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in TABLES {
            super::add_timestamps(manager, Alias::new(table).into_iden()).await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in TABLES {
            super::drop_timestamps(manager, Alias::new(table).into_iden()).await?;
        }
        Ok(())
    }
}
