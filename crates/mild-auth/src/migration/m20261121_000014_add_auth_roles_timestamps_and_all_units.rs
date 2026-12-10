use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::{ConnectionTrait, DbBackend};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum AuthRoles {
    Table,
    CreatedAt,
    UpdatedAt,
    AllUnits,
}

/// `auth_roles`: `created_at`, `updated_at`, and `all_units` (when held by a member of the
/// head office, the role applies in every unit of the organization).
///
/// SQLite cannot add a column whose default is `CURRENT_TIMESTAMP`, so there the timestamps
/// start with a fixed default and existing rows are set to the migration time.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let sqlite = manager.get_database_backend() == DbBackend::Sqlite;
        for column in [AuthRoles::CreatedAt, AuthRoles::UpdatedAt] {
            let mut def = ColumnDef::new(column);
            def.timestamp_with_time_zone().not_null();
            if sqlite {
                def.default("1970-01-01T00:00:00+00:00");
            } else {
                def.default(Expr::current_timestamp());
            }
            // One column per statement: SQLite adds one column at a time.
            manager
                .alter_table(
                    Table::alter()
                        .table(AuthRoles::Table)
                        .add_column(def)
                        .to_owned(),
                )
                .await?;
        }
        if sqlite {
            let now = chrono::Utc::now();
            let update = Query::update()
                .table(AuthRoles::Table)
                .value(AuthRoles::CreatedAt, now)
                .value(AuthRoles::UpdatedAt, now)
                .to_owned();
            let db = manager.get_connection();
            db.execute(db.get_database_backend().build(&update)).await?;
        }
        manager
            .alter_table(
                Table::alter()
                    .table(AuthRoles::Table)
                    .add_column(
                        ColumnDef::new(AuthRoles::AllUnits)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in [
            AuthRoles::AllUnits,
            AuthRoles::UpdatedAt,
            AuthRoles::CreatedAt,
        ] {
            manager
                .alter_table(
                    Table::alter()
                        .table(AuthRoles::Table)
                        .drop_column(column)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
