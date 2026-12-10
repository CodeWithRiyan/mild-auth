//! Schema migrations. Every table, including the migration bookkeeping table, starts with `auth_`.
//!
//! ```no_run
//! use sea_orm_migration::MigratorTrait;
//!
//! # async fn run() -> Result<(), sea_orm::DbErr> {
//! let db = mild_auth::db::connect_from_env().await?;
//! mild_auth::Migrator::up(&db, None).await?;
//! # Ok(())
//! # }
//! ```

use sea_orm_migration::prelude::*;

mod m20261121_000001_create_auth_users;
mod m20261121_000002_create_auth_credentials;
mod m20261121_000003_create_auth_sessions;
mod m20261121_000004_create_auth_one_time_tokens;
mod m20261121_000005_add_auth_credentials_last_used_step;
mod m20261121_000006_create_auth_challenges;
mod m20261121_000007_create_auth_rate_limits;
mod m20261121_000008_create_auth_organizations;
mod m20261121_000009_create_auth_units;
mod m20261121_000010_create_auth_memberships;
mod m20261121_000011_create_auth_roles;
mod m20261121_000012_create_auth_role_permissions;
mod m20261121_000013_add_auth_memberships_role_id;
mod m20261121_000014_add_auth_roles_timestamps_and_all_units;
mod m20261121_000015_add_auth_memberships_role_organization_fk;
mod m20261121_000016_create_auth_plan_permissions;
mod m20261121_000017_create_auth_entitlements;
mod m20261121_000018_add_mapping_table_timestamps;
mod m20261121_000019_create_auth_signing_keys;
mod m20261121_000020_create_auth_refresh_tokens;
mod m20261121_000021_create_auth_clients;
mod m20261121_000022_create_auth_authorization_codes;
mod m20261121_000023_create_auth_consents;
mod m20261121_000024_add_auth_clients_post_logout_redirect_uris;
mod m20261121_000025_create_auth_recovery_codes;
mod m20261121_000026_create_auth_flow_states;
mod m20261121_000027_create_auth_social_identities;
mod m20261121_000028_create_auth_api_keys;
mod m20261121_000029_create_auth_data_keys;
mod m20261121_000030_create_auth_security_events;

/// Runs the mild-auth migrations; applied migrations are recorded in `auth_migrations`.
pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20261121_000001_create_auth_users::Migration),
            Box::new(m20261121_000002_create_auth_credentials::Migration),
            Box::new(m20261121_000003_create_auth_sessions::Migration),
            Box::new(m20261121_000004_create_auth_one_time_tokens::Migration),
            Box::new(m20261121_000005_add_auth_credentials_last_used_step::Migration),
            Box::new(m20261121_000006_create_auth_challenges::Migration),
            Box::new(m20261121_000007_create_auth_rate_limits::Migration),
            Box::new(m20261121_000008_create_auth_organizations::Migration),
            Box::new(m20261121_000009_create_auth_units::Migration),
            Box::new(m20261121_000010_create_auth_memberships::Migration),
            Box::new(m20261121_000011_create_auth_roles::Migration),
            Box::new(m20261121_000012_create_auth_role_permissions::Migration),
            Box::new(m20261121_000013_add_auth_memberships_role_id::Migration),
            Box::new(m20261121_000014_add_auth_roles_timestamps_and_all_units::Migration),
            Box::new(m20261121_000015_add_auth_memberships_role_organization_fk::Migration),
            Box::new(m20261121_000016_create_auth_plan_permissions::Migration),
            Box::new(m20261121_000017_create_auth_entitlements::Migration),
            Box::new(m20261121_000018_add_mapping_table_timestamps::Migration),
            Box::new(m20261121_000019_create_auth_signing_keys::Migration),
            Box::new(m20261121_000020_create_auth_refresh_tokens::Migration),
            Box::new(m20261121_000021_create_auth_clients::Migration),
            Box::new(m20261121_000022_create_auth_authorization_codes::Migration),
            Box::new(m20261121_000023_create_auth_consents::Migration),
            Box::new(m20261121_000024_add_auth_clients_post_logout_redirect_uris::Migration),
            Box::new(m20261121_000025_create_auth_recovery_codes::Migration),
            Box::new(m20261121_000026_create_auth_flow_states::Migration),
            Box::new(m20261121_000027_create_auth_social_identities::Migration),
            Box::new(m20261121_000028_create_auth_api_keys::Migration),
            Box::new(m20261121_000029_create_auth_data_keys::Migration),
            Box::new(m20261121_000030_create_auth_security_events::Migration),
        ]
    }

    fn migration_table_name() -> DynIden {
        Alias::new("auth_migrations").into_iden()
    }
}

/// `created_at` and `updated_at`, both required and defaulting to the current time.
fn timestamps(table: &mut TableCreateStatement) -> &mut TableCreateStatement {
    table
        .col(
            ColumnDef::new(Alias::new("created_at"))
                .timestamp_with_time_zone()
                .not_null()
                .default(Expr::current_timestamp()),
        )
        .col(
            ColumnDef::new(Alias::new("updated_at"))
                .timestamp_with_time_zone()
                .not_null()
                .default(Expr::current_timestamp()),
        )
}

/// Adds `created_at` and `updated_at` to an existing table. SQLite cannot add a column whose
/// default is `CURRENT_TIMESTAMP`, so there the columns start with a fixed default and existing
/// rows are set to the migration time.
async fn add_timestamps(manager: &SchemaManager<'_>, table: DynIden) -> Result<(), DbErr> {
    use sea_orm_migration::sea_orm::{ConnectionTrait, DbBackend};

    let sqlite = manager.get_database_backend() == DbBackend::Sqlite;
    for column in ["created_at", "updated_at"] {
        let mut def = ColumnDef::new(Alias::new(column));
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
                    .table(table.clone())
                    .add_column(def)
                    .to_owned(),
            )
            .await?;
    }
    if sqlite {
        let now = chrono::Utc::now();
        let update = Query::update()
            .table(table)
            .value(Alias::new("created_at"), now)
            .value(Alias::new("updated_at"), now)
            .to_owned();
        let db = manager.get_connection();
        db.execute(db.get_database_backend().build(&update)).await?;
    }
    Ok(())
}

async fn drop_timestamps(manager: &SchemaManager<'_>, table: DynIden) -> Result<(), DbErr> {
    for column in ["updated_at", "created_at"] {
        manager
            .alter_table(
                Table::alter()
                    .table(table.clone())
                    .drop_column(Alias::new(column))
                    .to_owned(),
            )
            .await?;
    }
    Ok(())
}
