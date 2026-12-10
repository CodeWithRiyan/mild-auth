//! Applies the mild-auth migrations to `DATABASE_URL`, or to `./mild_auth.db` when it is not set.
//!
//!     cargo run --example migrate                                    # SQLite ./mild_auth.db
//!     DATABASE_URL=$(./dev-db.sh env | sed -n 's/^DATABASE_URL=//p') cargo run --example migrate

use mild_auth::Migrator;
use sea_orm_migration::MigratorTrait;

#[tokio::main]
async fn main() -> Result<(), sea_orm::DbErr> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .init();
    let db = mild_auth::db::connect_from_env().await?;
    Migrator::up(&db, None).await?;
    for migration in Migrator::get_applied_migrations(&db).await? {
        println!("applied {}", migration.name());
    }
    Ok(())
}
