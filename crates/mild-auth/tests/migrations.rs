mod common;

use common::{test_db, test_db_unmigrated};
use mild_auth::Migrator;
use sea_orm::prelude::Uuid;
use sea_orm::sea_query::{Alias, Asterisk, Expr, Query, SimpleExpr};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, DbErr, Statement};
use sea_orm_migration::MigratorTrait;

const ALL_TABLES: [&str; 25] = [
    "auth_api_keys",
    "auth_authorization_codes",
    "auth_challenges",
    "auth_clients",
    "auth_consents",
    "auth_credentials",
    "auth_data_keys",
    "auth_entitlements",
    "auth_flow_states",
    "auth_memberships",
    "auth_migrations",
    "auth_one_time_tokens",
    "auth_organizations",
    "auth_plan_permissions",
    "auth_rate_limits",
    "auth_recovery_codes",
    "auth_refresh_tokens",
    "auth_role_permissions",
    "auth_roles",
    "auth_security_events",
    "auth_sessions",
    "auth_signing_keys",
    "auth_social_identities",
    "auth_units",
    "auth_users",
];

async fn tables(db: &DatabaseConnection) -> Vec<String> {
    let backend = db.get_database_backend();
    let sql = match backend {
        DbBackend::Sqlite => {
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        }
        DbBackend::Postgres => {
            "SELECT table_name::text AS name FROM information_schema.tables \
             WHERE table_schema = current_schema() ORDER BY table_name"
        }
        other => panic!("unsupported backend {other:?}"),
    };
    db.query_all(Statement::from_string(backend, sql))
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get::<String>("", "name").unwrap())
        .collect()
}

async fn insert(
    db: &DatabaseConnection,
    table: &str,
    columns: &[&str],
    values: Vec<SimpleExpr>,
) -> Result<(), DbErr> {
    let mut stmt = Query::insert();
    stmt.into_table(Alias::new(table))
        .columns(columns.iter().map(|c| Alias::new(*c)))
        .values_panic(values);
    db.execute(db.get_database_backend().build(&stmt))
        .await
        .map(|_| ())
}

async fn insert_user(db: &DatabaseConnection, id: u128, email: &str) -> Result<(), DbErr> {
    insert(
        db,
        "auth_users",
        &["id", "email"],
        vec![Uuid::from_u128(id).into(), email.into()],
    )
    .await
}

async fn insert_credential(
    db: &DatabaseConnection,
    id: u128,
    user: u128,
    kind: &str,
) -> Result<(), DbErr> {
    insert(
        db,
        "auth_credentials",
        &["id", "user_id", "kind", "secret_hash"],
        vec![
            Uuid::from_u128(id).into(),
            Uuid::from_u128(user).into(),
            kind.into(),
            "hash".into(),
        ],
    )
    .await
}

async fn insert_session(
    db: &DatabaseConnection,
    id: u128,
    user: u128,
    token_hash: &str,
) -> Result<(), DbErr> {
    insert(
        db,
        "auth_sessions",
        &[
            "id",
            "user_id",
            "token_hash",
            "expires_at",
            "ip",
            "user_agent",
        ],
        vec![
            Uuid::from_u128(id).into(),
            Uuid::from_u128(user).into(),
            token_hash.into(),
            Expr::current_timestamp().into(),
            "2001:db8::1".into(),
            "test-agent/1.0".into(),
        ],
    )
    .await
}

async fn count(db: &DatabaseConnection, table: &str) -> i64 {
    let stmt = Query::select()
        .expr(Expr::col(Asterisk).count())
        .from(Alias::new(table))
        .to_owned();
    let row = db
        .query_one(db.get_database_backend().build(&stmt))
        .await
        .unwrap()
        .unwrap();
    row.try_get_by_index::<i64>(0).unwrap()
}

#[tokio::test]
async fn migrations_create_only_auth_tables() {
    let db = test_db().await;
    assert_eq!(tables(&db).await, ALL_TABLES);
}

#[tokio::test]
async fn migrations_roll_back_and_reapply() {
    let db = test_db_unmigrated().await;
    Migrator::up(&db, None).await.unwrap();
    assert_eq!(
        Migrator::get_applied_migrations(&db).await.unwrap().len(),
        30
    );

    Migrator::down(&db, None).await.unwrap();
    assert_eq!(tables(&db).await, ["auth_migrations"]);

    Migrator::up(&db, None).await.unwrap();
    assert_eq!(tables(&db).await, ALL_TABLES);
}

#[tokio::test]
async fn user_email_is_unique_and_lowercase() {
    let db = test_db().await;
    insert_user(&db, 1, "alice@example.com").await.unwrap();
    assert!(
        insert_user(&db, 2, "alice@example.com").await.is_err(),
        "duplicate email accepted"
    );
    assert!(
        insert_user(&db, 3, "Bob@Example.com").await.is_err(),
        "mixed-case email accepted"
    );
    insert_user(&db, 4, "bob@example.com").await.unwrap();
    assert_eq!(count(&db, "auth_users").await, 2);
}

#[tokio::test]
async fn credential_kind_is_restricted() {
    let db = test_db().await;
    insert_user(&db, 1, "alice@example.com").await.unwrap();
    for (id, kind) in [(10, "password"), (11, "totp"), (12, "passkey")] {
        insert_credential(&db, id, 1, kind).await.unwrap();
    }
    assert!(
        insert_credential(&db, 13, 1, "pin").await.is_err(),
        "unknown kind accepted"
    );
}

#[tokio::test]
async fn foreign_keys_are_enforced_and_cascade() {
    let db = test_db().await;
    assert!(
        insert_credential(&db, 10, 99, "password").await.is_err(),
        "credential without user"
    );
    assert!(
        insert_session(&db, 20, 99, "t0").await.is_err(),
        "session without user"
    );

    insert_user(&db, 1, "alice@example.com").await.unwrap();
    insert_credential(&db, 10, 1, "password").await.unwrap();
    insert_session(&db, 20, 1, "t1").await.unwrap();
    assert!(
        insert_session(&db, 21, 1, "t1").await.is_err(),
        "duplicate token_hash accepted"
    );

    let delete = Query::delete()
        .from_table(Alias::new("auth_users"))
        .and_where(Expr::col(Alias::new("id")).eq(Uuid::from_u128(1)))
        .to_owned();
    db.execute(db.get_database_backend().build(&delete))
        .await
        .unwrap();
    assert_eq!(count(&db, "auth_credentials").await, 0);
    assert_eq!(count(&db, "auth_sessions").await, 0);
}
