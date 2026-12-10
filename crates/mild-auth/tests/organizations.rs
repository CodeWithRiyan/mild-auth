//! Organizations, units and memberships.

mod common;

use std::collections::BTreeSet;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::{TestApp, TestResponse, test_config, test_db, test_db_unmigrated};
use mild_auth::entity::{membership, organization, unit};
use mild_auth::mailer::FileMailer;
use mild_auth::organization::{self as orgs, HEAD_OFFICE, HEAD_OFFICE_KIND, OrgError};
use mild_auth::{Auth, Migrator};
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, DatabaseConnection, EntityTrait, PaginatorTrait, Set,
    Statement,
};
use sea_orm_migration::MigratorTrait;
use serde_json::{Value, json};
use uuid::Uuid;

const PASSWORD: &str = "Correct-Horse-9";

async fn count<E: EntityTrait>(db: &DatabaseConnection) -> u64
where
    E::Model: Sync,
{
    E::find().count(db).await.unwrap()
}

/// Signs up (verified) and signs in; returns the session token.
async fn signed_in(app: &TestApp, email: &str) -> String {
    app.sign_up_verified(email, PASSWORD).await;
    app.sign_in(email, PASSWORD, None)
        .await
        .session_token()
        .unwrap()
}

async fn get_with(
    app: &TestApp,
    uri: &str,
    session: Option<&str>,
    organization: Option<&str>,
) -> TestResponse {
    let mut request = Request::get(uri);
    if let Some(token) = session {
        request = request.header(header::COOKIE, format!("mild_session={token}"));
    }
    if let Some(org) = organization {
        request = request.header("x-organization-id", org);
    }
    app.request(request.body(Body::empty()).unwrap()).await
}

async fn my_organization_id(app: &TestApp, session: &str) -> String {
    let list = app.get("/auth/organizations", Some(session)).await;
    list.json["organizations"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn table_names(db: &DatabaseConnection) -> BTreeSet<String> {
    let backend = db.get_database_backend();
    let sql = match backend {
        sea_orm::DbBackend::Sqlite => "SELECT name FROM sqlite_master WHERE type = 'table'",
        _ => {
            "SELECT table_name::text AS name FROM information_schema.tables WHERE table_schema = current_schema()"
        }
    };
    db.query_all(Statement::from_string(backend, sql))
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get::<String>("", "name").unwrap())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Seeding

#[tokio::test]
async fn fresh_database_has_one_organization_and_one_head_office_unit() {
    let mut config = test_config();
    config.organization_name = "Acme Corp".to_owned();
    config.organization_slug = "acme".to_owned();
    let mail_dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("mail-fresh");
    let auth = Auth::new(
        config,
        test_db_unmigrated().await,
        FileMailer::new(mail_dir),
    );

    // Every start runs setup; only the first one creates anything.
    for _ in 0..3 {
        auth.setup().await.unwrap();
    }
    let db = auth.db();
    let organizations = organization::Entity::find().all(db).await.unwrap();
    assert_eq!(organizations.len(), 1);
    assert_eq!(organizations[0].name, "Acme Corp");
    assert_eq!(organizations[0].slug, "acme");
    let units = unit::Entity::find().all(db).await.unwrap();
    assert_eq!(units.len(), 1);
    assert_eq!(units[0].name, HEAD_OFFICE);
    assert_eq!(units[0].name, "Head Office");
    assert_eq!(units[0].kind, HEAD_OFFICE_KIND);
    assert_eq!(units[0].organization_id, organizations[0].id);
    assert_eq!(count::<membership::Entity>(db).await, 0, "no users yet");
}

#[tokio::test]
async fn seeding_from_several_servers_at_once_creates_one_organization() {
    let db = test_db().await;
    let config = test_config();
    let now = chrono::Utc::now();
    let (a, b, c) = tokio::join!(
        orgs::seed(&db, &config, now),
        orgs::seed(&db, &config, now),
        orgs::seed(&db, &config, now)
    );
    assert_eq!(a.unwrap().id, b.unwrap().id);
    assert!(c.is_ok());
    assert_eq!(count::<organization::Entity>(&db).await, 1);
    assert_eq!(count::<unit::Entity>(&db).await, 1);
}

#[tokio::test]
async fn the_first_user_joins_the_head_office() {
    let app = TestApp::new().await;
    app.sign_up("first@example.com", PASSWORD).await;
    app.sign_up("second@example.com", PASSWORD).await;

    let memberships = membership::Entity::find().all(app.db()).await.unwrap();
    assert_eq!(memberships.len(), 1, "only the first user");
    let first = mild_auth::entity::user::Entity::find()
        .all(app.db())
        .await
        .unwrap();
    let first = first
        .iter()
        .find(|u| u.email == "first@example.com")
        .unwrap();
    assert_eq!(memberships[0].user_id, first.id);
    let head_office = unit::Entity::find().one(app.db()).await.unwrap().unwrap();
    assert_eq!(memberships[0].unit_id, head_office.id);
    assert_eq!(memberships[0].organization_id, head_office.organization_id);
}

#[tokio::test]
async fn setup_adds_a_first_user_who_signed_up_before_it() {
    // Only migrations, no setup yet.
    let app = TestApp::with_db(test_config(), test_db().await);
    app.sign_up("early@example.com", PASSWORD).await;
    assert_eq!(count::<membership::Entity>(app.db()).await, 0);

    app.auth.setup().await.unwrap();
    assert_eq!(count::<organization::Entity>(app.db()).await, 1);
    assert_eq!(count::<membership::Entity>(app.db()).await, 1);
}

#[tokio::test]
async fn users_outside_any_organization_get_a_clear_error() {
    let app = TestApp::new().await;
    signed_in(&app, "first@example.com").await;
    let second = signed_in(&app, "second@example.com").await;

    let list = app.get("/auth/organizations", Some(&second)).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json["organizations"], json!([]));
    let current = app.get("/auth/organizations/current", Some(&second)).await;
    assert_eq!(current.status, StatusCode::FORBIDDEN);
    assert_eq!(current.error_code(), "no_organization");
    // The same error from the app's own route, with the full error body.
    let scope = app.get("/app/scope", Some(&second)).await;
    assert_eq!(scope.status, StatusCode::FORBIDDEN);
    assert_eq!(scope.error_code(), "no_organization");
    assert_eq!(scope.json["error"]["request_id"], scope.request_id());
}

// ---------------------------------------------------------------------------------------------
// Units

#[tokio::test]
async fn adding_a_unit_needs_no_migration() {
    let app = TestApp::new().await;
    let session = signed_in(&app, "owner@example.com").await;
    let org_id = my_organization_id(&app, &session).await;
    let migrations_before = Migrator::get_applied_migrations(app.db())
        .await
        .unwrap()
        .len();
    let tables_before = table_names(app.db()).await;

    let units_path = format!("/auth/organizations/{org_id}/units");
    let mut created = Vec::new();
    for (name, kind) in [
        ("Jakarta Branch", "branch"),
        ("Main Warehouse", "warehouse"),
        ("Mall Kiosk", "pop-up kiosk"),
    ] {
        let response = app
            .post(
                &units_path,
                json!({ "name": name, "kind": kind }),
                Some(&session),
            )
            .await;
        assert_eq!(response.status, StatusCode::CREATED, "{}", response.text);
        assert_eq!(response.json["name"], name);
        assert_eq!(response.json["kind"], kind);
        created.push(response.json["id"].as_str().unwrap().to_owned());
    }

    let list = app.get(&units_path, Some(&session)).await;
    let kinds: Vec<&str> = list
        .json
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        ["head_office", "branch", "warehouse", "pop-up kiosk"]
    );

    // Nothing about the schema changed.
    assert_eq!(
        Migrator::get_applied_migrations(app.db())
            .await
            .unwrap()
            .len(),
        migrations_before
    );
    assert_eq!(table_names(app.db()).await, tables_before);

    // Members can be placed in the new unit, and the app's own routes see it.
    let user = app.get("/auth/organizations/current", Some(&session)).await;
    assert_eq!(user.status, StatusCode::OK);
    let owner = mild_auth::entity::user::Entity::find()
        .one(app.db())
        .await
        .unwrap()
        .unwrap();
    let jakarta = Uuid::parse_str(&created[0]).unwrap();
    orgs::move_member(
        app.db(),
        owner.id,
        Uuid::parse_str(&org_id).unwrap(),
        jakarta,
        chrono::Utc::now(),
    )
    .await
    .unwrap();
    let scope = app.get("/app/scope", Some(&session)).await;
    assert_eq!(scope.json["organization_id"], org_id);
    assert_eq!(scope.json["unit_id"], created[0]);
    let current = app.get("/auth/organizations/current", Some(&session)).await;
    assert_eq!(current.json["unit"]["name"], "Jakarta Branch");
}

#[tokio::test]
async fn unit_names_are_unique_within_an_organization() {
    let app = TestApp::new().await;
    let session = signed_in(&app, "owner@example.com").await;
    let org_id = my_organization_id(&app, &session).await;
    let path = format!("/auth/organizations/{org_id}/units");
    let body = json!({ "name": "Jakarta Branch", "kind": "branch" });
    assert_eq!(
        app.post(&path, body.clone(), Some(&session)).await.status,
        StatusCode::CREATED
    );
    let again = app.post(&path, body, Some(&session)).await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.error_code(), "unit_exists");
    let bad = app
        .post(&path, json!({ "name": "X", "kind": "" }), Some(&session))
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn units_of_other_organizations_are_out_of_reach() {
    let app = TestApp::new().await;
    let session = signed_in(&app, "owner@example.com").await;
    let other_org = Uuid::now_v7();
    for path in [format!("/auth/organizations/{other_org}/units")] {
        assert_eq!(
            app.get(&path, Some(&session)).await.error_code(),
            "organization_not_found"
        );
        let post = app
            .post(
                &path,
                json!({ "name": "Sneaky", "kind": "branch" }),
                Some(&session),
            )
            .await;
        assert_eq!(post.error_code(), "organization_not_found");
    }
    assert!(matches!(
        orgs::create_unit(app.db(), other_org, "Nowhere", "branch", chrono::Utc::now()).await,
        Err(OrgError::NotFound)
    ));
    assert_eq!(
        app.get("/auth/organizations/not-a-uuid/units", Some(&session))
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn the_database_keeps_a_members_unit_in_its_organization() {
    let app = TestApp::new().await;
    let db = app.db();
    let now = chrono::Utc::now();
    let home = orgs::first_organization(db).await.unwrap().unwrap();
    // A second organization written directly, bypassing the single-organization rule.
    let other = organization::ActiveModel {
        id: Set(Uuid::now_v7()),
        name: Set("Other".into()),
        slug: Set("other".into()),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await
    .unwrap();
    let other_unit = orgs::create_unit(db, other.id, "Other Branch", "branch", now)
        .await
        .unwrap();
    app.sign_up("member@example.com", PASSWORD).await;
    let user = mild_auth::entity::user::Entity::find()
        .one(db)
        .await
        .unwrap()
        .unwrap();

    let crossed = membership::ActiveModel {
        id: Set(Uuid::now_v7()),
        user_id: Set(user.id),
        organization_id: Set(home.id),
        unit_id: Set(other_unit.id),
        role_id: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await;
    assert!(
        crossed.is_err(),
        "a unit of another organization must be rejected by the database"
    );
    // The library refuses it too.
    assert!(matches!(
        orgs::move_member(db, user.id, home.id, other_unit.id, now).await,
        Err(OrgError::NotFound)
    ));
}

// ---------------------------------------------------------------------------------------------
// Choosing the organization per request

#[tokio::test]
async fn an_app_without_branches_never_sees_units() {
    let app = TestApp::new().await;
    let session = signed_in(&app, "owner@example.com").await;
    let current = app.get("/auth/organizations/current", Some(&session)).await;
    assert_eq!(current.status, StatusCode::OK, "{}", current.text);
    assert_eq!(current.json["organization"]["name"], "My Organization");
    assert!(current.json.get("unit").is_none(), "{}", current.text);
    let list = app.get("/auth/organizations", Some(&session)).await;
    assert!(!list.text.contains("unit"), "{}", list.text);
    let sign_in = app.sign_in("owner@example.com", PASSWORD, None).await;
    assert!(!sign_in.text.contains("unit"), "{}", sign_in.text);
}

#[tokio::test]
async fn the_organization_header_is_checked() {
    let app = TestApp::new().await;
    let session = signed_in(&app, "owner@example.com").await;
    let org_id = my_organization_id(&app, &session).await;

    let implicit = get_with(&app, "/app/scope", Some(&session), None).await;
    assert_eq!(implicit.json["organization_id"], org_id);
    let explicit = get_with(&app, "/app/scope", Some(&session), Some(&org_id)).await;
    assert_eq!(explicit.json["organization_id"], org_id);

    let stranger = get_with(
        &app,
        "/app/scope",
        Some(&session),
        Some(&Uuid::now_v7().to_string()),
    )
    .await;
    assert_eq!(stranger.status, StatusCode::NOT_FOUND);
    assert_eq!(stranger.error_code(), "organization_not_found");
    let garbage = get_with(&app, "/app/scope", Some(&session), Some("acme")).await;
    assert_eq!(garbage.status, StatusCode::BAD_REQUEST);
    assert_eq!(garbage.error_code(), "invalid_organization");

    let anonymous = get_with(&app, "/app/scope", None, Some(&org_id)).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.error_code(), "unauthenticated");
    let error: &Value = &anonymous.json["error"];
    assert_eq!(error["request_id"], anonymous.request_id());
    // A signed-out session no longer works.
    app.sign_out(Some(&session)).await;
    assert_eq!(
        app.get("/app/scope", Some(&session)).await.error_code(),
        "unauthenticated"
    );
}

#[tokio::test]
async fn expired_sessions_are_not_accepted() {
    let app = TestApp::new().await;
    let session = signed_in(&app, "owner@example.com").await;
    assert_eq!(
        app.get("/app/scope", Some(&session)).await.status,
        StatusCode::OK
    );
    app.clock.advance(app.auth.config().session_ttl);
    assert_eq!(
        app.get("/app/scope", Some(&session)).await.error_code(),
        "unauthenticated"
    );
}

#[cfg(not(feature = "multi-org"))]
#[tokio::test]
async fn without_multi_org_a_second_organization_returns_409() {
    let app = TestApp::new().await;
    let session = signed_in(&app, "owner@example.com").await;
    let list = app.get("/auth/organizations", Some(&session)).await;
    assert_eq!(list.json["single_organization"], true);

    let response = app
        .post(
            "/auth/organizations",
            json!({ "name": "Second Company", "slug": "second-company" }),
            Some(&session),
        )
        .await;
    assert_eq!(response.status, StatusCode::CONFLICT);
    assert_eq!(response.error_code(), "single_organization");
    assert_eq!(count::<organization::Entity>(app.db()).await, 1);
    assert!(matches!(
        orgs::create_organization(
            app.db(),
            "Library Co",
            "library-co",
            None,
            chrono::Utc::now()
        )
        .await,
        Err(OrgError::SingleOrganization)
    ));
}

#[cfg(feature = "multi-org")]
#[tokio::test]
async fn with_multi_org_users_belong_to_several_and_choose_per_request() {
    let app = TestApp::new().await;
    let owner = signed_in(&app, "owner@example.com").await;
    let first_org = my_organization_id(&app, &owner).await;

    let created = app
        .post(
            "/auth/organizations",
            json!({ "name": "Second Company", "slug": "second-company" }),
            Some(&owner),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let second_org = created.json["id"].as_str().unwrap().to_owned();

    let list = app.get("/auth/organizations", Some(&owner)).await;
    assert_eq!(list.json["single_organization"], false);
    let slugs: Vec<&str> = list.json["organizations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["slug"].as_str().unwrap())
        .collect();
    assert_eq!(slugs, ["my-organization", "second-company"]);

    // Two organizations: the request must say which one.
    let ambiguous = app.get("/app/scope", Some(&owner)).await;
    assert_eq!(ambiguous.status, StatusCode::BAD_REQUEST);
    assert_eq!(ambiguous.error_code(), "organization_required");
    let first = get_with(&app, "/app/scope", Some(&owner), Some(&first_org)).await;
    let second = get_with(&app, "/app/scope", Some(&owner), Some(&second_org)).await;
    assert_eq!(first.json["organization_id"], first_org);
    assert_eq!(second.json["organization_id"], second_org);
    assert_ne!(
        first.json["unit_id"], second.json["unit_id"],
        "each organization has its own head office"
    );
    let current = get_with(
        &app,
        "/auth/organizations/current",
        Some(&owner),
        Some(&second_org),
    )
    .await;
    assert_eq!(current.json["organization"]["slug"], "second-company");

    // Each organization got its own Head Office unit.
    let units = unit::Entity::find().all(app.db()).await.unwrap();
    assert_eq!(units.len(), 2);
    assert!(units.iter().all(|u| u.name == "Head Office"));

    // Someone else cannot pick the second organization.
    let other = signed_in(&app, "other@example.com").await;
    let denied = get_with(&app, "/app/scope", Some(&other), Some(&second_org)).await;
    assert_eq!(denied.error_code(), "organization_not_found");

    let taken = app
        .post(
            "/auth/organizations",
            json!({ "name": "Copy", "slug": "second-company" }),
            Some(&other),
        )
        .await;
    assert_eq!(taken.status, StatusCode::CONFLICT);
    assert_eq!(taken.error_code(), "slug_taken");
    let invalid = app
        .post(
            "/auth/organizations",
            json!({ "name": "Bad Slug", "slug": "Bad Slug" }),
            Some(&other),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn creating_an_organization_needs_a_session() {
    let app = TestApp::new().await;
    let response = app
        .post(
            "/auth/organizations",
            json!({ "name": "Anon Co", "slug": "anon-co" }),
            None,
        )
        .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(response.error_code(), "unauthenticated");
}
