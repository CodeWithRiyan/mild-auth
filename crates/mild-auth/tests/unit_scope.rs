//! How far a role reaches (own unit, all units), role wildcards and timestamps, and the
//! database guarantee that a membership's role belongs to its organization.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::{FIXTURE_PASSWORD, Fixture, fixture, id, send};
use mild_auth::clock::Clock;
use mild_auth::entity::{membership, organization, role, user};
use mild_auth::organization::{self as orgs, OrgError};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, Set,
};
use serde_json::json;
use uuid::Uuid;

async fn make_role(f: &Fixture, name: &str, all_units: bool) -> String {
    let response = f
        .app
        .post(
            &format!("/auth/organizations/{}/roles", f.org),
            json!({ "name": name, "permissions": ["bookings:create"], "all_units": all_units }),
            Some(&f.owner),
        )
        .await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text);
    assert_eq!(response.json["all_units"], all_units);
    id(&response)
}

/// Signs up `email`, adds them to `unit` with `role` and signs them in.
async fn member(f: &Fixture, email: &str, unit: &str, role: &str) -> String {
    f.app.sign_up_verified(email, FIXTURE_PASSWORD).await;
    let added = f
        .app
        .post(
            &format!("/auth/organizations/{}/members", f.org),
            json!({ "email": email, "role_id": role, "unit_id": unit }),
            Some(&f.owner),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.text);
    f.app
        .sign_in(email, FIXTURE_PASSWORD, None)
        .await
        .session_token()
        .unwrap()
}

async fn can_book(f: &Fixture, session: &str, unit: &str) -> bool {
    let response = send(
        &f.app,
        "POST",
        &format!("/app/units/{unit}/bookings"),
        session,
        None,
        None,
    )
    .await;
    match response.status {
        StatusCode::OK => true,
        StatusCode::FORBIDDEN => false,
        other => panic!("unexpected {other}: {}", response.text),
    }
}

#[tokio::test]
async fn an_all_units_role_held_at_head_office_works_in_every_branch() {
    let f = fixture().await;
    let regional = make_role(&f, "Regional Manager", true).await;
    let clerk = make_role(&f, "Head Office Clerk", false).await;
    let manager = member(&f, "manager@example.com", &f.head_office, &regional).await;
    let office = member(&f, "clerk@example.com", &f.head_office, &clerk).await;

    for unit in [&f.head_office, &f.branch_a, &f.branch_b] {
        assert!(
            can_book(&f, &manager, unit).await,
            "all_units role at head office, unit {unit}"
        );
    }
    assert!(can_book(&f, &office, &f.head_office).await);
    assert!(
        !can_book(&f, &office, &f.branch_a).await,
        "not all_units: head office only"
    );
    assert!(!can_book(&f, &office, &f.branch_b).await);
}

#[tokio::test]
async fn all_units_only_widens_a_role_held_at_head_office() {
    let f = fixture().await;
    let regional = make_role(&f, "Regional Manager", true).await;
    let branch = member(&f, "branch-manager@example.com", &f.branch_a, &regional).await;
    assert!(can_book(&f, &branch, &f.branch_a).await);
    assert!(
        !can_book(&f, &branch, &f.branch_b).await,
        "held in a branch: that branch only"
    );
    assert!(!can_book(&f, &branch, &f.head_office).await);
}

#[tokio::test]
async fn only_someone_who_reaches_every_unit_can_set_all_units() {
    let f = fixture().await;
    // The staff role may create roles, but only reaches Branch A.
    let upgraded = send(
        &f.app,
        "PUT",
        &format!("/auth/organizations/{}/roles/{}", f.org, f.staff_role),
        &f.owner,
        Some(json!({ "name": "Branch Staff", "permissions": ["bookings:create", "roles:create", "roles:update"] })),
        None,
    )
    .await;
    assert_eq!(upgraded.status, StatusCode::OK, "{}", upgraded.text);
    let roles = format!("/auth/organizations/{}/roles", f.org);
    let wide = f
        .app
        .post(
            &roles,
            json!({ "name": "Wide", "permissions": ["bookings:create"], "all_units": true }),
            Some(&f.staff),
        )
        .await;
    assert_eq!(wide.status, StatusCode::FORBIDDEN);
    assert_eq!(wide.json["error"]["details"]["field"], "all_units");
    let narrow = f
        .app
        .post(
            &roles,
            json!({ "name": "Narrow", "permissions": ["bookings:create"] }),
            Some(&f.staff),
        )
        .await;
    assert_eq!(narrow.status, StatusCode::CREATED);
    assert_eq!(narrow.json["all_units"], false, "defaults to false");
    let widen = send(
        &f.app,
        "PUT",
        &format!("{roles}/{}", id(&narrow)),
        &f.staff,
        Some(json!({ "name": "Narrow", "permissions": ["bookings:create"], "all_units": true })),
        None,
    )
    .await;
    assert_eq!(widen.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_resource_wildcard_role() {
    let f = fixture().await;
    let response = f
        .app
        .post(
            &format!("/auth/organizations/{}/roles", f.org),
            json!({ "name": "Booking Lead", "permissions": ["bookings:*"] }),
            Some(&f.owner),
        )
        .await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text);
    assert_eq!(response.json["permissions"], json!(["bookings:*"]));
    let lead = member(&f, "lead@example.com", &f.branch_a, &id(&response)).await;
    for code in ["bookings:create", "bookings:read", "bookings:delete"] {
        let check = send(
            &f.app,
            "GET",
            &format!("/app/units/{}/check?code={code}", f.branch_a),
            &lead,
            None,
            None,
        )
        .await;
        assert_eq!(check.status, StatusCode::OK, "{code}");
    }
    let other = send(
        &f.app,
        "GET",
        &format!("/app/units/{}/check?code=invoices:read", f.branch_a),
        &lead,
        None,
        None,
    )
    .await;
    assert_eq!(other.status, StatusCode::FORBIDDEN);
    // Holding bookings:create is not enough to hand out bookings:*.
    let staff_try = f
        .app
        .post(
            &format!("/auth/organizations/{}/roles", f.org),
            json!({ "name": "Copy", "permissions": ["bookings:*"] }),
            Some(&f.staff),
        )
        .await;
    assert_eq!(staff_try.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn roles_have_timestamps() {
    let f = fixture().await;
    let created_at = f.app.clock.now();
    let role_id = Uuid::parse_str(&f.staff_role).unwrap();
    let role = role::Entity::find_by_id(role_id)
        .one(f.app.db())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(role.created_at, created_at);
    assert_eq!(role.updated_at, created_at);

    f.app.clock.advance(Duration::from_secs(60));
    let updated = send(
        &f.app,
        "PUT",
        &format!("/auth/organizations/{}/roles/{}", f.org, f.staff_role),
        &f.owner,
        Some(json!({ "name": "Branch Staff", "permissions": ["bookings:read"] })),
        None,
    )
    .await;
    assert_eq!(updated.status, StatusCode::OK);
    let role = role::Entity::find_by_id(role_id)
        .one(f.app.db())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(role.created_at, created_at);
    assert_eq!(role.updated_at, f.app.clock.now());
}

#[tokio::test]
async fn a_membership_role_must_belong_to_the_membership_organization() {
    let f = fixture().await;
    let db = f.app.db();
    let now = chrono::Utc::now();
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
    let foreign_role = orgs::create_role(
        db,
        other.id,
        "Foreign",
        &["bookings:create".to_owned()],
        false,
        now,
    )
    .await
    .unwrap();
    let home = Uuid::parse_str(&f.org).unwrap();
    let staff = user::Entity::find()
        .filter(user::Column::Email.eq("staff@example.com"))
        .one(db)
        .await
        .unwrap()
        .unwrap();

    // The library refuses it on every database...
    assert!(matches!(
        orgs::set_member_role(db, staff.id, home, Some(foreign_role.id), now).await,
        Err(OrgError::NotFound)
    ));
    let newcomer = user::ActiveModel {
        id: Set(Uuid::now_v7()),
        email: Set("newcomer@example.com".into()),
        email_verified_at: Set(None),
        name: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await
    .unwrap();
    assert!(matches!(
        orgs::add_member(db, newcomer.id, home, None, Some(foreign_role.id), now).await,
        Err(OrgError::NotFound)
    ));

    // ...and on PostgreSQL the database refuses it as well, even when written directly.
    let membership = membership::Entity::find()
        .filter(membership::Column::UserId.eq(staff.id))
        .one(db)
        .await
        .unwrap()
        .unwrap();
    let mut crossed: membership::ActiveModel = membership.into();
    crossed.role_id = Set(Some(foreign_role.id));
    let written = crossed.update(db).await;
    match db.get_database_backend() {
        DbBackend::Postgres => assert!(
            written.is_err(),
            "PostgreSQL must reject a role of another organization"
        ),
        _ => assert!(written.is_ok(), "SQLite has only the code check"),
    }
}
