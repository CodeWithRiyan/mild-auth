//! Plans: plan permissions, entitlements, grant/revoke and the plan part of the guard.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use chrono::Utc;
use common::{Fixture, NowPlus, fixture, send};
use mild_auth::clock::Clock;
use mild_auth::entity::entitlement;
use mild_auth::plan::{self, PlanError};
use sea_orm::EntityTrait;
use serde_json::json;
use uuid::Uuid;

fn org(f: &Fixture) -> Uuid {
    Uuid::parse_str(&f.org).unwrap()
}

async fn check(f: &Fixture, session: &str, unit: &str, code: &str) -> StatusCode {
    send(
        &f.app,
        "GET",
        &format!("/app/units/{unit}/check?code={code}"),
        session,
        None,
        None,
    )
    .await
    .status
}

/// Adds `codes` to the staff role ("Branch Staff", held in Branch A).
async fn give_staff(f: &Fixture, codes: &[&str]) {
    let mut all = vec!["bookings:create", "bookings:read"];
    all.extend_from_slice(codes);
    let response = send(
        &f.app,
        "PUT",
        &format!("/auth/organizations/{}/roles/{}", f.org, f.staff_role),
        &f.owner,
        Some(json!({ "name": "Branch Staff", "permissions": all })),
        None,
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
}

// ---------------------------------------------------------------------------------------------
// The done criteria

#[tokio::test]
async fn revoking_a_plan_removes_its_permissions_on_the_next_request() {
    let f = fixture().await;
    let auth = &f.app.auth;
    auth.set_plan_permissions("pro", &["reports:export"])
        .await
        .unwrap();
    give_staff(&f, &["reports:export"]).await;

    // The role has the code but the organization has no plan yet.
    let denied = send(
        &f.app,
        "GET",
        &format!("/app/units/{}/check?code=reports:export", f.branch_a),
        &f.staff,
        None,
        None,
    )
    .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(denied.error_code(), "forbidden");
    assert_eq!(
        denied.json["error"]["details"],
        json!({ "permission": "reports:export", "required_plans": ["pro"] })
    );
    assert_eq!(
        check(&f, &f.owner, &f.branch_a, "reports:export").await,
        StatusCode::FORBIDDEN,
        "plans bind the owner too"
    );

    auth.grant(org(&f), "pro", None).await.unwrap();
    assert_eq!(
        check(&f, &f.staff, &f.branch_a, "reports:export").await,
        StatusCode::OK
    );
    assert_eq!(
        check(&f, &f.owner, &f.branch_b, "reports:export").await,
        StatusCode::OK
    );
    let current = send(
        &f.app,
        "GET",
        "/auth/organizations/current",
        &f.staff,
        None,
        None,
    )
    .await;
    assert_eq!(current.json["plans"], json!(["pro"]));

    assert!(auth.revoke(org(&f), "pro").await.unwrap());
    // The very next request no longer has it.
    assert_eq!(
        check(&f, &f.staff, &f.branch_a, "reports:export").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        check(&f, &f.owner, &f.branch_a, "reports:export").await,
        StatusCode::FORBIDDEN
    );
    let current = send(
        &f.app,
        "GET",
        "/auth/organizations/current",
        &f.staff,
        None,
        None,
    )
    .await;
    assert_eq!(current.json["plans"], json!([]));
    // Still outside Branch A for the staff member, plan or not.
    auth.grant(org(&f), "pro", None).await.unwrap();
    assert_eq!(
        check(&f, &f.staff, &f.branch_b, "reports:export").await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn codes_that_belong_to_no_plan_are_unaffected() {
    let f = fixture().await;
    let auth = &f.app.auth;
    auth.set_plan_permissions("pro", &["reports:export", "analytics:*"])
        .await
        .unwrap();

    // No entitlement at all: everything outside the plans works as before.
    let booked = send(
        &f.app,
        "POST",
        &format!("/app/units/{}/bookings", f.branch_a),
        &f.staff,
        None,
        None,
    )
    .await;
    assert_eq!(booked.status, StatusCode::OK);
    for code in [
        "bookings:create",
        "bookings:read",
        "units:create",
        "anything:else",
    ] {
        assert_eq!(
            check(&f, &f.owner, &f.branch_b, code).await,
            StatusCode::OK,
            "{code}"
        );
    }
    let unit = f
        .app
        .post(
            &format!("/auth/organizations/{}/units", f.org),
            json!({ "name": "Branch C", "kind": "branch" }),
            Some(&f.owner),
        )
        .await;
    assert_eq!(unit.status, StatusCode::CREATED);

    // Granting and revoking a plan does not touch them either.
    auth.grant(org(&f), "pro", None).await.unwrap();
    auth.revoke(org(&f), "pro").await.unwrap();
    assert_eq!(
        check(&f, &f.staff, &f.branch_a, "bookings:create").await,
        StatusCode::OK
    );
    assert_eq!(
        check(&f, &f.staff, &f.branch_a, "bookings:read").await,
        StatusCode::OK
    );
}

// ---------------------------------------------------------------------------------------------
// Entitlements

#[tokio::test]
async fn an_entitlement_ends_at_until() {
    let f = fixture().await;
    let auth = &f.app.auth;
    auth.set_plan_permissions("pro", &["reports:export"])
        .await
        .unwrap();
    let hour = Duration::from_secs(3600);
    auth.grant(org(&f), "pro", Some(f.app.clock.now_plus(hour)))
        .await
        .unwrap();
    assert_eq!(
        check(&f, &f.owner, &f.head_office, "reports:export").await,
        StatusCode::OK
    );
    f.app.clock.advance(hour - Duration::from_secs(1));
    assert_eq!(
        check(&f, &f.owner, &f.head_office, "reports:export").await,
        StatusCode::OK
    );
    f.app.clock.advance(Duration::from_secs(1));
    assert_eq!(
        check(&f, &f.owner, &f.head_office, "reports:export").await,
        StatusCode::FORBIDDEN
    );
    assert!(!auth.revoke(org(&f), "pro").await.unwrap(), "already ended");

    assert!(matches!(
        auth.grant(org(&f), "pro", Some(f.app.clock.now())).await,
        Err(PlanError::EndsInPast)
    ));
}

#[tokio::test]
async fn granting_again_extends_and_revoked_plans_start_again() {
    let f = fixture().await;
    let auth = &f.app.auth;
    let day = Duration::from_secs(86_400);
    let first = auth
        .grant(org(&f), "pro", Some(f.app.clock.now_plus(day)))
        .await
        .unwrap();
    f.app.clock.advance(Duration::from_secs(60));
    let extended = auth
        .grant(org(&f), "pro", Some(f.app.clock.now_plus(day * 30)))
        .await
        .unwrap();
    assert_eq!(extended.starts_at, first.starts_at, "still the same period");
    assert_eq!(extended.ends_at, Some(f.app.clock.now_plus(day * 30)));

    auth.revoke(org(&f), "pro").await.unwrap();
    f.app.clock.advance(Duration::from_secs(60));
    let again = auth.grant(org(&f), "pro", None).await.unwrap();
    assert_eq!(again.starts_at, f.app.clock.now(), "a new period");
    assert_eq!(again.ends_at, None);
    let rows = entitlement::Entity::find().all(f.app.db()).await.unwrap();
    assert_eq!(rows.len(), 1, "one row per organization and plan");
}

#[tokio::test]
async fn any_plan_that_contains_the_code_unlocks_it() {
    let f = fixture().await;
    let auth = &f.app.auth;
    auth.set_plan_permissions("basic", &["reports:read"])
        .await
        .unwrap();
    auth.set_plan_permissions("pro", &["reports:read", "reports:export"])
        .await
        .unwrap();
    auth.grant(org(&f), "basic", None).await.unwrap();
    assert_eq!(
        check(&f, &f.owner, &f.head_office, "reports:read").await,
        StatusCode::OK
    );
    let export = send(
        &f.app,
        "GET",
        &format!("/app/units/{}/check?code=reports:export", f.head_office),
        &f.owner,
        None,
        None,
    )
    .await;
    assert_eq!(
        export.json["error"]["details"]["required_plans"],
        json!(["pro"])
    );

    // Changing the plan mapping applies on the next request too.
    auth.set_plan_permissions("basic", &["reports:read", "reports:export"])
        .await
        .unwrap();
    assert_eq!(
        check(&f, &f.owner, &f.head_office, "reports:export").await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn wildcards_in_plans_and_roles() {
    let f = fixture().await;
    let auth = &f.app.auth;
    // The plan unlocks every analytics action; the role holds every bookings action.
    auth.set_plan_permissions("pro", &["analytics:*", "bookings:export"])
        .await
        .unwrap();
    let role = f
        .app
        .post(
            &format!("/auth/organizations/{}/roles", f.org),
            json!({ "name": "Booking Lead", "permissions": ["bookings:*", "analytics:*"] }),
            Some(&f.owner),
        )
        .await;
    assert_eq!(role.status, StatusCode::CREATED, "{}", role.text);
    f.app
        .sign_up_verified("lead@example.com", common::FIXTURE_PASSWORD)
        .await;
    let added = f
        .app
        .post(
            &format!("/auth/organizations/{}/members", f.org),
            json!({ "email": "lead@example.com", "role_id": role.json["id"], "unit_id": f.branch_a }),
            Some(&f.owner),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.text);
    let lead = f
        .app
        .sign_in("lead@example.com", common::FIXTURE_PASSWORD, None)
        .await
        .session_token()
        .unwrap();

    for code in [
        "bookings:create",
        "bookings:delete",
        "bookings:anything_new",
    ] {
        assert_eq!(
            check(&f, &lead, &f.branch_a, code).await,
            StatusCode::OK,
            "{code}"
        );
    }
    assert_eq!(
        check(&f, &lead, &f.branch_a, "reports:read").await,
        StatusCode::FORBIDDEN,
        "other resources are not covered"
    );
    assert_eq!(
        check(&f, &lead, &f.branch_a, "bookings:export").await,
        StatusCode::FORBIDDEN,
        "in the pro plan"
    );
    assert_eq!(
        check(&f, &lead, &f.branch_a, "analytics:view").await,
        StatusCode::FORBIDDEN,
        "analytics:* is in pro"
    );
    auth.grant(org(&f), "pro", None).await.unwrap();
    assert_eq!(
        check(&f, &lead, &f.branch_a, "bookings:export").await,
        StatusCode::OK
    );
    assert_eq!(
        check(&f, &lead, &f.branch_a, "analytics:view").await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn plan_codes_and_plan_permissions_are_validated() {
    let f = fixture().await;
    let auth = &f.app.auth;
    for bad in ["Pro", "pro plan", "", "pro_1", "-pro"] {
        assert!(
            matches!(
                auth.set_plan_permissions(bad, &["reports:read"]).await,
                Err(PlanError::InvalidPlanCode(_))
            ),
            "{bad:?}"
        );
        assert!(
            matches!(
                auth.grant(org(&f), bad, None).await,
                Err(PlanError::InvalidPlanCode(_))
            ),
            "{bad:?}"
        );
        assert!(
            matches!(
                auth.revoke(org(&f), bad).await,
                Err(PlanError::InvalidPlanCode(_))
            ),
            "{bad:?}"
        );
    }
    for bad in ["*:*", "Reports:export", "reports", "*:export"] {
        assert!(
            matches!(auth.set_plan_permissions("pro", &[bad]).await, Err(PlanError::InvalidPermission(code)) if code == bad),
            "{bad:?}"
        );
    }
    assert!(matches!(
        auth.grant(Uuid::now_v7(), "pro", None).await,
        Err(PlanError::OrganizationNotFound)
    ));
    assert!(
        !auth.revoke(org(&f), "pro").await.unwrap(),
        "nothing to revoke"
    );

    auth.set_plan_permissions("enterprise-2", &["reports:export", "reports:export"])
        .await
        .unwrap();
    let codes: Vec<String> = plan::plan_permissions(f.app.db(), "enterprise-2")
        .await
        .unwrap()
        .iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(codes, ["reports:export"]);
    auth.set_plan_permissions::<&str>("enterprise-2", &[])
        .await
        .unwrap();
    assert!(
        plan::plan_permissions(f.app.db(), "enterprise-2")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn entitlements_belong_to_one_organization() {
    let f = fixture().await;
    let auth = &f.app.auth;
    let now = Utc::now();
    let other =
        mild_auth::organization::create_organization(f.app.db(), "Other Co", "other-co", None, now)
            .await;
    // Single-organization builds refuse a second organization; write one directly then.
    let other_id = match other {
        Ok(org) => org.id,
        Err(_) => {
            use sea_orm::{ActiveModelTrait, Set};
            mild_auth::entity::organization::ActiveModel {
                id: Set(Uuid::now_v7()),
                name: Set("Other Co".into()),
                slug: Set("other-co".into()),
                created_at: Set(now),
                updated_at: Set(now),
            }
            .insert(f.app.db())
            .await
            .unwrap()
            .id
        }
    };
    auth.grant(other_id, "pro", None).await.unwrap();
    let clock_now = f.app.clock.now();
    assert!(
        plan::active_plans(f.app.db(), org(&f), clock_now)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        plan::active_plans(f.app.db(), other_id, clock_now)
            .await
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>(),
        ["pro"]
    );
}

#[tokio::test]
async fn mapping_tables_have_timestamps() {
    use mild_auth::entity::{plan_permission, role_permission};
    let f = fixture().await;
    f.app
        .auth
        .set_plan_permissions("pro", &["reports:export"])
        .await
        .unwrap();
    let plan_row = plan_permission::Entity::find()
        .one(f.app.db())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(plan_row.created_at, f.app.clock.now());
    assert_eq!(plan_row.updated_at, f.app.clock.now());
    let role_rows = role_permission::Entity::find()
        .all(f.app.db())
        .await
        .unwrap();
    assert!(!role_rows.is_empty());
    assert!(role_rows.iter().all(|r| r.created_at == f.app.clock.now()));
}
