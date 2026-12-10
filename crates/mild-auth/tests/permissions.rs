//! Roles, permission codes, the Principal and RequirePermission.

mod common;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::{TestApp, app_routes, fixture, id, send, signed_in, test_config, test_db};
use mild_auth::entity::{membership, organization, role, unit, user};
use mild_auth::organization::{self as orgs, OrgError};
use mild_auth::permission::{ALL, OWNER_ROLE};
use mild_auth::{AutoJoin, Principal};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const PASSWORD: &str = "Correct-Horse-9";

// ---------------------------------------------------------------------------------------------
// The done criteria

#[tokio::test]
async fn a_role_in_branch_a_gets_403_in_branch_b() {
    let f = fixture().await;
    let book = |unit: &str| format!("/app/units/{unit}/bookings");

    let in_a = send(&f.app, "POST", &book(&f.branch_a), &f.staff, None, None).await;
    assert_eq!(in_a.status, StatusCode::OK, "{}", in_a.text);
    assert_eq!(in_a.json["created_in"], f.branch_a);

    for unit in [&f.branch_b, &f.head_office] {
        let denied = send(&f.app, "POST", &book(unit), &f.staff, None, None).await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.text);
        assert_eq!(denied.error_code(), "forbidden");
        assert_eq!(
            denied.json["error"]["details"]["permission"],
            "bookings:create"
        );
        assert_eq!(denied.json["error"]["request_id"], denied.request_id());
    }

    // Same rule when the unit comes from the header, or from the member's own unit.
    let own_unit = send(&f.app, "POST", "/app/bookings", &f.staff, None, None).await;
    assert_eq!(own_unit.json["created_in"], f.branch_a);
    let header_b = send(
        &f.app,
        "POST",
        "/app/bookings",
        &f.staff,
        None,
        Some(&f.branch_b),
    )
    .await;
    assert_eq!(header_b.error_code(), "forbidden");
    let header_a = send(
        &f.app,
        "POST",
        "/app/bookings",
        &f.staff,
        None,
        Some(&f.branch_a),
    )
    .await;
    assert_eq!(header_a.status, StatusCode::OK);

    // Codes the role does not have are refused even in Branch A.
    let delete = send(
        &f.app,
        "GET",
        &format!("/app/units/{}/check?code=bookings:delete", f.branch_a),
        &f.staff,
        None,
        None,
    )
    .await;
    assert_eq!(delete.error_code(), "forbidden");
    let read = send(
        &f.app,
        "GET",
        &format!("/app/units/{}/check?code=bookings:read", f.branch_a),
        &f.staff,
        None,
        None,
    )
    .await;
    assert_eq!(read.status, StatusCode::OK);
}

#[tokio::test]
async fn the_owner_passes_every_check() {
    let f = fixture().await;
    let codes = [
        "bookings:create",
        "bookings:delete",
        "reports:export",
        "invoices:approve",
        "anything:else",
        "units:create",
        "roles:create",
        "roles:update",
        "members:update",
    ];
    for unit in [&f.head_office, &f.branch_a, &f.branch_b] {
        let booked = send(
            &f.app,
            "POST",
            &format!("/app/units/{unit}/bookings"),
            &f.owner,
            None,
            None,
        )
        .await;
        assert_eq!(booked.status, StatusCode::OK, "{}", booked.text);
        for code in codes {
            let check = send(
                &f.app,
                "GET",
                &format!("/app/units/{unit}/check?code={code}"),
                &f.owner,
                None,
                None,
            )
            .await;
            assert_eq!(
                check.status,
                StatusCode::OK,
                "{code} in {unit}: {}",
                check.text
            );
        }
    }
    let current = send(
        &f.app,
        "GET",
        "/auth/organizations/current",
        &f.owner,
        None,
        Some(&f.branch_b),
    )
    .await;
    assert_eq!(current.json["permissions"], json!(["*:*"]));
    assert_eq!(current.json["role"]["name"], "Owner");
    assert_eq!(current.json["unit"]["name"], "Branch B");
}

// ---------------------------------------------------------------------------------------------
// The Principal

#[tokio::test]
async fn the_layer_puts_the_principal_into_the_request_extensions() {
    let f = fixture().await;
    let staff = send(&f.app, "GET", "/app/principal", &f.staff, None, None).await;
    assert_eq!(staff.status, StatusCode::OK, "{}", staff.text);
    assert_eq!(
        staff.json,
        json!({
            "user": "staff@example.com",
            "organization": "My Organization",
            "unit": "Branch A",
            "permissions": ["bookings:create", "bookings:read"],
        })
    );
    // In Branch B the staff member holds nothing there.
    let in_b = send(
        &f.app,
        "GET",
        "/app/principal",
        &f.staff,
        None,
        Some(&f.branch_b),
    )
    .await;
    assert_eq!(in_b.json["unit"], "Branch B");
    assert_eq!(in_b.json["permissions"], json!([]));
}

#[tokio::test]
async fn the_unit_is_checked_against_the_organization() {
    let f = fixture().await;
    let garbage = send(
        &f.app,
        "POST",
        "/app/units/not-a-uuid/bookings",
        &f.staff,
        None,
        None,
    )
    .await;
    assert_eq!(garbage.status, StatusCode::BAD_REQUEST);
    assert_eq!(garbage.error_code(), "invalid_unit");
    let unknown = send(
        &f.app,
        "POST",
        &format!("/app/units/{}/bookings", Uuid::now_v7()),
        &f.staff,
        None,
        None,
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.error_code(), "unit_not_found");

    // A unit of another organization (written directly) is not reachable, even for the owner.
    let now = chrono::Utc::now();
    let other = organization::ActiveModel {
        id: Set(Uuid::now_v7()),
        name: Set("Other".into()),
        slug: Set("other".into()),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(f.app.db())
    .await
    .unwrap();
    let foreign = orgs::create_unit(f.app.db(), other.id, "Foreign Branch", "branch", now)
        .await
        .unwrap();
    let response = send(
        &f.app,
        "POST",
        &format!("/app/units/{}/bookings", foreign.id),
        &f.owner,
        None,
        None,
    )
    .await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.error_code(), "organization_not_found");

    let anonymous = f
        .app
        .request(
            Request::post(format!("/app/units/{}/bookings", f.branch_a))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.error_code(), "unauthenticated");
}

#[tokio::test]
async fn the_path_is_respected_when_the_layer_runs_before_routing() {
    let f = fixture().await;
    // `.layer()` instead of `.route_layer()`: the layer cannot see path parameters, the
    // extractor still does.
    let app: Router = app_routes().layer(mild_auth::layer(&f.app.auth));
    let call = |unit: String| {
        Request::post(format!("/app/units/{unit}/bookings"))
            .header(header::COOKIE, format!("mild_session={}", f.staff))
            .body(Body::empty())
            .unwrap()
    };
    let a = app.clone().oneshot(call(f.branch_a.clone())).await.unwrap();
    assert_eq!(a.status(), StatusCode::OK);
    let b = app.oneshot(call(f.branch_b.clone())).await.unwrap();
    assert_eq!(b.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn without_the_layer_the_extractor_reports_a_server_error() {
    let f = fixture().await;
    let app: Router = app_routes(); // no layer
    let response = app
        .oneshot(
            Request::get("/app/scope")
                .header(header::COOKIE, format!("mild_session={}", f.owner))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["error"]["code"], "internal_error");
    assert!(
        !body.to_string().contains("layer"),
        "details stay in the log"
    );
}

#[tokio::test]
async fn principal_helpers() {
    let f = fixture().await;
    let response = send(&f.app, "GET", "/app/scope", &f.staff, None, None).await;
    assert_eq!(response.json["unit_id"], f.branch_a);
    assert_eq!(response.json["organization_id"], f.org);
    // Principal is Clone + Debug for use in the app's own code.
    fn assert_traits<T: Clone + std::fmt::Debug + Send + Sync>() {}
    assert_traits::<Principal>();
}

// ---------------------------------------------------------------------------------------------
// Roles

#[tokio::test]
async fn permission_codes_are_validated_when_a_role_is_saved() {
    let f = fixture().await;
    let roles = format!("/auth/organizations/{}/roles", f.org);
    for bad in [
        "Bookings:Create",
        "bookings",
        "bookings:create:now",
        "*:create",
        "bookings:**",
        "book ings:create",
        "",
    ] {
        let response = f
            .app
            .post(
                &roles,
                json!({ "name": "Bad Role", "permissions": ["reports:read", bad] }),
                Some(&f.owner),
            )
            .await;
        assert_eq!(
            response.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad:?}: {}",
            response.text
        );
        assert_eq!(
            response.json["error"]["details"]["fields"]["permissions"][0]["code"],
            "invalid_permission"
        );
    }
    let update = f
        .app
        .request(
            Request::put(format!("{roles}/{}", f.staff_role))
                .header(header::COOKIE, format!("mild_session={}", f.owner))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "Branch Staff", "permissions": ["Bookings:create"] })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(update.status, StatusCode::UNPROCESSABLE_ENTITY);

    // The library validates too, not only the HTTP route.
    let org = Uuid::parse_str(&f.org).unwrap();
    assert!(matches!(
        orgs::create_role(f.app.db(), org, "Library Role", &["Bad:Code".to_owned()], false, chrono::Utc::now()).await,
        Err(OrgError::InvalidPermission(code)) if code == "Bad:Code"
    ));
    let ok = orgs::create_role(
        f.app.db(),
        org,
        "Auditor",
        &[
            "reports:read".into(),
            "reports:read".into(),
            "audit_log:export".into(),
        ],
        false,
        chrono::Utc::now(),
    )
    .await
    .unwrap();
    assert_eq!(
        orgs::role_permissions(f.app.db(), ok.id)
            .await
            .unwrap()
            .iter()
            .collect::<Vec<_>>(),
        ["audit_log:export", "reports:read"]
    );

    let listed = f.app.get(&roles, Some(&f.owner)).await;
    let names: Vec<&str> = listed
        .json
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Auditor", "Branch Staff", "Owner"]);
}

#[tokio::test]
async fn the_owner_role_is_locked() {
    let f = fixture().await;
    let owner_role = role::Entity::find()
        .filter(role::Column::Name.eq(OWNER_ROLE))
        .one(f.app.db())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        orgs::role_permissions(f.app.db(), owner_role.id)
            .await
            .unwrap()
            .iter()
            .collect::<Vec<_>>(),
        [ALL]
    );
    let response = send(
        &f.app,
        "PUT",
        &format!("/auth/organizations/{}/roles/{}", f.org, owner_role.id),
        &f.owner,
        Some(json!({ "name": "Owner", "permissions": ["bookings:read"] })),
        None,
    )
    .await;
    assert_eq!(response.status, StatusCode::CONFLICT);
    assert_eq!(response.error_code(), "owner_role_locked");
}

#[tokio::test]
async fn nobody_hands_out_more_than_they_hold() {
    let f = fixture().await;
    // Give the staff role the right to manage roles and members, in Branch A.
    let roles = format!("/auth/organizations/{}/roles", f.org);
    let upgraded = send(
        &f.app,
        "PUT",
        &format!("{roles}/{}", f.staff_role),
        &f.owner,
        Some(json!({ "name": "Branch Staff", "permissions": ["bookings:create", "bookings:read", "roles:create", "members:create", "members:update"] })),
        None,
    )
    .await;
    assert_eq!(upgraded.status, StatusCode::OK, "{}", upgraded.text);

    // Roles can only contain codes the creator holds.
    let sneaky = f
        .app
        .post(
            &roles,
            json!({ "name": "Sneaky", "permissions": ["*:*"] }),
            Some(&f.staff),
        )
        .await;
    assert_eq!(sneaky.status, StatusCode::FORBIDDEN);
    assert_eq!(sneaky.json["error"]["details"]["permission"], "*:*");
    let reports = f
        .app
        .post(
            &roles,
            json!({ "name": "Reports", "permissions": ["reports:export"] }),
            Some(&f.staff),
        )
        .await;
    assert_eq!(reports.status, StatusCode::FORBIDDEN);
    let helper = f
        .app
        .post(
            &roles,
            json!({ "name": "Helper", "permissions": ["bookings:read"] }),
            Some(&f.staff),
        )
        .await;
    assert_eq!(helper.status, StatusCode::CREATED, "{}", helper.text);

    // Members: not with the owner role, not in Branch B, not the owner, not oneself.
    let owner_role = role::Entity::find()
        .filter(role::Column::Name.eq(OWNER_ROLE))
        .one(f.app.db())
        .await
        .unwrap()
        .unwrap();
    f.app.sign_up_verified("new@example.com", PASSWORD).await;
    let members = format!("/auth/organizations/{}/members", f.org);
    let as_owner = f
        .app
        .post(
            &members,
            json!({ "email": "new@example.com", "role_id": owner_role.id, "unit_id": f.branch_a }),
            Some(&f.staff),
        )
        .await;
    assert_eq!(as_owner.status, StatusCode::FORBIDDEN);
    let in_b = f
        .app
        .post(
            &members,
            json!({ "email": "new@example.com", "unit_id": f.branch_b }),
            Some(&f.staff),
        )
        .await;
    assert_eq!(in_b.status, StatusCode::FORBIDDEN);
    let ok = f
        .app
        .post(
            &members,
            json!({ "email": "new@example.com", "role_id": id(&helper), "unit_id": f.branch_a }),
            Some(&f.staff),
        )
        .await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", ok.text);

    let owner_user = user::Entity::find()
        .filter(user::Column::Email.eq("owner@example.com"))
        .one(f.app.db())
        .await
        .unwrap()
        .unwrap();
    let demote = send(
        &f.app,
        "PUT",
        &format!("{members}/{}", owner_user.id),
        &f.staff,
        Some(json!({ "role_id": id(&helper) })),
        None,
    )
    .await;
    assert_eq!(demote.status, StatusCode::FORBIDDEN, "{}", demote.text);
    let staff_user = user::Entity::find()
        .filter(user::Column::Email.eq("staff@example.com"))
        .one(f.app.db())
        .await
        .unwrap()
        .unwrap();
    let myself = send(
        &f.app,
        "PUT",
        &format!("{members}/{}", staff_user.id),
        &f.staff,
        Some(json!({ "unit_id": f.branch_b })),
        None,
    )
    .await;
    assert_eq!(myself.status, StatusCode::CONFLICT);
    assert_eq!(myself.error_code(), "cannot_change_self");

    // The owner can move the staff member to Branch B; their role then applies there.
    let moved = send(
        &f.app,
        "PUT",
        &format!("{members}/{}", staff_user.id),
        &f.owner,
        Some(json!({ "unit_id": f.branch_b })),
        None,
    )
    .await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.text);
    assert_eq!(
        send(
            &f.app,
            "POST",
            &format!("/app/units/{}/bookings", f.branch_b),
            &f.staff,
            None,
            None
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        send(
            &f.app,
            "POST",
            &format!("/app/units/{}/bookings", f.branch_a),
            &f.staff,
            None,
            None
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn admin_routes_need_their_permissions() {
    let f = fixture().await;
    let org = &f.org;
    let cases = [
        (
            "POST",
            format!("/auth/organizations/{org}/units"),
            Some(json!({ "name": "Branch C", "kind": "branch" })),
            "units:create",
        ),
        (
            "GET",
            format!("/auth/organizations/{org}/roles"),
            None,
            "roles:read",
        ),
        (
            "POST",
            format!("/auth/organizations/{org}/roles"),
            Some(json!({ "name": "X Role", "permissions": [] })),
            "roles:create",
        ),
        (
            "GET",
            format!("/auth/organizations/{org}/members"),
            None,
            "members:read",
        ),
    ];
    for (method, path, body, code) in cases {
        let staff = send(&f.app, method, &path, &f.staff, body.clone(), None).await;
        assert_eq!(
            staff.status,
            StatusCode::FORBIDDEN,
            "{method} {path}: {}",
            staff.text
        );
        assert_eq!(staff.json["error"]["details"]["permission"], code);
        let owner = send(&f.app, method, &path, &f.owner, body, None).await;
        assert!(owner.status.is_success(), "{method} {path}: {}", owner.text);
    }
    // Listing units only needs membership.
    assert_eq!(
        f.app
            .get(&format!("/auth/organizations/{org}/units"), Some(&f.staff))
            .await
            .status,
        StatusCode::OK
    );
}

// ---------------------------------------------------------------------------------------------
// Seeding and joining

#[tokio::test]
async fn the_first_user_is_the_owner() {
    let app = TestApp::new().await;
    app.sign_up("first@example.com", PASSWORD).await;
    let membership = membership::Entity::find()
        .one(app.db())
        .await
        .unwrap()
        .unwrap();
    let role = role::Entity::find_by_id(membership.role_id.unwrap())
        .one(app.db())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(role.name, OWNER_ROLE);
    // setup again changes nothing.
    app.auth.setup().await.unwrap();
    assert_eq!(role::Entity::find().all(app.db()).await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_database_from_before_roles_gets_its_owner_on_setup() {
    let db = test_db().await;
    let now = chrono::Utc::now();
    // Organization, unit and a role-less membership as they were before roles existed.
    let org = organization::ActiveModel {
        id: Set(Uuid::now_v7()),
        name: Set("Legacy".into()),
        slug: Set("legacy".into()),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    let head = unit::ActiveModel {
        id: Set(Uuid::now_v7()),
        organization_id: Set(org.id),
        name: Set("Head Office".into()),
        kind: Set("head_office".into()),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    let app = TestApp::with_db(test_config(), db.clone());
    // Written directly: a sign-up would already make this first user the owner.
    let user = user::ActiveModel {
        id: Set(Uuid::now_v7()),
        email: Set("legacy@example.com".into()),
        email_verified_at: Set(Some(now)),
        name: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    let membership = membership::ActiveModel {
        id: Set(Uuid::now_v7()),
        user_id: Set(user.id),
        organization_id: Set(org.id),
        unit_id: Set(head.id),
        role_id: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    assert!(membership.role_id.is_none());

    app.auth.setup().await.unwrap();
    let membership = membership::Entity::find_by_id(membership.id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let role = role::Entity::find_by_id(membership.role_id.unwrap())
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(role.name, OWNER_ROLE);
}

#[tokio::test]
async fn by_default_only_the_first_user_joins() {
    let app = TestApp::new().await;
    signed_in(&app, "first@example.com").await;
    let second = signed_in(&app, "second@example.com").await;
    assert_eq!(
        app.get("/app/scope", Some(&second)).await.error_code(),
        "no_organization"
    );
}

#[tokio::test]
async fn auto_join_every_user_adds_members_without_permissions() {
    let mut config = test_config();
    config.auto_join = AutoJoin::EveryUser;
    let app = TestApp::with_config(config).await;
    let first = signed_in(&app, "first@example.com").await;
    let second = signed_in(&app, "second@example.com").await;

    let scope = app.get("/app/scope", Some(&second)).await;
    assert_eq!(scope.status, StatusCode::OK, "{}", scope.text);
    assert_eq!(scope.json["permissions"], json!([]));
    assert_eq!(
        send(&app, "POST", "/app/bookings", &second, None, None)
            .await
            .error_code(),
        "forbidden"
    );
    assert_eq!(
        app.get("/app/scope", Some(&first)).await.json["permissions"],
        json!(["*:*"])
    );
    let memberships = membership::Entity::find().all(app.db()).await.unwrap();
    assert_eq!(memberships.len(), 2);
    assert_eq!(
        memberships.iter().filter(|m| m.role_id.is_none()).count(),
        1
    );
}
