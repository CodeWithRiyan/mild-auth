//! Operator routes: plans, entitlements and signing keys over HTTP.

mod common;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{Fixture, TEST_ADMIN_TOKEN, TestResponse, fixture, send, test_config};
use serde_json::{Value, json};
use tower::ServiceExt;

/// The app of the fixture plus the admin routes.
fn admin_app(f: &Fixture) -> Router {
    f.app
        .app
        .clone()
        .merge(mild_auth::admin_router(&f.app.auth))
}

async fn admin(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> TestResponse {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let body = match body {
        Some(json) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    let json = serde_json::from_str(&text).unwrap_or(Value::Null);
    TestResponse {
        status,
        headers,
        text,
        json,
    }
}

#[tokio::test]
async fn admin_routes_need_the_operator_token() {
    let f = fixture().await;
    let app = admin_app(&f);
    for token in [None, Some("wrong"), Some("")] {
        let response = admin(&app, Method::GET, "/admin/plans", token, None).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{token:?}");
        assert_eq!(response.error_code(), "invalid_admin_token");
        assert_eq!(response.headers[header::WWW_AUTHENTICATE], "Bearer");
    }
    // The owner's session cookie is not enough.
    let with_cookie = app
        .clone()
        .oneshot(
            Request::get("/admin/plans")
                .header(header::COOKIE, format!("mild_session={}", f.owner))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(with_cookie.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        admin(
            &app,
            Method::GET,
            "/admin/plans",
            Some(TEST_ADMIN_TOKEN),
            None
        )
        .await
        .status,
        StatusCode::OK
    );

    // Without a configured token, nothing gets in.
    let mut config = test_config();
    config.admin_token = None;
    let locked = common::TestApp::with_db(config, f.app.db().clone());
    let locked_app = locked
        .app
        .clone()
        .merge(mild_auth::admin_router(&locked.auth));
    assert_eq!(
        admin(
            &locked_app,
            Method::GET,
            "/admin/plans",
            Some(TEST_ADMIN_TOKEN),
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn plans_and_entitlements_over_http() {
    let f = fixture().await;
    let app = admin_app(&f);
    let token = Some(TEST_ADMIN_TOKEN);

    let set = admin(
        &app,
        Method::PUT,
        "/admin/plans/pro",
        token,
        Some(json!({ "permissions": ["reports:export", "analytics:*"] })),
    )
    .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.text);
    assert_eq!(
        set.json,
        json!({ "plan_code": "pro", "permissions": ["analytics:*", "reports:export"] })
    );
    let bad_code = admin(
        &app,
        Method::PUT,
        "/admin/plans/Pro",
        token,
        Some(json!({ "permissions": [] })),
    )
    .await;
    assert_eq!(bad_code.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        bad_code.json["error"]["details"]["fields"]["plan_code"][0]["code"],
        "invalid_plan_code"
    );
    let bad_perm = admin(
        &app,
        Method::PUT,
        "/admin/plans/pro",
        token,
        Some(json!({ "permissions": ["*:*"] })),
    )
    .await;
    assert_eq!(
        bad_perm.json["error"]["details"]["fields"]["permissions"][0]["code"],
        "invalid_permission"
    );
    let plans = admin(&app, Method::GET, "/admin/plans", token, None).await;
    assert_eq!(
        plans.json,
        json!([{ "plan_code": "pro", "permissions": ["analytics:*", "reports:export"] }])
    );

    // Without the plan the owner cannot export; the operator grants it, then revokes it.
    let check = format!("/app/units/{}/check?code=reports:export", f.head_office);
    assert_eq!(
        send(&f.app, "GET", &check, &f.owner, None, None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let entitlement = format!("/admin/organizations/{}/entitlements/pro", f.org);
    let granted = admin(
        &app,
        Method::PUT,
        &entitlement,
        token,
        Some(json!({ "until": null })),
    )
    .await;
    assert_eq!(granted.status, StatusCode::OK, "{}", granted.text);
    assert_eq!(granted.json["active"], true);
    assert_eq!(granted.json["ends_at"], Value::Null);
    assert_eq!(
        send(&f.app, "GET", &check, &f.owner, None, None)
            .await
            .status,
        StatusCode::OK
    );

    // Members can see their plans, not change them.
    let seen = f
        .app
        .get(
            &format!("/auth/organizations/{}/entitlements", f.org),
            Some(&f.staff),
        )
        .await;
    assert_eq!(seen.status, StatusCode::OK);
    assert_eq!(seen.json[0]["plan_code"], "pro");
    assert_eq!(seen.json[0]["active"], true);

    let revoked = admin(&app, Method::DELETE, &entitlement, token, None).await;
    assert_eq!(revoked.json, json!({ "revoked": true }));
    assert_eq!(
        send(&f.app, "GET", &check, &f.owner, None, None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let listed = admin(
        &app,
        Method::GET,
        &format!("/admin/organizations/{}/entitlements", f.org),
        token,
        None,
    )
    .await;
    assert_eq!(listed.json[0]["active"], false);

    let past = admin(
        &app,
        Method::PUT,
        &entitlement,
        token,
        Some(json!({ "until": "2000-01-01T00:00:00Z" })),
    )
    .await;
    assert_eq!(
        past.json["error"]["details"]["fields"]["until"][0]["code"],
        "in_the_past"
    );
    let unknown = admin(
        &app,
        Method::PUT,
        &format!(
            "/admin/organizations/{}/entitlements/pro",
            uuid::Uuid::now_v7()
        ),
        token,
        Some(json!({})),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn signing_keys_over_http() {
    let f = fixture().await;
    let app = admin_app(&f);
    let token = Some(TEST_ADMIN_TOKEN);
    let created = admin(&app, Method::POST, "/admin/signing-keys", token, None).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let kid = created.json["kid"].as_str().unwrap().to_owned();
    assert_eq!(created.json["algorithm"], "RS256");
    assert!(created.json.get("private_key").is_none());

    let listed = admin(&app, Method::GET, "/admin/signing-keys", token, None).await;
    assert_eq!(listed.json.as_array().unwrap().len(), 1);
    assert!(
        !listed.text.contains("v1:") && !listed.text.contains("v2:"),
        "no private key material"
    );
    let jwks = f.app.get("/.well-known/jwks.json", None).await;
    assert_eq!(jwks.json["keys"][0]["kid"], kid.as_str());

    let retired = admin(
        &app,
        Method::DELETE,
        &format!("/admin/signing-keys/{kid}"),
        token,
        None,
    )
    .await;
    assert_eq!(retired.json, json!({ "retired": true }));
    let again = admin(
        &app,
        Method::DELETE,
        &format!("/admin/signing-keys/{kid}"),
        token,
        None,
    )
    .await;
    assert_eq!(again.json, json!({ "retired": false }));
    // The JWKS makes a fresh key rather than publishing nothing.
    let jwks = f.app.get("/.well-known/jwks.json", None).await;
    assert_ne!(jwks.json["keys"][0]["kid"], kid.as_str());
}
