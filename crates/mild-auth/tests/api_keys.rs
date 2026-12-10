//! API keys `mild_<prefix>_<secret>`: only the prefix and a hash are stored; each key has
//! permission codes and an optional expiry; `layer()` accepts them as `Authorization: Bearer`.

mod common;

use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{Fixture, NowPlus, TestResponse, fixture, send};
use mild_auth::entity::{api_key, membership};
use mild_auth::token;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::{Value, json};
use tower::ServiceExt;

fn keys_path(f: &Fixture) -> String {
    format!("/auth/organizations/{}/api-keys", f.org)
}

async fn create_key(f: &Fixture, session: &str, body: Value) -> TestResponse {
    send(&f.app, "POST", &keys_path(f), session, Some(body), None).await
}

/// Creates a key and returns (key, id).
async fn new_key(f: &Fixture, session: &str, body: Value) -> (String, String) {
    let created = create_key(f, session, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    (
        created.json["key"].as_str().unwrap().to_owned(),
        created.json["api_key"]["id"].as_str().unwrap().to_owned(),
    )
}

async fn book(f: &Fixture, key: &str, unit: Option<&str>) -> TestResponse {
    let uri = match unit {
        Some(unit) => format!("/app/units/{unit}/bookings"),
        None => "/app/bookings".to_owned(),
    };
    f.app.bearer(Method::POST, &uri, key, None, &[]).await
}

async fn check(f: &Fixture, key: &str, unit: &str, code: &str) -> StatusCode {
    f.app
        .bearer(
            Method::GET,
            &format!("/app/units/{unit}/check?code={code}"),
            key,
            None,
            &[],
        )
        .await
        .status
}

#[tokio::test]
async fn a_key_is_shown_once_and_stored_as_prefix_and_hash() {
    let f = fixture().await;
    let created = create_key(
        &f,
        &f.owner,
        json!({ "name": "CI deploys", "permissions": ["bookings:create"] }),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let key = created.json["key"].as_str().unwrap();
    // mild_<12 base32>_<52 base32>
    let (prefix, secret) = key.strip_prefix("mild_").unwrap().split_once('_').unwrap();
    assert_eq!(prefix.len(), 12);
    assert_eq!(secret.len(), 52);
    let base32 = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    };
    assert!(base32(prefix) && base32(secret), "{key}");
    let shown = &created.json["api_key"];
    assert_eq!(shown["prefix"], prefix);
    assert_eq!(shown["name"], "CI deploys");
    assert_eq!(shown["permissions"], json!(["bookings:create"]));
    assert_eq!(shown["expires_at"], Value::Null);
    assert_eq!(
        shown["unit_id"],
        f.head_office.as_str(),
        "the creator's unit"
    );

    let rows = api_key::Entity::find().all(f.app.db()).await.unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.prefix, prefix);
    assert_eq!(row.key_hash, token::hash(key));
    let stored = format!(
        "{} {} {} {} {}",
        row.name, row.prefix, row.key_hash, row.permissions, row.unit_id
    );
    assert!(!stored.contains(secret), "the secret is not stored");
    assert!(
        !format!("{row:?}").contains(&row.key_hash),
        "Debug hides the hash"
    );

    // Listing never shows the key again.
    let listed = f.app.get(&keys_path(&f), Some(&f.owner)).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.json.as_array().unwrap().len(), 1);
    assert!(!listed.text.contains(secret));
    assert!(listed.json[0].get("key").is_none());
}

#[tokio::test]
async fn layer_accepts_a_key_as_bearer_limited_to_its_codes() {
    let f = fixture().await;
    let (key, _) = new_key(
        &f,
        &f.owner,
        json!({ "name": "bookings", "permissions": ["bookings:create"], "unit_id": f.branch_a }),
    )
    .await;

    // The key's unit by default; the creator (owner) and the key both allow bookings:create.
    let booked = book(&f, &key, None).await;
    assert_eq!(booked.status, StatusCode::OK, "{}", booked.text);
    assert_eq!(booked.json["created_in"], f.branch_a.as_str());
    let other_unit = book(&f, &key, Some(&f.branch_b)).await;
    assert_eq!(other_unit.json["created_in"], f.branch_b.as_str());
    // The owner may do everything, the key only what it lists.
    assert_eq!(
        check(&f, &key, &f.branch_a, "bookings:read").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        check(&f, &key, &f.branch_a, "bookings:create").await,
        StatusCode::OK
    );
    // The layer put the principal into the extensions, as for a cookie.
    let principal = f
        .app
        .bearer(Method::GET, "/app/principal", &key, None, &[])
        .await;
    assert_eq!(principal.json["user"], "owner@example.com");
    assert_eq!(principal.json["unit"], "Branch A");

    // Another organization cannot be reached with it.
    let elsewhere = f
        .app
        .bearer(
            Method::GET,
            "/app/scope",
            &key,
            None,
            &[("x-organization-id", "00000000-0000-7000-8000-000000000000")],
        )
        .await;
    assert_eq!(elsewhere.status, StatusCode::NOT_FOUND);
    assert_eq!(elsewhere.error_code(), "organization_not_found");
}

#[tokio::test]
async fn a_key_never_grants_more_than_its_creator_has_now() {
    let f = fixture().await;
    // The staff role may now create keys (in the member's unit, Branch A).
    let updated = send(
        &f.app,
        "PUT",
        &format!("/auth/organizations/{}/roles/{}", f.org, f.staff_role),
        &f.owner,
        Some(json!({
            "name": "Branch Staff",
            "permissions": ["bookings:create", "bookings:read", "api_keys:create"]
        })),
        None,
    )
    .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text);

    // Codes the member does not hold, or a unit where they cannot create keys: refused.
    let too_much = create_key(
        &f,
        &f.staff,
        json!({ "name": "x", "permissions": ["bookings:delete"] }),
    )
    .await;
    assert_eq!(too_much.status, StatusCode::FORBIDDEN);
    assert_eq!(
        too_much.json["error"]["details"]["permission"],
        "bookings:delete"
    );
    let wrong_unit = create_key(
        &f,
        &f.staff,
        json!({ "name": "x", "permissions": ["bookings:read"], "unit_id": f.branch_b }),
    )
    .await;
    assert_eq!(wrong_unit.status, StatusCode::FORBIDDEN);

    let (key, _) = new_key(
        &f,
        &f.staff,
        json!({ "name": "reader", "permissions": ["bookings:read", "bookings:create"] }),
    )
    .await;
    assert_eq!(
        check(&f, &key, &f.branch_a, "bookings:read").await,
        StatusCode::OK
    );
    // The member's role does not apply in Branch B, so neither does the key.
    assert_eq!(
        check(&f, &key, &f.branch_b, "bookings:read").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        book(&f, &key, Some(&f.branch_b)).await.status,
        StatusCode::FORBIDDEN
    );

    // The role loses a code: the key loses it at once.
    send(
        &f.app,
        "PUT",
        &format!("/auth/organizations/{}/roles/{}", f.org, f.staff_role),
        &f.owner,
        Some(json!({ "name": "Branch Staff", "permissions": ["bookings:create"] })),
        None,
    )
    .await;
    assert_eq!(
        check(&f, &key, &f.branch_a, "bookings:read").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(book(&f, &key, None).await.status, StatusCode::OK);

    // The member leaves the organization: the key stops working.
    membership::Entity::delete_many()
        .filter(membership::Column::OrganizationId.eq(f.org.parse::<uuid::Uuid>().unwrap()))
        .filter(membership::Column::UnitId.eq(f.branch_a.parse::<uuid::Uuid>().unwrap()))
        .exec(f.app.db())
        .await
        .unwrap();
    let gone = book(&f, &key, None).await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED, "{}", gone.text);
    let failed = f.app.security_events(Some("api_key_failed")).await;
    assert_eq!(failed[0].details["reason"], "creator_not_member");
}

#[tokio::test]
async fn expired_and_revoked_keys_stop_working() {
    let f = fixture().await;
    let in_an_hour = f.app.clock.now_plus(Duration::from_secs(3600));
    let (expiring, _) = new_key(
        &f,
        &f.owner,
        json!({ "name": "temp", "permissions": ["bookings:create"], "expires_at": in_an_hour }),
    )
    .await;
    let (revoked, revoked_id) = new_key(
        &f,
        &f.owner,
        json!({ "name": "old", "permissions": ["bookings:create"] }),
    )
    .await;
    assert_eq!(book(&f, &expiring, None).await.status, StatusCode::OK);
    assert_eq!(book(&f, &revoked, None).await.status, StatusCode::OK);

    let deleted = send(
        &f.app,
        "DELETE",
        &format!("{}/{revoked_id}", keys_path(&f)),
        &f.owner,
        None,
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.text);
    assert!(deleted.json["revoked_at"].is_string());
    let refused = book(&f, &revoked, None).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        refused.headers[header::WWW_AUTHENTICATE],
        "Bearer error=\"invalid_token\""
    );

    f.app.clock.advance(Duration::from_secs(2 * 3600));
    assert_eq!(
        book(&f, &expiring, None).await.status,
        StatusCode::UNAUTHORIZED
    );

    let reasons: Vec<String> = f
        .app
        .security_events(Some("api_key_failed"))
        .await
        .iter()
        .rev()
        .map(|e| e.details["reason"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(reasons, ["revoked", "expired"]);
    assert_eq!(
        f.app.security_events(Some("api_key_revoked")).await.len(),
        1
    );

    // An expiry in the past is refused.
    let past = create_key(
        &f,
        &f.owner,
        json!({ "name": "x", "permissions": ["bookings:create"], "expires_at": "2020-01-01T00:00:00Z" }),
    )
    .await;
    assert_eq!(past.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(past.json["error"]["details"]["fields"]["expires_at"].is_array());
}

#[tokio::test]
async fn keys_cannot_create_keys_or_act_as_a_session() {
    let f = fixture().await;
    let (key, id) = new_key(
        &f,
        &f.owner,
        json!({ "name": "admin-ish", "permissions": ["api_keys:create", "api_keys:delete", "members:read"] }),
    )
    .await;
    let path = keys_path(&f);
    let nested = f
        .app
        .bearer(
            Method::POST,
            &path,
            &key,
            Some(json!({ "name": "x", "permissions": ["members:read"] })),
            &[],
        )
        .await;
    assert_eq!(nested.status, StatusCode::FORBIDDEN);
    assert_eq!(nested.error_code(), "api_key_not_allowed");
    // Organization routes work within the key's codes...
    let members = f
        .app
        .bearer(
            Method::GET,
            &format!("/auth/organizations/{}/members", f.org),
            &key,
            None,
            &[],
        )
        .await;
    assert_eq!(members.status, StatusCode::OK, "{}", members.text);
    let roles = f
        .app
        .bearer(
            Method::GET,
            &format!("/auth/organizations/{}/roles", f.org),
            &key,
            None,
            &[],
        )
        .await;
    assert_eq!(
        roles.status,
        StatusCode::FORBIDDEN,
        "roles:read is not in the key"
    );
    // ...account routes and token grants do not.
    let account = f
        .app
        .bearer(Method::GET, "/auth/organizations", &key, None, &[])
        .await;
    assert_eq!(account.status, StatusCode::UNAUTHORIZED);
    assert_eq!(account.error_code(), "api_key_not_accepted");
    let token = f
        .app
        .bearer(
            Method::POST,
            "/auth/token",
            &key,
            Some(json!({ "grant_type": "session" })),
            &[],
        )
        .await;
    assert_ne!(token.status, StatusCode::OK, "{}", token.text);
    assert!(token.json.get("access_token").is_none());
    // A key may revoke (here: itself) with api_keys:delete.
    let revoked = f
        .app
        .bearer(Method::DELETE, &format!("{path}/{id}"), &key, None, &[])
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text);
    assert_eq!(
        f.app
            .bearer(Method::GET, "/app/scope", &key, None, &[])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn who_sees_and_revokes_which_keys() {
    let f = fixture().await;
    send(
        &f.app,
        "PUT",
        &format!("/auth/organizations/{}/roles/{}", f.org, f.staff_role),
        &f.owner,
        Some(
            json!({ "name": "Branch Staff", "permissions": ["bookings:read", "api_keys:create"] }),
        ),
        None,
    )
    .await;
    let (_, staff_key) = new_key(
        &f,
        &f.staff,
        json!({ "name": "staff key", "permissions": ["bookings:read"] }),
    )
    .await;
    let (_, owner_key) = new_key(
        &f,
        &f.owner,
        json!({ "name": "owner key", "permissions": ["bookings:read"] }),
    )
    .await;
    // The owner (api_keys:read everywhere) sees both; the staff member only their own.
    let owner_view = f.app.get(&keys_path(&f), Some(&f.owner)).await;
    assert_eq!(owner_view.json.as_array().unwrap().len(), 2);
    let staff_view = f.app.get(&keys_path(&f), Some(&f.staff)).await;
    let names: Vec<&str> = staff_view
        .json
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["staff key"]);
    // The staff member cannot revoke the owner's key, but may revoke their own.
    let path = keys_path(&f);
    let refused = send(
        &f.app,
        "DELETE",
        &format!("{path}/{owner_key}"),
        &f.staff,
        None,
        None,
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let own = send(
        &f.app,
        "DELETE",
        &format!("{path}/{staff_key}"),
        &f.staff,
        None,
        None,
    )
    .await;
    assert_eq!(own.status, StatusCode::OK);
    let again = send(
        &f.app,
        "DELETE",
        &format!("{path}/{staff_key}"),
        &f.staff,
        None,
        None,
    )
    .await;
    assert_eq!(
        again.status,
        StatusCode::OK,
        "revoking twice answers the same"
    );
    assert_eq!(again.json["revoked_at"], own.json["revoked_at"]);
    let missing = send(
        &f.app,
        "DELETE",
        &format!("{path}/00000000-0000-7000-8000-000000000000"),
        &f.owner,
        None,
        None,
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    // Validation.
    for (body, field) in [
        (
            json!({ "name": "", "permissions": ["bookings:read"] }),
            "name",
        ),
        (json!({ "name": "x", "permissions": [] }), "permissions"),
        (
            json!({ "name": "x", "permissions": ["Not A Code"] }),
            "permissions",
        ),
    ] {
        let response = create_key(&f, &f.owner, body).await;
        assert_eq!(
            response.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            response.text
        );
        assert!(
            response.json["error"]["details"]["fields"][field].is_array(),
            "{}",
            response.text
        );
    }
}

// ---------------------------------------------------------------------------------------------
// The security log

#[tokio::test]
async fn key_use_and_failures_are_logged_without_the_secret() {
    let f = fixture().await;
    let (key, id) = new_key(
        &f,
        &f.owner,
        json!({ "name": "logged", "permissions": ["bookings:create"] }),
    )
    .await;
    let created = f.app.security_events(Some("api_key_created")).await;
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].details["api_key_id"], id.as_str());
    assert_eq!(
        created[0].details["permissions"],
        json!(["bookings:create"])
    );

    let agent = [("user-agent", "deploy-bot/2.0")];
    let use_from = |ip: &'static str| {
        let key = key.clone();
        let app = &f.app;
        async move {
            app.bearer_from(
                Some(ip),
                Method::POST,
                "/app/bookings?x=1",
                &key,
                None,
                &agent,
            )
            .await
            .status
        }
    };
    assert_eq!(use_from("198.51.100.1").await, StatusCode::OK);
    assert_eq!(use_from("198.51.100.1").await, StatusCode::OK); // same minute, same IP
    assert_eq!(f.app.security_events(Some("api_key_used")).await.len(), 1);
    assert_eq!(use_from("198.51.100.2").await, StatusCode::OK); // another IP
    assert_eq!(f.app.security_events(Some("api_key_used")).await.len(), 2);
    f.app.clock.advance(Duration::from_secs(61));
    assert_eq!(use_from("198.51.100.2").await, StatusCode::OK); // a minute later
    let used = f.app.security_events(Some("api_key_used")).await;
    assert_eq!(used.len(), 3);
    let first = used.last().unwrap();
    assert_eq!(first.ip.as_deref(), Some("198.51.100.1"));
    assert_eq!(first.user_agent.as_deref(), Some("deploy-bot/2.0"));
    assert_eq!(first.details["api_key_id"], id.as_str());
    assert_eq!(
        first.details["request"], "POST /app/bookings",
        "no query string"
    );
    assert_eq!(first.organization_id.unwrap().to_string(), f.org);
    let row = api_key::Entity::find()
        .one(f.app.db())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.last_used_ip.as_deref(), Some("198.51.100.2"));
    assert!(row.last_used_at.is_some());

    // Failures: a wrong secret for a real prefix, an unknown key, a malformed one.
    let (prefix, secret) = key.strip_prefix("mild_").unwrap().split_once('_').unwrap();
    let wrong_secret = format!("mild_{prefix}_{}", "a".repeat(52));
    let unknown = format!("mild_{}_{secret}", "b".repeat(12));
    for bad in [wrong_secret.as_str(), unknown.as_str(), "mild_nonsense"] {
        let response = f
            .app
            .bearer_from(
                Some("192.0.2.9"),
                Method::POST,
                "/app/bookings",
                bad,
                None,
                &agent,
            )
            .await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{bad}");
    }
    let failed = f.app.security_events(Some("api_key_failed")).await;
    let reasons: Vec<&str> = failed
        .iter()
        .rev()
        .map(|e| e.details["reason"].as_str().unwrap())
        .collect();
    assert_eq!(reasons, ["wrong_secret", "unknown_key", "malformed_key"]);
    assert_eq!(
        failed[2].details["api_key_id"],
        id.as_str(),
        "known by its prefix"
    );
    assert_eq!(failed[2].details["api_key_prefix"], prefix);
    assert_eq!(failed[2].ip.as_deref(), Some("192.0.2.9"));

    let everything = serde_json::to_string(&f.app.security_events(None).await).unwrap();
    for secret in [secret, &"a".repeat(52), key.as_str()] {
        assert!(!everything.contains(secret), "{secret} is logged");
    }
}

#[tokio::test]
async fn a_key_is_checked_and_logged_once_when_the_layer_runs_before_routing() {
    let f = fixture().await;
    // The layer wraps the whole router, so it resolves the principal before routing (without
    // the path parameters); the extractor then resolves it again with the unit of the path.
    let app = tower::Layer::layer(&mild_auth::layer(&f.app.auth), common::app_routes());
    let (key, _) = new_key(
        &f,
        &f.owner,
        json!({ "name": "k", "permissions": ["bookings:create"] }),
    )
    .await;
    let call = |token: String| {
        let app = app.clone();
        let uri = format!("/app/units/{}/bookings", f.branch_b);
        async move {
            let request = Request::post(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            app.oneshot(request).await.unwrap().status()
        }
    };
    assert_eq!(call(key.clone()).await, StatusCode::OK);
    assert_eq!(f.app.security_events(Some("api_key_used")).await.len(), 1);
    let wrong = format!(
        "{}{}",
        &key[..key.len() - 1],
        if key.ends_with('a') { 'b' } else { 'a' }
    );
    assert_eq!(call(wrong).await, StatusCode::UNAUTHORIZED);
    assert_eq!(f.app.security_events(Some("api_key_failed")).await.len(), 1);
}

#[tokio::test]
async fn removing_a_member_is_logged_and_stops_their_access_until_they_are_back() {
    let f = fixture().await;
    let org = &f.org;
    send(
        &f.app,
        "PUT",
        &format!("/auth/organizations/{org}/roles/{}", f.staff_role),
        &f.owner,
        Some(json!({ "name": "Branch Staff", "permissions": ["bookings:create", "api_keys:create"] })),
        None,
    )
    .await;
    let (key, _) = new_key(
        &f,
        &f.staff,
        json!({ "name": "staff", "permissions": ["bookings:create"] }),
    )
    .await;
    assert_eq!(book(&f, &key, None).await.status, StatusCode::OK);
    let staff_id = f.app.get("/app/scope", Some(&f.staff)).await.json["user_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let owner_id = f.app.get("/app/scope", Some(&f.owner)).await.json["user_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let member = |id: &str| format!("/auth/organizations/{org}/members/{id}");

    // Nobody removes themselves; the staff member may not remove anyone.
    let myself = send(&f.app, "DELETE", &member(&owner_id), &f.owner, None, None).await;
    assert_eq!(myself.status, StatusCode::CONFLICT);
    assert_eq!(myself.error_code(), "cannot_change_self");
    let not_allowed = send(&f.app, "DELETE", &member(&owner_id), &f.staff, None, None).await;
    assert_eq!(not_allowed.status, StatusCode::FORBIDDEN);
    // Not even a member without a role (nothing to cover): it takes members:delete.
    f.app
        .sign_up_verified("temp@example.com", common::FIXTURE_PASSWORD)
        .await;
    let temp = f
        .app
        .post(
            &format!("/auth/organizations/{org}/members"),
            json!({ "email": "temp@example.com", "unit_id": f.branch_a }),
            Some(&f.owner),
        )
        .await;
    let temp_id = temp.json["user_id"].as_str().unwrap().to_owned();
    let no_code = send(&f.app, "DELETE", &member(&temp_id), &f.staff, None, None).await;
    assert_eq!(no_code.status, StatusCode::FORBIDDEN);
    assert_eq!(
        no_code.json["error"]["details"]["permission"],
        "members:delete"
    );

    let removed = send(&f.app, "DELETE", &member(&staff_id), &f.owner, None, None).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.text);
    assert_eq!(removed.json["status"], "member_removed");
    let again = send(&f.app, "DELETE", &member(&staff_id), &f.owner, None, None).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);

    let event = &f.app.security_events(Some("role_changed")).await[0];
    assert_eq!(event.details["change"], "member_removed");
    assert_eq!(event.user_id.unwrap().to_string(), staff_id);
    assert_eq!(event.details["actor_id"], owner_id.as_str());
    assert_eq!(event.details["previous_role_id"], f.staff_role.as_str());
    assert_eq!(event.details["previous_unit_id"], f.branch_a.as_str());

    // The key stops working; the session no longer reaches the organization.
    assert_eq!(book(&f, &key, None).await.status, StatusCode::UNAUTHORIZED);
    assert_ne!(
        f.app.get("/app/scope", Some(&f.staff)).await.status,
        StatusCode::OK
    );

    // Added back (with the same role): the key works again, with the role's codes of now.
    let added = f
        .app
        .post(
            &format!("/auth/organizations/{org}/members"),
            json!({ "email": "staff@example.com", "role_id": f.staff_role, "unit_id": f.branch_a }),
            Some(&f.owner),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.text);
    assert_eq!(book(&f, &key, None).await.status, StatusCode::OK);
}
