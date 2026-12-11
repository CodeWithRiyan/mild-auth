//! JWKS, access tokens and refresh token families.

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{Fixture, NowPlus, TestApp, TestResponse, fixture, send, test_config};
use mild_auth::entity::{refresh_token, signing_key};
use mild_auth::jwt::{self, AccessClaims, JwtError};
use mild_auth::{signing, token};
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
use serde_json::{Value, json};
use uuid::Uuid;

/// Test-only password the reset in this file sets.
const RESET_PASSWORD: &str = "New-Horse-10";

/// POST /auth/token with the session cookie (and optionally a unit header).
async fn token_from_session(f: &Fixture, session: &str, unit: Option<&str>) -> TestResponse {
    send(
        &f.app,
        "POST",
        "/auth/token",
        session,
        Some(json!({ "grant_type": "session" })),
        unit,
    )
    .await
}

async fn refresh(app: &TestApp, refresh_token: &str) -> TestResponse {
    app.post(
        "/auth/token",
        json!({ "grant_type": "refresh_token", "refresh_token": refresh_token }),
        None,
    )
    .await
}

fn refresh_token_of(response: &TestResponse) -> String {
    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    response.json["refresh_token"].as_str().unwrap().to_owned()
}

/// Decodes an access token with the keys from /.well-known/jwks.json, like an outside API would.
async fn decode_with_jwks(app: &TestApp, access_token: &str) -> AccessClaims {
    let jwks = app.get("/.well-known/jwks.json", None).await;
    assert_eq!(jwks.status, StatusCode::OK, "{}", jwks.text);
    let header = jsonwebtoken::decode_header(access_token).unwrap();
    assert_eq!(header.alg, jsonwebtoken::Algorithm::RS256);
    let kid = header.kid.unwrap();
    let key = jwks.json["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == kid.as_str())
        .expect("kid in JWKS");
    let decoding = jsonwebtoken::DecodingKey::from_rsa_components(
        key["n"].as_str().unwrap(),
        key["e"].as_str().unwrap(),
    )
    .unwrap();
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.set_issuer(&["mild-auth"]);
    validation.validate_aud = false;
    jsonwebtoken::decode::<AccessClaims>(access_token, &decoding, &validation)
        .unwrap()
        .claims
}

async fn cookie_works(app: &TestApp, session: &str) -> bool {
    let response = app.get("/app/scope", Some(session)).await;
    match response.status {
        StatusCode::OK => true,
        StatusCode::UNAUTHORIZED => false,
        other => panic!("unexpected {other}: {}", response.text),
    }
}

// ---------------------------------------------------------------------------------------------
// The done criterion

#[tokio::test]
async fn a_replayed_refresh_token_revokes_every_session_in_its_family() {
    let f = fixture().await;
    let db = f.app.db();
    // Two independent families for the same user: one per sign-in.
    let laptop_cookie = f
        .app
        .sign_in("staff@example.com", common::FIXTURE_PASSWORD, None)
        .await
        .session_token()
        .unwrap();
    let phone_cookie = f
        .app
        .sign_in("staff@example.com", common::FIXTURE_PASSWORD, None)
        .await
        .session_token()
        .unwrap();
    let first = refresh_token_of(&token_from_session(&f, &laptop_cookie, None).await);
    let phone = refresh_token_of(&token_from_session(&f, &phone_cookie, None).await);

    // Normal use: every refresh returns a new token in the same family.
    let second = refresh_token_of(&refresh(&f.app, &first).await);
    let third = refresh_token_of(&refresh(&f.app, &second).await);
    let family = refresh_token::Entity::find()
        .filter(refresh_token::Column::TokenHash.eq(token::hash(&first)))
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .family_id;
    let members = refresh_token::Entity::find()
        .filter(refresh_token::Column::FamilyId.eq(family))
        .all(db)
        .await
        .unwrap();
    assert_eq!(members.len(), 3);
    assert_eq!(members.iter().filter(|t| t.used_at.is_some()).count(), 2);

    // An attacker replays the first (already used) token.
    let replay = refresh(&f.app, &first).await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST);
    assert_eq!(replay.error_code(), "invalid_grant");

    // The whole family is revoked: even the newest, never-used token stops working...
    let newest = refresh(&f.app, &third).await;
    assert_eq!(newest.error_code(), "invalid_grant");
    let members = refresh_token::Entity::find()
        .filter(refresh_token::Column::FamilyId.eq(family))
        .all(db)
        .await
        .unwrap();
    assert!(
        members.iter().all(|t| t.revoked_at.is_some()),
        "{members:?}"
    );
    // ...and the browser session that started the family is signed out.
    assert!(!cookie_works(&f.app, &laptop_cookie).await);

    // The other family (the phone) is untouched.
    assert!(cookie_works(&f.app, &phone_cookie).await);
    assert_eq!(refresh(&f.app, &phone).await.status, StatusCode::OK);
}

#[tokio::test]
async fn concurrent_use_of_one_refresh_token_counts_as_a_replay() {
    let f = fixture().await;
    let first = refresh_token_of(&token_from_session(&f, &f.staff, None).await);
    let (a, b) = tokio::join!(refresh(&f.app, &first), refresh(&f.app, &first));
    let statuses: BTreeSet<u16> = [a.status.as_u16(), b.status.as_u16()].into();
    assert!(statuses.contains(&400), "at most one may win: {statuses:?}");
    // Whichever won, the family is now revoked, including a token the winner saved after the
    // loser revoked the family.
    for winner in [a, b].into_iter().filter(|r| r.status == StatusCode::OK) {
        assert_eq!(
            refresh(&f.app, winner.json["refresh_token"].as_str().unwrap())
                .await
                .error_code(),
            "invalid_grant"
        );
    }
    let rows = refresh_token::Entity::find().all(f.app.db()).await.unwrap();
    assert!(rows.iter().all(|t| t.revoked_at.is_some()), "{rows:?}");
}

#[tokio::test]
async fn a_token_saved_after_its_family_was_revoked_does_not_work() {
    let f = fixture().await;
    let first = refresh_token_of(&token_from_session(&f, &f.staff, None).await);
    let second = refresh_token_of(&refresh(&f.app, &first).await);
    let family = refresh_token::Entity::find()
        .one(f.app.db())
        .await
        .unwrap()
        .unwrap()
        .family_id;
    // The race, written out: the family is revoked, then a late token of it appears.
    tokens_revoke_family(&f, family).await;
    use sea_orm::{ActiveModelTrait, Set};
    let mut late: refresh_token::ActiveModel = refresh_token::Entity::find()
        .filter(refresh_token::Column::TokenHash.eq(token::hash(&second)))
        .one(f.app.db())
        .await
        .unwrap()
        .unwrap()
        .into();
    late.revoked_at = Set(None);
    late.update(f.app.db()).await.unwrap();
    assert_eq!(refresh(&f.app, &second).await.error_code(), "invalid_grant");
}

async fn tokens_revoke_family(f: &Fixture, family: Uuid) {
    mild_auth::jwt::revoke_family(f.app.db(), family, f.app.clock.now_utc())
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------------------------
// Access tokens

#[tokio::test]
async fn access_tokens_carry_sub_org_unit_and_perms() {
    let f = fixture().await;
    let response = token_from_session(&f, &f.staff, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    assert_eq!(response.json["token_type"], "Bearer");
    assert_eq!(response.json["expires_in"], 900);
    assert_eq!(response.json["refresh_token_expires_in"], 2_592_000);

    let claims = decode_with_jwks(&f.app, response.json["access_token"].as_str().unwrap()).await;
    let staff = send(&f.app, "GET", "/app/scope", &f.staff, None, None).await;
    assert_eq!(
        claims.sub.to_string(),
        staff.json["user_id"].as_str().unwrap()
    );
    assert_eq!(claims.org.to_string(), f.org);
    assert_eq!(claims.unit.to_string(), f.branch_a);
    assert_eq!(claims.perms, ["bookings:create", "bookings:read"]);
    assert_eq!(claims.exp - claims.iat, 15 * 60);
    assert_eq!(claims.iss, "mild-auth");

    // The unit header picks the token's unit; the role does not reach Branch B.
    let in_b = token_from_session(&f, &f.staff, Some(&f.branch_b)).await;
    let claims_b = decode_with_jwks(&f.app, in_b.json["access_token"].as_str().unwrap()).await;
    assert_eq!(claims_b.unit.to_string(), f.branch_b);
    assert!(claims_b.perms.is_empty());
}

#[tokio::test]
async fn token_permissions_match_the_server_guard_including_plans() {
    let f = fixture().await;
    let auth = &f.app.auth;
    auth.set_plan_permissions("basic", &["reports:read"])
        .await
        .unwrap();
    auth.set_plan_permissions("pro", &["reports:*", "analytics:view"])
        .await
        .unwrap();
    auth.grant(Uuid::parse_str(&f.org).unwrap(), "basic", None)
        .await
        .unwrap();

    let response = token_from_session(&f, &f.owner, Some(&f.branch_b)).await;
    let claims = decode_with_jwks(&f.app, response.json["access_token"].as_str().unwrap()).await;
    assert_eq!(claims.perms, ["*:*"]);
    for code in [
        "bookings:create",
        "reports:read",
        "reports:export",
        "analytics:view",
        "invoices:approve",
    ] {
        let server = send(
            &f.app,
            "GET",
            &format!("/app/units/{}/check?code={code}", f.branch_b),
            &f.owner,
            None,
            None,
        )
        .await;
        assert_eq!(
            claims.allows(code),
            server.status == StatusCode::OK,
            "{code}: token and server disagree"
        );
    }
    assert!(claims.allows("reports:read") && !claims.allows("reports:export"));
}

#[tokio::test]
async fn a_refresh_recomputes_permissions() {
    let f = fixture().await;
    let auth = &f.app.auth;
    let org = Uuid::parse_str(&f.org).unwrap();
    auth.set_plan_permissions("pro", &["reports:export"])
        .await
        .unwrap();
    auth.grant(org, "pro", None).await.unwrap();
    let first = token_from_session(&f, &f.owner, None).await;
    let before = decode_with_jwks(&f.app, first.json["access_token"].as_str().unwrap()).await;
    assert!(before.allows("reports:export"));

    auth.revoke(org, "pro").await.unwrap();
    let refreshed = refresh(&f.app, first.json["refresh_token"].as_str().unwrap()).await;
    let after = decode_with_jwks(&f.app, refreshed.json["access_token"].as_str().unwrap()).await;
    assert!(
        !after.allows("reports:export"),
        "the revoked plan is gone after the refresh"
    );
    assert_eq!(after.sid, before.sid, "same family");
}

#[tokio::test]
async fn jwt_verify_checks_signature_expiry_and_retired_keys() {
    let f = fixture().await;
    let auth = &f.app.auth;
    let response = token_from_session(&f, &f.staff, None).await;
    let access = response.json["access_token"].as_str().unwrap().to_owned();
    assert_eq!(
        jwt::verify(auth, &access).await.unwrap().unit.to_string(),
        f.branch_a
    );

    // A changed payload breaks the signature.
    let mut parts: Vec<String> = access.split('.').map(str::to_owned).collect();
    let mut payload: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&parts[1]).unwrap()).unwrap();
    payload["perms"] = json!(["*:*"]);
    parts[1] = URL_SAFE_NO_PAD.encode(payload.to_string());
    assert!(matches!(
        jwt::verify(auth, &parts.join(".")).await,
        Err(JwtError::Invalid)
    ));
    assert!(matches!(
        jwt::verify(auth, "not.a.token").await,
        Err(JwtError::Invalid)
    ));

    // Expired after 15 minutes (by the Auth clock).
    f.app.clock.advance(Duration::from_secs(15 * 60));
    assert!(matches!(
        jwt::verify(auth, &access).await,
        Err(JwtError::Expired)
    ));
}

// ---------------------------------------------------------------------------------------------
// Refresh tokens

#[tokio::test]
async fn refresh_tokens_rotate_and_are_stored_as_hashes() {
    let f = fixture().await;
    let first = refresh_token_of(&token_from_session(&f, &f.staff, None).await);
    assert_eq!(URL_SAFE_NO_PAD.decode(&first).unwrap().len(), 32);
    let rows = refresh_token::Entity::find().all(f.app.db()).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].token_hash, token::hash(&first));
    assert_ne!(rows[0].token_hash, first);

    let second = refresh_token_of(&refresh(&f.app, &first).await);
    assert_ne!(first, second);
    // Using it once more is a replay, not a second refresh.
    assert_eq!(refresh(&f.app, &first).await.error_code(), "invalid_grant");
    assert_eq!(
        refresh(&f.app, "made-up").await.error_code(),
        "invalid_grant"
    );
}

#[tokio::test]
async fn refresh_tokens_expire_after_thirty_days() {
    let f = fixture().await;
    let first = refresh_token_of(&token_from_session(&f, &f.staff, None).await);
    f.app
        .clock
        .advance(Duration::from_secs(30 * 24 * 60 * 60 - 60));
    let second = refresh_token_of(&refresh(&f.app, &first).await);
    f.app.clock.advance(Duration::from_secs(30 * 24 * 60 * 60));
    assert_eq!(refresh(&f.app, &second).await.error_code(), "invalid_grant");
}

#[tokio::test]
async fn losing_the_membership_ends_the_family() {
    let f = fixture().await;
    let first = refresh_token_of(&token_from_session(&f, &f.staff, None).await);
    mild_auth::entity::membership::Entity::delete_many()
        .filter(
            mild_auth::entity::membership::Column::UnitId.eq(Uuid::parse_str(&f.branch_a).unwrap()),
        )
        .exec(f.app.db())
        .await
        .unwrap();
    assert_eq!(refresh(&f.app, &first).await.error_code(), "invalid_grant");
    let rows = refresh_token::Entity::find().all(f.app.db()).await.unwrap();
    assert!(rows.iter().all(|t| t.revoked_at.is_some()));
}

#[tokio::test]
async fn token_request_errors() {
    let f = fixture().await;
    let no_cookie = f
        .app
        .post("/auth/token", json!({ "grant_type": "session" }), None)
        .await;
    assert_eq!(no_cookie.status, StatusCode::UNAUTHORIZED);
    assert_eq!(no_cookie.error_code(), "unauthenticated");
    let unknown = f
        .app
        .post("/auth/token", json!({ "grant_type": "password" }), None)
        .await;
    assert_eq!(unknown.status, StatusCode::UNPROCESSABLE_ENTITY);
    let missing = f
        .app
        .post(
            "/auth/token",
            json!({ "grant_type": "refresh_token" }),
            None,
        )
        .await;
    assert_eq!(missing.status, StatusCode::UNPROCESSABLE_ENTITY);
}

// ---------------------------------------------------------------------------------------------
// Signing keys and the JWKS

#[tokio::test]
async fn jwks_lists_every_key_that_is_not_retired() {
    let f = fixture().await;
    let db = f.app.db();

    let jwks = f.app.get("/.well-known/jwks.json", None).await;
    assert_eq!(jwks.status, StatusCode::OK);
    let keys = jwks.json["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1, "created on first use");
    for field in ["kty", "use", "alg", "kid", "n", "e"] {
        assert!(keys[0][field].is_string(), "{field}");
    }
    assert_eq!(keys[0]["alg"], "RS256");
    assert_eq!(keys[0]["e"], "AQAB");
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(keys[0]["n"].as_str().unwrap())
            .unwrap()
            .len(),
        256,
        "RSA-2048"
    );

    let old_kid = keys[0]["kid"].as_str().unwrap().to_owned();
    let new = signing::rotate(
        db,
        f.app.auth.keyring(),
        f.app.clock.now_utc(),
        std::time::Duration::from_secs(86_400),
    )
    .await
    .unwrap();
    let kids = |response: &TestResponse| -> BTreeSet<String> {
        response.json["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().to_owned())
            .collect()
    };
    let both = f.app.get("/.well-known/jwks.json", None).await;
    assert_eq!(
        kids(&both),
        BTreeSet::from([old_kid.clone(), new.kid.clone()])
    );

    // New tokens use the newest key; tokens of a retired key stop verifying.
    let access = token_from_session(&f, &f.staff, None).await.json["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        jsonwebtoken::decode_header(&access).unwrap().kid.unwrap(),
        new.kid
    );
    assert!(
        signing::retire(db, &new.kid, f.app.clock.now_utc())
            .await
            .unwrap()
    );
    assert_eq!(
        kids(&f.app.get("/.well-known/jwks.json", None).await),
        BTreeSet::from([old_kid])
    );
    assert!(matches!(
        jwt::verify(&f.app.auth, &access).await,
        Err(JwtError::Invalid)
    ));
    assert_eq!(
        signing_key::Entity::find().count(db).await.unwrap(),
        2,
        "retired keys are kept"
    );
}

#[tokio::test]
async fn private_keys_are_encrypted_at_rest() {
    let f = fixture().await;
    f.app.get("/.well-known/jwks.json", None).await;
    let stored = signing_key::Entity::find()
        .one(f.app.db())
        .await
        .unwrap()
        .unwrap();
    assert!(
        stored.private_key.starts_with("v2:"),
        "sealed with a data key of the keyring"
    );
    assert!(
        !stored.private_key.contains("MII"),
        "no PEM/DER in the clear"
    );
    // Decrypts only for the right kid.
    let keyring = f.app.auth.keyring();
    let aad = format!("mild-auth:signing-key:{}", stored.kid);
    assert!(
        keyring
            .decrypt(f.app.db(), &stored.private_key, aad.as_bytes())
            .await
            .is_ok()
    );
    assert!(
        keyring
            .decrypt(
                f.app.db(),
                &stored.private_key,
                b"mild-auth:signing-key:other"
            )
            .await
            .is_err()
    );
    assert!(format!("{stored:?}").contains("..") && !format!("{stored:?}").contains("v1:"));
}

#[tokio::test]
async fn a_wrong_or_missing_encryption_key_fails_closed_without_leaking() {
    let f = fixture().await;
    f.app.get("/.well-known/jwks.json", None).await; // a key sealed with the test key

    let mut wrong = test_config();
    wrong.encryption_key = Some(mild_auth::crypto::EncryptionKey::generate().unwrap());
    let app = TestApp::with_db(wrong, f.app.db().clone());
    let response = token_from_session_on(&app, &f.staff).await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(response.error_code(), "internal_error");
    assert!(
        !response.text.contains("decrypt") && !response.text.contains("MILD_"),
        "{}",
        response.text
    );

    let mut none = test_config();
    none.encryption_key = None;
    let app = TestApp::with_db(none, f.app.db().clone());
    assert_eq!(
        token_from_session_on(&app, &f.staff).await.error_code(),
        "internal_error"
    );
}

async fn token_from_session_on(app: &TestApp, session: &str) -> TestResponse {
    let request = Request::post("/auth/token")
        .header(header::COOKIE, format!("mild_session={session}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "grant_type": "session" }).to_string()))
        .unwrap();
    app.request(request).await
}

#[tokio::test]
async fn signing_out_ends_the_token_families_of_that_login() {
    let f = fixture().await;
    let other_login = f
        .app
        .sign_in("staff@example.com", common::FIXTURE_PASSWORD, None)
        .await
        .session_token()
        .unwrap();
    let ended = refresh_token_of(&token_from_session(&f, &f.staff, None).await);
    let kept = refresh_token_of(&token_from_session(&f, &other_login, None).await);

    f.app.sign_out(Some(&f.staff)).await;
    assert!(!cookie_works(&f.app, &f.staff).await);
    assert_eq!(
        refresh(&f.app, &ended).await.error_code(),
        "invalid_grant",
        "this login's tokens end too"
    );
    assert!(cookie_works(&f.app, &other_login).await);
    assert_eq!(
        refresh(&f.app, &kept).await.status,
        StatusCode::OK,
        "another login is unaffected"
    );
}

#[tokio::test]
async fn a_password_reset_ends_the_token_families_of_other_logins() {
    let f = fixture().await;
    let elsewhere = f
        .app
        .sign_in("staff@example.com", common::FIXTURE_PASSWORD, None)
        .await
        .session_token()
        .unwrap();
    let stolen = refresh_token_of(&token_from_session(&f, &elsewhere, None).await);
    f.app
        .post(
            "/auth/reset/request",
            json!({ "email": "staff@example.com" }),
            None,
        )
        .await;
    let code = f.app.last_mail().code().unwrap();
    let reset = f
        .app
        .post(
            "/auth/reset/confirm",
            json!({ "email": "staff@example.com", "code": code, "new_password": RESET_PASSWORD }),
            Some(&f.staff),
        )
        .await;
    assert_eq!(reset.status, StatusCode::OK, "{}", reset.text);
    assert_eq!(refresh(&f.app, &stolen).await.error_code(), "invalid_grant");
}

// ---------------------------------------------------------------------------------------------
// Bearer tokens as the principal

async fn bearer(
    app: &TestApp,
    method: &str,
    uri: &str,
    access_token: &str,
    extra: Option<(&str, &str)>,
) -> TestResponse {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {access_token}"));
    if let Some((name, value)) = extra {
        request = request.header(name, value);
    }
    app.request(request.body(Body::empty()).unwrap()).await
}

async fn access_token_for(f: &Fixture, session: &str, unit: Option<&str>) -> String {
    let response = token_from_session(f, session, unit).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    response.json["access_token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn a_bearer_token_is_a_principal() {
    let f = fixture().await;
    let staff = access_token_for(&f, &f.staff, None).await;

    let scope = bearer(&f.app, "GET", "/app/scope", &staff, None).await;
    assert_eq!(scope.status, StatusCode::OK, "{}", scope.text);
    assert_eq!(scope.json["unit_id"], f.branch_a);
    assert_eq!(scope.json["organization_id"], f.org);
    // The layer puts it into the extensions like for a cookie.
    let extension = bearer(&f.app, "GET", "/app/principal", &staff, None).await;
    assert_eq!(extension.json["unit"], "Branch A");
    // Same unit rules as with a cookie.
    assert_eq!(
        bearer(
            &f.app,
            "POST",
            &format!("/app/units/{}/bookings", f.branch_a),
            &staff,
            None
        )
        .await
        .status,
        StatusCode::OK
    );
    let in_b = bearer(
        &f.app,
        "POST",
        &format!("/app/units/{}/bookings", f.branch_b),
        &staff,
        None,
    )
    .await;
    assert_eq!(in_b.error_code(), "forbidden");
    // CurrentUser routes accept it too.
    let organizations = bearer(&f.app, "GET", "/auth/organizations", &staff, None).await;
    assert_eq!(organizations.status, StatusCode::OK);

    let owner = access_token_for(&f, &f.owner, None).await;
    assert_eq!(
        bearer(
            &f.app,
            "POST",
            &format!("/app/units/{}/bookings", f.branch_b),
            &owner,
            None
        )
        .await
        .status,
        StatusCode::OK
    );
    let other_org = bearer(
        &f.app,
        "GET",
        "/app/scope",
        &owner,
        Some(("x-organization-id", &Uuid::now_v7().to_string())),
    )
    .await;
    assert_eq!(
        other_org.status,
        StatusCode::NOT_FOUND,
        "a token is for one organization"
    );
}

#[tokio::test]
async fn a_bearer_token_never_grants_more_than_the_database_or_the_token() {
    let f = fixture().await;
    let staff = access_token_for(&f, &f.staff, None).await;
    let role_path = format!("/auth/organizations/{}/roles/{}", f.org, f.staff_role);
    let check = |code: &str| format!("/app/units/{}/check?code={code}", f.branch_a);

    // A code added to the role after the token was issued is not in the token.
    send(&f.app, "PUT", &role_path, &f.owner, Some(json!({ "name": "Branch Staff", "permissions": ["bookings:create", "bookings:read", "bookings:delete"] })), None).await;
    assert_eq!(
        bearer(&f.app, "GET", &check("bookings:delete"), &staff, None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    // A code removed from the role stops working at once, token or not.
    send(
        &f.app,
        "PUT",
        &role_path,
        &f.owner,
        Some(json!({ "name": "Branch Staff", "permissions": ["bookings:read"] })),
        None,
    )
    .await;
    assert_eq!(
        bearer(&f.app, "GET", &check("bookings:create"), &staff, None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        bearer(&f.app, "GET", &check("bookings:read"), &staff, None)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_bearer_token_stops_working_when_its_family_ends_or_it_expires() {
    let f = fixture().await;
    let staff = access_token_for(&f, &f.staff, None).await;
    assert_eq!(
        bearer(&f.app, "GET", "/app/scope", &staff, None)
            .await
            .status,
        StatusCode::OK
    );
    f.app.sign_out(Some(&f.staff)).await;
    let refused = bearer(&f.app, "GET", "/app/scope", &staff, None).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused.error_code(), "unauthenticated");
    assert_eq!(
        refused.headers[header::WWW_AUTHENTICATE],
        "Bearer error=\"invalid_token\""
    );

    let owner = access_token_for(&f, &f.owner, None).await;
    f.app.clock.advance(Duration::from_secs(15 * 60));
    assert_eq!(
        bearer(&f.app, "GET", "/app/scope", &owner, None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        bearer(&f.app, "GET", "/app/scope", "garbage", None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn an_access_token_cannot_start_a_token_family() {
    let f = fixture().await;
    let staff = access_token_for(&f, &f.staff, None).await;
    let request = Request::post("/auth/token")
        .header(header::AUTHORIZATION, format!("Bearer {staff}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "grant_type": "session" }).to_string()))
        .unwrap();
    let response = f.app.request(request).await;
    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        response.text
    );
}
