//! TOTP: enrolment (otpauth URI + 10 recovery codes), confirmation, the sign-in second step,
//! replay protection, recovery codes, attempt limits.
#![cfg(feature = "totp")]

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::{FIXTURE_PASSWORD, TestApp, TestResponse};
use mild_auth::clock::Clock;
use mild_auth::entity::{credential, recovery_code};
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
use serde_json::json;
use totp_rs::{Algorithm, Builder, Secret};

const EMAIL: &str = "totp@example.com";

struct Enrolled {
    app: TestApp,
    session: String,
    secret: Vec<u8>,
    recovery_codes: Vec<String>,
}

/// The authenticator app: the code for the app clock's current time (+ `offset` seconds).
fn code(secret: &[u8], app: &TestApp, offset: i64) -> String {
    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_secret(secret.to_vec())
        .with_account_name("x")
        .build_noncompliant();
    totp.generate((app.clock.now().timestamp() + offset) as u64)
        .to_string()
}

async fn signed_in_user(app: &TestApp) -> String {
    app.sign_up_verified(EMAIL, FIXTURE_PASSWORD).await;
    app.sign_in(EMAIL, FIXTURE_PASSWORD, None)
        .await
        .session_token()
        .unwrap()
}

async fn enroll(app: &TestApp, session: &str) -> TestResponse {
    app.post("/auth/totp/enroll", json!({}), Some(session))
        .await
}

async fn enrolled() -> Enrolled {
    let app = TestApp::new().await;
    let session = signed_in_user(&app).await;
    let response = enroll(&app, &session).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    let secret = Secret::try_from_base32(response.json["secret"].as_str().unwrap())
        .unwrap()
        .to_vec();
    let recovery_codes = response.json["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    let confirm = app
        .post(
            "/auth/totp/confirm",
            json!({ "code": code(&secret, &app, 0) }),
            Some(&session),
        )
        .await;
    assert_eq!(confirm.status, StatusCode::OK, "{}", confirm.text);
    Enrolled {
        app,
        session,
        secret,
        recovery_codes,
    }
}

/// Password step; returns the mfa_token.
async fn password_step(app: &TestApp) -> String {
    let response = app.sign_in(EMAIL, FIXTURE_PASSWORD, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    assert_eq!(response.json["status"], "totp_required");
    assert!(
        response.session_token().is_none(),
        "no session before the code"
    );
    response.json["mfa_token"].as_str().unwrap().to_owned()
}

async fn second_step(app: &TestApp, mfa_token: &str, body: serde_json::Value) -> TestResponse {
    let mut body = body;
    body["mfa_token"] = json!(mfa_token);
    app.post("/auth/sign-in/totp", body, None).await
}

#[tokio::test]
async fn enrolment_returns_an_otpauth_uri_and_ten_recovery_codes() {
    let app = TestApp::new().await;
    let session = signed_in_user(&app).await;
    let response = enroll(&app, &session).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    let uri = response.json["otpauth_uri"].as_str().unwrap();
    let parsed = url::Url::parse(uri).unwrap();
    assert_eq!(parsed.scheme(), "otpauth");
    assert_eq!(parsed.host_str(), Some("totp"));
    assert!(
        uri.starts_with("otpauth://totp/mild-auth:totp%40example.com?"),
        "{uri}"
    );
    let query: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
    assert_eq!(query["secret"], response.json["secret"].as_str().unwrap());
    assert_eq!(query["issuer"], "mild-auth");
    assert_eq!(
        Secret::try_from_base32(&query["secret"])
            .unwrap()
            .to_vec()
            .len(),
        20,
        "160-bit secret"
    );

    let codes: Vec<&str> = response.json["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert_eq!(codes.len(), 10);
    assert_eq!(
        codes.iter().collect::<std::collections::HashSet<_>>().len(),
        10,
        "all different"
    );
    assert!(
        codes
            .iter()
            .all(|c| c.len() == 19 && c.matches('-').count() == 3),
        "{codes:?}"
    );

    // Nothing is active until confirmed: sign-in still needs only the password.
    assert_eq!(
        credential::Entity::find()
            .filter(credential::Column::Kind.eq("totp"))
            .count(app.db())
            .await
            .unwrap(),
        0
    );
    assert!(
        app.sign_in(EMAIL, FIXTURE_PASSWORD, None)
            .await
            .session_token()
            .is_some()
    );
    let wrong = app
        .post(
            "/auth/totp/confirm",
            json!({ "code": "000000" }),
            Some(&session),
        )
        .await;
    assert_eq!(wrong.error_code(), "invalid_code");
}

#[tokio::test]
async fn secrets_are_encrypted_and_recovery_codes_hashed() {
    let e = enrolled().await;
    let stored = credential::Entity::find()
        .filter(credential::Column::Kind.eq("totp"))
        .one(e.app.db())
        .await
        .unwrap()
        .unwrap();
    assert!(
        stored.secret_hash.starts_with("v2:"),
        "sealed under a data key"
    );
    let base32 = Secret::from(e.secret.clone()).to_base32();
    assert!(!stored.secret_hash.contains(&base32));
    let rows = recovery_code::Entity::find().all(e.app.db()).await.unwrap();
    assert_eq!(rows.len(), 10);
    for code in &e.recovery_codes {
        assert!(
            rows.iter()
                .all(|r| r.code_hash != *code && !r.code_hash.contains(&code.replace('-', "")))
        );
    }
    assert_eq!(
        enroll(&e.app, &e.session).await.error_code(),
        "totp_already_enabled"
    );
}

#[tokio::test]
async fn sign_in_asks_for_the_code_after_the_password() {
    let e = enrolled().await;
    // Wrong password: same answer as without TOTP, no hint that TOTP is on.
    let wrong = e.app.sign_in(EMAIL, "Wrong-Horse-1", None).await;
    assert_eq!(wrong.error_code(), "invalid_credentials");

    e.app.clock.advance(Duration::from_secs(30)); // the confirmation used the current step
    let mfa = password_step(&e.app).await;
    let signed_in = second_step(&e.app, &mfa, json!({ "code": code(&e.secret, &e.app, 0) })).await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text);
    assert_eq!(signed_in.json["user"]["email"], EMAIL);
    assert!(signed_in.session_token().is_some());
    // The mfa_token works once.
    let again = second_step(&e.app, &mfa, json!({ "code": code(&e.secret, &e.app, 30) })).await;
    assert_eq!(again.error_code(), "invalid_mfa_token");
}

#[tokio::test]
async fn a_code_cannot_be_used_twice() {
    let e = enrolled().await;
    e.app.clock.advance(Duration::from_secs(30));
    let current = code(&e.secret, &e.app, 0);
    let first = second_step(
        &e.app,
        &password_step(&e.app).await,
        json!({ "code": current }),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK);
    let replay = second_step(
        &e.app,
        &password_step(&e.app).await,
        json!({ "code": current }),
    )
    .await;
    assert_eq!(replay.error_code(), "invalid_code");
    // The previous step's code is older than the last used one: refused too.
    let older = second_step(
        &e.app,
        &password_step(&e.app).await,
        json!({ "code": code(&e.secret, &e.app, -30) }),
    )
    .await;
    assert_eq!(older.error_code(), "invalid_code");
    // The next period's code works.
    e.app.clock.advance(Duration::from_secs(30));
    let next = second_step(
        &e.app,
        &password_step(&e.app).await,
        json!({ "code": code(&e.secret, &e.app, 0) }),
    )
    .await;
    assert_eq!(next.status, StatusCode::OK, "{}", next.text);
}

#[tokio::test]
async fn one_step_of_clock_drift_is_accepted() {
    let e = enrolled().await;
    e.app.clock.advance(Duration::from_secs(60));
    let ahead = second_step(
        &e.app,
        &password_step(&e.app).await,
        json!({ "code": code(&e.secret, &e.app, 30) }),
    )
    .await;
    assert_eq!(ahead.status, StatusCode::OK);
    e.app.clock.advance(Duration::from_secs(120));
    let far = second_step(
        &e.app,
        &password_step(&e.app).await,
        json!({ "code": code(&e.secret, &e.app, 90) }),
    )
    .await;
    assert_eq!(far.error_code(), "invalid_code");
}

#[tokio::test]
async fn recovery_codes_work_once() {
    let e = enrolled().await;
    let recovery = e.recovery_codes[3].clone();
    let signed_in = second_step(
        &e.app,
        &password_step(&e.app).await,
        json!({ "recovery_code": recovery.to_uppercase() }),
    )
    .await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text);
    let again = second_step(
        &e.app,
        &password_step(&e.app).await,
        json!({ "recovery_code": recovery }),
    )
    .await;
    assert_eq!(again.error_code(), "invalid_code");
    let used = recovery_code::Entity::find()
        .filter(recovery_code::Column::UsedAt.is_not_null())
        .count(e.app.db())
        .await
        .unwrap();
    assert_eq!(used, 1);
}

#[tokio::test]
async fn five_wrong_codes_per_fifteen_minutes() {
    let e = enrolled().await;
    // Confirming the enrolment was an attempt too; start counting in a fresh window.
    e.app.clock.advance(Duration::from_secs(15 * 60));
    let mfa = password_step(&e.app).await;
    for _ in 0..5 {
        assert_eq!(
            second_step(&e.app, &mfa, json!({ "code": "000000" }))
                .await
                .error_code(),
            "invalid_code"
        );
    }
    let limited = second_step(&e.app, &mfa, json!({ "code": code(&e.secret, &e.app, 30) })).await;
    assert_eq!(
        limited.status,
        StatusCode::TOO_MANY_REQUESTS,
        "even the right code waits"
    );
}

#[tokio::test]
async fn the_mfa_token_expires_after_five_minutes() {
    let e = enrolled().await;
    let mfa = password_step(&e.app).await;
    e.app.clock.advance(Duration::from_secs(5 * 60));
    let late = second_step(&e.app, &mfa, json!({ "code": code(&e.secret, &e.app, 0) })).await;
    assert_eq!(late.error_code(), "invalid_mfa_token");
}

#[tokio::test]
async fn totp_can_be_turned_off_with_a_code() {
    let e = enrolled().await;
    let no_code = e
        .app
        .request(
            axum::http::Request::delete("/auth/totp")
                .header("cookie", format!("mild_session={}", e.session))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "code": "000000" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(no_code.error_code(), "invalid_code");
    e.app.clock.advance(Duration::from_secs(30));
    let off = e
        .app
        .request(
            axum::http::Request::delete("/auth/totp")
                .header("cookie", format!("mild_session={}", e.session))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "code": code(&e.secret, &e.app, 0) }).to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(off.status, StatusCode::OK, "{}", off.text);
    assert_eq!(
        recovery_code::Entity::find()
            .count(e.app.db())
            .await
            .unwrap(),
        0
    );
    assert!(
        e.app
            .sign_in(EMAIL, FIXTURE_PASSWORD, None)
            .await
            .session_token()
            .is_some(),
        "password only again"
    );
}
