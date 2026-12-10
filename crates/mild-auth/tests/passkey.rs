//! Passkeys with a software authenticator (real WebAuthn ceremonies, offline).
#![cfg(feature = "passkey")]

mod common;

use axum::http::StatusCode;
use common::{FIXTURE_PASSWORD, TestApp, TestResponse, test_config};
use mild_auth::entity::credential;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::{Value, json};
use url::Url;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse};

const ORIGIN: &str = "https://auth.example.test";
const EMAIL: &str = "passkey@example.com";

async fn app() -> TestApp {
    let mut config = test_config();
    config.passkey_rp_id = "auth.example.test".into();
    config.passkey_origin = ORIGIN.into();
    TestApp::with_config(config).await
}

async fn signed_in(app: &TestApp, email: &str) -> String {
    app.sign_up_verified(email, FIXTURE_PASSWORD).await;
    app.sign_in(email, FIXTURE_PASSWORD, None)
        .await
        .session_token()
        .unwrap()
}

/// Registers a passkey on `authenticator` for the signed-in user.
async fn register(app: &TestApp, session: &str, authenticator: &mut SoftPasskey) -> TestResponse {
    let start = app
        .post("/auth/passkey/register/start", json!({}), Some(session))
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.text);
    let options: CreationChallengeResponse =
        serde_json::from_value(start.json["options"].clone()).unwrap();
    let credential = authenticator
        .do_registration(Url::parse(ORIGIN).unwrap(), options)
        .unwrap();
    app.post(
        "/auth/passkey/register/finish",
        json!({ "registration_id": start.json["registration_id"], "credential": credential }),
        Some(session),
    )
    .await
}

/// Starts a passkey sign-in and lets `authenticator` answer; returns (authentication_id, credential).
async fn authenticate(
    app: &TestApp,
    email: &str,
    authenticator: &mut SoftPasskey,
    origin: &str,
) -> (Value, Value) {
    let start = app
        .post(
            "/auth/passkey/sign-in/start",
            json!({ "email": email }),
            None,
        )
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.text);
    let options: RequestChallengeResponse =
        serde_json::from_value(start.json["options"].clone()).unwrap();
    let credential = authenticator
        .do_authentication(Url::parse(origin).unwrap(), options)
        .unwrap();
    (
        start.json["authentication_id"].clone(),
        serde_json::to_value(credential).unwrap(),
    )
}

async fn finish(app: &TestApp, id: &Value, credential: &Value) -> TestResponse {
    app.post(
        "/auth/passkey/sign-in/finish",
        json!({ "authentication_id": id, "credential": credential }),
        None,
    )
    .await
}

#[tokio::test]
async fn register_a_passkey_then_sign_in_with_it() {
    let app = app().await;
    let session = signed_in(&app, EMAIL).await;
    let mut authenticator = SoftPasskey::new(true);
    let registered = register(&app, &session, &mut authenticator).await;
    assert_eq!(
        registered.status,
        StatusCode::CREATED,
        "{}",
        registered.text
    );

    let stored = credential::Entity::find()
        .filter(credential::Column::Kind.eq("passkey"))
        .all(app.db())
        .await
        .unwrap();
    assert_eq!(stored.len(), 1, "stored as kind = passkey");
    let before: Value = serde_json::from_str(&stored[0].secret_hash).unwrap();

    let (id, credential) = authenticate(&app, EMAIL, &mut authenticator, ORIGIN).await;
    let signed_in = finish(&app, &id, &credential).await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text);
    assert_eq!(signed_in.json["user"]["email"], EMAIL);
    assert!(signed_in.session_token().is_some());

    // The signature counter moved forward and was saved.
    let after: Value = serde_json::from_str(
        &credential::Entity::find_by_id(stored[0].id)
            .one(app.db())
            .await
            .unwrap()
            .unwrap()
            .secret_hash,
    )
    .unwrap();
    let counter = |v: &Value| {
        v.pointer("/cred/counter")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("no counter in {v}"))
    };
    assert!(
        counter(&after) > counter(&before),
        "counter {} -> {}",
        counter(&before),
        counter(&after)
    );
}

#[tokio::test]
async fn a_signed_assertion_cannot_be_replayed() {
    let app = app().await;
    let session = signed_in(&app, EMAIL).await;
    let mut authenticator = SoftPasskey::new(true);
    register(&app, &session, &mut authenticator).await;
    let (id, credential) = authenticate(&app, EMAIL, &mut authenticator, ORIGIN).await;
    assert_eq!(finish(&app, &id, &credential).await.status, StatusCode::OK);
    assert_eq!(
        finish(&app, &id, &credential).await.error_code(),
        "invalid_passkey",
        "ceremony used"
    );
    // An old answer does not fit a new ceremony's challenge either.
    let (new_id, _) = authenticate(&app, EMAIL, &mut authenticator, ORIGIN).await;
    assert_eq!(
        finish(&app, &new_id, &credential).await.error_code(),
        "invalid_passkey"
    );
}

#[tokio::test]
async fn the_origin_must_match() {
    let app = app().await;
    let session = signed_in(&app, EMAIL).await;
    let mut authenticator = SoftPasskey::new(true);
    register(&app, &session, &mut authenticator).await;
    let start = app
        .post(
            "/auth/passkey/sign-in/start",
            json!({ "email": EMAIL }),
            None,
        )
        .await;
    let options: RequestChallengeResponse =
        serde_json::from_value(start.json["options"].clone()).unwrap();
    // A phishing site cannot get an answer for this site: the authenticator signs its own origin.
    match authenticator.do_authentication(
        Url::parse("https://auth.example.test.evil.example").unwrap(),
        options,
    ) {
        Err(_) => {}
        Ok(credential) => {
            let response = finish(
                &app,
                &start.json["authentication_id"],
                &serde_json::to_value(credential).unwrap(),
            )
            .await;
            assert_eq!(response.error_code(), "invalid_passkey");
        }
    }
}

#[tokio::test]
async fn registration_needs_a_session_and_is_per_user() {
    let app = app().await;
    let anonymous = app
        .post("/auth/passkey/register/start", json!({}), None)
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let alice = signed_in(&app, EMAIL).await;
    let mallory = signed_in(&app, "mallory@example.com").await;
    let start = app
        .post("/auth/passkey/register/start", json!({}), Some(&alice))
        .await;
    let options: CreationChallengeResponse =
        serde_json::from_value(start.json["options"].clone()).unwrap();
    let credential = SoftPasskey::new(true)
        .do_registration(Url::parse(ORIGIN).unwrap(), options)
        .unwrap();
    let body =
        json!({ "registration_id": start.json["registration_id"], "credential": credential });
    let stolen = app
        .post(
            "/auth/passkey/register/finish",
            body.clone(),
            Some(&mallory),
        )
        .await;
    assert_eq!(
        stolen.error_code(),
        "invalid_passkey",
        "another user's ceremony"
    );
    assert_eq!(
        app.post("/auth/passkey/register/finish", body, Some(&alice))
            .await
            .status,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn addresses_without_passkeys_are_told_so() {
    let app = app().await;
    signed_in(&app, EMAIL).await;
    for email in [EMAIL, "nobody@example.com"] {
        let response = app
            .post(
                "/auth/passkey/sign-in/start",
                json!({ "email": email }),
                None,
            )
            .await;
        assert_eq!(response.error_code(), "passkey_not_available", "{email}");
    }
}

#[tokio::test]
async fn a_second_passkey_can_be_added_and_both_work() {
    let app = app().await;
    let session = signed_in(&app, EMAIL).await;
    let mut laptop = SoftPasskey::new(true);
    let mut phone = SoftPasskey::new(true);
    assert_eq!(
        register(&app, &session, &mut laptop).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        register(&app, &session, &mut phone).await.status,
        StatusCode::CREATED
    );
    for authenticator in [&mut laptop, &mut phone] {
        let (id, credential) = authenticate(&app, EMAIL, authenticator, ORIGIN).await;
        assert_eq!(finish(&app, &id, &credential).await.status, StatusCode::OK);
    }
}
