mod common;

use std::collections::BTreeSet;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use chrono::Utc;
use common::{TEST_PASSWORD_PARAMS, TestApp, test_config};
use mild_auth::entity::{credential, one_time_token, session, user};
use mild_auth::{PasswordParams, token};
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter};
use serde_json::{Value, json};

const PASSWORD: &str = "Correct-Horse-9";

async fn session_count(app: &TestApp) -> u64 {
    session::Entity::find().count(app.db()).await.unwrap()
}

/// Header names of a response, for comparing responses whose values (request ids) differ.
fn header_names(headers: &axum::http::HeaderMap) -> BTreeSet<String> {
    headers.keys().map(|k| k.as_str().to_owned()).collect()
}

#[tokio::test]
async fn existing_email_gets_the_same_response_as_a_new_one() {
    let app = TestApp::new().await;

    let new = app.sign_up("alice@example.com", PASSWORD).await;
    // Same address, not verified yet (and written differently).
    let unverified = app.sign_up("  Alice@Example.com ", "Another-Pass-1").await;
    let token = app.last_mail().token().unwrap();
    assert_eq!(app.verify(&token).await.status, StatusCode::OK);
    // Same address, verified account.
    let verified = app.sign_up("alice@example.com", "Yet-Another-2!").await;

    assert_eq!(new.status, StatusCode::ACCEPTED, "{}", new.text);
    assert_eq!(
        new.json,
        json!({ "status": "check_email", "message": "Check your inbox to continue." })
    );
    for other in [&unverified, &verified] {
        assert_eq!(other.status, new.status);
        assert_eq!(other.text, new.text);
        assert_eq!(header_names(&other.headers), header_names(&new.headers));
        assert!(other.set_cookie().is_none());
    }

    // One account; the mailbox owner learns what happened.
    let users = user::Entity::find().all(app.db()).await.unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].email, "alice@example.com");
    let mails = app.mails();
    assert_eq!(mails.len(), 3);
    assert!(mails.iter().all(|m| m.to == "alice@example.com"));
    assert_eq!(mails[0].subject, "Confirm your email address");
    assert_eq!(mails[1].subject, "Confirm your email address");
    assert_eq!(mails[2].subject, "You already have an account");
    assert_eq!(mails[2].token(), None);

    // The verified account kept its password.
    assert_eq!(
        app.sign_in("alice@example.com", PASSWORD, None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.sign_in("alice@example.com", "Another-Pass-1", None)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn signed_in_user_is_signed_out() {
    let app = TestApp::new().await;
    app.sign_up_verified("bob@example.com", PASSWORD).await;

    let signed_in = app.sign_in("Bob@Example.com", PASSWORD, None).await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text);
    assert_eq!(signed_in.json["user"]["email"], "bob@example.com");
    assert!(signed_in.json["user"]["email_verified_at"].is_string());

    // Cookie: HttpOnly, Secure, SameSite=Lax, a random 32-byte token.
    let cookie = signed_in.set_cookie().unwrap();
    for attribute in [
        "HttpOnly",
        "Secure",
        "SameSite=Lax",
        "Path=/",
        "Max-Age=1209600",
    ] {
        assert!(
            cookie.split("; ").any(|a| a == attribute),
            "{attribute} missing: {cookie}"
        );
    }
    let token = signed_in.session_token().unwrap();
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&token)
        .unwrap();
    assert_eq!(raw.len(), 32);

    // Stored only as a hash.
    let sessions = session::Entity::find().all(app.db()).await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].token_hash, token::hash(&token));
    assert_ne!(sessions[0].token_hash, token);
    assert!(sessions[0].expires_at > Utc::now());

    let signed_out = app.sign_out(Some(&token)).await;
    assert_eq!(signed_out.status, StatusCode::OK, "{}", signed_out.text);
    assert_eq!(signed_out.json, json!({ "status": "signed_out" }));
    let cleared = signed_out.set_cookie().unwrap();
    assert!(
        cleared.starts_with("mild_session=;") && cleared.contains("Max-Age=0"),
        "{cleared}"
    );
    assert_eq!(session_count(&app).await, 0, "the session must be deleted");

    // Signing out again (or without a cookie) is harmless.
    assert_eq!(app.sign_out(Some(&token)).await.status, StatusCode::OK);
    assert_eq!(app.sign_out(None).await.status, StatusCode::OK);
}

#[tokio::test]
async fn sign_out_only_ends_its_own_session() {
    let app = TestApp::new().await;
    app.sign_up_verified("carol@example.com", PASSWORD).await;
    let laptop = app
        .sign_in("carol@example.com", PASSWORD, None)
        .await
        .session_token()
        .unwrap();
    let phone = app
        .sign_in("carol@example.com", PASSWORD, None)
        .await
        .session_token()
        .unwrap();

    app.sign_out(Some(&laptop)).await;
    let left = session::Entity::find().all(app.db()).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].token_hash, token::hash(&phone));
}

#[tokio::test]
async fn every_sign_in_gets_a_new_token() {
    let app = TestApp::new().await;
    app.sign_up_verified("dave@example.com", PASSWORD).await;

    let first = app
        .sign_in("dave@example.com", PASSWORD, None)
        .await
        .session_token()
        .unwrap();
    // Signing in again from the same browser replaces its session.
    let second = app
        .sign_in("dave@example.com", PASSWORD, Some(&first))
        .await
        .session_token()
        .unwrap();
    assert_ne!(first, second);
    let sessions = session::Entity::find().all(app.db()).await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].token_hash, token::hash(&second));
}

#[tokio::test]
async fn verification_link_works_once() {
    let app = TestApp::new().await;
    app.sign_up("erin@example.com", PASSWORD).await;
    let mail = app.last_mail();
    assert!(
        mail.body
            .contains("https://app.example.test/verify-email?token="),
        "{}",
        mail.body
    );
    let token = mail.token().unwrap();
    // Only the hash is stored.
    let stored = one_time_token::Entity::find()
        .one(app.db())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.token_hash, token::hash(&token));

    let first = app.verify(&token).await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.json, json!({ "status": "email_verified" }));
    let user = user::Entity::find().one(app.db()).await.unwrap().unwrap();
    assert!(user.email_verified_at.is_some());

    let second = app.verify(&token).await;
    assert_eq!(second.status, StatusCode::BAD_REQUEST);
    assert_eq!(second.error_code(), "invalid_token");
    assert_eq!(
        app.verify("made-up-token").await.error_code(),
        "invalid_token"
    );
}

#[tokio::test]
async fn expired_verification_link_is_rejected() {
    let app = TestApp::new().await;
    app.sign_up("frank@example.com", PASSWORD).await;
    let token = app.last_mail().token().unwrap();
    one_time_token::Entity::update_many()
        .col_expr(
            one_time_token::Column::ExpiresAt,
            Expr::value(Utc::now() - chrono::Duration::minutes(1)),
        )
        .exec(app.db())
        .await
        .unwrap();

    assert_eq!(app.verify(&token).await.error_code(), "invalid_token");
    let user = user::Entity::find().one(app.db()).await.unwrap().unwrap();
    assert!(user.email_verified_at.is_none());
    assert_eq!(
        one_time_token::Entity::find()
            .count(app.db())
            .await
            .unwrap(),
        0,
        "expired token removed"
    );
}

#[tokio::test]
async fn signing_up_again_before_verifying_replaces_password_and_link() {
    let app = TestApp::new().await;
    app.sign_up("grace@example.com", "First-Pass-1!").await;
    let old_link = app.last_mail().token().unwrap();
    app.sign_up("grace@example.com", "Second-Pass-2!").await;
    let new_link = app.last_mail().token().unwrap();

    assert_eq!(app.verify(&old_link).await.error_code(), "invalid_token");
    assert_eq!(app.verify(&new_link).await.status, StatusCode::OK);
    assert_eq!(
        app.sign_in("grace@example.com", "First-Pass-1!", None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.sign_in("grace@example.com", "Second-Pass-2!", None)
            .await
            .status,
        StatusCode::OK
    );
    let credentials = credential::Entity::find().count(app.db()).await.unwrap();
    assert_eq!(credentials, 1);
}

#[tokio::test]
async fn sign_in_does_not_reveal_whether_an_email_exists() {
    let app = TestApp::new().await;
    app.sign_up_verified("heidi@example.com", PASSWORD).await;

    let wrong_password = app
        .sign_in("heidi@example.com", "wrong password", None)
        .await;
    let unknown_email = app.sign_in("nobody@example.com", PASSWORD, None).await;
    for response in [&wrong_password, &unknown_email] {
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
        assert_eq!(response.error_code(), "invalid_credentials");
        assert!(response.set_cookie().is_none());
    }
    assert_eq!(
        wrong_password.json["error"]["message"],
        unknown_email.json["error"]["message"]
    );
    assert_eq!(session_count(&app).await, 0);
}

#[tokio::test]
async fn unverified_email_cannot_sign_in_unless_configured() {
    let app = TestApp::new().await;
    app.sign_up("ivan@example.com", PASSWORD).await;
    let response = app.sign_in("ivan@example.com", PASSWORD, None).await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.error_code(), "email_not_verified");
    // The password is checked first: a wrong one gets the generic answer.
    assert_eq!(
        app.sign_in("ivan@example.com", "wrong password", None)
            .await
            .error_code(),
        "invalid_credentials"
    );

    let mut config = test_config();
    config.require_verified_email = false;
    let relaxed = TestApp::with_db(config, app.db().clone());
    assert_eq!(
        relaxed
            .sign_in("ivan@example.com", PASSWORD, None)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn hash_with_old_parameters_signs_in_and_is_upgraded() {
    let app = TestApp::new().await;
    app.sign_up_verified("judy@example.com", PASSWORD).await;
    let old_hash = credential::Entity::find()
        .one(app.db())
        .await
        .unwrap()
        .unwrap()
        .secret_hash;
    assert!(old_hash.contains("$m=64,t=1,p=1$"), "{old_hash}");

    // The operator raises the cost; existing users still sign in...
    let mut config = test_config();
    config.password = PasswordParams {
        memory_kib: 128,
        iterations: 2,
        parallelism: 2,
    };
    assert_ne!(config.password, TEST_PASSWORD_PARAMS);
    let upgraded = TestApp::with_db(config, app.db().clone());
    assert_eq!(
        upgraded
            .sign_in("judy@example.com", PASSWORD, None)
            .await
            .status,
        StatusCode::OK
    );

    // ...and their hash now uses the new parameters.
    let new_hash = credential::Entity::find()
        .one(app.db())
        .await
        .unwrap()
        .unwrap()
        .secret_hash;
    assert!(new_hash.contains("$m=128,t=2,p=2$"), "{new_hash}");
    assert_eq!(
        upgraded
            .sign_in("judy@example.com", PASSWORD, None)
            .await
            .status,
        StatusCode::OK
    );
}

/// Validation codes reported for `field`, in order.
fn field_codes(response: &common::TestResponse, field: &str) -> Vec<String> {
    response.json["error"]["details"]["fields"][field]
        .as_array()
        .map(|errors| {
            errors
                .iter()
                .map(|e| e["code"].as_str().unwrap().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// The keys allowed in an error object.
fn assert_error_shape(response: &common::TestResponse) {
    let error = response.json["error"]
        .as_object()
        .unwrap_or_else(|| panic!("{}", response.text));
    assert_eq!(
        response.json.as_object().unwrap().len(),
        1,
        "only `error` at the top: {}",
        response.text
    );
    for key in ["code", "message", "request_id"] {
        assert!(error[key].is_string(), "{key} missing: {}", response.text);
    }
    assert!(
        error
            .keys()
            .all(|k| ["code", "message", "request_id", "details"].contains(&k.as_str()))
    );
    assert_eq!(error["request_id"], response.request_id());
}

#[tokio::test]
async fn error_bodies_have_code_message_and_request_id() {
    let app = TestApp::new().await;
    let secret = "short7!";
    let response = app
        .post(
            "/auth/sign-up",
            json!({ "email": "not-an-email", "password": secret, "name": "x" }),
            None,
        )
        .await;
    assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_error_shape(&response);
    assert_eq!(response.error_code(), "validation_failed");
    let fields = &response.json["error"]["details"]["fields"];
    assert_eq!(field_codes(&response, "email"), ["invalid_email"]);
    assert_eq!(field_codes(&response, "password"), ["length", "too_weak"]);
    assert_eq!(
        fields["password"][0]["message"],
        "must be 8 to 128 characters"
    );
    assert_eq!(
        fields["password"][1]["message"],
        "must contain an uppercase letter"
    );
    assert_eq!(field_codes(&response, "name"), ["length"]);
    assert!(
        !response.text.contains(secret),
        "password echoed: {}",
        response.text
    );
    assert!(
        !response.text.contains("not-an-email"),
        "input echoed: {}",
        response.text
    );

    // A plain client request id is kept; anything else is replaced.
    let request = Request::post("/auth/verify-email")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-request-id", "trace-123")
        .body(Body::from(r#"{"token":"nope"}"#))
        .unwrap();
    let response = app.request(request).await;
    assert_error_shape(&response);
    assert_eq!(response.request_id(), "trace-123");
    assert!(response.json["error"].get("details").is_none());
    assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn bad_requests_never_echo_the_body() {
    let app = TestApp::new().await;
    let cases: Vec<(Request<Body>, StatusCode, &str)> = vec![
        // serde would quote the number in its message
        (
            Request::post("/auth/sign-in")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"email":"a@example.com","password":918273645}"#,
                ))
                .unwrap(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_body",
        ),
        (
            Request::post("/auth/sign-up")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"email":"a@example.com","password":"918273645"#,
                ))
                .unwrap(),
            StatusCode::BAD_REQUEST,
            "invalid_json",
        ),
        (
            Request::post("/auth/sign-in")
                .body(Body::from(
                    r#"{"email":"a@example.com","password":"918273645"}"#,
                ))
                .unwrap(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
        ),
        (
            Request::post("/auth/sign-in")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"email":"a@example.com","password":"918273645{}"}}"#,
                    "x".repeat(20_000)
                )))
                .unwrap(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
        ),
        (
            Request::get("/auth/sign-in").body(Body::empty()).unwrap(),
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
        ),
    ];
    for (request, status, code) in cases {
        let response = app.request(request).await;
        assert_eq!(response.status, status, "{}", response.text);
        assert_error_shape(&response);
        assert_eq!(response.error_code(), code);
        assert!(
            !response.text.contains("918273645"),
            "body echoed: {}",
            response.text
        );
    }
}

#[tokio::test]
async fn internal_errors_hide_sql_paths_and_passwords() {
    let app = TestApp::new().await;
    app.sign_up_verified("mallory@example.com", PASSWORD).await;
    // Break the database under the running app.
    // (auth_refresh_tokens references auth_sessions, so it goes first.)
    app.db()
        .execute_unprepared("DROP TABLE auth_refresh_tokens")
        .await
        .unwrap();
    app.db()
        .execute_unprepared("DROP TABLE auth_sessions")
        .await
        .unwrap();

    let response = app.sign_in("mallory@example.com", PASSWORD, None).await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_error_shape(&response);
    assert_eq!(response.error_code(), "internal_error");
    let error: &Value = &response.json["error"];
    assert!(error.get("details").is_none());
    let text = response.text.to_lowercase();
    for leak in [
        "auth_sessions",
        "insert",
        "select",
        "sql",
        "table",
        "panicked",
        ".rs",
        "/home",
        "\\",
        PASSWORD,
    ] {
        assert!(
            !text.contains(&leak.to_lowercase()),
            "{leak:?} leaked: {}",
            response.text
        );
    }
}

#[tokio::test]
async fn user_records_match_the_requests() {
    let app = TestApp::new().await;
    app.post(
        "/auth/sign-up",
        json!({ "email": "Kim@Example.com", "password": PASSWORD, "name": "  Kim  " }),
        None,
    )
    .await;
    let user = user::Entity::find().one(app.db()).await.unwrap().unwrap();
    assert_eq!(user.email, "kim@example.com");
    assert_eq!(user.name.as_deref(), Some("Kim"));
    assert!(user.email_verified_at.is_none());
    let credential = credential::Entity::find()
        .filter(credential::Column::UserId.eq(user.id))
        .one(app.db())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(credential.kind, "password");
    assert!(credential.secret_hash.starts_with("$argon2id$"));
    assert!(!credential.secret_hash.contains(PASSWORD));
}
