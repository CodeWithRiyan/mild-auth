//! Sign-in codes, magic links, password reset, attempt limits and rate limits.

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use axum::http::{StatusCode, header};
use common::{NowPlus, TestApp, TestResponse};
use mild_auth::entity::{challenge, credential, session};
use mild_auth::token;
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
use serde_json::json;

const EMAIL: &str = "olivia@example.com";
const PASSWORD: &str = "Correct-Horse-9";
const TEN_MINUTES: Duration = Duration::from_secs(10 * 60);

async fn request(app: &TestApp, kind: &str, email: &str) -> TestResponse {
    app.post(
        &format!("/auth/{kind}/request"),
        json!({ "email": email }),
        None,
    )
    .await
}

async fn otp_verify(app: &TestApp, email: &str, code: &str) -> TestResponse {
    app.post(
        "/auth/otp/verify",
        json!({ "email": email, "code": code }),
        None,
    )
    .await
}

async fn reset_confirm(
    app: &TestApp,
    code: &str,
    new_password: &str,
    session: Option<&str>,
) -> TestResponse {
    app.post(
        "/auth/reset/confirm",
        json!({ "email": EMAIL, "code": code, "new_password": new_password }),
        session,
    )
    .await
}

/// A code that is not `code`.
fn wrong(code: &str) -> String {
    format!("{:06}", (code.parse::<u32>().unwrap() + 1) % 1_000_000)
}

fn header_names(response: &TestResponse) -> BTreeSet<String> {
    response
        .headers
        .keys()
        .map(|k| k.as_str().to_owned())
        .collect()
}

async fn challenges(app: &TestApp, purpose: &str) -> Vec<challenge::Model> {
    challenge::Entity::find()
        .filter(challenge::Column::Purpose.eq(purpose))
        .all(app.db())
        .await
        .unwrap()
}

// ---------------------------------------------------------------------------------------------
// Sign-in code

#[tokio::test]
async fn sign_in_with_a_code() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;

    let response = request(&app, "otp", "  Olivia@Example.com ").await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text);
    let mail = app.last_mail();
    assert_eq!(mail.to, EMAIL);
    assert_eq!(mail.subject, "Your sign-in code");
    assert!(mail.body.contains("expires in 10 minutes"), "{}", mail.body);
    let code = mail.code().unwrap();

    // Stored only as a hash.
    let stored = &challenges(&app, "sign_in").await[0];
    assert!(
        stored.code_hash.starts_with("$argon2id$"),
        "{}",
        stored.code_hash
    );
    assert!(!stored.code_hash.contains(&code));
    assert_eq!(stored.email.as_deref(), Some(EMAIL));
    assert!(stored.user_id.is_some());
    assert_eq!(stored.expires_at, app.clock.now_plus(TEN_MINUTES));

    let signed_in = otp_verify(&app, EMAIL, &code).await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text);
    assert_eq!(signed_in.json["user"]["email"], EMAIL);
    let token = signed_in.session_token().unwrap();
    assert!(
        signed_in
            .set_cookie()
            .unwrap()
            .contains("HttpOnly; Secure; SameSite=Lax")
    );
    let sessions = session::Entity::find().all(app.db()).await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].token_hash, token::hash(&token));

    // A code works once.
    assert_eq!(
        otp_verify(&app, EMAIL, &code).await.error_code(),
        "invalid_code"
    );
    assert!(challenges(&app, "sign_in").await[0].used_at.is_some());
}

#[tokio::test]
async fn code_requests_answer_the_same_for_unknown_addresses() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    app.sign_up("unverified@example.com", PASSWORD).await;
    let mails_before = app.mails().len();

    for kind in ["otp", "magic-link", "reset"] {
        let known = request(&app, kind, EMAIL).await;
        let unknown = request(&app, kind, "nobody@example.com").await;
        let unverified = request(&app, kind, "unverified@example.com").await;
        for other in [&unknown, &unverified] {
            assert_eq!(other.status, known.status, "{kind}");
            assert_eq!(other.text, known.text, "{kind}");
            assert_eq!(header_names(other), header_names(&known), "{kind}");
        }
    }
    // Mails only to accounts: all three kinds to the verified one, a reset code to the
    // unverified one (sign-in codes and links need a verified address).
    let sent: Vec<(String, String)> = app
        .mails()
        .into_iter()
        .skip(mails_before)
        .map(|m| (m.to, m.subject))
        .collect();
    assert_eq!(
        sent,
        [
            (EMAIL.to_owned(), "Your sign-in code".to_owned()),
            (EMAIL.to_owned(), "Your sign-in link".to_owned()),
            (EMAIL.to_owned(), "Your password reset code".to_owned()),
            (
                "unverified@example.com".to_owned(),
                "Your password reset code".to_owned()
            ),
        ]
    );
}

#[tokio::test]
async fn code_expires_after_ten_minutes() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;

    request(&app, "otp", EMAIL).await;
    let code = app.last_mail().code().unwrap();
    app.clock.advance(TEN_MINUTES - Duration::from_secs(1));
    assert_eq!(
        otp_verify(&app, EMAIL, &code).await.status,
        StatusCode::OK,
        "still valid at 9:59"
    );

    request(&app, "otp", EMAIL).await;
    let code = app.last_mail().code().unwrap();
    app.clock.advance(TEN_MINUTES);
    assert_eq!(
        otp_verify(&app, EMAIL, &code).await.error_code(),
        "invalid_code",
        "expired at 10:00"
    );
}

#[tokio::test]
async fn five_wrong_attempts_burn_the_code() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    request(&app, "otp", EMAIL).await;
    let code = app.last_mail().code().unwrap();

    for attempt in 1..=5 {
        let response = otp_verify(&app, EMAIL, &wrong(&code)).await;
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "attempt {attempt}"
        );
        assert_eq!(response.error_code(), "invalid_code");
    }
    assert_eq!(challenges(&app, "sign_in").await[0].attempts, 5);
    // The right code no longer works, and the answer looks the same.
    assert_eq!(
        otp_verify(&app, EMAIL, &code).await.error_code(),
        "invalid_code"
    );
    assert_eq!(session::Entity::find().count(app.db()).await.unwrap(), 0);
}

#[tokio::test]
async fn four_wrong_attempts_then_the_right_code_works() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    request(&app, "otp", EMAIL).await;
    let code = app.last_mail().code().unwrap();
    for _ in 0..4 {
        otp_verify(&app, EMAIL, &wrong(&code)).await;
    }
    assert_eq!(otp_verify(&app, EMAIL, &code).await.status, StatusCode::OK);
}

#[tokio::test]
async fn malformed_codes_do_not_count_as_attempts() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    request(&app, "otp", EMAIL).await;
    for code in ["", "12345", "1234567", "abcdef", "' OR 1=1"] {
        assert_eq!(
            otp_verify(&app, EMAIL, code).await.error_code(),
            "invalid_code"
        );
    }
    assert_eq!(challenges(&app, "sign_in").await[0].attempts, 0);
}

#[tokio::test]
async fn a_new_code_replaces_the_old_one() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    request(&app, "otp", EMAIL).await;
    let first = app.last_mail().code().unwrap();
    request(&app, "otp", EMAIL).await;
    let second = app.last_mail().code().unwrap();
    if first != second {
        assert_eq!(
            otp_verify(&app, EMAIL, &first).await.error_code(),
            "invalid_code"
        );
    }
    assert_eq!(
        otp_verify(&app, EMAIL, &second).await.status,
        StatusCode::OK
    );
}

// ---------------------------------------------------------------------------------------------
// Magic link

fn link_path(body: &str) -> String {
    let url = body
        .split_whitespace()
        .find(|w| w.contains("/auth/magic-link/verify?token="))
        .unwrap();
    url.trim_start_matches("http://localhost:3000").to_owned()
}

async fn post_token(app: &TestApp, link_token: &str) -> TestResponse {
    app.post(
        "/auth/magic-link/verify",
        json!({ "token": link_token }),
        None,
    )
    .await
}

/// Submits the link page's form, as a browser does, with `origin` as the Origin header.
async fn submit_form(app: &TestApp, link_token: &str, origin: Option<&str>) -> TestResponse {
    let mut request = axum::http::Request::post("/auth/magic-link/verify")
        .header(header::HOST, "localhost:3000")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(origin) = origin {
        request = request.header(header::ORIGIN, origin);
    }
    let body = format!("token={}", link_token);
    app.request(request.body(axum::body::Body::from(body)).unwrap())
        .await
}

async fn magic_link(app: &TestApp) -> (String, String) {
    assert_eq!(
        request(app, "magic-link", EMAIL).await.status,
        StatusCode::ACCEPTED
    );
    let path = link_path(&app.last_mail().body);
    let link_token = path.rsplit("token=").next().unwrap().to_owned();
    (path, link_token)
}

#[tokio::test]
async fn sign_in_with_a_magic_link_once() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    let (path, link_token) = magic_link(&app).await;
    assert_eq!(app.last_mail().subject, "Your sign-in link");
    assert_eq!(link_token.len(), 43);
    let stored = &challenges(&app, "magic_link").await[0];
    assert_eq!(
        stored.code_hash,
        token::hash(&link_token),
        "stored only as a hash"
    );

    // Opening the link shows a page with a button; nothing is used up yet.
    let page = app.get(&path, None).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    // Browsers send `Origin: null` with the forms of a `no-referrer` page, which the POST
    // refuses as cross-site: the page must keep the origin.
    assert!(page.text.contains("content=\"same-origin\""));
    assert!(!page.text.contains("no-referrer"));
    assert!(
        page.text.contains(&format!("value=\"{link_token}\"")),
        "{}",
        page.text
    );
    assert!(page.text.contains("<button") && page.text.contains("method=\"post\""));
    assert!(page.session_token().is_none());
    assert!(challenges(&app, "magic_link").await[0].used_at.is_none());

    // Pressing the button (here: the JSON form of it) signs in, once.
    let signed_in = post_token(&app, &link_token).await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text);
    assert_eq!(signed_in.json["user"]["email"], EMAIL);
    assert!(signed_in.session_token().is_some());
    assert_eq!(
        post_token(&app, &link_token).await.error_code(),
        "invalid_token"
    );
    assert_eq!(post_token(&app, "nope").await.error_code(), "invalid_token");
}

#[tokio::test]
async fn mail_scanners_opening_the_link_do_not_use_it_up() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    let (path, link_token) = magic_link(&app).await;
    // Safe Links, Mimecast, ... fetch the link (often more than once) before the person does.
    for _ in 0..3 {
        let scanned = app.get(&path, None).await;
        assert_eq!(scanned.status, StatusCode::OK);
        assert!(
            scanned.session_token().is_none(),
            "a scanner must not get a session"
        );
    }
    assert_eq!(session::Entity::find().count(app.db()).await.unwrap(), 0);
    // The person then presses the button on the page.
    let response = submit_form(&app, &link_token, Some("http://localhost:3000")).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER, "{}", response.text);
    assert_eq!(response.headers[header::LOCATION], "/");
    assert!(response.session_token().is_some());
    assert_eq!(session::Entity::find().count(app.db()).await.unwrap(), 1);
}

#[tokio::test]
async fn the_link_form_must_come_from_this_site() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    let (_, link_token) = magic_link(&app).await;
    let forged = submit_form(&app, &link_token, Some("https://evil.example")).await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    assert!(forged.session_token().is_none());
    assert!(
        challenges(&app, "magic_link").await[0].used_at.is_none(),
        "not used up"
    );
    // Without an Origin header (older browsers), the form still works.
    assert_eq!(
        submit_form(&app, &link_token, None).await.status,
        StatusCode::SEE_OTHER
    );
    // A used link on the page form gives a friendly page, not JSON.
    let again = submit_form(&app, &link_token, Some("http://localhost:3000")).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert!(again.text.contains("invalid or has expired"));
}

#[tokio::test]
async fn the_link_page_escapes_what_it_shows() {
    let app = TestApp::new().await;
    let page = app
        .get(
            "/auth/magic-link/verify?token=%22%3E%3Cscript%3Ealert(1)%3C/script%3E",
            None,
        )
        .await;
    assert!(!page.text.contains("<script>"), "{}", page.text);
    assert!(page.text.contains("&quot;&gt;&lt;script&gt;"));
    let incomplete = app.get("/auth/magic-link/verify", None).await;
    assert!(incomplete.text.contains("incomplete"));
}

#[tokio::test]
async fn magic_link_expires_after_ten_minutes() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    let (_, link_token) = magic_link(&app).await;
    app.clock.advance(TEN_MINUTES);
    assert_eq!(
        post_token(&app, &link_token).await.error_code(),
        "invalid_token"
    );
}

// ---------------------------------------------------------------------------------------------
// Password reset

#[tokio::test]
async fn reset_signs_out_every_other_session() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    let here = app
        .sign_in(EMAIL, PASSWORD, None)
        .await
        .session_token()
        .unwrap();
    let laptop = app
        .sign_in(EMAIL, PASSWORD, None)
        .await
        .session_token()
        .unwrap();
    let phone = app
        .sign_in(EMAIL, PASSWORD, None)
        .await
        .session_token()
        .unwrap();
    // Another user's session must survive.
    app.sign_up_verified("other@example.com", PASSWORD).await;
    let other = app
        .sign_in("other@example.com", PASSWORD, None)
        .await
        .session_token()
        .unwrap();

    request(&app, "reset", EMAIL).await;
    let mail = app.last_mail();
    assert_eq!(mail.subject, "Your password reset code");
    let code = mail.code().unwrap();

    let response = reset_confirm(&app, &code, "New-Horse-10", Some(&here)).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    assert_eq!(response.json, json!({ "status": "password_reset" }));

    let left: BTreeSet<String> = session::Entity::find()
        .all(app.db())
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.token_hash)
        .collect();
    assert!(
        left.contains(&token::hash(&here)),
        "this browser stays signed in"
    );
    assert!(
        left.contains(&token::hash(&other)),
        "other users are not affected"
    );
    assert!(!left.contains(&token::hash(&laptop)));
    assert!(!left.contains(&token::hash(&phone)));
    assert_eq!(left.len(), 2);

    assert_eq!(
        app.sign_in(EMAIL, PASSWORD, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.sign_in(EMAIL, "New-Horse-10", None).await.status,
        StatusCode::OK
    );
    assert_eq!(
        reset_confirm(&app, &code, "Newer-Horse-11", None)
            .await
            .error_code(),
        "invalid_code"
    );
}

#[tokio::test]
async fn reset_without_a_session_signs_out_everywhere() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    app.sign_in(EMAIL, PASSWORD, None).await;
    app.sign_in(EMAIL, PASSWORD, None).await;
    request(&app, "reset", EMAIL).await;
    let code = app.last_mail().code().unwrap();
    assert_eq!(
        reset_confirm(&app, &code, "New-Horse-10", None)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(session::Entity::find().count(app.db()).await.unwrap(), 0);
}

#[tokio::test]
async fn reset_checks_the_new_password_before_the_code() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    request(&app, "reset", EMAIL).await;
    let code = app.last_mail().code().unwrap();

    let weak = reset_confirm(&app, &code, "weakpassword", None).await;
    assert_eq!(weak.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        weak.json["error"]["details"]["fields"]["new_password"][0]["code"],
        "too_weak"
    );
    assert!(!weak.text.contains("weakpassword"));
    assert_eq!(
        challenges(&app, "reset_password").await[0].attempts,
        0,
        "no attempt used"
    );

    assert_eq!(
        reset_confirm(&app, &code, "New-Horse-10", None)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn reset_verifies_an_unverified_email_and_replaces_its_password() {
    let app = TestApp::new().await;
    app.sign_up(EMAIL, PASSWORD).await;
    request(&app, "reset", EMAIL).await;
    let code = app.last_mail().code().unwrap();
    assert_eq!(
        reset_confirm(&app, &code, "New-Horse-10", None)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        app.sign_in(EMAIL, "New-Horse-10", None).await.status,
        StatusCode::OK,
        "verified now"
    );
    assert_eq!(credential::Entity::find().count(app.db()).await.unwrap(), 1);
}

#[tokio::test]
async fn reset_codes_also_allow_five_wrong_attempts() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    request(&app, "reset", EMAIL).await;
    let code = app.last_mail().code().unwrap();
    for _ in 0..5 {
        assert_eq!(
            reset_confirm(&app, &wrong(&code), "New-Horse-10", None)
                .await
                .error_code(),
            "invalid_code"
        );
    }
    assert_eq!(
        reset_confirm(&app, &code, "New-Horse-10", None)
            .await
            .error_code(),
        "invalid_code"
    );
    assert_eq!(
        app.sign_in(EMAIL, PASSWORD, None).await.status,
        StatusCode::OK,
        "password unchanged"
    );
}

// ---------------------------------------------------------------------------------------------
// Rate limits

#[tokio::test]
async fn five_requests_per_email_per_fifteen_minutes() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    // Shared by the three request routes.
    for kind in ["otp", "magic-link", "reset", "otp", "otp"] {
        assert_eq!(
            request(&app, kind, EMAIL).await.status,
            StatusCode::ACCEPTED,
            "{kind}"
        );
    }
    let limited = request(&app, "reset", EMAIL).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.error_code(), "rate_limited");
    assert_eq!(limited.headers[header::RETRY_AFTER], "900");
    assert_eq!(limited.json["error"]["details"]["retry_after_seconds"], 900);
    // Unknown addresses are limited the same way.
    for _ in 0..5 {
        assert_eq!(
            request(&app, "otp", "nobody@example.com").await.status,
            StatusCode::ACCEPTED
        );
    }
    assert_eq!(
        request(&app, "otp", "nobody@example.com").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );

    app.clock.advance(Duration::from_secs(14 * 60));
    let later = request(&app, "otp", EMAIL).await;
    assert_eq!(later.headers[header::RETRY_AFTER], "60");
    app.clock.advance(Duration::from_secs(60));
    assert_eq!(
        request(&app, "otp", EMAIL).await.status,
        StatusCode::ACCEPTED,
        "new window"
    );
}

#[tokio::test]
async fn five_requests_per_ip_per_fifteen_minutes() {
    let app = TestApp::new().await;
    let ip = "203.0.113.7";
    for i in 0..5 {
        let response = app
            .post_from(
                ip,
                "/auth/otp/request",
                json!({ "email": format!("u{i}@example.com") }),
            )
            .await;
        assert_eq!(response.status, StatusCode::ACCEPTED);
    }
    let limited = app
        .post_from(
            ip,
            "/auth/reset/request",
            json!({ "email": "fresh@example.com" }),
        )
        .await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.error_code(), "rate_limited");
    // Another client is not affected; IPv6 works too.
    let other = app
        .post_from(
            "2001:db8::1",
            "/auth/otp/request",
            json!({ "email": "fresh@example.com" }),
        )
        .await;
    assert_eq!(other.status, StatusCode::ACCEPTED);
    app.clock.advance(Duration::from_secs(15 * 60));
    let later = app
        .post_from(
            ip,
            "/auth/otp/request",
            json!({ "email": "fresh@example.com" }),
        )
        .await;
    assert_eq!(later.status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn invalid_emails_are_rejected_before_counting() {
    let app = TestApp::new().await;
    for _ in 0..7 {
        let response = request(&app, "otp", "not-an-email").await;
        assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(response.error_code(), "validation_failed");
    }
}
