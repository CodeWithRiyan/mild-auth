//! The security log (`auth_security_events`): sign-ins, failures, lockouts and role changes,
//! with IP and User-Agent, never passwords, codes or tokens.
//!
//! Done criterion: a failed sign-in appears in the log without the attempted password.

mod common;

use std::net::{IpAddr, SocketAddr};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use common::{FIXTURE_PASSWORD, TestApp, TestResponse, fixture, send};
use mild_auth::entity::security_event;
use mild_auth::security::SecurityEvent;
use sea_orm::EntityTrait;
use serde_json::{Value, json};

// Test-only passwords: wrong guesses for the security log cases.
const GUESS_PASSWORD: &str = "Guess-Horse-1!";
const WRONG_PASSWORD: &str = "Wrong-Horse-77!";
const SHORT_GUESS: &str = "Guess-1!";
const ONE_CHAR: &str = "x";

const IP: &str = "203.0.113.7";
const AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) SecurityLogTest/1.0";

/// POSTs JSON from `IP` with the `AGENT` User-Agent.
async fn post_as_client(app: &TestApp, path: &str, body: Value) -> TestResponse {
    let mut request = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::USER_AGENT, AGENT)
        .body(Body::from(body.to_string()))
        .unwrap();
    let addr = SocketAddr::new(IP.parse::<IpAddr>().unwrap(), 40000);
    request.extensions_mut().insert(ConnectInfo(addr));
    app.request(request).await
}

/// The text columns of every row, as stored (not through the API). Ids and times are left out:
/// a 6-digit code could appear in them by chance.
async fn raw_table(app: &TestApp) -> String {
    security_event::Entity::find()
        .all(app.db())
        .await
        .unwrap()
        .into_iter()
        .map(|row| {
            format!(
                "{}|{:?}|{:?}|{:?}|{}\n",
                row.kind, row.email, row.ip, row.user_agent, row.details
            )
        })
        .collect()
}

/// `secret` is neither in the table nor in what the API shows of `events`.
fn assert_absent(table: &str, events: &[SecurityEvent], secret: &str) {
    assert!(!table.contains(secret), "{secret:?} is in the table");
    for event in events {
        let shown = format!(
            "{}|{:?}|{:?}|{:?}|{}",
            event.kind, event.email, event.ip, event.user_agent, event.details
        );
        assert!(!shown.contains(secret), "{secret:?} is in {shown}");
    }
}

// ---------------------------------------------------------------------------------------------
// The done criterion

#[tokio::test]
async fn a_failed_sign_in_is_logged_without_the_attempted_password() {
    let app = TestApp::new().await;
    app.sign_up_verified("alice@example.com", FIXTURE_PASSWORD)
        .await;
    let before = app.security_events(None).await;
    assert!(before.is_empty(), "sign-up logs nothing: {before:?}");

    let attempted = "Wrong-Horse-77!";
    let failed = post_as_client(
        &app,
        "/auth/sign-in",
        json!({ "email": "Alice@Example.com", "password": attempted }),
    )
    .await;
    assert_eq!(failed.status, StatusCode::UNAUTHORIZED);
    assert_eq!(failed.error_code(), "invalid_credentials");

    let events = app.security_events(Some("sign_in_failed")).await;
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.email.as_deref(), Some("alice@example.com"));
    assert_eq!(event.ip.as_deref(), Some(IP));
    assert_eq!(event.user_agent.as_deref(), Some(AGENT));
    assert!(event.user_id.is_some(), "the account is known");
    assert_eq!(
        event.details,
        json!({ "method": "password", "reason": "wrong_password" })
    );
    assert_absent(&raw_table(&app).await, &events, attempted);

    // The operator sees it through the admin route, still without the password.
    let listed = app
        .admin(
            Method::GET,
            "/admin/security-events?kind=sign_in_failed",
            None,
        )
        .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text);
    assert_eq!(listed.json.as_array().unwrap().len(), 1);
    assert_eq!(listed.json[0]["details"]["reason"], "wrong_password");
    assert!(!listed.text.contains(attempted));
}

#[tokio::test]
async fn every_kind_of_password_failure_and_the_sign_in_are_logged() {
    let app = TestApp::new().await;
    app.sign_up_verified("alice@example.com", FIXTURE_PASSWORD)
        .await;
    // Unknown address.
    post_as_client(
        &app,
        "/auth/sign-in",
        json!({ "email": "nobody@example.com", "password": GUESS_PASSWORD }),
    )
    .await;
    // A password typed into the email field is not kept.
    post_as_client(
        &app,
        "/auth/sign-in",
        json!({ "email": "Typed-Into-Email-9!", "password": ONE_CHAR }),
    )
    .await;
    // Not verified yet.
    app.sign_up("bob@example.com", FIXTURE_PASSWORD).await;
    let unverified = post_as_client(
        &app,
        "/auth/sign-in",
        json!({ "email": "bob@example.com", "password": FIXTURE_PASSWORD }),
    )
    .await;
    assert_eq!(unverified.error_code(), "email_not_verified");
    // Success.
    let ok = post_as_client(
        &app,
        "/auth/sign-in",
        json!({ "email": "alice@example.com", "password": FIXTURE_PASSWORD }),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK);

    let failed = app.security_events(Some("sign_in_failed")).await;
    let reasons: Vec<(&str, Option<&str>)> = failed
        .iter()
        .rev()
        .map(|e| (e.details["reason"].as_str().unwrap(), e.email.as_deref()))
        .collect();
    assert_eq!(
        reasons,
        [
            ("unknown_email", Some("nobody@example.com")),
            ("unknown_email", None),
            ("email_not_verified", Some("bob@example.com")),
        ]
    );
    assert!(failed[2].user_id.is_none());
    assert!(failed[0].user_id.is_some());

    let signed_in = app.security_events(Some("sign_in")).await;
    assert_eq!(signed_in.len(), 1);
    assert_eq!(signed_in[0].details, json!({ "method": "password" }));
    assert_eq!(signed_in[0].ip.as_deref(), Some(IP));
    assert_eq!(signed_in[0].user_agent.as_deref(), Some(AGENT));

    let rows = raw_table(&app).await;
    let all = app.security_events(None).await;
    for secret in [
        "Guess-Horse-1!",
        "Typed-Into-Email-9",
        FIXTURE_PASSWORD,
        ok.session_token().unwrap().as_str(),
    ] {
        assert_absent(&rows, &all, secret);
    }
}

#[tokio::test]
async fn a_lockout_is_logged_once_per_window() {
    let app = TestApp::new().await;
    app.sign_up_verified("alice@example.com", FIXTURE_PASSWORD)
        .await;
    let mut statuses = Vec::new();
    for _ in 0..13 {
        let response = post_as_client(
            &app,
            "/auth/sign-in",
            json!({ "email": "alice@example.com", "password": WRONG_PASSWORD }),
        )
        .await;
        statuses.push(response.status.as_u16());
    }
    assert_eq!(statuses[..10], [401; 10]);
    assert_eq!(statuses[10..], [429; 3]);

    assert_eq!(app.security_events(Some("sign_in_failed")).await.len(), 10);
    let lockouts = app.security_events(Some("lockout")).await;
    assert_eq!(lockouts.len(), 1, "{lockouts:?}");
    let lockout = &lockouts[0];
    assert_eq!(lockout.email.as_deref(), Some("alice@example.com"));
    assert!(lockout.user_id.is_some());
    assert_eq!(lockout.ip.as_deref(), Some(IP));
    assert_eq!(lockout.details["scope"], "sign_in");
    assert_eq!(lockout.details["bucket"], "email");
    assert!(lockout.details["retry_after_seconds"].as_u64().unwrap() > 0);

    // The next window may lock out again, and is logged again.
    app.clock.advance(std::time::Duration::from_secs(16 * 60));
    for _ in 0..11 {
        post_as_client(
            &app,
            "/auth/sign-in",
            json!({ "email": "alice@example.com", "password": WRONG_PASSWORD }),
        )
        .await;
    }
    assert_eq!(app.security_events(Some("lockout")).await.len(), 2);
    assert_absent(
        &raw_table(&app).await,
        &app.security_events(None).await,
        "Wrong-Horse-77!",
    );
}

#[tokio::test]
async fn codes_and_links_are_logged_without_the_code_or_token() {
    let app = TestApp::new().await;
    app.sign_up_verified("alice@example.com", FIXTURE_PASSWORD)
        .await;

    // Sign-in code: a wrong one, then the right one.
    app.post(
        "/auth/otp/request",
        json!({ "email": "alice@example.com" }),
        None,
    )
    .await;
    let code = app.last_mail().code().unwrap();
    let wrong = if code == "000000" { "111111" } else { "000000" };
    let failed = post_as_client(
        &app,
        "/auth/otp/verify",
        json!({ "email": "alice@example.com", "code": wrong }),
    )
    .await;
    assert_eq!(failed.error_code(), "invalid_code");
    let ok = post_as_client(
        &app,
        "/auth/otp/verify",
        json!({ "email": "alice@example.com", "code": code }),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text);

    // Magic link: an unknown token, then the real one.
    app.post(
        "/auth/magic-link/request",
        json!({ "email": "alice@example.com" }),
        None,
    )
    .await;
    let link = app.last_mail().token().unwrap();
    let forged = "A".repeat(43);
    let failed_link =
        post_as_client(&app, "/auth/magic-link/verify", json!({ "token": forged })).await;
    assert_eq!(failed_link.status, StatusCode::BAD_REQUEST);
    let ok_link = post_as_client(&app, "/auth/magic-link/verify", json!({ "token": link })).await;
    assert_eq!(ok_link.status, StatusCode::OK, "{}", ok_link.text);

    let failed = app.security_events(Some("sign_in_failed")).await;
    let details: Vec<&Value> = failed.iter().rev().map(|e| &e.details).collect();
    assert_eq!(
        details,
        [
            &json!({ "method": "email_code", "reason": "invalid_code" }),
            &json!({ "method": "magic_link", "reason": "invalid_link" }),
        ]
    );
    let signed_in = app.security_events(Some("sign_in")).await;
    let methods: Vec<&str> = signed_in
        .iter()
        .rev()
        .map(|e| e.details["method"].as_str().unwrap())
        .collect();
    assert_eq!(methods, ["email_code", "magic_link"]);

    let rows = raw_table(&app).await;
    let all = app.security_events(None).await;
    for secret in [
        code.as_str(),
        wrong,
        link.as_str(),
        forged.as_str(),
        ok.session_token().unwrap().as_str(),
        ok_link.session_token().unwrap().as_str(),
    ] {
        assert_absent(&rows, &all, secret);
    }
}

#[tokio::test]
async fn role_and_membership_changes_are_logged_with_who_made_them() {
    let f = fixture().await;
    let org = &f.org;
    let events = f.app.security_events(Some("role_changed")).await;
    let changes: Vec<&str> = events
        .iter()
        .rev()
        .map(|e| e.details["change"].as_str().unwrap())
        .collect();
    assert_eq!(changes, ["role_created", "member_added"]);
    let owner_id = f.app.get("/app/scope", Some(&f.owner)).await.json["user_id"].clone();
    let staff_id = f.app.get("/app/scope", Some(&f.staff)).await.json["user_id"].clone();
    let created = &events[1];
    assert_eq!(created.details["actor_id"], owner_id);
    assert_eq!(created.details["role_name"], "Branch Staff");
    assert_eq!(
        created.details["permissions"],
        json!(["bookings:create", "bookings:read"])
    );
    assert_eq!(created.organization_id.unwrap().to_string(), *org);
    let added = &events[0];
    assert_eq!(json!(added.user_id), staff_id);
    assert_eq!(added.details["role_id"], f.staff_role.as_str());
    assert_eq!(added.details["unit_id"], f.branch_a.as_str());

    // A new role for the member, and new codes for a role.
    let manager = f
        .app
        .post(
            &format!("/auth/organizations/{org}/roles"),
            json!({ "name": "Manager", "permissions": ["bookings:*"] }),
            Some(&f.owner),
        )
        .await;
    let manager_id = manager.json["id"].as_str().unwrap().to_owned();
    let staff_id_str = staff_id.as_str().unwrap();
    let moved = send(
        &f.app,
        "PUT",
        &format!("/auth/organizations/{org}/members/{staff_id_str}"),
        &f.owner,
        Some(json!({ "role_id": manager_id, "unit_id": f.branch_b })),
        None,
    )
    .await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.text);
    let updated = send(
        &f.app,
        "PUT",
        &format!("/auth/organizations/{org}/roles/{}", f.staff_role),
        &f.owner,
        Some(json!({ "name": "Branch Staff", "permissions": ["bookings:read"] })),
        None,
    )
    .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text);

    let events = f.app.security_events(Some("role_changed")).await;
    assert_eq!(events.len(), 5);
    let member = &events[1];
    assert_eq!(member.details["change"], "member_updated");
    assert_eq!(json!(member.user_id), staff_id);
    assert_eq!(member.details["role_id"], manager_id.as_str());
    assert_eq!(member.details["previous_role_id"], f.staff_role.as_str());
    assert_eq!(member.details["unit_id"], f.branch_b.as_str());
    assert_eq!(member.details["previous_unit_id"], f.branch_a.as_str());
    let role = &events[0];
    assert_eq!(role.details["change"], "role_updated");
    assert_eq!(role.details["permissions"], json!(["bookings:read"]));
    assert_eq!(
        role.details["previous_permissions"],
        json!(["bookings:create", "bookings:read"])
    );

    // Filters of the admin route.
    let by_user = f
        .app
        .admin(
            Method::GET,
            &format!("/admin/security-events?user_id={staff_id_str}&kind=role_changed"),
            None,
        )
        .await;
    assert_eq!(
        by_user.json.as_array().unwrap().len(),
        2,
        "{}",
        by_user.text
    );
    let limited = f
        .app
        .admin(Method::GET, "/admin/security-events?limit=1", None)
        .await;
    assert_eq!(limited.json.as_array().unwrap().len(), 1);
    let by_org = f
        .app
        .admin(
            Method::GET,
            &format!("/admin/security-events?organization_id={org}"),
            None,
        )
        .await;
    assert_eq!(by_org.json.as_array().unwrap().len(), 5);
}

#[tokio::test]
async fn failures_from_one_ip_are_logged_up_to_a_cap() {
    let mut config = common::test_config();
    // Many emails, so the per-email sign-in limit does not stop the flood first.
    config.sign_in_rate_limits.per_ip = mild_auth::rate_limit::RateLimit::per_minutes(10_000, 20);
    let app = TestApp::with_config(config).await;
    for i in 0..255 {
        post_as_client(
            &app,
            "/auth/sign-in",
            json!({ "email": format!("user{i}@example.com"), "password": SHORT_GUESS }),
        )
        .await;
    }
    let failed = app.security_events(Some("sign_in_failed")).await;
    assert_eq!(
        failed.len(),
        251,
        "250 logged, plus the one that reached the cap"
    );
    assert_eq!(failed[0].details["log_capped"], true);
    assert!(failed[1].details.get("log_capped").is_none());
}

#[cfg(feature = "totp")]
#[tokio::test]
async fn a_wrong_totp_code_is_logged_without_the_code() {
    use mild_auth::clock::Clock;
    use totp_rs::{Algorithm, Builder, Secret};

    let app = TestApp::new().await;
    app.sign_up_verified("alice@example.com", FIXTURE_PASSWORD)
        .await;
    let session = app
        .sign_in("alice@example.com", FIXTURE_PASSWORD, None)
        .await
        .session_token()
        .unwrap();
    let enroll = app
        .post("/auth/totp/enroll", json!({}), Some(&session))
        .await;
    let secret = Secret::try_from_base32(enroll.json["secret"].as_str().unwrap())
        .unwrap()
        .to_vec();
    let code = |app: &TestApp| {
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_secret(secret.clone())
            .with_account_name("x")
            .build_noncompliant()
            .generate(app.clock.now().timestamp() as u64)
            .to_string()
    };
    app.post(
        "/auth/totp/confirm",
        json!({ "code": code(&app) }),
        Some(&session),
    )
    .await;
    app.clock.advance(std::time::Duration::from_secs(30));

    let mfa = app
        .sign_in("alice@example.com", FIXTURE_PASSWORD, None)
        .await
        .json["mfa_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let right = code(&app);
    let wrong = if right == "000000" {
        "111111"
    } else {
        "000000"
    };
    let failed = post_as_client(
        &app,
        "/auth/sign-in/totp",
        json!({ "mfa_token": mfa, "code": wrong }),
    )
    .await;
    assert_eq!(failed.error_code(), "invalid_code");
    let recovery = enroll.json["recovery_codes"][0].as_str().unwrap();
    let ok = post_as_client(
        &app,
        "/auth/sign-in/totp",
        json!({ "mfa_token": mfa, "recovery_code": recovery }),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text);

    let failed = app.security_events(Some("sign_in_failed")).await;
    assert_eq!(failed.len(), 1);
    assert_eq!(
        failed[0].details,
        json!({ "method": "totp", "reason": "invalid_totp_code" })
    );
    let signed_in = app.security_events(Some("sign_in")).await;
    assert_eq!(signed_in[0].details["method"], "password+recovery_code");
    let rows = raw_table(&app).await;
    let all = app.security_events(None).await;
    for secret in [wrong, right.as_str(), recovery, mfa.as_str()] {
        assert_absent(&rows, &all, secret);
    }
}
