//! Rate limits on sign-in and sign-up (codes are covered in codes.rs).

mod common;

use std::time::Duration;

use axum::http::{StatusCode, header};
use common::TestApp;
use serde_json::json;

const EMAIL: &str = "rita@example.com";
const PASSWORD: &str = "Correct-Horse-9";

#[tokio::test]
async fn sign_in_allows_ten_attempts_per_email_per_fifteen_minutes() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    for attempt in 1..=10 {
        let response = app.sign_in(EMAIL, "Wrong-Horse-1", None).await;
        assert_eq!(
            response.status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}"
        );
    }
    // The 11th attempt is refused before the password is checked, even the right one.
    let limited = app.sign_in(EMAIL, PASSWORD, None).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.error_code(), "rate_limited");
    assert_eq!(limited.headers[header::RETRY_AFTER], "900");
    assert!(limited.session_token().is_none());

    app.clock.advance(Duration::from_secs(15 * 60));
    assert_eq!(
        app.sign_in(EMAIL, PASSWORD, None).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn sign_in_allows_a_hundred_attempts_per_ip() {
    let app = TestApp::new().await;
    let ip = "198.51.100.20";
    for i in 0..100 {
        let body = json!({ "email": format!("user{i}@example.com"), "password": PASSWORD });
        assert_eq!(
            app.post_from(ip, "/auth/sign-in", body).await.status,
            StatusCode::UNAUTHORIZED,
            "attempt {i}"
        );
    }
    let body = json!({ "email": "user100@example.com", "password": PASSWORD });
    assert_eq!(
        app.post_from(ip, "/auth/sign-in", body.clone())
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        app.post_from("198.51.100.21", "/auth/sign-in", body)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn sign_up_allows_five_per_email_per_hour() {
    let app = TestApp::new().await;
    for _ in 0..5 {
        assert_eq!(
            app.sign_up(EMAIL, PASSWORD).await.status,
            StatusCode::ACCEPTED
        );
    }
    let limited = app.sign_up(EMAIL, PASSWORD).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers[header::RETRY_AFTER], "3600");
    assert_eq!(app.mails().len(), 5, "no mail for the limited request");
    app.clock.advance(Duration::from_secs(60 * 60));
    assert_eq!(
        app.sign_up(EMAIL, PASSWORD).await.status,
        StatusCode::ACCEPTED
    );
}

#[tokio::test]
async fn sign_up_allows_twenty_per_ip_per_hour() {
    let app = TestApp::new().await;
    let ip = "198.51.100.30";
    for i in 0..20 {
        let body = json!({ "email": format!("new{i}@example.com"), "password": PASSWORD });
        assert_eq!(
            app.post_from(ip, "/auth/sign-up", body).await.status,
            StatusCode::ACCEPTED
        );
    }
    let body = json!({ "email": "new20@example.com", "password": PASSWORD });
    assert_eq!(
        app.post_from(ip, "/auth/sign-up", body).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn invalid_sign_ups_do_not_count() {
    let app = TestApp::new().await;
    for _ in 0..10 {
        let weak = app.sign_up(EMAIL, "weak").await;
        assert_eq!(weak.status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert_eq!(
        app.sign_up(EMAIL, PASSWORD).await.status,
        StatusCode::ACCEPTED
    );
}

#[tokio::test]
async fn each_kind_of_request_has_its_own_counter() {
    let app = TestApp::new().await;
    app.sign_up_verified(EMAIL, PASSWORD).await;
    for _ in 0..10 {
        app.sign_in(EMAIL, "Wrong-Horse-1", None).await;
    }
    assert_eq!(
        app.sign_in(EMAIL, PASSWORD, None).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Sign-in is blocked for this address, but a sign-in code can still be requested.
    let code = app
        .post("/auth/otp/request", json!({ "email": EMAIL }), None)
        .await;
    assert_eq!(code.status, StatusCode::ACCEPTED);
}

// ---------------------------------------------------------------------------------------------
// Client addresses behind a reverse proxy

const PROXY: &str = "10.0.0.5";
const SIGN_IN_PER_IP: usize = 100;

async fn app_behind_proxy() -> TestApp {
    let mut config = common::test_config();
    config.trusted_proxies = vec!["10.0.0.0/8".parse().unwrap()];
    TestApp::with_config(config).await
}

fn sign_in_body(i: usize) -> serde_json::Value {
    json!({ "email": format!("user{i}@example.com"), "password": PASSWORD })
}

#[tokio::test]
async fn behind_a_trusted_proxy_each_client_has_its_own_ip_limit() {
    let app = app_behind_proxy().await;
    for i in 0..SIGN_IN_PER_IP {
        let response = app
            .post_via(PROXY, "198.51.100.30", "/auth/sign-in", sign_in_body(i))
            .await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "attempt {i}");
    }
    let limited = app
        .post_via(
            PROXY,
            "198.51.100.30",
            "/auth/sign-in",
            sign_in_body(SIGN_IN_PER_IP),
        )
        .await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    // Another client behind the same proxy is not locked out.
    let other = app
        .post_via(
            PROXY,
            "198.51.100.31",
            "/auth/sign-in",
            sign_in_body(SIGN_IN_PER_IP),
        )
        .await;
    assert_eq!(other.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn x_forwarded_for_is_ignored_without_trusted_proxies() {
    let app = TestApp::new().await;
    for i in 0..SIGN_IN_PER_IP {
        let forwarded = format!("198.51.100.{}", i % 250);
        let response = app
            .post_via(PROXY, &forwarded, "/auth/sign-in", sign_in_body(i))
            .await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "attempt {i}");
    }
    let limited = app
        .post_via(
            PROXY,
            "198.51.100.251",
            "/auth/sign-in",
            sign_in_body(SIGN_IN_PER_IP),
        )
        .await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_client_cannot_pick_its_address_through_a_trusted_proxy() {
    let app = app_behind_proxy().await;
    // The client sends its own X-Forwarded-For; the proxy appends the real address.
    for i in 0..SIGN_IN_PER_IP {
        let forwarded = format!("203.0.113.{}, 198.51.100.40", i % 250);
        let response = app
            .post_via(PROXY, &forwarded, "/auth/sign-in", sign_in_body(i))
            .await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "attempt {i}");
    }
    let limited = app
        .post_via(
            PROXY,
            "203.0.113.251, 198.51.100.40",
            "/auth/sign-in",
            sign_in_body(SIGN_IN_PER_IP),
        )
        .await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn an_untrusted_peer_cannot_use_x_forwarded_for() {
    let app = app_behind_proxy().await;
    let peer = "198.51.100.50";
    for i in 0..SIGN_IN_PER_IP {
        let forwarded = format!("203.0.113.{}", i % 250);
        let response = app
            .post_via(peer, &forwarded, "/auth/sign-in", sign_in_body(i))
            .await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "attempt {i}");
    }
    let limited = app
        .post_via(
            peer,
            "203.0.113.251",
            "/auth/sign-in",
            sign_in_body(SIGN_IN_PER_IP),
        )
        .await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
}
