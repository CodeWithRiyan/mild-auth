mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::TestApp;

#[tokio::test]
async fn layer_passes_other_routes_through() {
    let app = TestApp::new().await;
    let response = app
        .request(Request::get("/hello").body(Body::empty()).unwrap())
        .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.text, "hello");
    // The auth routes' middleware only runs on the auth routes.
    assert!(!response.headers.contains_key("x-request-id"));
}

#[tokio::test]
async fn unknown_paths_are_left_to_the_app() {
    let app = TestApp::new().await;
    let response = app
        .request(Request::get("/auth/unknown").body(Body::empty()).unwrap())
        .await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
}
