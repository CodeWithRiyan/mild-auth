use serde_json::Value;

/// Every route of `mild_auth::router` is documented, with its method.
#[test]
fn openapi_lists_every_route() {
    let doc: Value = serde_json::to_value(mild_auth::openapi()).unwrap();
    let paths = doc["paths"].as_object().unwrap();
    #[allow(unused_mut)]
    let mut expected = vec![
        ("/auth/sign-up", "post"),
        ("/auth/verify-email", "post"),
        ("/auth/sign-in", "post"),
        ("/auth/sign-out", "post"),
        ("/auth/otp/request", "post"),
        ("/auth/otp/verify", "post"),
        ("/auth/magic-link/request", "post"),
        ("/auth/magic-link/verify", "get"),
        ("/auth/magic-link/verify", "post"),
        ("/auth/reset/request", "post"),
        ("/auth/reset/confirm", "post"),
        ("/auth/organizations", "get"),
        ("/auth/organizations", "post"),
        ("/auth/organizations/current", "get"),
        ("/auth/organizations/{organization_id}/units", "get"),
        ("/auth/organizations/{organization_id}/units", "post"),
        ("/auth/organizations/{organization_id}/roles", "get"),
        ("/auth/organizations/{organization_id}/roles", "post"),
        (
            "/auth/organizations/{organization_id}/roles/{role_id}",
            "put",
        ),
        ("/auth/organizations/{organization_id}/members", "get"),
        ("/auth/organizations/{organization_id}/members", "post"),
        (
            "/auth/organizations/{organization_id}/members/{user_id}",
            "put",
        ),
        (
            "/auth/organizations/{organization_id}/members/{user_id}",
            "delete",
        ),
        ("/auth/organizations/{organization_id}/entitlements", "get"),
        ("/auth/token", "post"),
        ("/.well-known/jwks.json", "get"),
        ("/auth/organizations/{organization_id}/api-keys", "get"),
        ("/auth/organizations/{organization_id}/api-keys", "post"),
        (
            "/auth/organizations/{organization_id}/api-keys/{api_key_id}",
            "delete",
        ),
    ];
    #[cfg(feature = "oidc")]
    expected.extend([
        ("/.well-known/openid-configuration", "get"),
        ("/oauth/authorize", "get"),
        ("/oauth/token", "post"),
        ("/oauth/userinfo", "get"),
        ("/oauth/authorize/consent", "post"),
        ("/oauth/logout", "get"),
    ]);
    #[cfg(feature = "totp")]
    expected.extend([
        ("/auth/totp/enroll", "post"),
        ("/auth/totp/confirm", "post"),
        ("/auth/totp", "delete"),
        ("/auth/sign-in/totp", "post"),
    ]);
    #[cfg(feature = "passkey")]
    expected.extend([
        ("/auth/passkey/register/start", "post"),
        ("/auth/passkey/register/finish", "post"),
        ("/auth/passkey/sign-in/start", "post"),
        ("/auth/passkey/sign-in/finish", "post"),
    ]);
    #[cfg(feature = "social")]
    expected.extend([
        ("/auth/social/{provider}/start", "get"),
        ("/auth/social/{provider}/callback", "get"),
    ]);
    let operations: usize = paths.values().map(|p| p.as_object().unwrap().len()).sum();
    assert_eq!(
        operations,
        expected.len(),
        "{:?}",
        paths.keys().collect::<Vec<_>>()
    );
    for (path, method) in expected {
        assert!(paths[path][method].is_object(), "{method} {path} missing");
    }
}

#[test]
fn openapi_describes_errors_and_the_session_cookie() {
    let doc: Value = serde_json::to_value(mild_auth::openapi()).unwrap();
    let schemas = &doc["components"]["schemas"];
    let error = &schemas["ErrorObject"]["properties"];
    for key in ["code", "message", "request_id", "details"] {
        assert!(error[key].is_object(), "ErrorObject.{key} missing");
    }
    let cookie = &doc["components"]["securitySchemes"]["session_cookie"];
    assert_eq!(cookie["in"], "cookie");
    assert_eq!(cookie["name"], "mild_session");
    // Request examples in the docs follow the password rules.
    let example = &schemas["SignUpRequest"]["example"];
    assert_eq!(example["password"], "Correct-Horse-9");
    assert!(mild_auth::validation::password_strength("Correct-Horse-9").is_ok());
}

#[test]
fn the_admin_document_is_separate_and_needs_the_admin_token() {
    let public: Value = serde_json::to_value(mild_auth::openapi()).unwrap();
    assert!(
        public["paths"]
            .as_object()
            .unwrap()
            .keys()
            .all(|p| !p.starts_with("/admin"))
    );
    let admin: Value = serde_json::to_value(mild_auth::admin_openapi()).unwrap();
    let paths = admin["paths"].as_object().unwrap();
    assert!(
        paths.keys().all(|p| p.starts_with("/admin/")),
        "{:?}",
        paths.keys().collect::<Vec<_>>()
    );
    assert_eq!(
        paths
            .values()
            .map(|p| p.as_object().unwrap().len())
            .sum::<usize>(),
        if cfg!(feature = "oidc") { 16 } else { 13 }
    );
    assert_eq!(
        admin["components"]["securitySchemes"]["admin_token"]["scheme"],
        "bearer"
    );
}
