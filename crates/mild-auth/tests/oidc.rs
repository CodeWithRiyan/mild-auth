//! OpenID Connect provider, driven by an independent client library (`openidconnect`) over real
//! HTTP, plus the error cases of each endpoint.
#![cfg(feature = "oidc")]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{FIXTURE_PASSWORD, NowPlus, TEST_ADMIN_TOKEN, TestApp, test_config};
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreProviderMetadata, CoreUserInfoClaims,
};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, OAuth2TokenResponse,
    PkceCodeChallenge, RedirectUrl, Scope, TokenResponse,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const REDIRECT: &str = "https://client.example.test/callback";

/// The app served on a real port (the client library talks HTTP), with the admin routes.
struct Provider {
    app: TestApp,
    base: String,
}

async fn provider() -> Provider {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let mut config = test_config();
    config.issuer_url = base.clone();
    let app = TestApp::with_config(config).await;
    let router = app.app.clone().merge(mild_auth::admin_router(&app.auth));
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    Provider { app, base }
}

/// The JSON body of a response (`Null` when it is not JSON).
async fn read_json(response: reqwest::Response) -> Value {
    serde_json::from_slice(&response.bytes().await.unwrap()).unwrap_or(Value::Null)
}

fn form_body(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// The HTTP client handed to the `openidconnect` library.
async fn send(
    request: openidconnect::HttpRequest,
) -> Result<openidconnect::HttpResponse, reqwest::Error> {
    let (parts, body) = request.into_parts();
    let response = http()
        .request(parts.method, parts.uri.to_string())
        .headers(parts.headers)
        .body(body)
        .send()
        .await?;
    let mut builder = openidconnect::http::Response::builder().status(response.status());
    for (name, value) in response.headers() {
        builder = builder.header(name, value);
    }
    Ok(builder.body(response.bytes().await?.to_vec()).unwrap())
}

impl Provider {
    async fn admin(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = http()
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(TEST_ADMIN_TOKEN);
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        let response = request.send().await.unwrap();
        let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
        (status, read_json(response).await)
    }

    /// Registers a client over the admin API; returns (client_id, secret).
    async fn client(&self, public: bool) -> (String, Option<String>) {
        let (status, body) = self
            .admin(
                reqwest::Method::POST,
                "/admin/oauth/clients",
                Some(json!({ "name": "Test Client", "redirect_uris": [REDIRECT], "allowed_scopes": ["openid", "email", "profile"], "public": public })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        (
            body["client_id"].as_str().unwrap().to_owned(),
            body["client_secret"].as_str().map(str::to_owned),
        )
    }

    /// A verified, signed-in user; returns the session cookie value.
    async fn user(&self, email: &str) -> String {
        self.app.sign_up_verified(email, FIXTURE_PASSWORD).await;
        self.app
            .sign_in(email, FIXTURE_PASSWORD, None)
            .await
            .session_token()
            .unwrap()
    }

    /// What the browser does: open the authorize URL with the session cookie; returns Location.
    async fn browse(&self, url: &str, session: Option<&str>) -> (StatusCode, String) {
        let (status, location, _) = self.browse_page(url, session).await;
        (status, location)
    }

    /// Like `browse`, also returning the page's HTML.
    async fn browse_page(&self, url: &str, session: Option<&str>) -> (StatusCode, String, String) {
        let mut request = http().get(url);
        if let Some(session) = session {
            request = request.header("cookie", format!("mild_session={session}"));
        }
        let response = request.send().await.unwrap();
        let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
        let location = response
            .headers()
            .get("location")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        (status, location, response.text().await.unwrap())
    }

    /// Presses a button of the consent page (`allow` or `deny`) as the browser would.
    async fn decide(&self, page: &str, session: &str, decision: &str) -> (StatusCode, String) {
        let handle = hidden_value(page, "consent").expect("consent page");
        let response = http()
            .post(format!("{}/oauth/authorize/consent", self.base))
            .header("cookie", format!("mild_session={session}"))
            .header("origin", &self.base)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form_body(&[("consent", &handle), ("decision", decision)]))
            .send()
            .await
            .unwrap();
        let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
        let location = response
            .headers()
            .get("location")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        (status, location)
    }

    /// Opens the authorize URL; allows on the consent page if it is shown. Returns Location.
    async fn authorize_allowing(&self, url: &str, session: &str) -> (StatusCode, String) {
        let (status, location, page) = self.browse_page(url, Some(session)).await;
        if status == StatusCode::OK && page.contains("/oauth/authorize/consent") {
            return self.decide(&page, session, "allow").await;
        }
        (status, location)
    }
}

/// The value of a hidden form field in a page.
fn hidden_value(page: &str, name: &str) -> Option<String> {
    let marker = format!("name=\"{name}\" value=\"");
    let start = page.find(&marker)? + marker.len();
    Some(page[start..].split('"').next()?.to_owned())
}

fn query_param(location: &str, name: &str) -> Option<String> {
    url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

/// One complete sign-in through the client library; returns the ID token's `kid`, the raw ID
/// token and the access token.
async fn sign_in_with_oidc(
    provider: &Provider,
    client_id: &str,
    secret: Option<&str>,
    session: &str,
) -> (String, String, String) {
    let metadata =
        CoreProviderMetadata::discover_async(IssuerUrl::new(provider.base.clone()).unwrap(), &send)
            .await
            .unwrap();
    let client = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(client_id.to_owned()),
        secret.map(|s| ClientSecret::new(s.to_owned())),
    )
    .set_redirect_uri(RedirectUrl::new(REDIRECT.to_owned()).unwrap());
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (url, state, nonce) = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("email".into()))
        .add_scope(Scope::new("profile".into()))
        .set_pkce_challenge(challenge)
        .url();

    let (status, location) = provider.authorize_allowing(url.as_str(), session).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(location.starts_with(REDIRECT), "{location}");
    assert_eq!(
        query_param(&location, "state").as_deref(),
        Some(state.secret().as_str())
    );
    assert_eq!(
        query_param(&location, "iss").as_deref(),
        Some(provider.base.as_str())
    );
    let code = query_param(&location, "code").expect("code");

    let tokens = client
        .exchange_code(AuthorizationCode::new(code))
        .unwrap()
        .set_pkce_verifier(verifier)
        .request_async(&send)
        .await
        .unwrap();
    let id_token = tokens.id_token().expect("id_token");
    // The library checks signature (JWKS), issuer, audience, expiry and nonce.
    let claims = id_token
        .claims(&client.id_token_verifier(), &nonce)
        .unwrap();
    assert_eq!(claims.email().map(|e| e.as_str()), Some("oidc@example.com"));
    assert_eq!(claims.email_verified(), Some(true));

    let userinfo: CoreUserInfoClaims = client
        .user_info(
            tokens.access_token().clone(),
            Some(claims.subject().clone()),
        )
        .unwrap()
        .request_async(&send)
        .await
        .unwrap();
    assert_eq!(
        userinfo.email().map(|e| e.as_str()),
        Some("oidc@example.com")
    );

    let raw = id_token.to_string();
    let kid = jsonwebtoken::decode_header(&raw).unwrap().kid.unwrap();
    (kid, raw, tokens.access_token().secret().clone())
}

/// Verifies an ID token with the provider's current discovery document and JWKS.
async fn verifies_now(
    provider: &Provider,
    client_id: &str,
    secret: Option<&str>,
    raw_id_token: &str,
) -> bool {
    let metadata =
        CoreProviderMetadata::discover_async(IssuerUrl::new(provider.base.clone()).unwrap(), &send)
            .await
            .unwrap();
    let client = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(client_id.to_owned()),
        secret.map(|s| ClientSecret::new(s.to_owned())),
    );
    let id_token: openidconnect::core::CoreIdToken = raw_id_token.parse().unwrap();
    id_token
        .claims(&client.id_token_verifier(), |_: Option<&Nonce>| Ok(()))
        .is_ok()
}

async fn jwks_kids(provider: &Provider) -> Vec<String> {
    let jwks: Value = read_json(
        http()
            .get(format!("{}/.well-known/jwks.json", provider.base))
            .send()
            .await
            .unwrap(),
    )
    .await;
    jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap().to_owned())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// The done criterion

#[tokio::test]
async fn a_test_client_completes_the_flow_with_rotated_keys() {
    let provider = provider().await;
    let (client_id, secret) = provider.client(false).await;
    let session = provider.user("oidc@example.com").await;

    // 1. A complete flow with the first key.
    let (first_kid, first_id_token, first_access) =
        sign_in_with_oidc(&provider, &client_id, secret.as_deref(), &session).await;
    assert_eq!(jwks_kids(&provider).await, std::slice::from_ref(&first_kid));

    // 2. Rotate: the new key signs immediately.
    let (status, rotated) = provider
        .admin(reqwest::Method::POST, "/admin/signing-keys", None)
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let new_kid = rotated["kid"].as_str().unwrap().to_owned();
    let (second_kid, second_id_token, _) =
        sign_in_with_oidc(&provider, &client_id, secret.as_deref(), &session).await;
    assert_eq!(second_kid, new_kid, "the new key signs at once");

    // 3. The old key stays in the JWKS for 24 hours: tokens it signed still verify.
    let kids = jwks_kids(&provider).await;
    assert!(
        kids.contains(&first_kid) && kids.contains(&new_kid),
        "{kids:?}"
    );
    assert!(verifies_now(&provider, &client_id, secret.as_deref(), &first_id_token).await);
    let userinfo = http()
        .get(format!("{}/oauth/userinfo", provider.base))
        .bearer_auth(&first_access)
        .send()
        .await
        .unwrap();
    assert_eq!(
        userinfo.status().as_u16(),
        200,
        "old-key access token still accepted during the grace period"
    );

    // 4. 24 hours later the old key is gone; the new one keeps working.
    provider
        .app
        .clock
        .advance(Duration::from_secs(24 * 60 * 60));
    assert_eq!(jwks_kids(&provider).await, std::slice::from_ref(&new_kid));
    assert!(!verifies_now(&provider, &client_id, secret.as_deref(), &first_id_token).await);
    assert!(verifies_now(&provider, &client_id, secret.as_deref(), &second_id_token).await);
    let (third_kid, _, _) =
        sign_in_with_oidc(&provider, &client_id, secret.as_deref(), &session).await;
    assert_eq!(third_kid, new_kid);
}

#[tokio::test]
async fn a_public_client_completes_the_flow_with_pkce_only() {
    let provider = provider().await;
    let (client_id, secret) = provider.client(true).await;
    assert!(secret.is_none(), "public clients get no secret");
    let session = provider.user("oidc@example.com").await;
    sign_in_with_oidc(&provider, &client_id, None, &session).await;
}

// ---------------------------------------------------------------------------------------------
// Authorization endpoint

fn pkce() -> (String, String) {
    let verifier = mild_auth::token::generate().unwrap();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

fn authorize_url(base: &str, client_id: &str, extra: &[(&str, &str)]) -> String {
    let mut url = url::Url::parse(&format!("{base}/oauth/authorize")).unwrap();
    {
        let mut q = url.query_pairs_mut();
        let mut params: Vec<(&str, &str)> = vec![
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", REDIRECT),
            ("scope", "openid email"),
            ("state", "xyz"),
            ("code_challenge_method", "S256"),
        ];
        for (name, value) in extra {
            params.retain(|(n, _)| n != name);
            params.push((name, value));
        }
        for (name, value) in params {
            if !value.is_empty() {
                q.append_pair(name, value);
            }
        }
    }
    url.to_string()
}

#[tokio::test]
async fn authorize_checks_the_client_and_the_exact_redirect_uri_before_redirecting() {
    let provider = provider().await;
    let (client_id, _) = provider.client(false).await;
    let session = provider.user("oidc@example.com").await;
    let (_, challenge) = pkce();
    for (name, value) in [
        ("client_id", "unknown-client"),
        ("redirect_uri", "https://client.example.test/callback/"),
        ("redirect_uri", "https://client.example.test/callback?x=1"),
        ("redirect_uri", "https://evil.example/callback"),
    ] {
        let url = authorize_url(
            &provider.base,
            &client_id,
            &[("code_challenge", &challenge), (name, value)],
        );
        let (status, location) = provider.browse(&url, Some(&session)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}={value}");
        assert!(
            location.is_empty(),
            "never redirects to an unregistered URI: {location}"
        );
    }
}

#[tokio::test]
async fn authorize_errors_go_back_to_the_client() {
    let provider = provider().await;
    let (client_id, _) = provider.client(false).await;
    let session = provider.user("oidc@example.com").await;
    let (_, challenge) = pkce();
    let cases: [(&[(&str, &str)], &str); 7] = [
        (&[("code_challenge", "")], "invalid_request"),
        (
            &[
                ("code_challenge", &challenge),
                ("code_challenge_method", "plain"),
            ],
            "invalid_request",
        ),
        (
            &[
                ("code_challenge", &challenge),
                ("code_challenge_method", ""),
            ],
            "invalid_request",
        ),
        (&[("code_challenge", "short")], "invalid_request"),
        (
            &[("code_challenge", &challenge), ("scope", "email")],
            "invalid_scope",
        ),
        (
            &[("code_challenge", &challenge), ("scope", "openid admin")],
            "invalid_scope",
        ),
        (
            &[("code_challenge", &challenge), ("response_type", "token")],
            "unsupported_response_type",
        ),
    ];
    for (extra, error) in cases {
        let (status, location) = provider
            .browse(
                &authorize_url(&provider.base, &client_id, extra),
                Some(&session),
            )
            .await;
        assert_eq!(status, StatusCode::FOUND, "{extra:?}");
        assert!(location.starts_with(REDIRECT));
        assert_eq!(
            query_param(&location, "error").as_deref(),
            Some(error),
            "{extra:?}"
        );
        assert_eq!(query_param(&location, "state").as_deref(), Some("xyz"));
        assert!(query_param(&location, "code").is_none());
    }
}

#[tokio::test]
async fn authorize_without_a_session_asks_the_user_to_sign_in() {
    let provider = provider().await;
    let (client_id, _) = provider.client(false).await;
    let (_, challenge) = pkce();
    let url = authorize_url(
        &provider.base,
        &client_id,
        &[("code_challenge", &challenge)],
    );
    // No login page configured: the client hears login_required.
    let (_, location) = provider.browse(&url, None).await;
    assert_eq!(
        query_param(&location, "error").as_deref(),
        Some("login_required")
    );
    let (_, location) = provider
        .browse(
            &authorize_url(
                &provider.base,
                &client_id,
                &[("code_challenge", &challenge), ("prompt", "none")],
            ),
            None,
        )
        .await;
    assert_eq!(
        query_param(&location, "error").as_deref(),
        Some("login_required")
    );

    // With a login page: sent there with a way back.
    let mut config = test_config();
    config.issuer_url = provider.base.clone();
    config.oidc_login_url = Some("https://app.example.test/login".into());
    let app = TestApp::with_db(config, provider.app.db().clone());
    let path = url.trim_start_matches(&provider.base).to_owned();
    let response = app.get(&path, None).await;
    assert!(response.status.is_redirection());
    let login = response.headers["location"].to_str().unwrap();
    assert!(
        login.starts_with("https://app.example.test/login?return_to="),
        "{login}"
    );
    assert_eq!(
        query_param(login, "return_to").as_deref(),
        Some(path.as_str())
    );
}

// ---------------------------------------------------------------------------------------------
// Token endpoint

/// Authorizes and returns a fresh code for `client_id` (PKCE verifier alongside).
async fn code_for(provider: &Provider, client_id: &str, session: &str) -> (String, String) {
    let (verifier, challenge) = pkce();
    let url = authorize_url(&provider.base, client_id, &[("code_challenge", &challenge)]);
    let (_, location) = provider.authorize_allowing(&url, session).await;
    (query_param(&location, "code").expect("code"), verifier)
}

fn form(code: &str, verifier: &str, redirect: &str) -> Vec<(&'static str, String)> {
    vec![
        ("grant_type", "authorization_code".to_owned()),
        ("code", code.to_owned()),
        ("code_verifier", verifier.to_owned()),
        ("redirect_uri", redirect.to_owned()),
    ]
}

async fn send_form(
    provider: &Provider,
    pairs: Vec<(&'static str, String)>,
    basic: Option<(&str, &str)>,
) -> (StatusCode, Value) {
    let pairs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    token_request(provider, &pairs, basic).await
}

async fn token_request(
    provider: &Provider,
    form: &[(&str, &str)],
    basic: Option<(&str, &str)>,
) -> (StatusCode, Value) {
    let mut request = http()
        .post(format!("{}/oauth/token", provider.base))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_body(form));
    if let Some((id, secret)) = basic {
        request = request.basic_auth(id, Some(secret));
    }
    let response = request.send().await.unwrap();
    let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
    (status, read_json(response).await)
}

#[tokio::test]
async fn the_token_endpoint_checks_code_verifier_redirect_and_client() {
    let provider = provider().await;
    let (client_id, secret) = provider.client(false).await;
    let secret = secret.unwrap();
    let session = provider.user("oidc@example.com").await;
    let basic = Some((client_id.as_str(), secret.as_str()));

    // Wrong PKCE verifier: refused, and the code is used up.
    let (code, verifier) = code_for(&provider, &client_id, &session).await;
    let (_, other) = pkce();
    let (status, body) = send_form(&provider, form(&code, &other, REDIRECT), basic).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_grant"))
    );
    let (_, body) = send_form(&provider, form(&code, &verifier, REDIRECT), basic).await;
    assert_eq!(body["error"], "invalid_grant", "a code works at most once");

    // Redirect URI must match the authorization request.
    let (code, verifier) = code_for(&provider, &client_id, &session).await;
    let (_, body) = send_form(
        &provider,
        form(&code, &verifier, "https://client.example.test/other"),
        basic,
    )
    .await;
    assert_eq!(body["error"], "invalid_grant");

    // Expired after 5 minutes.
    let (code, verifier) = code_for(&provider, &client_id, &session).await;
    provider.app.clock.advance(Duration::from_secs(5 * 60));
    let (_, body) = send_form(&provider, form(&code, &verifier, REDIRECT), basic).await;
    assert_eq!(body["error"], "invalid_grant");

    // Client authentication.
    let (code, verifier) = code_for(&provider, &client_id, &session).await;
    let (status, body) = send_form(
        &provider,
        form(&code, &verifier, REDIRECT),
        Some((client_id.as_str(), "wrong-secret")),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("invalid_client"))
    );
    let (status, body) = send_form(&provider, form(&code, &verifier, REDIRECT), None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("invalid_client"))
    );

    // client_secret_post works too; the successful answer has both tokens.
    let (code, verifier) = code_for(&provider, &client_id, &session).await;
    let mut post = form(&code, &verifier, REDIRECT);
    post.push(("client_id", client_id.clone()));
    post.push(("client_secret", secret.clone()));
    let (status, body) = send_form(&provider, post, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    assert!(body["id_token"].is_string() && body["access_token"].is_string());
    assert_eq!(body["scope"], "openid email");

    // A code belongs to the client it was issued to.
    let (other_client, other_secret) = provider.client(false).await;
    let (code, verifier) = code_for(&provider, &client_id, &session).await;
    let (_, body) = send_form(
        &provider,
        form(&code, &verifier, REDIRECT),
        Some((other_client.as_str(), other_secret.unwrap().as_str())),
    )
    .await;
    assert_eq!(body["error"], "invalid_grant");

    let (_, body) = token_request(&provider, &[("grant_type", "password")], basic).await;
    assert_eq!(body["error"], "unsupported_grant_type");
}

#[tokio::test]
async fn userinfo_accepts_only_client_access_tokens() {
    let provider = provider().await;
    let (client_id, secret) = provider.client(false).await;
    let session = provider.user("oidc@example.com").await;
    let (_, _, access) =
        sign_in_with_oidc(&provider, &client_id, secret.as_deref(), &session).await;
    let userinfo = |token: String| {
        let base = provider.base.clone();
        async move {
            let response = http()
                .get(format!("{base}/oauth/userinfo"))
                .bearer_auth(token)
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            let www = response
                .headers()
                .get("www-authenticate")
                .map(|v| v.to_str().unwrap().to_owned());
            (status, www, read_json(response).await)
        }
    };
    let (status, _, body) = userinfo(access.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(body["email"], "oidc@example.com");
    assert!(body.get("name").is_some() || body.get("sub").is_some());

    // A first-party token from /auth/token is not a client access token.
    let first_party = provider
        .app
        .post(
            "/auth/token",
            json!({ "grant_type": "session" }),
            Some(&session),
        )
        .await;
    let first_party = first_party.json["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, www, body) = userinfo(first_party).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_token"))
    );
    assert_eq!(www.as_deref(), Some("Bearer error=\"invalid_token\""));
    // ...and a client access token is not accepted as a first-party Bearer principal.
    let as_principal = http()
        .get(format!("{}/auth/organizations", provider.base))
        .bearer_auth(&access)
        .send()
        .await
        .unwrap();
    assert_eq!(as_principal.status().as_u16(), 401);

    let (status, _, _) = userinfo("garbage".into()).await;
    assert_eq!(status, 401);
    provider.app.clock.advance(Duration::from_secs(15 * 60));
    assert_eq!(userinfo(access).await.0, 401, "expired");
}

// ---------------------------------------------------------------------------------------------
// Discovery and client administration

#[tokio::test]
async fn discovery_describes_the_provider() {
    let provider = provider().await;
    let doc: Value = read_json(
        http()
            .get(format!(
                "{}/.well-known/openid-configuration",
                provider.base
            ))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(doc["issuer"], provider.base);
    assert_eq!(
        doc["authorization_endpoint"],
        format!("{}/oauth/authorize", provider.base)
    );
    assert_eq!(
        doc["jwks_uri"],
        format!("{}/.well-known/jwks.json", provider.base)
    );
    assert_eq!(doc["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        doc["id_token_signing_alg_values_supported"],
        json!(["RS256"])
    );
    assert_eq!(doc["response_types_supported"], json!(["code"]));
}

#[tokio::test]
async fn clients_are_managed_by_operators() {
    let provider = provider().await;
    let (status, created) = provider
        .admin(reqwest::Method::POST, "/admin/oauth/clients", Some(json!({ "name": "Portal", "redirect_uris": [REDIRECT], "allowed_scopes": ["openid"] })))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let secret = created["client_secret"].as_str().unwrap();
    assert_eq!(URL_SAFE_NO_PAD.decode(secret).unwrap().len(), 32);
    let (_, listed) = provider
        .admin(reqwest::Method::GET, "/admin/oauth/clients", None)
        .await;
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert!(
        listed[0].get("client_secret").is_none(),
        "the secret is shown once"
    );
    assert!(!listed.to_string().contains(secret));

    for bad in [
        json!({ "name": "Bad", "redirect_uris": ["http://evil.example/cb"], "allowed_scopes": ["openid"] }),
        json!({ "name": "Bad", "redirect_uris": [REDIRECT], "allowed_scopes": ["email"] }),
        json!({ "name": "Bad", "redirect_uris": [REDIRECT], "allowed_scopes": ["openid", "admin"] }),
        json!({ "name": "Bad", "redirect_uris": [], "allowed_scopes": ["openid"] }),
    ] {
        let (status, _) = provider
            .admin(
                reqwest::Method::POST,
                "/admin/oauth/clients",
                Some(bad.clone()),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
    let id = created["client_id"].as_str().unwrap();
    let (_, deleted) = provider
        .admin(
            reqwest::Method::DELETE,
            &format!("/admin/oauth/clients/{id}"),
            None,
        )
        .await;
    assert_eq!(deleted, json!({ "deleted": true }));
    let no_token = http()
        .get(format!("{}/admin/oauth/clients", provider.base))
        .send()
        .await
        .unwrap();
    assert_eq!(no_token.status().as_u16(), 401);
    let _ = provider.app.clock.now_utc();
}

// ---------------------------------------------------------------------------------------------
// Consent

#[tokio::test]
async fn the_consent_screen_is_shown_once_per_client_and_scope() {
    let provider = provider().await;
    let (client_id, _) = provider.client(false).await;
    let session = provider.user("oidc@example.com").await;
    let (_, challenge) = pkce();
    let url = authorize_url(
        &provider.base,
        &client_id,
        &[("code_challenge", &challenge), ("scope", "openid email")],
    );

    // First time: a page naming the client and what it asks for; no code yet.
    let (status, location, page) = provider.browse_page(&url, Some(&session)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(location.is_empty());
    assert!(
        page.contains("Test Client") && page.contains("See your email address"),
        "{page}"
    );
    let (status, location) = provider.decide(&page, &session, "allow").await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(query_param(&location, "code").is_some());

    // Allowed before: straight back with a code.
    let (status, location) = provider.browse(&url, Some(&session)).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(query_param(&location, "code").is_some());

    // A new scope asks again; prompt=consent always asks; prompt=none never shows a page.
    let with_profile = authorize_url(
        &provider.base,
        &client_id,
        &[
            ("code_challenge", &challenge),
            ("scope", "openid email profile"),
        ],
    );
    let (status, _, page) = provider.browse_page(&with_profile, Some(&session)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("See your name"));
    let forced = authorize_url(
        &provider.base,
        &client_id,
        &[("code_challenge", &challenge), ("prompt", "consent")],
    );
    assert_eq!(
        provider.browse(&forced, Some(&session)).await.0,
        StatusCode::OK
    );
    let silent = authorize_url(
        &provider.base,
        &client_id,
        &[
            ("code_challenge", &challenge),
            ("scope", "openid profile"),
            ("prompt", "none"),
        ],
    );
    let (_, location) = provider.browse(&silent, Some(&session)).await;
    assert_eq!(
        query_param(&location, "error").as_deref(),
        Some("consent_required")
    );
}

#[tokio::test]
async fn denying_consent_tells_the_client_access_denied() {
    let provider = provider().await;
    let (client_id, _) = provider.client(false).await;
    let session = provider.user("oidc@example.com").await;
    let (_, challenge) = pkce();
    let url = authorize_url(
        &provider.base,
        &client_id,
        &[("code_challenge", &challenge)],
    );
    let (_, _, page) = provider.browse_page(&url, Some(&session)).await;
    let (status, location) = provider.decide(&page, &session, "deny").await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(
        query_param(&location, "error").as_deref(),
        Some("access_denied")
    );
    assert_eq!(query_param(&location, "state").as_deref(), Some("xyz"));
    // Nothing was remembered: the next request asks again.
    assert_eq!(
        provider.browse(&url, Some(&session)).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_consent_form_is_protected() {
    let provider = provider().await;
    let (client_id, _) = provider.client(false).await;
    let alice = provider.user("oidc@example.com").await;
    let mallory = provider.user("mallory@example.com").await;
    let (_, challenge) = pkce();
    let url = authorize_url(
        &provider.base,
        &client_id,
        &[("code_challenge", &challenge)],
    );
    let (_, _, page) = provider.browse_page(&url, Some(&alice)).await;
    let handle = hidden_value(&page, "consent").unwrap();
    let post = |session: String, origin: &'static str, handle: String| {
        let base = provider.base.clone();
        async move {
            http()
                .post(format!("{base}/oauth/authorize/consent"))
                .header("cookie", format!("mild_session={session}"))
                .header(
                    "origin",
                    if origin.is_empty() {
                        base.clone()
                    } else {
                        origin.to_owned()
                    },
                )
                .header("content-type", "application/x-www-form-urlencoded")
                .body(form_body(&[("consent", &handle), ("decision", "allow")]))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    assert_eq!(
        post(alice.clone(), "https://evil.example", handle.clone()).await,
        403,
        "another site"
    );
    assert_eq!(
        post(mallory, "", handle.clone()).await,
        400,
        "another user: unknown to them, and not used up"
    );
    assert_eq!(
        post(alice.clone(), "", handle.clone()).await,
        302,
        "the user, from this site"
    );
    assert_eq!(post(alice, "", handle).await, 400, "used once");
}

// ---------------------------------------------------------------------------------------------
// Sign-out from the client app (RP-initiated logout)

const LOGGED_OUT: &str = "https://client.example.test/logged-out";

async fn logout_client(provider: &Provider) -> (String, Option<String>) {
    let (status, body) = provider
        .admin(
            reqwest::Method::POST,
            "/admin/oauth/clients",
            Some(json!({ "name": "Test Client", "redirect_uris": [REDIRECT], "allowed_scopes": ["openid", "email", "profile"], "post_logout_redirect_uris": [LOGGED_OUT] })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["post_logout_redirect_uris"], json!([LOGGED_OUT]));
    (
        body["client_id"].as_str().unwrap().to_owned(),
        body["client_secret"].as_str().map(str::to_owned),
    )
}

async fn session_works(provider: &Provider, session: &str) -> bool {
    provider
        .app
        .get("/auth/organizations", Some(session))
        .await
        .status
        == StatusCode::OK
}

#[tokio::test]
async fn a_client_signs_the_user_out_with_its_id_token() {
    let provider = provider().await;
    let (client_id, secret) = logout_client(&provider).await;
    let session = provider.user("oidc@example.com").await;
    let (_, id_token, _) =
        sign_in_with_oidc(&provider, &client_id, secret.as_deref(), &session).await;
    let family = provider
        .app
        .post(
            "/auth/token",
            json!({ "grant_type": "session" }),
            Some(&session),
        )
        .await;
    let refresh = family.json["refresh_token"].as_str().unwrap().to_owned();

    let mut url = url::Url::parse(&format!("{}/oauth/logout", provider.base)).unwrap();
    url.query_pairs_mut()
        .append_pair("id_token_hint", &id_token)
        .append_pair("post_logout_redirect_uri", LOGGED_OUT)
        .append_pair("state", "bye");
    // Even after the ID token expired, it identifies the user and client.
    provider.app.clock.advance(Duration::from_secs(20 * 60));
    let (status, location) = provider.browse(url.as_str(), Some(&session)).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location, format!("{LOGGED_OUT}?state=bye"));
    assert!(!session_works(&provider, &session).await, "signed out");
    let refreshed = provider
        .app
        .post(
            "/auth/token",
            json!({ "grant_type": "refresh_token", "refresh_token": refresh }),
            None,
        )
        .await;
    assert_eq!(
        refreshed.error_code(),
        "invalid_grant",
        "the login's token families end too"
    );
}

#[tokio::test]
async fn without_a_matching_hint_the_user_confirms_first() {
    let provider = provider().await;
    let (client_id, _) = logout_client(&provider).await;
    let session = provider.user("oidc@example.com").await;
    let mut url = url::Url::parse(&format!("{}/oauth/logout", provider.base)).unwrap();
    url.query_pairs_mut()
        .append_pair("client_id", &client_id)
        .append_pair("post_logout_redirect_uri", LOGGED_OUT);

    // A plain link (e.g. from another site) only shows a question.
    let (status, _, page) = provider.browse_page(url.as_str(), Some(&session)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Do you want to sign out?"));
    assert!(session_works(&provider, &session).await);

    // Forged confirmation from another site: refused (question again).
    let confirm = |origin: String| {
        let base = provider.base.clone();
        let (client_id, session) = (client_id.clone(), session.clone());
        async move {
            http()
                .post(format!("{base}/oauth/logout"))
                .header("cookie", format!("mild_session={session}"))
                .header("origin", origin)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(form_body(&[
                    ("client_id", &client_id),
                    ("post_logout_redirect_uri", LOGGED_OUT),
                    ("confirm", "yes"),
                ]))
                .send()
                .await
                .unwrap()
        }
    };
    assert_eq!(
        confirm("https://evil.example".into())
            .await
            .status()
            .as_u16(),
        200
    );
    assert!(session_works(&provider, &session).await);
    let response = confirm(provider.base.clone()).await;
    assert_eq!(response.status().as_u16(), 302);
    assert_eq!(response.headers()["location"], LOGGED_OUT);
    assert!(!session_works(&provider, &session).await);
}

#[tokio::test]
async fn logout_only_redirects_to_registered_uris() {
    let provider = provider().await;
    let (client_id, _) = logout_client(&provider).await;
    let session = provider.user("oidc@example.com").await;
    for (client, uri) in [
        (client_id.as_str(), "https://evil.example/bye"),
        ("unknown", LOGGED_OUT),
        ("", LOGGED_OUT),
    ] {
        let mut url = url::Url::parse(&format!("{}/oauth/logout", provider.base)).unwrap();
        if !client.is_empty() {
            url.query_pairs_mut().append_pair("client_id", client);
        }
        url.query_pairs_mut()
            .append_pair("post_logout_redirect_uri", uri);
        let (status, location) = provider.browse(url.as_str(), Some(&session)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{client} {uri}");
        assert!(location.is_empty());
    }
    let bad_hint = format!("{}/oauth/logout?id_token_hint=not.a.token", provider.base);
    assert_eq!(
        provider.browse(&bad_hint, Some(&session)).await.0,
        StatusCode::BAD_REQUEST
    );
    assert!(session_works(&provider, &session).await);
    let doc: Value = read_json(
        http()
            .get(format!(
                "{}/.well-known/openid-configuration",
                provider.base
            ))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        doc["end_session_endpoint"],
        format!("{}/oauth/logout", provider.base)
    );
}
