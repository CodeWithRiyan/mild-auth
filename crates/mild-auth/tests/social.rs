//! Google and GitHub sign-in against `wiremock` providers that serve the fixtures in
//! `fixtures/google` and `fixtures/github`.
#![cfg(feature = "social")]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::KeyPair as _;
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{FIXTURE_PASSWORD, TestApp, TestResponse, test_config};
use mild_auth::entity::{credential, social_identity, user};
use mild_auth::social::OAuthProvider;
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
use serde_json::Value;
use sha2::{Digest, Sha256};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const CLIENT_ID: &str = "dummy-client-id.apps.example.test";
const CLIENT_SECRET: &str = "dummy-client-secret";
const APP: &str = "https://app.example.test";

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/../../fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// `GET /user/emails` for the fictional GitHub user of `fixtures/github/user.json`. Built here
/// rather than kept as a fixture file: a JSON table of addresses reads as personal data to scanners.
fn github_user_emails() -> String {
    serde_json::json!([
        { "email": "dimas.contoh@example.org", "primary": true, "verified": true, "visibility": "private" },
        { "email": "48271093+dimas-contoh@users.noreply.github.com", "primary": false, "verified": true, "visibility": null },
        { "email": "old.address@example.com", "primary": false, "verified": false, "visibility": null },
    ])
    .to_string()
}

fn query(url: &url::Url) -> HashMap<String, String> {
    url.query_pairs().into_owned().collect()
}

fn form(body: &[u8]) -> HashMap<String, String> {
    url::form_urlencoded::parse(body).into_owned().collect()
}

/// What a mock provider remembers about each code it issued.
#[derive(Clone, Default)]
struct Issued {
    codes: HashMap<String, (String, Option<String>, String)>, // code -> (challenge, nonce, redirect_uri)
    next: u32,
}

/// How the mock Google misbehaves, for the refusal tests.
#[derive(Clone, Default)]
struct Tamper {
    nonce: bool,
    audience: bool,
    unverified_email: bool,
    unknown_key: bool,
}

/// The provider's authorization endpoint: checks the request and redirects back with a code
/// bound to the PKCE challenge (and nonce).
struct Authorize(Arc<Mutex<Issued>>);

impl Respond for Authorize {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let q = query(&request.url);
        assert_eq!(q["client_id"], CLIENT_ID);
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["code_challenge_method"], "S256", "PKCE S256");
        assert_eq!(q["code_challenge"].len(), 43);
        assert!(!q["state"].is_empty());
        let mut issued = self.0.lock().unwrap();
        issued.next += 1;
        let code = format!("code-{}", issued.next);
        issued.codes.insert(
            code.clone(),
            (
                q["code_challenge"].clone(),
                q.get("nonce").cloned(),
                q["redirect_uri"].clone(),
            ),
        );
        let mut back = url::Url::parse(&q["redirect_uri"]).unwrap();
        back.query_pairs_mut()
            .append_pair("code", &code)
            .append_pair("state", &q["state"]);
        ResponseTemplate::new(302).insert_header("location", back.as_str())
    }
}

/// Checks a token request like the provider does: client, one-time code, redirect URI, PKCE.
fn check_token_request(
    issued: &Arc<Mutex<Issued>>,
    body: &HashMap<String, String>,
) -> Result<Option<String>, ()> {
    if body.get("client_id").map(String::as_str) != Some(CLIENT_ID)
        || body.get("client_secret").map(String::as_str) != Some(CLIENT_SECRET)
    {
        return Err(());
    }
    let (challenge, nonce, redirect_uri) = issued
        .lock()
        .unwrap()
        .codes
        .remove(body.get("code").ok_or(())?)
        .ok_or(())?;
    if body.get("redirect_uri") != Some(&redirect_uri) {
        return Err(());
    }
    let verifier = body.get("code_verifier").ok_or(())?;
    if URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) != challenge {
        return Err(());
    }
    Ok(nonce)
}

struct GoogleToken {
    issued: Arc<Mutex<Issued>>,
    tamper: Arc<Mutex<Tamper>>,
    key: Arc<(String, jsonwebtoken::EncodingKey)>,
}

impl Respond for GoogleToken {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body = form(&request.body);
        assert_eq!(
            body.get("grant_type").map(String::as_str),
            Some("authorization_code")
        );
        let Ok(nonce) = check_token_request(&self.issued, &body) else {
            return ResponseTemplate::new(400)
                .set_body_raw(fixture("google/token-error.json"), "application/json");
        };
        let tamper = self.tamper.lock().unwrap().clone();
        let now = chrono::Utc::now().timestamp();
        let claims = fixture("google/id-token-claims.json")
            .replace(
                "{{CLIENT_ID}}",
                if tamper.audience {
                    "someone-else"
                } else {
                    CLIENT_ID
                },
            )
            .replace(
                "{{NONCE}}",
                &if tamper.nonce {
                    "wrong".to_owned()
                } else {
                    nonce.unwrap_or_default()
                },
            )
            .replace("\"{{IAT}}\"", &now.to_string())
            .replace("\"{{EXP}}\"", &(now + 3600).to_string());
        let mut claims: Value = serde_json::from_str(&claims).unwrap();
        if tamper.unverified_email {
            claims["email_verified"] = Value::Bool(false);
        }
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some(if tamper.unknown_key {
            "rotated-away".into()
        } else {
            self.key.0.clone()
        });
        let id_token = jsonwebtoken::encode(&header, &claims, &self.key.1).unwrap();
        ResponseTemplate::new(200).set_body_raw(
            fixture("google/token-response.json").replace("{{ID_TOKEN}}", &id_token),
            "application/json",
        )
    }
}

struct Provider {
    server: MockServer,
    app: TestApp,
    tamper: Arc<Mutex<Tamper>>,
}

async fn google() -> Provider {
    let server = MockServer::start().await;
    let issued = Arc::new(Mutex::new(Issued::default()));
    let tamper = Arc::new(Mutex::new(Tamper::default()));
    // Google's signing key: generated here, published through the JWKS fixture.
    let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
    let pkcs8: Pkcs8V1Der<'static> = pair.as_der().unwrap();
    let encoding = jsonwebtoken::EncodingKey::from_rsa_der(
        mild_auth::signing::pkcs1_from_pkcs8(pkcs8.as_ref()).unwrap(),
    );
    let kid = "dummy-google-kid-1".to_owned();
    let n = URL_SAFE_NO_PAD.encode(
        pair.public_key()
            .modulus()
            .big_endian_without_leading_zero(),
    );
    let jwks = fixture("google/jwks.json")
        .replace("{{KID}}", &kid)
        .replace("{{N}}", &n);

    Mock::given(method("GET"))
        .and(path("/o/oauth2/v2/auth"))
        .respond_with(Authorize(issued.clone()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(GoogleToken {
            issued,
            tamper: tamper.clone(),
            key: Arc::new((kid, encoding)),
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/oauth2/v3/certs"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(jwks, "application/json"))
        .mount(&server)
        .await;

    let mut config = test_config();
    config.social.google = Some(
        OAuthProvider::google(
            CLIENT_ID,
            CLIENT_SECRET,
            format!("{APP}/auth/social/google/callback"),
        )
        .with_base_url(&server.uri()),
    );
    Provider {
        app: TestApp::with_config(config).await,
        server,
        tamper,
    }
}

struct GithubToken(Arc<Mutex<Issued>>);

impl Respond for GithubToken {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        // Errors come with HTTP 200, like GitHub.
        match check_token_request(&self.0, &form(&request.body)) {
            Ok(_) => ResponseTemplate::new(200)
                .set_body_raw(fixture("github/access-token.json"), "application/json"),
            Err(()) => ResponseTemplate::new(200).set_body_raw(
                fixture("github/access-token-error.json"),
                "application/json",
            ),
        }
    }
}

async fn github(emails: Option<String>) -> Provider {
    let server = MockServer::start().await;
    let issued = Arc::new(Mutex::new(Issued::default()));
    let token: Value = serde_json::from_str(&fixture("github/access-token.json")).unwrap();
    let bearer = format!("Bearer {}", token["access_token"].as_str().unwrap());
    Mock::given(method("GET"))
        .and(path("/login/oauth/authorize"))
        .respond_with(Authorize(issued.clone()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(header("accept", "application/json"))
        .respond_with(GithubToken(issued))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .and(header("authorization", bearer.as_str()))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(fixture("github/user.json"), "application/json"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/emails"))
        .and(header("authorization", bearer.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            emails.unwrap_or_else(github_user_emails),
            "application/json",
        ))
        .mount(&server)
        .await;
    let mut config = test_config();
    config.social.github = Some(
        OAuthProvider::github(
            CLIENT_ID,
            CLIENT_SECRET,
            format!("{APP}/auth/social/github/callback"),
        )
        .with_base_url(&server.uri()),
    );
    Provider {
        app: TestApp::with_config(config).await,
        server,
        tamper: Arc::default(),
    }
}

/// The browser: our start URL, the provider's authorize page (which redirects straight back),
/// then our callback with the state cookie. Returns (start response, callback response).
async fn sign_in(p: &Provider, provider: &str, return_to: &str) -> (TestResponse, TestResponse) {
    let start = p
        .app
        .get(
            &format!("/auth/social/{provider}/start?return_to={return_to}"),
            None,
        )
        .await;
    assert_eq!(start.status, StatusCode::SEE_OTHER, "{}", start.text);
    let state_cookie = start
        .set_cookie()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let to_provider = start.headers["location"].to_str().unwrap().to_owned();
    assert!(to_provider.starts_with(&p.server.uri()), "{to_provider}");
    let provider_page = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(&to_provider)
        .send()
        .await
        .unwrap();
    let back = provider_page.headers()["location"]
        .to_str()
        .unwrap()
        .to_owned();
    let back = back.trim_start_matches(APP).to_owned();
    let callback = p
        .app
        .request(
            axum::http::Request::get(&back)
                .header("cookie", state_cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    (start, callback)
}

fn session_of(response: &TestResponse) -> Option<String> {
    response
        .headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| {
            v.strip_prefix("mild_session=")
                .map(|rest| rest.split(';').next().unwrap().to_owned())
        })
        .filter(|v| !v.is_empty())
}

// ---------------------------------------------------------------------------------------------
// Google

#[tokio::test]
async fn google_sign_in_creates_a_verified_user() {
    let p = google().await;
    let (start, callback) = sign_in(&p, "google", "/dashboard").await;
    let to_google = url::Url::parse(start.headers["location"].to_str().unwrap()).unwrap();
    let q = query(&to_google);
    assert_eq!(q["scope"], "openid email profile");
    assert_eq!(
        q["redirect_uri"],
        format!("{APP}/auth/social/google/callback")
    );
    assert!(q.contains_key("nonce"));
    let state_cookie = start.set_cookie().unwrap();
    assert!(
        state_cookie.contains("HttpOnly")
            && state_cookie.contains("SameSite=Lax")
            && state_cookie.contains("Path=/auth/social")
    );

    assert_eq!(callback.status, StatusCode::SEE_OTHER, "{}", callback.text);
    assert_eq!(callback.headers["location"], "/dashboard");
    let session = session_of(&callback).expect("session cookie");
    assert!(
        callback
            .headers
            .get_all("set-cookie")
            .iter()
            .any(|v| v.to_str().unwrap().starts_with("mild_social_state=;")),
        "state cookie cleared"
    );

    let user = user::Entity::find().one(p.app.db()).await.unwrap().unwrap();
    assert_eq!(user.email, "rina.contoh@example.com");
    assert_eq!(user.name.as_deref(), Some("Rina Contoh"));
    assert!(user.email_verified_at.is_some());
    let identity = social_identity::Entity::find()
        .one(p.app.db())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (identity.provider.as_str(), identity.subject.as_str()),
        ("google", "110248495921238986420")
    );
    assert_eq!(
        p.app
            .get("/auth/organizations", Some(&session))
            .await
            .status,
        StatusCode::OK
    );

    // Signing in again finds the same account through the identity.
    let (_, again) = sign_in(&p, "google", "/").await;
    assert!(session_of(&again).is_some());
    assert_eq!(user::Entity::find().count(p.app.db()).await.unwrap(), 1);
    assert_eq!(
        social_identity::Entity::find()
            .count(p.app.db())
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn the_state_must_match_the_browser_and_works_once() {
    let p = google().await;
    let start = p.app.get("/auth/social/google/start", None).await;
    let to_google = start.headers["location"].to_str().unwrap().to_owned();
    let state_cookie = start
        .set_cookie()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let page = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(&to_google)
        .send()
        .await
        .unwrap();
    let back = page.headers()["location"]
        .to_str()
        .unwrap()
        .trim_start_matches(APP)
        .to_owned();
    let call = |cookie: Option<String>, uri: String| {
        let app = &p.app;
        async move {
            let mut request = axum::http::Request::get(&uri);
            if let Some(cookie) = cookie {
                request = request.header("cookie", cookie);
            }
            app.request(request.body(axum::body::Body::empty()).unwrap())
                .await
        }
    };
    // Another browser (no cookie, or another flow's cookie) cannot finish this sign-in.
    assert_eq!(
        call(None, back.clone()).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(Some("mild_social_state=someone-else".into()), back.clone())
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    // The right browser can, once.
    let ok = call(Some(state_cookie.clone()), back.clone()).await;
    assert!(session_of(&ok).is_some(), "{}", ok.text);
    let again = call(Some(state_cookie), back).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert!(session_of(&again).is_none());
}

#[tokio::test]
async fn a_code_from_another_sign_in_fails_pkce() {
    let p = google().await;
    // Flow A reaches the provider; its code comes back, but is used with flow B's state/verifier.
    let a = p.app.get("/auth/social/google/start", None).await;
    let b = p.app.get("/auth/social/google/start", None).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let a_back = client
        .get(a.headers["location"].to_str().unwrap())
        .send()
        .await
        .unwrap();
    let a_code = url::Url::parse(a_back.headers()["location"].to_str().unwrap()).unwrap();
    let code = query(&a_code)["code"].clone();
    let b_state = b
        .set_cookie()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("mild_social_state=")
        .to_owned();
    let injected = p
        .app
        .request(
            axum::http::Request::get(format!(
                "/auth/social/google/callback?code={code}&state={b_state}"
            ))
            .header("cookie", format!("mild_social_state={b_state}"))
            .body(axum::body::Body::empty())
            .unwrap(),
        )
        .await;
    assert_eq!(
        injected.status,
        StatusCode::BAD_REQUEST,
        "the provider refuses: B's verifier does not fit A's challenge"
    );
    assert!(session_of(&injected).is_none());
    assert_eq!(user::Entity::find().count(p.app.db()).await.unwrap(), 0);
}

#[tokio::test]
async fn id_tokens_are_verified() {
    for (what, tamper) in [
        (
            "nonce",
            Tamper {
                nonce: true,
                ..Tamper::default()
            },
        ),
        (
            "audience",
            Tamper {
                audience: true,
                ..Tamper::default()
            },
        ),
        (
            "unknown key",
            Tamper {
                unknown_key: true,
                ..Tamper::default()
            },
        ),
        (
            "unverified email",
            Tamper {
                unverified_email: true,
                ..Tamper::default()
            },
        ),
    ] {
        let p = google().await;
        *p.tamper.lock().unwrap() = tamper;
        let (_, callback) = sign_in(&p, "google", "/").await;
        assert_eq!(
            callback.status,
            StatusCode::BAD_REQUEST,
            "{what}: {}",
            callback.text
        );
        assert!(session_of(&callback).is_none(), "{what}");
        assert_eq!(
            user::Entity::find().count(p.app.db()).await.unwrap(),
            0,
            "{what}"
        );
    }
}

#[tokio::test]
async fn cancelled_and_unconfigured_sign_ins() {
    let p = google().await;
    let start = p.app.get("/auth/social/google/start", None).await;
    let state = start
        .set_cookie()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let cancelled = p
        .app
        .request(
            axum::http::Request::get("/auth/social/google/callback?error=access_denied&state=x")
                .header("cookie", state)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(cancelled.status, StatusCode::BAD_REQUEST);
    assert!(cancelled.text.contains("cancelled"));
    assert_eq!(
        p.app.get("/auth/social/github/start", None).await.status,
        StatusCode::NOT_FOUND,
        "not configured"
    );
    assert_eq!(
        p.app.get("/auth/social/facebook/start", None).await.status,
        StatusCode::NOT_FOUND
    );
    // return_to cannot leave the site.
    let open_redirect = p
        .app
        .get(
            "/auth/social/google/start?return_to=https://evil.example",
            None,
        )
        .await;
    assert_eq!(open_redirect.status, StatusCode::SEE_OTHER);
    let (_, callback) = sign_in(&p, "google", "//evil.example").await;
    assert_eq!(callback.headers["location"], "/");
}

#[tokio::test]
async fn existing_accounts_are_linked_by_verified_email() {
    // A verified account with the same address gets the Google identity.
    let p = google().await;
    p.app
        .sign_up_verified("rina.contoh@example.com", FIXTURE_PASSWORD)
        .await;
    let (_, callback) = sign_in(&p, "google", "/").await;
    assert!(session_of(&callback).is_some());
    assert_eq!(user::Entity::find().count(p.app.db()).await.unwrap(), 1);
    assert_eq!(
        social_identity::Entity::find()
            .count(p.app.db())
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        p.app
            .sign_in("rina.contoh@example.com", FIXTURE_PASSWORD, None)
            .await
            .status,
        StatusCode::OK,
        "password kept"
    );

    // An unverified account (someone registered the address first) loses its password.
    let p = google().await;
    p.app
        .sign_up("rina.contoh@example.com", FIXTURE_PASSWORD)
        .await;
    let (_, callback) = sign_in(&p, "google", "/").await;
    assert!(session_of(&callback).is_some());
    let passwords = credential::Entity::find()
        .filter(credential::Column::Kind.eq("password"))
        .count(p.app.db())
        .await
        .unwrap();
    assert_eq!(passwords, 0);
    assert_eq!(
        p.app
            .sign_in("rina.contoh@example.com", FIXTURE_PASSWORD, None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

// ---------------------------------------------------------------------------------------------
// GitHub

#[tokio::test]
async fn github_sign_in_uses_the_primary_verified_email() {
    let p = github(None).await;
    let (start, callback) = sign_in(&p, "github", "/").await;
    let q = query(&url::Url::parse(start.headers["location"].to_str().unwrap()).unwrap());
    assert_eq!(q["scope"], "read:user user:email");
    assert!(!q.contains_key("nonce"));
    assert_eq!(callback.status, StatusCode::SEE_OTHER, "{}", callback.text);
    assert!(session_of(&callback).is_some());
    let user = user::Entity::find().one(p.app.db()).await.unwrap().unwrap();
    assert_eq!(
        user.email, "dimas.contoh@example.org",
        "primary + verified, not the noreply or the unverified one"
    );
    assert_eq!(user.name.as_deref(), Some("Dimas Contoh"));
    let identity = social_identity::Entity::find()
        .one(p.app.db())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (identity.provider.as_str(), identity.subject.as_str()),
        ("github", "48271093"),
        "numeric id, not login"
    );
}

#[tokio::test]
async fn github_errors_with_http_200_are_refused() {
    let p = github(None).await;
    let start = p.app.get("/auth/social/github/start", None).await;
    let state = start
        .set_cookie()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("mild_social_state=")
        .to_owned();
    let bad = p
        .app
        .request(
            axum::http::Request::get(format!(
                "/auth/social/github/callback?code=never-issued&state={state}"
            ))
            .header("cookie", format!("mild_social_state={state}"))
            .body(axum::body::Body::empty())
            .unwrap(),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST, "bad_verification_code");
    assert!(session_of(&bad).is_none());
}

#[tokio::test]
async fn github_without_a_verified_primary_email_is_refused() {
    let emails = r#"[{"email": "dimas.contoh@example.org", "primary": true, "verified": false, "visibility": "private"}]"#;
    let p = github(Some(emails.into())).await;
    let (_, callback) = sign_in(&p, "github", "/").await;
    assert_eq!(callback.status, StatusCode::BAD_REQUEST);
    assert!(callback.text.contains("not verified"));
    assert_eq!(user::Entity::find().count(p.app.db()).await.unwrap(), 0);
}
