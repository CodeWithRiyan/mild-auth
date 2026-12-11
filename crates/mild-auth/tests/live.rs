//! Live tests: every sign-in method against real systems. Skipped unless `MILD_LIVE_TESTS=1`.
//!
//! - Password, email code, magic link, reset, tokens, TOTP, passkey, OpenID Connect, API keys,
//!   the security log and data key rotation run against a running server over real HTTP with the real clock:
//!   `MILD_LIVE_BASE_URL` (default `http://localhost:3000`, e.g. `cargo run --example dev_server
//!   --all-features`), reading mail from `MILD_LIVE_MAIL_DIR` (default `target/dev-mail`) and the
//!   operator token from `MILD_LIVE_ADMIN_TOKEN` (default `target/dev-admin-token`).
//!   They create accounts named `live-…@example.com`.
//! - Google and GitHub run against the real providers (needs internet) and compare their answers
//!   with `fixtures/`. With `MILD_GOOGLE_CLIENT_ID` the Google authorization request is checked
//!   too; with `MILD_GITHUB_TOKEN` (a token with `read:user user:email`) the GitHub user APIs.
//!
//!     MILD_LIVE_TESTS=1 cargo nextest run -p mild-auth --all-features -E 'binary(live)'

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};

/// Test-only password the live reset flow sets.
const LIVE_NEW_PASSWORD: &str = "Live-Horse-10!";

const PASSWORD: &str = "Live-Horse-9!";

macro_rules! live_only {
    () => {
        if std::env::var("MILD_LIVE_TESTS").as_deref() != Ok("1") {
            eprintln!("skipped: set MILD_LIVE_TESTS=1 to run live tests");
            return;
        }
    };
}

fn workspace() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn base() -> String {
    std::env::var("MILD_LIVE_BASE_URL")
        .unwrap_or_else(|_| "http://localhost:3000".into())
        .trim_end_matches('/')
        .to_owned()
}

fn mail_dir() -> PathBuf {
    std::env::var("MILD_LIVE_MAIL_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| workspace().join("target/dev-mail"))
}

fn admin_token() -> String {
    std::env::var("MILD_LIVE_ADMIN_TOKEN")
        .or_else(|_| std::fs::read_to_string(workspace().join("target/dev-admin-token")))
        .expect("MILD_LIVE_ADMIN_TOKEN or target/dev-admin-token")
        .trim()
        .to_owned()
}

fn unique_email(tag: &str) -> String {
    format!("live-{tag}-{}@example.com", uuid::Uuid::now_v7().simple())
}

#[cfg(feature = "social")]
fn fixture(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(workspace().join("fixtures").join(name)).unwrap())
        .unwrap()
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap()
}

struct Answer {
    status: u16,
    headers: reqwest::header::HeaderMap,
    json: Value,
    text: String,
}

impl Answer {
    fn cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|v| {
                v.strip_prefix(&format!("{name}="))
                    .map(|rest| rest.split(';').next().unwrap().to_owned())
            })
            .filter(|v| !v.is_empty())
    }
}

async fn answer(response: reqwest::Response) -> Answer {
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let text = response.text().await.unwrap();
    Answer {
        status,
        json: serde_json::from_str(&text).unwrap_or(Value::Null),
        headers,
        text,
    }
}

async fn post(path: &str, body: Value, session: Option<&str>) -> Answer {
    let mut request = client()
        .post(format!("{}{path}", base()))
        .header("content-type", "application/json")
        .body(body.to_string());
    if let Some(session) = session {
        request = request.header("cookie", format!("mild_session={session}"));
    }
    answer(request.send().await.unwrap()).await
}

async fn get(path: &str, session: Option<&str>) -> Answer {
    let mut request = client().get(format!("{}{path}", base()));
    if let Some(session) = session {
        request = request.header("cookie", format!("mild_session={session}"));
    }
    answer(request.send().await.unwrap()).await
}

/// Waits for a mail to `to` with `subject` written after `since`; returns its body.
async fn wait_for_mail(to: &str, subject: &str, since: SystemTime) -> String {
    for _ in 0..100 {
        if let Ok(entries) = std::fs::read_dir(mail_dir()) {
            for entry in entries.flatten() {
                let modified = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                if modified < since || entry.path().extension().is_none_or(|e| e != "eml") {
                    continue;
                }
                let raw = std::fs::read_to_string(entry.path()).unwrap_or_default();
                let (head, body) = raw.split_once("\r\n\r\n").unwrap_or_default();
                if head.contains(&format!("To: {to}\r\n"))
                    && head.contains(&format!("Subject: {subject}\r\n"))
                {
                    return body.replace("\r\n", "\n");
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no mail {subject:?} to {to} in {}", mail_dir().display());
}

fn six_digits(body: &str) -> String {
    body.split_whitespace()
        .find(|w| w.len() == 6 && w.bytes().all(|b| b.is_ascii_digit()))
        .expect("code")
        .to_owned()
}

fn token_param(body: &str) -> String {
    let start = body.find("token=").expect("link") + "token=".len();
    body[start..].split_whitespace().next().unwrap().to_owned()
}

/// A new verified account; returns (email, session).
async fn verified_account(tag: &str) -> (String, String) {
    let email = unique_email(tag);
    let since = SystemTime::now() - Duration::from_secs(1);
    let signed_up = post(
        "/auth/sign-up",
        json!({ "email": email, "password": PASSWORD }),
        None,
    )
    .await;
    assert_eq!(signed_up.status, 202, "{}", signed_up.text);
    let body = wait_for_mail(&email, "Confirm your email address", since).await;
    let verified = post(
        "/auth/verify-email",
        json!({ "token": token_param(&body) }),
        None,
    )
    .await;
    assert_eq!(verified.status, 200, "{}", verified.text);
    let signed_in = post(
        "/auth/sign-in",
        json!({ "email": email, "password": PASSWORD }),
        None,
    )
    .await;
    assert_eq!(signed_in.status, 200, "{}", signed_in.text);
    (email, signed_in.cookie("mild_session").expect("session"))
}

/// A new verified account that belongs to an organization: only the server's first account
/// joins the first organization by itself, so later ones create their own (feature
/// `multi-org`, which `--all-features` turns on).
async fn account_with_organization(tag: &str) -> (String, String) {
    let (email, session) = verified_account(tag).await;
    let organizations = get("/auth/organizations", Some(&session)).await;
    if organizations.json["organizations"]
        .as_array()
        .is_some_and(|orgs| orgs.is_empty())
    {
        let slug = format!("live-{}", uuid::Uuid::now_v7().simple());
        let created = post(
            "/auth/organizations",
            json!({ "name": "Live Test", "slug": slug }),
            Some(&session),
        )
        .await;
        assert_eq!(
            created.status, 201,
            "run the live tests with --all-features (multi-org): {}",
            created.text
        );
    }
    (email, session)
}

// ---------------------------------------------------------------------------------------------
// Against the running server

#[tokio::test]
async fn live_password_sign_in_and_sign_out() {
    live_only!();
    let (_, session) = verified_account("password").await;
    assert_eq!(get("/auth/organizations", Some(&session)).await.status, 200);
    assert_eq!(
        post("/auth/sign-out", json!({}), Some(&session))
            .await
            .status,
        200
    );
    assert_eq!(get("/auth/organizations", Some(&session)).await.status, 401);
}

#[tokio::test]
async fn live_email_code() {
    live_only!();
    let (email, _) = verified_account("otp").await;
    let since = SystemTime::now() - Duration::from_secs(1);
    assert_eq!(
        post("/auth/otp/request", json!({ "email": email }), None)
            .await
            .status,
        202
    );
    let code = six_digits(&wait_for_mail(&email, "Your sign-in code", since).await);
    let signed_in = post(
        "/auth/otp/verify",
        json!({ "email": email, "code": code }),
        None,
    )
    .await;
    assert_eq!(signed_in.status, 200, "{}", signed_in.text);
    assert!(signed_in.cookie("mild_session").is_some());
}

#[tokio::test]
async fn live_magic_link() {
    live_only!();
    let (email, _) = verified_account("magic").await;
    let since = SystemTime::now() - Duration::from_secs(1);
    assert_eq!(
        post("/auth/magic-link/request", json!({ "email": email }), None)
            .await
            .status,
        202
    );
    let body = wait_for_mail(&email, "Your sign-in link", since).await;
    let link = body
        .split_whitespace()
        .find(|w| w.contains("/auth/magic-link/verify?token="))
        .unwrap()
        .to_owned();
    // Opening the link (as a mail scanner would) only shows the page.
    let page = answer(client().get(&link).send().await.unwrap()).await;
    assert_eq!(page.status, 200);
    assert!(page.text.contains("<button"));
    let signed_in = post(
        "/auth/magic-link/verify",
        json!({ "token": token_param(&body) }),
        None,
    )
    .await;
    assert_eq!(signed_in.status, 200, "{}", signed_in.text);
    assert!(signed_in.cookie("mild_session").is_some());
}

#[tokio::test]
async fn live_password_reset() {
    live_only!();
    let (email, _) = verified_account("reset").await;
    let since = SystemTime::now() - Duration::from_secs(1);
    assert_eq!(
        post("/auth/reset/request", json!({ "email": email }), None)
            .await
            .status,
        202
    );
    let code = six_digits(&wait_for_mail(&email, "Your password reset code", since).await);
    let reset = post(
        "/auth/reset/confirm",
        json!({ "email": email, "code": code, "new_password": LIVE_NEW_PASSWORD }),
        None,
    )
    .await;
    assert_eq!(reset.status, 200, "{}", reset.text);
    assert_eq!(
        post(
            "/auth/sign-in",
            json!({ "email": email, "password": LIVE_NEW_PASSWORD }),
            None
        )
        .await
        .status,
        200
    );
}

#[tokio::test]
async fn live_access_and_refresh_tokens() {
    live_only!();
    let (_, session) = account_with_organization("tokens").await;
    let tokens = post(
        "/auth/token",
        json!({ "grant_type": "session" }),
        Some(&session),
    )
    .await;
    assert_eq!(tokens.status, 200, "{}", tokens.text);
    let access = tokens.json["access_token"].as_str().unwrap();
    let bearer = answer(
        client()
            .get(format!("{}/auth/organizations", base()))
            .bearer_auth(access)
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(bearer.status, 200);
    let jwks = get("/.well-known/jwks.json", None).await;
    let kid = jsonwebtoken::decode_header(access).unwrap().kid.unwrap();
    assert!(
        jwks.json["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["kid"] == kid.as_str())
    );
    let refreshed = post(
        "/auth/token",
        json!({ "grant_type": "refresh_token", "refresh_token": tokens.json["refresh_token"] }),
        None,
    )
    .await;
    assert_eq!(refreshed.status, 200);
    let replay = post(
        "/auth/token",
        json!({ "grant_type": "refresh_token", "refresh_token": tokens.json["refresh_token"] }),
        None,
    )
    .await;
    assert_eq!(replay.json["error"]["code"], "invalid_grant");
}

async fn admin_call(method: reqwest::Method, path: &str) -> Answer {
    answer(
        client()
            .request(method, format!("{}{path}", base()))
            .bearer_auth(admin_token())
            .send()
            .await
            .unwrap(),
    )
    .await
}

#[cfg(feature = "multi-org")]
async fn with_bearer(
    method: reqwest::Method,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> Answer {
    let mut request = client()
        .request(method, format!("{}{path}", base()))
        .bearer_auth(token);
    if let Some(body) = body {
        request = request
            .header("content-type", "application/json")
            .body(body.to_string());
    }
    answer(request.send().await.unwrap()).await
}

#[tokio::test]
async fn live_failed_sign_in_is_in_the_security_log_without_the_password() {
    live_only!();
    let (email, _) = verified_account("seclog").await;
    let attempted = format!("Live-Wrong-{}!", uuid::Uuid::now_v7().simple());
    let failed = answer(
        client()
            .post(format!("{}/auth/sign-in", base()))
            .header("content-type", "application/json")
            .header("user-agent", "mild-live-test/1.0")
            .body(json!({ "email": email, "password": attempted }).to_string())
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(failed.status, 401);
    let log = admin_call(
        reqwest::Method::GET,
        "/admin/security-events?kind=sign_in_failed&limit=1000",
    )
    .await;
    assert_eq!(log.status, 200, "{}", log.text);
    let event = log
        .json
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["email"] == email.as_str())
        .expect("the failed sign-in is logged");
    assert_eq!(event["details"]["reason"], "wrong_password");
    assert_eq!(event["user_agent"], "mild-live-test/1.0");
    assert!(event["ip"].is_string(), "the server saw the client address");
    assert!(!log.text.contains(&attempted));
}

#[cfg(feature = "multi-org")]
#[tokio::test]
async fn live_api_key() {
    live_only!();
    let (_, session) = verified_account("apikey").await;
    let slug = format!("live-{}", uuid::Uuid::now_v7().simple());
    // Its own organization, so the account is the owner there.
    let org = post(
        "/auth/organizations",
        json!({ "name": "Live API Keys", "slug": slug }),
        Some(&session),
    )
    .await;
    assert_eq!(org.status, 201, "{}", org.text);
    let org_id = org.json["id"].as_str().unwrap().to_owned();
    let keys = format!("/auth/organizations/{org_id}/api-keys");
    let created = post(
        &keys,
        json!({ "name": "live", "permissions": ["members:read"] }),
        Some(&session),
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let key = created.json["key"].as_str().unwrap().to_owned();
    let id = created.json["api_key"]["id"].as_str().unwrap().to_owned();
    assert!(key.starts_with("mild_"));

    let members = format!("/auth/organizations/{org_id}/members");
    let listed = with_bearer(reqwest::Method::GET, &members, &key, None).await;
    assert_eq!(listed.status, 200, "{}", listed.text);
    let roles = format!("/auth/organizations/{org_id}/roles");
    assert_eq!(
        with_bearer(reqwest::Method::GET, &roles, &key, None)
            .await
            .status,
        403,
        "not in the key's codes"
    );
    let log = admin_call(
        reqwest::Method::GET,
        &format!("/admin/security-events?kind=api_key_used&organization_id={org_id}"),
    )
    .await;
    assert_eq!(log.json.as_array().unwrap().len(), 1, "{}", log.text);
    assert!(!log.text.contains(&key));

    let revoked = answer(
        client()
            .delete(format!("{}{keys}/{id}", base()))
            .header("cookie", format!("mild_session={session}"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(revoked.status, 200, "{}", revoked.text);
    assert_eq!(
        with_bearer(reqwest::Method::GET, &members, &key, None)
            .await
            .status,
        401
    );
}

#[tokio::test]
async fn live_data_key_rotation_without_downtime() {
    live_only!();
    let (_, session) = verified_account("datakey").await;
    // Rotates the server's data key (a real operation on its database: run the live tests
    // against a test server). The JWKS needs the signing key, one of the encrypted secrets.
    let before = admin_call(reqwest::Method::GET, "/admin/data-keys").await;
    assert_eq!(before.status, 200, "{}", before.text);
    let rotated = admin_call(reqwest::Method::POST, "/admin/data-keys/rotate").await;
    assert_eq!(rotated.status, 202, "{}", rotated.text);
    let current = rotated.json["keys"][0]["id"].as_str().unwrap().to_owned();

    // Requests keep working while the server re-encrypts in the background.
    let mut finished = false;
    for _ in 0..100 {
        let jwks = get("/.well-known/jwks.json", None).await;
        assert_eq!(jwks.status, 200, "{}", jwks.text);
        assert!(
            get("/auth/organizations", Some(&session)).await.status == 200,
            "session works"
        );
        let status = admin_call(reqwest::Method::GET, "/admin/data-keys").await;
        let keys = status.json["keys"].as_array().unwrap();
        let others_done = keys
            .iter()
            .filter(|k| k["id"] != current.as_str())
            .all(|k| k["secrets"] == 0 && !k["retired_at"].is_null());
        if others_done && status.json["legacy_secrets"] == 0 {
            finished = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(finished, "re-encryption finished");
    assert_eq!(get("/.well-known/jwks.json", None).await.status, 200);
}

#[cfg(feature = "totp")]
#[tokio::test]
async fn live_totp_with_the_real_clock() {
    live_only!();
    use totp_rs::{Algorithm, Builder, Secret};
    // TOTP needs the server's clock to be right: compare with ours.
    let date = get("/auth/organizations", None).await.headers["date"]
        .to_str()
        .unwrap()
        .to_owned();
    let server_time = chrono::DateTime::parse_from_rfc2822(&date)
        .unwrap()
        .timestamp();
    assert!(
        (server_time - chrono::Utc::now().timestamp()).abs() < 15,
        "server clock is off by more than 15 s"
    );

    let (email, session) = verified_account("totp").await;
    let enrolled = post("/auth/totp/enroll", json!({}), Some(&session)).await;
    assert_eq!(enrolled.status, 200, "{}", enrolled.text);
    let secret = Secret::try_from_base32(enrolled.json["secret"].as_str().unwrap())
        .unwrap()
        .to_vec();
    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_secret(secret)
        .with_account_name("x")
        .build_noncompliant();
    let now = || {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let confirmed = post(
        "/auth/totp/confirm",
        json!({ "code": totp.generate(now()).to_string() }),
        Some(&session),
    )
    .await;
    assert_eq!(confirmed.status, 200, "{}", confirmed.text);

    let first = post(
        "/auth/sign-in",
        json!({ "email": email, "password": PASSWORD }),
        None,
    )
    .await;
    assert_eq!(first.json["status"], "totp_required");
    // A code is only accepted for a later period than the last one: wait for the next period.
    tokio::time::sleep(Duration::from_secs(30 - now() % 30 + 1)).await;
    let second = post(
        "/auth/sign-in/totp",
        json!({ "mfa_token": first.json["mfa_token"], "code": totp.generate(now()).to_string() }),
        None,
    )
    .await;
    assert_eq!(second.status, 200, "{}", second.text);
    assert!(second.cookie("mild_session").is_some());
}

#[cfg(feature = "passkey")]
#[tokio::test]
async fn live_passkey() {
    live_only!();
    use webauthn_authenticator_rs::WebauthnAuthenticator;
    use webauthn_authenticator_rs::softpasskey::SoftPasskey;
    use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse};
    let (email, session) = verified_account("passkey").await;
    let origin = url::Url::parse(&base()).unwrap();
    let mut authenticator = SoftPasskey::new(true);
    let start = post("/auth/passkey/register/start", json!({}), Some(&session)).await;
    assert_eq!(start.status, 200, "{}", start.text);
    let options: CreationChallengeResponse =
        serde_json::from_value(start.json["options"].clone()).unwrap();
    let credential = authenticator
        .do_registration(origin.clone(), options)
        .unwrap();
    let finish = post(
        "/auth/passkey/register/finish",
        json!({ "registration_id": start.json["registration_id"], "credential": credential }),
        Some(&session),
    )
    .await;
    assert_eq!(finish.status, 201, "{}", finish.text);

    let start = post(
        "/auth/passkey/sign-in/start",
        json!({ "email": email }),
        None,
    )
    .await;
    let options: RequestChallengeResponse =
        serde_json::from_value(start.json["options"].clone()).unwrap();
    let credential = authenticator.do_authentication(origin, options).unwrap();
    let signed_in = post(
        "/auth/passkey/sign-in/finish",
        json!({ "authentication_id": start.json["authentication_id"], "credential": credential }),
        None,
    )
    .await;
    assert_eq!(signed_in.status, 200, "{}", signed_in.text);
    assert!(signed_in.cookie("mild_session").is_some());
}

#[cfg(feature = "oidc")]
#[tokio::test]
async fn live_openid_connect() {
    live_only!();
    use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
    use openidconnect::{
        AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, PkceCodeChallenge,
        RedirectUrl, Scope, TokenResponse,
    };
    const REDIRECT: &str = "https://client.example.test/callback";
    let (_, session) = verified_account("oidc").await;
    let created = answer(
        client()
            .post(format!("{}/admin/oauth/clients", base()))
            .bearer_auth(admin_token())
            .header("content-type", "application/json")
            .body(json!({ "name": "Live Test Client", "redirect_uris": [REDIRECT], "allowed_scopes": ["openid", "email"] }).to_string())
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let client_id = created.json["client_id"].as_str().unwrap().to_owned();

    async fn send(
        request: openidconnect::HttpRequest,
    ) -> Result<openidconnect::HttpResponse, reqwest::Error> {
        let (parts, body) = request.into_parts();
        let response = client()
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
    let metadata = CoreProviderMetadata::discover_async(IssuerUrl::new(base()).unwrap(), &send)
        .await
        .unwrap();
    let oidc = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(client_id.clone()),
        created.json["client_secret"]
            .as_str()
            .map(|s| ClientSecret::new(s.to_owned())),
    )
    .set_redirect_uri(RedirectUrl::new(REDIRECT.into()).unwrap());
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (url, _, nonce) = oidc
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("email".into()))
        .set_pkce_challenge(challenge)
        .url();
    let page = answer(
        client()
            .get(url.as_str())
            .header("cookie", format!("mild_session={session}"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(page.status, 200, "consent page: {}", page.text);
    let marker = "name=\"consent\" value=\"";
    let start = page.text.find(marker).unwrap() + marker.len();
    let handle = page.text[start..].split('"').next().unwrap();
    let allowed = client()
        .post(format!("{}/oauth/authorize/consent", base()))
        .header("cookie", format!("mild_session={session}"))
        .header("origin", base())
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs([("consent", handle), ("decision", "allow")])
                .finish(),
        )
        .send()
        .await
        .unwrap();
    let location = allowed.headers()["location"].to_str().unwrap();
    let code = url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let tokens = oidc
        .exchange_code(AuthorizationCode::new(code))
        .unwrap()
        .set_pkce_verifier(verifier)
        .request_async(&send)
        .await
        .unwrap();
    let claims = tokens
        .id_token()
        .unwrap()
        .claims(&oidc.id_token_verifier(), &nonce)
        .unwrap();
    assert!(claims.email().is_some());

    let deleted = client()
        .delete(format!("{}/admin/oauth/clients/{client_id}", base()))
        .bearer_auth(admin_token())
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status().as_u16(), 200);
}

// ---------------------------------------------------------------------------------------------
// Against the real providers (internet)

/// The top-level keys of `value`.
#[cfg(feature = "social")]
fn keys(value: &Value) -> std::collections::BTreeSet<String> {
    value
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default()
}

#[cfg(feature = "social")]
#[tokio::test]
async fn live_google_matches_the_fixtures() {
    live_only!();
    let provider = mild_auth::social::OAuthProvider::google("", "", "");
    let discovery: Value = serde_json::from_str(
        &client()
            .get("https://accounts.google.com/.well-known/openid-configuration")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    let expected = fixture("google/openid-configuration.json");
    for field in [
        "issuer",
        "authorization_endpoint",
        "token_endpoint",
        "userinfo_endpoint",
        "jwks_uri",
    ] {
        assert_eq!(
            discovery[field], expected[field],
            "{field} changed: update fixtures/google"
        );
    }
    assert_eq!(
        discovery["authorization_endpoint"],
        provider.authorize_url.as_str()
    );
    assert_eq!(discovery["token_endpoint"], provider.token_url.as_str());
    assert_eq!(discovery["jwks_uri"], provider.jwks_url.as_str());
    assert!(
        discovery["code_challenge_methods_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("S256"))
    );
    assert!(
        discovery["id_token_signing_alg_values_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("RS256"))
    );

    let jwks: Value = serde_json::from_str(
        &client()
            .get(&provider.jwks_url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    let key = &jwks["keys"][0];
    assert!(
        keys(&fixture("google/jwks.json")["keys"][0]).is_subset(&keys(key)),
        "JWK fields: {key}"
    );
    assert_eq!(key["kty"], "RSA");

    // The token endpoint's error shape (a made-up code).
    let error = answer(
        client()
            .post(&provider.token_url)
            .header("content-type", "application/x-www-form-urlencoded")
            .body("grant_type=authorization_code&code=made-up&client_id=made-up&client_secret=x&redirect_uri=https%3A%2F%2Fexample.com")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert!(error.status >= 400);
    assert!(error.json.get("error").is_some(), "{}", error.text);

    if let Ok(client_id) = std::env::var("MILD_GOOGLE_CLIENT_ID") {
        let redirect = std::env::var("MILD_GOOGLE_REDIRECT_URI")
            .unwrap_or_else(|_| format!("{}/auth/social/google/callback", base()));
        let mut url = url::Url::parse(&provider.authorize_url).unwrap();
        url.query_pairs_mut()
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", &redirect)
            .append_pair("response_type", "code")
            .append_pair("scope", "openid email profile")
            .append_pair("state", "live")
            .append_pair("nonce", "live")
            .append_pair(
                "code_challenge",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            )
            .append_pair("code_challenge_method", "S256");
        let page = answer(client().get(url.as_str()).send().await.unwrap()).await;
        assert!(
            page.status == 200 || page.status == 302,
            "Google refused the authorization request: {}",
            page.status
        );
        assert!(
            !page.text.contains("invalid_client") && !page.text.contains("redirect_uri_mismatch"),
            "client or redirect URI not accepted"
        );
    }
}

#[cfg(feature = "social")]
#[tokio::test]
async fn live_github_matches_the_fixtures() {
    live_only!();
    let provider = mild_auth::social::OAuthProvider::github("", "", "");
    let authorize = client()
        .get(format!("{}?client_id=made-up", provider.authorize_url))
        .send()
        .await
        .unwrap();
    assert!(
        authorize.status().as_u16() < 500,
        "authorize endpoint: {}",
        authorize.status()
    );

    // Errors come with HTTP 200 and the fixture's fields.
    let error = answer(
        client()
            .post(&provider.token_url)
            .header("accept", "application/json")
            .header("content-type", "application/x-www-form-urlencoded")
            .body("client_id=made-up&client_secret=made-up&code=made-up")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(error.status, 200, "{}", error.text);
    assert!(
        keys(&fixture("github/access-token-error.json")).is_subset(&keys(&error.json)),
        "{}",
        error.text
    );

    if let Ok(token) = std::env::var("MILD_GITHUB_TOKEN") {
        let api = |path: &str| {
            client()
                .get(format!("{}{path}", provider.api_url))
                .bearer_auth(&token)
                .header("accept", "application/vnd.github+json")
                .header("x-github-api-version", "2022-11-28")
                .header("user-agent", "mild-auth-live-test")
                .send()
        };
        let user = answer(api("/user").await.unwrap()).await;
        assert_eq!(user.status, 200, "{}", user.text);
        for field in ["login", "id", "node_id", "name", "email", "avatar_url"] {
            assert!(user.json.get(field).is_some(), "GET /user lacks {field}");
        }
        assert!(user.json["id"].is_i64(), "numeric id");
        let emails = answer(api("/user/emails").await.unwrap()).await;
        assert_eq!(
            emails.status, 200,
            "needs the user:email scope: {}",
            emails.text
        );
        // The fields the sign-in reads from each entry (see `github_user_emails` in tests/social.rs).
        let fields: std::collections::BTreeSet<String> =
            ["email", "primary", "verified", "visibility"]
                .map(String::from)
                .into();
        for entry in emails.json.as_array().unwrap() {
            assert!(fields.is_subset(&keys(entry)), "{entry}");
        }
    }
}
