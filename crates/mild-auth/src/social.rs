//! Sign in with Google and GitHub (feature `social`), with plain `reqwest`.
//!
//! - `GET /auth/social/{provider}/start?return_to=/path`: a random `state`, PKCE (S256) values
//!   and, for Google, a `nonce` are stored server-side (`auth_flow_states`, 10 minutes, single
//!   use); the `state` is also put in a short-lived cookie so the flow must finish in the same
//!   browser (against login CSRF); then the browser goes to the provider.
//! - `GET /auth/social/{provider}/callback?code=...&state=...`: `state` must match the cookie and
//!   the stored one; the code is exchanged with the PKCE verifier. Google: the ID token is
//!   verified (JWKS signature, issuer, audience, expiry, `nonce`). GitHub: the user and the
//!   primary verified email come from the REST API. Then the account is found or created and a
//!   session starts.
//!
//! Accounts are matched by the provider's stable id (Google `sub`, GitHub numeric `id`), never
//! by email alone. A new identity is linked to an existing account with the same email only if
//! the provider verified that email; an existing *unverified* account loses its password then
//! (whoever set it never proved the mailbox). See `fixtures/google` and `fixtures/github`.

use std::fmt;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use utoipa::IntoParams;
use uuid::Uuid;

use crate::entity::{credential, social_identity, user};
use crate::error::ApiError;
use crate::routes::{ClientInfo, SignInMethod, create_session, html_page, normalize_email};
use crate::security::{self, Details, Event};
use crate::{Auth, flow, token};

const FLOW: &str = "social";
const FLOW_TTL: Duration = Duration::from_secs(10 * 60);
/// Cookie holding the `state` of a social sign-in in progress.
pub const STATE_COOKIE: &str = "mild_social_state";
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// The social providers that are turned on.
#[derive(Clone, Default)]
pub struct SocialProviders {
    pub google: Option<OAuthProvider>,
    pub github: Option<OAuthProvider>,
}

impl fmt::Debug for SocialProviders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocialProviders")
            .field("google", &self.google.as_ref().map(|p| &p.client_id))
            .field("github", &self.github.as_ref().map(|p| &p.client_id))
            .finish()
    }
}

impl SocialProviders {
    /// Providers configured in the environment: `MILD_GOOGLE_CLIENT_ID` / `_SECRET` and
    /// `MILD_GITHUB_CLIENT_ID` / `_SECRET`. `base_url` is this server's public URL; the callback
    /// URLs are `{base_url}/auth/social/{google,github}/callback` (register them at the providers).
    pub fn from_env(base_url: &str) -> Self {
        let base = base_url.trim_end_matches('/');
        let pair = |prefix: &str| {
            let id = std::env::var(format!("MILD_{prefix}_CLIENT_ID"))
                .ok()
                .filter(|v| !v.trim().is_empty())?;
            let secret = std::env::var(format!("MILD_{prefix}_CLIENT_SECRET"))
                .ok()
                .filter(|v| !v.trim().is_empty())?;
            Some((id.trim().to_owned(), secret.trim().to_owned()))
        };
        Self {
            google: pair("GOOGLE").map(|(id, secret)| {
                OAuthProvider::google(id, secret, format!("{base}/auth/social/google/callback"))
            }),
            github: pair("GITHUB").map(|(id, secret)| {
                OAuthProvider::github(id, secret, format!("{base}/auth/social/github/callback"))
            }),
        }
    }
}

/// One provider's registration and endpoints.
#[derive(Clone)]
pub struct OAuthProvider {
    pub client_id: String,
    pub client_secret: String,
    /// Our callback URL, exactly as registered at the provider.
    pub redirect_uri: String,
    pub authorize_url: String,
    pub token_url: String,
    /// Google: the JWKS with the ID token signing keys.
    pub jwks_url: String,
    /// Google: accepted `iss` values of ID tokens.
    pub issuers: Vec<String>,
    /// GitHub: the REST API base URL.
    pub api_url: String,
    pub scope: String,
}

impl fmt::Debug for OAuthProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthProvider")
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("authorize_url", &self.authorize_url)
            .finish_non_exhaustive()
    }
}

impl OAuthProvider {
    /// Google with its public endpoints (see `fixtures/google/README.md`).
    pub fn google(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            redirect_uri: redirect_uri.into(),
            authorize_url: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            token_url: "https://oauth2.googleapis.com/token".into(),
            jwks_url: "https://www.googleapis.com/oauth2/v3/certs".into(),
            issuers: vec![
                "https://accounts.google.com".into(),
                "accounts.google.com".into(),
            ],
            api_url: String::new(),
            scope: "openid email profile".into(),
        }
    }

    /// GitHub with its public endpoints (see `fixtures/github/README.md`).
    pub fn github(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            redirect_uri: redirect_uri.into(),
            authorize_url: "https://github.com/login/oauth/authorize".into(),
            token_url: "https://github.com/login/oauth/access_token".into(),
            jwks_url: String::new(),
            issuers: Vec::new(),
            api_url: "https://api.github.com".into(),
            scope: "read:user user:email".into(),
        }
    }

    /// Points every endpoint at `base` (a test server) with the providers' paths.
    pub fn with_base_url(mut self, base: &str) -> Self {
        let base = base.trim_end_matches('/');
        if self.api_url.is_empty() {
            self.authorize_url = format!("{base}/o/oauth2/v2/auth");
            self.token_url = format!("{base}/token");
            self.jwks_url = format!("{base}/oauth2/v3/certs");
        } else {
            self.authorize_url = format!("{base}/login/oauth/authorize");
            self.token_url = format!("{base}/login/oauth/access_token");
            self.api_url = base.to_owned();
        }
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Provider {
    Google,
    Github,
}

impl Provider {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "google" => Some(Self::Google),
            "github" => Some(Self::Github),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Github => "github",
        }
    }

    fn config(self, auth: &Auth) -> Option<&OAuthProvider> {
        let providers = &auth.config().social;
        match self {
            Self::Google => providers.google.as_ref(),
            Self::Github => providers.github.as_ref(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct PendingSignIn {
    provider: Provider,
    code_verifier: String,
    nonce: Option<String>,
    return_to: Option<String>,
}

/// Who signed in, as the provider reports it.
struct ProviderUser {
    subject: String,
    email: String,
    name: Option<String>,
}

fn page(status: StatusCode, message: &str) -> Response {
    html_page(status, "Sign in", &format!("<p>{message}</p>"))
}

fn cookie(value: &str, max_age: u64) -> Result<HeaderValue, ApiError> {
    HeaderValue::from_str(&format!(
        "{STATE_COOKIE}={value}; Path=/auth/social; Max-Age={max_age}; HttpOnly; Secure; SameSite=Lax"
    ))
    .map_err(ApiError::internal)
}

fn safe_return_to(value: Option<&str>) -> Option<String> {
    value
        .filter(|v| v.starts_with('/') && !v.starts_with("//") && !v.contains('\\'))
        .map(str::to_owned)
}

fn http() -> Result<reqwest::Client, ApiError> {
    reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .user_agent("mild-auth")
        .build()
        .map_err(ApiError::internal)
}

async fn read_json(response: reqwest::Response) -> Result<(u16, Value), reqwest::Error> {
    let status = response.status().as_u16();
    let bytes = response.bytes().await?;
    Ok((
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    ))
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct StartQuery {
    /// A path on this site to go to after signing in (default `AuthConfig::after_sign_in_url`).
    return_to: Option<String>,
}

/// Start signing in with Google or GitHub: redirects to the provider.
#[utoipa::path(get, path = "/auth/social/{provider}/start", tag = "social",
    params(("provider" = String, Path, description = "`google` or `github`"), StartQuery),
    responses((status = 303, description = "To the provider (and a short-lived state cookie)"),
        (status = 404, description = "Unknown or not configured provider (HTML page)")))]
pub(crate) async fn start(
    State(auth): State<Auth>,
    Path(provider): Path<String>,
    Query(query): Query<StartQuery>,
) -> Result<Response, ApiError> {
    let Some((provider, config)) =
        Provider::parse(&provider).and_then(|p| p.config(&auth).map(|c| (p, c)))
    else {
        return Ok(page(
            StatusCode::NOT_FOUND,
            "This sign-in method is not available.",
        ));
    };
    let code_verifier = token::generate().map_err(ApiError::internal)?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    let nonce = match provider {
        Provider::Google => Some(token::generate().map_err(ApiError::internal)?),
        Provider::Github => None,
    };
    let pending = PendingSignIn {
        provider,
        code_verifier,
        nonce: nonce.clone(),
        return_to: safe_return_to(query.return_to.as_deref()),
    };
    let data = serde_json::to_string(&pending).map_err(ApiError::internal)?;
    let state = flow::create(auth.db(), FLOW, None, data, FLOW_TTL, auth.now()).await?;

    let mut url = url::Url::parse(&config.authorize_url).map_err(ApiError::internal)?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("client_id", &config.client_id)
            .append_pair("redirect_uri", &config.redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", &config.scope)
            .append_pair("state", &state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        if let Some(nonce) = &nonce {
            q.append_pair("nonce", nonce);
        }
    }
    let mut response =
        (StatusCode::SEE_OTHER, [(header::LOCATION, url.to_string())]).into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, cookie(&state, FLOW_TTL.as_secs())?);
    Ok(response)
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    /// Set by the provider when the user cancelled (`access_denied`).
    error: Option<String>,
}

/// Where the provider sends the browser back. Signs in and redirects to `return_to`.
#[utoipa::path(get, path = "/auth/social/{provider}/callback", tag = "social",
    params(("provider" = String, Path, description = "`google` or `github`"), CallbackQuery),
    responses((status = 303, description = "Signed in; the session cookie is set"),
        (status = 400, description = "Cancelled, state mismatch, expired, or the provider refused (HTML page)")))]
pub(crate) async fn callback(
    State(auth): State<Auth>,
    Path(provider): Path<String>,
    Query(query): Query<CallbackQuery>,
    client: ClientInfo,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let clear = cookie("", 0)?;
    let fail = |status: StatusCode, message: &str| {
        let mut response = page(status, message);
        response
            .headers_mut()
            .append(header::SET_COOKIE, clear.clone());
        Ok(response)
    };
    let Some((provider, config)) =
        Provider::parse(&provider).and_then(|p| p.config(&auth).map(|c| (p, c)))
    else {
        return fail(
            StatusCode::NOT_FOUND,
            "This sign-in method is not available.",
        );
    };
    if query.error.is_some() {
        log_failure(&auth, &client, provider, "cancelled").await;
        return fail(StatusCode::BAD_REQUEST, "Sign-in was cancelled.");
    }
    // The state must be the one this browser started with, and unused.
    let (Some(state), Some(code)) = (query.state.as_deref(), query.code.as_deref()) else {
        log_failure(&auth, &client, provider, "incomplete_response").await;
        return fail(
            StatusCode::BAD_REQUEST,
            "The sign-in response is incomplete.",
        );
    };
    let cookie_state = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == STATE_COOKIE)
        .map(|(_, value)| value.to_owned());
    if cookie_state.as_deref().map(token::hash) != Some(token::hash(state)) {
        log_failure(&auth, &client, provider, "state_mismatch").await;
        return fail(
            StatusCode::BAD_REQUEST,
            "This sign-in was started in another browser or window. Start again.",
        );
    }
    let Some(row) = flow::take(auth.db(), FLOW, state, auth.now()).await? else {
        log_failure(&auth, &client, provider, "expired").await;
        return fail(
            StatusCode::BAD_REQUEST,
            "This sign-in has expired. Start again.",
        );
    };
    let pending: PendingSignIn = serde_json::from_str(&row.data).map_err(ApiError::internal)?;
    if pending.provider != provider {
        log_failure(&auth, &client, provider, "provider_mismatch").await;
        return fail(
            StatusCode::BAD_REQUEST,
            "The sign-in response does not match the provider.",
        );
    }

    let found = match provider {
        Provider::Google => google_user(&auth, config, code, &pending).await,
        Provider::Github => github_user(config, code, &pending).await,
    };
    let provider_user = match found {
        Ok(user) => user,
        Err(SocialError::Refused(reason)) => {
            tracing::warn!(provider = provider.name(), %reason, "social sign-in refused");
            log_failure(&auth, &client, provider, "provider_refused").await;
            return fail(
                StatusCode::BAD_REQUEST,
                "The provider did not confirm the sign-in. Start again.",
            );
        }
        Err(SocialError::Unverified) => {
            log_failure(&auth, &client, provider, "email_not_verified_at_provider").await;
            return fail(
                StatusCode::BAD_REQUEST,
                "Your email address is not verified at the provider.",
            );
        }
        Err(SocialError::Unavailable(reason)) => {
            tracing::error!(provider = provider.name(), %reason, "social provider unavailable");
            log_failure(&auth, &client, provider, "provider_unavailable").await;
            return fail(
                StatusCode::BAD_GATEWAY,
                "The provider could not be reached. Try again later.",
            );
        }
    };
    let user = find_or_create_user(&auth, provider, &provider_user).await?;
    let method = SignInMethod {
        method: "social",
        provider: Some(provider.name()),
    };
    let session = create_session(&auth, user.id, client, &headers, method).await?;
    let target = pending
        .return_to
        .unwrap_or_else(|| auth.config().after_sign_in_url.clone());
    let mut response = (StatusCode::SEE_OTHER, [(header::LOCATION, target)]).into_response();
    response.headers_mut().append(header::SET_COOKIE, session);
    response.headers_mut().append(header::SET_COOKIE, clear);
    Ok(response)
}

/// Logs a failed social sign-in (never the code or state from the query).
async fn log_failure(auth: &Auth, client: &ClientInfo, provider: Provider, reason: &'static str) {
    let event = Event::new(security::kind::SIGN_IN_FAILED, client).details(Details {
        method: Some("social"),
        provider: Some(provider.name()),
        reason: Some(reason),
        ..Details::default()
    });
    security::record_failure(auth, event).await;
}

enum SocialError {
    /// The provider answered, but not with a valid sign-in (bad code, bad token, ...).
    Refused(String),
    /// The provider did not verify the email address.
    Unverified,
    /// Network error or unexpected answer.
    Unavailable(String),
}

fn unavailable(err: impl fmt::Display) -> SocialError {
    SocialError::Unavailable(err.to_string())
}

async fn google_user(
    auth: &Auth,
    config: &OAuthProvider,
    code: &str,
    pending: &PendingSignIn,
) -> Result<ProviderUser, SocialError> {
    let client = http().map_err(|_| unavailable("http client"))?;
    let body = form(&[
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", &config.redirect_uri),
        ("client_id", &config.client_id),
        ("client_secret", &config.client_secret),
        ("code_verifier", &pending.code_verifier),
    ]);
    let response = client
        .post(&config.token_url)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(body)
        .send()
        .await
        .map_err(unavailable)?;
    let (status, tokens) = read_json(response).await.map_err(unavailable)?;
    if status != 200 {
        return Err(SocialError::Refused(format!(
            "token endpoint {status}: {}",
            tokens["error"]
        )));
    }
    let id_token = tokens["id_token"]
        .as_str()
        .ok_or_else(|| SocialError::Refused("no id_token".into()))?;

    // Verify the ID token with Google's current keys.
    let header = jsonwebtoken::decode_header(id_token)
        .map_err(|e| SocialError::Refused(format!("id_token header: {e}")))?;
    let kid = header
        .kid
        .ok_or_else(|| SocialError::Refused("id_token without kid".into()))?;
    let (_, jwks) = read_json(
        client
            .get(&config.jwks_url)
            .send()
            .await
            .map_err(unavailable)?,
    )
    .await
    .map_err(unavailable)?;
    let key = jwks["keys"]
        .as_array()
        .and_then(|keys| keys.iter().find(|k| k["kid"] == kid.as_str()))
        .ok_or_else(|| SocialError::Refused("unknown kid".into()))?;
    let decoding = DecodingKey::from_rsa_components(
        key["n"].as_str().unwrap_or_default(),
        key["e"].as_str().unwrap_or_default(),
    )
    .map_err(|e| SocialError::Refused(format!("jwk: {e}")))?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[&config.client_id]);
    validation.set_issuer(&config.issuers);
    validation.validate_exp = false; // checked below against the Auth clock
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let claims = jsonwebtoken::decode::<Value>(id_token, &decoding, &validation)
        .map_err(|e| SocialError::Refused(format!("id_token: {e}")))?
        .claims;
    let exp = claims["exp"].as_i64().unwrap_or_default();
    if exp + 60 <= auth.now().timestamp() {
        return Err(SocialError::Refused("id_token expired".into()));
    }
    if claims["nonce"].as_str() != pending.nonce.as_deref() {
        return Err(SocialError::Refused("nonce mismatch".into()));
    }
    let verified = matches!(&claims["email_verified"], Value::Bool(true))
        || claims["email_verified"] == "true";
    let email = claims["email"]
        .as_str()
        .filter(|_| verified)
        .ok_or(SocialError::Unverified)?;
    Ok(ProviderUser {
        subject: claims["sub"]
            .as_str()
            .ok_or_else(|| SocialError::Refused("no sub".into()))?
            .to_owned(),
        email: normalize_email(email),
        name: claims["name"].as_str().map(str::to_owned),
    })
}

async fn github_user(
    config: &OAuthProvider,
    code: &str,
    pending: &PendingSignIn,
) -> Result<ProviderUser, SocialError> {
    let client = http().map_err(|_| unavailable("http client"))?;
    let body = form(&[
        ("client_id", &config.client_id),
        ("client_secret", &config.client_secret),
        ("code", code),
        ("redirect_uri", &config.redirect_uri),
        ("code_verifier", &pending.code_verifier),
    ]);
    let response = client
        .post(&config.token_url)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(body)
        .send()
        .await
        .map_err(unavailable)?;
    let (status, tokens) = read_json(response).await.map_err(unavailable)?;
    // GitHub reports errors with HTTP 200 and an `error` field.
    if status != 200 || tokens.get("error").is_some() {
        return Err(SocialError::Refused(format!(
            "token endpoint {status}: {}",
            tokens["error"]
        )));
    }
    let access_token = tokens["access_token"]
        .as_str()
        .ok_or_else(|| SocialError::Refused("no access_token".into()))?;
    let get = |path: &str| {
        client
            .get(format!("{}{path}", config.api_url))
            .bearer_auth(access_token)
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .send()
    };
    let (status, user) = read_json(get("/user").await.map_err(unavailable)?)
        .await
        .map_err(unavailable)?;
    if status != 200 {
        return Err(SocialError::Refused(format!("GET /user {status}")));
    }
    let (status, emails) = read_json(get("/user/emails").await.map_err(unavailable)?)
        .await
        .map_err(unavailable)?;
    if status != 200 {
        return Err(SocialError::Refused(format!("GET /user/emails {status}")));
    }
    let email = emails
        .as_array()
        .and_then(|list| {
            list.iter()
                .find(|e| e["primary"] == true && e["verified"] == true)
        })
        .and_then(|e| e["email"].as_str())
        .ok_or(SocialError::Unverified)?;
    let id = user["id"]
        .as_i64()
        .ok_or_else(|| SocialError::Refused("no user id".into()))?;
    Ok(ProviderUser {
        subject: id.to_string(),
        email: normalize_email(email),
        name: user["name"]
            .as_str()
            .or(user["login"].as_str())
            .map(str::to_owned),
    })
}

/// The account of a provider identity: linked before, or matched by verified email, or new.
async fn find_or_create_user(
    auth: &Auth,
    provider: Provider,
    found: &ProviderUser,
) -> Result<user::Model, ApiError> {
    let db = auth.db();
    let now = auth.now();
    if let Some(identity) = social_identity::Entity::find()
        .filter(social_identity::Column::Provider.eq(provider.name()))
        .filter(social_identity::Column::Subject.eq(&found.subject))
        .one(db)
        .await?
        && let Some(user) = user::Entity::find_by_id(identity.user_id).one(db).await?
    {
        return Ok(user);
    }

    let txn = db.begin().await?;
    let existing = user::Entity::find()
        .filter(user::Column::Email.eq(&found.email))
        .one(&txn)
        .await?;
    let user = match existing {
        Some(user) => {
            if user.email_verified_at.is_none() {
                // Whoever set this account's password never proved the mailbox; the provider did.
                credential::Entity::delete_many()
                    .filter(credential::Column::UserId.eq(user.id))
                    .filter(credential::Column::Kind.eq(credential::KIND_PASSWORD))
                    .exec(&txn)
                    .await?;
                crate::routes::account::mark_email_verified(&txn, user.id, now).await?;
            }
            user::Entity::find_by_id(user.id)
                .one(&txn)
                .await?
                .ok_or_else(|| ApiError::internal("user vanished"))?
        }
        None => {
            let user = user::ActiveModel {
                id: Set(Uuid::now_v7()),
                email: Set(found.email.clone()),
                email_verified_at: Set(Some(now)),
                name: Set(found.name.clone().filter(|n| n.chars().count() >= 3)),
                created_at: Set(now),
                updated_at: Set(now),
            }
            .insert(&txn)
            .await?;
            crate::organization::on_user_created(&txn, auth.config(), user.id, now).await?;
            user
        }
    };
    social_identity::ActiveModel {
        id: Set(Uuid::now_v7()),
        user_id: Set(user.id),
        provider: Set(provider.name().to_owned()),
        subject: Set(found.subject.clone()),
        email: Set(Some(found.email.clone())),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;
    txn.commit().await?;
    Ok(user)
}

pub(crate) fn add_routes(router: axum::Router<Auth>) -> axum::Router<Auth> {
    router
        .route("/auth/social/{provider}/start", axum::routing::get(start))
        .route(
            "/auth/social/{provider}/callback",
            axum::routing::get(callback),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_to_must_stay_on_this_site() {
        assert_eq!(
            safe_return_to(Some("/dashboard?tab=1")),
            Some("/dashboard?tab=1".into())
        );
        for bad in [
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "dashboard",
        ] {
            assert_eq!(safe_return_to(Some(bad)), None, "{bad}");
        }
    }

    #[test]
    fn test_base_urls_keep_the_provider_paths() {
        let google = OAuthProvider::google("id", "secret", "https://app/cb")
            .with_base_url("http://127.0.0.1:9/");
        assert_eq!(google.token_url, "http://127.0.0.1:9/token");
        assert_eq!(google.jwks_url, "http://127.0.0.1:9/oauth2/v3/certs");
        let github = OAuthProvider::github("id", "secret", "https://app/cb")
            .with_base_url("http://127.0.0.1:9");
        assert_eq!(
            github.token_url,
            "http://127.0.0.1:9/login/oauth/access_token"
        );
        assert_eq!(github.api_url, "http://127.0.0.1:9");
    }
}
