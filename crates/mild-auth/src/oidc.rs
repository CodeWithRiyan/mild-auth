//! OpenID Connect provider (feature `oidc`): authorization code flow with PKCE (S256 only).
//!
//! - `GET /oauth/authorize`: the signed-in user (session cookie) authorizes a registered client;
//!   the redirect URI must match a registered one exactly.
//! - `POST /oauth/token`: exchanges the code (with the PKCE verifier) for an ID token and an
//!   access token, both RS256 JWTs signed with the keys in `/.well-known/jwks.json`.
//! - `GET /oauth/userinfo`: the user's claims for an access token.
//! - `GET /.well-known/openid-configuration`: discovery.
//!
//! Clients are registered by operators ([`create_client`], or `POST /admin/oauth/clients`).
//! Errors of the `/oauth/*` endpoints use the OAuth format (`{"error", "error_description"}`)
//! that OAuth clients expect.
//!
//! Built on the specifications (OpenID Connect Core 1.0 and Discovery 1.0, RFC 6749, RFC 7636
//! PKCE, RFC 9207 `iss` response parameter) with the crate's own sessions and signing keys.

use std::fmt;

use axum::Router;
use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{Form, OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QueryOrder,
    Set,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::entity::{authorization_code, client, consent, session, user};
use crate::error::{ApiError, ApiJson, ErrorResponse};
use crate::routes::{html_escape, html_page, same_origin, session_token};
use crate::{Auth, jwt, token};

/// Scopes this provider understands: `openid` (required), `profile` (`name`), `email`
/// (`email`, `email_verified`).
pub const SUPPORTED_SCOPES: [&str; 3] = ["openid", "profile", "email"];

// ---------------------------------------------------------------------------------------------
// Clients

#[derive(Debug)]
pub enum ClientError {
    /// Not an absolute `https` URI (or `http` on localhost, or an app's private scheme such as
    /// `com.example.app:/callback`), or it has a fragment.
    InvalidRedirectUri(String),
    /// Not one of [`SUPPORTED_SCOPES`].
    InvalidScope(String),
    /// A client needs at least one redirect URI, the `openid` scope and a name.
    Incomplete(&'static str),
    NotFound,
    Db(DbErr),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRedirectUri(uri) => write!(f, "invalid redirect URI {uri:?}"),
            Self::InvalidScope(scope) => write!(f, "unsupported scope {scope:?}"),
            Self::Incomplete(what) => write!(f, "client needs {what}"),
            Self::NotFound => f.write_str("client not found"),
            Self::Db(err) => write!(f, "database: {err}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<DbErr> for ClientError {
    fn from(err: DbErr) -> Self {
        Self::Db(err)
    }
}

/// What a new client is allowed to do.
#[derive(Debug, Clone)]
pub struct NewClient {
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    /// Where the client may send the browser after `/oauth/logout` (same rules as redirect URIs).
    pub post_logout_redirect_uris: Vec<String>,
    /// A public client (mobile or single-page app) gets no secret and relies on PKCE.
    pub public: bool,
}

/// Whether `uri` may be registered as a redirect URI.
pub fn is_valid_redirect_uri(uri: &str) -> bool {
    let Ok(url) = url::Url::parse(uri) else {
        return false;
    };
    if url.fragment().is_some() || url.cannot_be_a_base() && !url.scheme().contains('.') {
        return false;
    }
    match url.scheme() {
        "https" => url.host().is_some(),
        "http" => matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        // RFC 8252 private-use scheme of a native app: reverse domain name, e.g. com.example.app
        scheme => scheme.contains('.'),
    }
}

/// Registers a client; returns it and, for a confidential client, its secret (shown only here;
/// only its SHA-256 is stored).
pub async fn create_client(
    db: &impl ConnectionTrait,
    new: NewClient,
    now: DateTime<Utc>,
) -> Result<(client::Model, Option<String>), ClientError> {
    let name = new.name.trim().to_owned();
    if name.is_empty() || name.len() > 100 {
        return Err(ClientError::Incomplete("a name of 1 to 100 characters"));
    }
    if new.redirect_uris.is_empty() {
        return Err(ClientError::Incomplete("at least one redirect URI"));
    }
    if let Some(bad) = new
        .redirect_uris
        .iter()
        .chain(&new.post_logout_redirect_uris)
        .find(|uri| !is_valid_redirect_uri(uri))
    {
        return Err(ClientError::InvalidRedirectUri(bad.clone()));
    }
    if let Some(bad) = new
        .allowed_scopes
        .iter()
        .find(|s| !SUPPORTED_SCOPES.contains(&s.as_str()))
    {
        return Err(ClientError::InvalidScope(bad.clone()));
    }
    if !new.allowed_scopes.iter().any(|s| s == "openid") {
        return Err(ClientError::Incomplete("the openid scope"));
    }
    let secret = if new.public {
        None
    } else {
        Some(token::generate().map_err(|e| DbErr::Custom(e.to_string()))?)
    };
    let mut scopes = new.allowed_scopes;
    scopes.sort();
    scopes.dedup();
    let client = client::ActiveModel {
        client_id: Set(Uuid::now_v7().simple().to_string()),
        name: Set(name),
        secret_hash: Set(secret.as_deref().map(token::hash)),
        redirect_uris: Set(json!(new.redirect_uris)),
        allowed_scopes: Set(json!(scopes)),
        post_logout_redirect_uris: Set(json!(new.post_logout_redirect_uris)),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await?;
    Ok((client, secret))
}

/// Every client, oldest first.
pub async fn list_clients(db: &impl ConnectionTrait) -> Result<Vec<client::Model>, DbErr> {
    client::Entity::find()
        .order_by_asc(client::Column::CreatedAt)
        .all(db)
        .await
}

/// Deletes a client (and its pending codes).
pub async fn delete_client(db: &impl ConnectionTrait, client_id: &str) -> Result<bool, DbErr> {
    Ok(client::Entity::delete_by_id(client_id.to_owned())
        .exec(db)
        .await?
        .rows_affected
        == 1)
}

// ---------------------------------------------------------------------------------------------
// Token claims

/// Claims of an ID token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    pub auth_time: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Claims of an access token issued to a client (for `/oauth/userinfo`), RFC 9068 style.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientAccessClaims {
    pub iss: String,
    pub sub: String,
    /// The issuer: these tokens are for this server's userinfo endpoint.
    pub aud: String,
    pub client_id: String,
    /// Granted scopes, space-separated.
    pub scope: String,
    pub jti: Uuid,
    pub iat: i64,
    pub exp: i64,
}

fn issuer(auth: &Auth) -> String {
    auth.config().issuer_url.trim_end_matches('/').to_owned()
}

fn user_claims(
    user: &user::Model,
    scopes: &[&str],
) -> (Option<String>, Option<bool>, Option<String>) {
    let email = scopes.contains(&"email");
    (
        email.then(|| user.email.clone()),
        email.then(|| user.email_verified_at.is_some()),
        if scopes.contains(&"profile") {
            user.name.clone()
        } else {
            None
        },
    )
}

// ---------------------------------------------------------------------------------------------
// Routes

pub(crate) fn add_routes(router: Router<Auth>) -> Router<Auth> {
    router
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/oauth/authorize", get(authorize))
        .route("/oauth/token", axum::routing::post(token_endpoint))
        .route("/oauth/userinfo", get(userinfo).post(userinfo))
        .route("/oauth/authorize/consent", axum::routing::post(consent))
        .route("/oauth/logout", get(logout).post(logout))
}

/// OpenID Connect discovery.
#[utoipa::path(get, path = "/.well-known/openid-configuration", tag = "oidc",
    responses((status = 200, description = "Provider metadata (OpenID Connect Discovery 1.0)", body = Object)))]
pub(crate) async fn discovery(State(auth): State<Auth>) -> Response {
    let issuer = issuer(&auth);
    axum::Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "userinfo_endpoint": format!("{issuer}/oauth/userinfo"),
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "end_session_endpoint": format!("{issuer}/oauth/logout"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": SUPPORTED_SCOPES,
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "email", "email_verified", "name"],
        "authorization_response_iss_parameter_supported": true,
    }))
    .into_response()
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct AuthorizeQuery {
    /// Must be `code`.
    response_type: Option<String>,
    client_id: Option<String>,
    /// Must equal one of the client's redirect URIs exactly.
    redirect_uri: Option<String>,
    /// Space-separated; must contain `openid`.
    scope: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    /// base64url(SHA-256(code_verifier)), 43 characters.
    code_challenge: Option<String>,
    /// Must be `S256`.
    code_challenge_method: Option<String>,
    /// Space-separated. `none`: never show a page (fail with `login_required` or
    /// `consent_required`); `consent`: show the consent screen even if already allowed.
    prompt: Option<String>,
}

/// Redirects back to the client with `params` (and `iss`, RFC 9207).
fn redirect_to_client(
    auth: &Auth,
    redirect_uri: &str,
    params: &[(&str, &str)],
    state: Option<&str>,
) -> Response {
    let Ok(mut url) = url::Url::parse(redirect_uri) else {
        return html_page(
            StatusCode::BAD_REQUEST,
            "Sign-in error",
            "<p>The redirect URI is invalid.</p>",
        );
    };
    {
        let mut query = url.query_pairs_mut();
        for (name, value) in params {
            query.append_pair(name, value);
        }
        if let Some(state) = state {
            query.append_pair("state", state);
        }
        query.append_pair("iss", &issuer(auth));
    }
    (StatusCode::FOUND, [(header::LOCATION, url.to_string())]).into_response()
}

fn authorize_error(
    auth: &Auth,
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
) -> Response {
    redirect_to_client(
        auth,
        redirect_uri,
        &[("error", error), ("error_description", description)],
        state,
    )
}

fn is_pkce_value(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Start of the authorization code flow (browser). Needs the session cookie; without it, the
/// user is sent to `AuthConfig::oidc_login_url` and back here after signing in.
#[utoipa::path(get, path = "/oauth/authorize", tag = "oidc", params(AuthorizeQuery),
    responses(
        (status = 302, description = "Back to the client with `code` (or `error`), `state` and `iss`; or to the login page"),
        (status = 400, description = "Unknown client or redirect URI (HTML page; no redirect)"),
    ))]
pub(crate) async fn authorize(
    State(auth): State<Auth>,
    OriginalUri(original): OriginalUri,
    headers: HeaderMap,
    query: Result<Query<AuthorizeQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let bad_request = |message: &str| {
        Ok(html_page(
            StatusCode::BAD_REQUEST,
            "Sign-in error",
            &format!("<p>{}</p>", html_escape(message)),
        ))
    };
    let Ok(Query(q)) = query else {
        return bad_request("The authorization request is malformed.");
    };
    // Client and redirect URI first: never redirect anywhere that was not registered.
    let Some(client_id) = q.client_id.as_deref() else {
        return bad_request("client_id is missing.");
    };
    let Some(client) = client::Entity::find_by_id(client_id.to_owned())
        .one(auth.db())
        .await?
    else {
        return bad_request("Unknown client.");
    };
    let Some(redirect_uri) = q
        .redirect_uri
        .as_deref()
        .filter(|uri| client.redirect_uris().iter().any(|r| r == uri))
    else {
        return bad_request("The redirect_uri is not registered for this client.");
    };
    let state = q.state.as_deref();
    let fail = |error: &str, description: &str| {
        Ok(authorize_error(
            &auth,
            redirect_uri,
            error,
            description,
            state,
        ))
    };

    if q.response_type.as_deref() != Some("code") {
        return fail(
            "unsupported_response_type",
            "Only response_type=code is supported.",
        );
    }
    let scopes: Vec<&str> = q
        .scope
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    if !scopes.contains(&"openid") {
        return fail("invalid_scope", "The openid scope is required.");
    }
    let allowed = client.allowed_scopes();
    if let Some(bad) = scopes.iter().find(|s| !allowed.iter().any(|a| a == *s)) {
        return fail(
            "invalid_scope",
            &format!("The scope {bad} is not allowed for this client."),
        );
    }
    if q.code_challenge_method.as_deref() != Some("S256") {
        return fail(
            "invalid_request",
            "PKCE is required with code_challenge_method=S256.",
        );
    }
    let Some(code_challenge) = q.code_challenge.as_deref().filter(|c| is_pkce_value(c)) else {
        return fail("invalid_request", "code_challenge is missing or malformed.");
    };
    if q.nonce.as_deref().is_some_and(|n| n.len() > 500) {
        return fail("invalid_request", "nonce is too long.");
    }

    // Who is signed in?
    let Some(session) = current_session(&auth, &headers).await? else {
        if q.prompt.as_deref() == Some("none") {
            return fail("login_required", "The user is not signed in.");
        }
        return Ok(match &auth.config().oidc_login_url {
            Some(login) => {
                let mut url = url::Url::parse(login).map_err(ApiError::internal)?;
                url.query_pairs_mut()
                    .append_pair("return_to", &original.to_string());
                Redirect::to(url.as_str()).into_response()
            }
            None => authorize_error(
                &auth,
                redirect_uri,
                "login_required",
                "The user is not signed in.",
                state,
            ),
        });
    };

    let request = PendingAuthorization {
        client_id: client.client_id.clone(),
        redirect_uri: redirect_uri.to_owned(),
        scope: scopes.join(" "),
        state: q.state.clone(),
        nonce: q.nonce.clone(),
        code_challenge: code_challenge.to_owned(),
    };
    let prompts: Vec<&str> = q
        .prompt
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    let allowed_before = consented_scopes(&auth, session.user_id, &client.client_id).await?;
    let needs_consent = prompts.contains(&"consent")
        || scopes
            .iter()
            .any(|s| !allowed_before.iter().any(|a| a == s));
    if !needs_consent {
        return issue_code(&auth, &request, &session).await;
    }
    if prompts.contains(&"none") {
        return fail(
            "consent_required",
            "The user has not allowed this client yet.",
        );
    }
    let data = serde_json::to_string(&request).map_err(ApiError::internal)?;
    let handle = crate::flow::create(
        auth.db(),
        CONSENT_FLOW,
        Some(session.user_id),
        data,
        CONSENT_TTL,
        auth.now(),
    )
    .await?;
    Ok(consent_page(&client, &scopes, &handle))
}

const CONSENT_FLOW: &str = "oidc_consent";
const CONSENT_TTL: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// An authorization request waiting for the user's consent.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingAuthorization {
    client_id: String,
    redirect_uri: String,
    scope: String,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: String,
}

/// The signed-in browser session, if any.
async fn current_session(
    auth: &Auth,
    headers: &HeaderMap,
) -> Result<Option<session::Model>, DbErr> {
    let Some(token_value) = session_token(headers, &auth.config().session_cookie_name) else {
        return Ok(None);
    };
    Ok(session::Entity::find()
        .filter(session::Column::TokenHash.eq(token::hash(&token_value)))
        .one(auth.db())
        .await?
        .filter(|s| s.expires_at > auth.now()))
}

async fn consented_scopes(
    auth: &Auth,
    user_id: Uuid,
    client_id: &str,
) -> Result<Vec<String>, DbErr> {
    Ok(consent::Entity::find()
        .filter(consent::Column::UserId.eq(user_id))
        .filter(consent::Column::ClientId.eq(client_id))
        .one(auth.db())
        .await?
        .map(|c| c.scope.split(' ').map(str::to_owned).collect())
        .unwrap_or_default())
}

/// Remembers that the user allowed `scope` for the client (added to what was allowed before).
async fn remember_consent(
    auth: &Auth,
    user_id: Uuid,
    client_id: &str,
    scope: &str,
) -> Result<(), DbErr> {
    let now = auth.now();
    let existing = consent::Entity::find()
        .filter(consent::Column::UserId.eq(user_id))
        .filter(consent::Column::ClientId.eq(client_id))
        .one(auth.db())
        .await?;
    let mut scopes: Vec<String> = existing
        .as_ref()
        .map(|c| c.scope.split(' ').map(str::to_owned).collect())
        .unwrap_or_default();
    scopes.extend(scope.split(' ').map(str::to_owned));
    scopes.sort();
    scopes.dedup();
    match existing {
        Some(row) => {
            let mut row: consent::ActiveModel = row.into();
            row.scope = Set(scopes.join(" "));
            row.updated_at = Set(now);
            row.update(auth.db()).await?;
        }
        None => {
            consent::ActiveModel {
                id: Set(Uuid::now_v7()),
                user_id: Set(user_id),
                client_id: Set(client_id.to_owned()),
                scope: Set(scopes.join(" ")),
                created_at: Set(now),
                updated_at: Set(now),
            }
            .insert(auth.db())
            .await?;
        }
    }
    Ok(())
}

fn scope_description(scope: &str) -> &'static str {
    match scope {
        "openid" => "Sign you in with your account",
        "email" => "See your email address",
        "profile" => "See your name",
        _ => "Other access",
    }
}

fn consent_page(client: &client::Model, scopes: &[&str], handle: &str) -> Response {
    let items: String = scopes
        .iter()
        .map(|s| format!("<li>{}</li>", html_escape(scope_description(s))))
        .collect();
    let body = format!(
        "<p><b>{name}</b> wants to:</p><ul>{items}</ul>\
         <form method=\"post\" action=\"/oauth/authorize/consent\">\
         <input type=\"hidden\" name=\"consent\" value=\"{handle}\">\
         <button type=\"submit\" name=\"decision\" value=\"allow\">Allow</button> \
         <button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button></form>",
        name = html_escape(&client.name),
        handle = html_escape(handle),
    );
    html_page(StatusCode::OK, "Allow access?", &body)
}

/// Stores an authorization code for `request` and sends the browser back to the client.
async fn issue_code(
    auth: &Auth,
    request: &PendingAuthorization,
    session: &session::Model,
) -> Result<Response, ApiError> {
    let now = auth.now();
    let code = token::generate().map_err(ApiError::internal)?;
    let ttl = chrono::Duration::from_std(auth.config().authorization_code_ttl)
        .map_err(ApiError::internal)?;
    authorization_code::ActiveModel {
        id: Set(Uuid::now_v7()),
        code_hash: Set(token::hash(&code)),
        client_id: Set(request.client_id.clone()),
        user_id: Set(session.user_id),
        redirect_uri: Set(request.redirect_uri.clone()),
        scope: Set(request.scope.clone()),
        nonce: Set(request.nonce.clone()),
        code_challenge: Set(request.code_challenge.clone()),
        auth_time: Set(session.created_at),
        expires_at: Set(now + ttl),
        used_at: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(auth.db())
    .await?;
    Ok(redirect_to_client(
        auth,
        &request.redirect_uri,
        &[("code", &code)],
        request.state.as_deref(),
    ))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct ConsentForm {
    /// The handle from the consent page.
    consent: String,
    /// `allow` or `deny`.
    decision: String,
}

/// The consent page's form. Allow: remembers the scopes and continues to the client with a
/// code; deny: the client gets `access_denied`.
#[utoipa::path(post, path = "/oauth/authorize/consent", tag = "oidc",
    request_body(content = ConsentForm, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 302, description = "Back to the client with `code`, or `error=access_denied`"),
        (status = 400, description = "Expired or unknown consent request (HTML page)"),
        (status = 403, description = "Not sent from this site, or by another user (HTML page)"),
    ))]
pub(crate) async fn consent(
    State(auth): State<Auth>,
    headers: HeaderMap,
    form: Result<Form<ConsentForm>, FormRejection>,
) -> Result<Response, ApiError> {
    let page = |status: StatusCode, message: &str| {
        Ok(html_page(
            status,
            "Allow access?",
            &format!("<p>{message}</p>"),
        ))
    };
    if !same_origin(&headers) {
        return page(
            StatusCode::FORBIDDEN,
            "This form must be sent from this site.",
        );
    }
    let Ok(Form(form)) = form else {
        return page(StatusCode::BAD_REQUEST, "The consent request is malformed.");
    };
    let Some(session) = current_session(&auth, &headers).await? else {
        return page(StatusCode::FORBIDDEN, "Sign in first.");
    };
    // Only the user it was made for can use (or use up) a consent request.
    let Some(row) = crate::flow::take_for_user(
        auth.db(),
        CONSENT_FLOW,
        &form.consent,
        session.user_id,
        auth.now(),
    )
    .await?
    else {
        return page(
            StatusCode::BAD_REQUEST,
            "This consent request is unknown or has expired. Start again from the app.",
        );
    };
    let request: PendingAuthorization =
        serde_json::from_str(&row.data).map_err(ApiError::internal)?;
    if form.decision != "allow" {
        return Ok(authorize_error(
            &auth,
            &request.redirect_uri,
            "access_denied",
            "The user denied access.",
            request.state.as_deref(),
        ));
    }
    remember_consent(&auth, session.user_id, &request.client_id, &request.scope).await?;
    issue_code(&auth, &request, &session).await
}

#[derive(Deserialize, IntoParams, ToSchema)]
#[into_params(parameter_in = Query)]
pub(crate) struct LogoutParams {
    /// An ID token this server issued to the client (may be expired).
    id_token_hint: Option<String>,
    /// Must be one of the client's registered post-logout redirect URIs.
    post_logout_redirect_uri: Option<String>,
    /// Returned to the post-logout redirect URI.
    state: Option<String>,
    client_id: Option<String>,
    /// Set by the confirmation form.
    confirm: Option<String>,
}

/// Sign-out started by a client app (OpenID Connect RP-Initiated Logout 1.0).
///
/// With a valid `id_token_hint` for the signed-in user the session ends at once; otherwise the
/// user confirms on a page first (so other sites cannot sign users out). Ends the browser
/// session and its token families, then goes to the registered `post_logout_redirect_uri`.
#[utoipa::path(get, path = "/oauth/logout", tag = "oidc", params(LogoutParams),
    responses(
        (status = 302, description = "Signed out; back to the client's post_logout_redirect_uri (with `state`)"),
        (status = 200, description = "Confirmation page, or 'signed out' page when no redirect URI was given"),
        (status = 400, description = "Invalid id_token_hint, client or redirect URI (HTML page)"),
    ))]
pub(crate) async fn logout(
    State(auth): State<Auth>,
    headers: HeaderMap,
    request: axum::extract::Request,
) -> Result<Response, ApiError> {
    use axum::extract::FromRequest;
    let page = |status: StatusCode, message: &str| {
        Ok(html_page(status, "Sign out", &format!("<p>{message}</p>")))
    };
    let is_post = request.method() == axum::http::Method::POST;
    let params: LogoutParams = if is_post {
        match Form::<LogoutParams>::from_request(request, &()).await {
            Ok(Form(params)) => params,
            Err(_) => {
                return page(
                    StatusCode::BAD_REQUEST,
                    "The sign-out request is malformed.",
                );
            }
        }
    } else {
        match Query::<LogoutParams>::try_from_uri(request.uri()) {
            Ok(Query(params)) => params,
            Err(_) => {
                return page(
                    StatusCode::BAD_REQUEST,
                    "The sign-out request is malformed.",
                );
            }
        }
    };
    let issuer = issuer(&auth);
    // Which client is asking: from the ID token hint and/or client_id, which must agree.
    let hint = match &params.id_token_hint {
        Some(hint) => {
            match jwt::verify_signed::<IdTokenClaims>(&auth, hint, &issuer, None, true).await {
                Ok(claims) => Some(claims),
                Err(jwt::JwtError::Db(err)) => return Err(err.into()),
                Err(_) => return page(StatusCode::BAD_REQUEST, "The id_token_hint is not valid."),
            }
        }
        None => None,
    };
    let client_id = match (
        hint.as_ref().map(|h| h.aud.clone()),
        params.client_id.clone(),
    ) {
        (Some(a), Some(b)) if a != b => {
            return page(
                StatusCode::BAD_REQUEST,
                "client_id does not match the id_token_hint.",
            );
        }
        (a, b) => a.or(b),
    };
    let client = match &client_id {
        Some(id) => {
            client::Entity::find_by_id(id.clone())
                .one(auth.db())
                .await?
        }
        None => None,
    };
    let redirect = match &params.post_logout_redirect_uri {
        Some(uri) => match &client {
            Some(client) if client.post_logout_redirect_uris().iter().any(|r| r == uri) => {
                Some(uri.clone())
            }
            _ => {
                return page(
                    StatusCode::BAD_REQUEST,
                    "The post_logout_redirect_uri is not registered for this client.",
                );
            }
        },
        None => None,
    };

    let session = current_session(&auth, &headers).await?;
    let confirmed_here =
        is_post && params.confirm.as_deref() == Some("yes") && same_origin(&headers);
    let hint_matches = match (&hint, &session) {
        (Some(hint), Some(session)) => hint.sub == session.user_id.to_string(),
        _ => false,
    };
    if let Some(session) = &session {
        if !(hint_matches || confirmed_here) {
            return Ok(logout_confirmation(&params));
        }
        crate::routes::end_sessions(auth.db(), vec![session.id], auth.now()).await?;
    }
    let mut response = match redirect {
        Some(uri) => {
            let mut url = url::Url::parse(&uri).map_err(ApiError::internal)?;
            if let Some(state) = &params.state {
                url.query_pairs_mut().append_pair("state", state);
            }
            (StatusCode::FOUND, [(header::LOCATION, url.to_string())]).into_response()
        }
        None => html_page(StatusCode::OK, "Sign out", "<p>You are signed out.</p>"),
    };
    response.headers_mut().insert(
        header::SET_COOKIE,
        crate::routes::expired_session_cookie(&auth)?,
    );
    Ok(response)
}

fn logout_confirmation(params: &LogoutParams) -> Response {
    let hidden = |name: &str, value: &Option<String>| {
        value
            .as_ref()
            .map(|v| {
                format!(
                    "<input type=\"hidden\" name=\"{name}\" value=\"{}\">",
                    html_escape(v)
                )
            })
            .unwrap_or_default()
    };
    let body = format!(
        "<p>Do you want to sign out?</p><form method=\"post\" action=\"/oauth/logout\">{}{}{}{}\
         <input type=\"hidden\" name=\"confirm\" value=\"yes\">\
         <button type=\"submit\">Sign out</button></form>",
        hidden("id_token_hint", &params.id_token_hint),
        hidden("post_logout_redirect_uri", &params.post_logout_redirect_uri),
        hidden("state", &params.state),
        hidden("client_id", &params.client_id),
    );
    html_page(StatusCode::OK, "Sign out", &body)
}

/// An OAuth error response (RFC 6749 section 5.2).
fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut response = (
        status,
        axum::Json(json!({ "error": error, "error_description": description })),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

fn invalid_grant(description: &str) -> Response {
    oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", description)
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct TokenForm {
    /// `authorization_code`.
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    /// The PKCE code verifier.
    code_verifier: Option<String>,
    /// For `client_secret_post` and public clients.
    client_id: Option<String>,
    /// For `client_secret_post`.
    client_secret: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct OidcTokenResponse {
    access_token: String,
    #[schema(example = "Bearer")]
    token_type: &'static str,
    #[schema(example = 900)]
    expires_in: u64,
    id_token: String,
    #[schema(example = "openid email profile")]
    scope: String,
}

/// `(client_id, client_secret)` from HTTP Basic (each part form-urlencoded, RFC 6749 2.3.1).
fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    let decode = |part: &str| {
        url::form_urlencoded::parse(format!("x={part}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
    };
    Some((decode(id)?, decode(secret)?))
}

/// Token endpoint: exchanges an authorization code (with its PKCE verifier) for tokens.
/// Client authentication: `client_secret_basic`, `client_secret_post`, or none for public clients.
#[utoipa::path(post, path = "/oauth/token", tag = "oidc",
    request_body(content = TokenForm, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, body = OidcTokenResponse),
        (status = 400, description = "`invalid_request`, `invalid_grant`, `unsupported_grant_type` (OAuth error format)"),
        (status = 401, description = "`invalid_client` (OAuth error format)"),
    ))]
pub(crate) async fn token_endpoint(
    State(auth): State<Auth>,
    headers: HeaderMap,
    form: Result<Form<TokenForm>, FormRejection>,
) -> Result<Response, ApiError> {
    let Ok(Form(form)) = form else {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Send the request as application/x-www-form-urlencoded.",
        ));
    };
    // Client authentication.
    let basic = basic_credentials(&headers);
    let (client_id, secret) = match (&basic, &form.client_id, &form.client_secret) {
        (Some(_), _, Some(_)) => {
            return Ok(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Use one client authentication method.",
            ));
        }
        (Some((id, secret)), _, None) => (id.clone(), Some(secret.clone())),
        (None, Some(id), secret) => (id.clone(), secret.clone()),
        (None, None, _) => {
            return Ok(oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "Client authentication is missing.",
            ));
        }
    };
    let invalid_client = || {
        let mut response = oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Client authentication failed.",
        );
        if basic.is_some() {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"mild-auth\""),
            );
        }
        response
    };
    let Some(client) = client::Entity::find_by_id(client_id.clone())
        .one(auth.db())
        .await?
    else {
        return Ok(invalid_client());
    };
    let authenticated = match (&client.secret_hash, &secret) {
        (Some(hash), Some(secret)) => token::hash(secret) == *hash,
        (None, None) => true, // public client: PKCE proves possession
        _ => false,
    };
    if !authenticated {
        return Ok(invalid_client());
    }
    if form.grant_type.as_deref() != Some("authorization_code") {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Only authorization_code is supported.",
        ));
    }

    // The code: this client's, unused, unexpired, same redirect URI, matching PKCE verifier.
    let now = auth.now();
    let Some(code) = form.code.as_deref() else {
        return Ok(invalid_grant("code is missing."));
    };
    let Some(row) = authorization_code::Entity::find()
        .filter(authorization_code::Column::CodeHash.eq(token::hash(code)))
        .one(auth.db())
        .await?
        .filter(|row| row.client_id == client.client_id)
    else {
        return Ok(invalid_grant("The code is invalid."));
    };
    // Use it up first: a second presentation always fails.
    let used = authorization_code::Entity::update_many()
        .col_expr(authorization_code::Column::UsedAt, Expr::value(now))
        .col_expr(authorization_code::Column::UpdatedAt, Expr::value(now))
        .filter(authorization_code::Column::Id.eq(row.id))
        .filter(authorization_code::Column::UsedAt.is_null())
        .exec(auth.db())
        .await?;
    if used.rows_affected != 1 {
        tracing::warn!(client_id = %client.client_id, "authorization code presented twice");
        return Ok(invalid_grant("The code was already used."));
    }
    if row.expires_at <= now {
        return Ok(invalid_grant("The code has expired."));
    }
    if form.redirect_uri.as_deref() != Some(row.redirect_uri.as_str()) {
        return Ok(invalid_grant(
            "redirect_uri does not match the authorization request.",
        ));
    }
    let Some(verifier) = form.code_verifier.as_deref().filter(|v| is_pkce_value(v)) else {
        return Ok(invalid_grant("code_verifier is missing or malformed."));
    };
    if URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) != row.code_challenge {
        return Ok(invalid_grant(
            "code_verifier does not match the code_challenge.",
        ));
    }
    let Some(user) = user::Entity::find_by_id(row.user_id).one(auth.db()).await? else {
        return Ok(invalid_grant("The user no longer exists."));
    };

    let issuer = issuer(&auth);
    let ttl = auth.config().access_token_ttl;
    let exp = (now + chrono::Duration::from_std(ttl).map_err(ApiError::internal)?).timestamp();
    let scopes: Vec<&str> = row.scope.split(' ').collect();
    let (email, email_verified, name) = user_claims(&user, &scopes);
    let id_token = IdTokenClaims {
        iss: issuer.clone(),
        sub: user.id.to_string(),
        aud: client.client_id.clone(),
        exp,
        iat: now.timestamp(),
        auth_time: row.auth_time.timestamp(),
        nonce: row.nonce.clone(),
        email,
        email_verified,
        name,
    };
    let access = ClientAccessClaims {
        iss: issuer.clone(),
        sub: user.id.to_string(),
        aud: issuer,
        client_id: client.client_id.clone(),
        scope: row.scope.clone(),
        jti: Uuid::now_v7(),
        iat: now.timestamp(),
        exp,
    };
    let body = OidcTokenResponse {
        access_token: jwt::sign(&auth, &access, "at+jwt").await?,
        token_type: "Bearer",
        expires_in: ttl.as_secs(),
        id_token: jwt::sign(&auth, &id_token, "JWT").await?,
        scope: row.scope,
    };
    let mut response = axum::Json(body).into_response();
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}

/// The claims of the user of an access token from `/oauth/token`.
#[utoipa::path(get, path = "/oauth/userinfo", tag = "oidc", security(("client_access_token" = [])),
    responses(
        (status = 200, description = "`sub`, and `email`/`email_verified`/`name` per scope", body = Object),
        (status = 401, description = "`invalid_token`, with a `WWW-Authenticate` header"),
    ))]
pub(crate) async fn userinfo(
    State(auth): State<Auth>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let invalid_token = || {
        let mut response = oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "The access token is invalid or expired.",
        );
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer error=\"invalid_token\""),
        );
        response
    };
    let Some(bearer) = crate::principal::bearer_token(&headers) else {
        return Ok(invalid_token());
    };
    let issuer = issuer(&auth);
    let claims = match jwt::verify_signed::<ClientAccessClaims>(
        &auth,
        &bearer,
        &issuer,
        Some(&issuer),
        false,
    )
    .await
    {
        Ok(claims) => claims,
        Err(jwt::JwtError::Db(err)) => return Err(err.into()),
        Err(_) => return Ok(invalid_token()),
    };
    let scopes: Vec<&str> = claims.scope.split(' ').collect();
    if !scopes.contains(&"openid") {
        return Ok(invalid_token());
    }
    let Some(user) = Uuid::parse_str(&claims.sub)
        .ok()
        .map(user::Entity::find_by_id)
    else {
        return Ok(invalid_token());
    };
    let Some(user) = user.one(auth.db()).await? else {
        return Ok(invalid_token());
    };
    let (email, email_verified, name) = user_claims(&user, &scopes);
    let mut body = json!({ "sub": user.id.to_string() });
    if let Some(email) = email {
        body["email"] = Value::from(email);
        body["email_verified"] = Value::from(email_verified.unwrap_or(false));
    }
    if let Some(name) = name {
        body["name"] = Value::from(name);
    }
    Ok(axum::Json(body).into_response())
}

// ---------------------------------------------------------------------------------------------
// Operator routes for clients (part of `admin_router` with the `oidc` feature)

#[derive(Deserialize, ToSchema)]
#[schema(example = json!({"name": "Partner Portal", "redirect_uris": ["https://portal.example.com/callback"], "allowed_scopes": ["openid", "email", "profile"], "public": false}))]
pub(crate) struct CreateClientRequest {
    name: String,
    /// Exact redirect URIs: `https`, `http` on localhost, or an app's private scheme.
    redirect_uris: Vec<String>,
    /// Subset of `openid`, `profile`, `email`; must contain `openid`.
    allowed_scopes: Vec<String>,
    /// Where the client may send the browser after `/oauth/logout`.
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    /// `true` for apps that cannot keep a secret (they get no secret and use PKCE only).
    #[serde(default)]
    public: bool,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ClientResponse {
    client_id: String,
    name: String,
    public: bool,
    redirect_uris: Vec<String>,
    allowed_scopes: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    created_at: DateTime<Utc>,
    /// Only in the response that creates the client; store it now, it cannot be shown again.
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
}

impl ClientResponse {
    fn new(client: client::Model, secret: Option<String>) -> Self {
        Self {
            public: client.is_public(),
            redirect_uris: client.redirect_uris(),
            allowed_scopes: client.allowed_scopes(),
            post_logout_redirect_uris: client.post_logout_redirect_uris(),
            client_id: client.client_id,
            name: client.name,
            created_at: client.created_at,
            client_secret: secret,
        }
    }
}

pub(crate) fn add_admin_routes(router: Router<Auth>) -> Router<Auth> {
    router
        .route(
            "/admin/oauth/clients",
            get(admin_list_clients).post(admin_create_client),
        )
        .route(
            "/admin/oauth/clients/{client_id}",
            axum::routing::delete(admin_delete_client),
        )
}

/// Every OIDC client (no secrets).
#[utoipa::path(get, path = "/admin/oauth/clients", tag = "admin", security(("admin_token" = [])),
    responses((status = 200, body = Vec<ClientResponse>), (status = 401, description = "`invalid_admin_token`", body = ErrorResponse)))]
pub(crate) async fn admin_list_clients(State(auth): State<Auth>) -> Result<Response, ApiError> {
    let clients: Vec<ClientResponse> = list_clients(auth.db())
        .await?
        .into_iter()
        .map(|c| ClientResponse::new(c, None))
        .collect();
    Ok(axum::Json(clients).into_response())
}

/// Register an OIDC client. The response contains the client secret once.
#[utoipa::path(post, path = "/admin/oauth/clients", tag = "admin", security(("admin_token" = [])),
    request_body = CreateClientRequest,
    responses((status = 201, body = ClientResponse), (status = 401, description = "`invalid_admin_token`", body = ErrorResponse),
        (status = 422, description = "`validation_failed`", body = ErrorResponse)))]
pub(crate) async fn admin_create_client(
    State(auth): State<Auth>,
    ApiJson(request): ApiJson<CreateClientRequest>,
) -> Result<Response, ApiError> {
    let new = NewClient {
        name: request.name,
        redirect_uris: request.redirect_uris,
        allowed_scopes: request.allowed_scopes,
        post_logout_redirect_uris: request.post_logout_redirect_uris,
        public: request.public,
    };
    match create_client(auth.db(), new, auth.now()).await {
        Ok((client, secret)) => Ok((
            StatusCode::CREATED,
            axum::Json(ClientResponse::new(client, secret)),
        )
            .into_response()),
        Err(ClientError::Db(err)) => Err(err.into()),
        Err(err) => {
            let field = match err {
                ClientError::InvalidRedirectUri(_) => "redirect_uris",
                ClientError::InvalidScope(_) => "allowed_scopes",
                _ => "client",
            };
            Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_failed",
                "Some fields are invalid.",
            )
            .with_details(
                json!({ "fields": { field: [{ "code": "invalid", "message": err.to_string() }] } }),
            ))
        }
    }
}

/// Delete an OIDC client.
#[utoipa::path(delete, path = "/admin/oauth/clients/{client_id}", tag = "admin", security(("admin_token" = [])),
    params(("client_id" = String, Path)),
    responses((status = 200, description = "`deleted`: whether it existed", body = Object, example = json!({"deleted": true}))))]
pub(crate) async fn admin_delete_client(
    State(auth): State<Auth>,
    Path(client_id): Path<String>,
) -> Result<Response, ApiError> {
    Ok(
        axum::Json(json!({ "deleted": delete_client(auth.db(), &client_id).await? }))
            .into_response(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uris() {
        for ok in [
            "https://app.example.com/callback",
            "https://app.example.com/cb?x=1",
            "http://localhost:8080/callback",
            "http://127.0.0.1/cb",
            "com.example.app:/oauth2redirect",
        ] {
            assert!(is_valid_redirect_uri(ok), "{ok}");
        }
        for bad in [
            "http://app.example.com/callback",
            "https://app.example.com/cb#fragment",
            "/callback",
            "javascript:alert(1)",
            "not a url",
            "ftp://example.com/x",
        ] {
            assert!(!is_valid_redirect_uri(bad), "{bad}");
        }
    }

    #[test]
    fn basic_credentials_are_form_decoded() {
        let mut headers = HeaderMap::new();
        let encoded = STANDARD.encode("my%20client:s%3Acret");
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {encoded}")).unwrap(),
        );
        assert_eq!(
            basic_credentials(&headers),
            Some(("my client".into(), "s:cret".into()))
        );
    }
}
