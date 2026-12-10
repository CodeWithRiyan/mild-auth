//! The JSON routes under `/auth`, and what they share: sessions, cookies, rate limits.

use std::net::{IpAddr, SocketAddr};

use axum::Extension;
use axum::Router;
use axum::extract::connect_info::ConnectInfo;
use axum::extract::{DefaultBodyLimit, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, Set,
};
use serde::Serialize;
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::entity::{session, user};
use crate::error::{ApiError, request_context};
use crate::rate_limit::{self, Decision, RateLimits};
use crate::security::{self, Details, Event};
use crate::{Auth, token};

pub(crate) mod account;
pub(crate) mod codes;
pub(crate) mod orgs;
pub(crate) mod tokens;

/// Largest accepted request body; the auth requests are tiny.
const BODY_LIMIT: usize = 16 * 1024;
/// Longest User-Agent stored with a session.
const USER_AGENT_MAX_CHARS: usize = 512;
const X_FORWARDED_FOR: &str = "x-forwarded-for";

pub(crate) fn router<S>(auth: Auth) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let router = Router::new()
        .route("/auth/sign-up", post(account::sign_up))
        .route("/auth/verify-email", post(account::verify_email))
        .route("/auth/sign-in", post(account::sign_in))
        .route("/auth/sign-out", post(account::sign_out))
        .route("/auth/otp/request", post(codes::otp_request))
        .route("/auth/otp/verify", post(codes::otp_verify))
        .route("/auth/magic-link/request", post(codes::magic_link_request))
        .route(
            "/auth/magic-link/verify",
            get(codes::magic_link_page).post(codes::magic_link_verify),
        )
        .route("/auth/reset/request", post(codes::reset_request))
        .route("/auth/reset/confirm", post(codes::reset_confirm))
        .route("/auth/token", post(tokens::token))
        .route("/.well-known/jwks.json", get(tokens::jwks))
        .route("/auth/organizations", get(orgs::list).post(orgs::create))
        .route("/auth/organizations/current", get(orgs::current))
        .route(
            "/auth/organizations/{organization_id}/units",
            get(orgs::list_units).post(orgs::create_unit),
        )
        .route(
            "/auth/organizations/{organization_id}/roles",
            get(orgs::list_roles).post(orgs::create_role),
        )
        .route(
            "/auth/organizations/{organization_id}/roles/{role_id}",
            axum::routing::put(orgs::update_role),
        )
        .route(
            "/auth/organizations/{organization_id}/members",
            get(orgs::list_members).post(orgs::add_member),
        )
        .route(
            "/auth/organizations/{organization_id}/members/{user_id}",
            axum::routing::put(orgs::update_member).delete(orgs::remove_member),
        )
        .route(
            "/auth/organizations/{organization_id}/entitlements",
            get(orgs::list_entitlements),
        );
    let router = crate::api_keys::add_routes(router);
    #[cfg(feature = "oidc")]
    let router = crate::oidc::add_routes(router);
    #[cfg(feature = "totp")]
    let router = crate::totp::add_routes(router);
    #[cfg(feature = "passkey")]
    let router = crate::passkey::add_routes(router);
    #[cfg(feature = "social")]
    let router = crate::social::add_routes(router);
    router
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(Extension(auth.clone()))
        .layer(axum::middleware::from_fn(request_context))
        .with_state(auth)
}

// ---------------------------------------------------------------------------------------------
// Response bodies shared by several routes

/// Answer to every request that sends an email. It is the same whether or not the address has
/// an account, so responses do not reveal which addresses are registered.
#[derive(Serialize, ToSchema)]
#[schema(example = json!({"status": "check_email", "message": "Check your inbox to continue."}))]
pub(crate) struct CheckEmailResponse {
    status: &'static str,
    message: &'static str,
}

pub(crate) fn check_email() -> Response {
    (
        StatusCode::ACCEPTED,
        axum::Json(CheckEmailResponse {
            status: "check_email",
            message: "Check your inbox to continue.",
        }),
    )
        .into_response()
}

/// A plain status, e.g. `{"status": "signed_out"}`.
#[derive(Serialize, ToSchema)]
pub(crate) struct StatusResponse {
    #[schema(example = "signed_out")]
    status: &'static str,
}

pub(crate) fn status(status: &'static str) -> Response {
    axum::Json(StatusResponse { status }).into_response()
}

#[derive(Serialize, ToSchema)]
pub(crate) struct UserResponse {
    id: Uuid,
    #[schema(example = "alice@example.com")]
    email: String,
    #[schema(example = "Alice")]
    name: Option<String>,
    email_verified_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<user::Model> for UserResponse {
    fn from(user: user::Model) -> Self {
        Self {
            id: user.id,
            email: user.email,
            name: user.name,
            email_verified_at: user.email_verified_at,
            created_at: user.created_at,
        }
    }
}

/// Answer to a successful sign-in; the session token is only in the `Set-Cookie` header.
#[derive(Serialize, ToSchema)]
pub(crate) struct SignedInResponse {
    user: UserResponse,
}

/// `200 {"user": ...}` with the session cookie.
pub(crate) fn signed_in(user: user::Model, cookie: HeaderValue) -> Response {
    let mut response = axum::Json(SignedInResponse { user: user.into() }).into_response();
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    response
}

// ---------------------------------------------------------------------------------------------
// Helpers

/// Emails are compared and stored trimmed and lowercase.
pub(crate) fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

pub(crate) fn new_token() -> Result<String, ApiError> {
    token::generate().map_err(ApiError::internal)
}

/// `now + ttl`, as an error if the configured lifetime is absurd.
pub(crate) fn expires_at(
    now: DateTime<Utc>,
    ttl: std::time::Duration,
) -> Result<DateTime<Utc>, ApiError> {
    chrono::Duration::from_std(ttl)
        .ok()
        .and_then(|ttl| now.checked_add_signed(ttl))
        .ok_or_else(|| ApiError::internal("configured lifetime is out of range"))
}

pub(crate) async fn find_user_by_email(
    auth: &Auth,
    email: &str,
) -> Result<Option<user::Model>, DbErr> {
    user::Entity::find()
        .filter(user::Column::Email.eq(email))
        .one(auth.db())
        .await
}

/// Client address and User-Agent, stored with a session, used for rate limits and logged with
/// security events.
#[derive(Debug, Clone, Default)]
pub(crate) struct ClientInfo {
    pub(crate) ip: Option<String>,
    pub(crate) user_agent: Option<String>,
}

impl<S: Send + Sync> FromRequestParts<S> for ClientInfo {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let parts: &Parts = parts;
        let trusted_proxies = parts
            .extensions
            .get::<Auth>()
            .map(|auth| auth.config().trusted_proxies.as_slice())
            .unwrap_or_default();
        Ok(Self::from_parts(parts, trusted_proxies))
    }
}

impl ClientInfo {
    pub(crate) fn from_parts(parts: &Parts, trusted_proxies: &[IpNet]) -> Self {
        // The peer address, when the app is served with `into_make_service_with_connect_info`;
        // X-Forwarded-For only counts when that peer is a trusted proxy.
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| client_ip(addr.ip(), &parts.headers, trusted_proxies))
            .map(|ip| ip.to_string());
        let user_agent = parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|ua| ua.chars().take(USER_AGENT_MAX_CHARS).collect());
        Self { ip, user_agent }
    }
}

/// The client's address. A connection from a trusted proxy is followed back through
/// `X-Forwarded-For` from the right, skipping trusted proxies, to the first address that is not
/// one: entries further left come from the client itself and are never believed. A malformed
/// entry stops the walk at the last trusted hop.
fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted_proxies: &[IpNet]) -> IpAddr {
    let is_trusted = |ip: &IpAddr| trusted_proxies.iter().any(|net| net.contains(ip));
    let mut client = peer.to_canonical();
    if !is_trusted(&client) {
        return client;
    }
    // Several headers count as one list, in order.
    for value in headers.get_all(X_FORWARDED_FOR).iter().rev() {
        let Ok(list) = value.to_str() else {
            return client;
        };
        for entry in list.rsplit(',') {
            let Ok(hop) = entry.trim().parse::<IpAddr>() else {
                return client;
            };
            client = hop.to_canonical();
            if !is_trusted(&client) {
                return client;
            }
        }
    }
    client
}

// ---------------------------------------------------------------------------------------------
// Rate limits

fn rate_limited(retry_after: std::time::Duration) -> ApiError {
    let seconds = retry_after.as_secs().max(1);
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "Too many requests. Please try again later.",
    )
    .with_details(json!({ "retry_after_seconds": seconds }))
    .with_header(header::RETRY_AFTER, HeaderValue::from(seconds))
}

/// Counts a `scope` request (`code`, `sign_in`, `sign_up`, `totp`) against the client's IP
/// (when known) and the email address (or user id); each scope has its own counters. The first
/// refused request of a window is logged as a `lockout`.
pub(crate) async fn enforce_rate_limits(
    auth: &Auth,
    scope: &'static str,
    limits: RateLimits,
    client: &ClientInfo,
    email: &str,
) -> Result<(), ApiError> {
    let now = auth.now();
    let mut buckets = Vec::with_capacity(2);
    if let Some(ip) = &client.ip {
        buckets.push(("ip", format!("{scope}:ip:{ip}"), limits.per_ip));
    }
    buckets.push(("email", format!("{scope}:email:{email}"), limits.per_email));
    for (kind, bucket, limit) in buckets {
        if let Decision::Limited { retry_after, first } =
            rate_limit::hit(auth.db(), &bucket, limit, now).await?
        {
            if first {
                record_lockout(auth, scope, kind, client, email, retry_after).await?;
            }
            return Err(rate_limited(retry_after));
        }
    }
    Ok(())
}

async fn record_lockout(
    auth: &Auth,
    scope: &'static str,
    bucket: &'static str,
    client: &ClientInfo,
    key: &str,
    retry_after: std::time::Duration,
) -> Result<(), ApiError> {
    // The key is an email address, or a user id (TOTP attempts).
    let (user_id, email) = match Uuid::parse_str(key) {
        Ok(id) => (Some(id), None),
        Err(_) => (
            find_user_by_email(auth, key).await?.map(|u| u.id),
            Some(key),
        ),
    };
    let bucket = match (bucket, email) {
        ("email", None) => "user",
        (bucket, _) => bucket,
    };
    let mut event = Event::new(security::kind::LOCKOUT, client)
        .user(user_id)
        .details(Details {
            scope: Some(scope),
            bucket: Some(bucket),
            retry_after_seconds: Some(retry_after.as_secs().max(1)),
            ..Details::default()
        });
    if let Some(email) = email {
        event = event.email(email);
    }
    security::record(auth, event).await;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Sessions and the session cookie

/// Value of the session cookie in the request, if any.
pub(crate) fn session_token(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, value)| *key == name && !value.is_empty())
        .map(|(_, value)| value.to_owned())
}

fn session_cookie(auth: &Auth, token: &str) -> Result<HeaderValue, ApiError> {
    let config = auth.config();
    let cookie = format!(
        "{}={token}; Path=/; Max-Age={}; HttpOnly; Secure; SameSite=Lax",
        config.session_cookie_name,
        config.session_ttl.as_secs()
    );
    HeaderValue::from_str(&cookie).map_err(ApiError::internal)
}

pub(crate) fn expired_session_cookie(auth: &Auth) -> Result<HeaderValue, ApiError> {
    let cookie = format!(
        "{}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
        auth.config().session_cookie_name
    );
    HeaderValue::from_str(&cookie).map_err(ApiError::internal)
}

/// Ends the browser session of `token`, and the token families started from it.
pub(crate) async fn delete_session(
    db: &impl ConnectionTrait,
    token: &str,
    now: DateTime<Utc>,
) -> Result<(), DbErr> {
    let sessions: Vec<Uuid> = session::Entity::find()
        .filter(session::Column::TokenHash.eq(token::hash(token)))
        .all(db)
        .await?
        .into_iter()
        .map(|s| s.id)
        .collect();
    end_sessions(db, sessions, now).await
}

/// Ends browser sessions: first revokes the refresh token families started from them (the
/// link is cleared when a session row is deleted), then deletes the sessions.
pub(crate) async fn end_sessions(
    db: &impl ConnectionTrait,
    session_ids: Vec<Uuid>,
    now: DateTime<Utc>,
) -> Result<(), DbErr> {
    if session_ids.is_empty() {
        return Ok(());
    }
    tokens::revoke_families_of_sessions(db, &session_ids, now).await?;
    session::Entity::delete_many()
        .filter(session::Column::Id.is_in(session_ids))
        .exec(db)
        .await
        .map(|_| ())
}

/// Starts a session with a new random token and returns the `Set-Cookie` value.
/// The session the browser had before (if any) is ended.
/// Logs a `sign_in` event with `method` (`password`, `email_code`, ...).
pub(crate) async fn create_session(
    auth: &Auth,
    user_id: Uuid,
    client: ClientInfo,
    headers: &HeaderMap,
    method: SignInMethod,
) -> Result<HeaderValue, ApiError> {
    let db = auth.db();
    if let Some(old) = session_token(headers, &auth.config().session_cookie_name) {
        delete_session(db, &old, auth.now()).await?;
    }
    let token = new_token()?;
    let now = auth.now();
    let client_for_log = client.clone();
    session::ActiveModel {
        id: Set(Uuid::now_v7()),
        user_id: Set(user_id),
        token_hash: Set(token::hash(&token)),
        expires_at: Set(expires_at(now, auth.config().session_ttl)?),
        ip: Set(client.ip),
        user_agent: Set(client.user_agent),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await?;
    security::record(
        auth,
        Event::new(security::kind::SIGN_IN, &client_for_log)
            .user(user_id)
            .details(Details {
                method: Some(method.method),
                provider: method.provider,
                ..Details::default()
            }),
    )
    .await;
    session_cookie(auth, &token)
}

/// How a session was started, for the security log.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SignInMethod {
    pub(crate) method: &'static str,
    pub(crate) provider: Option<&'static str>,
}

impl SignInMethod {
    pub(crate) const fn new(method: &'static str) -> Self {
        Self {
            method,
            provider: None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Small HTML pages (links opened in a browser)

/// True when the request has no `Origin`, or its host matches the `Host` header.
pub(crate) fn same_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let origin_host = origin
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(origin);
    !host.is_empty() && origin_host.eq_ignore_ascii_case(host)
}

pub(crate) fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// A small HTML page. Its referrer policy is `same-origin`, not `no-referrer`: with
/// `no-referrer` browsers send `Origin: null` with the page's forms, which [`same_origin`]
/// refuses (tokens in the URL still never reach other sites).
pub(crate) fn html_page(status: StatusCode, title: &str, body: &str) -> Response {
    let page = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"same-origin\">\
         <meta name=\"viewport\" content=\"width=device-width\"><title>{title}</title></head>\
         <body style=\"font-family:sans-serif;max-width:28em;margin:3em auto\"><h1>{title}</h1>{body}</body></html>"
    );
    (
        status,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        page,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    // ---- client_ip ---------------------------------------------------------------------------

    fn forwarded(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(X_FORWARDED_FOR, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn proxies() -> Vec<IpNet> {
        vec!["10.0.0.0/8".parse().unwrap(), "fd00::/8".parse().unwrap()]
    }

    #[test]
    fn client_ip_follows_trusted_hops_from_the_right() {
        let headers = forwarded(&["203.0.113.9, 198.51.100.7, 10.1.2.3"]);
        assert_eq!(
            client_ip(ip("10.0.0.5"), &headers, &proxies()),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn client_ip_reads_several_headers_as_one_list() {
        let headers = forwarded(&["203.0.113.9", "198.51.100.7"]);
        assert_eq!(
            client_ip(ip("10.0.0.5"), &headers, &proxies()),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn client_ip_handles_ipv6_and_ipv4_mapped_peers() {
        let headers = forwarded(&["2001:db8::1"]);
        assert_eq!(
            client_ip(ip("fd00::5"), &headers, &proxies()),
            ip("2001:db8::1")
        );
        // A dual-stack listener reports IPv4 peers as ::ffff:a.b.c.d.
        let headers = forwarded(&["198.51.100.7"]);
        assert_eq!(
            client_ip(ip("::ffff:10.0.0.5"), &headers, &proxies()),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn client_ip_stops_at_the_last_trusted_hop_on_a_malformed_entry() {
        let headers = forwarded(&["198.51.100.7, not-an-ip, 10.1.2.3"]);
        assert_eq!(
            client_ip(ip("10.0.0.5"), &headers, &proxies()),
            ip("10.1.2.3")
        );
        let headers = forwarded(&["unknown"]);
        assert_eq!(
            client_ip(ip("10.0.0.5"), &headers, &proxies()),
            ip("10.0.0.5")
        );
    }

    #[test]
    fn client_ip_uses_the_left_most_hop_when_every_hop_is_trusted() {
        let headers = forwarded(&["10.9.9.9, 10.1.2.3"]);
        assert_eq!(
            client_ip(ip("10.0.0.5"), &headers, &proxies()),
            ip("10.9.9.9")
        );
    }

    #[test]
    fn client_ip_ignores_the_header_from_an_untrusted_peer_or_without_proxies() {
        let headers = forwarded(&["203.0.113.9"]);
        assert_eq!(
            client_ip(ip("198.51.100.7"), &headers, &proxies()),
            ip("198.51.100.7")
        );
        assert_eq!(client_ip(ip("10.0.0.5"), &headers, &[]), ip("10.0.0.5"));
    }

    use super::*;

    #[test]
    fn finds_the_session_cookie_among_others() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("a=1; mild_session=tok; b=2"),
        );
        assert_eq!(
            session_token(&headers, "mild_session").as_deref(),
            Some("tok")
        );
        assert_eq!(session_token(&headers, "other"), None);

        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, HeaderValue::from_static("mild_session="));
        headers.append(header::COOKIE, HeaderValue::from_static("x=y"));
        assert_eq!(session_token(&headers, "mild_session"), None);
    }

    #[test]
    fn emails_are_trimmed_and_lowercased() {
        assert_eq!(normalize_email("  Alice@Example.COM "), "alice@example.com");
    }
}
