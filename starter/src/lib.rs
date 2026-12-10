//! The mild-auth starter: a small app with plain HTML pages (no JavaScript, no build step) over
//! the library's routes.
//!
//! - `mild_auth::router()` is mounted as is: the JSON routes under `/auth` (and the magic-link
//!   page, social sign-in and OpenID Connect when those features are on).
//! - `mild_auth::layer()` wraps everything, so the pages get the signed-in user and the
//!   [`Principal`](mild_auth::Principal) (organization, unit, permissions).
//! - Each page's form posts to the page's own path; the handler sends the same request, as JSON
//!   and with the browser's cookie, to the library route in-process, then answers with HTML or a
//!   redirect. So every rule (validation, rate limits, permissions, the security log) is the
//!   library's; the starter only turns forms into JSON and JSON into HTML.
//! - `/mail` shows the mails written by the `FileMailer` (codes and links), for development.

use std::path::PathBuf;

use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use mild_auth::mailer::FileMailer;
use mild_auth::{Auth, AuthConfig};
use sea_orm::{DatabaseConnection, DbErr};

mod api;
mod html;
mod pages;

/// Cookie holding the organization chosen on the profile page (several organizations need the
/// `multi-org` feature).
pub const ORGANIZATION_COOKIE: &str = "starter_org";

/// What the pages need.
#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) auth: Auth,
    /// The library's routes, called in-process by the pages.
    pub(crate) api: Router,
    pub(crate) mail_dir: PathBuf,
}

/// The library configuration the starter uses for `base_url` (e.g. `http://localhost:3000`):
/// mail links point to this server's pages, and signing in leads to `/profile`.
pub fn config(base_url: &str) -> AuthConfig {
    let base = base_url.trim_end_matches('/');
    let mut config = AuthConfig::new();
    config.verify_email_url = format!("{base}/verify-email");
    config.magic_link_url = format!("{base}/auth/magic-link/verify");
    config.after_sign_in_url = "/profile".to_owned();
    config.issuer_url = base.to_owned();
    // OpenID Connect (feature `oidc`): signed-out users of /oauth/authorize come to our sign-in
    // page, which sends them back.
    config.oidc_login_url = Some(format!("{base}/sign-in"));
    #[cfg(feature = "social")]
    {
        config.social = mild_auth::social::SocialProviders::from_env(base);
    }
    config
}

/// The whole app: the pages, the library's routes and its layer. Runs the migrations (and
/// creates the first organization) on `db`; mail goes to `.eml` files in `mail_dir`.
pub async fn app(
    config: AuthConfig,
    db: DatabaseConnection,
    mail_dir: PathBuf,
) -> Result<Router, DbErr> {
    let auth = Auth::new(config, db, FileMailer::new(&mail_dir));
    auth.setup().await?;
    let state = AppState {
        api: mild_auth::router(&auth),
        auth: auth.clone(),
        mail_dir,
    };
    Ok(Router::new()
        .merge(pages_router(state))
        .merge(mild_auth::router(&auth))
        .layer(mild_auth::layer(&auth))
        .layer(middleware::from_fn(organization_from_cookie)))
}

fn pages_router(state: AppState) -> Router {
    use pages::{account, codes, mail, org, profile};
    let router = Router::new()
        .route("/", get(account::home))
        .route(
            "/sign-up",
            get(account::sign_up_page).post(account::sign_up),
        )
        .route(
            "/verify-email",
            get(account::verify_email_page).post(account::verify_email),
        )
        .route(
            "/sign-in",
            get(account::sign_in_page).post(account::sign_in),
        )
        .route("/sign-out", post(account::sign_out))
        .route("/email-code", get(codes::email_code_page))
        .route("/email-code/request", post(codes::request_code))
        .route("/email-code/verify", post(codes::verify_code))
        .route("/email-code/link", post(codes::request_link))
        .route("/reset-password", get(codes::reset_page))
        .route("/reset-password/request", post(codes::request_reset))
        .route("/reset-password/confirm", post(codes::confirm_reset))
        .route("/profile", get(profile::profile))
        .route("/organizations", post(profile::create_organization))
        .route("/organizations/switch", post(profile::switch_organization))
        .route("/users", get(org::users).post(org::add_user))
        .route("/users/{user_id}", post(org::update_user))
        .route("/users/{user_id}/remove", post(org::remove_user))
        .route("/units", get(org::units).post(org::create_unit))
        .route("/roles", get(org::roles).post(org::create_role))
        .route("/roles/{role_id}", post(org::update_role))
        .route("/mail", get(mail::mail));
    #[cfg(feature = "totp")]
    let router = router
        .route("/sign-in/totp", post(account::sign_in_totp))
        .route("/profile/totp/enroll", post(profile::totp_enroll))
        .route("/profile/totp/confirm", post(profile::totp_confirm))
        .route("/profile/totp/disable", post(profile::totp_disable));
    router
        .route_layer(middleware::from_fn(page_guard))
        .with_state(state)
}

/// For the pages: refuses form posts from other sites (the `Origin` must be this server), and
/// adds headers that keep pages out of caches and frames and forbid scripts.
async fn page_guard(request: Request, next: Next) -> Response {
    if request.method() == Method::POST && !same_origin(&request) {
        return (
            StatusCode::FORBIDDEN,
            html::document(
                "Not allowed",
                "<h1>Not allowed</h1><p>This form must be sent from this site.</p>",
            ),
        )
            .into_response();
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; \
             form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    // Not `no-referrer`: browsers then send `Origin: null` with form posts. `same-origin` still
    // keeps tokens in URLs (e.g. /verify-email?token=...) away from other sites.
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// True when the request has no `Origin` (not a browser form), or it names this host.
fn same_origin(request: &Request) -> bool {
    let headers = request.headers();
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let origin_host = origin.split_once("://").map_or(origin, |(_, rest)| rest);
    !host.is_empty() && origin_host.eq_ignore_ascii_case(host)
}

/// Turns the organization cookie into the `x-organization-id` header the library reads.
async fn organization_from_cookie(mut request: Request, next: Next) -> Response {
    if !request
        .headers()
        .contains_key(mild_auth::organization::ORGANIZATION_HEADER)
        && let Some(id) = pages::cookie(request.headers(), ORGANIZATION_COOKIE)
        && uuid::Uuid::parse_str(&id).is_ok()
        && let Ok(value) = HeaderValue::from_str(&id)
    {
        request
            .headers_mut()
            .insert(mild_auth::organization::ORGANIZATION_HEADER, value);
    }
    next.run(request).await
}
