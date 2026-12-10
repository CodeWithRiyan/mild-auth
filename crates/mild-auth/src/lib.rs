#![doc = include_str!("../README.md")]

use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use sea_orm::{DatabaseConnection, DbErr};
use sea_orm_migration::MigratorTrait;

pub mod admin;
pub mod api_keys;
pub mod clock;
pub mod crypto;
pub mod db;
pub mod entity;
pub mod error;
mod flow;
pub mod guide;
pub mod jwt;
pub mod keyring;
pub mod mailer;
pub mod migration;
#[cfg(feature = "oidc")]
pub mod oidc;
mod openapi;
pub mod organization;
#[cfg(feature = "passkey")]
pub mod passkey;
pub mod password;
pub mod permission;
pub mod plan;
pub mod principal;
pub mod rate_limit;
mod routes;
pub mod security;
pub mod session;
pub mod signing;
#[cfg(feature = "social")]
pub mod social;
pub mod token;
#[cfg(feature = "totp")]
pub mod totp;
pub mod validation;

pub use admin::admin_router;
/// An IP network such as `10.0.0.0/8`, for [`AuthConfig::trusted_proxies`].
pub use ipnet::IpNet;
pub use migration::Migrator;
pub use openapi::{AdminApiDoc, ApiDoc, admin_openapi, openapi};
pub use password::PasswordParams;
pub use principal::Principal;
pub use rate_limit::{RateLimit, RateLimits};

use chrono::{DateTime, Utc};
use clock::{Clock, SystemClock};
use mailer::{AuthMailer, DynMailer};

/// Configuration for mild-auth.
///
/// Start from [`AuthConfig::new`] and change the public fields; new fields will be added over time.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AuthConfig {
    /// Argon2id memory, iterations and parallelism for new password hashes. Stored hashes made
    /// with other values keep working and are upgraded on the next successful sign-in.
    pub password: PasswordParams,
    /// Lifetime of a session (and of its cookie). Default: 14 days.
    pub session_ttl: Duration,
    /// Name of the session cookie. Default: `mild_session`.
    pub session_cookie_name: String,
    /// Page of your app that reads `?token=...` and POSTs it to `/auth/verify-email`.
    /// Default: `http://localhost:3000/verify-email`.
    pub verify_email_url: String,
    /// Lifetime of an email verification link. Default: 24 hours.
    pub verify_email_ttl: Duration,
    /// Refuse password sign-in until the email address is verified. Default: true.
    pub require_verified_email: bool,
    /// Lifetime of a sign-in code, reset code or magic link. Default: 10 minutes.
    pub challenge_ttl: Duration,
    /// Verification attempts per code; after that the code stops working. Default: 5.
    pub max_code_attempts: u32,
    /// Requesting codes and links, together over `/auth/otp/request`,
    /// `/auth/magic-link/request` and `/auth/reset/request`.
    /// Default: 5 per 15 minutes per email address and per client IP.
    pub code_rate_limits: RateLimits,
    /// `/auth/sign-in` attempts, right or wrong. Default: 10 per 15 minutes per email address,
    /// 100 per 15 minutes per client IP (offices share one IP).
    pub sign_in_rate_limits: RateLimits,
    /// `/auth/sign-up` requests. Default: 5 per hour per email address (each one sends a mail),
    /// 20 per hour per client IP.
    pub sign_up_rate_limits: RateLimits,
    /// Where magic links point: `GET /auth/magic-link/verify` on this server, as seen from the
    /// user's browser. Default: `http://localhost:3000/auth/magic-link/verify`.
    pub magic_link_url: String,
    /// Name of the organization created in a fresh database. Default: `My Organization`.
    pub organization_name: String,
    /// Slug of that organization (lowercase letters, digits, `-`). Default: `my-organization`.
    pub organization_slug: String,
    /// Which new users join the first organization by themselves. Default:
    /// [`AutoJoin::FirstUser`].
    pub auto_join: AutoJoin,
    /// The key-encryption key: it encrypts the data keys that encrypt secrets at rest (signing
    /// keys, TOTP secrets; see [`keyring`]). Load it with
    /// [`crypto::EncryptionKey::from_env`] from `MILD_ENCRYPTION_KEY`. Needed for
    /// `POST /auth/token`, `/.well-known/jwks.json` and TOTP. Default: none.
    pub encryption_key: Option<crypto::EncryptionKey>,
    /// The previous `MILD_ENCRYPTION_KEY` while rotating it (from
    /// `MILD_PREVIOUS_ENCRYPTION_KEY`, see [`crypto::EncryptionKey::previous_from_env`]): data
    /// keys wrapped with it still unwrap until [`keyring::rewrap`] re-wraps them. Default: none.
    pub previous_encryption_key: Option<crypto::EncryptionKey>,
    /// Bearer token for the operator routes of [`admin_router`] (plans, entitlements, signing
    /// keys, data keys, security log), e.g. from `MILD_ADMIN_TOKEN`. Default: none, which refuses every admin request.
    pub admin_token: Option<String>,
    /// Reverse proxies whose `X-Forwarded-For` header names the client, e.g. your load balancer's
    /// network (`"10.0.0.0/8".parse()?`). A request from one of them is counted, for rate limits
    /// and the security log, against the right-most address in the header that is not itself a
    /// trusted proxy, so clients cannot pick their own address. Default: none, and
    /// `X-Forwarded-For` is ignored: every request counts against the connection's address.
    pub trusted_proxies: Vec<IpNet>,
    /// Lifetime of an access token (JWT). Default: 15 minutes.
    pub access_token_ttl: Duration,
    /// Lifetime of a refresh token; each refresh issues a new one. Default: 30 days.
    pub refresh_token_ttl: Duration,
    /// `iss` claim of access tokens. Default: `mild-auth`.
    pub token_issuer: String,
    /// Where the magic link's page sends the browser after signing in. Default: `/`.
    pub after_sign_in_url: String,
    /// After a signing key rotation, how long the previous keys stay in the JWKS so the tokens
    /// they signed keep verifying. Default: 24 hours.
    pub signing_key_grace: Duration,
    /// Public base URL of this server as OpenID Connect issuer (feature `oidc`), without a
    /// trailing slash; the discovery document lives under it. Default: `http://localhost:3000`.
    pub issuer_url: String,
    /// Login page of the app for `GET /oauth/authorize` when the user is not signed in; it gets
    /// `?return_to=<the authorize URL>` and should send the browser back there after signing
    /// in. Default: none (the client receives `login_required`).
    pub oidc_login_url: Option<String>,
    /// Lifetime of an OIDC authorization code. Default: 5 minutes.
    pub authorization_code_ttl: Duration,
    /// Name authenticator apps show next to the account (feature `totp`). Default: `mild-auth`.
    #[cfg(feature = "totp")]
    pub totp_issuer: String,
    /// WebAuthn relying party id: the site's domain, e.g. `example.com` (feature `passkey`).
    /// Default: `localhost`.
    #[cfg(feature = "passkey")]
    pub passkey_rp_id: String,
    /// The origin browsers use for this site, e.g. `https://example.com` (feature `passkey`).
    /// Default: `http://localhost:3000`.
    #[cfg(feature = "passkey")]
    pub passkey_origin: String,
    /// Site name shown by the browser's passkey dialog (feature `passkey`). Default: `mild-auth`.
    #[cfg(feature = "passkey")]
    pub passkey_rp_name: String,
    /// Google and GitHub sign-in (feature `social`); providers left `None` are off.
    #[cfg(feature = "social")]
    pub social: social::SocialProviders,
}

/// Which new users join the first organization (in its "Head Office" unit) when they sign up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AutoJoin {
    /// Only the very first user, as the owner. Others are added by someone with
    /// `members:create`.
    #[default]
    FirstUser,
    /// The first user as the owner, and every later user as a member without a role
    /// (no permissions until one is given).
    EveryUser,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            password: PasswordParams::default(),
            session_ttl: Duration::from_secs(14 * 24 * 60 * 60),
            session_cookie_name: "mild_session".to_owned(),
            verify_email_url: "http://localhost:3000/verify-email".to_owned(),
            verify_email_ttl: Duration::from_secs(24 * 60 * 60),
            require_verified_email: true,
            challenge_ttl: Duration::from_secs(10 * 60),
            max_code_attempts: 5,
            trusted_proxies: Vec::new(),
            code_rate_limits: RateLimits::both(RateLimit::per_minutes(5, 15)),
            sign_in_rate_limits: RateLimits {
                per_email: RateLimit::per_minutes(10, 15),
                per_ip: RateLimit::per_minutes(100, 15),
            },
            sign_up_rate_limits: RateLimits {
                per_email: RateLimit::per_minutes(5, 60),
                per_ip: RateLimit::per_minutes(20, 60),
            },
            magic_link_url: "http://localhost:3000/auth/magic-link/verify".to_owned(),
            organization_name: "My Organization".to_owned(),
            organization_slug: "my-organization".to_owned(),
            auto_join: AutoJoin::FirstUser,
            encryption_key: None,
            previous_encryption_key: None,
            admin_token: None,
            access_token_ttl: Duration::from_secs(15 * 60),
            refresh_token_ttl: Duration::from_secs(30 * 24 * 60 * 60),
            token_issuer: "mild-auth".to_owned(),
            after_sign_in_url: "/".to_owned(),
            signing_key_grace: Duration::from_secs(24 * 60 * 60),
            issuer_url: "http://localhost:3000".to_owned(),
            oidc_login_url: None,
            authorization_code_ttl: Duration::from_secs(5 * 60),
            #[cfg(feature = "totp")]
            totp_issuer: "mild-auth".to_owned(),
            #[cfg(feature = "passkey")]
            passkey_rp_id: "localhost".to_owned(),
            #[cfg(feature = "passkey")]
            passkey_origin: "http://localhost:3000".to_owned(),
            #[cfg(feature = "passkey")]
            passkey_rp_name: "mild-auth".to_owned(),
            #[cfg(feature = "social")]
            social: social::SocialProviders::default(),
        }
    }
}

impl AuthConfig {
    /// Creates a configuration with default values.
    pub fn new() -> Self {
        Self::default()
    }
}

/// Everything the auth routes need: configuration, database and mailer. Cheap to clone.
#[derive(Clone)]
pub struct Auth {
    inner: Arc<AuthInner>,
}

struct AuthInner {
    config: AuthConfig,
    db: DatabaseConnection,
    mailer: Arc<dyn DynMailer>,
    clock: Arc<dyn Clock>,
    keyring: Arc<keyring::Keyring>,
    /// Hash checked when an email is unknown, so that case takes as long as a wrong password.
    dummy_hash: OnceLock<String>,
}

impl Auth {
    pub fn new(config: AuthConfig, db: DatabaseConnection, mailer: impl AuthMailer) -> Self {
        let keyring = keyring::Keyring::new(
            config.encryption_key.clone(),
            config.previous_encryption_key.clone(),
        );
        Self {
            inner: Arc::new(AuthInner {
                config,
                db,
                keyring: Arc::new(keyring),
                mailer: Arc::new(mailer),
                clock: Arc::new(SystemClock),
                dummy_hash: OnceLock::new(),
            }),
        }
    }

    /// Uses `clock` for the time instead of the system clock (e.g. a
    /// [`FakeClock`](clock::FakeClock) in tests).
    pub fn with_clock(self, clock: impl Clock) -> Self {
        let inner = &self.inner;
        Self {
            inner: Arc::new(AuthInner {
                config: inner.config.clone(),
                db: inner.db.clone(),
                mailer: inner.mailer.clone(),
                clock: Arc::new(clock),
                keyring: inner.keyring.clone(),
                dummy_hash: inner.dummy_hash.clone(),
            }),
        }
    }

    /// Runs the migrations and creates the first organization with its "Head Office" unit if
    /// the database has none. Call it on every start; it only changes what is missing.
    pub async fn setup(&self) -> Result<(), DbErr> {
        Migrator::up(self.db(), None).await?;
        organization::seed(self.db(), self.config(), self.now())
            .await
            .map(|_| ())
    }

    /// Gives the organization `plan_code` from now until `until` (`None`: no end); see
    /// [`plan::grant`].
    pub async fn grant(
        &self,
        organization_id: uuid::Uuid,
        plan_code: &str,
        until: Option<DateTime<Utc>>,
    ) -> Result<entity::entitlement::Model, plan::PlanError> {
        plan::grant(self.db(), organization_id, plan_code, until, self.now()).await
    }

    /// Ends the organization's `plan_code` now; its codes stop working on the next request.
    /// Returns whether the plan was active.
    pub async fn revoke(
        &self,
        organization_id: uuid::Uuid,
        plan_code: &str,
    ) -> Result<bool, plan::PlanError> {
        plan::revoke(self.db(), organization_id, plan_code, self.now()).await
    }

    /// Sets the permission codes `plan_code` unlocks; see [`plan::set_plan_permissions`].
    pub async fn set_plan_permissions<S: AsRef<str>>(
        &self,
        plan_code: &str,
        codes: &[S],
    ) -> Result<(), plan::PlanError> {
        plan::set_plan_permissions(self.db(), plan_code, codes, self.now()).await
    }

    /// The keyring that encrypts secrets at rest.
    pub fn keyring(&self) -> &keyring::Keyring {
        &self.inner.keyring
    }

    /// The current time according to the configured clock.
    pub fn now(&self) -> DateTime<Utc> {
        self.inner.clock.now()
    }

    pub fn config(&self) -> &AuthConfig {
        &self.inner.config
    }

    pub fn db(&self) -> &DatabaseConnection {
        &self.inner.db
    }

    pub(crate) async fn send_mail(
        &self,
        to: &str,
        subject: &str,
        body: &str,
    ) -> Result<(), mailer::MailError> {
        self.inner.mailer.send_boxed(to, subject, body).await
    }

    /// Hashes on the blocking thread pool: Argon2 is deliberately slow.
    pub(crate) async fn hash_password(&self, password: String) -> Result<String, error::ApiError> {
        let params = self.inner.config.password;
        tokio::task::spawn_blocking(move || password::hash(&password, &params))
            .await
            .map_err(error::ApiError::internal)?
            .map_err(Into::into)
    }

    /// Verifies against `stored`, or against a dummy hash when there is no stored hash.
    pub(crate) async fn verify_password(
        &self,
        password: String,
        stored: Option<String>,
    ) -> Result<bool, error::ApiError> {
        let (stored, real) = match stored {
            Some(stored) => (stored, true),
            None => (self.dummy_hash().await?, false),
        };
        let ok = tokio::task::spawn_blocking(move || password::verify(&password, &stored))
            .await
            .map_err(error::ApiError::internal)??;
        Ok(ok && real)
    }

    async fn dummy_hash(&self) -> Result<String, error::ApiError> {
        if let Some(hash) = self.inner.dummy_hash.get() {
            return Ok(hash.clone());
        }
        let hash = self
            .hash_password("mild-auth dummy password".to_owned())
            .await?;
        Ok(self.inner.dummy_hash.get_or_init(|| hash).clone())
    }
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auth")
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

/// Returns the auth routes, all under `/auth` and all JSON.
///
/// The router is generic over the state so it can be merged into any application router.
pub fn router<S>(auth: &Auth) -> axum::Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    routes::router(auth.clone())
}

/// Returns the auth tower layer. For every request with a session cookie or an
/// `Authorization: Bearer` access token or [API key](api_keys) (`mild_...`) it resolves the
/// [`Principal`] (user, organization, unit, permissions) and puts it into the request
/// extensions; see [`principal`] for where the organization and unit come from. Requests
/// without credentials cost nothing. Responses are unchanged, except that an [`error::ApiError`]
/// returned by a handler gets its JSON body (with the request id).
///
/// Add it with `Router::route_layer` to let it read the `organization_id` / `unit_id` path
/// parameters, or with `Router::layer` (headers and session only; the extractors still read
/// the path). The routes under `/auth/` resolve the principal only when they need it.
pub fn layer(auth: &Auth) -> AuthLayer {
    AuthLayer { auth: auth.clone() }
}

/// Tower layer returned by [`layer`].
#[derive(Debug, Clone)]
pub struct AuthLayer {
    auth: Auth,
}

impl<S> tower::Layer<S> for AuthLayer {
    type Service = AuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthService {
            inner,
            auth: self.auth.clone(),
        }
    }
}

/// Tower service produced by [`AuthLayer`].
#[derive(Debug, Clone)]
pub struct AuthService<S> {
    inner: S,
    auth: Auth,
}

impl<S, B> tower::Service<axum::http::Request<B>> for AuthService<S>
where
    S: tower::Service<axum::http::Request<B>, Response = axum::response::Response>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
{
    type Response = axum::response::Response;
    type Error = S::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, S::Error>> + Send>,
    >;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: axum::http::Request<B>) -> Self::Future {
        // The clone is ready-checked by `poll_ready`; keep it and leave a fresh clone behind.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let auth = self.auth.clone();
        Box::pin(async move {
            let (mut parts, body) = request.into_parts();
            parts.extensions.insert(auth.clone());
            let request_id = error::ensure_request_id(&mut parts.extensions, &parts.headers);
            let path = parts.uri.path();
            let is_auth_route = path.starts_with("/auth/") || path.starts_with("/oauth/");
            let signed_in =
                routes::session_token(&parts.headers, &auth.config().session_cookie_name).is_some()
                    || principal::bearer_token(&parts.headers).is_some();
            if !is_auth_route && signed_in {
                principal::resolve_into(&auth, &mut parts).await;
            }
            let response = inner
                .call(axum::http::Request::from_parts(parts, body))
                .await?;
            // Errors returned by the app's handlers (e.g. `principal.require_permission(..)?`)
            // get the same JSON body as the auth routes.
            Ok(error::render_pending(response, &request_id))
        })
    }
}
