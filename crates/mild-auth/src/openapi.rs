//! OpenAPI description of the auth routes.

use utoipa::openapi::security::{ApiKey, ApiKeyValue, SecurityScheme};
use utoipa::{Modify, OpenApi};

use utoipa::openapi::security::{Http, HttpAuthScheme};

use crate::routes::{account, codes, orgs, tokens};
use crate::{admin, api_keys};

/// The OpenAPI document of the routes returned by [`router`](crate::router).
///
/// Serve it with any OpenAPI viewer, e.g. `utoipa-swagger-ui` (see `examples/dev_server.rs`).
#[derive(OpenApi)]
#[openapi(
    info(
        title = "mild-auth",
        description = "Authentication routes. Every error answers with \
            `{\"error\": {\"code\", \"message\", \"request_id\", \"details\"?}}` and an \
            `x-request-id` header. Sessions live in the `mild_session` cookie (HttpOnly, Secure, \
            SameSite=Lax), which the browser sends by itself."
    ),
    paths(
        account::sign_up,
        account::verify_email,
        account::sign_in,
        account::sign_out,
        codes::otp_request,
        codes::otp_verify,
        codes::magic_link_request,
                codes::magic_link_page,
        codes::magic_link_verify,
        codes::reset_request,
        codes::reset_confirm,
        orgs::list,
        orgs::create,
        orgs::current,
        orgs::list_units,
        orgs::create_unit,
        orgs::list_roles,
        orgs::create_role,
        orgs::update_role,
        orgs::list_members,
        orgs::add_member,
                orgs::update_member,
        orgs::remove_member,
        orgs::list_entitlements,
        tokens::token,
        tokens::jwks,
        api_keys::create,
        api_keys::list,
        api_keys::revoke,
    ),
    modifiers(&SessionCookie),
    tags(
        (name = "password", description = "Email and password"),
        (name = "code", description = "Codes and links sent by email: sign-in code, magic link, password reset"),
                (name = "organization", description = "Organizations, the current organization and unit (x-organization-id / x-unit-id headers), units, roles, members and plans"),
        (name = "token", description = "Access tokens (RS256 JWT, 15 minutes), refresh tokens (30 days) and the JWKS"),
        (name = "api_keys", description = "API keys `mild_<prefix>_<secret>` for `Authorization: Bearer`: they act for their creator, limited to their permission codes"),
    )
)]
pub struct ApiDoc;

struct SessionCookie;

impl Modify for SessionCookie {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "session_cookie",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new("mild_session"))),
        );
    }
}

/// The OpenAPI document of the auth routes (with the OpenID Connect routes when the `oidc`
/// feature is on).
pub fn openapi() -> utoipa::openapi::OpenApi {
    #[allow(unused_mut)]
    let mut doc = ApiDoc::openapi();
    #[cfg(feature = "oidc")]
    doc.merge(OidcApiDoc::openapi());
    #[cfg(feature = "totp")]
    doc.merge(TotpApiDoc::openapi());
    #[cfg(feature = "passkey")]
    doc.merge(PasskeyApiDoc::openapi());
    #[cfg(feature = "social")]
    doc.merge(SocialApiDoc::openapi());
    doc
}

#[cfg(feature = "totp")]
#[derive(OpenApi)]
#[openapi(
    paths(crate::totp::enroll, crate::totp::confirm, crate::totp::disable, crate::totp::sign_in_totp),
    tags((name = "totp", description = "Authenticator app codes (TOTP) and recovery codes; asked after the password"))
)]
struct TotpApiDoc;

#[cfg(feature = "passkey")]
#[derive(OpenApi)]
#[openapi(
    paths(crate::passkey::register_start, crate::passkey::register_finish, crate::passkey::sign_in_start, crate::passkey::sign_in_finish),
    tags((name = "passkey", description = "Passkeys (WebAuthn): registration and sign-in"))
)]
struct PasskeyApiDoc;

#[cfg(feature = "social")]
#[derive(OpenApi)]
#[openapi(
    paths(crate::social::start, crate::social::callback),
    tags((name = "social", description = "Sign in with Google or GitHub (browser redirects)"))
)]
struct SocialApiDoc;

#[cfg(feature = "oidc")]
#[derive(OpenApi)]
#[openapi(
    paths(
        crate::oidc::discovery,
        crate::oidc::authorize,
        crate::oidc::token_endpoint,
                crate::oidc::userinfo,
        crate::oidc::consent,
        crate::oidc::logout,
    ),
    modifiers(&ClientAccessToken),
    tags((name = "oidc", description = "OpenID Connect provider: authorization code flow with PKCE (S256)"))
)]
struct OidcApiDoc;

#[cfg(feature = "oidc")]
struct ClientAccessToken;

#[cfg(feature = "oidc")]
impl Modify for ClientAccessToken {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "client_access_token",
            SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
        );
    }
}

#[cfg(feature = "oidc")]
#[derive(OpenApi)]
#[openapi(paths(
    crate::oidc::admin_list_clients,
    crate::oidc::admin_create_client,
    crate::oidc::admin_delete_client
))]
struct OidcAdminApiDoc;

/// The OpenAPI document of the operator routes of [`admin_router`](crate::admin_router).
/// Merge it into [`openapi()`] where the admin routes are mounted.
#[derive(OpenApi)]
#[openapi(
    paths(
        admin::list_plans,
        admin::set_plan,
        admin::list_entitlements,
        admin::grant,
        admin::revoke,
        admin::list_signing_keys,
        admin::rotate_signing_key,
        admin::retire_signing_key,
        admin::list_data_keys,
        admin::rotate_data_key,
        admin::reencrypt,
        admin::rewrap,
        admin::list_security_events,
    ),
    modifiers(&AdminToken),
    tags((name = "admin", description = "Operator routes: plans, entitlements, signing keys, data keys, security log. Need `Authorization: Bearer <MILD_ADMIN_TOKEN>`."))
)]
pub struct AdminApiDoc;

struct AdminToken;

impl Modify for AdminToken {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "admin_token",
            SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
        );
    }
}

/// The OpenAPI document of the operator routes.
pub fn admin_openapi() -> utoipa::openapi::OpenApi {
    #[allow(unused_mut)]
    let mut doc = AdminApiDoc::openapi();
    #[cfg(feature = "oidc")]
    doc.merge(OidcAdminApiDoc::openapi());
    doc
}
