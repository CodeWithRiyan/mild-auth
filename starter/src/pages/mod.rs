//! The pages, and what they share: who is viewing, the layout, redirects.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use mild_auth::Principal;
use mild_auth::entity::user;
use mild_auth::session::CurrentUser;
use serde::Deserialize;

use crate::api::{Browser, Problem};
use crate::html::{self, esc};

pub(crate) mod account;
pub(crate) mod codes;
pub(crate) mod mail;
pub(crate) mod org;
pub(crate) mod profile;

/// Who is looking at a page: the signed-in user (if any) and their organization context, as
/// resolved by `mild_auth::layer()`.
pub(crate) struct Viewer {
    pub(crate) user: Option<user::Model>,
    pub(crate) principal: Result<Principal, Problem>,
    pub(crate) browser: Browser,
}

impl<S: Send + Sync> FromRequestParts<S> for Viewer {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let user = CurrentUser::from_request_parts(parts, state)
            .await
            .ok()
            .map(|current| current.user);
        let principal = Principal::from_request_parts(parts, state)
            .await
            .map_err(|err| Problem::new(principal_message(err.code())));
        let browser = Browser::from_request_parts(parts, state).await?;
        Ok(Self {
            user,
            principal,
            browser,
        })
    }
}

fn principal_message(code: &str) -> String {
    match code {
        "no_organization" => {
            "You do not belong to an organization yet. An owner can add you on their Users page \
             (with the email address you signed up with)."
        }
        "organization_required" => {
            "You belong to several organizations: choose one on your profile."
        }
        "organization_not_found" => {
            "The chosen organization is not available any more: choose one on your profile."
        }
        _ => "Sign in first.",
    }
    .to_owned()
}

/// `?notice=...` after a redirect: a fixed set of messages.
#[derive(Deserialize, Default)]
pub(crate) struct NoticeQuery {
    notice: Option<String>,
}

impl NoticeQuery {
    pub(crate) fn html(&self) -> String {
        let text = match self.notice.as_deref() {
            Some("email_verified") => "Your email address is confirmed. You can sign in now.",
            Some("password_reset") => "Your password was changed. Sign in with the new one.",
            Some("signed_out") => "You are signed out.",
            Some("signed_in") => "You are signed in.",
            Some("totp_enabled") => "Authenticator app codes are on.",
            Some("totp_disabled") => "Authenticator app codes are off.",
            Some("member_added") => "Member added.",
            Some("member_updated") => "Member updated.",
            Some("member_removed") => "Member removed.",
            Some("unit_created") => "Unit created.",
            Some("role_created") => "Role created.",
            Some("role_updated") => "Role updated.",
            Some("organization_created") => "Organization created; it is your current one now.",
            Some("organization_switched") => "Current organization changed.",
            _ => return String::new(),
        };
        html::notice(text)
    }
}

/// The page with the navigation for `viewer`.
pub(crate) fn layout(viewer: &Viewer, title: &str, content: &str) -> Html<String> {
    let nav = match &viewer.user {
        Some(user) => format!(
            "<a href=/profile>Profile</a><a href=/users>Users</a><a href=/units>Units</a>\
             <a href=/roles>Roles</a><a href=/mail>Mail</a>\
             <span class=who>{}{}</span>\
             <form method=post action=/sign-out><button class=link>Sign out</button></form>",
            esc(&user.email),
            match &viewer.principal {
                Ok(p) => format!(" · {}", esc(&p.organization.name)),
                Err(_) => String::new(),
            }
        ),
        None => "<a href=/sign-in>Sign in</a><a href=/sign-up>Sign up</a>\
                 <a href=/email-code>Email code</a><a href=/reset-password>Reset password</a>\
                 <a href=/mail>Mail</a>"
            .to_owned(),
    };
    html::document(
        title,
        &format!(
            "<header><a class=brand href=/>mild-auth starter</a>{nav}</header>\
             <main><h1>{}</h1>{content}</main>",
            esc(title)
        ),
    )
}

/// 303 to `location`, passing on cookies set by the library.
pub(crate) fn see_other(location: &str, cookies: &[HeaderValue]) -> Response {
    let mut response = (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response();
    for cookie in cookies {
        response
            .headers_mut()
            .append(header::SET_COOKIE, cookie.clone());
    }
    response
}

/// To the sign-in page, coming back to `path` afterwards.
pub(crate) fn sign_in_first(path: &str) -> Response {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", path)
        .finish();
    see_other(&format!("/sign-in?{query}"), &[])
}

/// The value of cookie `name`.
pub(crate) fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, value)| *key == name && !value.is_empty())
        .map(|(_, value)| value.to_owned())
}

/// A form field that may be empty: `None` when blank.
pub(crate) fn non_empty(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty())
}
