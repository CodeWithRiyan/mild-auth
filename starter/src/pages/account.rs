//! Home, sign up (and the email verification link), sign in, sign out.

use axum::Form;
use axum::extract::{Query, State};
use axum::http::Method;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::{NoticeQuery, Viewer, layout, non_empty, see_other};
use crate::AppState;
use crate::api::Problem;
use crate::html::{self, esc, hidden, input};

pub(crate) async fn home(viewer: Viewer) -> Response {
    if viewer.user.is_some() {
        return see_other("/profile", &[]);
    }
    layout(
        &viewer,
        "Welcome",
        "<p>A small app built on <b>mild-auth</b>: every form here posts to one of the \
         library's routes.</p>\
         <ul><li><a href=/sign-up>Create an account</a> (the first account becomes the owner of \
         the organization)</li>\
         <li><a href=/sign-in>Sign in</a> with your password, \
         or with a <a href=/email-code>code or link sent by email</a></li>\
         <li><a href=/reset-password>Reset a forgotten password</a></li>\
         <li><a href=/mail>Mail</a>: the mails the server wrote (development)</li></ul>",
    )
    .into_response()
}

// ---------------------------------------------------------------------------------------------
// Sign up and email verification

#[derive(Deserialize)]
pub(crate) struct SignUpForm {
    email: String,
    password: String,
    name: Option<String>,
}

fn sign_up_form(viewer: &Viewer, email: &str, name: &str, problem: Option<&Problem>) -> Response {
    let content = format!(
        "{}<form class=card method=post action=/sign-up>{}{}{}\
         <p class=hint>8 to 128 characters with an uppercase letter, a lowercase letter, a number \
         and a special character such as $ or %.</p>\
         <button>Create account</button></form>\
         <p>Already registered? <a href=/sign-in>Sign in</a>.</p>",
        html::problem_opt(problem),
        input(
            "Email",
            "email",
            "email",
            email,
            "required autocomplete=email"
        ),
        input("Name (optional)", "name", "text", name, "autocomplete=name"),
        input(
            "Password",
            "password",
            "password",
            "",
            "required autocomplete=new-password"
        ),
    );
    layout(viewer, "Sign up", &content).into_response()
}

pub(crate) async fn sign_up_page(viewer: Viewer) -> Response {
    sign_up_form(&viewer, "", "", None)
}

pub(crate) async fn sign_up(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<SignUpForm>,
) -> Response {
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            "/auth/sign-up",
            Some(json!({
                "email": form.email,
                "password": form.password,
                "name": non_empty(&form.name),
            })),
        )
        .await;
    if !reply.ok() {
        let name = form.name.unwrap_or_default();
        return sign_up_form(&viewer, &form.email, &name, Some(&reply.problem()));
    }
    layout(
        &viewer,
        "Check your inbox",
        &format!(
            "{}<p>We sent a link to <b>{}</b> to confirm the address. Open it to finish \
             signing up (in development: see <a href=/mail>Mail</a>).</p>",
            html::notice("Almost done."),
            esc(&form.email)
        ),
    )
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct TokenQuery {
    token: Option<String>,
}

/// Where the verification link points. Opening the link changes nothing (mail scanners open
/// links too); the button posts the token.
pub(crate) async fn verify_email_page(viewer: Viewer, Query(query): Query<TokenQuery>) -> Response {
    let token = query.token.unwrap_or_default();
    layout(
        &viewer,
        "Confirm your email address",
        &format!(
            "<form class=card method=post action=/verify-email>{}\
             <p>Confirm that this email address is yours.</p>\
             <button>Confirm my email address</button></form>",
            hidden("token", &token)
        ),
    )
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct TokenForm {
    token: String,
}

pub(crate) async fn verify_email(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<TokenForm>,
) -> Response {
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            "/auth/verify-email",
            Some(json!({ "token": form.token })),
        )
        .await;
    if reply.ok() {
        return see_other("/sign-in?notice=email_verified", &[]);
    }
    layout(
        &viewer,
        "Confirm your email address",
        &format!(
            "{}<p><a href=/sign-up>Sign up again</a> to get a new link.</p>",
            html::problem(&reply.problem())
        ),
    )
    .into_response()
}

// ---------------------------------------------------------------------------------------------
// Sign in and out

#[derive(Deserialize)]
pub(crate) struct SignInQuery {
    return_to: Option<String>,
    #[serde(flatten)]
    notice: NoticeQuery,
}

/// Where to go after signing in: a path on this site (or a URL of this server, such as the
/// OpenID Connect authorize URL); anything else goes to the profile.
fn return_to(state: &AppState, value: Option<&str>) -> String {
    let base = &state.auth.config().issuer_url;
    let path = value.map(|v| v.strip_prefix(base.as_str()).unwrap_or(v));
    path.filter(|p| p.starts_with('/') && !p.starts_with("//") && !p.contains('\\'))
        .unwrap_or("/profile")
        .to_owned()
}

fn sign_in_form(
    state: &AppState,
    viewer: &Viewer,
    email: &str,
    return_to: &str,
    top: &str,
) -> Response {
    #[allow(unused_mut)]
    let mut others = String::new();
    #[cfg(feature = "social")]
    {
        let social = &state.auth.config().social;
        let back = url::form_urlencoded::byte_serialize(return_to.as_bytes()).collect::<String>();
        for (provider, label, on) in [
            ("google", "Google", social.google.is_some()),
            ("github", "GitHub", social.github.is_some()),
        ] {
            if on {
                others.push_str(&format!(
                    "<p><a href=\"/auth/social/{provider}/start?return_to={back}\">Sign in with {label}</a></p>"
                ));
            }
        }
    }
    let _ = state;
    let content = format!(
        "{top}<form class=card method=post action=/sign-in>{}{}{}\
         <button>Sign in</button></form>{others}\
         <p><a href=/email-code>Sign in with a code or link by email</a> · \
         <a href=/reset-password>Forgot your password?</a> · <a href=/sign-up>Create an account</a></p>",
        input(
            "Email",
            "email",
            "email",
            email,
            "required autocomplete=email"
        ),
        input(
            "Password",
            "password",
            "password",
            "",
            "required autocomplete=current-password"
        ),
        hidden("return_to", return_to),
    );
    layout(viewer, "Sign in", &content).into_response()
}

pub(crate) async fn sign_in_page(
    State(state): State<AppState>,
    viewer: Viewer,
    Query(query): Query<SignInQuery>,
) -> Response {
    let target = return_to(&state, query.return_to.as_deref());
    if viewer.user.is_some() && query.notice.html().is_empty() {
        return see_other(&target, &[]);
    }
    sign_in_form(&state, &viewer, "", &target, &query.notice.html())
}

#[derive(Deserialize)]
pub(crate) struct SignInForm {
    email: String,
    password: String,
    return_to: Option<String>,
}

pub(crate) async fn sign_in(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<SignInForm>,
) -> Response {
    let target = return_to(&state, form.return_to.as_deref());
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            "/auth/sign-in",
            Some(json!({ "email": form.email, "password": form.password })),
        )
        .await;
    if !reply.ok() {
        let problem = html::problem(&reply.problem());
        return sign_in_form(&state, &viewer, &form.email, &target, &problem);
    }
    #[cfg(feature = "totp")]
    if reply.json["status"] == "totp_required" {
        let token = reply.json["mfa_token"].as_str().unwrap_or_default();
        return totp_form(&viewer, token, &target, None);
    }
    see_other(&target, &reply.cookies)
}

/// Second step when the account has authenticator app codes on.
#[cfg(feature = "totp")]
fn totp_form(
    viewer: &Viewer,
    mfa_token: &str,
    return_to: &str,
    problem: Option<&Problem>,
) -> Response {
    let content = format!(
        "{}<form class=card method=post action=/sign-in/totp>{}{}\
         {}<p class=hint>The 6-digit code from your authenticator app.</p>\
         <details><summary>Use a recovery code instead</summary>{}</details>\
         <button>Continue</button></form>",
        html::problem_opt(problem),
        hidden("mfa_token", mfa_token),
        hidden("return_to", return_to),
        input(
            "Code",
            "code",
            "text",
            "",
            "autocomplete=one-time-code inputmode=numeric autofocus"
        ),
        input(
            "Recovery code",
            "recovery_code",
            "text",
            "",
            "autocomplete=off"
        ),
    );
    layout(viewer, "Authenticator code", &content).into_response()
}

#[cfg(feature = "totp")]
#[derive(Deserialize)]
pub(crate) struct TotpForm {
    mfa_token: String,
    code: Option<String>,
    recovery_code: Option<String>,
    return_to: Option<String>,
}

#[cfg(feature = "totp")]
pub(crate) async fn sign_in_totp(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<TotpForm>,
) -> Response {
    let target = return_to(&state, form.return_to.as_deref());
    let body = match non_empty(&form.recovery_code) {
        Some(recovery) => json!({ "mfa_token": form.mfa_token, "recovery_code": recovery }),
        None => json!({ "mfa_token": form.mfa_token, "code": non_empty(&form.code).unwrap_or("") }),
    };
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            "/auth/sign-in/totp",
            Some(body),
        )
        .await;
    if reply.ok() {
        return see_other(&target, &reply.cookies);
    }
    if reply.code() == "invalid_mfa_token" {
        let problem = html::problem(&reply.problem());
        return sign_in_form(&state, &viewer, "", &target, &problem);
    }
    totp_form(&viewer, &form.mfa_token, &target, Some(&reply.problem()))
}

pub(crate) async fn sign_out(State(state): State<AppState>, viewer: Viewer) -> Response {
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            "/auth/sign-out",
            Some(json!({})),
        )
        .await;
    let mut cookies = reply.cookies;
    cookies.push(axum::http::HeaderValue::from_static(
        "starter_org=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
    ));
    see_other("/sign-in?notice=signed_out", &cookies)
}
