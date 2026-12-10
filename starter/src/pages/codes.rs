//! Codes and links by email: sign-in code, magic link, password reset.

use axum::Form;
use axum::extract::State;
use axum::http::Method;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::{Viewer, layout, see_other};
use crate::AppState;
use crate::api::Problem;
use crate::html::{self, esc, hidden, input, input_with_id};

#[derive(Deserialize)]
pub(crate) struct EmailForm {
    email: String,
}

#[derive(Deserialize)]
pub(crate) struct CodeForm {
    email: String,
    code: String,
}

const SENT: &str = "If this address has an account, a mail is on its way (in development: see \
                    the Mail page).";

fn email_code_forms(viewer: &Viewer, email: &str, top: &str) -> Response {
    let content = format!(
        "{top}<form class=card method=post action=/email-code/request>\
         <h2>Get a sign-in code</h2>{}<button>Email me a code</button></form>\
         <form class=card method=post action=/email-code/link>\
         <h2>Or get a sign-in link</h2>{}<button>Email me a link</button></form>\
         <p><a href=/sign-in>Sign in with your password instead</a></p>",
        input(
            "Email",
            "email",
            "email",
            email,
            "required autocomplete=email"
        ),
        input_with_id(
            "Email",
            "link_email",
            "email",
            "email",
            email,
            "required autocomplete=email"
        ),
    );
    layout(viewer, "Sign in by email", &content).into_response()
}

fn enter_code_form(viewer: &Viewer, email: &str, top: &str) -> Response {
    let content = format!(
        "{top}<form class=card method=post action=/email-code/verify>{}{}\
         <p class=hint>The 6-digit code from the mail. It works for 10 minutes.</p>\
         <button>Sign in</button></form>\
         <p><a href=/email-code>Send a new code</a></p>",
        input(
            "Email",
            "email",
            "email",
            email,
            "required autocomplete=email"
        ),
        input(
            "Code",
            "code",
            "text",
            "",
            "required autocomplete=one-time-code inputmode=numeric autofocus"
        ),
    );
    layout(viewer, "Enter your code", &content).into_response()
}

pub(crate) async fn email_code_page(viewer: Viewer) -> Response {
    email_code_forms(&viewer, "", "")
}

pub(crate) async fn request_code(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<EmailForm>,
) -> Response {
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            "/auth/otp/request",
            Some(json!({ "email": form.email })),
        )
        .await;
    if !reply.ok() {
        return email_code_forms(&viewer, &form.email, &html::problem(&reply.problem()));
    }
    enter_code_form(&viewer, &form.email, &html::notice(SENT))
}

pub(crate) async fn verify_code(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<CodeForm>,
) -> Response {
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            "/auth/otp/verify",
            Some(json!({ "email": form.email, "code": form.code })),
        )
        .await;
    if !reply.ok() {
        return enter_code_form(&viewer, &form.email, &html::problem(&reply.problem()));
    }
    see_other("/profile", &reply.cookies)
}

pub(crate) async fn request_link(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<EmailForm>,
) -> Response {
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            "/auth/magic-link/request",
            Some(json!({ "email": form.email })),
        )
        .await;
    if !reply.ok() {
        return email_code_forms(&viewer, &form.email, &html::problem(&reply.problem()));
    }
    layout(
        &viewer,
        "Check your inbox",
        &format!(
            "{}<p>Open the link in the mail to <b>{}</b> in this browser. It works once, for 10 \
             minutes.</p>",
            html::notice(SENT),
            esc(&form.email)
        ),
    )
    .into_response()
}

// ---------------------------------------------------------------------------------------------
// Password reset

#[derive(Deserialize)]
pub(crate) struct ResetForm {
    email: String,
    code: String,
    new_password: String,
}

fn reset_request_form(viewer: &Viewer, email: &str, top: &str) -> Response {
    let content = format!(
        "{top}<form class=card method=post action=/reset-password/request>{}\
         <button>Email me a reset code</button></form>",
        input(
            "Email",
            "email",
            "email",
            email,
            "required autocomplete=email"
        ),
    );
    layout(viewer, "Reset your password", &content).into_response()
}

fn reset_confirm_form(viewer: &Viewer, email: &str, top: &str) -> Response {
    let content = format!(
        "{top}<form class=card method=post action=/reset-password/confirm>{}{}{}\
         <p class=hint>8 to 128 characters with an uppercase letter, a lowercase letter, a number \
         and a special character. Other sessions of the account are signed out.</p>\
         <button>Change password</button></form>\
         <p><a href=/reset-password>Send a new code</a></p>",
        hidden("email", email),
        input(
            "Code from the mail",
            "code",
            "text",
            "",
            "required autocomplete=one-time-code inputmode=numeric"
        ),
        input(
            "New password",
            "new_password",
            "password",
            "",
            "required autocomplete=new-password"
        ),
    );
    layout(viewer, "Choose a new password", &content).into_response()
}

pub(crate) async fn reset_page(viewer: Viewer) -> Response {
    reset_request_form(&viewer, "", "")
}

pub(crate) async fn request_reset(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<EmailForm>,
) -> Response {
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            "/auth/reset/request",
            Some(json!({ "email": form.email })),
        )
        .await;
    if !reply.ok() {
        return reset_request_form(&viewer, &form.email, &html::problem(&reply.problem()));
    }
    reset_confirm_form(
        &viewer,
        &form.email,
        &format!(
            "{}<p>Resetting the password of <b>{}</b>.</p>",
            html::notice(SENT),
            esc(&form.email)
        ),
    )
}

pub(crate) async fn confirm_reset(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<ResetForm>,
) -> Response {
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            "/auth/reset/confirm",
            Some(json!({
                "email": form.email,
                "code": form.code,
                "new_password": form.new_password,
            })),
        )
        .await;
    if !reply.ok() {
        let problem: Problem = reply.problem();
        return reset_confirm_form(&viewer, &form.email, &html::problem(&problem));
    }
    see_other("/sign-in?notice=password_reset", &reply.cookies)
}
