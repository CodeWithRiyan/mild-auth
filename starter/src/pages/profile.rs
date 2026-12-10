//! The profile: the account, its organizations, authenticator app codes.

use axum::Form;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, Method};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{NoticeQuery, Viewer, layout, see_other, sign_in_first};
use crate::api::Problem;
use crate::html::{self, esc, hidden, input};
use crate::{AppState, ORGANIZATION_COOKIE};

fn list(values: &Value) -> String {
    let items: Vec<String> = values
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|code| format!("<code>{}</code>", esc(code)))
        .collect();
    if items.is_empty() {
        "none".to_owned()
    } else {
        items.join(" ")
    }
}

pub(crate) async fn profile(
    State(state): State<AppState>,
    viewer: Viewer,
    Query(notice): Query<NoticeQuery>,
) -> Response {
    let Some(user) = viewer.user.clone() else {
        return sign_in_first("/profile");
    };
    render(&state, &viewer, &user, &notice.html(), None).await
}

async fn render(
    state: &AppState,
    viewer: &Viewer,
    user: &mild_auth::entity::user::Model,
    top: &str,
    organization_problem: Option<&Problem>,
) -> Response {
    let mut content = format!(
        "{top}<section class=card><h2>Account</h2><table>\
         <tr><th>Email</th><td>{}</td></tr><tr><th>Name</th><td>{}</td></tr>\
         <tr><th>Email confirmed</th><td>{}</td></tr><tr><th>Member since</th><td>{}</td></tr>\
         </table></section>",
        esc(&user.email),
        esc(user.name.as_deref().unwrap_or("—")),
        user.email_verified_at
            .map(|at| at.format("%Y-%m-%d %H:%M UTC").to_string())
            .unwrap_or_else(|| "not yet".to_owned()),
        user.created_at.format("%Y-%m-%d"),
    );

    // The current organization, as the library resolves it for this request.
    content.push_str("<section class=card><h2>Organization</h2>");
    match &viewer.principal {
        Ok(_) => {
            let current = state
                .call(
                    &viewer.browser,
                    Method::GET,
                    "/auth/organizations/current",
                    None,
                )
                .await;
            let json = &current.json;
            content.push_str(&format!(
                "<table><tr><th>Organization</th><td>{}</td></tr>{}\
                 <tr><th>Role</th><td>{}</td></tr><tr><th>Permissions</th><td>{}</td></tr>\
                 <tr><th>Plans</th><td>{}</td></tr></table>",
                esc(json["organization"]["name"].as_str().unwrap_or_default()),
                json["unit"]["name"]
                    .as_str()
                    .map(|unit| format!("<tr><th>Unit</th><td>{}</td></tr>", esc(unit)))
                    .unwrap_or_default(),
                esc(json["role"]["name"].as_str().unwrap_or("no role")),
                list(&json["permissions"]),
                list(&json["plans"]),
            ));
        }
        Err(problem) => content.push_str(&html::problem(problem)),
    }
    content.push_str(&html::problem_opt(organization_problem));
    content.push_str(&organizations(state, viewer).await);
    content.push_str("</section>");

    #[cfg(feature = "totp")]
    content.push_str(&totp_section(state, user).await);

    content.push_str(
        "<form method=post action=/sign-out><button class=danger>Sign out</button></form>",
    );
    layout(viewer, "Profile", &content).into_response()
}

/// The user's organizations, to switch between them and create one (feature `multi-org`).
async fn organizations(state: &AppState, viewer: &Viewer) -> String {
    let reply = state
        .call(&viewer.browser, Method::GET, "/auth/organizations", None)
        .await;
    if reply.json["single_organization"] != false {
        return String::new(); // one organization on this server: nothing to choose
    }
    let current = viewer.principal.as_ref().ok().map(|p| p.organization_id());
    let mut html = String::from("<h3>Your organizations</h3><table>");
    for org in reply.json["organizations"].as_array().into_iter().flatten() {
        let id = org["id"].as_str().unwrap_or_default();
        let action = if current.map(|c| c.to_string()).as_deref() == Some(id) {
            "current".to_owned()
        } else {
            format!(
                "<form method=post action=/organizations/switch>{}<button>Use</button></form>",
                hidden("organization_id", id)
            )
        };
        html.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td>{action}</td></tr>",
            esc(org["name"].as_str().unwrap_or_default()),
            esc(org["slug"].as_str().unwrap_or_default()),
        ));
    }
    html.push_str(&format!(
        "</table><details><summary>Create an organization</summary>\
         <form method=post action=/organizations>{}{}<button>Create</button></form></details>",
        input("Name", "name", "text", "", "required"),
        input(
            "Slug (lowercase letters, digits and -)",
            "slug",
            "text",
            "",
            "required"
        ),
    ));
    html
}

fn organization_cookie(id: &str) -> Option<HeaderValue> {
    uuid::Uuid::parse_str(id).ok()?;
    HeaderValue::from_str(&format!(
        "{ORGANIZATION_COOKIE}={id}; Path=/; HttpOnly; Secure; SameSite=Lax"
    ))
    .ok()
}

#[derive(Deserialize)]
pub(crate) struct CreateOrganizationForm {
    name: String,
    slug: String,
}

pub(crate) async fn create_organization(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<CreateOrganizationForm>,
) -> Response {
    let Some(user) = viewer.user.clone() else {
        return sign_in_first("/profile");
    };
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            "/auth/organizations",
            Some(json!({ "name": form.name, "slug": form.slug })),
        )
        .await;
    if !reply.ok() {
        return render(&state, &viewer, &user, "", Some(&reply.problem())).await;
    }
    let cookies: Vec<HeaderValue> = reply.json["id"]
        .as_str()
        .and_then(organization_cookie)
        .into_iter()
        .collect();
    see_other("/profile?notice=organization_created", &cookies)
}

#[derive(Deserialize)]
pub(crate) struct SwitchForm {
    organization_id: String,
}

pub(crate) async fn switch_organization(viewer: Viewer, Form(form): Form<SwitchForm>) -> Response {
    if viewer.user.is_none() {
        return sign_in_first("/profile");
    }
    // The library checks membership on every request; a wrong id only shows an error.
    let cookies: Vec<HeaderValue> = organization_cookie(&form.organization_id)
        .into_iter()
        .collect();
    see_other("/profile?notice=organization_switched", &cookies)
}

// ---------------------------------------------------------------------------------------------
// Authenticator app codes (feature `totp`)

#[cfg(feature = "totp")]
async fn totp_section(state: &AppState, user: &mild_auth::entity::user::Model) -> String {
    let enabled = mild_auth::totp::is_enabled(state.auth.db(), user.id)
        .await
        .unwrap_or(false);
    if enabled {
        format!(
            "<section class=card><h2>Authenticator app</h2><p>On: signing in with a password \
             asks for a code from the app.</p>\
             <details><summary>Turn off</summary><form method=post action=/profile/totp/disable>\
             {}{}<button class=danger>Turn off</button></form></details></section>",
            input(
                "Current code",
                "code",
                "text",
                "",
                "autocomplete=one-time-code inputmode=numeric"
            ),
            input(
                "or a recovery code",
                "recovery_code",
                "text",
                "",
                "autocomplete=off"
            ),
        )
    } else {
        "<section class=card><h2>Authenticator app</h2><p>Off. Add a second step to password \
         sign-ins with codes from an app such as Google Authenticator or 1Password.</p>\
         <form method=post action=/profile/totp/enroll><button>Set up</button></form></section>"
            .to_owned()
    }
}

#[cfg(feature = "totp")]
fn confirm_form(top: &str) -> String {
    format!(
        "{top}<form class=card method=post action=/profile/totp/confirm>{}\
         <p class=hint>Enter the code the app shows now to turn codes on.</p>\
         <button>Turn on</button></form>",
        input(
            "Code from the app",
            "code",
            "text",
            "",
            "required autocomplete=one-time-code inputmode=numeric"
        ),
    )
}

#[cfg(feature = "totp")]
pub(crate) async fn totp_enroll(State(state): State<AppState>, viewer: Viewer) -> Response {
    if viewer.user.is_none() {
        return sign_in_first("/profile");
    }
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            "/auth/totp/enroll",
            Some(json!({})),
        )
        .await;
    if !reply.ok() {
        return layout(
            &viewer,
            "Authenticator app",
            &html::problem(&reply.problem()),
        )
        .into_response();
    }
    let json = &reply.json;
    let uri = json["otpauth_uri"].as_str().unwrap_or_default();
    let codes: String = json["recovery_codes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|code| format!("<li><code>{}</code></li>", esc(code)))
        .collect();
    let content = format!(
        "<section class=card><h2>1. Add the account to your app</h2>\
         <p>Type this key into the app (time-based, 6 digits, 30 seconds):</p>\
         <p class=code style=\"font-size:1.2rem;letter-spacing:.1em\">{}</p>\
         <p class=hint>On a phone, <a href=\"{}\">open it in the app</a>.</p></section>\
         <section class=card><h2>2. Keep these recovery codes</h2>\
         <p>Each one works once instead of a code, e.g. when the phone is lost. They are shown \
         only now.</p><ul>{codes}</ul></section>{}",
        esc(json["secret"].as_str().unwrap_or_default()),
        esc(uri),
        confirm_form("<h2>3. Confirm</h2>"),
    );
    layout(&viewer, "Set up the authenticator app", &content).into_response()
}

#[cfg(feature = "totp")]
#[derive(Deserialize)]
pub(crate) struct CodeForm {
    code: Option<String>,
    recovery_code: Option<String>,
}

#[cfg(feature = "totp")]
pub(crate) async fn totp_confirm(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<CodeForm>,
) -> Response {
    if viewer.user.is_none() {
        return sign_in_first("/profile");
    }
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            "/auth/totp/confirm",
            Some(json!({ "code": form.code.unwrap_or_default().trim() })),
        )
        .await;
    if reply.ok() {
        return see_other("/profile?notice=totp_enabled", &[]);
    }
    let again = if reply.code() == "no_pending_enrollment" {
        "<form method=post action=/profile/totp/enroll><button>Start again</button></form>"
            .to_owned()
    } else {
        confirm_form("")
    };
    layout(
        &viewer,
        "Set up the authenticator app",
        &format!("{}{again}", html::problem(&reply.problem())),
    )
    .into_response()
}

#[cfg(feature = "totp")]
pub(crate) async fn totp_disable(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<CodeForm>,
) -> Response {
    let Some(user) = viewer.user.clone() else {
        return sign_in_first("/profile");
    };
    let body = match super::non_empty(&form.recovery_code) {
        Some(recovery) => json!({ "recovery_code": recovery }),
        None => json!({ "code": super::non_empty(&form.code).unwrap_or("") }),
    };
    let reply = state
        .call(&viewer.browser, Method::DELETE, "/auth/totp", Some(body))
        .await;
    if reply.ok() {
        return see_other("/profile?notice=totp_disabled", &[]);
    }
    render(
        &state,
        &viewer,
        &user,
        &html::problem(&reply.problem()),
        None,
    )
    .await
}
