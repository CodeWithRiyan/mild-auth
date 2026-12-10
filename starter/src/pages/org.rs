//! The current organization: users (members), units and roles.

use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::Method;
use axum::response::{IntoResponse, Response};
use mild_auth::Principal;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{NoticeQuery, Viewer, layout, non_empty, see_other, sign_in_first};
use crate::AppState;
use crate::api::{Problem, Reply};
use crate::html::{self, esc, input, input_with_id, options};

/// The organization context of an organization page, or the page to show instead.
fn principal<'a>(
    viewer: &'a Viewer,
    title: &str,
    path: &str,
) -> Result<&'a Principal, Box<Response>> {
    if viewer.user.is_none() {
        return Err(Box::new(sign_in_first(path)));
    }
    viewer.principal.as_ref().map_err(|problem| {
        Box::new(
            layout(
                viewer,
                title,
                &format!(
                    "{}<p><a href=/profile>Profile</a></p>",
                    html::problem(problem)
                ),
            )
            .into_response(),
        )
    })
}

fn base(principal: &Principal) -> String {
    format!("/auth/organizations/{}", principal.organization_id())
}

fn array(reply: &Reply) -> Vec<Value> {
    if reply.ok() {
        reply.json.as_array().cloned().unwrap_or_default()
    } else {
        Vec::new()
    }
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

/// A form value that must be an id (or be left empty).
fn id_field(value: &Option<String>, field: &str) -> Result<Option<String>, Problem> {
    match non_empty(value) {
        None => Ok(None),
        Some(v) if uuid::Uuid::parse_str(v).is_ok() => Ok(Some(v.to_owned())),
        Some(_) => Err(Problem::new(format!("Choose a {field} from the list."))),
    }
}

// ---------------------------------------------------------------------------------------------
// Users

#[derive(Deserialize)]
pub(crate) struct AddUserForm {
    email: String,
    role_id: Option<String>,
    unit_id: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct UpdateUserForm {
    role_id: Option<String>,
    unit_id: Option<String>,
}

pub(crate) async fn users(
    State(state): State<AppState>,
    viewer: Viewer,
    Query(notice): Query<NoticeQuery>,
) -> Response {
    render_users(&state, &viewer, &notice.html(), "").await
}

async fn render_users(state: &AppState, viewer: &Viewer, top: &str, email: &str) -> Response {
    let principal = match principal(viewer, "Users", "/users") {
        Ok(p) => p,
        Err(page) => return *page,
    };
    let base = base(principal);
    let members = state
        .call(
            &viewer.browser,
            Method::GET,
            &format!("{base}/members"),
            None,
        )
        .await;
    let units = array(
        &state
            .call(&viewer.browser, Method::GET, &format!("{base}/units"), None)
            .await,
    );
    let roles_reply = state
        .call(&viewer.browser, Method::GET, &format!("{base}/roles"), None)
        .await;
    let roles = array(&roles_reply);
    let show_units = units.len() > 1;
    let unit_name = |id: &str| {
        units
            .iter()
            .find(|u| text(u, "id") == id)
            .map(|u| text(u, "name").to_owned())
            .unwrap_or_default()
    };
    let role_options = |selected: Option<&str>, empty: &str| {
        let mut list = vec![("", empty)];
        list.extend(roles.iter().map(|r| (text(r, "id"), text(r, "name"))));
        options(list, selected)
    };
    let unit_options = |selected: Option<&str>| {
        options(
            units.iter().map(|u| (text(u, "id"), text(u, "name"))),
            selected,
        )
    };

    let mut content = top.to_owned();
    if members.ok() {
        content.push_str(&format!(
            "<section class=\"card wide\"><table><tr><th>Email</th><th>Name</th><th>Role</th>{}<th>Change</th></tr>",
            if show_units { "<th>Unit</th>" } else { "" }
        ));
        for member in array(&members) {
            let id = text(&member, "user_id");
            let role_id = member["role"]["id"].as_str();
            let unit_id = member["unit_id"].as_str();
            let change = if id == principal.user.id.to_string() {
                "<span class=hint>you</span>".to_owned()
            } else {
                format!(
                    "<form method=post action=\"/users/{id}\">\
                     <select name=role_id aria-label=Role>{}</select>{}<button>Save</button></form>\
                     <form method=post action=\"/users/{id}/remove\"><button class=danger>Remove</button></form>",
                    role_options(role_id, "— keep the role —"),
                    if show_units {
                        format!(
                            "<select name=unit_id aria-label=Unit>{}</select>",
                            unit_options(unit_id)
                        )
                    } else {
                        String::new()
                    },
                )
            };
            content.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td>{}<td>{change}</td></tr>",
                esc(text(&member, "email")),
                esc(member["name"].as_str().unwrap_or("—")),
                esc(member["role"]["name"].as_str().unwrap_or("no role")),
                if show_units {
                    format!("<td>{}</td>", esc(&unit_name(unit_id.unwrap_or_default())))
                } else {
                    String::new()
                },
            ));
        }
        content.push_str("</table></section>");
    } else {
        content.push_str(&html::problem(&members.problem()));
    }

    let roles_hint = if roles_reply.ok() {
        String::new()
    } else {
        "<p class=hint>You cannot read the roles (roles:read), so only \"no role\" can be given.</p>"
            .to_owned()
    };
    content.push_str(&format!(
        "<form class=card method=post action=/users><h2>Add a member</h2>\
         <p class=hint>The person signs up first; then add them with the same email address.</p>\
         {}<label for=role_id>Role</label><select id=role_id name=role_id>{}</select>{roles_hint}{}\
         <button>Add member</button></form>",
        input("Email", "email", "email", email, "required"),
        role_options(None, "no role"),
        if show_units {
            format!(
                "<label for=unit_id>Unit</label><select id=unit_id name=unit_id>{}</select>",
                unit_options(Some(&principal.unit_id().to_string()))
            )
        } else {
            String::new()
        },
    ));
    layout(viewer, "Users", &content).into_response()
}

pub(crate) async fn add_user(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<AddUserForm>,
) -> Response {
    let principal = match principal(&viewer, "Users", "/users") {
        Ok(p) => p,
        Err(page) => return *page,
    };
    let ids = id_field(&form.role_id, "role")
        .and_then(|role| Ok((role, id_field(&form.unit_id, "unit")?)));
    let reply = match ids {
        Ok((role_id, unit_id)) => {
            state
                .call(
                    &viewer.browser,
                    Method::POST,
                    &format!("{}/members", base(principal)),
                    Some(json!({ "email": form.email, "role_id": role_id, "unit_id": unit_id })),
                )
                .await
        }
        Err(problem) => {
            return render_users(&state, &viewer, &html::problem(&problem), &form.email).await;
        }
    };
    if reply.ok() {
        return see_other("/users?notice=member_added", &[]);
    }
    let problem = match reply.code() {
        "not_found" => Problem::new(
            "No account with this email address (they need to sign up first), or the role or \
             unit does not exist.",
        ),
        _ => reply.problem(),
    };
    render_users(&state, &viewer, &html::problem(&problem), &form.email).await
}

pub(crate) async fn update_user(
    State(state): State<AppState>,
    viewer: Viewer,
    Path(user_id): Path<uuid::Uuid>,
    Form(form): Form<UpdateUserForm>,
) -> Response {
    let principal = match principal(&viewer, "Users", "/users") {
        Ok(p) => p,
        Err(page) => return *page,
    };
    let ids = id_field(&form.role_id, "role")
        .and_then(|role| Ok((role, id_field(&form.unit_id, "unit")?)));
    let (role_id, unit_id) = match ids {
        Ok(ids) => ids,
        Err(problem) => return render_users(&state, &viewer, &html::problem(&problem), "").await,
    };
    let reply = state
        .call(
            &viewer.browser,
            Method::PUT,
            &format!("{}/members/{user_id}", base(principal)),
            Some(json!({ "role_id": role_id, "unit_id": unit_id })),
        )
        .await;
    if reply.ok() {
        return see_other("/users?notice=member_updated", &[]);
    }
    render_users(&state, &viewer, &html::problem(&reply.problem()), "").await
}

pub(crate) async fn remove_user(
    State(state): State<AppState>,
    viewer: Viewer,
    Path(user_id): Path<uuid::Uuid>,
) -> Response {
    let principal = match principal(&viewer, "Users", "/users") {
        Ok(p) => p,
        Err(page) => return *page,
    };
    let reply = state
        .call(
            &viewer.browser,
            Method::DELETE,
            &format!("{}/members/{user_id}", base(principal)),
            None,
        )
        .await;
    if reply.ok() {
        return see_other("/users?notice=member_removed", &[]);
    }
    render_users(&state, &viewer, &html::problem(&reply.problem()), "").await
}

// ---------------------------------------------------------------------------------------------
// Units

#[derive(Deserialize)]
pub(crate) struct UnitForm {
    name: String,
    kind: String,
}

pub(crate) async fn units(
    State(state): State<AppState>,
    viewer: Viewer,
    Query(notice): Query<NoticeQuery>,
) -> Response {
    render_units(&state, &viewer, &notice.html(), "", "branch").await
}

async fn render_units(
    state: &AppState,
    viewer: &Viewer,
    top: &str,
    name: &str,
    kind: &str,
) -> Response {
    let principal = match principal(viewer, "Units", "/units") {
        Ok(p) => p,
        Err(page) => return *page,
    };
    let reply = state
        .call(
            &viewer.browser,
            Method::GET,
            &format!("{}/units", base(principal)),
            None,
        )
        .await;
    let mut content = top.to_owned();
    if reply.ok() {
        content.push_str(
            "<section class=\"card wide\"><table><tr><th>Name</th><th>Kind</th><th></th></tr>",
        );
        for unit in array(&reply) {
            let current = if text(&unit, "id") == principal.unit_id().to_string() {
                "<span class=hint>your unit now</span>"
            } else {
                ""
            };
            content.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{current}</td></tr>",
                esc(text(&unit, "name")),
                esc(text(&unit, "kind"))
            ));
        }
        content.push_str("</table></section>");
    } else {
        content.push_str(&html::problem(&reply.problem()));
    }
    content.push_str(&format!(
        "<form class=card method=post action=/units><h2>Add a unit</h2>{}{}\
         <p class=hint>Needs units:create. Kind is free text: branch, warehouse, store…</p>\
         <button>Add unit</button></form>",
        input("Name", "name", "text", name, "required"),
        input("Kind", "kind", "text", kind, "required"),
    ));
    layout(viewer, "Units", &content).into_response()
}

pub(crate) async fn create_unit(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<UnitForm>,
) -> Response {
    let principal = match principal(&viewer, "Units", "/units") {
        Ok(p) => p,
        Err(page) => return *page,
    };
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            &format!("{}/units", base(principal)),
            Some(json!({ "name": form.name, "kind": form.kind })),
        )
        .await;
    if reply.ok() {
        return see_other("/units?notice=unit_created", &[]);
    }
    render_units(
        &state,
        &viewer,
        &html::problem(&reply.problem()),
        &form.name,
        &form.kind,
    )
    .await
}

// ---------------------------------------------------------------------------------------------
// Roles

#[derive(Deserialize, Default)]
pub(crate) struct RoleForm {
    name: String,
    permissions: String,
    all_units: Option<String>,
}

impl RoleForm {
    fn codes(&self) -> Vec<String> {
        self.permissions
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|c| !c.is_empty())
            .map(str::to_owned)
            .collect()
    }

    fn body(&self) -> Value {
        json!({
            "name": self.name,
            "permissions": self.codes(),
            "all_units": self.all_units.is_some(),
        })
    }
}

/// The fields of a role form; `id` keeps the element ids apart when a page has several.
fn role_fields(id: &str, name: &str, codes: &str, all_units: bool) -> String {
    format!(
        "{}<label for={id}-permissions>Permission codes</label>\
         <textarea id={id}-permissions name=permissions rows=3>{}</textarea>\
         <p class=hint>resource:action in lowercase, separated by spaces or commas, e.g. \
         bookings:create bookings:* — you can only give codes you hold.</p>\
         <label><input type=checkbox name=all_units value=1{}>Applies in every unit (for members \
         of the head office)</label>",
        input_with_id(
            "Name",
            &format!("{id}-name"),
            "name",
            "text",
            name,
            "required"
        ),
        esc(codes),
        if all_units { " checked" } else { "" },
    )
}

pub(crate) async fn roles(
    State(state): State<AppState>,
    viewer: Viewer,
    Query(notice): Query<NoticeQuery>,
) -> Response {
    render_roles(&state, &viewer, &notice.html(), &RoleForm::default()).await
}

async fn render_roles(state: &AppState, viewer: &Viewer, top: &str, draft: &RoleForm) -> Response {
    let principal = match principal(viewer, "Roles", "/roles") {
        Ok(p) => p,
        Err(page) => return *page,
    };
    let reply = state
        .call(
            &viewer.browser,
            Method::GET,
            &format!("{}/roles", base(principal)),
            None,
        )
        .await;
    let mut content = top.to_owned();
    if reply.ok() {
        content.push_str(
            "<section class=\"card wide\"><table><tr><th>Role</th><th>Permissions</th><th>Every unit</th><th></th></tr>",
        );
        for role in array(&reply) {
            let codes: Vec<&str> = role["permissions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let all_units = role["all_units"] == true;
            let edit = if codes.contains(&mild_auth::permission::ALL) {
                "<span class=hint>the owner role cannot be changed</span>".to_owned()
            } else {
                format!(
                    "<details><summary>Edit</summary><form class=card method=post action=\"/roles/{}\">{}\
                     <button>Save</button></form></details>",
                    esc(text(&role, "id")),
                    role_fields(
                        text(&role, "id"),
                        text(&role, "name"),
                        &codes.join(" "),
                        all_units
                    ),
                )
            };
            content.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{edit}</td></tr>",
                esc(text(&role, "name")),
                codes
                    .iter()
                    .map(|c| format!("<code>{}</code>", esc(c)))
                    .collect::<Vec<_>>()
                    .join(" "),
                if codes.contains(&mild_auth::permission::ALL) {
                    "yes (owner)"
                } else if all_units {
                    "yes"
                } else {
                    "no"
                },
            ));
        }
        content.push_str("</table></section>");
    } else {
        content.push_str(&html::problem(&reply.problem()));
    }
    content.push_str(&format!(
        "<form class=card method=post action=/roles><h2>Create a role</h2>{}\
         <button>Create role</button></form>",
        role_fields(
            "new",
            &draft.name,
            &draft.permissions,
            draft.all_units.is_some()
        ),
    ));
    layout(viewer, "Roles", &content).into_response()
}

pub(crate) async fn create_role(
    State(state): State<AppState>,
    viewer: Viewer,
    Form(form): Form<RoleForm>,
) -> Response {
    let principal = match principal(&viewer, "Roles", "/roles") {
        Ok(p) => p,
        Err(page) => return *page,
    };
    let reply = state
        .call(
            &viewer.browser,
            Method::POST,
            &format!("{}/roles", base(principal)),
            Some(form.body()),
        )
        .await;
    if reply.ok() {
        return see_other("/roles?notice=role_created", &[]);
    }
    render_roles(&state, &viewer, &html::problem(&reply.problem()), &form).await
}

pub(crate) async fn update_role(
    State(state): State<AppState>,
    viewer: Viewer,
    Path(role_id): Path<uuid::Uuid>,
    Form(form): Form<RoleForm>,
) -> Response {
    let principal = match principal(&viewer, "Roles", "/roles") {
        Ok(p) => p,
        Err(page) => return *page,
    };
    let reply = state
        .call(
            &viewer.browser,
            Method::PUT,
            &format!("{}/roles/{role_id}", base(principal)),
            Some(form.body()),
        )
        .await;
    if reply.ok() {
        return see_other("/roles?notice=role_updated", &[]);
    }
    let problem = html::problem(&reply.problem());
    render_roles(&state, &viewer, &problem, &RoleForm::default()).await
}
