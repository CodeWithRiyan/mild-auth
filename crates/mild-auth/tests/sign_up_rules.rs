//! Validation rules of POST /auth/sign-up, and that hostile input is stored as plain data.

mod common;

use axum::http::StatusCode;
use common::{TestApp, TestResponse};
use mild_auth::entity::{credential, user};
use sea_orm::{ConnectionTrait, DbBackend, EntityTrait, PaginatorTrait, Statement};
use serde_json::{Value, json};

// Test-only passwords that break one rule each.
const TOO_SHORT: &str = "Ab1$";
const WITH_NEWLINE: &str = "Valid-Pass-1$\nmore";

const EMAIL: &str = "rules@example.com";
const PASSWORD: &str = "Correct-Horse-9";

fn field_codes(response: &TestResponse, field: &str) -> Vec<String> {
    response.json["error"]["details"]["fields"][field]
        .as_array()
        .map(|errors| {
            errors
                .iter()
                .map(|e| e["code"].as_str().unwrap().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

async fn sign_up(app: &TestApp, body: Value) -> TestResponse {
    app.post("/auth/sign-up", body, None).await
}

#[tokio::test]
async fn password_needs_upper_lower_number_and_special() {
    let app = TestApp::new().await;
    let cases = [
        ("hunter22$", "must contain an uppercase letter"),
        ("HUNTER22$", "must contain a lowercase letter"),
        ("Hunter$$$", "must contain a number"),
        (
            "Hunter222",
            "must contain a special character such as $ or %",
        ),
        (
            "Hunter 22",
            "must contain a special character such as $ or %",
        ),
        (
            "huntershunters",
            "must contain an uppercase letter, a number, a special character such as $ or %",
        ),
    ];
    for (password, message) in cases {
        let response = sign_up(&app, json!({ "email": EMAIL, "password": password })).await;
        assert_eq!(
            response.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{password}"
        );
        assert_eq!(
            field_codes(&response, "password"),
            ["too_weak"],
            "{password}"
        );
        assert_eq!(
            response.json["error"]["details"]["fields"]["password"][0]["message"],
            message
        );
        assert!(
            !response.text.contains(password),
            "password echoed: {}",
            response.text
        );
    }
    assert_eq!(user::Entity::find().count(app.db()).await.unwrap(), 0);

    for password in ["Hunter2$", "pässWörd1%", "Correct Horse 9!"] {
        let email = format!("ok{}@example.com", password.len());
        let response = sign_up(&app, json!({ "email": email, "password": password })).await;
        assert_eq!(
            response.status,
            StatusCode::ACCEPTED,
            "{password}: {}",
            response.text
        );
    }
}

#[tokio::test]
async fn password_length_and_control_characters() {
    let app = TestApp::new().await;
    let short = sign_up(&app, json!({ "email": EMAIL, "password": TOO_SHORT })).await;
    assert_eq!(field_codes(&short, "password"), ["length"]);
    let long = sign_up(
        &app,
        json!({ "email": EMAIL, "password": format!("Ab1${}", "x".repeat(125)) }),
    )
    .await;
    assert_eq!(field_codes(&long, "password"), ["length"]);
    let newline = sign_up(&app, json!({ "email": EMAIL, "password": WITH_NEWLINE })).await;
    assert_eq!(field_codes(&newline, "password"), ["invalid_characters"]);
}

#[tokio::test]
async fn email_needs_at_least_five_characters_and_a_valid_form() {
    let app = TestApp::new().await;
    let too_short = sign_up(&app, json!({ "email": "a@b", "password": PASSWORD })).await;
    // `validator` accepts `a@b` as an address; the minimum length is what rejects it.
    assert_eq!(field_codes(&too_short, "email"), ["length"]);
    let invalid = sign_up(
        &app,
        json!({ "email": "not an email", "password": PASSWORD }),
    )
    .await;
    assert_eq!(field_codes(&invalid, "email"), ["invalid_email"]);
    let ok = sign_up(&app, json!({ "email": "a@b.co", "password": PASSWORD })).await;
    assert_eq!(ok.status, StatusCode::ACCEPTED, "{}", ok.text);
}

#[tokio::test]
async fn name_is_optional_but_at_least_three_characters() {
    let app = TestApp::new().await;
    for name in ["Al", "  Al  ", "x"] {
        let response = sign_up(
            &app,
            json!({ "email": EMAIL, "password": PASSWORD, "name": name }),
        )
        .await;
        assert_eq!(field_codes(&response, "name"), ["length"], "{name:?}");
    }
    let newline = sign_up(
        &app,
        json!({ "email": EMAIL, "password": PASSWORD, "name": "Al\nBcc: x" }),
    )
    .await;
    assert_eq!(field_codes(&newline, "name"), ["invalid_characters"]);
    let long = sign_up(
        &app,
        json!({ "email": EMAIL, "password": PASSWORD, "name": "n".repeat(101) }),
    )
    .await;
    assert_eq!(field_codes(&long, "name"), ["length"]);

    let ok = sign_up(
        &app,
        json!({ "email": EMAIL, "password": PASSWORD, "name": " Ali " }),
    )
    .await;
    assert_eq!(ok.status, StatusCode::ACCEPTED);
    let without = sign_up(
        &app,
        json!({ "email": "noname@example.com", "password": PASSWORD }),
    )
    .await;
    assert_eq!(without.status, StatusCode::ACCEPTED);
    let blank = sign_up(
        &app,
        json!({ "email": "blank@example.com", "password": PASSWORD, "name": "   " }),
    )
    .await;
    assert_eq!(
        blank.status,
        StatusCode::ACCEPTED,
        "a blank name counts as no name"
    );

    let names: Vec<Option<String>> = user::Entity::find()
        .all(app.db())
        .await
        .unwrap()
        .into_iter()
        .map(|u| u.name)
        .collect();
    assert!(names.contains(&Some("Ali".to_owned())));
    assert_eq!(names.iter().filter(|n| n.is_none()).count(), 2);
}

async fn table_count(app: &TestApp) -> i64 {
    let backend = app.db().get_database_backend();
    let sql = match backend {
        DbBackend::Sqlite => {
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name LIKE 'auth_%'"
        }
        _ => {
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name LIKE 'auth_%'"
        }
    };
    let row = app
        .db()
        .query_one(Statement::from_string(backend, sql))
        .await
        .unwrap()
        .unwrap();
    row.try_get_by_index::<i64>(0).unwrap()
}

#[tokio::test]
async fn sql_in_any_field_is_stored_as_plain_text() {
    let app = TestApp::new().await;
    let tables_before = table_count(&app).await;
    let name = "Robert'); DROP TABLE auth_users;--";
    let password = "P4ss' OR '1'='1";

    // An SQL-looking email is not an email address: rejected before any query.
    let bad_email = sign_up(
        &app,
        json!({ "email": "x@example.com' OR 1=1--", "password": password }),
    )
    .await;
    assert_eq!(field_codes(&bad_email, "email"), ["invalid_email"]);

    let response = sign_up(
        &app,
        json!({ "email": "bobby@example.com", "password": password, "name": name }),
    )
    .await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text);
    let token = app.last_mail().token().unwrap();
    assert_eq!(app.verify(&token).await.status, StatusCode::OK);

    // Nothing was executed: same tables, one user, the name stored exactly as typed.
    assert_eq!(table_count(&app).await, tables_before);
    let users = user::Entity::find().all(app.db()).await.unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].name.as_deref(), Some(name));
    // The password is only stored as an Argon2id hash.
    let credential = credential::Entity::find()
        .one(app.db())
        .await
        .unwrap()
        .unwrap();
    assert!(credential.secret_hash.starts_with("$argon2id$"));
    assert!(!credential.secret_hash.contains(password));

    // Only the exact password signs in; the classic injection does not.
    assert_eq!(
        app.sign_in("bobby@example.com", password, None)
            .await
            .status,
        StatusCode::OK
    );
    for attempt in ["' OR '1'='1", "' OR 1=1--", "anything"] {
        assert_eq!(
            app.sign_in("bobby@example.com", attempt, None).await.status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.sign_in("bobby@example.com' OR '1'='1", attempt, None)
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
    }
}
