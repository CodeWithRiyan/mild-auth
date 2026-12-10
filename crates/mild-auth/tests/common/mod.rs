//! Shared test helpers.
//!
//! `test_db()` connects to `MILD_TEST_DATABASE_URL` (from the environment or `.env`),
//! falling back to `sqlite::memory:`. Each test gets its own database so tests can run in
//! parallel:
//! - `sqlite::memory:`: a new in-memory database per connection;
//! - a SQLite file such as `sqlite://./target/test.db` (relative to the workspace root): a file
//!   per test next to it, e.g. `./target/test-migrations_users_are_unique.db`, recreated on
//!   every run;
//! - PostgreSQL: a database per test, e.g. `mild_test_migrations_users_are_unique`,
//!   dropped and recreated on every run. The URL's user needs the CREATEDB privilege.

#![allow(dead_code)]

use std::path::PathBuf;

use mild_auth::Migrator;
use sea_orm::{ConnectionTrait, DatabaseConnection};
use sea_orm_migration::MigratorTrait;

pub const TEST_DATABASE_URL_VAR: &str = "MILD_TEST_DATABASE_URL";
pub const DEFAULT_TEST_DATABASE_URL: &str = "sqlite::memory:";

/// The configured test database URL, or `sqlite::memory:`.
pub fn test_database_url() -> String {
    let _ = dotenvy::dotenv();
    std::env::var(TEST_DATABASE_URL_VAR)
        .ok()
        .map(|url| url.trim().to_owned())
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| DEFAULT_TEST_DATABASE_URL.to_owned())
}

/// A fresh, fully migrated database for the current test.
pub async fn test_db() -> DatabaseConnection {
    let db = test_db_unmigrated().await;
    Migrator::up(&db, None).await.expect("run migrations");
    db
}

/// A fresh, empty database for the current test.
pub async fn test_db_unmigrated() -> DatabaseConnection {
    let url = test_database_url();
    let url = if url.starts_with("postgres://") || url.starts_with("postgresql://") {
        fresh_postgres_database(&url).await
    } else if url.starts_with("sqlite:") {
        fresh_sqlite_file(&url)
    } else {
        panic!("{TEST_DATABASE_URL_VAR} must be a sqlite: or postgres:// URL, got {url:?}");
    };
    mild_auth::db::connect(&url)
        .await
        .unwrap_or_else(|err| panic!("connect to test database {url}: {err}"))
}

/// Name for the current test's database: `<test binary>_<test name>`, lowercase `[a-z0-9_]`.
pub fn test_slug() -> String {
    let binary = std::env::current_exe()
        .ok()
        .and_then(|exe| {
            exe.file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
        })
        .unwrap_or_default();
    // Cargo names test binaries `<name>-<16 hex digit hash>`.
    let binary = match binary.rsplit_once('-') {
        Some((name, hash)) if hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) => {
            name.to_owned()
        }
        _ => binary,
    };
    // libtest runs each test on a thread named after the test.
    let test = match std::thread::current().name() {
        Some(name) if name != "main" => name.to_owned(),
        _ => format!("pid{}", std::process::id()),
    };
    format!("{binary}_{test}")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn workspace_root() -> PathBuf {
    let crate_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    crate_dir
        .ancestors()
        .nth(2)
        .expect("crate is in <workspace>/crates/<name>")
        .to_path_buf()
}

/// For a SQLite file URL, a URL to a per-test file next to it; deletes any old copy first.
fn fresh_sqlite_file(url: &str) -> String {
    let rest = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
        .unwrap();
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    if path == ":memory:" || query.split('&').any(|param| param == "mode=memory") {
        return url.to_owned();
    }
    // Relative paths are relative to the workspace root, where `.env` and `ci.sh` live
    // (cargo runs tests from the crate folder).
    let path = workspace_root().join(path);
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let file = path.with_file_name(format!("{stem}-{}{ext}", test_slug()));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", file.display()));
    }
    if let Some(dir) = file.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).expect("create directory for SQLite test database");
    }
    format!("sqlite://{}?mode=rwc", file.display())
}

/// Drops and recreates the current test's PostgreSQL database and returns its URL.
async fn fresh_postgres_database(url: &str) -> String {
    let mut name = format!("mild_test_{}", test_slug());
    if name.len() > 63 {
        // PostgreSQL identifiers are at most 63 bytes; keep them unique with a hash.
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        name.hash(&mut hasher);
        name = format!("{}_{:016x}", &name[..46], hasher.finish());
    }

    let admin = mild_auth::db::connect(url)
        .await
        .unwrap_or_else(|err| panic!("connect to {url}: {err}"));
    for sql in [
        format!(r#"DROP DATABASE IF EXISTS "{name}" WITH (FORCE)"#),
        format!(r#"CREATE DATABASE "{name}""#),
    ] {
        admin
            .execute_unprepared(&sql)
            .await
            .unwrap_or_else(|err| panic!("{sql}: {err}"));
    }
    admin.close().await.expect("close admin connection");

    let mut test_url = url::Url::parse(url).expect("parse PostgreSQL URL");
    test_url.set_path(&format!("/{name}"));
    test_url.into()
}

// -------------------------------------------------------------------------------------------
// An app with the auth routes, for HTTP-level tests

use std::net::{IpAddr, SocketAddr};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use mild_auth::clock::FakeClock;
use mild_auth::mailer::FileMailer;
use mild_auth::{Auth, AuthConfig, PasswordParams};
use serde_json::{Value, json};
use tower::ServiceExt;

/// Cheap Argon2 parameters so tests stay fast.
pub const TEST_PASSWORD_PARAMS: PasswordParams = PasswordParams {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};

/// Operator token of the test config.
pub const TEST_ADMIN_TOKEN: &str = "test-admin-token";

/// A fixed encryption key for tests.
pub fn test_encryption_key() -> mild_auth::crypto::EncryptionKey {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    mild_auth::crypto::EncryptionKey::from_base64(&encoded).unwrap()
}

pub fn test_config() -> AuthConfig {
    let mut config = AuthConfig::new();
    config.password = TEST_PASSWORD_PARAMS;
    config.verify_email_url = "https://app.example.test/verify-email".to_owned();
    config.encryption_key = Some(test_encryption_key());
    config.admin_token = Some(TEST_ADMIN_TOKEN.to_owned());
    config
}

pub struct TestApp {
    pub app: Router,
    pub auth: Auth,
    pub mail_dir: PathBuf,
    /// The app's clock; move it with `clock.advance(...)`.
    pub clock: FakeClock,
}

pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub text: String,
    /// The body as JSON, or `Null` when it is not JSON.
    pub json: Value,
}

impl TestResponse {
    pub fn set_cookie(&self) -> Option<&str> {
        self.headers
            .get(header::SET_COOKIE)
            .map(|v| v.to_str().unwrap())
    }

    /// The session token from `Set-Cookie`.
    pub fn session_token(&self) -> Option<String> {
        let cookie = self.set_cookie()?;
        let value = cookie.split(';').next()?.strip_prefix("mild_session=")?;
        (!value.is_empty()).then(|| value.to_owned())
    }

    pub fn request_id(&self) -> &str {
        self.headers["x-request-id"].to_str().unwrap()
    }

    /// `error.code` of an error body.
    pub fn error_code(&self) -> &str {
        self.json["error"]["code"]
            .as_str()
            .unwrap_or_else(|| panic!("not an error body: {}", self.text))
    }
}

pub struct Mail {
    pub to: String,
    pub subject: String,
    pub body: String,
}

impl Mail {
    /// The first 6-digit code in the body.
    pub fn code(&self) -> Option<String> {
        self.body
            .split_whitespace()
            .find(|word| word.len() == 6 && word.bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_owned)
    }

    /// The token from the verification link in the body.
    pub fn token(&self) -> Option<String> {
        let start = self.body.find("token=")? + "token=".len();
        Some(self.body[start..].split_whitespace().next()?.to_owned())
    }
}

impl TestApp {
    pub async fn new() -> Self {
        Self::with_config(test_config()).await
    }

    /// A fresh database, set up like a real start (migrations + first organization).
    pub async fn with_config(config: AuthConfig) -> Self {
        let app = Self::with_db(config, test_db_unmigrated().await);
        app.auth.setup().await.expect("setup");
        app
    }

    /// A new app on an existing database, e.g. to change the configuration mid-test.
    pub fn with_db(config: AuthConfig, db: DatabaseConnection) -> Self {
        let mail_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("mail")
            .join(test_slug());
        let _ = std::fs::remove_dir_all(&mail_dir);
        let clock = FakeClock::at_system_time();
        let auth = Auth::new(config, db, FileMailer::new(&mail_dir)).with_clock(clock.clone());
        let app = Router::new()
            .route("/hello", axum::routing::get(|| async { "hello" }))
            .merge(app_routes())
            // route_layer: the layer runs after routing, so it also sees path parameters.
            .route_layer(mild_auth::layer(&auth))
            .merge(mild_auth::router(&auth));
        Self {
            app,
            auth,
            mail_dir,
            clock,
        }
    }

    pub fn db(&self) -> &DatabaseConnection {
        self.auth.db()
    }

    pub async fn request(&self, request: Request<Body>) -> TestResponse {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let json = serde_json::from_str(&text).unwrap_or(Value::Null);
        TestResponse {
            status,
            headers,
            text,
            json,
        }
    }

    /// POSTs `body` as JSON, with the session cookie when `session` is given.
    pub async fn post(&self, path: &str, body: Value, session: Option<&str>) -> TestResponse {
        self.request(Self::json_request(path, body, session)).await
    }

    /// POSTs `body` as JSON from the client address `ip`, like a server started with
    /// `into_make_service_with_connect_info`.
    pub async fn post_from(&self, ip: &str, path: &str, body: Value) -> TestResponse {
        let mut request = Self::json_request(path, body, None);
        let addr = SocketAddr::new(ip.parse::<IpAddr>().unwrap(), 40000);
        request.extensions_mut().insert(ConnectInfo(addr));
        self.request(request).await
    }

    /// POSTs `body` as JSON over a connection from `peer` (a proxy, say) that sends the
    /// `X-Forwarded-For` header `forwarded_for`.
    pub async fn post_via(
        &self,
        peer: &str,
        forwarded_for: &str,
        path: &str,
        body: Value,
    ) -> TestResponse {
        let mut request = Self::json_request(path, body, None);
        let addr = SocketAddr::new(peer.parse::<IpAddr>().unwrap(), 40000);
        request.extensions_mut().insert(ConnectInfo(addr));
        request
            .headers_mut()
            .insert("x-forwarded-for", forwarded_for.parse().unwrap());
        self.request(request).await
    }

    pub async fn get(&self, uri: &str, session: Option<&str>) -> TestResponse {
        let mut request = Request::get(uri);
        if let Some(token) = session {
            request = request.header(header::COOKIE, format!("mild_session={token}"));
        }
        self.request(request.body(Body::empty()).unwrap()).await
    }

    fn json_request(path: &str, body: Value, session: Option<&str>) -> Request<Body> {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = session {
            request = request.header(header::COOKIE, format!("theme=dark; mild_session={token}"));
        }
        request.body(Body::from(body.to_string())).unwrap()
    }

    /// A request to the operator routes (`admin_router`) with the test admin token.
    pub async fn admin(&self, method: Method, uri: &str, body: Option<Value>) -> TestResponse {
        let app = self.app.clone().merge(mild_auth::admin_router(&self.auth));
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"));
        let body = match body {
            Some(json) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let response = app.oneshot(request.body(body).unwrap()).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let json = serde_json::from_str(&text).unwrap_or(Value::Null);
        TestResponse {
            status,
            headers,
            text,
            json,
        }
    }

    /// A request with `Authorization: Bearer <token>` (an access token or an API key) and
    /// extra `headers`.
    pub async fn bearer(
        &self,
        method: Method,
        uri: &str,
        token: &str,
        body: Option<Value>,
        headers: &[(&str, &str)],
    ) -> TestResponse {
        self.bearer_from(None, method, uri, token, body, headers)
            .await
    }

    /// [`bearer`](Self::bearer) from the client address `ip`.
    pub async fn bearer_from(
        &self,
        ip: Option<&str>,
        method: Method,
        uri: &str,
        token: &str,
        body: Option<Value>,
        headers: &[(&str, &str)],
    ) -> TestResponse {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let body = match body {
            Some(json) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let mut request = request.body(body).unwrap();
        if let Some(ip) = ip {
            let addr = SocketAddr::new(ip.parse::<IpAddr>().unwrap(), 40000);
            request.extensions_mut().insert(ConnectInfo(addr));
        }
        self.request(request).await
    }

    /// Security log events of `kind` (every kind when `None`), newest first.
    pub async fn security_events(
        &self,
        kind: Option<&str>,
    ) -> Vec<mild_auth::security::SecurityEvent> {
        let filter = mild_auth::security::EventFilter {
            kind: kind.map(str::to_owned),
            limit: Some(1000),
            ..Default::default()
        };
        mild_auth::security::list(&self.auth, &filter)
            .await
            .unwrap()
    }

    /// All mails written so far, oldest first.
    pub fn mails(&self) -> Vec<Mail> {
        let Ok(entries) = std::fs::read_dir(&self.mail_dir) else {
            return Vec::new();
        };
        let mut files: Vec<PathBuf> = entries
            .map(|e| e.unwrap().path())
            .filter(|path| path.extension().is_some_and(|e| e == "eml"))
            .collect();
        files.sort();
        files
            .iter()
            .map(|file| {
                let raw = std::fs::read_to_string(file).unwrap();
                let (head, body) = raw.split_once("\r\n\r\n").expect("headers and body");
                let header = |name: &str| {
                    head.split("\r\n")
                        .find_map(|line| line.strip_prefix(&format!("{name}: ")))
                        .unwrap_or_default()
                        .to_owned()
                };
                Mail {
                    to: header("To"),
                    subject: header("Subject"),
                    body: body.replace("\r\n", "\n"),
                }
            })
            .collect()
    }

    pub fn last_mail(&self) -> Mail {
        self.mails().pop().expect("a mail was sent")
    }

    pub async fn sign_up(&self, email: &str, password: &str) -> TestResponse {
        self.post(
            "/auth/sign-up",
            serde_json::json!({ "email": email, "password": password }),
            None,
        )
        .await
    }

    pub async fn verify(&self, token: &str) -> TestResponse {
        self.post(
            "/auth/verify-email",
            serde_json::json!({ "token": token }),
            None,
        )
        .await
    }

    pub async fn sign_in(
        &self,
        email: &str,
        password: &str,
        session: Option<&str>,
    ) -> TestResponse {
        self.post(
            "/auth/sign-in",
            serde_json::json!({ "email": email, "password": password }),
            session,
        )
        .await
    }

    pub async fn sign_out(&self, session: Option<&str>) -> TestResponse {
        self.post("/auth/sign-out", serde_json::json!({}), session)
            .await
    }

    /// Signs up and follows the verification link.
    pub async fn sign_up_verified(&self, email: &str, password: &str) {
        assert_eq!(
            self.sign_up(email, password).await.status,
            StatusCode::ACCEPTED
        );
        let token = self.last_mail().token().expect("verification link");
        let response = self.verify(&token).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    }
}

/// `clock.now_plus(d)`: the fake clock's time plus `d`.
pub trait NowPlus {
    fn now_plus(&self, by: std::time::Duration) -> chrono::DateTime<chrono::Utc>;
    /// The fake clock's time.
    fn now_utc(&self) -> chrono::DateTime<chrono::Utc> {
        self.now_plus(std::time::Duration::ZERO)
    }
}

impl NowPlus for FakeClock {
    fn now_plus(&self, by: std::time::Duration) -> chrono::DateTime<chrono::Utc> {
        use mild_auth::clock::Clock;
        self.now() + chrono::Duration::from_std(by).unwrap()
    }
}

// -------------------------------------------------------------------------------------------
// App-owned routes, written the way an application would use mild-auth

mild_auth::permission!(pub BookingsCreate = "bookings:create");

#[derive(serde::Deserialize)]
pub struct CheckQuery {
    pub code: String,
}

/// Routes of "the app": scoped by organization and unit like the app's own tables would be.
pub fn app_routes() -> Router {
    use axum::extract::Query;
    use axum::routing::{get, post};
    use mild_auth::Principal;
    use mild_auth::permission::RequirePermission;
    use serde_json::json;

    let scope = |principal: &Principal| {
        json!({
            "organization_id": principal.organization_id(),
            "unit_id": principal.unit_id(),
            "user_id": principal.user.id,
            "permissions": principal.permissions,
        })
    };
    Router::new()
        .route(
            "/app/scope",
            get(move |principal: Principal| async move { axum::Json(scope(&principal)) }),
        )
        // The unit comes from the path.
        .route(
            "/app/units/{unit_id}/bookings",
            post(|principal: RequirePermission<BookingsCreate>| async move {
                axum::Json(json!({ "created_in": principal.unit_id() }))
            }),
        )
        // The unit comes from the x-unit-id header, or the member's own unit.
        .route(
            "/app/bookings",
            post(|principal: RequirePermission<BookingsCreate>| async move {
                axum::Json(json!({ "created_in": principal.unit_id() }))
            }),
        )
        // Any code known only at run time.
        .route(
            "/app/units/{unit_id}/check",
            get(
                |principal: Principal, Query(query): Query<CheckQuery>| async move {
                    principal
                        .require_permission(&query.code)
                        .map(|()| axum::Json(json!({ "allowed": query.code })))
                },
            ),
        )
        // Reads what the layer put into the request extensions, without an extractor.
        .route(
            "/app/principal",
            get(
                |axum::Extension(principal): axum::Extension<Principal>| async move {
                    axum::Json(json!({
                        "user": principal.user.email,
                        "organization": principal.organization.name,
                        "unit": principal.unit.name,
                        "permissions": principal.permissions,
                    }))
                },
            ),
        )
}

// -------------------------------------------------------------------------------------------
// A signed-in organization with branches, for permission tests

pub const FIXTURE_PASSWORD: &str = "Correct-Horse-9";

pub async fn signed_in(app: &TestApp, email: &str) -> String {
    app.sign_up_verified(email, FIXTURE_PASSWORD).await;
    let response = app.sign_in(email, FIXTURE_PASSWORD, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    response.session_token().unwrap()
}

pub async fn send(
    app: &TestApp,
    method: &str,
    uri: &str,
    session: &str,
    body: Option<Value>,
    unit: Option<&str>,
) -> TestResponse {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, format!("mild_session={session}"));
    if let Some(unit) = unit {
        request = request.header("x-unit-id", unit);
    }
    let body = match body {
        Some(json) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    app.request(request.body(body).unwrap()).await
}

pub fn id(response: &TestResponse) -> String {
    response.json["id"]
        .as_str()
        .unwrap_or_else(|| panic!("no id: {}", response.text))
        .to_owned()
}

/// An organization with Branch A and Branch B, its owner, and a staff member who has the
/// "Branch Staff" role (bookings:create, bookings:read) in Branch A.
pub struct Fixture {
    pub app: TestApp,
    pub org: String,
    pub head_office: String,
    pub branch_a: String,
    pub branch_b: String,
    pub owner: String,
    pub staff: String,
    pub staff_role: String,
}

pub async fn fixture() -> Fixture {
    let app = TestApp::new().await;
    let owner = signed_in(&app, "owner@example.com").await;
    let org = app.get("/auth/organizations", Some(&owner)).await.json["organizations"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let units = format!("/auth/organizations/{org}/units");
    let head_office = app.get(&units, Some(&owner)).await.json[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let branch_a = id(&app
        .post(
            &units,
            json!({ "name": "Branch A", "kind": "branch" }),
            Some(&owner),
        )
        .await);
    let branch_b = id(&app
        .post(
            &units,
            json!({ "name": "Branch B", "kind": "branch" }),
            Some(&owner),
        )
        .await);
    let role = app
        .post(
            &format!("/auth/organizations/{org}/roles"),
            json!({ "name": "Branch Staff", "permissions": ["bookings:create", "bookings:read"] }),
            Some(&owner),
        )
        .await;
    assert_eq!(role.status, StatusCode::CREATED, "{}", role.text);
    let staff_role = id(&role);

    app.sign_up_verified("staff@example.com", FIXTURE_PASSWORD)
        .await;
    let added = app
        .post(
            &format!("/auth/organizations/{org}/members"),
            json!({ "email": "staff@example.com", "role_id": staff_role, "unit_id": branch_a }),
            Some(&owner),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.text);
    let staff = app
        .sign_in("staff@example.com", FIXTURE_PASSWORD, None)
        .await
        .session_token()
        .unwrap();
    Fixture {
        app,
        org,
        head_office,
        branch_a,
        branch_b,
        owner,
        staff,
        staff_role,
    }
}
