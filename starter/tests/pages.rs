//! Every page of the starter, end to end: a browser-like client (cookies, redirects, forms)
//! against the whole app, on SQLite with the FileMailer.

use std::collections::BTreeMap;
use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt;

const BASE: &str = "http://localhost:3000";
const PASSWORD: &str = "Correct-Horse-9";
/// The browser's address and User-Agent, as the server sees them.
const IP: &str = "203.0.113.9";
const AGENT: &str = "StarterTest/1.0";

struct App {
    router: Router,
    mail_dir: PathBuf,
    /// The app's database (in memory: the same connection).
    db: sea_orm::DatabaseConnection,
}

async fn app(name: &str) -> App {
    let mail_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("starter-mail")
        .join(name);
    let _ = std::fs::remove_dir_all(&mail_dir);
    let mut config = starter::config(BASE);
    config.password = mild_auth::PasswordParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };
    config.encryption_key = Some(
        mild_auth::crypto::EncryptionKey::from_base64(
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
        )
        .unwrap(),
    );
    let db = mild_auth::db::connect("sqlite::memory:").await.unwrap();
    App {
        router: starter::app(config, db.clone(), mail_dir.clone())
            .await
            .unwrap(),
        mail_dir,
        db,
    }
}

impl App {
    fn browser(&self) -> Browser {
        Browser {
            router: self.router.clone(),
            cookies: BTreeMap::new(),
        }
    }

    /// The newest mail to `to`: (subject, body).
    fn mail_to(&self, to: &str) -> (String, String) {
        let mut files: Vec<PathBuf> = std::fs::read_dir(&self.mail_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        for file in files.iter().rev() {
            let raw = std::fs::read_to_string(file).unwrap();
            let (head, body) = raw.split_once("\r\n\r\n").unwrap();
            if head.contains(&format!("To: {to}\r\n")) {
                let subject = head
                    .split("\r\n")
                    .find_map(|l| l.strip_prefix("Subject: "))
                    .unwrap()
                    .to_owned();
                return (subject, body.replace("\r\n", "\n"));
            }
        }
        panic!("no mail to {to}");
    }
}

fn code_in(body: &str) -> String {
    body.split_whitespace()
        .find(|w| w.len() == 6 && w.bytes().all(|b| b.is_ascii_digit()))
        .expect("a code")
        .to_owned()
}

fn link_in(body: &str, path: &str) -> String {
    body.split_whitespace()
        .find(|w| w.contains(path))
        .expect("a link")
        .strip_prefix(BASE)
        .unwrap()
        .to_owned()
}

struct Page {
    status: StatusCode,
    location: Option<String>,
    headers: axum::http::HeaderMap,
    html: String,
}

impl Page {
    fn assert_has(&self, text: &str) -> &Self {
        assert!(
            self.html.contains(text),
            "{text:?} not on the page ({}):\n{}",
            self.status,
            self.html
        );
        self
    }

    fn assert_lacks(&self, text: &str) -> &Self {
        assert!(!self.html.contains(text), "{text:?} is on the page");
        self
    }

    fn redirect(&self) -> &str {
        assert_eq!(self.status, StatusCode::SEE_OTHER, "{}", self.html);
        self.location.as_deref().unwrap()
    }

    /// The value of `attr="..."` right after the first `marker` on the page.
    fn value_after(&self, marker: &str, attr: &str) -> String {
        let start = self
            .html
            .find(marker)
            .unwrap_or_else(|| panic!("{marker} missing"));
        let rest = &self.html[start..];
        let at = rest.find(&format!("{attr}=\"")).unwrap() + attr.len() + 2;
        rest[at..].split('"').next().unwrap().to_owned()
    }
}

/// Cookies and form posts like a browser on this site.
struct Browser {
    router: Router,
    cookies: BTreeMap<String, String>,
}

impl Browser {
    async fn send(&mut self, request: axum::http::request::Builder, body: Body) -> Page {
        let mut request = request
            .header(header::HOST, "localhost:3000")
            .header(header::USER_AGENT, AGENT)
            .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [203, 0, 113, 9],
                50000,
            ))));
        if !self.cookies.is_empty() {
            let cookie: Vec<String> = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            request = request.header(header::COOKIE, cookie.join("; "));
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        for set in response.headers().get_all(header::SET_COOKIE) {
            let set = set.to_str().unwrap();
            let (pair, attributes) = set.split_once(';').unwrap_or((set, ""));
            let (name, value) = pair.split_once('=').unwrap();
            if value.is_empty() || attributes.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
        let status = response.status();
        let headers = response.headers().clone();
        let location = headers
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_owned());
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 22)
            .await
            .unwrap();
        Page {
            status,
            location,
            headers,
            html: String::from_utf8(bytes.to_vec()).unwrap(),
        }
    }

    async fn get(&mut self, path: &str) -> Page {
        self.send(Request::get(path), Body::empty()).await
    }

    /// Posts a form from this site (`Origin` is the server).
    async fn post(&mut self, path: &str, fields: &[(&str, &str)]) -> Page {
        self.post_from(BASE, path, fields).await
    }

    async fn post_from(&mut self, origin: &str, path: &str, fields: &[(&str, &str)]) -> Page {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        self.send(
            Request::post(path)
                .header(header::ORIGIN, origin)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
            Body::from(body),
        )
        .await
    }

    /// Posts, then follows the redirect.
    async fn post_and_follow(&mut self, path: &str, fields: &[(&str, &str)]) -> Page {
        let posted = self.post(path, fields).await;
        let location = posted.redirect().to_owned();
        self.get(&location).await
    }

    fn signed_in(&self) -> bool {
        self.cookies.contains_key("mild_session")
    }
}

/// Signs up through the pages and follows the link in the mail.
async fn sign_up_verified(app: &App, email: &str, name: &str) -> Browser {
    let mut browser = app.browser();
    browser
        .post(
            "/sign-up",
            &[("email", email), ("password", PASSWORD), ("name", name)],
        )
        .await
        .assert_has("Check your inbox");
    let (subject, body) = app.mail_to(email);
    assert_eq!(subject, "Confirm your email address");
    let link = link_in(&body, "/verify-email?token=");
    let page = browser.get(&link).await;
    page.assert_has("Confirm my email address");
    let token = page.value_after("name=token", "value");
    browser
        .post_and_follow("/verify-email", &[("token", &token)])
        .await
        .assert_has("Your email address is confirmed");
    browser
}

async fn signed_in(app: &App, email: &str, name: &str) -> Browser {
    let mut browser = sign_up_verified(app, email, name).await;
    let page = browser
        .post("/sign-in", &[("email", email), ("password", PASSWORD)])
        .await;
    assert_eq!(page.redirect(), "/profile");
    assert!(browser.signed_in());
    browser
}

// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn sign_up_verify_sign_in_profile_and_sign_out() {
    let app = app("account").await;
    let mut browser = app.browser();
    browser.get("/").await.assert_has("Create an account");
    browser.get("/sign-up").await.assert_has("<form");

    // The library's validation, shown next to the form; the email stays filled in.
    browser
        .post(
            "/sign-up",
            &[("email", "owner@example.com"), ("password", "short")],
        )
        .await
        .assert_has("Some fields are invalid")
        .assert_has("must be 8 to 128 characters")
        .assert_has("value=\"owner@example.com\"");

    let mut owner = sign_up_verified(&app, "owner@example.com", "<b>Olivia</b>").await;
    let wrong = owner
        .post(
            "/sign-in",
            &[
                ("email", "owner@example.com"),
                ("password", "Wrong-Horse-9"),
            ],
        )
        .await;
    wrong.assert_has("The email or password is incorrect.");
    assert!(!owner.signed_in());

    let page = owner
        .post(
            "/sign-in",
            &[("email", "owner@example.com"), ("password", PASSWORD)],
        )
        .await;
    assert_eq!(page.redirect(), "/profile");
    let profile = owner.get("/profile").await;
    profile
        .assert_has("owner@example.com")
        .assert_has("&lt;b&gt;Olivia&lt;/b&gt;")
        .assert_lacks("<b>Olivia</b>")
        .assert_has("My Organization")
        .assert_has("Owner")
        .assert_has("<code>*:*</code>");
    assert_eq!(profile.headers[header::CACHE_CONTROL], "no-store");
    assert!(
        profile.headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
    // Signed in, the home and sign-in pages lead to the profile.
    assert_eq!(owner.get("/").await.redirect(), "/profile");
    assert_eq!(owner.get("/sign-in").await.redirect(), "/profile");

    owner
        .post_and_follow("/sign-out", &[])
        .await
        .assert_has("You are signed out.");
    assert!(!owner.signed_in());
    assert_eq!(
        owner.get("/profile").await.redirect(),
        "/sign-in?return_to=%2Fprofile"
    );
    // A used verification link shows the library's answer.
    let (_, body) = app.mail_to("owner@example.com");
    let token = link_in(&body, "/verify-email?token=");
    let token = token.split("token=").nth(1).unwrap();
    owner
        .post("/verify-email", &[("token", token)])
        .await
        .assert_has("This link is invalid or has expired.");
}

#[tokio::test]
async fn forms_from_other_sites_are_refused() {
    let app = app("csrf").await;
    let _owner = sign_up_verified(&app, "owner@example.com", "").await;
    let mut attacker = app.browser();
    let page = attacker
        .post_from(
            "http://evil.example",
            "/sign-in",
            &[("email", "owner@example.com"), ("password", PASSWORD)],
        )
        .await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(!attacker.signed_in());
}

#[tokio::test]
async fn sign_in_returns_only_to_this_site() {
    let app = app("return").await;
    let mut browser = sign_up_verified(&app, "owner@example.com", "").await;
    let form = browser
        .get("/sign-in?return_to=https://evil.example/x")
        .await;
    assert_eq!(form.value_after("name=return_to", "value"), "/profile");
    let authorize = format!("{BASE}/oauth/authorize?client_id=x");
    let page = browser
        .post(
            "/sign-in",
            &[
                ("email", "owner@example.com"),
                ("password", PASSWORD),
                ("return_to", &authorize),
            ],
        )
        .await;
    assert_eq!(page.redirect(), "/oauth/authorize?client_id=x");
}

#[tokio::test]
async fn email_code_and_magic_link() {
    let app = app("codes").await;
    drop(sign_up_verified(&app, "alice@example.com", "Alice").await);

    let mut browser = app.browser();
    browser
        .get("/email-code")
        .await
        .assert_has("Email me a code");
    let page = browser
        .post("/email-code/request", &[("email", "alice@example.com")])
        .await;
    page.assert_has("a mail is on its way")
        .assert_has("Enter your code");
    let (subject, body) = app.mail_to("alice@example.com");
    assert_eq!(subject, "Your sign-in code");
    let code = code_in(&body);
    let wrong = if code == "000000" { "111111" } else { "000000" };
    browser
        .post(
            "/email-code/verify",
            &[("email", "alice@example.com"), ("code", wrong)],
        )
        .await
        .assert_has("The code is incorrect or has expired.");
    let page = browser
        .post(
            "/email-code/verify",
            &[("email", "alice@example.com"), ("code", &code)],
        )
        .await;
    assert_eq!(page.redirect(), "/profile");
    browser
        .get("/profile")
        .await
        .assert_has("alice@example.com");

    // The magic link opens the library's own page, whose button signs in.
    let mut other = app.browser();
    other
        .post("/email-code/link", &[("email", "alice@example.com")])
        .await
        .assert_has("Check your inbox");
    let (subject, body) = app.mail_to("alice@example.com");
    assert_eq!(subject, "Your sign-in link");
    let link = link_in(&body, "/auth/magic-link/verify?token=");
    let page = other.get(&link).await;
    page.assert_has("<button");
    let token = link.split("token=").nth(1).unwrap();
    let signed = other
        .post("/auth/magic-link/verify", &[("token", token)])
        .await;
    assert_eq!(signed.redirect(), "/profile");
    other.get("/profile").await.assert_has("alice@example.com");
}

#[tokio::test]
async fn reset_password() {
    let app = app("reset").await;
    drop(sign_up_verified(&app, "alice@example.com", "").await);
    let mut browser = app.browser();
    browser
        .get("/reset-password")
        .await
        .assert_has("Email me a reset code");
    browser
        .post("/reset-password/request", &[("email", "alice@example.com")])
        .await
        .assert_has("Choose a new password");
    let (subject, body) = app.mail_to("alice@example.com");
    assert_eq!(subject, "Your password reset code");
    let code = code_in(&body);
    browser
        .post(
            "/reset-password/confirm",
            &[
                ("email", "alice@example.com"),
                ("code", &code),
                ("new_password", "weak"),
            ],
        )
        .await
        .assert_has("Some fields are invalid");
    let done = browser
        .post(
            "/reset-password/confirm",
            &[
                ("email", "alice@example.com"),
                ("code", &code),
                ("new_password", "New-Horse-10!"),
            ],
        )
        .await;
    assert_eq!(done.redirect(), "/sign-in?notice=password_reset");
    let page = browser
        .post(
            "/sign-in",
            &[
                ("email", "alice@example.com"),
                ("password", "New-Horse-10!"),
            ],
        )
        .await;
    assert_eq!(page.redirect(), "/profile");
}

#[tokio::test]
async fn units_roles_and_users() {
    let app = app("organization").await;
    let mut owner = signed_in(&app, "owner@example.com", "Owner").await;

    // Units.
    owner
        .post_and_follow("/units", &[("name", "Branch A"), ("kind", "branch")])
        .await
        .assert_has("Unit created.")
        .assert_has("Branch A")
        .assert_has("Head Office");
    owner
        .post("/units", &[("name", "Branch A"), ("kind", "branch")])
        .await
        .assert_has("value=\"Branch A\"")
        .assert_has("problem");

    // Roles: create, a bad code, edit.
    let roles = owner
        .post_and_follow(
            "/roles",
            &[
                ("name", "Branch Staff"),
                ("permissions", "bookings:create, bookings:read"),
            ],
        )
        .await;
    roles
        .assert_has("Role created.")
        .assert_has("<code>bookings:create</code> <code>bookings:read</code>")
        .assert_has("the owner role cannot be changed");
    let role_id = roles.value_after("<summary>Edit</summary>", "action");
    let role_id = role_id.strip_prefix("/roles/").unwrap().to_owned();
    owner
        .post(
            "/roles",
            &[("name", "Broken"), ("permissions", "Not A Code")],
        )
        .await
        .assert_has("Some fields are invalid")
        .assert_has("value=\"Broken\"");
    owner
        .post_and_follow(
            &format!("/roles/{role_id}"),
            &[("name", "Branch Staff"), ("permissions", "bookings:read")],
        )
        .await
        .assert_has("Role updated.")
        .assert_lacks("<code>bookings:create</code>");

    // Users: someone signs up, has no organization, and is added by the owner.
    let mut staff = signed_in(&app, "staff@example.com", "Staff").await;
    staff
        .get("/users")
        .await
        .assert_has("You do not belong to an organization yet");
    let users = owner.get("/users").await;
    users.assert_has("owner@example.com").assert_has(">you<");
    // The id of the option labelled "Branch A": <option value="ID">Branch A</option>
    let branch_a = {
        let at = users.html.find(">Branch A</option>").unwrap();
        let head = &users.html[..at];
        let start = head.rfind("value=\"").unwrap() + "value=\"".len();
        head[start..].split('"').next().unwrap().to_owned()
    };
    owner
        .post(
            "/users",
            &[
                ("email", "nobody@example.com"),
                ("role_id", ""),
                ("unit_id", ""),
            ],
        )
        .await
        .assert_has("No account with this email address");
    owner
        .post_and_follow(
            "/users",
            &[
                ("email", "staff@example.com"),
                ("role_id", &role_id),
                ("unit_id", &branch_a),
            ],
        )
        .await
        .assert_has("Member added.")
        .assert_has("staff@example.com")
        .assert_has("Branch Staff");
    let profile = staff.get("/profile").await;
    profile
        .assert_has("Branch Staff")
        .assert_has("Branch A")
        .assert_has("<code>bookings:read</code>");
    // The staff role cannot read members.
    staff.get("/users").await.assert_has("members:read");

    // Change the member's role, then remove them.
    let users = owner.get("/users").await;
    let staff_id = users
        .value_after("<td>staff@example.com</td>", "action")
        .strip_prefix("/users/")
        .unwrap()
        .to_owned();
    let manager = owner
        .post_and_follow(
            "/roles",
            &[
                ("name", "Manager"),
                ("permissions", "bookings:* members:read"),
            ],
        )
        .await;
    let manager_id = {
        let at = manager.html.find("<td>Manager</td>").unwrap();
        let rest = &manager.html[at..];
        let start = rest.find("action=\"/roles/").unwrap() + "action=\"/roles/".len();
        rest[start..].split('"').next().unwrap().to_owned()
    };
    owner
        .post_and_follow(
            &format!("/users/{staff_id}"),
            &[("role_id", &manager_id), ("unit_id", &branch_a)],
        )
        .await
        .assert_has("Member updated.");
    staff
        .get("/users")
        .await
        .assert_has("owner@example.com")
        .assert_lacks("members:read");
    owner
        .post_and_follow(&format!("/users/{staff_id}/remove"), &[])
        .await
        .assert_has("Member removed.")
        .assert_lacks("staff@example.com");
    staff
        .get("/profile")
        .await
        .assert_has("You do not belong to an organization yet");
}

#[tokio::test]
async fn the_mail_page_lists_mails_with_links() {
    let app = app("mailpage").await;
    let mut browser = app.browser();
    browser.get("/mail").await.assert_has("No mail yet.");
    browser
        .post(
            "/sign-up",
            &[("email", "alice@example.com"), ("password", PASSWORD)],
        )
        .await;
    browser
        .get("/mail")
        .await
        .assert_has("Confirm your email address")
        .assert_has("<a href=\"http://localhost:3000/verify-email?token=");
}

#[cfg(feature = "totp")]
#[tokio::test]
async fn authenticator_app_codes() {
    use totp_rs::{Algorithm, Builder, Secret};

    let app = app("totp").await;
    let mut browser = signed_in(&app, "alice@example.com", "").await;
    browser.get("/profile").await.assert_has("Set up");
    let page = browser.post("/profile/totp/enroll", &[]).await;
    page.assert_has("recovery codes")
        .assert_has("otpauth://totp/");
    let secret = {
        let marker = "letter-spacing:.1em\">";
        let at = page.html.find(marker).unwrap() + marker.len();
        page.html[at..].split('<').next().unwrap().to_owned()
    };
    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_secret(Secret::try_from_base32(&secret).unwrap().to_vec())
        .with_account_name("x")
        .build_noncompliant();
    browser
        .post("/profile/totp/confirm", &[("code", "000000")])
        .await
        .assert_has("problem");
    let code = totp
        .generate(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .to_string();
    browser
        .post_and_follow("/profile/totp/confirm", &[("code", &code)])
        .await
        .assert_has("Authenticator app codes are on.");

    browser.post("/sign-out", &[]).await;
    let step = browser
        .post(
            "/sign-in",
            &[("email", "alice@example.com"), ("password", PASSWORD)],
        )
        .await;
    step.assert_has("Authenticator code");
    assert!(!browser.signed_in());
    let mfa = step.value_after("name=mfa_token", "value");
    browser
        .post(
            "/sign-in/totp",
            &[
                ("mfa_token", &mfa),
                ("code", "000000"),
                ("return_to", "/profile"),
            ],
        )
        .await
        .assert_has("Authenticator code")
        .assert_has("problem");
    // The code just used to confirm is spent: use a recovery code.
    let recovery = {
        let at = page.html.find("<li><code>").unwrap() + "<li><code>".len();
        page.html[at..].split('<').next().unwrap().to_owned()
    };
    let signed = browser
        .post(
            "/sign-in/totp",
            &[
                ("mfa_token", &mfa),
                ("recovery_code", &recovery),
                ("return_to", "/profile"),
            ],
        )
        .await;
    assert_eq!(signed.redirect(), "/profile");
    assert!(browser.signed_in());

    let second_recovery = {
        let html = &page.html;
        let first = html.find("<li><code>").unwrap() + 1;
        let at = html[first..].find("<li><code>").unwrap() + first + "<li><code>".len();
        html[at..].split('<').next().unwrap().to_owned()
    };
    browser
        .post_and_follow(
            "/profile/totp/disable",
            &[("recovery_code", &second_recovery)],
        )
        .await
        .assert_has("Authenticator app codes are off.");
}

#[cfg(feature = "multi-org")]
#[tokio::test]
async fn several_organizations() {
    let app = app("multiorg").await;
    let mut browser = signed_in(&app, "owner@example.com", "").await;
    browser
        .get("/profile")
        .await
        .assert_has("Your organizations")
        .assert_has("My Organization");
    browser
        .post_and_follow(
            "/organizations",
            &[("name", "Second Company"), ("slug", "second-company")],
        )
        .await
        .assert_has("Organization created")
        .assert_has("· Second Company");
    browser
        .post(
            "/organizations",
            &[("name", "Again"), ("slug", "second-company")],
        )
        .await
        .assert_has("problem");
    let profile = browser.get("/profile").await;
    let first = profile.value_after("name=organization_id", "value");
    browser
        .post_and_follow("/organizations/switch", &[("organization_id", &first)])
        .await
        .assert_has("Current organization changed.")
        .assert_has("· My Organization");
}

#[tokio::test]
async fn the_library_sees_the_browser_address_and_user_agent() {
    use mild_auth::entity::security_event;
    use sea_orm::EntityTrait;

    let app = app("client").await;
    let mut browser = sign_up_verified(&app, "alice@example.com", "").await;
    browser
        .post(
            "/sign-in",
            &[
                ("email", "alice@example.com"),
                ("password", "Wrong-Horse-77!"),
            ],
        )
        .await
        .assert_has("The email or password is incorrect.");
    let events = security_event::Entity::find().all(&app.db).await.unwrap();
    let failed = events
        .iter()
        .find(|e| e.kind == "sign_in_failed")
        .expect("the failed sign-in is logged");
    assert_eq!(failed.ip.as_deref(), Some(IP));
    assert_eq!(failed.user_agent.as_deref(), Some(AGENT));
    assert!(!format!("{events:?}").contains("Wrong-Horse-77!"));
}
