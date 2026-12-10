//! The documentation says what the code does: these tests compare the tables and examples of
//! `README.md` and `docs/` with the code, so a change on either side that is not made on the
//! other fails here. (The Rust examples in the documentation run as doc tests; the shell
//! examples are run by `scripts/check-docs.sh`.)

use std::collections::BTreeSet;
use std::path::Path;

use sea_orm::{ConnectionTrait, Statement};

fn read(relative: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The rows of the first markdown table after `heading` (a line of the document), as cells
/// without surrounding spaces and backticks.
fn table_after(doc: &str, heading: &str) -> Vec<Vec<String>> {
    let start = doc
        .find(heading)
        .unwrap_or_else(|| panic!("{heading:?} not found"));
    doc[start..]
        .lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .skip(2) // header and separator
        .map(|line| {
            line.trim()
                .trim_matches('|')
                .split('|')
                .map(|cell| cell.trim().trim_matches('`').to_owned())
                .collect()
        })
        .collect()
}

fn column(rows: &[Vec<String>], index: usize) -> BTreeSet<String> {
    rows.iter().map(|row| row[index].clone()).collect()
}

/// Every `METHOD path` of an OpenAPI document.
fn operations(doc: utoipa::openapi::OpenApi) -> BTreeSet<String> {
    let json = serde_json::to_value(doc).unwrap();
    json["paths"]
        .as_object()
        .unwrap()
        .iter()
        .flat_map(|(path, ops)| {
            ops.as_object()
                .unwrap()
                .keys()
                .map(move |method| format!("{} {path}", method.to_uppercase()))
        })
        .collect()
}

fn feature_on(name: &str) -> bool {
    match name {
        "" => true,
        "totp" => cfg!(feature = "totp"),
        "passkey" => cfg!(feature = "passkey"),
        "social" => cfg!(feature = "social"),
        "oidc" => cfg!(feature = "oidc"),
        "multi-org" => cfg!(feature = "multi-org"),
        other => panic!("unknown feature {other:?} in the documentation"),
    }
}

#[test]
fn the_readme_quick_start_is_the_quickstart_example() {
    let readme = read("README.md");
    let example = read("examples/quickstart.rs");
    let start = readme.find("```rust,no_run\n").unwrap() + "```rust,no_run\n".len();
    let end = start + readme[start..].find("```").unwrap();
    assert_eq!(readme[start..end].trim(), example.trim());
}

#[test]
fn the_readme_lists_every_feature_of_cargo_toml() {
    let readme = read("README.md");
    let documented = column(&table_after(&readme, "## Features"), 0);
    let manifest: BTreeSet<String> = read("Cargo.toml")
        .split("[features]")
        .nth(1)
        .unwrap()
        .lines()
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .filter_map(|line| line.split_once('=').map(|(name, _)| name.trim().to_owned()))
        .filter(|name| !name.is_empty() && !name.starts_with('#') && name != "default")
        .collect();
    assert_eq!(documented, manifest);
}

#[test]
fn the_http_api_page_lists_every_route() {
    let doc = read("docs/http-api.md");
    let rows = table_after(&doc, "## Routes");
    let documented: BTreeSet<String> = rows
        .iter()
        .filter(|row| feature_on(&row[2]))
        .map(|row| format!("{} {}", row[0], row[1]))
        .collect();
    assert_eq!(documented, operations(mild_auth::openapi()));
}

#[test]
fn the_operations_page_lists_every_operator_route() {
    let doc = read("docs/operations.md");
    let documented: BTreeSet<String> = table_after(&doc, "## The operator routes")
        .iter()
        .filter(|row| !row[1].contains("feature `oidc`") || cfg!(feature = "oidc"))
        .map(|row| row[0].clone())
        .collect();
    assert_eq!(documented, operations(mild_auth::admin_openapi()));
}

#[test]
fn the_configuration_page_lists_every_setting() {
    let doc = read("docs/configuration.md");
    let rows = table_after(&doc, "## Every setting");
    let documented: BTreeSet<String> = rows
        .iter()
        .filter(|row| {
            let feature = row[2]
                .split("(feature ")
                .nth(1)
                .map(|rest| rest.trim_start_matches('`').split('`').next().unwrap())
                .unwrap_or("");
            feature_on(feature)
        })
        .map(|row| row[0].clone())
        .collect();
    // Pretty Debug prints each field on its own line, indented by four spaces.
    let debug = format!("{:#?}", mild_auth::AuthConfig::new());
    let fields: BTreeSet<String> = debug
        .lines()
        .filter_map(|line| line.strip_prefix("    "))
        .filter(|line| !line.starts_with(' '))
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.to_owned()))
        .collect();
    assert_eq!(documented, fields);
}

#[test]
fn the_configuration_page_lists_every_environment_variable() {
    let doc = read("docs/configuration.md");
    let documented: BTreeSet<String> = table_after(&doc, "## Environment variables")
        .iter()
        .flat_map(|row| {
            row[0]
                .split(',')
                .map(|name| name.trim().trim_matches('`').to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    // Every variable named in the code...
    let mut in_code = BTreeSet::new();
    for entry in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "rs") {
            let source = std::fs::read_to_string(&path).unwrap();
            for piece in source.split('"').skip(1).step_by(2) {
                if piece == "DATABASE_URL"
                    || (piece.starts_with("MILD_")
                        && piece.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
                {
                    in_code.insert(piece.to_owned());
                }
            }
        }
    }
    // ...plus the ones built with format! for the social providers.
    for provider in ["GOOGLE", "GITHUB"] {
        for part in ["CLIENT_ID", "CLIENT_SECRET"] {
            in_code.insert(format!("MILD_{provider}_{part}"));
        }
    }
    assert_eq!(documented, in_code);
}

#[test]
fn the_organizations_page_lists_the_built_in_permission_codes() {
    let doc = read("docs/organizations.md");
    let documented = column(&table_after(&doc, "mild-auth's own routes check these"), 0);
    let in_code: BTreeSet<String> = read("src/permission.rs")
        .lines()
        .filter(|line| line.starts_with("pub const ") && line.contains(": &str = \""))
        .map(|line| line.split('"').nth(1).unwrap().to_owned())
        .filter(|code| code.contains(':') && code != mild_auth::permission::ALL)
        .collect();
    assert_eq!(documented, in_code);
}

#[test]
fn the_security_page_lists_every_kind_of_event() {
    use mild_auth::security::kind;
    let doc = read("docs/security.md");
    let documented: BTreeSet<String> = table_after(&doc, "## The security log")
        .iter()
        .flat_map(|row| {
            row[0]
                .split(',')
                .map(|k| k.trim().trim_matches('`').to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    let in_code: BTreeSet<String> = [
        kind::SIGN_IN,
        kind::SIGN_IN_FAILED,
        kind::LOCKOUT,
        kind::ROLE_CHANGED,
        kind::API_KEY_CREATED,
        kind::API_KEY_REVOKED,
        kind::API_KEY_USED,
        kind::API_KEY_FAILED,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(documented, in_code);
    assert_eq!(
        read("src/security.rs").matches("    pub const ").count(),
        in_code.len(),
        "a kind was added to security::kind: add it here and to docs/security.md"
    );
}

#[test]
fn every_documented_error_code_exists() {
    let doc = read("docs/http-api.md");
    let rows = table_after(&doc, "## Errors");
    assert!(rows.len() > 10);
    let mut sources = String::new();
    for dir in ["src", "src/routes"] {
        for entry in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(dir)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "rs") {
                sources.push_str(&std::fs::read_to_string(path).unwrap());
            }
        }
    }
    for row in rows {
        let code = &row[0];
        assert!(
            sources.contains(&format!("\"{code}\"")),
            "{code} is not an error code"
        );
        let status: u16 = row[1].parse().unwrap();
        let name = axum::http::StatusCode::from_u16(status)
            .unwrap()
            .canonical_reason()
            .unwrap()
            .to_uppercase()
            .replace([' ', '-'], "_")
            .replace("CONTENT_TOO_LARGE", "PAYLOAD_TOO_LARGE");
        // The status is named just before the code: `ApiError::new(StatusCode::X, "code", ...)`.
        let expected = format!("StatusCode::{name},");
        let found = sources
            .match_indices(&format!("\"{code}\""))
            .any(|(at, _)| {
                let mut from = at.saturating_sub(120);
                while !sources.is_char_boundary(from) {
                    from -= 1;
                }
                sources[from..at].contains(&expected)
            });
        assert!(
            found || code == "internal_error" || code == "invalid_json",
            "{code}: not answered with {status} {name}"
        );
    }
}

#[tokio::test]
async fn the_architecture_page_lists_every_table() {
    let db = mild_auth::db::connect("sqlite::memory:").await.unwrap();
    <mild_auth::Migrator as sea_orm_migration::MigratorTrait>::up(&db, None)
        .await
        .unwrap();
    let backend = db.get_database_backend();
    let tables: BTreeSet<String> = db
        .query_all(Statement::from_string(
            backend,
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        ))
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get::<String>("", "name").unwrap())
        .collect();
    let doc = read("docs/architecture.md");
    assert_eq!(column(&table_after(&doc, "## The tables"), 0), tables);
}

#[test]
fn the_architecture_page_lists_every_public_module() {
    let doc = read("docs/architecture.md");
    let modules = table_after(&doc, "## The modules");
    let documented = modules
        .iter()
        .map(|row| row[0].clone())
        .collect::<Vec<_>>()
        .join(" ");
    for line in read("src/lib.rs").lines() {
        if let Some(rest) = line.strip_prefix("pub mod ") {
            let name = rest.trim_end_matches(';');
            assert!(
                documented.contains(&format!("[{name}]")) || documented.contains(name),
                "module {name} is not in docs/architecture.md"
            );
        }
    }
}
