//! The keyring: secrets encrypted with data keys, data keys encrypted with the key-encryption
//! key (`MILD_ENCRYPTION_KEY`).
//!
//! Done criterion: rotating the data key re-encrypts the secrets without downtime: sign-ins and
//! token requests keep working between batches and while the re-encryption runs.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::http::{Method, StatusCode};
use common::{Fixture, TestApp, fixture, send, test_config, test_encryption_key};
use mild_auth::crypto::EncryptionKey;
use mild_auth::entity::{credential, data_key, flow_state, signing_key};
use mild_auth::keyring::{self, data_key_of};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, QueryOrder, Set};
use serde_json::json;
use uuid::Uuid;

/// Every sealed secret in the database: (what, sealed value).
async fn secrets(app: &TestApp) -> Vec<(String, String)> {
    let db = app.db();
    let mut all = Vec::new();
    for key in signing_key::Entity::find().all(db).await.unwrap() {
        all.push((format!("signing key {}", key.kid), key.private_key));
    }
    for row in credential::Entity::find()
        .filter(credential::Column::Kind.eq("totp"))
        .all(db)
        .await
        .unwrap()
    {
        all.push((format!("totp secret {}", row.id), row.secret_hash));
    }
    for row in flow_state::Entity::find()
        .filter(flow_state::Column::Kind.eq("totp_enrollment"))
        .all(db)
        .await
        .unwrap()
    {
        all.push((format!("pending enrolment {}", row.id), row.data));
    }
    all
}

async fn data_keys(app: &TestApp) -> Vec<data_key::Model> {
    data_key::Entity::find()
        .order_by_asc(data_key::Column::CreatedAt)
        .order_by_asc(data_key::Column::Id)
        .all(app.db())
        .await
        .unwrap()
}

/// Normal use that needs the signing key: a token from the session, used as a bearer token,
/// and the JWKS. `Err` describes what failed.
async fn use_tokens(f: &Fixture) -> Result<(), String> {
    let token = send(
        &f.app,
        "POST",
        "/auth/token",
        &f.staff,
        Some(json!({ "grant_type": "session" })),
        None,
    )
    .await;
    if token.status != StatusCode::OK {
        return Err(format!("token: {} {}", token.status, token.text));
    }
    let access = token.json["access_token"].as_str().unwrap();
    let scope = f
        .app
        .bearer(Method::GET, "/app/scope", access, None, &[])
        .await;
    if scope.status != StatusCode::OK {
        return Err(format!("bearer: {} {}", scope.status, scope.text));
    }
    let jwks = f.app.get("/.well-known/jwks.json", None).await;
    if jwks.status != StatusCode::OK || jwks.json["keys"].as_array().is_none_or(Vec::is_empty) {
        return Err(format!("jwks: {} {}", jwks.status, jwks.text));
    }
    Ok(())
}

/// Several signing keys (each rotation keeps the previous one published for the grace period).
async fn signing_keys(f: &Fixture, count: usize) {
    for _ in 0..count {
        let created = f.app.admin(Method::POST, "/admin/signing-keys", None).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    }
}

#[cfg(feature = "totp")]
mod totp_users {
    use axum::http::StatusCode;
    use mild_auth::clock::Clock;
    use serde_json::json;
    use totp_rs::{Algorithm, Builder, Secret};

    use crate::common::{FIXTURE_PASSWORD, TestApp};

    pub struct TotpUser {
        pub email: String,
        pub secret: Vec<u8>,
    }

    pub fn code(app: &TestApp, secret: &[u8]) -> String {
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_secret(secret.to_vec())
            .with_account_name("x")
            .build_noncompliant()
            .generate(app.clock.now().timestamp() as u64)
            .to_string()
    }

    /// Starts an enrolment; returns the session and the secret (not confirmed yet).
    pub async fn start(app: &TestApp, email: &str) -> (String, Vec<u8>) {
        app.sign_up_verified(email, FIXTURE_PASSWORD).await;
        let session = app
            .sign_in(email, FIXTURE_PASSWORD, None)
            .await
            .session_token()
            .unwrap();
        let enroll = app
            .post("/auth/totp/enroll", json!({}), Some(&session))
            .await;
        assert_eq!(enroll.status, StatusCode::OK, "{}", enroll.text);
        let secret = Secret::try_from_base32(enroll.json["secret"].as_str().unwrap())
            .unwrap()
            .to_vec();
        (session, secret)
    }

    pub async fn enrolled(app: &TestApp, email: &str) -> TotpUser {
        let (session, secret) = start(app, email).await;
        let confirm = app
            .post(
                "/auth/totp/confirm",
                json!({ "code": code(app, &secret) }),
                Some(&session),
            )
            .await;
        assert_eq!(confirm.status, StatusCode::OK, "{}", confirm.text);
        TotpUser {
            email: email.to_owned(),
            secret,
        }
    }

    /// Password, then the TOTP code. `Err` describes what failed.
    pub async fn sign_in(app: &TestApp, user: &TotpUser) -> Result<(), String> {
        let first = app.sign_in(&user.email, FIXTURE_PASSWORD, None).await;
        let Some(mfa_token) = first.json["mfa_token"].as_str() else {
            return Err(format!("password step: {} {}", first.status, first.text));
        };
        let second = app
            .post(
                "/auth/sign-in/totp",
                json!({ "mfa_token": mfa_token, "code": code(app, &user.secret) }),
                None,
            )
            .await;
        if second.status != StatusCode::OK || second.session_token().is_none() {
            return Err(format!("totp step: {} {}", second.status, second.text));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// The done criterion

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotating_the_data_key_reencrypts_every_secret_without_downtime() {
    let f = Arc::new(fixture().await);
    signing_keys(&f, 3).await;
    #[cfg(feature = "totp")]
    let (users, pending) = {
        let mut users = Vec::new();
        // Six users: each signs in at most five times in this test (the TOTP attempt limit).
        for i in 0..6 {
            users.push(totp_users::enrolled(&f.app, &format!("totp{i}@example.com")).await);
        }
        // An enrolment that is not confirmed yet: its secret is sealed in a flow state.
        let pending = totp_users::start(&f.app, "pending@example.com").await;
        (Arc::new(users), pending)
    };
    use_tokens(&f).await.unwrap();

    let before = secrets(&f.app).await;
    let keys = data_keys(&f.app).await;
    assert_eq!(keys.len(), 1, "one data key so far");
    let first_key = keys[0].id;
    assert!(before.len() >= 3, "{} secrets", before.len());
    for (what, value) in &before {
        assert_eq!(data_key_of(value), Some(first_key), "{what}");
    }

    // 1. Rotate, then re-encrypt one secret per batch, using the app between batches.
    let second_key = keyring::rotate(&f.app.auth).await.unwrap().id;
    let mut batches = 0;
    loop {
        let done = keyring::reencrypt_batch(&f.app.auth, 1).await.unwrap();
        use_tokens(&f)
            .await
            .unwrap_or_else(|e| panic!("after batch {batches}: {e}"));
        #[cfg(feature = "totp")]
        {
            f.app.clock.advance(Duration::from_secs(30)); // a new TOTP time step
            let user = &users[batches % users.len()];
            totp_users::sign_in(&f.app, user)
                .await
                .unwrap_or_else(|e| panic!("{} after batch {batches}: {e}", user.email));
        }
        if done == 0 {
            break;
        }
        batches += 1;
    }
    assert_eq!(batches, before.len(), "one secret per batch");
    let retired = keyring::retire_unused(&f.app.auth).await.unwrap();
    assert_eq!(retired, [first_key], "the old data key is retired");
    for (what, value) in secrets(&f.app).await {
        assert_eq!(data_key_of(&value), Some(second_key), "{what}");
    }
    // A value sealed with the retired key still opens (e.g. from a backup).
    let (old_kid, old_value) = before
        .iter()
        .find_map(|(what, value)| Some((what.strip_prefix("signing key ")?, value)))
        .unwrap();
    let aad = format!("mild-auth:signing-key:{old_kid}");
    assert!(
        f.app
            .auth
            .keyring()
            .decrypt(f.app.db(), old_value, aad.as_bytes())
            .await
            .is_ok()
    );

    // 2. Rotate again and re-encrypt in the background while requests run at the same time.
    let third_key = keyring::rotate(&f.app.auth).await.unwrap().id;
    let auth = f.app.auth.clone();
    let job = tokio::spawn(async move { keyring::reencrypt_all(&auth, 1).await });
    let mut requests = Vec::new();
    for _ in 0..8 {
        let f = f.clone();
        requests.push(tokio::spawn(async move { use_tokens(&f).await }));
    }
    #[cfg(feature = "totp")]
    {
        f.app.clock.advance(Duration::from_secs(30));
        for i in 0..users.len() {
            let (f, users) = (f.clone(), users.clone());
            requests.push(tokio::spawn(async move {
                totp_users::sign_in(&f.app, &users[i]).await
            }));
        }
    }
    let mut failures = Vec::new();
    for request in requests {
        if let Err(err) = request.await.unwrap() {
            failures.push(err);
        }
    }
    let moved = job.await.unwrap().unwrap();
    assert!(
        failures.is_empty(),
        "requests failed during re-encryption: {failures:?}"
    );
    assert!(moved >= before.len(), "moved {moved}");

    let keys = data_keys(&f.app).await;
    assert_eq!(keys.len(), 3);
    assert!(
        keys.iter()
            .filter(|k| k.id != third_key)
            .all(|k| k.retired_at.is_some()),
        "{keys:?}"
    );
    assert!(
        keys.iter()
            .any(|k| k.id == third_key && k.retired_at.is_none())
    );
    for (what, value) in secrets(&f.app).await {
        assert_eq!(data_key_of(&value), Some(third_key), "{what}");
    }

    // Everything still works, including the pending enrolment re-encrypted twice.
    use_tokens(&f).await.unwrap();
    #[cfg(feature = "totp")]
    {
        f.app.clock.advance(Duration::from_secs(30));
        for user in users.iter() {
            totp_users::sign_in(&f.app, user).await.unwrap();
        }
        let (session, secret) = pending;
        let confirm = f
            .app
            .post(
                "/auth/totp/confirm",
                json!({ "code": totp_users::code(&f.app, &secret) }),
                Some(&session),
            )
            .await;
        assert_eq!(confirm.status, StatusCode::OK, "{}", confirm.text);
    }
}

// ---------------------------------------------------------------------------------------------
// Values from before the keyring, the key-encryption key, the admin routes

/// Replaces the signing key's value by a `v1:` value sealed directly with the KEK, as stored
/// before the keyring existed.
async fn make_legacy(app: &TestApp) -> String {
    let key = signing_key::Entity::find()
        .one(app.db())
        .await
        .unwrap()
        .unwrap();
    let aad = format!("mild-auth:signing-key:{}", key.kid);
    let plain = app
        .auth
        .keyring()
        .decrypt(app.db(), &key.private_key, aad.as_bytes())
        .await
        .unwrap();
    let legacy = test_encryption_key()
        .encrypt(&plain, aad.as_bytes())
        .unwrap();
    assert!(legacy.starts_with("v1:"));
    let kid = key.kid.clone();
    let mut row: signing_key::ActiveModel = key.into();
    row.private_key = Set(legacy);
    row.update(app.db()).await.unwrap();
    kid
}

#[tokio::test]
async fn values_from_before_the_keyring_keep_working_and_move_to_a_data_key() {
    let f = fixture().await;
    use_tokens(&f).await.unwrap();
    let kid = make_legacy(&f.app).await;

    // A new server (empty cache) reads the v1 value.
    let app = TestApp::with_db(test_config(), f.app.db().clone());
    let token = common::send(
        &app,
        "POST",
        "/auth/token",
        &f.staff,
        Some(json!({ "grant_type": "session" })),
        None,
    )
    .await;
    assert_eq!(token.status, StatusCode::OK, "{}", token.text);

    let status = f.app.admin(Method::GET, "/admin/data-keys", None).await;
    assert_eq!(status.json["legacy_secrets"], 1, "{}", status.text);
    let moved = keyring::reencrypt_all(&f.app.auth, 10).await.unwrap();
    assert_eq!(moved, 1);
    let row = signing_key::Entity::find_by_id(kid)
        .one(f.app.db())
        .await
        .unwrap()
        .unwrap();
    assert!(row.private_key.starts_with("v2:"));
    let status = f.app.admin(Method::GET, "/admin/data-keys", None).await;
    assert_eq!(status.json["legacy_secrets"], 0);
    use_tokens(&f).await.unwrap();
}

#[tokio::test]
async fn the_key_encryption_key_rotates_by_rewrapping_the_data_keys() {
    let f = fixture().await;
    use_tokens(&f).await.unwrap();
    keyring::rotate(&f.app.auth).await.unwrap(); // two data keys, one in use
    let old_kek = test_encryption_key();
    let new_kek = EncryptionKey::generate().unwrap();
    let with_keys = |current: &EncryptionKey, previous: Option<&EncryptionKey>| {
        let mut config = test_config();
        config.encryption_key = Some(current.clone());
        config.previous_encryption_key = previous.cloned();
        TestApp::with_db(config, f.app.db().clone())
    };
    let token_status = |app: TestApp| {
        let staff = f.staff.clone();
        async move {
            common::send(
                &app,
                "POST",
                "/auth/token",
                &staff,
                Some(json!({ "grant_type": "session" })),
                None,
            )
            .await
            .status
        }
    };

    // A wrong KEK opens nothing.
    assert_eq!(
        token_status(with_keys(&new_kek, None)).await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    // New KEK with the old one as previous: works before the rewrap.
    let rotating = with_keys(&new_kek, Some(&old_kek));
    assert_eq!(
        token_status(with_keys(&new_kek, Some(&old_kek))).await,
        StatusCode::OK
    );
    let rewrap = rotating
        .admin(Method::POST, "/admin/data-keys/rewrap", None)
        .await;
    assert_eq!(rewrap.status, StatusCode::OK, "{}", rewrap.text);
    assert_eq!(rewrap.json["rewrapped"], 2);
    let again = rotating
        .admin(Method::POST, "/admin/data-keys/rewrap", None)
        .await;
    assert_eq!(again.json["rewrapped"], 0, "already under the new key");
    // Afterwards the new KEK alone works, and the old one no longer does.
    assert_eq!(
        token_status(with_keys(&new_kek, None)).await,
        StatusCode::OK
    );
    assert_eq!(
        token_status(with_keys(&old_kek, None)).await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    // The secrets themselves were not touched.
    for key in data_keys(&f.app).await {
        assert!(key.wrapped_key.starts_with("v1:"));
    }
}

#[tokio::test]
async fn the_admin_routes_rotate_in_the_background_and_show_progress() {
    let f = fixture().await;
    signing_keys(&f, 2).await;
    let status = f.app.admin(Method::GET, "/admin/data-keys", None).await;
    assert_eq!(status.status, StatusCode::OK, "{}", status.text);
    let keys = status.json["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["current"], true);
    assert_eq!(keys[0]["secrets"], 2);
    assert!(!status.text.contains("v1:"), "no key material");
    let old = keys[0]["id"].as_str().unwrap().to_owned();

    let rotated = f
        .app
        .admin(Method::POST, "/admin/data-keys/rotate", None)
        .await;
    assert_eq!(rotated.status, StatusCode::ACCEPTED, "{}", rotated.text);
    let keys = rotated.json["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0]["current"], true);
    assert_ne!(keys[0]["id"], old.as_str());

    // The background job finishes by itself.
    let mut done = false;
    for _ in 0..500 {
        let status = f.app.admin(Method::GET, "/admin/data-keys", None).await;
        let keys = status.json["keys"].as_array().unwrap().clone();
        let old_key = keys.iter().find(|k| k["id"] == old.as_str()).unwrap();
        if !old_key["retired_at"].is_null() {
            assert_eq!(old_key["secrets"], 0);
            assert_eq!(keys[0]["secrets"], 2);
            done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(done, "re-encryption finished");
    let again = f
        .app
        .admin(Method::POST, "/admin/data-keys/reencrypt", None)
        .await;
    assert_eq!(again.json, json!({ "reencrypted": 0 }));
    use_tokens(&f).await.unwrap();

    // Without MILD_ENCRYPTION_KEY nothing can rotate.
    let mut config = test_config();
    config.encryption_key = None;
    let bare = TestApp::with_db(config, f.app.db().clone());
    let refused = bare
        .admin(Method::POST, "/admin/data-keys/rotate", None)
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.error_code(), "encryption_key_missing");
    assert_eq!(data_keys(&f.app).await.len(), 2);
}

#[tokio::test]
async fn a_value_moved_to_another_row_does_not_decrypt() {
    let f = fixture().await;
    signing_keys(&f, 2).await;
    let keys = signing_key::Entity::find().all(f.app.db()).await.unwrap();
    let keyring = f.app.auth.keyring();
    let aad = |kid: &str| format!("mild-auth:signing-key:{kid}");
    assert!(
        keyring
            .decrypt(
                f.app.db(),
                &keys[0].private_key,
                aad(&keys[0].kid).as_bytes()
            )
            .await
            .is_ok()
    );
    assert!(
        keyring
            .decrypt(
                f.app.db(),
                &keys[0].private_key,
                aad(&keys[1].kid).as_bytes()
            )
            .await
            .is_err()
    );
    // A value naming a data key that does not exist.
    let forged = format!("v2:{}:AAAA", Uuid::now_v7().simple());
    assert!(keyring.decrypt(f.app.db(), &forged, b"x").await.is_err());
}

#[tokio::test]
async fn a_data_key_still_in_use_is_not_retired() {
    let f = fixture().await;
    signing_keys(&f, 2).await;
    let old = data_keys(&f.app).await[0].id;
    keyring::rotate(&f.app.auth).await.unwrap();
    // Nothing re-encrypted yet: the old key still encrypts both signing keys.
    assert!(
        keyring::retire_unused(&f.app.auth)
            .await
            .unwrap()
            .is_empty()
    );
    keyring::reencrypt_batch(&f.app.auth, 1).await.unwrap();
    assert!(
        keyring::retire_unused(&f.app.auth)
            .await
            .unwrap()
            .is_empty()
    );
    let status = f.app.admin(Method::GET, "/admin/data-keys", None).await;
    let old_status = status.json["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["id"] == old.to_string().as_str())
        .unwrap()
        .clone();
    assert_eq!(old_status["secrets"], 1);
    assert!(old_status["retired_at"].is_null());
    keyring::reencrypt_batch(&f.app.auth, 1).await.unwrap();
    assert_eq!(keyring::retire_unused(&f.app.auth).await.unwrap(), [old]);
}
