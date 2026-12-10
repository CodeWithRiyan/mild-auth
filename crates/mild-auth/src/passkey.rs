//! Passkeys (feature `passkey`), with `webauthn-rs`.
//!
//! - Register (signed in): `POST /auth/passkey/register/start` returns the browser's
//!   `navigator.credentials.create()` options; `POST /auth/passkey/register/finish` with the
//!   result stores the passkey in `auth_credentials` (`kind = passkey`).
//! - Sign in: `POST /auth/passkey/sign-in/start` with the email returns the
//!   `navigator.credentials.get()` options; `POST /auth/passkey/sign-in/finish` with the result
//!   starts a session. A passkey with user verification is itself two factors, so TOTP is not
//!   asked.
//!
//! The ceremony state stays on the server (`auth_flow_states`, 5 minutes, single use), so a
//! captured browser response cannot be replayed. The stored passkey is the public key and the
//! signature counter (`webauthn-rs` JSON); nothing secret.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, Set,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Webauthn, WebauthnBuilder,
};

use crate::entity::{credential, user};
use crate::error::{ApiError, ApiJson, ErrorResponse};
use crate::routes::{
    ClientInfo, SignInMethod, SignedInResponse, create_session, enforce_rate_limits,
    normalize_email, signed_in,
};
use crate::session::CurrentUser;
use crate::{Auth, flow, security};

/// `kind` of a passkey credential.
pub const KIND_PASSKEY: &str = "passkey";
const REGISTRATION_FLOW: &str = "passkey_registration";
const AUTHENTICATION_FLOW: &str = "passkey_authentication";
const CEREMONY_TTL: std::time::Duration = std::time::Duration::from_secs(5 * 60);

fn webauthn(auth: &Auth) -> Result<Webauthn, ApiError> {
    let config = auth.config();
    let origin = Url::parse(&config.passkey_origin).map_err(ApiError::internal)?;
    WebauthnBuilder::new(&config.passkey_rp_id, &origin)
        .map_err(ApiError::internal)?
        .rp_name(&config.passkey_rp_name)
        .build()
        .map_err(ApiError::internal)
}

/// The user's passkeys with their credential rows.
async fn passkeys_of(
    db: &impl ConnectionTrait,
    user_id: Uuid,
) -> Result<Vec<(credential::Model, Passkey)>, DbErr> {
    let rows = credential::Entity::find()
        .filter(credential::Column::UserId.eq(user_id))
        .filter(credential::Column::Kind.eq(KIND_PASSKEY))
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            serde_json::from_str::<Passkey>(&row.secret_hash)
                .ok()
                .map(|key| (row, key))
        })
        .collect())
}

fn invalid_passkey() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_passkey",
        "The passkey could not be verified. Try again.",
    )
}

// ---------------------------------------------------------------------------------------------
// Registration

#[derive(Serialize, ToSchema)]
pub(crate) struct RegistrationStart {
    /// Send back with the result.
    registration_id: String,
    /// Pass to `navigator.credentials.create(options)` (after base64url decoding the binary fields).
    #[schema(value_type = Object)]
    options: webauthn_rs::prelude::CreationChallengeResponse,
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct RegistrationFinish {
    registration_id: String,
    /// The `PublicKeyCredential` from `navigator.credentials.create()`, JSON-encoded.
    #[schema(value_type = Object)]
    credential: RegisterPublicKeyCredential,
}

/// Start registering a passkey for the signed-in user.
#[utoipa::path(post, path = "/auth/passkey/register/start", tag = "passkey", security(("session_cookie" = [])),
    responses((status = 200, body = RegistrationStart), (status = 401, description = "`unauthenticated`", body = ErrorResponse)))]
pub(crate) async fn register_start(
    State(auth): State<Auth>,
    current: CurrentUser,
) -> Result<Response, ApiError> {
    let user = current.user;
    let existing: Vec<_> = passkeys_of(auth.db(), user.id)
        .await?
        .into_iter()
        .map(|(_, key)| key.cred_id().clone())
        .collect();
    let display = user.name.clone().unwrap_or_else(|| user.email.clone());
    let (options, state) = webauthn(&auth)?
        .start_passkey_registration(user.id, &user.email, &display, Some(existing))
        .map_err(ApiError::internal)?;
    let data = serde_json::to_string(&state).map_err(ApiError::internal)?;
    let registration_id = flow::create(
        auth.db(),
        REGISTRATION_FLOW,
        Some(user.id),
        data,
        CEREMONY_TTL,
        auth.now(),
    )
    .await?;
    Ok(axum::Json(RegistrationStart {
        registration_id,
        options,
    })
    .into_response())
}

/// Finish registering: verifies the browser's answer and stores the passkey.
#[utoipa::path(post, path = "/auth/passkey/register/finish", tag = "passkey", security(("session_cookie" = [])),
    request_body = RegistrationFinish,
    responses((status = 201, description = "Stored", body = Object, example = json!({"status": "passkey_registered", "credential_id": "0198..."})),
        (status = 400, description = "`invalid_passkey`: expired, replayed or not verifiable", body = ErrorResponse)))]
pub(crate) async fn register_finish(
    State(auth): State<Auth>,
    current: CurrentUser,
    ApiJson(request): ApiJson<RegistrationFinish>,
) -> Result<Response, ApiError> {
    let user = current.user;
    let now = auth.now();
    let row = flow::take_for_user(
        auth.db(),
        REGISTRATION_FLOW,
        &request.registration_id,
        user.id,
        now,
    )
    .await?
    .ok_or_else(invalid_passkey)?;
    let state: PasskeyRegistration = serde_json::from_str(&row.data).map_err(ApiError::internal)?;
    let passkey = webauthn(&auth)?
        .finish_passkey_registration(&request.credential, &state)
        .map_err(|_| invalid_passkey())?;
    let id = Uuid::now_v7();
    credential::ActiveModel {
        id: Set(id),
        user_id: Set(user.id),
        kind: Set(KIND_PASSKEY.to_owned()),
        secret_hash: Set(serde_json::to_string(&passkey).map_err(ApiError::internal)?),
        last_used_step: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(auth.db())
    .await?;
    Ok((
        StatusCode::CREATED,
        axum::Json(json!({ "status": "passkey_registered", "credential_id": id })),
    )
        .into_response())
}

// ---------------------------------------------------------------------------------------------
// Sign-in

#[derive(Deserialize, ToSchema)]
#[schema(example = json!({"email": "alice@example.com"}))]
pub(crate) struct SignInStart {
    email: String,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct AuthenticationStart {
    /// Send back with the result.
    authentication_id: String,
    /// Pass to `navigator.credentials.get(options)` (after base64url decoding the binary fields).
    #[schema(value_type = Object)]
    options: webauthn_rs::prelude::RequestChallengeResponse,
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct AuthenticationFinish {
    authentication_id: String,
    /// The `PublicKeyCredential` from `navigator.credentials.get()`, JSON-encoded.
    #[schema(value_type = Object)]
    credential: PublicKeyCredential,
}

/// Start signing in with a passkey. Counts against the sign-in rate limit.
///
/// Note: answering `passkey_not_available` tells whether the address has a passkey.
#[utoipa::path(post, path = "/auth/passkey/sign-in/start", tag = "passkey", request_body = SignInStart,
    responses((status = 200, body = AuthenticationStart),
        (status = 400, description = "`passkey_not_available`: no account or no passkey for this address", body = ErrorResponse),
        (status = 429, description = "`rate_limited`", body = ErrorResponse)))]
pub(crate) async fn sign_in_start(
    State(auth): State<Auth>,
    client: ClientInfo,
    ApiJson(request): ApiJson<SignInStart>,
) -> Result<Response, ApiError> {
    let email = normalize_email(&request.email);
    enforce_rate_limits(
        &auth,
        "sign_in",
        auth.config().sign_in_rate_limits,
        &client,
        &email,
    )
    .await?;
    let not_available = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "passkey_not_available",
            "No passkey is registered for this address.",
        )
    };
    let user = user::Entity::find()
        .filter(user::Column::Email.eq(&email))
        .one(auth.db())
        .await?;
    let keys: Vec<Passkey> = match &user {
        Some(user) => passkeys_of(auth.db(), user.id)
            .await?
            .into_iter()
            .map(|(_, key)| key)
            .collect(),
        None => Vec::new(),
    };
    let user_id = user.as_ref().map(|u| u.id);
    let Some(user) = user.filter(|_| !keys.is_empty()) else {
        security::sign_in_failed(
            &auth,
            &client,
            "passkey",
            "no_passkey",
            user_id,
            Some(&email),
        )
        .await;
        return Err(not_available());
    };
    let (options, state) = webauthn(&auth)?
        .start_passkey_authentication(&keys)
        .map_err(ApiError::internal)?;
    let data = serde_json::to_string(&state).map_err(ApiError::internal)?;
    let authentication_id = flow::create(
        auth.db(),
        AUTHENTICATION_FLOW,
        Some(user.id),
        data,
        CEREMONY_TTL,
        auth.now(),
    )
    .await?;
    Ok(axum::Json(AuthenticationStart {
        authentication_id,
        options,
    })
    .into_response())
}

/// Finish signing in with a passkey; starts a session like `/auth/sign-in`.
#[utoipa::path(post, path = "/auth/passkey/sign-in/finish", tag = "passkey", request_body = AuthenticationFinish,
    responses((status = 200, description = "Signed in; the session cookie is set", body = SignedInResponse),
        (status = 400, description = "`invalid_passkey`: expired, replayed or not verifiable", body = ErrorResponse)))]
pub(crate) async fn sign_in_finish(
    State(auth): State<Auth>,
    client: ClientInfo,
    headers: HeaderMap,
    ApiJson(request): ApiJson<AuthenticationFinish>,
) -> Result<Response, ApiError> {
    let now = auth.now();
    let db = auth.db();
    let row = flow::take(db, AUTHENTICATION_FLOW, &request.authentication_id, now).await?;
    let Some((row, user_id)) = row.and_then(|r| r.user_id.map(|id| (r, id))) else {
        security::sign_in_failed(&auth, &client, "passkey", "invalid_ceremony", None, None).await;
        return Err(invalid_passkey());
    };
    let state: PasskeyAuthentication =
        serde_json::from_str(&row.data).map_err(ApiError::internal)?;
    let Ok(result) = webauthn(&auth)?.finish_passkey_authentication(&request.credential, &state)
    else {
        security::sign_in_failed(
            &auth,
            &client,
            "passkey",
            "invalid_passkey",
            Some(user_id),
            None,
        )
        .await;
        return Err(invalid_passkey());
    };
    // Keep the signature counter (and backup state) current.
    for (row, mut key) in passkeys_of(db, user_id).await? {
        if key.cred_id() == result.cred_id() {
            if key.update_credential(&result) == Some(true) {
                let mut active: credential::ActiveModel = row.into();
                active.secret_hash = Set(serde_json::to_string(&key).map_err(ApiError::internal)?);
                active.updated_at = Set(now);
                active.update(db).await?;
            }
            break;
        }
    }
    let user = user::Entity::find_by_id(user_id)
        .one(db)
        .await?
        .ok_or_else(invalid_passkey)?;
    let cookie = create_session(
        &auth,
        user.id,
        client,
        &headers,
        SignInMethod::new("passkey"),
    )
    .await?;
    Ok(signed_in(user, cookie))
}

pub(crate) fn add_routes(router: axum::Router<Auth>) -> axum::Router<Auth> {
    router
        .route(
            "/auth/passkey/register/start",
            axum::routing::post(register_start),
        )
        .route(
            "/auth/passkey/register/finish",
            axum::routing::post(register_finish),
        )
        .route(
            "/auth/passkey/sign-in/start",
            axum::routing::post(sign_in_start),
        )
        .route(
            "/auth/passkey/sign-in/finish",
            axum::routing::post(sign_in_finish),
        )
}
