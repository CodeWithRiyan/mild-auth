//! Time-based one-time passwords (feature `totp`), as in Google Authenticator, 1Password, ...
//!
//! - `POST /auth/totp/enroll` (signed in): a new secret as an `otpauth://` URI (show it as a QR
//!   code) and 10 recovery codes. Nothing is active yet.
//! - `POST /auth/totp/confirm` with a code from the app: TOTP becomes active.
//! - After that, `POST /auth/sign-in` with the right password answers
//!   `{"status": "totp_required", "mfa_token": ...}` instead of starting a session, and
//!   `POST /auth/sign-in/totp` with the token and a code (or a recovery code) finishes it.
//! - `DELETE /auth/totp` with a code (or a recovery code) turns it off.
//!
//! Codes: 6 digits, 30 seconds, SHA-1 (what every authenticator app supports), one step of
//! clock drift either way. A code is accepted only for a time step after the last accepted one,
//! so a code cannot be used twice. 5 attempts per 15 minutes per user.
//!
//! The TOTP secret is stored encrypted by the [keyring](crate::keyring) (the server must read it
//! back to check codes); recovery codes (80 random bits each) are stored as SHA-256 hashes and work
//! once.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, Set,
    TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use totp_rs::{Algorithm, Builder, Secret, Totp};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::entity::{credential, recovery_code, user};
use crate::error::{ApiError, ApiJson, ErrorResponse};
use crate::keyring::aad;
use crate::rate_limit::{RateLimit, RateLimits};
use crate::routes::{
    ClientInfo, SignInMethod, SignedInResponse, create_session, enforce_rate_limits, signed_in,
};
use crate::session::CurrentUser;
use crate::{Auth, flow, security, token};

/// `kind` of a TOTP credential.
pub const KIND_TOTP: &str = "totp";
/// Number of recovery codes handed out at enrolment.
pub const RECOVERY_CODES: usize = 10;
const STEP: u64 = 30;
const DIGITS: usize = 6;
const ENROLLMENT_FLOW: &str = "totp_enrollment";
const MFA_FLOW: &str = "mfa";
const ENROLLMENT_TTL: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// Lifetime of the `mfa_token` between the password and the code.
pub const MFA_TTL: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// Code attempts per user.
const ATTEMPTS: RateLimits = RateLimits::both(RateLimit::per_minutes(5, 15));

fn totp_for(auth: &Auth, secret: &[u8], account: &str) -> Result<Totp, ApiError> {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(DIGITS as u8)
        .with_skew(1)
        .with_step_duration(STEP)
        .with_secret(secret.to_vec())
        .with_account_name(account.replace(':', " "))
        .with_issuer(Some(auth.config().totp_issuer.replace(':', " ")))
        .build()
        .map_err(ApiError::internal)
}

/// The time step a `code` is valid for at `now` (one step of drift either way), if any.
pub fn matching_step(totp: &Totp, code: &str, now: DateTime<Utc>) -> Option<i64> {
    let code = code.trim();
    if code.len() != DIGITS || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now = u64::try_from(now.timestamp()).ok()?;
    let current = now / STEP;
    [current.saturating_sub(1), current, current + 1]
        .into_iter()
        .find_map(|step| {
            let expected = totp.generate(step * STEP).to_string();
            // Compare hashes so the comparison does not leak where the codes differ.
            (token::hash(&expected) == token::hash(code)).then_some(step as i64)
        })
}

/// `abcd-efgh-ijkl-mnop`: 80 random bits in lowercase base32.
fn new_recovery_code() -> Result<String, ApiError> {
    let mut bytes = [0u8; 10];
    getrandom::fill(&mut bytes).map_err(ApiError::internal)?;
    let lower = Secret::from(bytes.to_vec())
        .to_base32()
        .trim_end_matches('=')
        .to_lowercase();
    Ok(lower
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("-"))
}

/// The stored form of a recovery code: lowercase, without dashes or spaces, hashed.
fn recovery_hash(code: &str) -> String {
    let normalized: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_lowercase();
    token::hash(&normalized)
}

fn invalid_code() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_code",
        "The code is incorrect or was already used.",
    )
}

async fn active_totp(
    db: &impl ConnectionTrait,
    user_id: Uuid,
) -> Result<Option<credential::Model>, DbErr> {
    credential::Entity::find()
        .filter(credential::Column::UserId.eq(user_id))
        .filter(credential::Column::Kind.eq(KIND_TOTP))
        .one(db)
        .await
}

/// Whether the user has TOTP turned on.
pub async fn is_enabled(db: &impl ConnectionTrait, user_id: Uuid) -> Result<bool, DbErr> {
    Ok(active_totp(db, user_id).await?.is_some())
}

/// Checks `code` against the user's active TOTP and records its time step; or uses up a
/// recovery code. Counts against the attempt limit either way.
async fn check_second_factor(
    auth: &Auth,
    user: &user::Model,
    client: &ClientInfo,
    code: Option<&str>,
    recovery: Option<&str>,
) -> Result<(), ApiError> {
    enforce_rate_limits(auth, "totp", ATTEMPTS, client, &user.id.to_string()).await?;
    let db = auth.db();
    let now = auth.now();
    if let Some(recovery) = recovery {
        let used = recovery_code::Entity::update_many()
            .col_expr(recovery_code::Column::UsedAt, Expr::value(now))
            .col_expr(recovery_code::Column::UpdatedAt, Expr::value(now))
            .filter(recovery_code::Column::UserId.eq(user.id))
            .filter(recovery_code::Column::CodeHash.eq(recovery_hash(recovery)))
            .filter(recovery_code::Column::UsedAt.is_null())
            .exec(db)
            .await?;
        return if used.rows_affected == 1 {
            Ok(())
        } else {
            Err(invalid_code())
        };
    }
    let code = code.ok_or_else(invalid_code)?;
    let credential = active_totp(db, user.id).await?.ok_or_else(invalid_code)?;
    let secret = auth
        .keyring()
        .decrypt(
            db,
            &credential.secret_hash,
            &aad::totp_secret(credential.id),
        )
        .await
        .map_err(ApiError::internal)?;
    let step = matching_step(&totp_for(auth, &secret, &user.email)?, code, now)
        .ok_or_else(invalid_code)?;
    if credential.last_used_step.is_some_and(|last| step <= last) {
        return Err(invalid_code()); // this code (or an older one) was already used
    }
    // Record the step, unless a parallel request recorded this or a later one first.
    let mut update = credential::Entity::update_many()
        .col_expr(credential::Column::LastUsedStep, Expr::value(step))
        .col_expr(credential::Column::UpdatedAt, Expr::value(now))
        .filter(credential::Column::Id.eq(credential.id));
    update = match credential.last_used_step {
        Some(last) => update.filter(credential::Column::LastUsedStep.eq(last)),
        None => update.filter(credential::Column::LastUsedStep.is_null()),
    };
    if update.exec(db).await?.rows_affected != 1 {
        return Err(invalid_code());
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Enrolment

#[derive(Serialize, Deserialize)]
struct PendingEnrollment {
    /// base32 secret
    secret: String,
    recovery_hashes: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct EnrollResponse {
    /// Show as a QR code for the authenticator app.
    #[schema(
        example = "otpauth://totp/mild-auth:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=mild-auth"
    )]
    otpauth_uri: String,
    /// The same secret for typing in by hand (base32).
    secret: String,
    /// Shown once: each works once instead of a code, e.g. when the phone is lost.
    recovery_codes: Vec<String>,
    /// Seconds left to confirm with `POST /auth/totp/confirm`.
    expires_in: u64,
}

#[derive(Deserialize, ToSchema)]
#[schema(example = json!({"code": "123456"}))]
pub(crate) struct CodeRequest {
    /// A 6-digit code from the authenticator app.
    code: String,
}

/// Start setting up TOTP: a new secret (`otpauth://` URI) and 10 recovery codes. Becomes active
/// after `POST /auth/totp/confirm`.
#[utoipa::path(post, path = "/auth/totp/enroll", tag = "totp", security(("session_cookie" = [])),
    responses((status = 200, body = EnrollResponse),
        (status = 401, description = "`unauthenticated`", body = ErrorResponse),
        (status = 409, description = "`totp_already_enabled`", body = ErrorResponse)))]
pub(crate) async fn enroll(
    State(auth): State<Auth>,
    current: CurrentUser,
) -> Result<Response, ApiError> {
    let user = current.user;
    if is_enabled(auth.db(), user.id).await? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "totp_already_enabled",
            "TOTP is already turned on.",
        ));
    }
    let mut secret = [0u8; 20];
    getrandom::fill(&mut secret).map_err(ApiError::internal)?;
    let totp = totp_for(&auth, &secret, &user.email)?;
    let recovery_codes: Vec<String> = (0..RECOVERY_CODES)
        .map(|_| new_recovery_code())
        .collect::<Result<_, _>>()?;
    let pending = PendingEnrollment {
        secret: totp.secret().to_base32(),
        recovery_hashes: recovery_codes.iter().map(|c| recovery_hash(c)).collect(),
    };
    let sealed = auth
        .keyring()
        .encrypt(
            auth.db(),
            &serde_json::to_vec(&pending).map_err(ApiError::internal)?,
            &aad::totp_enrollment(user.id),
            auth.now(),
        )
        .await
        .map_err(ApiError::internal)?;
    flow::create(
        auth.db(),
        ENROLLMENT_FLOW,
        Some(user.id),
        sealed,
        ENROLLMENT_TTL,
        auth.now(),
    )
    .await?;
    Ok(axum::Json(EnrollResponse {
        otpauth_uri: totp.to_url().map_err(ApiError::internal)?,
        secret: totp.secret().to_base32(),
        recovery_codes,
        expires_in: ENROLLMENT_TTL.as_secs(),
    })
    .into_response())
}

/// Turn TOTP on with a code from the app (proves it was set up correctly).
#[utoipa::path(post, path = "/auth/totp/confirm", tag = "totp", security(("session_cookie" = [])),
    request_body = CodeRequest,
    responses((status = 200, description = "TOTP is on", body = Object, example = json!({"status": "totp_enabled"})),
        (status = 400, description = "`invalid_code`", body = ErrorResponse),
        (status = 404, description = "`no_pending_enrollment`: enroll first (or it expired)", body = ErrorResponse)))]
pub(crate) async fn confirm(
    State(auth): State<Auth>,
    current: CurrentUser,
    client: ClientInfo,
    ApiJson(request): ApiJson<CodeRequest>,
) -> Result<Response, ApiError> {
    let user = current.user;
    let db = auth.db();
    let now = auth.now();
    enforce_rate_limits(&auth, "totp", ATTEMPTS, &client, &user.id.to_string()).await?;
    let Some(row) = flow::find_for_user(db, ENROLLMENT_FLOW, user.id, now).await? else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no_pending_enrollment",
            "Start with POST /auth/totp/enroll.",
        ));
    };
    let keyring = auth.keyring();
    let pending: PendingEnrollment = serde_json::from_slice(
        &keyring
            .decrypt(db, &row.data, &aad::totp_enrollment(user.id))
            .await
            .map_err(ApiError::internal)?,
    )
    .map_err(ApiError::internal)?;
    let secret = Secret::try_from_base32(&pending.secret)
        .map_err(ApiError::internal)?
        .to_vec();
    let step = matching_step(&totp_for(&auth, &secret, &user.email)?, &request.code, now)
        .ok_or_else(invalid_code)?;
    if !flow::delete(db, row.id).await? {
        return Err(invalid_code()); // confirmed by a parallel request
    }

    let txn = db.begin().await?;
    let credential_id = Uuid::now_v7();
    credential::ActiveModel {
        id: Set(credential_id),
        user_id: Set(user.id),
        kind: Set(KIND_TOTP.to_owned()),
        secret_hash: Set(keyring
            .encrypt(&txn, &secret, &aad::totp_secret(credential_id), now)
            .await
            .map_err(ApiError::internal)?),
        last_used_step: Set(Some(step)),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;
    recovery_code::Entity::delete_many()
        .filter(recovery_code::Column::UserId.eq(user.id))
        .exec(&txn)
        .await?;
    for hash in pending.recovery_hashes {
        recovery_code::ActiveModel {
            id: Set(Uuid::now_v7()),
            user_id: Set(user.id),
            code_hash: Set(hash),
            used_at: Set(None),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&txn)
        .await?;
    }
    txn.commit().await?;
    Ok(axum::Json(json!({ "status": "totp_enabled" })).into_response())
}

#[derive(Deserialize, ToSchema)]
#[schema(example = json!({"code": "123456"}))]
pub(crate) struct SecondFactorRequest {
    /// A 6-digit code from the app...
    code: Option<String>,
    /// ...or one of the recovery codes.
    recovery_code: Option<String>,
}

/// Turn TOTP off; needs a current code or a recovery code.
#[utoipa::path(delete, path = "/auth/totp", tag = "totp", security(("session_cookie" = [])),
    request_body = SecondFactorRequest,
    responses((status = 200, description = "TOTP is off", body = Object, example = json!({"status": "totp_disabled"})),
        (status = 400, description = "`invalid_code`", body = ErrorResponse),
        (status = 404, description = "`totp_not_enabled`", body = ErrorResponse)))]
pub(crate) async fn disable(
    State(auth): State<Auth>,
    current: CurrentUser,
    client: ClientInfo,
    ApiJson(request): ApiJson<SecondFactorRequest>,
) -> Result<Response, ApiError> {
    let user = current.user;
    if !is_enabled(auth.db(), user.id).await? {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "totp_not_enabled",
            "TOTP is not turned on.",
        ));
    }
    check_second_factor(
        &auth,
        &user,
        &client,
        request.code.as_deref(),
        request.recovery_code.as_deref(),
    )
    .await?;
    let txn = auth.db().begin().await?;
    credential::Entity::delete_many()
        .filter(credential::Column::UserId.eq(user.id))
        .filter(credential::Column::Kind.eq(KIND_TOTP))
        .exec(&txn)
        .await?;
    recovery_code::Entity::delete_many()
        .filter(recovery_code::Column::UserId.eq(user.id))
        .exec(&txn)
        .await?;
    txn.commit().await?;
    Ok(axum::Json(json!({ "status": "totp_disabled" })).into_response())
}

// ---------------------------------------------------------------------------------------------
// Sign-in

/// Answer of `POST /auth/sign-in` when the password was right and TOTP is on.
#[derive(Serialize, ToSchema)]
pub(crate) struct TotpRequiredResponse {
    #[schema(example = "totp_required")]
    status: &'static str,
    /// Send it to `POST /auth/sign-in/totp` with the code.
    mfa_token: String,
    #[schema(example = 300)]
    expires_in: u64,
}

/// After a correct password: a short-lived `mfa_token` instead of a session.
pub(crate) async fn require_second_factor(
    auth: &Auth,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Response, ApiError> {
    let mfa_token = flow::create(
        auth.db(),
        MFA_FLOW,
        Some(user_id),
        "{}".to_owned(),
        MFA_TTL,
        now,
    )
    .await?;
    Ok(axum::Json(TotpRequiredResponse {
        status: "totp_required",
        mfa_token,
        expires_in: MFA_TTL.as_secs(),
    })
    .into_response())
}

#[derive(Deserialize, ToSchema)]
#[schema(example = json!({"mfa_token": "from POST /auth/sign-in", "code": "123456"}))]
pub(crate) struct MfaRequest {
    mfa_token: String,
    /// A 6-digit code from the app...
    code: Option<String>,
    /// ...or one of the recovery codes.
    recovery_code: Option<String>,
}

/// Second step of a password sign-in with TOTP: the code (or a recovery code). Starts the
/// session like `/auth/sign-in`.
#[utoipa::path(post, path = "/auth/sign-in/totp", tag = "totp", request_body = MfaRequest,
    responses((status = 200, description = "Signed in; the session cookie is set", body = SignedInResponse),
        (status = 400, description = "`invalid_code`, or `invalid_mfa_token` (expired: sign in again)", body = ErrorResponse),
        (status = 429, description = "`rate_limited`: 5 attempts per 15 minutes", body = ErrorResponse)))]
pub(crate) async fn sign_in_totp(
    State(auth): State<Auth>,
    client: ClientInfo,
    headers: HeaderMap,
    ApiJson(request): ApiJson<MfaRequest>,
) -> Result<Response, ApiError> {
    let db = auth.db();
    let invalid_token = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_mfa_token",
            "The sign-in has expired. Sign in again.",
        )
    };
    let row = flow::find(db, MFA_FLOW, &request.mfa_token, auth.now()).await?;
    let user = match row.as_ref().and_then(|r| r.user_id) {
        Some(id) => user::Entity::find_by_id(id).one(db).await?,
        None => None,
    };
    let (Some(row), Some(user)) = (row, user) else {
        security::sign_in_failed(&auth, &client, "totp", "invalid_mfa_token", None, None).await;
        return Err(invalid_token());
    };
    let recovery = request.recovery_code.is_some();
    let checked = check_second_factor(
        &auth,
        &user,
        &client,
        request.code.as_deref(),
        request.recovery_code.as_deref(),
    )
    .await;
    if let Err(err) = checked {
        if err.code() == "invalid_code" {
            let (method, reason) = if recovery {
                ("recovery_code", "invalid_recovery_code")
            } else {
                ("totp", "invalid_totp_code")
            };
            security::sign_in_failed(&auth, &client, method, reason, Some(user.id), None).await;
        }
        return Err(err);
    }
    // The token works once.
    if !flow::delete(db, row.id).await? {
        return Err(invalid_token());
    }
    let method = if recovery {
        "password+recovery_code"
    } else {
        "password+totp"
    };
    let cookie =
        create_session(&auth, user.id, client, &headers, SignInMethod::new(method)).await?;
    Ok(signed_in(user, cookie))
}

pub(crate) fn add_routes(router: axum::Router<Auth>) -> axum::Router<Auth> {
    router
        .route("/auth/totp/enroll", axum::routing::post(enroll))
        .route("/auth/totp/confirm", axum::routing::post(confirm))
        .route("/auth/totp", axum::routing::delete(disable))
        .route("/auth/sign-in/totp", axum::routing::post(sign_in_totp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_codes_are_80_bits_and_normalized() {
        let code = new_recovery_code().unwrap();
        assert_eq!(code.len(), 19, "{code}");
        assert_eq!(code.matches('-').count(), 3);
        assert_eq!(
            recovery_hash(&code),
            recovery_hash(&code.to_uppercase().replace('-', " "))
        );
        assert_ne!(new_recovery_code().unwrap(), code);
    }

    #[test]
    fn codes_match_one_step_either_way() {
        let totp = Builder::new()
            .with_secret(vec![7u8; 20])
            .with_account_name("a")
            .build_noncompliant();
        let now = DateTime::from_timestamp(1_700_000_015, 0).unwrap();
        let step = 1_700_000_015 / 30;
        let code = |t: u64| totp.generate(t).to_string();
        assert_eq!(matching_step(&totp, &code(1_700_000_015), now), Some(step));
        assert_eq!(
            matching_step(&totp, &code(1_700_000_015 - 30), now),
            Some(step - 1)
        );
        assert_eq!(
            matching_step(&totp, &code(1_700_000_015 + 30), now),
            Some(step + 1)
        );
        assert_eq!(matching_step(&totp, &code(1_700_000_015 + 90), now), None);
        assert_eq!(matching_step(&totp, "12345", now), None);
        assert_eq!(matching_step(&totp, "abcdef", now), None);
    }
}
