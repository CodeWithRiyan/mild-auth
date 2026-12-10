//! Email + password: `POST /auth/sign-up`, `/auth/verify-email`, `/auth/sign-in`, `/auth/sign-out`.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use chrono::{DateTime, Utc};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, Set, SqlErr,
    TransactionTrait,
};
use serde::Deserialize;
use utoipa::ToSchema;
use uuid::Uuid;
use validator::Validate;

use super::{
    CheckEmailResponse, ClientInfo, SignInMethod, SignedInResponse, StatusResponse, check_email,
    create_session, delete_session, enforce_rate_limits, expired_session_cookie, expires_at,
    find_user_by_email, new_token, normalize_email, session_token, signed_in, status,
};
use crate::entity::{credential, one_time_token, user};
use crate::error::{ApiError, ApiJson, ErrorResponse};
use crate::{Auth, password, security, token};

#[derive(Deserialize, Validate, ToSchema)]
#[schema(example = json!({"email": "alice@example.com", "password": "Correct-Horse-9", "name": "Alice"}))]
pub(crate) struct SignUpRequest {
    /// 5 to 254 characters, a valid address; stored lowercase.
    #[validate(
        length(
            min = 5,
            max = 254,
            code = "length",
            message = "must be 5 to 254 characters"
        ),
        email(code = "invalid_email", message = "must be a valid email address")
    )]
    email: String,
    /// 8 to 128 characters with at least one uppercase letter, one lowercase letter, one number
    /// and one special character such as `$` or `%`. Only its Argon2id hash is stored.
    #[validate(
        length(
            min = 8,
            max = 128,
            code = "length",
            message = "must be 8 to 128 characters"
        ),
        custom(function = "crate::validation::password_strength")
    )]
    password: String,
    /// Optional; when given, 3 to 100 characters after trimming, no line breaks.
    #[validate(
        length(
            min = 3,
            max = 100,
            code = "length",
            message = "must be 3 to 100 characters"
        ),
        custom(function = "crate::validation::no_control_characters")
    )]
    name: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct VerifyEmailRequest {
    /// The `token` from the link in the verification email.
    token: String,
}

#[derive(Deserialize, ToSchema)]
#[schema(example = json!({"email": "alice@example.com", "password": "Correct-Horse-9"}))]
pub(crate) struct SignInRequest {
    email: String,
    password: String,
}

fn invalid_credentials() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
        "The email or password is incorrect.",
    )
}

fn invalid_token() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_token",
        "This link is invalid or has expired.",
    )
}

// ---------------------------------------------------------------------------------------------
// Mails

fn verification_link(auth: &Auth, token: &str) -> String {
    let base = &auth.config().verify_email_url;
    let separator = if base.contains('?') { '&' } else { '?' };
    format!("{base}{separator}token={token}")
}

async fn send_verification_mail(auth: &Auth, email: &str, token: &str) -> Result<(), ApiError> {
    let hours = auth.config().verify_email_ttl.as_secs() / 3600;
    let body = format!(
        "Please confirm your email address by opening this link:\n\n{}\n\n\
         The link works once and expires in {hours} hours.\n\
         If you did not sign up, you can ignore this email.\n",
        verification_link(auth, token)
    );
    auth.send_mail(email, "Confirm your email address", &body)
        .await
        .map_err(|err| ApiError::internal(format_args!("sending verification mail: {err}")))
}

async fn send_account_exists_mail(auth: &Auth, email: &str) -> Result<(), ApiError> {
    let body = "Someone tried to sign up with this email address, but you already have an \
                account.\n\nIf this was you, sign in instead. If it was not, you can ignore \
                this email; your account has not been changed.\n";
    auth.send_mail(email, "You already have an account", body)
        .await
        .map_err(|err| ApiError::internal(format_args!("sending account-exists mail: {err}")))
}

// ---------------------------------------------------------------------------------------------
// POST /auth/sign-up

/// Create an account with email and password.
///
/// Sends a verification link. The answer is the same whether the email is new, waiting for
/// verification or already registered; the mailbox owner gets the details by email.
#[utoipa::path(
    post,
    path = "/auth/sign-up",
    tag = "password",
    request_body = SignUpRequest,
    responses(
        (status = 202, description = "Email sent (or the address already has an account)", body = CheckEmailResponse),
        (status = 422, description = "Invalid fields (`validation_failed`, see `details.fields`)", body = ErrorResponse),
        (status = 429, description = "`rate_limited`: 5 per hour per email, 20 per hour per IP", body = ErrorResponse),
    )
)]
pub(crate) async fn sign_up(
    State(auth): State<Auth>,
    client: ClientInfo,
    ApiJson(mut request): ApiJson<SignUpRequest>,
) -> Result<Response, ApiError> {
    request.email = normalize_email(&request.email);
    request.name = request
        .name
        .map(|n| n.trim().to_owned())
        .filter(|n| !n.is_empty());
    request
        .validate()
        .map_err(|errors| ApiError::validation(&errors))?;
    enforce_rate_limits(
        &auth,
        "sign_up",
        auth.config().sign_up_rate_limits,
        &client,
        &request.email,
    )
    .await?;

    // Hash first, in every case, so new and existing emails take about as long.
    let password_hash = auth
        .hash_password(std::mem::take(&mut request.password))
        .await?;

    match find_user_by_email(&auth, &request.email).await? {
        None => match create_user(&auth, &request, &password_hash).await {
            Ok(token) => send_verification_mail(&auth, &request.email, &token).await?,
            // Someone signed up with this email at the same moment: same answer, no mail.
            Err(err) if matches!(err.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) => {}
            Err(err) => return Err(err.into()),
        },
        Some(user) if user.email_verified_at.is_none() => {
            // Not verified yet: the newest sign-up wins and only the newest link works.
            let token = restart_verification(&auth, &user, &password_hash).await?;
            send_verification_mail(&auth, &user.email, &token).await?;
        }
        Some(user) => send_account_exists_mail(&auth, &user.email).await?,
    }
    Ok(check_email())
}

/// Inserts the user, the password credential and a verification token; returns the token.
async fn create_user(
    auth: &Auth,
    request: &SignUpRequest,
    password_hash: &str,
) -> Result<String, DbErr> {
    let token = token::generate().map_err(|err| DbErr::Custom(format!("token: {err}")))?;
    let now = auth.now();
    let expires = expires_at(now, auth.config().verify_email_ttl)
        .map_err(|_| DbErr::Custom("verify_email_ttl is out of range".into()))?;
    let user_id = Uuid::now_v7();

    let txn = auth.db().begin().await?;
    user::ActiveModel {
        id: Set(user_id),
        email: Set(request.email.clone()),
        email_verified_at: Set(None),
        name: Set(request.name.clone()),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;
    insert_password(&txn, user_id, password_hash, now).await?;
    insert_verify_token(&txn, user_id, &token, expires, now).await?;
    crate::organization::on_user_created(&txn, auth.config(), user_id, now).await?;
    txn.commit().await?;
    Ok(token)
}

/// For an unverified user: replaces the password and the pending verification token.
async fn restart_verification(
    auth: &Auth,
    user: &user::Model,
    password_hash: &str,
) -> Result<String, ApiError> {
    let token = new_token()?;
    let now = auth.now();
    let expires = expires_at(now, auth.config().verify_email_ttl)?;

    let txn = auth.db().begin().await?;
    replace_password(&txn, user.id, password_hash, now).await?;
    one_time_token::Entity::delete_many()
        .filter(one_time_token::Column::UserId.eq(user.id))
        .filter(one_time_token::Column::Purpose.eq(one_time_token::PURPOSE_VERIFY_EMAIL))
        .exec(&txn)
        .await?;
    insert_verify_token(&txn, user.id, &token, expires, now).await?;
    txn.commit().await?;
    Ok(token)
}

/// Deletes the user's password credential (if any) and inserts one with `hash`.
pub(crate) async fn replace_password(
    db: &impl ConnectionTrait,
    user_id: Uuid,
    hash: &str,
    now: DateTime<Utc>,
) -> Result<(), DbErr> {
    credential::Entity::delete_many()
        .filter(credential::Column::UserId.eq(user_id))
        .filter(credential::Column::Kind.eq(credential::KIND_PASSWORD))
        .exec(db)
        .await?;
    insert_password(db, user_id, hash, now).await
}

async fn insert_password(
    db: &impl ConnectionTrait,
    user_id: Uuid,
    hash: &str,
    now: DateTime<Utc>,
) -> Result<(), DbErr> {
    credential::ActiveModel {
        id: Set(Uuid::now_v7()),
        user_id: Set(user_id),
        kind: Set(credential::KIND_PASSWORD.to_owned()),
        secret_hash: Set(hash.to_owned()),
        last_used_step: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await
    .map(|_| ())
}

async fn insert_verify_token(
    db: &impl ConnectionTrait,
    user_id: Uuid,
    token: &str,
    expires: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<(), DbErr> {
    one_time_token::ActiveModel {
        id: Set(Uuid::now_v7()),
        user_id: Set(user_id),
        purpose: Set(one_time_token::PURPOSE_VERIFY_EMAIL.to_owned()),
        token_hash: Set(token::hash(token)),
        expires_at: Set(expires),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------------------------
// POST /auth/verify-email

/// Confirm the email address with the token from the verification link. Each link works once.
#[utoipa::path(
    post,
    path = "/auth/verify-email",
    tag = "password",
    request_body = VerifyEmailRequest,
    responses(
        (status = 200, description = "Email verified", body = StatusResponse,
            example = json!({"status": "email_verified"})),
        (status = 400, description = "`invalid_token`: unknown, used or expired", body = ErrorResponse),
    )
)]
pub(crate) async fn verify_email(
    State(auth): State<Auth>,
    ApiJson(request): ApiJson<VerifyEmailRequest>,
) -> Result<Response, ApiError> {
    let token_hash = token::hash(request.token.trim());
    let now = auth.now();

    let txn = auth.db().begin().await?;
    let Some(row) = one_time_token::Entity::find()
        .filter(one_time_token::Column::TokenHash.eq(token_hash))
        .filter(one_time_token::Column::Purpose.eq(one_time_token::PURPOSE_VERIFY_EMAIL))
        .one(&txn)
        .await?
    else {
        return Err(invalid_token());
    };
    // One-time: whoever deletes the row uses the token; a concurrent second use finds nothing.
    let deleted = one_time_token::Entity::delete_by_id(row.id)
        .exec(&txn)
        .await?;
    if deleted.rows_affected != 1 {
        return Err(invalid_token());
    }
    if row.expires_at <= now {
        txn.commit().await?; // an expired token is removed all the same
        return Err(invalid_token());
    }
    mark_email_verified(&txn, row.user_id, now).await?;
    txn.commit().await?;

    Ok(status("email_verified"))
}

/// Sets `email_verified_at` (if not set yet) and removes pending verification links.
pub(crate) async fn mark_email_verified(
    db: &impl ConnectionTrait,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(), DbErr> {
    user::Entity::update_many()
        .col_expr(user::Column::EmailVerifiedAt, Expr::value(now))
        .col_expr(user::Column::UpdatedAt, Expr::value(now))
        .filter(user::Column::Id.eq(user_id))
        .filter(user::Column::EmailVerifiedAt.is_null())
        .exec(db)
        .await?;
    one_time_token::Entity::delete_many()
        .filter(one_time_token::Column::UserId.eq(user_id))
        .filter(one_time_token::Column::Purpose.eq(one_time_token::PURPOSE_VERIFY_EMAIL))
        .exec(db)
        .await
        .map(|_| ())
}

// ---------------------------------------------------------------------------------------------
// POST /auth/sign-in

/// Sign in with email and password.
///
/// Starts a session: the `mild_session` cookie (HttpOnly, Secure, SameSite=Lax) holds a new
/// random token on every sign-in; a session the browser already had is ended.
#[utoipa::path(
    post,
    path = "/auth/sign-in",
    tag = "password",
    request_body = SignInRequest,
    responses(
        (status = 200, description = "Signed in; the session cookie is set", body = SignedInResponse,
            headers(("set-cookie" = String, description = "mild_session=<token>; Path=/; Max-Age=...; HttpOnly; Secure; SameSite=Lax"))),
        (status = 401, description = "`invalid_credentials`: wrong email or password (same answer for both)", body = ErrorResponse),
        (status = 403, description = "`email_not_verified`: the password is right but the email is not confirmed yet", body = ErrorResponse),
        (status = 429, description = "`rate_limited`: 10 attempts per 15 minutes per email, 100 per IP", body = ErrorResponse),
    )
)]
pub(crate) async fn sign_in(
    State(auth): State<Auth>,
    client: ClientInfo,
    headers: HeaderMap,
    ApiJson(request): ApiJson<SignInRequest>,
) -> Result<Response, ApiError> {
    let email = normalize_email(&request.email);
    let db = auth.db();
    // Every attempt counts, before the password is checked.
    enforce_rate_limits(
        &auth,
        "sign_in",
        auth.config().sign_in_rate_limits,
        &client,
        &email,
    )
    .await?;

    let user = find_user_by_email(&auth, &email).await?;
    let credential = match &user {
        Some(user) => {
            credential::Entity::find()
                .filter(credential::Column::UserId.eq(user.id))
                .filter(credential::Column::Kind.eq(credential::KIND_PASSWORD))
                .one(db)
                .await?
        }
        None => None,
    };
    // Unknown emails are checked against a dummy hash: same time, same answer.
    let stored = credential.as_ref().map(|c| c.secret_hash.clone());
    let password = request.password;
    let matches = auth.verify_password(password.clone(), stored).await?;
    // Logged with the reason; the password itself is never logged.
    let failure = match (&user, &credential, matches) {
        (Some(_), Some(_), true) => None,
        (None, _, _) => Some("unknown_email"),
        (Some(_), None, _) => Some("no_password"),
        (Some(_), Some(_), false) => Some("wrong_password"),
    };
    if let Some(reason) = failure {
        let user_id = user.as_ref().map(|u| u.id);
        security::sign_in_failed(&auth, &client, "password", reason, user_id, Some(&email)).await;
        return Err(invalid_credentials());
    }
    let (Some(user), Some(credential)) = (user, credential) else {
        return Err(invalid_credentials());
    };

    // Upgrade a hash made with older Argon2 parameters while we have the password.
    let params = auth.config().password;
    if password::needs_rehash(&credential.secret_hash, &params) {
        let hash = auth.hash_password(password).await?;
        let mut active: credential::ActiveModel = credential.into();
        active.secret_hash = Set(hash);
        active.updated_at = Set(auth.now());
        active.update(db).await?;
    }

    if auth.config().require_verified_email && user.email_verified_at.is_none() {
        security::sign_in_failed(
            &auth,
            &client,
            "password",
            "email_not_verified",
            Some(user.id),
            Some(&email),
        )
        .await;
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "email_not_verified",
            "Confirm your email address with the link we sent before signing in.",
        ));
    }

    // TOTP on: a second step instead of the session.
    #[cfg(feature = "totp")]
    if crate::totp::is_enabled(db, user.id).await? {
        return crate::totp::require_second_factor(&auth, user.id, auth.now()).await;
    }

    let cookie = create_session(
        &auth,
        user.id,
        client,
        &headers,
        SignInMethod::new("password"),
    )
    .await?;
    Ok(signed_in(user, cookie))
}

// ---------------------------------------------------------------------------------------------
// POST /auth/sign-out

/// Sign out: ends the session of the `mild_session` cookie and clears the cookie.
/// Answers the same without a cookie, so it is safe to call twice.
#[utoipa::path(
    post,
    path = "/auth/sign-out",
    tag = "password",
    security(("session_cookie" = [])),
    responses(
        (status = 200, description = "Signed out; the cookie is cleared", body = StatusResponse,
            example = json!({"status": "signed_out"})),
    )
)]
pub(crate) async fn sign_out(
    State(auth): State<Auth>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Some(token) = session_token(&headers, &auth.config().session_cookie_name) {
        delete_session(auth.db(), &token, auth.now()).await?;
    }
    let mut response = status("signed_out");
    response
        .headers_mut()
        .insert(header::SET_COOKIE, expired_session_cookie(&auth)?);
    Ok(response)
}
