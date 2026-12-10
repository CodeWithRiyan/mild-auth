//! Codes and links sent by email:
//! - sign-in code: `POST /auth/otp/request`, `POST /auth/otp/verify`;
//! - magic link: `POST /auth/magic-link/request`, `GET /auth/magic-link/verify`;
//! - password reset: `POST /auth/reset/request`, `POST /auth/reset/confirm`.
//!
//! Codes are 6 digits, links carry a 32-byte token; both expire after
//! [`AuthConfig::challenge_ttl`](crate::AuthConfig::challenge_ttl) (10 minutes) and are stored
//! only as hashes. Requesting a new code replaces the previous one.

use axum::extract::rejection::QueryRejection;
use axum::extract::{Form, FromRequest, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, QueryOrder, Set, TransactionTrait,
};
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
use validator::Validate;

use super::account::{mark_email_verified, replace_password};
use super::{
    CheckEmailResponse, ClientInfo, SignInMethod, SignedInResponse, StatusResponse, check_email,
    create_session, enforce_rate_limits, expires_at, find_user_by_email, html_escape, html_page,
    new_token, normalize_email, same_origin, session_token, signed_in, status,
};
use crate::entity::{challenge, session, user};
use crate::error::{ApiError, ApiJson, ErrorResponse};
use crate::{Auth, security, token};

/// Request body with just an email address.
#[derive(Deserialize, Validate, ToSchema)]
#[schema(example = json!({"email": "alice@example.com"}))]
pub(crate) struct EmailRequest {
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
}

#[derive(Deserialize, ToSchema)]
#[schema(example = json!({"email": "alice@example.com", "code": "123456"}))]
pub(crate) struct CodeRequest {
    email: String,
    /// The 6-digit code from the email.
    code: String,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct MagicLinkQuery {
    /// The token from the link in the email.
    token: String,
}

#[derive(Deserialize, Validate, ToSchema)]
#[schema(example = json!({"email": "alice@example.com", "code": "123456", "new_password": "New-Horse-10"}))]
pub(crate) struct ResetConfirmRequest {
    email: String,
    /// The 6-digit code from the reset email.
    code: String,
    /// Same rules as at sign-up: 8 to 128 characters with an uppercase letter, a lowercase
    /// letter, a number and a special character.
    #[validate(
        length(
            min = 8,
            max = 128,
            code = "length",
            message = "must be 8 to 128 characters"
        ),
        custom(function = "crate::validation::password_strength")
    )]
    new_password: String,
}

fn invalid_code() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_code",
        "The code is incorrect or has expired. Request a new code if needed.",
    )
}

fn invalid_link() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_token",
        "This link is invalid or has expired.",
    )
}

fn minutes(auth: &Auth) -> u64 {
    auth.config().challenge_ttl.as_secs().div_ceil(60)
}

/// Validates the email of a request body and applies the rate limits.
async fn accept_email_request(
    auth: &Auth,
    client: &ClientInfo,
    mut request: EmailRequest,
) -> Result<String, ApiError> {
    request.email = normalize_email(&request.email);
    request
        .validate()
        .map_err(|errors| ApiError::validation(&errors))?;
    enforce_rate_limits(
        auth,
        "code",
        auth.config().code_rate_limits,
        client,
        &request.email,
    )
    .await?;
    Ok(request.email)
}

/// Stores a new challenge for `user`, replacing the unused ones with the same purpose.
async fn store_challenge(
    auth: &Auth,
    user: &user::Model,
    purpose: &str,
    code_hash: String,
) -> Result<(), ApiError> {
    let now = auth.now();
    let expires = expires_at(now, auth.config().challenge_ttl)?;
    let txn = auth.db().begin().await?;
    challenge::Entity::update_many()
        .col_expr(challenge::Column::UsedAt, Expr::value(now))
        .col_expr(challenge::Column::UpdatedAt, Expr::value(now))
        .filter(challenge::Column::UserId.eq(user.id))
        .filter(challenge::Column::Purpose.eq(purpose))
        .filter(challenge::Column::UsedAt.is_null())
        .exec(&txn)
        .await?;
    challenge::ActiveModel {
        id: Set(Uuid::now_v7()),
        user_id: Set(Some(user.id)),
        email: Set(Some(user.email.clone())),
        purpose: Set(purpose.to_owned()),
        code_hash: Set(code_hash),
        expires_at: Set(expires),
        attempts: Set(0),
        used_at: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;
    txn.commit().await?;
    Ok(())
}

/// Creates a 6-digit code for `purpose` and mails it, if `email` belongs to an account that
/// `eligible` accepts. Does the same hashing work either way.
async fn issue_code(
    auth: &Auth,
    email: &str,
    purpose: &str,
    eligible: fn(&user::Model) -> bool,
    subject: &str,
    intro: &str,
) -> Result<(), ApiError> {
    let code = token::generate_code().map_err(ApiError::internal)?;
    // Codes are hashed like passwords: 6 digits would be quick to brute-force from a plain hash.
    let code_hash = auth.hash_password(code.clone()).await?;
    let Some(user) = find_user_by_email(auth, email).await?.filter(eligible) else {
        return Ok(());
    };
    store_challenge(auth, &user, purpose, code_hash).await?;
    let body = format!(
        "{intro}\n\n    {code}\n\nThe code expires in {} minutes and works once.\n\
         If you did not ask for it, you can ignore this email.\n",
        minutes(auth)
    );
    auth.send_mail(&user.email, subject, &body)
        .await
        .map_err(|err| ApiError::internal(format_args!("sending {purpose} code: {err}")))
}

/// Checks `code` against the newest unused `purpose` challenge of `email` and uses it up.
///
/// Every attempt counts; after [`AuthConfig::max_code_attempts`](crate::AuthConfig) the code
/// stops working. All failures give the same `invalid_code` answer.
async fn use_code(
    auth: &Auth,
    email: &str,
    purpose: &str,
    code: &str,
) -> Result<challenge::Model, ApiError> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_code());
    }
    let db = auth.db();
    let now = auth.now();
    let max_attempts = i32::try_from(auth.config().max_code_attempts).unwrap_or(i32::MAX);

    let latest = challenge::Entity::find()
        .filter(challenge::Column::Email.eq(email))
        .filter(challenge::Column::Purpose.eq(purpose))
        .filter(challenge::Column::UsedAt.is_null())
        .order_by_desc(challenge::Column::CreatedAt)
        .order_by_desc(challenge::Column::Id)
        .one(db)
        .await?
        .filter(|c| c.expires_at > now && c.attempts < max_attempts);
    let Some(challenge) = latest else {
        auth.verify_password(code.to_owned(), None).await?; // same work as a real check
        return Err(invalid_code());
    };

    // Count the attempt before checking, atomically, so parallel guesses cannot exceed the limit.
    let counted = challenge::Entity::update_many()
        .col_expr(
            challenge::Column::Attempts,
            Expr::col(challenge::Column::Attempts).add(1),
        )
        .col_expr(challenge::Column::UpdatedAt, Expr::value(now))
        .filter(challenge::Column::Id.eq(challenge.id))
        .filter(challenge::Column::Attempts.lt(max_attempts))
        .filter(challenge::Column::UsedAt.is_null())
        .exec(db)
        .await?;
    if counted.rows_affected != 1 {
        return Err(invalid_code());
    }
    if !auth
        .verify_password(code.to_owned(), Some(challenge.code_hash.clone()))
        .await?
    {
        return Err(invalid_code());
    }
    // Use it up; if a parallel request already did, this one loses.
    let used = challenge::Entity::update_many()
        .col_expr(challenge::Column::UsedAt, Expr::value(now))
        .col_expr(challenge::Column::UpdatedAt, Expr::value(now))
        .filter(challenge::Column::Id.eq(challenge.id))
        .filter(challenge::Column::UsedAt.is_null())
        .exec(db)
        .await?;
    if used.rows_affected != 1 {
        return Err(invalid_code());
    }
    Ok(challenge)
}

async fn challenge_user(
    auth: &Auth,
    challenge: &challenge::Model,
) -> Result<Option<user::Model>, ApiError> {
    match challenge.user_id {
        Some(id) => Ok(user::Entity::find_by_id(id).one(auth.db()).await?),
        None => Ok(None),
    }
}

fn is_verified(user: &user::Model) -> bool {
    user.email_verified_at.is_some()
}

fn any_account(_: &user::Model) -> bool {
    true
}

// ---------------------------------------------------------------------------------------------
// Sign-in code

/// Email a 6-digit sign-in code.
///
/// Only for accounts with a verified email. The answer is the same for unknown addresses.
/// Limited to 5 requests per 15 minutes per email address and per IP.
#[utoipa::path(
    post,
    path = "/auth/otp/request",
    tag = "code",
    request_body = EmailRequest,
    responses(
        (status = 202, description = "Code sent if the address has a verified account", body = CheckEmailResponse),
        (status = 422, description = "`validation_failed`: not an email address", body = ErrorResponse),
        (status = 429, description = "`rate_limited`, with a `Retry-After` header", body = ErrorResponse),
    )
)]
pub(crate) async fn otp_request(
    State(auth): State<Auth>,
    client: ClientInfo,
    ApiJson(request): ApiJson<EmailRequest>,
) -> Result<Response, ApiError> {
    let email = accept_email_request(&auth, &client, request).await?;
    issue_code(
        &auth,
        &email,
        challenge::PURPOSE_SIGN_IN,
        is_verified,
        "Your sign-in code",
        "Your sign-in code is:",
    )
    .await?;
    Ok(check_email())
}

/// Sign in with the 6-digit code. Starts a session like `/auth/sign-in`.
///
/// 5 attempts per code; then request a new one.
#[utoipa::path(
    post,
    path = "/auth/otp/verify",
    tag = "code",
    request_body = CodeRequest,
    responses(
        (status = 200, description = "Signed in; the session cookie is set", body = SignedInResponse),
        (status = 400, description = "`invalid_code`: wrong, expired, used or too many attempts", body = ErrorResponse),
    )
)]
pub(crate) async fn otp_verify(
    State(auth): State<Auth>,
    client: ClientInfo,
    headers: HeaderMap,
    ApiJson(request): ApiJson<CodeRequest>,
) -> Result<Response, ApiError> {
    let email = normalize_email(&request.email);
    let used = use_code(&auth, &email, challenge::PURPOSE_SIGN_IN, &request.code).await;
    let user = match used {
        Ok(challenge) => challenge_user(&auth, &challenge).await?,
        Err(err) if err.code() == "invalid_code" => None,
        Err(err) => return Err(err),
    };
    let Some(user) = user else {
        let user_id = find_user_by_email(&auth, &email).await?.map(|u| u.id);
        security::sign_in_failed(
            &auth,
            &client,
            "email_code",
            "invalid_code",
            user_id,
            Some(&email),
        )
        .await;
        return Err(invalid_code());
    };
    let cookie = create_session(
        &auth,
        user.id,
        client,
        &headers,
        SignInMethod::new("email_code"),
    )
    .await?;
    Ok(signed_in(user, cookie))
}

// ---------------------------------------------------------------------------------------------
// Magic link

/// Email a sign-in link (`GET /auth/magic-link/verify?token=...`).
///
/// Only for accounts with a verified email. The answer is the same for unknown addresses.
/// Shares the rate limit with the other code requests.
#[utoipa::path(
    post,
    path = "/auth/magic-link/request",
    tag = "code",
    request_body = EmailRequest,
    responses(
        (status = 202, description = "Link sent if the address has a verified account", body = CheckEmailResponse),
        (status = 422, description = "`validation_failed`: not an email address", body = ErrorResponse),
        (status = 429, description = "`rate_limited`, with a `Retry-After` header", body = ErrorResponse),
    )
)]
pub(crate) async fn magic_link_request(
    State(auth): State<Auth>,
    client: ClientInfo,
    ApiJson(request): ApiJson<EmailRequest>,
) -> Result<Response, ApiError> {
    let email = accept_email_request(&auth, &client, request).await?;
    let link_token = new_token()?;
    if let Some(user) = find_user_by_email(&auth, &email).await?.filter(is_verified) {
        store_challenge(
            &auth,
            &user,
            challenge::PURPOSE_MAGIC_LINK,
            token::hash(&link_token),
        )
        .await?;
        let base = &auth.config().magic_link_url;
        let separator = if base.contains('?') { '&' } else { '?' };
        let body = format!(
            "Open this link to sign in:\n\n{base}{separator}token={link_token}\n\n\
             The link expires in {} minutes and works once.\n\
             If you did not ask for it, you can ignore this email.\n",
            minutes(&auth)
        );
        auth.send_mail(&user.email, "Your sign-in link", &body)
            .await
            .map_err(|err| ApiError::internal(format_args!("sending magic link: {err}")))?;
    }
    Ok(check_email())
}

/// The page the emailed link opens. It only shows a "Sign in" button: mail scanners open
/// links (GET) but do not press buttons, so they cannot use the link up. The button POSTs the
/// token back to this URL.
#[utoipa::path(
    get,
    path = "/auth/magic-link/verify",
    tag = "code",
    params(MagicLinkQuery),
    responses((status = 200, description = "HTML page with a Sign in button; the link is not used yet", content_type = "text/html", body = String))
)]
pub(crate) async fn magic_link_page(
    query: Result<Query<MagicLinkQuery>, QueryRejection>,
) -> Response {
    let token = query.map(|Query(q)| q.token).unwrap_or_default();
    let body = if token.trim().is_empty() {
        "<p>This sign-in link is incomplete. Copy the whole link from the email.</p>".to_owned()
    } else {
        format!(
            "<p>Press the button to finish signing in.</p>\
             <form method=\"post\" action=\"/auth/magic-link/verify\">\
             <input type=\"hidden\" name=\"token\" value=\"{}\">\
             <button type=\"submit\">Sign in</button></form>",
            html_escape(token.trim())
        )
    };
    html_page(StatusCode::OK, "Sign in", &body)
}

#[derive(Deserialize, ToSchema)]
#[schema(example = json!({"token": "the token from the link"}))]
pub(crate) struct MagicLinkRequest {
    token: String,
}

/// Sign in with the token of an emailed link; starts a session like `/auth/sign-in`.
///
/// JSON (`{"token": ...}`) answers with JSON. The form of the link's page
/// (`application/x-www-form-urlencoded`) redirects to `AuthConfig::after_sign_in_url`; such a
/// form must come from this site (checked with the `Origin` header).
#[utoipa::path(
    post,
    path = "/auth/magic-link/verify",
    tag = "code",
    request_body(content = MagicLinkRequest, content_type = "application/json"),
    responses(
        (status = 200, description = "Signed in; the session cookie is set", body = SignedInResponse),
        (status = 303, description = "Signed in from the link's page; redirect to after_sign_in_url"),
        (status = 400, description = "`invalid_token`: unknown, expired or used link", body = ErrorResponse),
    )
)]
pub(crate) async fn magic_link_verify(
    State(auth): State<Auth>,
    client: ClientInfo,
    headers: HeaderMap,
    request: axum::extract::Request,
) -> Result<Response, ApiError> {
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
    if !is_form {
        let ApiJson(body) = ApiJson::<MagicLinkRequest>::from_request(request, &()).await?;
        let (user, cookie) = use_magic_link(&auth, &body.token, client, &headers).await?;
        return Ok(signed_in(user, cookie));
    }

    // The link's own page: refuse forms posted from other sites (login CSRF).
    if !same_origin(&headers) {
        return Ok(html_page(
            StatusCode::FORBIDDEN,
            "Sign in",
            "<p>This form must be sent from this site.</p>",
        ));
    }
    let Ok(Form(body)) = Form::<MagicLinkRequest>::from_request(request, &()).await else {
        return Ok(html_page(
            StatusCode::BAD_REQUEST,
            "Sign in",
            "<p>This sign-in link is invalid or has expired.</p>",
        ));
    };
    match use_magic_link(&auth, &body.token, client, &headers).await {
        Ok((_, cookie)) => {
            let mut response = Redirect::to(&auth.config().after_sign_in_url).into_response();
            response.headers_mut().insert(header::SET_COOKIE, cookie);
            Ok(response)
        }
        Err(err) if err.code() == "invalid_token" => Ok(html_page(
            StatusCode::BAD_REQUEST,
            "Sign in",
            "<p>This sign-in link is invalid or has expired. Request a new one.</p>",
        )),
        Err(err) => Err(err),
    }
}

/// Uses up a magic link token and starts a session.
async fn use_magic_link(
    auth: &Auth,
    token_value: &str,
    client: ClientInfo,
    headers: &HeaderMap,
) -> Result<(user::Model, axum::http::HeaderValue), ApiError> {
    let Some(user) = take_magic_link(auth, token_value).await? else {
        security::sign_in_failed(auth, &client, "magic_link", "invalid_link", None, None).await;
        return Err(invalid_link());
    };
    let cookie = create_session(
        auth,
        user.id,
        client,
        headers,
        SignInMethod::new("magic_link"),
    )
    .await?;
    Ok((user, cookie))
}

/// The user of a valid magic link token, which is used up; `None` if the link is unknown,
/// used or expired.
async fn take_magic_link(auth: &Auth, token_value: &str) -> Result<Option<user::Model>, ApiError> {
    let now = auth.now();
    let db = auth.db();
    let found = challenge::Entity::find()
        .filter(challenge::Column::CodeHash.eq(token::hash(token_value.trim())))
        .filter(challenge::Column::Purpose.eq(challenge::PURPOSE_MAGIC_LINK))
        .filter(challenge::Column::UsedAt.is_null())
        .one(db)
        .await?
        .filter(|c| c.expires_at > now);
    let Some(found) = found else {
        return Ok(None);
    };
    let used = challenge::Entity::update_many()
        .col_expr(challenge::Column::UsedAt, Expr::value(now))
        .col_expr(challenge::Column::UpdatedAt, Expr::value(now))
        .filter(challenge::Column::Id.eq(found.id))
        .filter(challenge::Column::UsedAt.is_null())
        .exec(db)
        .await?;
    if used.rows_affected != 1 {
        return Ok(None);
    }
    challenge_user(auth, &found).await
}

// ---------------------------------------------------------------------------------------------
// Password reset

/// Email a 6-digit password reset code.
///
/// The answer is the same for unknown addresses. Shares the rate limit with the other code
/// requests.
#[utoipa::path(
    post,
    path = "/auth/reset/request",
    tag = "code",
    request_body = EmailRequest,
    responses(
        (status = 202, description = "Code sent if the address has an account", body = CheckEmailResponse),
        (status = 422, description = "`validation_failed`: not an email address", body = ErrorResponse),
        (status = 429, description = "`rate_limited`, with a `Retry-After` header", body = ErrorResponse),
    )
)]
pub(crate) async fn reset_request(
    State(auth): State<Auth>,
    client: ClientInfo,
    ApiJson(request): ApiJson<EmailRequest>,
) -> Result<Response, ApiError> {
    let email = accept_email_request(&auth, &client, request).await?;
    issue_code(
        &auth,
        &email,
        challenge::PURPOSE_RESET_PASSWORD,
        any_account,
        "Your password reset code",
        "Your password reset code is:",
    )
    .await?;
    Ok(check_email())
}

/// Set a new password with the 6-digit reset code.
///
/// Signs out every other session of the user (the session of this browser, if any, stays),
/// confirms the email address and cancels other pending codes. 5 attempts per code.
#[utoipa::path(
    post,
    path = "/auth/reset/confirm",
    tag = "code",
    request_body = ResetConfirmRequest,
    responses(
        (status = 200, description = "Password changed", body = StatusResponse,
            example = json!({"status": "password_reset"})),
        (status = 400, description = "`invalid_code`: wrong, expired, used or too many attempts", body = ErrorResponse),
        (status = 422, description = "`validation_failed`: the new password breaks the rules", body = ErrorResponse),
    )
)]
pub(crate) async fn reset_confirm(
    State(auth): State<Auth>,
    headers: HeaderMap,
    ApiJson(mut request): ApiJson<ResetConfirmRequest>,
) -> Result<Response, ApiError> {
    // Check the new password before the code, so a typo does not use up an attempt.
    request
        .validate()
        .map_err(|errors| ApiError::validation(&errors))?;
    let email = normalize_email(&request.email);
    let challenge = use_code(
        &auth,
        &email,
        challenge::PURPOSE_RESET_PASSWORD,
        &request.code,
    )
    .await?;
    let user = challenge_user(&auth, &challenge)
        .await?
        .ok_or_else(invalid_code)?;

    let hash = auth
        .hash_password(std::mem::take(&mut request.new_password))
        .await?;
    let current =
        session_token(&headers, &auth.config().session_cookie_name).map(|t| token::hash(&t));
    let now = auth.now();

    let txn = auth.db().begin().await?;
    replace_password(&txn, user.id, &hash, now).await?;
    // Receiving the code proves the mailbox, so the address is verified now.
    mark_email_verified(&txn, user.id, now).await?;
    let mut others = session::Entity::find().filter(session::Column::UserId.eq(user.id));
    if let Some(current) = current {
        others = others.filter(session::Column::TokenHash.ne(current));
    }
    let others: Vec<Uuid> = others.all(&txn).await?.into_iter().map(|s| s.id).collect();
    // Signs the other sessions out, including the tokens they handed out.
    super::end_sessions(&txn, others, now).await?;
    challenge::Entity::update_many()
        .col_expr(challenge::Column::UsedAt, Expr::value(now))
        .col_expr(challenge::Column::UpdatedAt, Expr::value(now))
        .filter(challenge::Column::UserId.eq(user.id))
        .filter(challenge::Column::UsedAt.is_null())
        .exec(&txn)
        .await?;
    txn.commit().await?;

    Ok(status("password_reset"))
}
