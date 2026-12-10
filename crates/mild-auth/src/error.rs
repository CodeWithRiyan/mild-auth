//! JSON errors and the request id.
//!
//! Every error response from the auth routes has the body
//! `{"error": {"code": "...", "message": "...", "request_id": "...", "details": ...}}`
//! (`details` only when there is something useful to add) and an `x-request-id` header with
//! the same id. Messages are fixed strings written here: database errors, paths and user input
//! such as passwords are logged with the request id, never sent to the client.

use std::borrow::Cow;
use std::fmt::Display;

use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, Request};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

/// Header carrying the request id, read from the request when valid and always set on the response.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Id of the current request, in the request extensions of the auth routes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestId(pub String);

/// An error answered as JSON. Build it with the constructors; the body is written by the
/// request id middleware, which knows the request id.
#[derive(Debug, Clone)]
pub struct ApiError(Box<ErrorInner>);

#[derive(Debug, Clone)]
struct ErrorInner {
    status: StatusCode,
    code: &'static str,
    message: Cow<'static, str>,
    details: Option<Value>,
    /// Logged with the request id, never sent.
    internal: Option<String>,
    /// Extra response headers, e.g. `Retry-After`.
    headers: Vec<(HeaderName, HeaderValue)>,
    /// When known, the error renders its own body (used outside the auth routes).
    request_id: Option<String>,
}

impl ApiError {
    pub fn new(
        status: StatusCode,
        code: &'static str,
        message: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self(Box::new(ErrorInner {
            status,
            code,
            message: message.into(),
            details: None,
            internal: None,
            headers: Vec::new(),
            request_id: None,
        }))
    }

    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.0.headers.push((name, value));
        self
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.0.details = Some(details);
        self
    }

    /// 500 with a generic message; `cause` is only logged.
    pub fn internal(cause: impl Display) -> Self {
        let mut error = Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Something went wrong on our side. Please try again later.",
        );
        error.0.internal = Some(cause.to_string());
        error
    }

    /// 422 listing each invalid field with its validation codes and messages (never the values).
    pub fn validation(errors: &validator::ValidationErrors) -> Self {
        let mut fields = serde_json::Map::new();
        for (field, field_errors) in errors.field_errors() {
            let list: Vec<Value> = field_errors
                .iter()
                .map(|e| json!({ "code": e.code, "message": e.message }))
                .collect();
            fields.insert(field.to_string(), Value::Array(list));
        }
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
            "Some fields are invalid.",
        )
        .with_details(json!({ "fields": fields }))
    }

    /// Renders the JSON body right away with this request id, for errors produced outside the
    /// auth routes (e.g. by the extractors in the app's handlers).
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.0.request_id = Some(request_id.into());
        self
    }

    pub fn status(&self) -> StatusCode {
        self.0.status
    }

    pub fn code(&self) -> &'static str {
        self.0.code
    }
}

impl From<sea_orm::DbErr> for ApiError {
    fn from(err: sea_orm::DbErr) -> Self {
        Self::internal(format_args!("database: {err}"))
    }
}

impl From<crate::password::PasswordError> for ApiError {
    fn from(err: crate::password::PasswordError) -> Self {
        Self::internal(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Some(request_id) = self.0.request_id.clone() {
            return render(self, &request_id);
        }
        let mut response = self.0.status.into_response();
        response.extensions_mut().insert(self);
        response
    }
}

/// Writes the JSON body of an [`ApiError`] with the request id.
fn render(error: ApiError, request_id: &str) -> Response {
    let error = *error.0;
    if let Some(cause) = &error.internal {
        tracing::error!(request_id, code = error.code, %cause, "auth request failed");
    }
    let mut body = json!({
        "code": error.code,
        "message": error.message,
        "request_id": request_id,
    });
    if let Some(details) = error.details {
        body["details"] = details;
    }
    let mut response = (error.status, axum::Json(json!({ "error": body }))).into_response();
    response.headers_mut().extend(error.headers);
    if let Ok(value) = HeaderValue::from_str(request_id) {
        response.headers_mut().insert(REQUEST_ID_HEADER, value);
    }
    response
}

/// The request id of `parts`: the one set by the auth middleware, else a valid client
/// `x-request-id`, else a new one.
pub(crate) fn request_id_of(parts: &axum::http::request::Parts) -> String {
    parts
        .extensions
        .get::<RequestId>()
        .map(|id| id.0.clone())
        .or_else(|| {
            parts
                .headers
                .get(REQUEST_ID_HEADER)
                .and_then(valid_request_id)
        })
        .unwrap_or_else(|| uuid::Uuid::now_v7().to_string())
}

/// Accepts a client-supplied request id only when it is short and plain.
fn valid_request_id(value: &HeaderValue) -> Option<String> {
    let value = value.to_str().ok()?;
    let ok = !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    ok.then(|| value.to_owned())
}

/// Middleware for the auth routes: assigns the request id, turns [`ApiError`]s and axum's own
/// 405 responses into JSON error bodies, and marks responses `Cache-Control: no-store`.
pub(crate) async fn request_context(request: Request, next: Next) -> Response {
    let (mut parts, body) = request.into_parts();
    let request_id = ensure_request_id(&mut parts.extensions, &parts.headers);
    let mut response = next.run(Request::from_parts(parts, body)).await;
    if response.status() == StatusCode::METHOD_NOT_ALLOWED
        && response.extensions().get::<ApiError>().is_none()
    {
        response.extensions_mut().insert(ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "This endpoint does not support this HTTP method.",
        ));
    }
    let mut response = render_pending(response, &request_id);
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        headers.insert(REQUEST_ID_HEADER, value);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The request id in `extensions`, or a new one (a valid client `x-request-id`, else a fresh
/// id) stored there.
pub(crate) fn ensure_request_id(
    extensions: &mut axum::http::Extensions,
    headers: &axum::http::HeaderMap,
) -> String {
    if let Some(RequestId(id)) = extensions.get::<RequestId>() {
        return id.clone();
    }
    let id = headers
        .get(REQUEST_ID_HEADER)
        .and_then(valid_request_id)
        .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
    extensions.insert(RequestId(id.clone()));
    id
}

/// Writes the JSON body of an [`ApiError`] left in the response by a handler or extractor,
/// keeping headers already set (Set-Cookie, Allow).
pub(crate) fn render_pending(mut response: Response, request_id: &str) -> Response {
    let Some(error) = response.extensions_mut().remove::<ApiError>() else {
        return response;
    };
    let (mut parts, _) = response.into_parts();
    let rendered = render(error, request_id);
    parts.status = rendered.status();
    let (rendered_parts, body) = rendered.into_parts();
    parts.headers.extend(rendered_parts.headers);
    Response::from_parts(parts, body)
}

/// `axum::Json` whose rejections are [`ApiError`]s. The messages never echo the body, since
/// serde's messages can quote submitted values such as a password.
pub(crate) struct ApiJson<T>(pub T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    axum::Json<T>: FromRequest<S, Rejection = JsonRejection>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(request, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(match rejection {
                JsonRejection::MissingJsonContentType(_) => ApiError::new(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "unsupported_media_type",
                    "Send the request body as JSON with Content-Type: application/json.",
                ),
                JsonRejection::JsonSyntaxError(_) => ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_json",
                    "The request body is not valid JSON.",
                ),
                JsonRejection::JsonDataError(_) => ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_body",
                    "The request body is missing fields or has fields of the wrong type.",
                ),
                JsonRejection::BytesRejection(r) if r.status() == StatusCode::PAYLOAD_TOO_LARGE => {
                    ApiError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload_too_large",
                        "The request body is too large.",
                    )
                }
                other => ApiError::new(
                    other.status(),
                    "invalid_request",
                    "The request could not be read.",
                ),
            }),
        }
    }
}

/// Body of every error response (for the OpenAPI document).
#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct ErrorResponse {
    pub error: ErrorObject,
}

/// The `error` object of [`ErrorResponse`].
#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct ErrorObject {
    /// Stable, machine-readable code, e.g. `invalid_credentials`.
    #[schema(example = "invalid_credentials")]
    pub code: String,
    /// Human-readable explanation; never contains SQL, paths or submitted values.
    #[schema(example = "The email or password is incorrect.")]
    pub message: String,
    /// Also in the `x-request-id` response header; quote it when reporting a problem.
    #[schema(example = "019a8f3c-5f2e-7c1a-9d3b-2f6e4a1b7c90")]
    pub request_id: String,
    /// Only for some errors, e.g. `{"fields": {"password": [{"code": "too_weak", "message": "..."}]}}`
    /// or `{"retry_after_seconds": 840}`.
    #[schema(value_type = Option<Object>)]
    pub details: Option<Value>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_ids_from_clients_are_checked() {
        let ok = |s: &str| valid_request_id(&HeaderValue::from_str(s).unwrap());
        assert_eq!(ok("abc-123_X.y"), Some("abc-123_X.y".to_owned()));
        assert_eq!(ok(""), None);
        assert_eq!(ok("has space"), None);
        assert_eq!(ok("<script>"), None);
        assert_eq!(ok(&"a".repeat(65)), None);
    }
}
