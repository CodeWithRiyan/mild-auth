//! Calls to the library's JSON routes, in-process, on behalf of the browser.

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use serde_json::Value;
use tower::ServiceExt;

use crate::AppState;

/// What a call forwards from the browser's request: its cookies, User-Agent, organization
/// header and address (for sessions, rate limits and the security log).
#[derive(Clone, Default)]
pub(crate) struct Browser {
    cookie: Option<HeaderValue>,
    user_agent: Option<HeaderValue>,
    organization: Option<HeaderValue>,
    peer: Option<ConnectInfo<SocketAddr>>,
}

impl<S: Send + Sync> FromRequestParts<S> for Browser {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let headers = &parts.headers;
        let cookies: Vec<&str> = headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        Ok(Self {
            cookie: (!cookies.is_empty())
                .then(|| HeaderValue::from_str(&cookies.join("; ")).ok())
                .flatten(),
            user_agent: headers.get(header::USER_AGENT).cloned(),
            organization: headers
                .get(mild_auth::organization::ORGANIZATION_HEADER)
                .cloned(),
            peer: parts.extensions.get::<ConnectInfo<SocketAddr>>().cloned(),
        })
    }
}

/// The answer of a library route.
pub(crate) struct Reply {
    pub(crate) status: StatusCode,
    pub(crate) json: Value,
    /// `Set-Cookie` values to pass on to the browser (e.g. the new session).
    pub(crate) cookies: Vec<HeaderValue>,
}

/// An error of a library route, for showing next to a form.
#[derive(Debug, Clone, Default)]
pub(crate) struct Problem {
    pub(crate) message: String,
    /// (field, message) for `validation_failed`.
    pub(crate) fields: Vec<(String, String)>,
}

impl Problem {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            fields: Vec::new(),
        }
    }
}

impl Reply {
    pub(crate) fn ok(&self) -> bool {
        self.status.is_success()
    }

    /// `error.code`, or "" for a success.
    pub(crate) fn code(&self) -> &str {
        self.json["error"]["code"].as_str().unwrap_or_default()
    }

    pub(crate) fn problem(&self) -> Problem {
        let error = &self.json["error"];
        let mut fields = Vec::new();
        if let Some(map) = error["details"]["fields"].as_object() {
            for (field, errors) in map {
                for error in errors.as_array().into_iter().flatten() {
                    let message = error["message"].as_str().unwrap_or("is invalid");
                    fields.push((field.clone(), message.to_owned()));
                }
            }
        }
        let mut message = error["message"]
            .as_str()
            .unwrap_or("Something went wrong.")
            .to_owned();
        if let Some(code) = error["details"]["permission"].as_str() {
            message = format!("{message} (needs {code})");
        }
        if let Some(seconds) = error["details"]["retry_after_seconds"].as_u64() {
            message = format!("{message} Try again in {} minute(s).", seconds.div_ceil(60));
        }
        Problem { message, fields }
    }
}

impl AppState {
    /// Sends `body` as JSON to the library route `method path` as the browser.
    pub(crate) async fn call(
        &self,
        browser: &Browser,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Reply {
        let mut request = Request::builder().method(method).uri(path);
        let headers = request.headers_mut().expect("valid request");
        copy(headers, header::COOKIE, &browser.cookie);
        copy(headers, header::USER_AGENT, &browser.user_agent);
        copy(
            headers,
            mild_auth::organization::ORGANIZATION_HEADER,
            &browser.organization,
        );
        let body = match body {
            Some(json) => {
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let mut request = request.body(body).expect("valid request");
        if let Some(peer) = browser.peer {
            request.extensions_mut().insert(peer);
        }
        let response = match self.api.clone().oneshot(request).await {
            Ok(response) => response,
            Err(never) => match never {},
        };
        let status = response.status();
        let cookies = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .cloned()
            .collect();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap_or_default();
        Reply {
            status,
            json: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            cookies,
        }
    }
}

fn copy(
    headers: &mut HeaderMap,
    name: impl axum::http::header::IntoHeaderName,
    value: &Option<HeaderValue>,
) {
    if let Some(value) = value {
        headers.insert(name, value.clone());
    }
}
