//! Permission codes and the `RequirePermission` extractor.
//!
//! A code is `resource:action` in lowercase, e.g. `bookings:create`: each part starts with a
//! letter and continues with letters, digits, `_` or `-`. Two wildcards exist:
//! - `bookings:*` matches every action on `bookings` (`bookings:create`, `bookings:export`,
//!   and actions added later), but nothing on other resources;
//! - `*:*` (held by the owner role) matches every code.
//!
//! Codes are validated whenever a role is saved.
//!
//! Checking a permission in a handler:
//!
//! ```
//! use mild_auth::permission::RequirePermission;
//!
//! mild_auth::permission!(pub BookingsCreate = "bookings:create");
//!
//! // 403 `forbidden` unless the principal holds `bookings:create` in the current unit.
//! async fn create_booking(principal: RequirePermission<BookingsCreate>) -> String {
//!     format!("created in unit {}", principal.unit_id())
//! }
//! ```
//!
//! or, for a code known only at run time, `principal.require_permission("bookings:create")?`.
//! (A Rust extractor cannot take a string argument, hence the small marker type.)

use std::collections::BTreeSet;
use std::fmt;
use std::marker::PhantomData;

use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use serde::Serialize;
use serde_json::json;

use crate::error::{ApiError, request_id_of};
use crate::principal::Principal;

/// The code that matches every code; held by the owner role.
pub const ALL: &str = "*:*";
/// Name of the role every organization starts with; it holds [`ALL`].
pub const OWNER_ROLE: &str = "Owner";

/// Codes checked by mild-auth's own routes.
pub const UNITS_CREATE: &str = "units:create";
pub const ROLES_READ: &str = "roles:read";
pub const ROLES_CREATE: &str = "roles:create";
pub const ROLES_UPDATE: &str = "roles:update";
pub const MEMBERS_READ: &str = "members:read";
pub const MEMBERS_CREATE: &str = "members:create";
pub const MEMBERS_UPDATE: &str = "members:update";
pub const MEMBERS_DELETE: &str = "members:delete";
pub const API_KEYS_CREATE: &str = "api_keys:create";
pub const API_KEYS_READ: &str = "api_keys:read";
pub const API_KEYS_DELETE: &str = "api_keys:delete";

/// Longest accepted code.
pub const MAX_CODE_LEN: usize = 100;

const fn valid_part(bytes: &[u8], start: usize, end: usize) -> bool {
    if start >= end || !bytes[start].is_ascii_lowercase() {
        return false;
    }
    let mut i = start + 1;
    while i < end {
        let b = bytes[i];
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
            return false;
        }
        i += 1;
    }
    true
}

/// True for `resource:action` or `resource:*` in lowercase, or `*:*`. Usable in constants.
pub const fn is_valid_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    if bytes.len() == 3 && bytes[0] == b'*' && bytes[1] == b':' && bytes[2] == b'*' {
        return true;
    }
    if bytes.len() > MAX_CODE_LEN {
        return false;
    }
    let mut colon = 0;
    let mut colons = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' {
            colon = i;
            colons += 1;
        }
        i += 1;
    }
    let action_is_wildcard = colon + 2 == bytes.len() && bytes[colon + 1] == b'*';
    colons == 1
        && valid_part(bytes, 0, colon)
        && (action_is_wildcard || valid_part(bytes, colon + 1, bytes.len()))
}

/// Whether `pattern` (a code, `resource:*` or `*:*`) matches `code`.
pub fn matches(pattern: &str, code: &str) -> bool {
    if pattern == ALL || pattern == code {
        return true;
    }
    match (pattern.strip_suffix(":*"), code.split_once(':')) {
        (Some(resource), Some((code_resource, _))) => resource == code_resource,
        _ => false,
    }
}

/// A code that is not `resource:action` in lowercase (or `*:*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidCode(pub String);

impl fmt::Display for InvalidCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid permission code {:?}: expected resource:action or resource:* in lowercase, or *:*",
            self.0
        )
    }
}

impl std::error::Error for InvalidCode {}

/// Checks every code; returns the first invalid one.
pub fn validate_codes<'a>(codes: impl IntoIterator<Item = &'a str>) -> Result<(), InvalidCode> {
    match codes.into_iter().find(|code| !is_valid_code(code)) {
        Some(bad) => Err(InvalidCode(bad.to_owned())),
        None => Ok(()),
    }
}

/// A set of permission codes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Permissions(BTreeSet<String>);

impl Permissions {
    pub fn new(codes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self(codes.into_iter().map(Into::into).collect())
    }

    /// True when the set holds `code`, `resource:*` for its resource, or `*:*`.
    pub fn allows(&self, code: &str) -> bool {
        if self.0.contains(ALL) || self.0.contains(code) {
            return true;
        }
        match code.split_once(':') {
            Some((resource, _)) => self.0.contains(&format!("{resource}:*")),
            None => false,
        }
    }

    /// True when every code of `other` is allowed by this set (you can only hand out what you have).
    pub fn covers(&self, other: &Permissions) -> bool {
        other.0.iter().all(|code| self.allows(code))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }
}

/// A permission code as a type, for [`RequirePermission`]. Declare one with [`permission!`](crate::permission!).
pub trait Permission: Send + Sync + 'static {
    const CODE: &'static str;
}

/// Declares a [`Permission`] marker type; an invalid code is a compile error where it is used.
///
/// ```
/// mild_auth::permission!(pub BookingsCreate = "bookings:create");
/// ```
#[macro_export]
macro_rules! permission {
    ($vis:vis $name:ident = $code:literal) => {
        #[doc = concat!("The `", $code, "` permission.")]
        #[derive(Debug, Clone, Copy)]
        $vis struct $name;

        impl $crate::permission::Permission for $name {
            const CODE: &'static str = {
                assert!(
                    $crate::permission::is_valid_code($code),
                    "permission codes are resource:action in lowercase, e.g. bookings:create"
                );
                $code
            };
        }
    };
}

/// 403 with the error code `forbidden`.
pub fn forbidden(code: &str) -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "forbidden",
        "You do not have permission to do this.",
    )
    .with_details(json!({ "permission": code }))
}

/// Extractor that rejects with 403 `forbidden` unless the [`Principal`] holds `P::CODE` in the
/// current unit. Dereferences to the principal.
pub struct RequirePermission<P: Permission> {
    pub principal: Principal,
    _permission: PhantomData<P>,
}

impl<P: Permission> std::ops::Deref for RequirePermission<P> {
    type Target = Principal;

    fn deref(&self) -> &Principal {
        &self.principal
    }
}

impl<P: Permission, S: Send + Sync> FromRequestParts<S> for RequirePermission<P> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let principal = Principal::from_request_parts(parts, state).await?;
        principal
            .require_permission(P::CODE)
            .map_err(|err| err.with_request_id(request_id_of(parts)))?;
        Ok(Self {
            principal,
            _permission: PhantomData,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_and_invalid_codes() {
        for ok in [
            "bookings:create",
            "*:*",
            "booking-slots:read",
            "report_v2:export",
            "a:b",
            "bookings:*",
        ] {
            assert!(is_valid_code(ok), "{ok}");
        }
        for bad in [
            "",
            "bookings",
            "Bookings:create",
            "bookings:Create",
            "bookings:create:now",
            ":create",
            "bookings:",
            "*:create",
            "*",
            "1bookings:create",
            "bookings :create",
            "bookings:cre ate",
            "bookings:créate",
            "-bookings:create",
            "bookings:**",
            "bookings:*x",
            "*:*:*",
        ] {
            assert!(!is_valid_code(bad), "{bad:?}");
        }
        assert!(!is_valid_code(&format!("{}:create", "a".repeat(100))));
    }

    #[test]
    fn wildcard_matches_every_code() {
        let owner = Permissions::new([ALL]);
        let staff = Permissions::new(["bookings:create", "bookings:read"]);
        assert!(owner.allows("bookings:create") && owner.allows("anything:else"));
        assert!(staff.allows("bookings:create"));
        assert!(!staff.allows("bookings:delete"));
        assert!(owner.covers(&staff));
        assert!(!staff.covers(&owner));
        assert!(staff.covers(&Permissions::new(["bookings:read"])));
    }

    #[test]
    fn resource_wildcard_matches_every_action_of_that_resource_only() {
        let bookings = Permissions::new(["bookings:*"]);
        for code in [
            "bookings:create",
            "bookings:read",
            "bookings:export",
            "bookings:something_new",
        ] {
            assert!(bookings.allows(code), "{code}");
        }
        for code in [
            "reports:read",
            "booking:create",
            "bookingsx:create",
            "invoices:create",
        ] {
            assert!(!bookings.allows(code), "{code}");
        }
        assert!(bookings.covers(&Permissions::new(["bookings:create", "bookings:*"])));
        assert!(
            !Permissions::new(["bookings:create"]).covers(&bookings),
            "a single action does not cover bookings:*"
        );
        assert!(matches("bookings:*", "bookings:read"));
        assert!(!matches("bookings:*", "reports:read"));
        assert!(matches("*:*", "reports:read"));
        assert!(matches("reports:read", "reports:read"));
    }

    #[test]
    fn validate_codes_reports_the_first_invalid_one() {
        assert_eq!(validate_codes(["a:b", "*:*"]), Ok(()));
        assert_eq!(
            validate_codes(["a:b", "Bad", "x"]),
            Err(InvalidCode("Bad".into()))
        );
    }

    crate::permission!(TestCode = "bookings:create");

    #[test]
    fn the_macro_declares_a_permission() {
        assert_eq!(<TestCode as Permission>::CODE, "bookings:create");
    }
}
