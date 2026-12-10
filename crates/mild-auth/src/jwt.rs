//! Access tokens: RS256 JWTs signed with the keys of [`crate::signing`].
//!
//! Claims: `iss`, `sub` (user id), `org` (organization id), `unit` (unit id), `perms` (the
//! role's codes in that unit), `sid` (refresh token family), `jti`, `iat`, `exp`, and the plan
//! rules of the organization as two lists:
//! - `plan_locked`: codes of plans the organization does **not** hold,
//! - `plan_unlocked`: codes of plans it holds.
//!
//! A code is allowed when `perms` matches it and, if `plan_locked` matches it, `plan_unlocked`
//! matches it too. [`AccessClaims::allows`] does exactly that; it gives the same answer as the
//! server's permission guard at the time the token was issued. Matching means equal, or
//! `resource:*` for the same resource, or `*:*`.
//!
//! Verify tokens with the public keys from `/.well-known/jwks.json`, or with [`verify`] inside
//! an app that has the database.

use std::fmt;

use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::Auth;
use crate::error::ApiError;
use crate::permission::matches;
use crate::principal::Principal;
use crate::signing::{self, SigningError};

/// Revokes a refresh token family (as a replay does) and signs out the browser session that
/// started it; e.g. when a device is reported stolen.
pub use crate::routes::tokens::revoke_family;

/// The claims of an access token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AccessClaims {
    pub iss: String,
    /// User id.
    pub sub: Uuid,
    /// Organization id.
    pub org: Uuid,
    /// Unit id.
    pub unit: Uuid,
    /// The role's codes in this unit (may contain `resource:*` or `*:*`).
    pub perms: Vec<String>,
    /// Codes of plans the organization does not hold.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plan_locked: Vec<String>,
    /// Codes of plans the organization holds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plan_unlocked: Vec<String>,
    /// Refresh token family the token was issued for.
    pub sid: Uuid,
    pub jti: Uuid,
    pub iat: i64,
    pub exp: i64,
}

impl AccessClaims {
    /// Whether the token allows `code` (role and plans, as at issue time).
    pub fn allows(&self, code: &str) -> bool {
        let any = |patterns: &[String]| patterns.iter().any(|pattern| matches(pattern, code));
        any(&self.perms) && (!any(&self.plan_locked) || any(&self.plan_unlocked))
    }
}

/// An access token could not be verified.
#[derive(Debug)]
pub enum JwtError {
    /// Malformed, wrong signature, unknown or retired `kid`, wrong issuer.
    Invalid,
    /// Past its `exp`.
    Expired,
    Db(sea_orm::DbErr),
}

impl fmt::Display for JwtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid => f.write_str("invalid access token"),
            Self::Expired => f.write_str("expired access token"),
            Self::Db(err) => write!(f, "database: {err}"),
        }
    }
}

impl std::error::Error for JwtError {}

fn signing_error(err: SigningError) -> ApiError {
    ApiError::internal(err)
}

/// Signs `claims` with the current signing key (RS256, `kid` in the header, `typ` as given).
pub(crate) async fn sign<T: Serialize>(
    auth: &Auth,
    claims: &T,
    typ: &str,
) -> Result<String, ApiError> {
    let (kid, key) = signing::current(
        auth.db(),
        auth.keyring(),
        auth.now(),
        auth.config().signing_key_grace,
    )
    .await
    .map_err(signing_error)?;
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid);
    header.typ = Some(typ.to_owned());
    jsonwebtoken::encode(&header, claims, &key).map_err(ApiError::internal)
}

/// Issues an access token for `principal` in refresh token family `family_id`.
pub(crate) async fn issue(
    auth: &Auth,
    principal: &Principal,
    family_id: Uuid,
) -> Result<(String, AccessClaims), ApiError> {
    let now = auth.now();
    let ttl =
        chrono::Duration::from_std(auth.config().access_token_ttl).map_err(ApiError::internal)?;
    let plans = principal.permissions.plans();
    let claims = AccessClaims {
        iss: auth.config().token_issuer.clone(),
        sub: principal.user.id,
        org: principal.organization_id(),
        unit: principal.unit_id(),
        perms: principal.permissions.iter().map(str::to_owned).collect(),
        plan_locked: plans
            .locked_patterns()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        plan_unlocked: plans
            .unlocked_patterns()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        sid: family_id,
        jti: Uuid::now_v7(),
        iat: now.timestamp(),
        exp: (now + ttl).timestamp(),
    };
    let token = sign(auth, &claims, "JWT").await?;
    Ok((token, claims))
}

/// Verifies an access token against the published signing keys, the issuer and `exp` (with
/// the [`Auth`] clock).
pub async fn verify(auth: &Auth, token: &str) -> Result<AccessClaims, JwtError> {
    verify_signed(auth, token, &auth.config().token_issuer, None, false).await
}

/// Verifies any token signed by this server: a published `kid`, RS256, `iss` equal to
/// `issuer`, `aud` containing `audience` (when given) and `exp` in the future by the [`Auth`]
/// clock (unless `allow_expired`, e.g. for an `id_token_hint`); then reads the claims as `T`.
pub(crate) async fn verify_signed<T: serde::de::DeserializeOwned>(
    auth: &Auth,
    token: &str,
    issuer: &str,
    audience: Option<&str>,
    allow_expired: bool,
) -> Result<T, JwtError> {
    let now = auth.now();
    let header = jsonwebtoken::decode_header(token).map_err(|_| JwtError::Invalid)?;
    if header.alg != Algorithm::RS256 {
        return Err(JwtError::Invalid);
    }
    let kid = header.kid.ok_or(JwtError::Invalid)?;
    let key = signing::published(auth.db(), now)
        .await
        .map_err(JwtError::Db)?
        .into_iter()
        .find(|key| key.kid == kid)
        .ok_or(JwtError::Invalid)?;
    let decoding = DecodingKey::from_rsa_components(&key.public_n, &key.public_e)
        .map_err(|_| JwtError::Invalid)?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[issuer]);
    match audience {
        Some(audience) => validation.set_audience(&[audience]),
        None => validation.validate_aud = false,
    }
    validation.validate_exp = false; // checked below against the Auth clock
    validation.set_required_spec_claims(&["exp", "iss", "sub"]);
    let claims = jsonwebtoken::decode::<serde_json::Value>(token, &decoding, &validation)
        .map_err(|_| JwtError::Invalid)?
        .claims;
    let exp = claims
        .get("exp")
        .and_then(serde_json::Value::as_i64)
        .ok_or(JwtError::Invalid)?;
    if exp <= now.timestamp() && !allow_expired {
        return Err(JwtError::Expired);
    }
    serde_json::from_value(claims).map_err(|_| JwtError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(perms: &[&str], locked: &[&str], unlocked: &[&str]) -> AccessClaims {
        let owned = |list: &[&str]| list.iter().map(|s| s.to_string()).collect();
        AccessClaims {
            iss: "t".into(),
            sub: Uuid::nil(),
            org: Uuid::nil(),
            unit: Uuid::nil(),
            perms: owned(perms),
            plan_locked: owned(locked),
            plan_unlocked: owned(unlocked),
            sid: Uuid::nil(),
            jti: Uuid::nil(),
            iat: 0,
            exp: 0,
        }
    }

    #[test]
    fn allows_follows_role_and_plans() {
        let owner = claims(&["*:*"], &["reports:*"], &["reports:read"]);
        assert!(owner.allows("bookings:create"), "in no plan");
        assert!(
            owner.allows("reports:read"),
            "locked by one plan, unlocked by another"
        );
        assert!(
            !owner.allows("reports:export"),
            "only in a plan the organization lacks"
        );
        let staff = claims(&["bookings:*"], &[], &[]);
        assert!(staff.allows("bookings:delete"));
        assert!(!staff.allows("reports:read"));
    }
}
