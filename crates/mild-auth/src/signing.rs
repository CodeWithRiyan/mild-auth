//! RS256 signing keys for access tokens.
//!
//! - A key is created the first time one is needed, so a fresh database needs no setup step.
//! - [`rotate`] adds a new key that signs from that moment on. The previous keys are scheduled to
//!   retire after a grace period ([`AuthConfig::signing_key_grace`](crate::AuthConfig), 24 hours
//!   by default): until then they stay in the JWKS, so tokens they signed keep verifying.
//! - [`retire`] retires a key at once (e.g. when it leaked).
//! - [`published`] keys (not retired yet) are listed in `/.well-known/jwks.json`.
//! - Private keys are stored as PKCS#8, encrypted by the [keyring](crate::keyring) and bound to
//!   their `kid`.

use std::fmt;

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::KeyPair as _;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use jsonwebtoken::EncodingKey;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QueryOrder,
    Set,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::crypto::CryptoError;
use crate::entity::signing_key;
use crate::keyring::{Keyring, KeyringError, aad};

/// The only algorithm used.
pub const ALGORITHM: &str = "RS256";

#[derive(Debug)]
pub enum SigningError {
    /// The private key could not be encrypted or decrypted (no `MILD_ENCRYPTION_KEY`, wrong key,
    /// tampered value).
    Keyring(KeyringError),
    /// RSA key generation failed.
    Generate,
    Db(DbErr),
}

impl fmt::Display for SigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keyring(err) => write!(f, "signing key: {err}"),
            Self::Generate => f.write_str("RSA key generation failed"),
            Self::Db(err) => write!(f, "database: {err}"),
        }
    }
}

impl std::error::Error for SigningError {}

impl From<DbErr> for SigningError {
    fn from(err: DbErr) -> Self {
        Self::Db(err)
    }
}

impl From<KeyringError> for SigningError {
    fn from(err: KeyringError) -> Self {
        Self::Keyring(err)
    }
}

/// Creates and stores a new RSA-2048 key pair that signs from now on, and schedules the older
/// keys to retire after `grace` (they stay published until then).
pub async fn rotate(
    db: &impl ConnectionTrait,
    keyring: &Keyring,
    now: DateTime<Utc>,
    grace: std::time::Duration,
) -> Result<signing_key::Model, SigningError> {
    let retire_at = now + chrono::Duration::from_std(grace).map_err(|_| SigningError::Generate)?;
    let pair = tokio::task::spawn_blocking(|| KeyPair::generate(KeySize::Rsa2048))
        .await
        .map_err(|_| SigningError::Generate)?
        .map_err(|_| SigningError::Generate)?;
    let pkcs8: Pkcs8V1Der<'static> = pair.as_der().map_err(|_| SigningError::Generate)?;
    let public = pair.public_key();
    let kid = Uuid::now_v7().simple().to_string();
    let private_key = keyring
        .encrypt(db, pkcs8.as_ref(), &aad::signing_key(&kid), now)
        .await?;
    let key = signing_key::ActiveModel {
        kid: Set(kid.clone()),
        algorithm: Set(ALGORITHM.to_owned()),
        public_n: Set(URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero())),
        public_e: Set(URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero())),
        private_key: Set(private_key),
        created_at: Set(now),
        updated_at: Set(now),
        retired_at: Set(None),
    }
    .insert(db)
    .await?;
    signing_key::Entity::update_many()
        .col_expr(signing_key::Column::RetiredAt, Expr::value(retire_at))
        .col_expr(signing_key::Column::UpdatedAt, Expr::value(now))
        .filter(signing_key::Column::Kid.ne(kid))
        .filter(signing_key::Column::RetiredAt.is_null())
        .exec(db)
        .await?;
    Ok(key)
}

/// Whether `key` is published at `now`: not retired, or retiring later.
pub fn is_published(key: &signing_key::Model, now: DateTime<Utc>) -> bool {
    key.retired_at.is_none_or(|at| at > now)
}

/// Keys published at `now` (not retired yet), newest first.
pub async fn published(
    db: &impl ConnectionTrait,
    now: DateTime<Utc>,
) -> Result<Vec<signing_key::Model>, DbErr> {
    // Compared here rather than in SQL: SQLite keeps timestamps as text.
    Ok(all(db)
        .await?
        .into_iter()
        .filter(|key| is_published(key, now))
        .collect())
}

/// Every key, retired or not, newest first.
pub async fn all(db: &impl ConnectionTrait) -> Result<Vec<signing_key::Model>, DbErr> {
    signing_key::Entity::find()
        .order_by_desc(signing_key::Column::CreatedAt)
        .order_by_desc(signing_key::Column::Kid)
        .all(db)
        .await
}

/// Retires `kid` now: it leaves the JWKS and its tokens stop verifying. Returns whether it
/// was published.
pub async fn retire(
    db: &impl ConnectionTrait,
    kid: &str,
    now: DateTime<Utc>,
) -> Result<bool, DbErr> {
    let Some(key) = signing_key::Entity::find_by_id(kid.to_owned())
        .one(db)
        .await?
    else {
        return Ok(false);
    };
    if !is_published(&key, now) {
        return Ok(false);
    }
    let mut key: signing_key::ActiveModel = key.into();
    key.retired_at = Set(Some(now));
    key.updated_at = Set(now);
    key.update(db).await?;
    Ok(true)
}

/// The key that signs now (the newest key not scheduled to retire) and its decrypted signing
/// key; creates one if there is none.
pub async fn current(
    db: &impl ConnectionTrait,
    keyring: &Keyring,
    now: DateTime<Utc>,
    grace: std::time::Duration,
) -> Result<(String, EncodingKey), SigningError> {
    let key = match all(db)
        .await?
        .into_iter()
        .find(|key| key.retired_at.is_none())
    {
        Some(key) => key,
        None => rotate(db, keyring, now, grace).await?,
    };
    let pkcs8 = keyring
        .decrypt(db, &key.private_key, &aad::signing_key(&key.kid))
        .await?;
    let pkcs1 = pkcs8_private_key(&pkcs8).ok_or(SigningError::Keyring(KeyringError::Crypto(
        CryptoError::Decrypt,
    )))?;
    Ok((key.kid, EncodingKey::from_rsa_der(pkcs1)))
}

/// The key as a JWK (RFC 7517).
pub fn jwk(key: &signing_key::Model) -> Value {
    json!({
        "kty": "RSA",
        "use": "sig",
        "alg": key.algorithm,
        "kid": key.kid,
        "n": key.public_n,
        "e": key.public_e,
    })
}

/// The PKCS#1 `RSAPrivateKey` inside a PKCS#8 RSA key, as `jsonwebtoken::EncodingKey::from_rsa_der`
/// wants it (aws-lc generates PKCS#8).
pub fn pkcs1_from_pkcs8(der: &[u8]) -> Option<&[u8]> {
    pkcs8_private_key(der)
}

/// The `RSAPrivateKey` (PKCS#1) inside a PKCS#8 `PrivateKeyInfo`:
/// `SEQUENCE { INTEGER version, SEQUENCE algorithm, OCTET STRING privateKey, ... }`.
fn pkcs8_private_key(der: &[u8]) -> Option<&[u8]> {
    fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, rest) = input.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = if first < 0x80 {
            (first as usize, rest)
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 4 || rest.len() < count {
                return None;
            }
            let len = rest[..count]
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | *b as usize);
            (len, &rest[count..])
        };
        (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
    }
    let (0x30, info, _) = tlv(der)? else {
        return None;
    };
    let (0x02, _version, rest) = tlv(info)? else {
        return None;
    };
    let (0x30, _algorithm, rest) = tlv(rest)? else {
        return None;
    };
    let (0x04, private_key, _) = tlv(rest)? else {
        return None;
    };
    Some(private_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_pkcs8_is_refused() {
        assert_eq!(pkcs8_private_key(&[]), None);
        assert_eq!(pkcs8_private_key(&[0x30, 0x03, 0x02, 0x01]), None);
        assert_eq!(pkcs8_private_key(&[0x04, 0x00]), None);
    }

    #[tokio::test]
    async fn generated_keys_sign_and_verify() {
        let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let pkcs8: Pkcs8V1Der<'static> = pair.as_der().unwrap();
        let pkcs1 = pkcs8_private_key(pkcs8.as_ref()).unwrap();
        let token = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256),
            &json!({ "sub": "x", "exp": 4_102_444_800u64 }),
            &EncodingKey::from_rsa_der(pkcs1),
        )
        .unwrap();
        let public = pair.public_key();
        let decoding = jsonwebtoken::DecodingKey::from_rsa_components(
            &URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
            &URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
        )
        .unwrap();
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        validation.validate_aud = false;
        let data = jsonwebtoken::decode::<Value>(&token, &decoding, &validation).unwrap();
        assert_eq!(data.claims["sub"], "x");
    }
}
