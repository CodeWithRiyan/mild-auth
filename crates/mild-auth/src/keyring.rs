//! Envelope encryption for secrets at rest.
//!
//! - **Key-encryption key (KEK)**: `MILD_ENCRYPTION_KEY`, from the environment, never stored.
//! - **Data keys**: random AES-256-GCM keys in `auth_data_keys`, each stored encrypted
//!   ("wrapped") by the KEK. The newest data key that is not retired encrypts new secrets.
//! - **Secrets** (signing keys, TOTP secrets, pending TOTP enrolments) are stored as
//!   `v2:<data key id>:<base64url(nonce || ciphertext)>`, bound to what they belong to
//!   (associated data), so a value copied to another row does not decrypt.
//!
//! Data key rotation without downtime: [`rotate`] adds a new data key, which encrypts from then
//! on; [`reencrypt_all`] re-encrypts existing secrets in batches (compare-and-swap per row, so a
//! concurrent change is never overwritten) while every data key still decrypts; a data key no
//! secret uses any more is marked retired. Values from before the keyring (`v1:`, sealed
//! directly with the KEK) keep decrypting and are moved to the current data key by the same
//! re-encryption.
//!
//! KEK rotation: start the servers with the new `MILD_ENCRYPTION_KEY` and the old one in
//! [`AuthConfig::previous_encryption_key`](crate::AuthConfig) (both unwrap data keys), run
//! [`rewrap`], then drop the old key. Only the small data keys are re-encrypted.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, PaginatorTrait,
    QueryFilter, QueryOrder, QuerySelect, Set,
};
use serde::Serialize;
use uuid::Uuid;

use crate::Auth;
use crate::crypto::{CryptoError, EncryptionKey};
use crate::entity::{credential, data_key, flow_state, signing_key};

const V2: &str = "v2:";

/// Associated data of each kind of secret (what binds a ciphertext to its row).
pub(crate) mod aad {
    pub(crate) fn signing_key(kid: &str) -> Vec<u8> {
        format!("mild-auth:signing-key:{kid}").into_bytes()
    }

    pub(crate) fn totp_secret(credential_id: uuid::Uuid) -> Vec<u8> {
        format!("mild-auth:totp:{credential_id}").into_bytes()
    }

    pub(crate) fn totp_enrollment(user_id: uuid::Uuid) -> Vec<u8> {
        format!("mild-auth:totp-enrollment:{user_id}").into_bytes()
    }

    pub(crate) fn data_key(id: uuid::Uuid) -> Vec<u8> {
        format!("mild-auth:data-key:{id}").into_bytes()
    }
}

#[derive(Debug)]
pub enum KeyringError {
    /// `MILD_ENCRYPTION_KEY` is not configured.
    NotConfigured,
    /// Wrong key, tampered value, or not a sealed value.
    Crypto(CryptoError),
    /// The value names a data key that does not exist.
    UnknownDataKey(Uuid),
    Db(DbErr),
}

impl fmt::Display for KeyringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConfigured => {
                f.write_str("MILD_ENCRYPTION_KEY is not set: secrets cannot be encrypted")
            }
            Self::Crypto(err) => write!(f, "keyring: {err}"),
            Self::UnknownDataKey(id) => write!(f, "keyring: unknown data key {id}"),
            Self::Db(err) => write!(f, "database: {err}"),
        }
    }
}

impl std::error::Error for KeyringError {}

impl From<DbErr> for KeyringError {
    fn from(err: DbErr) -> Self {
        Self::Db(err)
    }
}

impl From<CryptoError> for KeyringError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

/// The key-encryption keys and a cache of unwrapped data keys (data keys never change once
/// created, so the cache needs no invalidation).
pub struct Keyring {
    kek: Option<EncryptionKey>,
    previous_kek: Option<EncryptionKey>,
    cache: Mutex<HashMap<Uuid, EncryptionKey>>,
}

impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyring")
            .field("configured", &self.kek.is_some())
            .finish_non_exhaustive()
    }
}

impl Keyring {
    pub(crate) fn new(kek: Option<EncryptionKey>, previous_kek: Option<EncryptionKey>) -> Self {
        Self {
            kek,
            previous_kek,
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn kek(&self) -> Result<&EncryptionKey, KeyringError> {
        self.kek.as_ref().ok_or(KeyringError::NotConfigured)
    }

    /// Tries the current KEK, then the previous one.
    fn with_keks(&self, sealed: &str, aad: &[u8]) -> Result<Vec<u8>, KeyringError> {
        let current = self.kek()?;
        match current.decrypt(sealed, aad) {
            Ok(plain) => Ok(plain),
            Err(err) => match &self.previous_kek {
                Some(previous) => previous.decrypt(sealed, aad).map_err(KeyringError::from),
                None => Err(err.into()),
            },
        }
    }

    fn unwrap_key(&self, row: &data_key::Model) -> Result<EncryptionKey, KeyringError> {
        let bytes = self.with_keks(&row.wrapped_key, &aad::data_key(row.id))?;
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| KeyringError::Crypto(CryptoError::Decrypt))?;
        Ok(EncryptionKey::from_bytes(bytes))
    }

    async fn key(
        &self,
        db: &impl ConnectionTrait,
        id: Uuid,
    ) -> Result<EncryptionKey, KeyringError> {
        if let Some(key) = self.cache.lock().unwrap().get(&id) {
            return Ok(key.clone());
        }
        let row = data_key::Entity::find_by_id(id)
            .one(db)
            .await?
            .ok_or(KeyringError::UnknownDataKey(id))?;
        let key = self.unwrap_key(&row)?;
        self.cache.lock().unwrap().insert(id, key.clone());
        Ok(key)
    }

    /// The data key that encrypts now (the newest not retired); created on first use.
    pub async fn current_key_id(
        &self,
        db: &impl ConnectionTrait,
        now: DateTime<Utc>,
    ) -> Result<Uuid, KeyringError> {
        let newest = data_key::Entity::find()
            .filter(data_key::Column::RetiredAt.is_null())
            .order_by_desc(data_key::Column::CreatedAt)
            .order_by_desc(data_key::Column::Id)
            .one(db)
            .await?;
        match newest {
            Some(row) => Ok(row.id),
            None => Ok(self.create_key(db, now).await?.id),
        }
    }

    async fn create_key(
        &self,
        db: &impl ConnectionTrait,
        now: DateTime<Utc>,
    ) -> Result<data_key::Model, KeyringError> {
        let kek = self.kek()?;
        let id = Uuid::now_v7();
        let key = EncryptionKey::generate()?;
        let row = data_key::ActiveModel {
            id: Set(id),
            wrapped_key: Set(kek.encrypt(key.bytes(), &aad::data_key(id))?),
            retired_at: Set(None),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(db)
        .await?;
        self.cache.lock().unwrap().insert(id, key);
        Ok(row)
    }

    /// Encrypts `plaintext` with the current data key, bound to `aad`.
    pub async fn encrypt(
        &self,
        db: &impl ConnectionTrait,
        plaintext: &[u8],
        aad: &[u8],
        now: DateTime<Utc>,
    ) -> Result<String, KeyringError> {
        let id = self.current_key_id(db, now).await?;
        let key = self.key(db, id).await?;
        Ok(format!(
            "{V2}{}:{}",
            id.simple(),
            URL_SAFE_NO_PAD.encode(key.seal(plaintext, aad)?)
        ))
    }

    /// Decrypts a value made by [`encrypt`](Self::encrypt) (any data key, retired or not), or a
    /// `v1:` value sealed directly with the KEK.
    pub async fn decrypt(
        &self,
        db: &impl ConnectionTrait,
        sealed: &str,
        aad: &[u8],
    ) -> Result<Vec<u8>, KeyringError> {
        match sealed.strip_prefix(V2) {
            Some(rest) => {
                let (id, body) = rest
                    .split_once(':')
                    .ok_or(KeyringError::Crypto(CryptoError::Decrypt))?;
                let id =
                    Uuid::parse_str(id).map_err(|_| KeyringError::Crypto(CryptoError::Decrypt))?;
                let bytes = URL_SAFE_NO_PAD
                    .decode(body)
                    .map_err(|_| KeyringError::Crypto(CryptoError::Decrypt))?;
                Ok(self.key(db, id).await?.open(&bytes, aad)?)
            }
            None => self.with_keks(sealed, aad),
        }
    }
}

/// The data key a sealed value names (`None` for `v1:` values).
pub fn data_key_of(sealed: &str) -> Option<Uuid> {
    Uuid::parse_str(sealed.strip_prefix(V2)?.split_once(':')?.0).ok()
}

// ---------------------------------------------------------------------------------------------
// Rotation

/// Adds a new data key; it encrypts every new secret from now on. Existing secrets keep
/// decrypting with their key until [`reencrypt_all`] moves them.
pub async fn rotate(auth: &Auth) -> Result<data_key::Model, KeyringError> {
    auth.keyring().create_key(auth.db(), auth.now()).await
}

/// One secret that is not under the current data key yet.
struct Pending {
    site: Site,
    id: String,
    value: String,
    aad: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
enum Site {
    SigningKey,
    TotpSecret,
    TotpEnrollment,
}

const SITES: [Site; 3] = [Site::SigningKey, Site::TotpSecret, Site::TotpEnrollment];

fn current_prefix(current: Uuid) -> String {
    format!("{V2}{}:%", current.simple())
}

impl Site {
    /// Up to `limit` rows not sealed with `current`.
    async fn pending(
        self,
        db: &impl ConnectionTrait,
        current: Uuid,
        limit: u64,
    ) -> Result<Vec<Pending>, DbErr> {
        let not_current = current_prefix(current);
        Ok(match self {
            Site::SigningKey => signing_key::Entity::find()
                .filter(signing_key::Column::PrivateKey.not_like(&not_current))
                .limit(limit)
                .all(db)
                .await?
                .into_iter()
                .map(|row| Pending {
                    site: self,
                    aad: aad::signing_key(&row.kid),
                    id: row.kid,
                    value: row.private_key,
                })
                .collect(),
            Site::TotpSecret => credential::Entity::find()
                .filter(credential::Column::Kind.eq("totp"))
                .filter(credential::Column::SecretHash.not_like(&not_current))
                .limit(limit)
                .all(db)
                .await?
                .into_iter()
                .map(|row| Pending {
                    site: self,
                    aad: aad::totp_secret(row.id),
                    id: row.id.to_string(),
                    value: row.secret_hash,
                })
                .collect(),
            Site::TotpEnrollment => flow_state::Entity::find()
                .filter(flow_state::Column::Kind.eq("totp_enrollment"))
                .filter(flow_state::Column::Data.not_like(&not_current))
                .limit(limit)
                .all(db)
                .await?
                .into_iter()
                .filter_map(|row| {
                    let user_id = row.user_id?;
                    Some(Pending {
                        site: self,
                        aad: aad::totp_enrollment(user_id),
                        id: row.id.to_string(),
                        value: row.data,
                    })
                })
                .collect(),
        })
    }

    /// Replaces `old` by `new`, unless the row changed meanwhile. Returns whether it did.
    async fn swap(
        self,
        db: &impl ConnectionTrait,
        id: &str,
        old: &str,
        new: String,
        now: DateTime<Utc>,
    ) -> Result<bool, DbErr> {
        let uuid = || Uuid::parse_str(id).map_err(|e| DbErr::Custom(e.to_string()));
        let result = match self {
            Site::SigningKey => {
                signing_key::Entity::update_many()
                    .col_expr(signing_key::Column::PrivateKey, Expr::value(new))
                    .col_expr(signing_key::Column::UpdatedAt, Expr::value(now))
                    .filter(signing_key::Column::Kid.eq(id))
                    .filter(signing_key::Column::PrivateKey.eq(old))
                    .exec(db)
                    .await?
            }
            Site::TotpSecret => {
                credential::Entity::update_many()
                    .col_expr(credential::Column::SecretHash, Expr::value(new))
                    .col_expr(credential::Column::UpdatedAt, Expr::value(now))
                    .filter(credential::Column::Id.eq(uuid()?))
                    .filter(credential::Column::SecretHash.eq(old))
                    .exec(db)
                    .await?
            }
            Site::TotpEnrollment => {
                flow_state::Entity::update_many()
                    .col_expr(flow_state::Column::Data, Expr::value(new))
                    .col_expr(flow_state::Column::UpdatedAt, Expr::value(now))
                    .filter(flow_state::Column::Id.eq(uuid()?))
                    .filter(flow_state::Column::Data.eq(old))
                    .exec(db)
                    .await?
            }
        };
        Ok(result.rows_affected == 1)
    }

    /// How many rows use data key `id`.
    async fn count(self, db: &impl ConnectionTrait, id: Uuid) -> Result<u64, DbErr> {
        let prefix = current_prefix(id);
        match self {
            Site::SigningKey => {
                signing_key::Entity::find()
                    .filter(signing_key::Column::PrivateKey.like(&prefix))
                    .count(db)
                    .await
            }
            Site::TotpSecret => {
                credential::Entity::find()
                    .filter(credential::Column::Kind.eq("totp"))
                    .filter(credential::Column::SecretHash.like(&prefix))
                    .count(db)
                    .await
            }
            Site::TotpEnrollment => {
                flow_state::Entity::find()
                    .filter(flow_state::Column::Kind.eq("totp_enrollment"))
                    .filter(flow_state::Column::Data.like(&prefix))
                    .count(db)
                    .await
            }
        }
    }
}

/// Re-encrypts up to `limit` secrets that are not under the current data key; returns how many
/// it re-encrypted (0: none left, unless others changed concurrently).
pub async fn reencrypt_batch(auth: &Auth, limit: u64) -> Result<usize, KeyringError> {
    let db = auth.db();
    let keyring = auth.keyring();
    let current = keyring.current_key_id(db, auth.now()).await?;
    let mut pending = Vec::new();
    for site in SITES {
        let left = limit.saturating_sub(pending.len() as u64);
        if left == 0 {
            break;
        }
        pending.extend(site.pending(db, current, left).await?);
    }
    let mut done = 0;
    for row in pending {
        let plain = keyring.decrypt(db, &row.value, &row.aad).await?;
        let sealed = keyring.encrypt(db, &plain, &row.aad, auth.now()).await?;
        if row
            .site
            .swap(db, &row.id, &row.value, sealed, auth.now())
            .await?
        {
            done += 1;
        }
    }
    Ok(done)
}

/// Re-encrypts every secret in batches of `batch_size`, then retires the data keys nothing uses.
/// Servers keep working meanwhile: every data key decrypts until it is retired (and after).
pub async fn reencrypt_all(auth: &Auth, batch_size: u64) -> Result<usize, KeyringError> {
    let mut total = 0;
    loop {
        let done = reencrypt_batch(auth, batch_size).await?;
        total += done;
        if done == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    retire_unused(auth).await?;
    Ok(total)
}

/// Marks retired every data key (except the current one) that no secret uses.
pub async fn retire_unused(auth: &Auth) -> Result<Vec<Uuid>, KeyringError> {
    let db = auth.db();
    let current = auth.keyring().current_key_id(db, auth.now()).await?;
    let mut retired = Vec::new();
    for key in data_key::Entity::find()
        .filter(data_key::Column::RetiredAt.is_null())
        .all(db)
        .await?
    {
        if key.id == current {
            continue;
        }
        let mut used = 0;
        for site in SITES {
            used += site.count(db, key.id).await?;
        }
        if used == 0 {
            let mut row: data_key::ActiveModel = key.into();
            row.retired_at = Set(Some(auth.now()));
            row.updated_at = Set(auth.now());
            retired.push(row.update(db).await?.id);
        }
    }
    Ok(retired)
}

/// Re-wraps every data key with the current KEK (after changing `MILD_ENCRYPTION_KEY`, with the
/// old key as the previous one). Returns how many were re-wrapped.
pub async fn rewrap(auth: &Auth) -> Result<usize, KeyringError> {
    let db = auth.db();
    let keyring = auth.keyring();
    let kek = keyring.kek()?;
    let mut count = 0;
    for row in data_key::Entity::find().all(db).await? {
        if kek
            .decrypt(&row.wrapped_key, &aad::data_key(row.id))
            .is_ok()
        {
            continue; // already under the current KEK
        }
        let key = keyring.unwrap_key(&row)?;
        let mut active: data_key::ActiveModel = row.clone().into();
        active.wrapped_key = Set(kek.encrypt(key.bytes(), &aad::data_key(row.id))?);
        active.updated_at = Set(auth.now());
        active.update(db).await?;
        count += 1;
    }
    Ok(count)
}

/// A data key and how many secrets use it.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct DataKeyStatus {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
    pub retired_at: Option<DateTime<Utc>>,
    /// Encrypts new secrets.
    pub current: bool,
    /// Secrets still encrypted with this key.
    pub secrets: u64,
}

/// Every data key, newest first, with its use; `legacy_secrets` counts `v1:` values.
pub async fn status(auth: &Auth) -> Result<(Vec<DataKeyStatus>, u64), KeyringError> {
    let db = auth.db();
    let rows = data_key::Entity::find()
        .order_by_desc(data_key::Column::CreatedAt)
        .order_by_desc(data_key::Column::Id)
        .all(db)
        .await?;
    let current = rows.iter().find(|r| r.retired_at.is_none()).map(|r| r.id);
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        let mut secrets = 0;
        for site in SITES {
            secrets += site.count(db, row.id).await?;
        }
        keys.push(DataKeyStatus {
            id: row.id,
            created_at: row.created_at,
            retired_at: row.retired_at,
            current: Some(row.id) == current,
            secrets,
        });
    }
    let legacy = signing_key::Entity::find()
        .filter(signing_key::Column::PrivateKey.like("v1:%"))
        .count(db)
        .await?
        + credential::Entity::find()
            .filter(credential::Column::Kind.eq("totp"))
            .filter(credential::Column::SecretHash.like("v1:%"))
            .count(db)
            .await?;
    Ok((keys, legacy))
}
