//! `auth_signing_keys`: RS256 key pairs for access tokens.
use sea_orm::entity::prelude::*;

#[derive(Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "auth_signing_keys")]
pub struct Model {
    /// Key id, the `kid` in token headers and in the JWKS.
    #[sea_orm(primary_key, auto_increment = false)]
    pub kid: String,
    /// Always `RS256`.
    pub algorithm: String,
    /// RSA modulus, base64url without padding (as in a JWK).
    #[sea_orm(column_type = "Text")]
    pub public_n: String,
    /// RSA public exponent, base64url without padding.
    pub public_e: String,
    /// PKCS#8 private key encrypted with AES-256-GCM (see [`crate::crypto`]).
    #[sea_orm(column_type = "Text")]
    pub private_key: String,
    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
    /// Set when the key is retired: no longer published, no longer verifies tokens.
    pub retired_at: Option<DateTimeUtc>,
}

/// Debug output leaves out the (encrypted) private key.
impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("signing_key::Model")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .field("created_at", &self.created_at)
            .field("retired_at", &self.retired_at)
            .finish_non_exhaustive()
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
