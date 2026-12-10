//! `auth_credentials`
use sea_orm::entity::prelude::*;

/// `kind` of a password credential; `secret_hash` is an Argon2id PHC string.
pub const KIND_PASSWORD: &str = "password";

// What `secret_hash` holds depends on `kind`:
// - `password`: an Argon2id PHC string (a real one-way hash);
// - `totp`: the TOTP secret, encrypted by the keyring (`v2:<data key>:...`, see `crate::keyring`).
//   It is ciphertext, not a hash: the server must read the secret back to check codes.
// - `passkey`: the passkey (public key data, JSON).

#[derive(Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "auth_credentials")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub user_id: Uuid,
    /// `password`, `totp` or `passkey`.
    pub kind: String,
    pub secret_hash: String,
    /// TOTP only: the time step of the last accepted code, so a code works once.
    pub last_used_step: Option<i64>,
    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

/// Debug output leaves out `secret_hash`.
impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("credential::Model")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("kind", &self.kind)
            .field("last_used_step", &self.last_used_step)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish_non_exhaustive()
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
