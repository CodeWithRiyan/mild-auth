//! `auth_challenges`: codes and links sent by email.
use sea_orm::entity::prelude::*;

/// 6-digit sign-in code (`POST /auth/otp/...`).
pub const PURPOSE_SIGN_IN: &str = "sign_in";
/// Sign-in link (`/auth/magic-link/...`).
pub const PURPOSE_MAGIC_LINK: &str = "magic_link";
/// 6-digit password reset code (`POST /auth/reset/...`).
pub const PURPOSE_RESET_PASSWORD: &str = "reset_password";

#[derive(Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "auth_challenges")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    /// Lowercase address the code or link was sent to.
    pub email: Option<String>,
    pub purpose: String,
    /// Codes: an Argon2id PHC string. Links: hex SHA-256 of the 32-byte token.
    pub code_hash: String,
    pub expires_at: DateTimeUtc,
    /// Verification attempts so far; the challenge stops working at the configured maximum.
    pub attempts: i32,
    /// When the code was used, or replaced by a newer one.
    pub used_at: Option<DateTimeUtc>,
    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

/// Debug output leaves out `code_hash`.
impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("challenge::Model")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("email", &self.email)
            .field("purpose", &self.purpose)
            .field("expires_at", &self.expires_at)
            .field("attempts", &self.attempts)
            .field("used_at", &self.used_at)
            .finish_non_exhaustive()
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
