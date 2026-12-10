//! `auth_authorization_codes`: one-time codes from `GET /oauth/authorize`.
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "auth_authorization_codes")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// SHA-256 of the code; the code itself is never stored.
    #[sea_orm(unique)]
    pub code_hash: String,
    pub client_id: String,
    pub user_id: Uuid,
    /// Must be sent again, identical, with the token request.
    #[sea_orm(column_type = "Text")]
    pub redirect_uri: String,
    /// Granted scopes, space-separated.
    pub scope: String,
    /// The `nonce` of the authorization request, returned in the ID token.
    pub nonce: Option<String>,
    /// PKCE S256 challenge: base64url(SHA-256(code_verifier)).
    pub code_challenge: String,
    /// When the user signed in (the session start), for the `auth_time` claim.
    pub auth_time: DateTimeUtc,
    pub expires_at: DateTimeUtc,
    pub used_at: Option<DateTimeUtc>,
    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
