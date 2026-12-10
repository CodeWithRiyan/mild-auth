//! `auth_clients`: OpenID Connect / OAuth clients.
use sea_orm::entity::prelude::*;

#[derive(Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "auth_clients")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub client_id: String,
    pub name: String,
    /// SHA-256 of the client secret; `None` for public clients (PKCE only).
    pub secret_hash: Option<String>,
    /// Exact redirect URIs (JSON array of strings).
    pub redirect_uris: Json,
    /// Scopes the client may ask for (JSON array of strings).
    pub allowed_scopes: Json,
    /// Where the client may send the browser after logout (JSON array of strings).
    pub post_logout_redirect_uris: Json,
    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

impl Model {
    fn strings(value: &Json) -> Vec<String> {
        value
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn redirect_uris(&self) -> Vec<String> {
        Self::strings(&self.redirect_uris)
    }

    pub fn allowed_scopes(&self) -> Vec<String> {
        Self::strings(&self.allowed_scopes)
    }

    pub fn post_logout_redirect_uris(&self) -> Vec<String> {
        Self::strings(&self.post_logout_redirect_uris)
    }

    /// Public clients have no secret and must use PKCE (which every client must anyway).
    pub fn is_public(&self) -> bool {
        self.secret_hash.is_none()
    }
}

/// Debug output leaves out the secret hash.
impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("client::Model")
            .field("client_id", &self.client_id)
            .field("name", &self.name)
            .field("public", &self.is_public())
            .field("redirect_uris", &self.redirect_uris)
            .field("allowed_scopes", &self.allowed_scopes)
            .finish_non_exhaustive()
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
