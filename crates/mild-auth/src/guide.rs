//! Guides: how to use mild-auth, topic by topic. Each page is a module without code; its
//! examples are compiled (and most are run) as tests.
//!
//! - [`getting_started`]: from the quick start to a real app.
//! - [`configuration`]: every setting, environment variables, databases, mailers.
//! - [`organizations`]: organizations, units, roles, permission codes, plans.
//! - [`tokens`]: access and refresh tokens, the JWKS, API keys.
//! - [`security`]: what is stored and how, encryption keys, the security log, rate limits.
//! - [`operations`]: the operator routes, migrations, plans, key rotation.
//! - [`http_api`]: every route, the error format, a walk-through with curl.
//! - [`architecture`]: the modules, the tables and what happens in a request.
//!
//! Optional features (each page exists when its feature is on; docs.rs shows them all):
//! `totp`, `passkey`, `social`, `oidc`, `multi_org`.

#[doc = include_str!("../docs/getting-started.md")]
pub mod getting_started {}

#[doc = include_str!("../docs/configuration.md")]
pub mod configuration {}

#[doc = include_str!("../docs/organizations.md")]
pub mod organizations {}

#[doc = include_str!("../docs/tokens.md")]
pub mod tokens {}

#[doc = include_str!("../docs/security.md")]
pub mod security {}

#[doc = include_str!("../docs/operations.md")]
pub mod operations {}

#[doc = include_str!("../docs/http-api.md")]
pub mod http_api {}

#[doc = include_str!("../docs/architecture.md")]
pub mod architecture {}

#[cfg(feature = "totp")]
#[doc = include_str!("../docs/features/totp.md")]
pub mod totp {}

#[cfg(feature = "passkey")]
#[doc = include_str!("../docs/features/passkey.md")]
pub mod passkey {}

#[cfg(feature = "social")]
#[doc = include_str!("../docs/features/social.md")]
pub mod social {}

#[cfg(feature = "oidc")]
#[doc = include_str!("../docs/features/oidc.md")]
pub mod oidc {}

#[cfg(feature = "multi-org")]
#[doc = include_str!("../docs/features/multi-org.md")]
pub mod multi_org {}
