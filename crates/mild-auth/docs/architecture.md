# Code structure

## The repository

| Path | What it is |
|------|------------|
| `crates/mild-auth/` | The library (this crate) |
| `crates/mild-auth/src/` | Its code (modules below) |
| `crates/mild-auth/src/migration/` | The database migrations, one file each |
| `crates/mild-auth/src/entity/` | A SeaORM entity per table |
| `crates/mild-auth/src/routes/` | The handlers of the core routes |
| `crates/mild-auth/docs/` | These guides (included into the API documentation) |
| `crates/mild-auth/examples/` | `quickstart.rs`, `dev_server.rs` (Swagger UI, mailbox page), `migrate.rs` |
| `crates/mild-auth/tests/` | Integration tests, each a binary (`api`, `tokens`, `oidc`, ...) |
| `starter/` | A small app with plain HTML pages over the library (not published) |
| `fixtures/` | Real answers of Google and GitHub, for the social sign-in tests |
| `ci.sh` | Format, lint, build, and the tests on SQLite and PostgreSQL |
| `dev-db.sh` | A local PostgreSQL (and Redis) for development and tests |

## The modules

| Module | Purpose |
|--------|---------|
| [`crate`](crate) (`lib.rs`) | [`AuthConfig`](crate::AuthConfig), [`Auth`](crate::Auth), [`router`](crate::router), [`layer`](crate::layer) |
| [`principal`](crate::principal) | The [`Principal`](crate::Principal): resolving user, organization, unit and permissions for a request |
| [`permission`](mod@crate::permission) | Permission codes, [`RequirePermission`](crate::permission::RequirePermission), the [`permission!`](crate::permission!) macro |
| [`session`](crate::session) | The [`CurrentUser`](crate::session::CurrentUser) extractor |
| [`organization`](crate::organization) | Organizations, units, roles and memberships |
| [`plan`](crate::plan) | Plans and entitlements |
| [`jwt`](crate::jwt) | Access tokens: claims, verification |
| [`signing`](crate::signing) | RS256 signing keys and their rotation |
| [`api_keys`](crate::api_keys) | API keys: format, checking, routes |
| [`keyring`](crate::keyring) | Encryption of secrets at rest, data key rotation |
| [`crypto`](crate::crypto) | AES-256-GCM and the encryption key |
| [`security`](crate::security) | The security log |
| [`rate_limit`](crate::rate_limit) | Fixed-window rate limits in the database |
| [`password`](crate::password) | Argon2id hashing |
| [`token`](crate::token) | Random tokens and codes, and their hashes |
| [`validation`](crate::validation) | Input rules (password strength, ...) |
| [`mailer`](crate::mailer) | [`AuthMailer`](crate::mailer::AuthMailer), [`FileMailer`](crate::mailer::FileMailer), [`SmtpMailer`](crate::mailer::SmtpMailer) |
| [`admin`](crate::admin) | The operator routes |
| [`error`](crate::error) | [`ApiError`](crate::error::ApiError) and the JSON error format, request ids |
| [`db`](crate::db) | Connecting to SQLite or PostgreSQL |
| [`migration`](crate::migration) | [`Migrator`](crate::Migrator) |
| [`entity`](crate::entity) | The SeaORM entities |
| [`clock`](crate::clock) | The time source ([`FakeClock`](crate::clock::FakeClock) for tests) |
| [`guide`](crate::guide) | These pages |
| `totp`, `passkey`, `social`, `oidc` | The optional features, each in its own module |
| `routes` (private) | Handlers of the core routes: `account` (password), `codes` (codes and links), `orgs`, `tokens` |
| `openapi` (private) | The OpenAPI documents, returned by [`openapi()`](crate::openapi()) and [`admin_openapi()`](crate::admin_openapi) |
| `flow` (private) | Short-lived server-side state of multi-step flows (TOTP, passkeys, social sign-in) |

## The tables

All tables are created by the migrations, named `auth_*`, with `created_at` and `updated_at`.

| Table | Holds |
|-------|-------|
| `auth_users` | Accounts: email, name, when the email was verified |
| `auth_credentials` | Password hashes, TOTP secrets (encrypted), passkeys |
| `auth_sessions` | Browser sessions (token hash, expiry, IP, User-Agent) |
| `auth_one_time_tokens` | Email verification links (hashes) |
| `auth_challenges` | Sign-in codes, reset codes and magic links (hashes, attempts) |
| `auth_recovery_codes` | TOTP recovery codes (hashes) |
| `auth_flow_states` | Server-side state of TOTP, passkey and social sign-in flows |
| `auth_social_identities` | Google / GitHub accounts linked to users |
| `auth_organizations` | Organizations |
| `auth_units` | Units of organizations |
| `auth_memberships` | User, organization, unit, role |
| `auth_roles` | Roles of an organization |
| `auth_role_permissions` | Codes of each role |
| `auth_plan_permissions` | Codes each plan unlocks |
| `auth_entitlements` | Which organization holds which plan, from when until when |
| `auth_refresh_tokens` | Refresh token families (hashes) |
| `auth_signing_keys` | RS256 keys (private key encrypted, public key in the clear) |
| `auth_data_keys` | Data keys, encrypted by `MILD_ENCRYPTION_KEY` |
| `auth_api_keys` | API keys (prefix and hash), their codes and expiry |
| `auth_security_events` | The security log |
| `auth_rate_limits` | Rate-limit counters |
| `auth_clients` | OpenID Connect clients (secret hashes) |
| `auth_authorization_codes` | OpenID Connect authorization codes (hashes) |
| `auth_consents` | Scopes users allowed per OpenID Connect client |
| `auth_migrations` | Which migrations ran |

The tables of the optional features exist with every feature set, so turning a feature on
later needs no migration.

## What happens in a request

1. The [`layer`](crate::layer) gives the request a request id (`x-request-id`) and the
   [`Auth`](crate::Auth).
2. If the request has a session cookie, an `Authorization: Bearer` access token or an API key,
   and is not one of the routes under `/auth/` or `/oauth/`, the layer resolves the
   [`Principal`](crate::Principal): the credential is checked, then the membership, the role's
   codes in the unit, the organization's plans, and the token's or key's own limits. The
   outcome (a principal, or why there is none) goes into the request extensions.
3. Your handler's extractors ([`RequirePermission`](crate::permission::RequirePermission),
   [`Principal`](crate::Principal), [`CurrentUser`](crate::session::CurrentUser)) take the
   principal, or answer 401 / 403. The routes under `/auth/` resolve it the same way when they
   need it.
4. Errors from the auth routes, the extractors and your handlers' [`ApiError`](crate::error::ApiError)s
   get the JSON error body with the request id.

Nothing is cached between requests: a role change, a revoked plan, a removed member or a
revoked API key applies at the next request.
