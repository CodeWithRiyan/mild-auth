# Security

## What is stored, and how

| Secret | Stored as |
|--------|-----------|
| Passwords | Argon2id hashes ([`PasswordParams`](crate::PasswordParams)); upgraded at sign-in when the parameters change |
| Session tokens, refresh tokens, verification and magic-link tokens | SHA-256 of 256 random bits; the token itself only goes to the user |
| Sign-in and reset codes (6 digits) | Argon2id hashes; at most 5 attempts per code, valid 10 minutes |
| API keys | Prefix and SHA-256 of the whole key |
| TOTP recovery codes | SHA-256, each works once |
| Signing keys (RS256), TOTP secrets | Encrypted with AES-256-GCM by the keyring (below): the server must read them back |

Error answers never contain passwords, codes, tokens, database errors or paths: their messages
are fixed texts, and details go to the log with the request id (`x-request-id`).

Answers do not tell whether an address has an account. Sign-up, code, link and reset requests
answer the same for known and unknown addresses, and a sign-in with an unknown email takes as
long as one with a wrong password. The owner of the mailbox gets the details by mail. (Passkey
sign-in is the exception: it tells whether the address has a passkey.)

## Encryption keys

Secrets that must be read back are encrypted in two layers ([`keyring`](crate::keyring)):

- the **key-encryption key** (KEK), `MILD_ENCRYPTION_KEY`, lives only in the environment;
- **data keys** live in `auth_data_keys`, each encrypted by the KEK;
- each secret is encrypted by a data key, and bound to its row, so a value copied elsewhere
  does not decrypt.

A database dump alone decrypts nothing.

### Rotating the data key

Rotation adds a new data key, which encrypts from then on, and re-encrypts the existing secrets
in batches. Every data key keeps decrypting meanwhile, so nothing stops: sign-ins and token
requests work during the rotation. A data key no secret uses any more is marked retired.

- Over HTTP: `POST /admin/data-keys/rotate` (re-encrypts in the background),
  `GET /admin/data-keys` (progress), `POST /admin/data-keys/reencrypt` (finishes or resumes).
- In code:

```rust
use mild_auth::keyring;

# #[tokio::main] async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let mut config = mild_auth::AuthConfig::new();
# config.encryption_key = Some(mild_auth::crypto::EncryptionKey::generate()?);
# let db = mild_auth::db::connect("sqlite::memory:").await?;
# let auth = mild_auth::Auth::new(config, db, mild_auth::mailer::FileMailer::new(std::env::temp_dir().join("mild-auth-doc-mail")));
# auth.setup().await?;
let new_key = keyring::rotate(&auth).await?;
let moved = keyring::reencrypt_all(&auth, 100).await?; // batches of 100
let (keys, legacy) = keyring::status(&auth).await?;
assert!(keys[0].current && keys[0].id == new_key.id);
assert_eq!(legacy, 0);
# let _ = moved;
# Ok(()) }
```

### Replacing `MILD_ENCRYPTION_KEY`

1. Start the servers with the new key in `MILD_ENCRYPTION_KEY` and the old one in
   `MILD_PREVIOUS_ENCRYPTION_KEY` ([`AuthConfig::previous_encryption_key`](crate::AuthConfig::previous_encryption_key)).
   Both open the data keys.
2. Call `POST /admin/data-keys/rewrap` (or [`keyring::rewrap`](crate::keyring::rewrap)). It
   re-encrypts the data keys, not the secrets.
3. Remove `MILD_PREVIOUS_ENCRYPTION_KEY`.

### Rotating the signing key

`POST /admin/signing-keys` (or [`signing::rotate`](crate::signing::rotate)) makes a new RS256
key that signs from then on. The previous ones stay in the JWKS for
[`signing_key_grace`](crate::AuthConfig::signing_key_grace) (24 hours), so issued tokens keep
verifying. `DELETE /admin/signing-keys/{kid}` retires a key at once, e.g. when it leaked. The
first key is made automatically.

## The security log

The table `auth_security_events` records, with the client's IP address and User-Agent:

| Kind | When |
|------|------|
| `sign_in` | A session started; `details.method`: `password`, `password+totp`, `password+recovery_code`, `email_code`, `magic_link`, `passkey`, `social` (+ `details.provider`) |
| `sign_in_failed` | A failed attempt; `details.method` and `details.reason` (e.g. `wrong_password`, `unknown_email`, `email_not_verified`, `invalid_code`) |
| `lockout` | A rate limit started refusing; `details.scope` (`sign_in`, `sign_up`, `code`, `totp`) and `details.bucket` (`email`, `ip`, `user`); once per window |
| `role_changed` | `details.change`: `role_created`, `role_updated`, `member_added`, `member_updated`, `member_removed`, with who did it (`actor_id`) |
| `api_key_created`, `api_key_revoked` | With the key's id and prefix |
| `api_key_used` | At most once a minute per key, or when the IP changes |
| `api_key_failed` | Unknown, wrong, expired or revoked key; `details.reason` |

An event's details come from a fixed set of fields: no field takes free text from a request.
Passwords, codes, links and tokens therefore never reach the log. The email of a sign-in
attempt is kept only if it is a valid address, in case someone typed a password into the email
field. Failures are logged up to 250 per client IP per 20 minutes, so a flood cannot fill the
table. Writing the log never makes a request fail.

Read it with `GET /admin/security-events?kind=&user_id=&organization_id=&before=&limit=`, or:

```rust
use mild_auth::security::{self, EventFilter};

# #[tokio::main] async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let db = mild_auth::db::connect("sqlite::memory:").await?;
# let auth = mild_auth::Auth::new(mild_auth::AuthConfig::new(), db, mild_auth::mailer::FileMailer::new(std::env::temp_dir().join("mild-auth-doc-mail")));
# auth.setup().await?;
let failed = security::list(
    &auth,
    &EventFilter {
        kind: Some("sign_in_failed".to_owned()),
        limit: Some(50),
        ..EventFilter::default()
    },
)
.await?;
for event in failed {
    println!("{} {:?} from {:?}: {}", event.created_at, event.email, event.ip, event.details);
}
# Ok(()) }
```

## Rate limits

Counted in the database (`auth_rate_limits`), so they hold across several servers. Each limit
counts per email address and per client IP separately:

| Requests | Default |
|----------|---------|
| Sign-in attempts (password, passkey start) | 10 per 15 minutes per email, 100 per IP |
| Sign-ups | 5 per hour per email, 20 per IP |
| Code and link requests | 5 per 15 minutes per email and per IP |
| TOTP codes | 5 per 15 minutes per user |

Over the limit the answer is 429 `rate_limited` with a `Retry-After` header. The per-IP limits
use the connection's address. See
[getting started](crate::guide::getting_started#before-going-live) about reverse proxies.

## Sessions, cookies and forms

- The session cookie is `HttpOnly; Secure; SameSite=Lax`, with a new random token at every
  sign-in. The session the browser had before is ended.
- A password reset signs out the account's other sessions and ends their token families.
- The routes take JSON, which other sites cannot send with a browser's cookies. The few HTML
  forms (the magic-link page, OpenID Connect consent and sign-out) check that the request's
  `Origin` is the server itself.
- Request bodies are limited to 16 KiB.
