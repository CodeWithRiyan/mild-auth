# Passkeys (feature `passkey`)

```toml
mild-auth = { version = "0.1", features = ["passkey"] }
```

Signed-in users register passkeys (Touch ID, Windows Hello, a phone, a security key). Later
they sign in with their email and the passkey, without a password. Built on
[`webauthn-rs`](https://crates.io/crates/webauthn-rs).

Settings (they must match your site exactly, or the browser refuses):

| Field | Example | Meaning |
|-------|---------|---------|
| [`passkey_rp_id`](crate::AuthConfig::passkey_rp_id) | `example.com` | Your domain (default `localhost`) |
| [`passkey_origin`](crate::AuthConfig::passkey_origin) | `https://example.com` | The origin of your pages (default `http://localhost:3000`) |
| [`passkey_rp_name`](crate::AuthConfig::passkey_rp_name) | `Example` | Shown in the browser's dialog (default `mild-auth`) |

```rust
let mut config = mild_auth::AuthConfig::new();
config.passkey_rp_id = "example.com".to_owned();
config.passkey_origin = "https://example.com".to_owned();
config.passkey_rp_name = "Example".to_owned();
```

## The flow

| Step | Route | Body / answer |
|------|-------|---------------|
| Register, 1 (signed in) | `POST /auth/passkey/register/start` | → `registration_id`, `options` for `navigator.credentials.create()` |
| Register, 2 | `POST /auth/passkey/register/finish` | `registration_id`, `credential` → 201 `{"status": "passkey_registered"}` |
| Sign in, 1 | `POST /auth/passkey/sign-in/start` `{"email"}` | → `authentication_id`, `options` for `navigator.credentials.get()` |
| Sign in, 2 | `POST /auth/passkey/sign-in/finish` | `authentication_id`, `credential` → the user and the session cookie |

The ceremony state stays on the server for 5 minutes and works once, so a captured answer
cannot be replayed. Only the public key and the signature counter are stored. A passkey with
user verification counts as two factors, so TOTP is not asked. Sign-in start counts against the
sign-in rate limit. It answers `passkey_not_available` when the address has no passkey, which
tells whether it has one.

## In the browser

Passkeys need the browser's WebAuthn API, so this part is JavaScript. Browsers that have
`PublicKeyCredential.parseCreationOptionsFromJSON` (and `toJSON()` on credentials) convert
the options and answers for you:

```js
async function postJson(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const answer = await response.json();
  if (!response.ok) throw new Error(answer.error.message);
  return answer;
}

// Signed in (the session cookie is sent): add a passkey to the account.
async function registerPasskey() {
  const start = await postJson("/auth/passkey/register/start", {});
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(start.options.publicKey);
  const credential = await navigator.credentials.create({ publicKey });
  return postJson("/auth/passkey/register/finish", {
    registration_id: start.registration_id,
    credential: credential.toJSON(),
  });
}

// Signed out: sign in with the email and a passkey; the answer sets the session cookie.
async function signInWithPasskey(email) {
  const start = await postJson("/auth/passkey/sign-in/start", { email });
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(start.options.publicKey);
  const credential = await navigator.credentials.get({ publicKey });
  return postJson("/auth/passkey/sign-in/finish", {
    authentication_id: start.authentication_id,
    credential: credential.toJSON(),
  });
}
```

This code is tested in Chromium, with a virtual authenticator, against the repository's dev
server.
