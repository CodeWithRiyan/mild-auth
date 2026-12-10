# Sign in with Google (OpenID Connect)

Sources: Google Identity, "OpenID Connect" (developers.google.com/identity/openid-connect/openid-connect)
and the discovery document `https://accounts.google.com/.well-known/openid-configuration`.

## Endpoints (from the discovery document, `openid-configuration.json`)

| What | URL |
|---|---|
| Authorization | `https://accounts.google.com/o/oauth2/v2/auth` |
| Token | `https://oauth2.googleapis.com/token` |
| Userinfo | `https://openidconnect.googleapis.com/v1/userinfo` |
| JWKS (signing keys) | `https://www.googleapis.com/oauth2/v3/certs` |
| Issuer (`iss`) | `https://accounts.google.com` (ID tokens may also carry `accounts.google.com`) |

Fetch the discovery document rather than hard-coding these; they rarely change but may.

## Authorization request (browser redirect)

`GET https://accounts.google.com/o/oauth2/v2/auth` with
`client_id`, `redirect_uri` (exactly as registered in Google Cloud Console), `response_type=code`,
`scope=openid email profile`, `state` (CSRF), `nonce` (replay protection, returned in the ID token),
`code_challenge` + `code_challenge_method=S256` (PKCE; Google also accepts `plain`, never use it).
Optional: `prompt=select_account`, `login_hint`, `hd` (Workspace domain hint, not a security check),
`access_type=offline` (only for refresh tokens).

Google redirects to `redirect_uri?state=…&code=…&scope=…&authuser=…&prompt=…`, or
`?error=access_denied&state=…` when the user cancels.

## Token request

`POST https://oauth2.googleapis.com/token`, `application/x-www-form-urlencoded`:
`grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, `client_secret`,
`code_verifier`. Response: `token-response.json` (the `id_token` is a signed JWT whose claims
look like `id-token-claims.json`). Errors: HTTP 400 with `token-error.json`.

## ID token checks (required; the ID token is the sign-in proof)

1. Signature: RS256 with the key whose `kid` matches, from the JWKS (`jwks.json` shape). Keys
   rotate; honour the JWKS `Cache-Control` or re-fetch on an unknown `kid`.
2. `iss` is `https://accounts.google.com` or `accounts.google.com`.
3. `aud` equals our `client_id` (and `azp` too, when present).
4. `exp` is in the future.
5. `nonce` equals the one we sent.
6. Use `sub` (stable, up to 255 ASCII chars) as the account id, **never the email**.
7. Trust `email` only if `email_verified` is `true`. `hd` tells the Workspace domain.

## Userinfo (optional)

`GET https://openidconnect.googleapis.com/v1/userinfo` with `Authorization: Bearer <access_token>`
returns `userinfo.json`. The ID token already has what sign-in needs.
