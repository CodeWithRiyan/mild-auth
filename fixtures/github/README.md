# Sign in with GitHub (OAuth 2.0 + REST API)

Sources: GitHub Docs, "Authorizing OAuth apps" (docs.github.com/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps),
REST API "Users" (`GET /user`) and "Emails" (`GET /user/emails`).

GitHub has **no OpenID Connect** for user sign-in (no ID token, no discovery): after the OAuth
code exchange, the app calls the REST API with the access token to learn who signed in.

## Endpoints

| What | URL |
|---|---|
| Authorization | `https://github.com/login/oauth/authorize` |
| Token | `https://github.com/login/oauth/access_token` |
| User | `https://api.github.com/user` |
| Emails | `https://api.github.com/user/emails` |

## Authorization request (browser redirect)

`GET https://github.com/login/oauth/authorize` with `client_id`, `redirect_uri` (must match the
OAuth app's callback URL), `scope=read:user user:email`, `state`, and PKCE
`code_challenge` + `code_challenge_method=S256`. (GitHub documents PKCE for OAuth apps; a
server that ignores it still works, since the verifier is only checked when a challenge was
stored.) Optional: `login` (account hint), `allow_signup`.

GitHub redirects to `redirect_uri?code=…&state=…`, or `?error=access_denied&error_description=…&state=…`.
Codes expire after 10 minutes.

## Token request

`POST https://github.com/login/oauth/access_token` with `Accept: application/json` (otherwise
the answer is form-encoded), body `client_id`, `client_secret`, `code`, `redirect_uri`,
`code_verifier`. Success: `access-token.json`. **Errors come with HTTP 200** and an `error`
field (`access-token-error.json`): `bad_verification_code`, `incorrect_client_credentials`,
`redirect_uri_mismatch`, …; always check for `error`.

## Who signed in

Send `Authorization: Bearer <access_token>`, `Accept: application/vnd.github+json`,
`X-GitHub-Api-Version: 2022-11-28` and a `User-Agent` (required by the API).

- `GET /user` → `user.json`. Use the numeric **`id`** as the account id (`login` can be
  renamed). `email` is only the *public* email and is often `null`.
- `GET /user/emails` (needs `user:email`) → built in code by `github_user_emails()` in
  `crates/mild-auth/tests/social.rs` (an array of `email`, `primary`, `verified`, `visibility`). Use the entry with
  `primary: true` **and** `verified: true`; ignore unverified addresses.
