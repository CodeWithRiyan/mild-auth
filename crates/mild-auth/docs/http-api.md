# HTTP API

All routes of [`router`](crate::router) take and return JSON, except the few HTML pages noted
below. The [OpenAPI document](crate::openapi()) describes every request and answer in detail;
serve it with Swagger UI as shown in [operations](crate::guide::operations#openapi-and-swagger-ui).

## Routes

"Auth" says what the route needs: a session (the cookie, or an access token / API key where
the organization routes accept them), or nothing.

| Method | Path | Feature | Auth | What it does |
|--------|------|---------|------|--------------|
| `POST` | `/auth/sign-up` | | none | Create an account; sends the verification link |
| `POST` | `/auth/verify-email` | | none | Confirm the email with the link's token |
| `POST` | `/auth/sign-in` | | none | Sign in with email and password; sets the session cookie |
| `POST` | `/auth/sign-out` | | session | End the session and clear the cookie |
| `POST` | `/auth/otp/request` | | none | Email a 6-digit sign-in code |
| `POST` | `/auth/otp/verify` | | none | Sign in with the code |
| `POST` | `/auth/magic-link/request` | | none | Email a sign-in link |
| `GET` | `/auth/magic-link/verify` | | none | The link's page (HTML) with a "Sign in" button |
| `POST` | `/auth/magic-link/verify` | | none | Sign in with the link's token (JSON, or the page's form) |
| `POST` | `/auth/reset/request` | | none | Email a password reset code |
| `POST` | `/auth/reset/confirm` | | none | Set a new password with the code |
| `GET` | `/auth/organizations` | | session | The user's organizations |
| `POST` | `/auth/organizations` | | session | Create an organization (needs `multi-org`, otherwise 409) |
| `GET` | `/auth/organizations/current` | | session | The organization and unit of the request, role, permissions, plans |
| `GET` | `/auth/organizations/{organization_id}/units` | | session | Units |
| `POST` | `/auth/organizations/{organization_id}/units` | | session | Add a unit (`units:create`) |
| `GET` | `/auth/organizations/{organization_id}/roles` | | session | Roles (`roles:read`) |
| `POST` | `/auth/organizations/{organization_id}/roles` | | session | Create a role (`roles:create`) |
| `PUT` | `/auth/organizations/{organization_id}/roles/{role_id}` | | session | Change a role (`roles:update`) |
| `GET` | `/auth/organizations/{organization_id}/members` | | session | Members (`members:read`) |
| `POST` | `/auth/organizations/{organization_id}/members` | | session | Add an existing account (`members:create`) |
| `PUT` | `/auth/organizations/{organization_id}/members/{user_id}` | | session | Change a member's role or unit (`members:update`) |
| `DELETE` | `/auth/organizations/{organization_id}/members/{user_id}` | | session | Remove a member (`members:delete`) |
| `GET` | `/auth/organizations/{organization_id}/entitlements` | | session | The organization's plans |
| `GET` | `/auth/organizations/{organization_id}/api-keys` | | session | API keys you may see |
| `POST` | `/auth/organizations/{organization_id}/api-keys` | | session | Create an API key (`api_keys:create`) |
| `DELETE` | `/auth/organizations/{organization_id}/api-keys/{api_key_id}` | | session | Revoke an API key |
| `POST` | `/auth/token` | | session or refresh token | Access and refresh tokens |
| `GET` | `/.well-known/jwks.json` | | none | Public keys that verify access tokens |
| `POST` | `/auth/totp/enroll` | `totp` | session | Start setting up TOTP |
| `POST` | `/auth/totp/confirm` | `totp` | session | Turn TOTP on with a code |
| `DELETE` | `/auth/totp` | `totp` | session | Turn TOTP off |
| `POST` | `/auth/sign-in/totp` | `totp` | none | Second step of a password sign-in |
| `POST` | `/auth/passkey/register/start` | `passkey` | session | Start registering a passkey |
| `POST` | `/auth/passkey/register/finish` | `passkey` | session | Store the passkey |
| `POST` | `/auth/passkey/sign-in/start` | `passkey` | none | Start signing in with a passkey |
| `POST` | `/auth/passkey/sign-in/finish` | `passkey` | none | Finish signing in |
| `GET` | `/auth/social/{provider}/start` | `social` | none | Go to Google or GitHub (browser) |
| `GET` | `/auth/social/{provider}/callback` | `social` | none | Back from the provider (browser) |
| `GET` | `/.well-known/openid-configuration` | `oidc` | none | OpenID Connect discovery |
| `GET` | `/oauth/authorize` | `oidc` | session | Authorization request (browser; consent page in HTML) |
| `POST` | `/oauth/authorize/consent` | `oidc` | session | The consent page's form |
| `POST` | `/oauth/token` | `oidc` | client | Exchange the code for tokens |
| `GET` | `/oauth/userinfo` | `oidc` | client access token | The user's claims |
| `GET` | `/oauth/logout` | `oidc` | none | Sign-out started by a client app (HTML) |

The operator routes of [`admin_router`](crate::admin_router) are listed in
[operations](crate::guide::operations#the-operator-routes).

## Errors

Every error has the same shape and an `x-request-id` header with the same id:

```json
{"error": {"code": "forbidden", "details": {"permission": "members:read"}, "message": "You do not have permission to do this.", "request_id": "0192…"}}
```

`code` is stable; `message` is for people; `details` appears when there is more to say. The
usual codes:

| Code | Status | Meaning |
|------|--------|---------|
| `validation_failed` | 422 | Invalid fields; `details.fields` lists them (never their values) |
| `invalid_json` | 400 | The body is not JSON of the expected shape |
| `unsupported_media_type` | 415 | Send `content-type: application/json` |
| `payload_too_large` | 413 | Bodies are limited to 16 KiB |
| `unauthenticated` | 401 | No valid session, access token or API key |
| `invalid_credentials` | 401 | Wrong email or password (the same answer for both) |
| `email_not_verified` | 403 | Right password, email not confirmed yet |
| `invalid_code` | 400 | Wrong, used or expired code |
| `invalid_token` | 400 | Wrong, used or expired link |
| `rate_limited` | 429 | Too many requests; `Retry-After` header, `details.retry_after_seconds` |
| `forbidden` | 403 | A permission is missing; `details.permission` (and `details.required_plans` when only a plan is missing) |
| `no_organization` | 403 | The user belongs to no organization yet |
| `organization_required` | 400 | Several organizations: send `x-organization-id` |
| `organization_not_found` | 404 | Not a member of that organization |
| `unit_not_found` | 404 | No such unit in the organization |
| `not_found` | 404 | No such role, member, unit or key |
| `cannot_change_self` | 409 | Members cannot change or remove their own membership |
| `invalid_grant` | 400 | Refresh token unknown, expired or already used |
| `api_key_not_accepted` | 401 | API keys do not work on this route |
| `internal_error` | 500 | Something failed on the server; the log has the details under the request id |

## Walk-through

This goes through the main routes with `curl` and `jq`, against the quick start app
(`examples/quickstart.rs`) started with an encryption key, so that access tokens work:

```bash
MILD_ENCRYPTION_KEY=$(openssl rand -base64 32) cargo run --example quickstart
```

In a second terminal, in the same folder (the mails are written to `mail/`), two helpers. The
first signs up and follows the verification link; the second signs in and keeps the cookie in
a file:

```sh
BASE=http://localhost:3000
json() { curl -s -H 'content-type: application/json' "$@"; }
sign_up() {
  json -X POST "$BASE/auth/sign-up" -d "{\"email\": \"$1\", \"password\": \"Correct-Horse-9\"}" > /dev/null
  token=$(grep -ho 'token=[A-Za-z0-9_-]*' mail/*.eml | tail -n 1 | cut -d= -f2)
  json -X POST "$BASE/auth/verify-email" -d "{\"token\": \"$token\"}"
  echo
}
sign_in() {
  json -c "$2" -X POST "$BASE/auth/sign-in" \
    -d "{\"email\": \"$1\", \"password\": \"Correct-Horse-9\"}" | jq -r .user.email
}
```

### The first account owns the organization

```sh
sign_up alice@example.com
sign_in alice@example.com alice.txt
json -b alice.txt "$BASE/auth/organizations/current" | jq .
```

```text
{"status":"email_verified"}
alice@example.com
{
  "organization": {
    "id": "…",
    "name": "My Organization",
    "slug": "my-organization"
  },
  "role": {
    "id": "…",
    "name": "Owner"
  },
  "permissions": [
    "*:*"
  ],
  "plans": []
}
```

### Units and roles

```sh
ORG=$(json -b alice.txt "$BASE/auth/organizations/current" | jq -r .organization.id)
BRANCH=$(json -b alice.txt -X POST "$BASE/auth/organizations/$ORG/units" \
  -d '{"name": "Branch A", "kind": "branch"}' | jq -r .id)
ROLE=$(json -b alice.txt -X POST "$BASE/auth/organizations/$ORG/roles" \
  -d '{"name": "Branch Staff", "permissions": ["bookings:read"]}' | jq -r .id)
json -b alice.txt "$BASE/auth/organizations/$ORG/units" | jq -c '.[] | {name, kind}'
json -b alice.txt "$BASE/auth/organizations/$ORG/roles" | jq -c '.[] | {name, permissions}'
```

```text
{"name":"Head Office","kind":"head_office"}
{"name":"Branch A","kind":"branch"}
{"name":"Branch Staff","permissions":["bookings:read"]}
{"name":"Owner","permissions":["*:*"]}
```

### A second account joins

Bob signs up, and Alice adds him to Branch A as Branch Staff:

```sh
sign_up bob@example.com
json -b alice.txt -X POST "$BASE/auth/organizations/$ORG/members" \
  -d "{\"email\": \"bob@example.com\", \"role_id\": \"$ROLE\", \"unit_id\": \"$BRANCH\"}" \
  | jq -c '{email, role: .role.name}'
sign_in bob@example.com bob.txt
curl -s -b bob.txt "$BASE/bookings"
echo
```

```text
{"status":"email_verified"}
{"email":"bob@example.com","role":"Branch Staff"}
bob@example.com
bookings of organization … in unit …
```

Bob holds `bookings:read` but not `members:read`:

```sh
json -b bob.txt "$BASE/auth/organizations/$ORG/members" | jq .error
```

```text
{
  "code": "forbidden",
  "details": {
    "permission": "members:read"
  },
  "message": "You do not have permission to do this.",
  "request_id": "…"
}
```

### Access and refresh tokens

```sh
TOKENS=$(json -b bob.txt -X POST "$BASE/auth/token" -d '{"grant_type": "session"}')
ACCESS=$(echo "$TOKENS" | jq -r .access_token)
REFRESH=$(echo "$TOKENS" | jq -r .refresh_token)
echo "$TOKENS" | jq -c '{token_type, expires_in}'
curl -s -H "Authorization: Bearer $ACCESS" "$BASE/bookings"
echo
```

```text
{"token_type":"Bearer","expires_in":900}
bookings of organization … in unit …
```

A refresh token works once. Using it a second time revokes the whole family:

```sh
json -X POST "$BASE/auth/token" \
  -d "{\"grant_type\": \"refresh_token\", \"refresh_token\": \"$REFRESH\"}" | jq -r .token_type
json -X POST "$BASE/auth/token" \
  -d "{\"grant_type\": \"refresh_token\", \"refresh_token\": \"$REFRESH\"}" | jq -r .error.code
```

```text
Bearer
invalid_grant
```

### An API key

Alice creates a key that may only read bookings. The key is in the answer once:

```sh
json -b alice.txt -X POST "$BASE/auth/organizations/$ORG/api-keys" \
  -d '{"name": "reports script", "permissions": ["bookings:read"]}' > key.json
KEY=$(jq -r .key key.json)
KEY_ID=$(jq -r .api_key.id key.json)
jq -c '.api_key | {name, permissions, expires_at}' key.json
curl -s -H "Authorization: Bearer $KEY" "$BASE/bookings"
echo
```

```text
{"name":"reports script","permissions":["bookings:read"],"expires_at":null}
bookings of organization … in unit …
```

Revoked, it stops working at once:

```sh
json -b alice.txt -X DELETE "$BASE/auth/organizations/$ORG/api-keys/$KEY_ID" | jq -c '{name, revoked: (.revoked_at != null)}'
curl -s -H "Authorization: Bearer $KEY" "$BASE/bookings" | jq -r .error.code
```

```text
{"name":"reports script","revoked":true}
unauthenticated
```

### Sign out

```sh
json -b bob.txt -c bob.txt -X POST "$BASE/auth/sign-out" | jq -c .
curl -s -b bob.txt "$BASE/bookings" | jq -r .error.code
```

```text
{"status":"signed_out"}
unauthenticated
```
