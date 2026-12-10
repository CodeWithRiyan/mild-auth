# starter

A small app built on mild-auth: plain HTML pages for signing in, signing up, email codes,
password reset, the profile, users, units and roles. No JavaScript framework and no build step:
every page is HTML with forms, rendered by the Rust binary.

## Run it

    cargo run -p starter

Then open <http://localhost:3000>. Use `localhost`, not `127.0.0.1`: browsers keep the secure
session cookie on plain HTTP only for `localhost`.

It uses SQLite and the `FileMailer`, with everything in `target/starter/` in the workspace:
`starter.db` (the database), `mail/` (one `.eml` file per mail) and `encryption-key` (a
development key, made on the first start). Delete the folder to start from scratch.

## A walk through every page

1. **Sign up** with your email and a password. The first account becomes the owner of the
   organization ("My Organization").
2. **Mail** shows the mails the server wrote. Open the link in "Confirm your email address" and
   press the button.
3. **Sign in** with the password. **Profile** shows the account, the organization, your role
   and your permissions.
4. **Units**: add a unit such as "Branch A". **Roles**: create a role such as "Branch Staff"
   with `bookings:create bookings:read`. Edit it from the same page.
5. Sign out, sign up a second account and confirm it. It has no organization yet. Sign in as
   the owner again, and on **Users** add the second account by email, with a role and a unit.
   Change its role, or remove it, from the same table.
6. **Email code**: sign out, ask for a code (or a link), and copy it from **Mail**.
7. **Reset password**: ask for a code, then choose a new password.

## Features

The starter has the same switches as mild-auth:

| Feature     | What it adds to the pages |
|-------------|---------------------------|
| `totp`      | Authenticator app codes: set up and turn off on the profile, second step at sign-in |
| `social`    | "Sign in with Google / GitHub" on the sign-in page, when `MILD_GOOGLE_CLIENT_ID` / `_SECRET` or `MILD_GITHUB_CLIENT_ID` / `_SECRET` are set |
| `oidc`      | The OpenID Connect provider (`/oauth/...`); signed-out users come to the sign-in page and go back afterwards |
| `multi-org` | Several organizations: create and switch on the profile |
| `full`      | All of the above |

    cargo run -p starter --features full

Passkeys are not in the starter: they need the browser's WebAuthn JavaScript API.

## Settings

| Variable               | Default |
|------------------------|---------|
| `PORT`                 | `3000` |
| `STARTER_DATA_DIR`     | `target/starter` in the workspace |
| `STARTER_DATABASE_URL` | SQLite file `starter.db` in the data folder (a `postgres://` URL works too) |
| `MILD_ENCRYPTION_KEY`  | a development key kept in the data folder |

## How it works

- `src/lib.rs` mounts `mild_auth::router()` and wraps everything in `mild_auth::layer()`. The
  layer gives each page the signed-in user and the `Principal`: organization, unit and
  permissions.
- Each form posts to its own page (for example `POST /sign-in`). The handler sends the same
  data as JSON, with the browser's cookie and address, to the library route
  (`POST /auth/sign-in`) in-process, then answers with HTML or a redirect. The library does all
  the work: validation, rate limits, permissions and the security log. The starter only turns
  forms into JSON and JSON into HTML.
- Form posts from other sites are refused (the `Origin` must be this server). Pages are sent
  with `Cache-Control: no-store` and a Content-Security-Policy without scripts or frames.

| Page | Library routes |
|------|----------------|
| `/sign-up`, `/verify-email` | `POST /auth/sign-up`, `POST /auth/verify-email` |
| `/sign-in`, `/sign-out` | `POST /auth/sign-in` (+ `/auth/sign-in/totp`), `POST /auth/sign-out` |
| `/email-code` | `POST /auth/otp/request`, `/auth/otp/verify`, `/auth/magic-link/request` (the link opens the library's own page) |
| `/reset-password` | `POST /auth/reset/request`, `/auth/reset/confirm` |
| `/profile` | `GET /auth/organizations`, `/auth/organizations/current`, `POST /auth/organizations`, `/auth/totp/*` |
| `/users` | `GET`/`POST /auth/organizations/{id}/members`, `PUT`/`DELETE .../members/{user_id}` |
| `/units` | `GET`/`POST /auth/organizations/{id}/units` |
| `/roles` | `GET`/`POST /auth/organizations/{id}/roles`, `PUT .../roles/{role_id}` |
| `/mail` | none: it lists the `FileMailer`'s files (development only) |

## Tests

    cargo nextest run -p starter                  # default features
    cargo nextest run -p starter --all-features   # with TOTP and several organizations

The tests go through every page like a browser (cookies, redirects, form posts), on SQLite
with the `FileMailer`.
