# Organizations and permissions

## The model

- An **organization** is a customer of your app (a company, a clinic, a shop). Without the
  `multi-org` feature there is exactly one; with it there can be many, and a user can belong
  to several.
- A **unit** is a part of an organization: a branch, a warehouse, a store. Every organization
  starts with one unit, "Head Office" (kind `head_office`). An app that never adds units never
  has to think about them.
- A **membership** puts a user into an organization, in one unit, with at most one **role**.
- A role holds **permission codes** such as `bookings:create`. Every organization has the
  role "Owner" with `*:*` (everything), which cannot be changed.
- A **plan** (optional) unlocks codes per organization, e.g. `reports:export` only for
  organizations on the `pro` plan.

A fresh database gets one organization ([`organization_name`](crate::AuthConfig::organization_name),
"My Organization" by default) with its Head Office. This happens when
[`Auth::setup`](crate::Auth::setup) runs. The first user who signs up becomes its owner. Later
users join no organization ([`AutoJoin::FirstUser`](crate::AutoJoin::FirstUser), the default):
a member with `members:create` adds them by email. With
[`AutoJoin::EveryUser`](crate::AutoJoin::EveryUser) they join the Head Office without a role.

## Permission codes

A code is `resource:action` in lowercase: each part starts with a letter and continues with
letters, digits, `_` or `-`, e.g. `bookings:create` or `report_v2:export`. A role may also hold:

- `bookings:*`: every action on `bookings`, including actions added later;
- `*:*`: every code (the owner).

You choose your app's codes. mild-auth's own routes check these:

| Code | Allows |
|------|--------|
| `units:create` | Adding units |
| `roles:read` | Listing roles |
| `roles:create` | Creating roles (only with codes you hold yourself) |
| `roles:update` | Changing roles (you must hold every code before and after) |
| `members:read` | Listing members |
| `members:create` | Adding members (in that unit, with a role whose codes you hold) |
| `members:update` | Changing a member's role or unit |
| `members:delete` | Removing members |
| `api_keys:create` | Creating API keys (with codes you hold) |
| `api_keys:read` | Seeing the API keys of others in that unit |
| `api_keys:delete` | Revoking the API keys of others in that unit |

Nobody hands out more than they have: creating a role, giving a role or creating an API key
needs every code involved. Nobody changes or removes their own membership.

```rust
use mild_auth::permission::{Permissions, is_valid_code, matches};

assert!(is_valid_code("bookings:create"));
assert!(!is_valid_code("Bookings:Create"));
assert!(matches("bookings:*", "bookings:export"));
assert!(!matches("bookings:*", "reports:read"));

let staff = Permissions::new(["bookings:create", "bookings:read"]);
assert!(staff.allows("bookings:read"));
assert!(!staff.allows("bookings:delete"));
assert!(Permissions::new(["*:*"]).covers(&staff));
```

## Where a role applies

- A role with `*:*` (the owner) applies in every unit.
- A role marked `all_units` applies in every unit when the member sits in the Head Office
  (e.g. a regional manager).
- Any other role applies only in the member's own unit. "Branch Staff" held in Branch A grants
  nothing in Branch B.

So the same user may be allowed to create bookings in one unit and not in another.
[`Principal::allows_in`](crate::Principal::allows_in) and
[`Principal::permissions_in`](crate::Principal::permissions_in) answer for any unit.

## Which organization and unit a request is for

For each request the [`Principal`](crate::Principal) is resolved from, in order:

1. the path parameters `organization_id` and `unit_id`;
2. the headers `x-organization-id` and `x-unit-id`;
3. the user: their only organization, and their own unit in it.

| Situation | Answer |
|-----------|--------|
| No session, token or API key | 401 `unauthenticated` |
| The user belongs to no organization | 403 `no_organization` |
| Several organizations and none chosen (`multi-org`) | 400 `organization_required` |
| Not a member of the chosen organization | 404 `organization_not_found` |
| The unit is not in the organization | 404 `unit_not_found` |
| Not a valid id | 400 `invalid_organization` / `invalid_unit` |
| The code is not allowed | 403 `forbidden`, `details.permission` |

An access token or API key belongs to one organization: a different one in the path or
header answers 404.

## Managing it

Over HTTP, with the routes under `/auth/organizations/{organization_id}`: `units`, `roles`,
`members` (see the [HTTP API](crate::guide::http_api)). They check the codes above.

From your code, with the functions of [`organization`](crate::organization), e.g. to seed data
or in an admin tool of yours. These do **not** check permissions:

```rust
use mild_auth::organization;

# #[tokio::main] async fn main() -> Result<(), Box<dyn std::error::Error>> {
let db = mild_auth::db::connect("sqlite::memory:").await?;
let auth = mild_auth::Auth::new(
    mild_auth::AuthConfig::new(),
    db,
    mild_auth::mailer::FileMailer::new("target/mail"),
);
auth.setup().await?;

let org = organization::first_organization(auth.db()).await?.expect("created by setup");
assert_eq!(org.name, "My Organization");
let branch = organization::create_unit(auth.db(), org.id, "Branch A", "branch", auth.now()).await?;
let staff = organization::create_role(
    auth.db(),
    org.id,
    "Branch Staff",
    &["bookings:create".to_owned(), "bookings:read".to_owned()],
    false, // all_units
    auth.now(),
)
.await?;
assert_eq!(branch.kind, "branch");
assert_eq!(staff.name, "Branch Staff");
# Ok(()) }
```

[`organization::add_member`](crate::organization::add_member),
[`set_member_role`](crate::organization::set_member_role) and
[`move_member`](crate::organization::move_member) change memberships.

## Plans

A plan is a code such as `pro`. You decide which permission codes it unlocks and which
organizations hold it, and until when. A code that belongs to some plan is allowed only if the
role holds it **and** the organization holds one of its plans. Codes in no plan are not
affected. Plans are read on every request, so a change applies at once.

```rust
# #[tokio::main] async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let db = mild_auth::db::connect("sqlite::memory:").await?;
# let auth = mild_auth::Auth::new(mild_auth::AuthConfig::new(), db, mild_auth::mailer::FileMailer::new("target/mail"));
# auth.setup().await?;
let org = mild_auth::organization::first_organization(auth.db()).await?.unwrap();

auth.set_plan_permissions("pro", &["reports:export", "analytics:*"]).await?;
auth.grant(org.id, "pro", None).await?; // None: no end date
let active = mild_auth::plan::active_plans(auth.db(), org.id, auth.now()).await?;
assert!(active.contains("pro"));

auth.revoke(org.id, "pro").await?; // reports:export is refused from the next request on
assert!(mild_auth::plan::active_plans(auth.db(), org.id, auth.now()).await?.is_empty());
# Ok(()) }
```

Operators can do the same over HTTP with the [operator routes](crate::guide::operations). When a
code is refused only because of a plan, the 403 lists the plans that would unlock it in
`details.required_plans`. Members read their organization's plans with
`GET /auth/organizations/{organization_id}/entitlements`.
