# Compatibility

Measured against `@supabase/supabase-js` 2.118.0 and the Supabase CLI 2.122.0's stack: GoTrue 2.197.0, PostgREST 16.5, storage-api 1.84.19. `compat/` holds the tests.

## Auth

| | |
| --- | --- |
| Sign in with email and password; refresh with rotation and reuse detection; sign out here, elsewhere, everywhere | yes |
| Read and change the signed-in user: password, metadata | yes |
| Administration: create, read, list, filter, change, ban, delete users; bcrypt hashes from elsewhere | yes |
| `generateLink` for magic links, recovery, sign-up and invitations; `verifyOtp` by hash or code; opening the link | yes |
| Public sign-up | off unless `FERRUMBASE_ENABLE_SIGNUP`; addresses count as confirmed |
| Sending mail or SMS (`signInWithOtp`, `resetPasswordForEmail`, …), changing an address, phone, OAuth, SSO, MFA, anonymous users, passkeys, PKCE, soft deletion | `501` |

## REST

| | |
| --- | --- |
| Read, insert, upsert, update, replace, delete; `Prefer` for representation, counts, resolution, missing defaults | yes |
| Projection, aliases, casts, JSON paths, computed columns | yes |
| Every filter operator, `and`/`or`/`not` trees, full-text search, ranges and arrays | yes |
| Order, limit, offset, `Range`; `.single()`, `.maybeSingle()`, CSV | yes |
| Embedding along foreign keys and computed relationships, inner joins, spreads, filters and order inside | yes |
| Functions by `POST` and `GET`, defaults, overloads, variadics, filters on their rows | yes |
| PostgREST's error codes and statuses; PostgreSQL's errors in its own words | yes |
| OpenAPI 2 description, equal to PostgREST's | yes |
| Schema reload when the schema changes, or on `notify pgrst` | yes |
| Aggregates | refused, as Supabase's default has it |
| GraphQL | no |

## Storage

| | |
| --- | --- |
| Buckets: create, read, list, update, empty, delete | yes |
| Upload raw and as a form, upsert, metadata, cache control | yes |
| Download, ranges, `If-None-Match`, `download=`, public buckets | yes |
| Signed links, one and several; signed uploads | yes |
| List with folders, search, sort and pages; info; copy; move; remove | yes |
| MIME types and size limits, per bucket and server | yes |
| Image transformation, resumable uploads, S3, versioning, `list-v2`, analytics and vector buckets | `501` |

## Applications

Their own browser and agent tests run unchanged in CI (`compat/app.ts`):

| | Migrations | Specs | Edge Functions |
| --- | --- | --- | --- |
| [Stash](https://github.com/thisismydesign/stash) | 8 of 8 | 24 of 24 | In Rust, `examples/stash`; nothing else runs |
| [Vantage](https://github.com/thisismydesign/vantage) | 17 of 17 | 20 of 20 | As they are on Deno, behind `FERRUMBASE_FUNCTIONS`; dropping Deno means porting them |

Neither needs anything that is missing here. Vantage once used Supabase's vault and dropped it: its shape is there so that such migrations run, and storing a secret in it is refused.

## Differences

- A request without an API key is refused with `401`, as hosted Supabase does; the local stack lets it through.
- The REST API's description needs a secret key.
- `PATCH` and `DELETE` without a filter answer `400` with code `21000`, as Supabase's `safeupdate` has it, for every role.
- Object names may not have empty, `.` or `..` parts, or parts over 255 bytes. Supabase takes a name that ends in `/`.
- HTML, SVG and XML objects are served with `Content-Security-Policy: sandbox`.
- Emptying a bucket finishes before it answers.

- Sessions are signed with the shared secret (HS256), never with an asymmetric key, so `/.well-known/jwks.json` is empty and `getClaims` asks the server.
- After a replayed refresh token ends a session, its other tokens stop at once. GoTrue lets each answer once more within the reuse interval.
- Decimals come with zeros up to four places, `4.5000` for `4.50`, and whole floats as `-2.0`. They are the same JSON numbers.
- CSV writes timestamps, lists and objects as JSON does, not as PostgreSQL does.
- A table no API role may use is unknown (`PGRST205`), not forbidden (`42501`).
- Of a function's rows, a filter on a column whose name begins with `_` is taken for an argument and does not filter.
- A `limit` or `offset` that is not a number is refused; PostgREST ignores it.
- Some refusals are worded differently: columns named without their table, less detail on where parsing stopped, one message for every bad token. Status and code agree.
- Auth keeps no audit log.
- Argon2 and scrypt password hashes do not match anything; those users need a new password.

## Out of scope

Studio, Realtime, GraphQL, OAuth, MFA, sending mail and SMS, Edge Functions' JavaScript runtime.
