# Compatibility

Measured against `@supabase/supabase-js` 2.118.0 and the Supabase CLI 2.122.0's stack: GoTrue 2.197.0, PostgREST 16.5, storage-api 1.84.19, Realtime 2.147.1. `compat/` holds the tests.

## Auth

| | |
| --- | --- |
| Sign in with email and password; refresh with rotation and reuse detection; sign out here, elsewhere, everywhere | yes |
| Read and change the signed-in user: password, metadata | yes |
| Administration: create, read, list, filter, change, ban, delete users; bcrypt hashes from elsewhere | yes |
| `generateLink` for magic links, recovery, sign-up and invitations; `verifyOtp` by hash or code; opening the link | yes |
| Public sign-up | off unless `FERRUMBASE_ENABLE_SIGNUP`; without mail, addresses count as confirmed |
| Mail: confirming a sign-up, `signInWithOtp`, `resetPasswordForEmail`, `resend`, `inviteUserByEmail`; templates; limits | with `FERRUMBASE_SMTP_URL`, else `501` |
| Mail about changes to an account, off in Supabase by default | no |
| Changing an address, reauthentication, SMS and phone, OAuth, SSO, MFA, anonymous users, passkeys, PKCE, soft deletion | `501` |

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

## Realtime

| | |
| --- | --- |
| Channels over WebSocket, both of the client's protocols; heartbeat, new access tokens, expiry | yes |
| Broadcast, JSON and binary, to the others or to everyone, acknowledged or not; over HTTP, one or several | yes |
| Presence: state, changes, several devices under a key | yes |
| Private channels, broadcasts from the database, replay; Postgres changes | refused, by name |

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
- CSV writes timestamps, lists and objects as JSON does, not as PostgreSQL does. Without rows it is empty, not a line break.
- A function that returns one value runs, then answers `406` when asked for CSV; PostgREST answers the value.
- An upsert takes the right to read the primary key, also when `on_conflict` names other columns.
- A table no API role may use is unknown (`PGRST205`), not forbidden (`42501`).
- Of a function's rows, a filter on a column whose name begins with `_` is taken for an argument and does not filter.
- A `limit` or `offset` that is not a number is refused; PostgREST ignores it.
- Some refusals are worded differently: columns named without their table, less detail on where parsing stopped, one message for every bad token. Status and code agree.
- Mail goes over TLS or not at all, unless `?tls=none` says otherwise; GoTrue goes on without it when the server offers none.
- Mail templates come from files, not URLs, and know `if`, `else`, `eq`, `ne`, `and`, `or` and `not`. Anything else, an unknown name, a condition in a comment, or a value inside a script, a style or an unquoted attribute stops the server at start. GoTrue sends its default, leaves the name empty, or escapes for the script.
- Values in a mail's subject are written as they are; GoTrue escapes them as HTML. A list or an object in a mail is written as JSON.
- The hourly limit on mail also holds when addresses confirm themselves. Signing up as someone unconfirmed is then refused; GoTrue opens a session without checking the password.
- `/magiclink`, which clients no longer call, answers as `/otp` does. Fields that contradict each other, such as an address and a phone number, are not refused.
- Auth keeps no audit log.
- Realtime runs in one process: two servers on a database do not share channels.
- Its limits are per connection, not per project, and it closes a connection that oversteps them outside a channel, or falls behind.
- A message longer than `FERRUMBASE_REALTIME_MAX_MESSAGE_SIZE`, 256 KiB unless set, closes the connection. The reference takes 3 MB, and refuses the message alone.
- A presence state holds at most 16 KiB, all of a channel's together as much as a message; a `track` past that is refused. One client with enough sockets can fill a channel, and keep newcomers from being seen in it. A topic and a presence key hold 255 bytes. A state's own `phx_ref` is dropped.
- A broadcast whose payload is not an object is refused, not acknowledged and left undelivered.
- A refused channel is told at once, not after five seconds.
- Argon2 and scrypt password hashes do not match anything; those users need a new password.

## Out of scope

Studio, GraphQL, OAuth, MFA, sending SMS, Edge Functions' JavaScript runtime.
