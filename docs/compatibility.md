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

## Differences

- A request without an API key is refused with `401`, as hosted Supabase does; the local stack lets it through.
- The REST API's description needs a secret key.
- `PATCH` and `DELETE` without a filter answer `400` with code `21000`, as Supabase's `safeupdate` has it, for every role.
- Object names may not have empty, `.` or `..` parts, or parts over 255 bytes. Supabase takes a name that ends in `/`.
- HTML, SVG and XML objects are served with `Content-Security-Policy: sandbox`.
- Emptying a bucket finishes before it answers.

- Sessions are signed with the shared secret (HS256), never with an asymmetric key, so `/.well-known/jwks.json` is empty and `getClaims` asks the server.
- After a replayed refresh token ends a session, its other tokens stop at once. GoTrue lets each answer once more within the reuse interval.
- Auth keeps no audit log.
- Argon2 and scrypt password hashes do not match anything; those users need a new password.

## Out of scope

Studio, Realtime, GraphQL, OAuth, MFA, sending mail and SMS, Edge Functions' JavaScript runtime.
