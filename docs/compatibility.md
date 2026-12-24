# Compatibility

Measured against `@supabase/supabase-js` 2.118.0 and the Supabase CLI 2.122.0's stack: GoTrue 2.197.0, PostgREST 16.5, storage-api 1.84.19. `compat/` holds the tests.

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

## Out of scope

Studio, Realtime, GraphQL, OAuth, MFA, sending mail and SMS, Edge Functions' JavaScript runtime.
