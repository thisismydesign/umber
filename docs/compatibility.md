# Compatibility

Every request for something this server does not do fails and says so, as does a setting, but for [a few of REST](#waiting-for-postrust). What Supabase itself passes over may be passed over here too. Where this server does a thing in another way, [Differences](#differences) tells.

Measured against `@supabase/supabase-js` 2.118.0 and the Supabase CLI 2.122.0's stack: GoTrue 2.197.0, PostgREST 16.5, storage-api 1.84.19, Realtime 2.147.1, pg_graphql 1.6.2, postgres-meta 0.100.0. `compat/` holds the tests.

## Not supported

The larger gaps; the tables below have the smaller ones.

- **SAML** single sign-on; [Decisions](technical.md#decisions) says why, and what to do instead.
- **Supabase's Studio**; the [dashboard](#dashboard) here is a smaller one of its own.
- **Logs and analytics** (Logflare): the server writes its log to the console.
- **Analytics buckets.**
- **Default grants on tables:** API roles, `service_role` too, reach only the tables a migration grants them.
- **Extensions PostgreSQL does not bring**, such as `vector` and `postgis`, until you [install them](deploy.md#extensions).
- **AI models** in Edge Functions (`Supabase.ai`).
- **GraphQL subscriptions.**
- **A connection pooler**; [Deploy](deploy.md#connections) says what one in between must do.
- **What Supabase's platform adds** and its self-hosted stack has not: the Management API, branches, read replicas, managed backups.

## Auth

| | |
| --- | --- |
| Sign in with email and password; refresh with rotation and reuse detection; sign out here, elsewhere, everywhere | yes |
| Read and change the signed-in user: password, metadata | yes |
| Administration: create, read, list, filter, change, ban, delete users; softly, which leaves a trace of nobody; hashes from elsewhere: bcrypt, Argon2, Firebase's scrypt | yes |
| `generateLink` for magic links, recovery, sign-up and invitations; `verifyOtp` by hash or code; opening the link | yes |
| Public sign-up | off unless `UMBER_ENABLE_SIGNUP`; without mail, addresses count as confirmed |
| Mail: confirming a sign-up, `signInWithOtp`, `resetPasswordForEmail`, `resend`, `inviteUserByEmail`; templates; limits | with `UMBER_SMTP_URL`, else `501` |
| Mail about changes to an account: password, address, number, providers, second factors | off unless `UMBER_MAIL_NOTIFICATIONS` |
| Changing one's address, with the old one's agreement or without; `reauthenticate` before changing a password | with `UMBER_SMTP_URL`, else `501` |
| PKCE for every link that is mailed; `exchangeCodeForSession` | yes |
| Guests: `signInAnonymously`, and keeping the account with `updateUser` | off unless `UMBER_ENABLE_ANONYMOUS`; never deleted by themselves |
| Second factor: authenticator apps (TOTP) to enroll, challenge, verify and unenroll; `aal` and `amr` in the token; administration | yes |
| A code by text as a second factor | off unless `UMBER_MFA_PHONE_ENROLL` and `UMBER_MFA_PHONE_VERIFY` |
| Second factor: security keys, and devices that can be one (`mfa.webauthn`) | off unless `UMBER_MFA_WEBAUTHN_ENROLL` and `_VERIFY` |
| Recovery codes | off unless `UMBER_MFA_RECOVERY_CODES_ENROLL` and `UMBER_MFA_RECOVERY_CODES_VERIFY` |
| Passkeys: `signInWithPasskey`, `registerPasskey`, listing, naming and deleting them, by their owner and by an administrator | off unless `UMBER_ENABLE_PASSKEYS` |
| `signInWithWeb3` with Ethereum (EIP-4361) and Solana, also from a Ledger | off unless `UMBER_WALLETS` |
| Captcha: hCaptcha and Turnstile, where GoTrue asks for one | with `UMBER_CAPTCHA_PROVIDER` |
| What a password must have, and not be: characters, leaked passwords; sessions that end by age, by rest, without the second factor or for a newer one | see [Deploy](deploy.md#variables) |
| The audit log, `auth.audit_log_entries` and `/admin/audit` | off with `UMBER_AUDIT_LOG=false` |
| `signInWithOAuth` with all of Supabase's providers and, as `custom:<name>`, any OpenID issuer; PKCE; the provider's tokens in the session; accepting an invitation (`invite_token`) | with `UMBER_OAUTH_PROVIDERS` |
| `signInWithIdToken` for those that make ID tokens: Apple, Azure, Facebook, Google, Kakao, Keycloak, Snapchat, Vercel Marketplace and `custom:<name>` | yes |
| `linkIdentity`, `unlinkIdentity`; a guest who links becomes a member | off unless `UMBER_ENABLE_MANUAL_LINKING` |
| Sessions signed with ES256, RS256, RS512 or EdDSA, `/.well-known/jwks.json`, `getClaims` without asking the server, which auth-js does for the first two and throws for the others; several keys, to change them | with `UMBER_JWT_KEYS` |
| Hooks, as functions in PostgreSQL or over HTTP: `custom_access_token`, `send_email`, `send_sms`, `before_user_created`, `after_user_created`, `mfa_verification_attempt`, `password_verification_attempt` | yes |
| People of another audience than `authenticated`, kept apart: `X-JWT-AUD`, `aud` | yes |
| Adding and changing providers while the server runs: `admin.customProviders`, any that speaks OAuth 2 or OpenID Connect | yes |
| Accounts by phone: sign-up, `signInWithOtp`, password, `resend`, changing the number, by SMS or WhatsApp through Twilio, Twilio Verify, MessageBird, Vonage and Textlocal; numbers for tests | with `UMBER_SMS_PROVIDER`, else refused |
| Other applications that sign people in with this server, once they agree: OAuth 2.1 with PKCE, OpenID Connect, discovery, refresh, userinfo; `auth.oauth.*`, `auth.admin.oauth.*`, and applications that enter themselves; `client_id` in their tokens | off unless `UMBER_OAUTH_SERVER_ENABLED`; see [Deploy](deploy.md#other-applications) |
| Single sign-on with SAML: `signInWithSSO`, `/sso`, `/admin/sso` | `501`; [why](technical.md#decisions), and what to do instead |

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
| OpenAPI 2 description, as PostgREST's | yes |
| Schema reload when the schema changes, or on `notify pgrst` | yes |
| Aggregates | refused, as Supabase's default has it, unless `pgrst.db_aggregates_enabled` is on |
| `alter role authenticator set pgrst.…`: `db_schemas`, `db_pre_request`, `db_max_rows`, `db_aggregates_enabled`, `db_extra_search_path`, `openapi_mode`, `openapi_security_active`, `openapi_server_proxy_uri`, `app.settings.…` | yes; `db_schemas` in place of `UMBER_SCHEMAS`, for REST alone; `db_pre_request` goes before GraphQL and the description too. With any other REST answers `501`, naming it |
| What a role has set (`alter role … set`) | `statement_timeout` and `default_transaction_isolation` |

## GraphQL

At `/graphql/v1` and as `rpc/graphql`, the schema [pg_graphql](https://supabase.github.io/pg_graphql/) makes of the database, without the extension.

| | |
| --- | --- |
| Collections with cursors, `first`, `last`, `before`, `after`, `offset`, `filter`, `orderBy` | yes |
| One row by primary key, or by `nodeId` with `node` | yes |
| Relationships along foreign keys, both ways, declared in comments, and computed by functions | yes |
| `insertInto…`, `update…`, `delete…` with `atMost`; several mutations in one transaction | yes |
| Functions as queries, mutations and fields | yes |
| Comment directives: `inflect_names`, `max_rows`, `name`, `description`, `totalCount`, `aggregate`, `primary_key_columns`, `foreign_keys`, `introspection` | yes |
| Variables, fragments, `@skip`, `@include`, `operationName` | yes |
| Introspection, for GraphiQL and code generators | off unless the schema's comment turns it on, as in pg_graphql |
| Subscriptions | refused |

## Schema and types

`/pg` is [postgres-meta](https://github.com/supabase/postgres-meta), for a secret key only, as self-hosted Supabase has it. Changes and SQL are off unless `UMBER_META_DATABASE_URL` says as whom.

| | |
| --- | --- |
| `gen types` for TypeScript, Go and Python as the CLI writes them, and for Swift as postgres-meta does, to the byte; with `--schema` and `--swift-access-control` | yes |
| Types for Dart | through the CLI, with `--db-url` |
| Schemas, tables, columns, views, materialized views, foreign tables, functions, indexes, types, triggers, policies, publications, extensions, roles, table and column privileges, settings, version | yes |
| Creating, changing and dropping them where postgres-meta does, granting and revoking | yes |
| SQL with parameters and time limits, at `/pg/query` | yes |
| `/pg/generators/` with `typescript`, `go`, `python` or `swift` | yes |
| `/pg/query/format`, `parse` and `deparse` | `501` |
| `X-Pg-Application-Name`, for what `pg_stat_activity` calls the session | yes |
| `X-Connection-Encrypted`, which names another database | `501` |

## Dashboard

A small one of its own at `/studio/`, off unless `UMBER_STUDIO` is on, instead of Supabase's Studio: rows, columns, policies, grants, indexes, SQL, users of the audience `authenticated`, files, functions, webhooks and their answers, jobs, queues, the audit log, settings. With SQL it makes and drops tables, columns, policies and webhooks; what else there is to change takes SQL as it is typed.

## Storage

| | |
| --- | --- |
| Buckets: create, read, list with search, order and pages, update, empty, delete | yes |
| Upload raw and as a form, upsert, metadata, cache control | yes |
| Download, ranges, `If-None-Match`, `download=`, public buckets | yes |
| Signed links, one and several; signed uploads | yes |
| List with folders, search, sort and pages; info; copy; move; remove | yes |
| MIME types and size limits, per bucket and server | yes |
| Image transformation of JPEG, PNG, WebP and GIF: size, `resize`, `quality`, `format`, AVIF among them, `gravity` with its offsets, WebP by `Accept`, signed | yes |
| Resumable uploads, as `tus-js-client` and Uppy send them, of a length known or not, with a session, a key or a signed upload link | yes |
| `listV2`: pages by cursor, folders, order; `exactMatch` in both listings | yes |
| Buckets that keep versions: reading, listing, copying, moving, signing and removing them, delete markers, suspending | yes |
| Lifecycles that remove old versions, here and with S3 | yes; carried out once an hour |
| `X-Robots-Tag`, kept with a file and sent back | yes |
| `purgeCache`, `purgeBucketCache` | with `UMBER_CDN_PURGE_URL` |
| S3, as Amazon's client and CLI speak it, with a key pair, a session or a signed address: buckets; objects with ranges, conditions, metadata and checksums; copy; delete; both listings; uploads in parts; uploads by a signed form | yes |
| S3's versions, tags, ACLs, encryption, `If-Match` for deleting, checksums other than MD5 in `Content-MD5`, CRC32, CRC32C, CRC64NVME, SHA1 and SHA256 | `501` |
| Vector buckets: making, listing and deleting them and their indexes; vectors by key, in pages and segments, and the nearest, narrowed by metadata; also for Amazon's client, with the S3 key pair | with [pgvector](deploy.md#extensions) |
| Resumable uploads put together from several, and analytics buckets | `501`; the first on Supabase too |

## Realtime

| | |
| --- | --- |
| Channels over WebSocket, both of the client's protocols; heartbeat, new access tokens, expiry | yes |
| Broadcast, JSON and binary, to the others or to everyone, acknowledged or not; over HTTP, one or several | yes |
| Keeping a broadcast that is sent over HTTP (`persist`), where a policy lets the caller add a row whose `extension` is `persistence` | yes |
| Presence: state, changes, several devices under a key | yes |
| Private channels: policies on `realtime.messages`, `realtime.topic()`, per extension, asked at join and for each new token | yes |
| Broadcasts from the database: `realtime.send`, `send_binary`, `broadcast_changes`; replay; `replication_ready` | yes |
| Changes to tables (`postgres_changes`): publication `supabase_realtime`, events, schema and table patterns, `select`, every filter, row security and column privileges of whoever watches, old records by replica identity, `wait` | yes, with `wal_level = logical`; refused by name without |

## Edge Functions

A `supabase/functions` directory runs as it is, on a Deno beside this server; Edge Runtime 1.77.8 is the reference. Without `UMBER_FUNCTIONS_DIR` there is nothing of this. A function may be [written in Rust](functions-in-rust.md) instead, which Supabase does not have.

| | |
| --- | --- |
| `Deno.serve`, `serve` of the standard library, `export default { fetch }`, `node:http` and what builds on it, such as Express | yes |
| Any other way to listen, such as `node:net`, on every address | refused |
| `config.toml`: `enabled`, `verify_jwt`, `import_map`, `entrypoint`, `static_files`; `[edge_runtime]`: `enabled`, `policy`, `secrets`, also those that dotenvx has sealed. Other keys of either are refused, as are Deno 1 and an `import_map.json` of a function's own that nothing names | yes |
| `deno.json`, `deno.lock`, `package.json`, `import_map.json`, `_shared`; imports from npm, JSR and URLs | yes |
| The variables Supabase sets, and secrets from an env file, for all or in a function's own directory | yes |
| Streaming, WebSockets, `EdgeRuntime.waitUntil`, `beforeunload` | yes |
| `Supabase.ai` | refused |

## Extensions

Supabase's PostgreSQL has these built in. Here an ordinary PostgreSQL has their functions and tables, made by `migrate`, and this server does what takes more than SQL. A database that has the extension, or could have it, is left to that.

| | |
| --- | --- |
| `pg_net`: `net.http_get`, `http_post`, `http_delete`, `net._http_response` for six hours | yes |
| Database webhooks: `supabase_functions.http_request`, `supabase_functions.hooks` | yes |
| `pg_cron`: `cron.schedule`, `unschedule`, `alter_job`, `schedule_in_database`; `cron.job`, `cron.job_run_details`; seconds, `@daily` and the like, and `@reboot`, once after PostgreSQL has started | yes |
| `pgmq`: `create`, `create_unlogged`, `send`, `send_batch`, `read`, `read_with_poll`, `pop`, `set_vt`, `archive`, `delete`, `purge_queue`, `drop_queue`, `list_queues`, `metrics` | yes |
| `pgmq_public` for clients | with it in `UMBER_SCHEMAS`, and a queue's tables granted to them. A database with the real `pgmq` needs the SQL Supabase's dashboard makes it with |
| `supabase_vault`: `vault.create_secret`, `update_secret`, `decrypted_secrets` | with `UMBER_ENCRYPTION_KEYS`, else refused |
| `pgjwt`: `sign`, `verify` and the rest, in the schema `extensions` | yes |
| `create extension`, `alter extension` and `comment on extension` for these in a migration, also within a `do $$` block, where PostgreSQL does not have them | left out, and `migrate` says so; not what `execute` is given as a text. `pg_extension` does not list them |
| `drop extension if exists` for these | `migrate` stops at `pg_cron`, `pgmq`, `supabase_vault` and `pg_graphql`, which would go on working, and names what does the same. `pg_net` and `pgjwt` do nothing by themselves; it says that they stay |
| Extensions that Supabase's PostgreSQL has and others do not, such as `vector` and `postgis` | with a PostgreSQL that has them; see [Deploy](deploy.md#extensions) |
| Jobs in another database or on another server, partitioned queues | refused |
| `net.worker_restart`, `net.wait_until_running`, `net.check_worker_is_up`: there is no worker in the database | not there |

## Differences

- New tables are granted to nobody. Supabase may give `anon`, `authenticated` and `service_role` every privilege on them; here a migration has to, or REST answers `PGRST205`.
- A request without an API key is refused with `401`, as hosted Supabase does; the local stack lets it through.
- The REST API's description needs a secret key.
- A client that takes less than 128 KiB of an answer in a minute is cut off, sooner while memory is short; see [Deploy](deploy.md#what-it-needs). The gateway before Supabase cuts off one that takes nothing for a minute.
- `PATCH` and `DELETE` without a filter answer `400` with code `21000`, as Supabase's `safeupdate` has it, for every role.
- Object names may not have empty, `.` or `..` parts, or parts over 255 bytes. Supabase takes a name that ends in `/`.
- A resumable upload lasts `UMBER_RESUMABLE_EXPIRY`, a day unless set, and says so in `Upload-Expires`. What all of them may take on disk is limited, for one caller too; past that they are refused with `429`, and one that nobody has touched for a while may make way. [Deploy](deploy.md) has the figures.
- When the last piece has arrived and the object could not be made, `HEAD` says that a byte is missing, or of an upload that told its length late, the length, so that the client asks again. Supabase says that all is there, and the client takes the file for stored. Refused for good, the upload is gone.
- A finished resumable upload is remembered for an hour, less if the caller finishes over a hundred, and `HEAD` no longer tells its metadata. Asked for again it answers success, where Supabase says `409` without `x-upsert`.
- An object that was uploaded resumably has an `ETag` of its version, not a digest.
- S3 is off until a key pair is set. Requests that ask for something not done here, such as a `Content-Disposition` to keep, are refused with `501`. Supabase passes over most: it writes over an object in spite of `If-None-Match: *` or an `If-Match` that does not, takes an upload in parts whose checksum is wrong, and answers `GetBucketAcl` with a listing.
- S3 checks the checksums it is sent and keeps none, so `ChecksumMode` and `ChecksumAlgorithm`, which clients send by themselves, bring none in the answer.
- An S3 session is signed with a publishable key, where Supabase takes the older `anon` key, and with any access key ID, where Supabase wants the project's reference. An unknown key ID is `InvalidAccessKeyId`, not `AccessDenied`.
- An S3 form may ask for `success_action_status` and `success_action_redirect`, and have `${filename}` in its key, which its policy then sees filled in. Supabase passes over the first two and refuses the last. Asked for nothing, both answer `200`, where Amazon answers `204`.
- An S3 request must sign its `Host` and all its `x-amz-` headers, and be made within 15 minutes of the server's clock.
- An S3 client that says nothing for a minute is cut off, and what is said of an object there may come to 8 KiB, as may the metadata of a resumable upload. Of an object that has more, S3 tells what fits and counts the rest in `x-amz-missing-meta`.
- An unfinished upload in parts lasts as long as a resumable one, and is seen in a listing by whoever began it or by a secret key.
- Without a content type, a resumable upload to a bucket with `allowed_mime_types` is refused. Supabase takes it.
- Before a file has come, policies see its MIME type, its length if the client says it, and its own metadata, as on Supabase; when an upload link is signed, nothing. Of a form the length is that of the whole form.
- `X-Robots-Tag` may come to 1 KiB. A date in it is one of the three kinds search engines name: ISO 8601, RFC 822 and RFC 850. The header is kept of a resumable upload and through a move too; Supabase loses it.
- HTML, SVG and XML objects are served with `Content-Security-Policy: sandbox`.
- Emptying a bucket finishes before it answers.
- A copy has to be of a type and size its bucket allows. Supabase looks at neither.
- `createSignedUrls` with a `transform` is `501`. Supabase passes over it and signs the originals.
- One request may delete 1,000 objects, as storage-api has it where its limits are on; on a local stack they are off.
- In a bucket that keeps versions, whoever deletes a name that is not there leaves a marker only if policies would let them remove one that belongs to nobody. On Supabase it is the caller's own, so a policy for owners gives them any free name, and others can no longer write to it.
- What a lifecycle says is carried out here too, an hour after a version's time is over at the latest. storage-api keeps the rules, and Supabase's platform carries them out.
- Vectors are in the project's database, in `storage_vectors`, where Supabase has them elsewhere. There may be any number of buckets and indexes. Vectors of another size than the index's, or with numbers that are too large, are `400`, not `500`; of several things that are wrong with a request the first is told; text that says a number or a switch is taken for one; an index name that no index can have is `404`; and an index without a `metadataConfiguration` is told without one, not with `null`. A search with a filter looks at the nearest 20,000 or so, with pgvector 0.7 at the nearest `topK` or 40 only, so where a filter fits few it may find fewer than there are.
- Versions are off in Supabase's local stack unless its storage-api has `STORAGE_VERSIONING_ENABLED` and `STORAGE_LIFECYCLE_ENABLED`. Here a bucket has them when it asks.
- An object may have several rows in `storage.objects`: those with `archived_at` are no longer current, and one with `is_delete_marker` says that it was removed. An older storage-api that has no versions finds its unique index on the name gone.
- On a database that storage-api made, `storage.search`, `search_v2`, `get_size_by_bucket` and whether rows may be deleted in SQL stay as its version left them.
- `storage.search` and `search_v2` take `%` and `_` in a prefix for what they are.
- The roles `supabase_read_only_user`, `supabase_etl_admin`, `supabase_privileged_role` and `pgbouncer` are there to be named in migrations. They cannot log in and have no rights of their own.
- AVIF, TIFF and HEIC images cannot be transformed. `format=avif` makes AVIF of others, up to 5 megapixels as they go out, and of a moving GIF its first frame. SVG goes out as it is; Supabase draws it when asked for WebP.
- A transformed GIF that moves stays a GIF for callers that take WebP, up to its 60th frame. Of a moving WebP or PNG the first frame is left.
- `resize=fill` with one side keeps the other as it is. The local stack makes it a sliver, `1x99` for `width=60` of 301 by 99.
- Transformed images are answered with `Vary: Accept`.
- A link signed with a `transform` opens the transformed image only. Supabase also gives the original to whoever changes `/render/image/sign/` to `/object/sign/` in it.
- What an image may measure follows from the memory it takes to open: 50 megapixels as on Supabase for most, about 40 for 16-bit PNG and transparent WebP, 30 for GIF, 25 for a moving WebP.
- A lossless WebP of more than about 2.8 MB cannot be transformed, nor one whose transparency alone takes that much; less if it is large in pixels too. Its codes may unpack to 180 times their size.
- CMYK images without a colour profile come out brighter.

- Without `UMBER_JWT_KEYS` sessions are signed with the shared secret, so `/.well-known/jwks.json` is empty and `getClaims` asks the server. With it, API roles and storage links are still signed with the secret.
- Signing keys are for ES256, RS256, RS512, EdDSA or HS256; ES512 and keys in AWS KMS stop the server at start. The secret is accepted beside them without being among them; GoTrue then wants it in the list.
- What a hook elsewhere refuses leaves nothing behind, unless it is `after_user_created`, and nothing in the database waits for it: what it is asked about has been tried and undone. An account that keeps changing meanwhile is `409`. So is every new one if a trigger gives it something else each time, such as a random id in `raw_app_meta_data`: with a token hook over HTTP, set that in the hook, in an `after insert` trigger, or from the user's own id. GoTrue keeps its transaction open.
- An HTTP hook MUST have a secret. Its signatures are separated by a space, as Standard Webhooks has it; GoTrue puts a comma too, with which the first of two does not verify. A call that is repeated keeps its `webhook-id`.
- A hook that refuses with an `http_code` that is no error answers `500`; GoTrue answers with that code. One that decides neither to `continue` nor to `reject` fails, and so does an `error` without a message, which GoTrue lets pass.
- An `after_user_created` hook hears of everybody who signs up, is invited or gets a link, once. GoTrue leaves out whoever signs up without having to confirm, and whom a provider sends with an address it does not vouch for. It tells again when somebody who never confirmed signs up or is invited anew, and at every sign-in through a provider's page. A refusal comes through as it is; for a sign-up GoTrue says `Error invoking hook`.
- The hook that sends a mail about a change to an account gets the site's address as `redirect_to`; GoTrue takes the request's own or its `Referer`.
- The user a `before_user_created` hook hears of is as they will be, with identities, dates and role; GoTrue leaves those empty.
- After a replayed refresh token ends a session, its other tokens stop at once. GoTrue lets each answer once more within the reuse interval.
- A request holds at most 50 MiB for REST, 3 MiB for `/pg`, as there, and 2 MiB for Auth and GraphQL.
- PostgreSQL's JIT is off for every connection of the server, whatever the database or role sets, since `statement_timeout` does not end it. Sums over millions of rows take 10 to 50% longer.
- Whole floats come as `-2.0`, the same JSON number.
- CSV quotes a value only where it has to; PostgREST also one with a space, a bracket or a backslash, which it doubles. Embedded resources are written without spaces. Without rows it is empty, not a line break. CSV that a function writes itself loses a line break at its end.
- An exposed schema that does not exist has nothing in it; PostgREST then answers nothing at all.
- The REST API's description names PostgREST 16.1 as its version, not 16.5, and leaves out a column that no API role may use.
- An upsert takes the right to read the primary key, also when `on_conflict` names other columns.
- A table no API role may use is unknown (`PGRST205`), not forbidden (`42501`).
- `in` works on a column that holds a list, and quotes within a quoted value of `or` need no backslash; PostgREST refuses both.
- Changing or removing rows with `limit` or `offset` cuts what is answered, not what is changed. A tree over an embedded resource (`kids.or=…`) chooses among what is embedded; on a write PostgREST asks it of the rows written, and changes fewer. A computed column neither filters a write nor comes within an embedded resource.
- Names in quotes that hold a comma, a point, a bracket or a quote are refused in `order`.
- A `limit` or `offset` that is not a number is refused; PostgREST ignores it.
- `or` over an embedded resource and a column together also works on the rows of a function, where PostgREST fails.
- `is.null` on an embedded resource of which only `count` is selected finds the rows that have none; PostgREST finds that a count is always there.
- A value with a NUL in it is refused, and in a name it is a `503`; PostgREST cuts it off there. A write with an empty `select=` answers whole rows, PostgREST the key.
- `!inner` with a page of its own keeps the rows whose page is empty.
- Some refusals are worded differently: columns named without their table, less detail on where parsing stopped, one message for every bad token, other names for a type. Status and code agree.
- `response.headers` and `response.status` count for nothing in what GraphQL calls, and a role's `default_transaction_isolation` only for REST.
- What a role has set, and `pgrst.…` of `authenticator`, count from a notice on `pgrst`, as there, but whatever it says. GraphQL may heed a change without one: it reads them when a role first asks, and again after some minutes without a request.
- GraphQL shows the schemas in `UMBER_SCHEMAS`, not those on a search path.
- A GraphQL request is refused when it asks for too much: 10,000 fields, 500 collections and records, 1.6 MB of SQL, or so much of each as adds up to that, also by repeating fragments and variables. So is one with a query of more than 200 kB, more than 100,000 values, or 65,535 in one change, fragments that lead to others 100 times over, or an answer of more than 32 MB. Depth ends at 32 on both.
- Where a role may not read a table's primary key, GraphQL offers no `nodeId`, and refuses cursors. pg_graphql fails.
- `rpc("graphql", …, { get: true })` is refused; Supabase answers it.
- `__typename` within `__schema` and `__type` names the introspection type, such as `__Field`; pg_graphql names the type described.
- A GraphQL mutation that calls a function returning rows runs it once; pg_graphql runs it twice.
- GraphQL also answers for a table without columns and for `or: [{}]`, where pg_graphql fails. A column that holds a row of another table is left out.
- Of an `orderBy` object with several keys the order is not defined; give a list, one key each.
- Some GraphQL refusals are worded differently, such as those about a bad token or a wrong comment directive.
- `graphql_public.graphql` within SQL answers with an error that says where GraphQL is: at `/graphql/v1`.
- Types are those the CLI writes, also at `/pg/generators/`: TypeScript is not formatted, and with columns of views that cannot be null as such, which postgres-meta 0.100.0 does not do. Names beyond ASCII may come in another order.
- Swift is what postgres-meta writes, for supabase-swift 2. The CLI leaves it to `supabase-typegen`, which comes with supabase-swift 3 and can read this database through `--db-url`. A type of your own that is called `record` or `decimal` is told as itself.
- Without a login of its own `/pg` leaves out schemas, tables and columns that `service_role` may not use. It still tells of functions with their source, views, policies and indexes, since PostgreSQL's catalog is open to every role.
- `limit=0` gives an empty list at `/pg`; postgres-meta gives some lists whole, tables among them.
- `/pg/indexes` has every index with its own definition; postgres-meta leaves most out and mixes up those of one name. Triggers on `TRUNCATE` are there too. A foreign table that does not exist is `404`.
- A change through `/pg` and the answer to it are one transaction. Names with quotes and spaces work everywhere, where postgres-meta fails on some, and an identity column stays as it was unless told otherwise.
- An answer of `/pg/query` ends at 32 MB, though a single row is read whole before that is known; postgres-meta's ends at 2 GB. Times are said in UTC.
- With `parameters`, an error about one does not say which, and SQL is a single `select`, `insert`, `update`, `delete`, `merge` or `values`; `explain` and `call` go without. `copy` to or from the client is refused, when what came before it has already run and stays.
- `/pg` takes a type with its length, such as `varchar(10)`, which postgres-meta refuses. Values that do not fit are PostgreSQL's to refuse.
- `/pg` refuses a null and an empty list where they would mean nothing or something else than was sent, naming the field, such as `"roles": []` or `"can_login": null`. postgres-meta refuses some and takes others for `false`.
- Replacing a function's definition through `/pg` keeps the rest of it, such as `strict` and `cost`, and replacing a publication's tables keeps the rows and columns of those that stay. postgres-meta drops both.
- A person's session is not taken as an API key, whatever its role.
- Mail goes over TLS or not at all, unless `?tls=none` says otherwise; GoTrue goes on without it when the server offers none.
- Mail templates come from files, not URLs, and know `if`, `else`, `eq`, `ne`, `and`, `or` and `not`. Anything else, an unknown name, a condition in a comment, or a value inside a script, a style or an unquoted attribute stops the server at start. GoTrue sends its default, leaves the name empty, or escapes for the script.
- Values in a mail's subject are written as they are; GoTrue escapes them as HTML. A list or an object in a mail is written as JSON.
- The hourly limit on mail also holds when addresses confirm themselves. Signing up as someone unconfirmed is then refused; GoTrue opens a session without checking the password.
- A field of another type than Auth knows it by is `400`, `bad_json`, as in GoTrue, and in Storage `InvalidRequest`. The JSON of a refusal has its older shape (`error_code`) whatever `X-Supabase-Api-Version` asks for; auth-js reads both.
- `current_password` in `updateUser` is not checked, as in GoTrue unless its settings say so.
- `/magiclink`, which clients no longer call, answers as `/otp` does.
- Changing a password or an address, by its owner or an administrator, ends a change of address that was asked for before, and a PKCE code that nobody traded yet; signing out everywhere ends the code too. GoTrue leaves the code, and with a new password the change, so that whoever asked, from a session since ended, may still get the account.
- A change of address takes both agreements also when addresses confirm themselves, unless `UMBER_MAIL_DOUBLE_CONFIRM` is off; GoTrue then takes either one.
- A PKCE code lasts five minutes from when its link is opened. GoTrue counts from when the link was asked for, except to sign in, so a sign-up confirmed later brings a code that no longer works.
- `hashed_token` of an `email_change_new` link opens that link's token; GoTrue's opens nothing.
- A code from an authenticator works once, and ends those before it; GoTrue takes it again as long as it is shown. Ten wrong ones from one session in five minutes are too many; for one person, from anywhere, a hundred a day are free and the rest are looked at one every thirty seconds. That leaves whoever has the password under 1% a day to guess one. Sessions opened by password and those opened by mail are counted apart, so that nobody uses up the owner's way in without their mailbox. Without `UMBER_SMTP_URL` that way is a link an administrator makes with `generateLink`. GoTrue counts by address alone: 15 a minute, over 6% a day for each address.
- Once a session has used a second factor, its tokens from before do not rise with it: refresh tokens are unknown, and access tokens still count as `aal1` where a factor is asked for. With GoTrue a copy of either can change the password and remove the factor.
- A second factor that was enrolled and not finished takes another to finish once there is one that works. With GoTrue whoever has the password can begin one early, and finish it past the owner's.
- `UMBER_SESSION_ALLOW_LOW_AAL` ends access tokens as well as sessions; with GoTrue one from before lasts its hour.
- When the factor a session last used is removed, the session falls to `aal1`, also if it had used another before. GoTrue goes on signing `aal2`.
- Somebody with a second factor who came in by password and has not used it ends only their own session when signing out, whatever the scope. GoTrue lets the password alone end every other one.
- The authenticator's QR code is drawn coarser, as one shape; its address is the same.
- With `UMBER_ENCRYPTION_KEYS`, the secrets of authenticators are sealed the way GoTrue seals them. Password hashes GoTrue sealed are read; those written here are not sealed.
- Text messages are limited by number, and by thousand numbers in a row, besides the hour's total, and may be kept to some countries. A message that a provider refuses, or that never left, still counts.
- A code by text is worth nothing after ten wrong ones from the address that asked for it, or ten from all others; GoTrue counts by address alone.
- A code by text is good for its number only. GoTrue takes its hash wherever it takes one from a mail, and then holds the account's address for confirmed.
- With Twilio Verify, a number that two accounts want to change to goes to neither until one of them has waited ten minutes; GoTrue gives it to one of them.
- A password that was imported as Argon2 or scrypt, or as bcrypt weaker than cost 10, is hashed anew with bcrypt when its owner signs in, unless it is longer than the 72 bytes bcrypt reads; GoTrue keeps the old hash. Scrypt may use up to 1 GiB, as Argon2 may on both, and hashes over 64 MiB are checked one at a time.
- A wrong recovery code counts whatever a hook says to it. Too many of them stop only sessions opened by password: whoever came in by mail goes on, held to ten wrong ones in five minutes, so that nobody keeps the owner from their codes. GoTrue stops both.
- Recovery codes are hashed with less work than GoTrue gives them, which it reads all the same: they hold 65 random bits or more. Making them counts against the limit for second factors.
- With `UMBER_SESSION_SINGLE_PER_USER`, a session that has not used the second factor does not end one that has, or the password alone would do. GoTrue lets the newest win.
- Until somebody whose password was imported as Argon2 has signed in here, the time a wrong one takes may tell that they have an account. Signing up tells as much, on both.
- The limits that GoTrue counts for each request apart are one for all unless they have a variable of their own; refreshing has none by itself. A session has no tags.
- An administrator reads, lists and deletes a user who was deleted softly, but changes nothing about them.
- In the audit log, a name is kept to its first 200 characters. A wallet's first sign-in is a sign-up there, which GoTrue has as another `login`, and its `uri` is one text, not its parts. A confirmation that is asked for again names its provider, and some events that GoTrue leaves out are there, such as a change of address that is mailed again. They are not repeated in the server's own log.
- An address a provider does not vouch for never opens or joins an account that has it. GoTrue takes its word when addresses confirm themselves, and otherwise leaves an account without an address behind.
- A provider opens an account with the same address only if one of the account's identities shows that a mail, a provider or an administrator vouched for the address. A provider whose person has another address by now no longer does. One that was confirmed because no mail is sent, at sign-up or by a guest, is good for signing in, but whoever made it need not be the owner: they sign in and link. With GoTrue whoever signed up first with somebody's address stays in the account they then share.
- So that this can be told, opening any mail and an administrator's `email_confirm` set `email_verified` in the identities with that address; GoTrue sets it for a confirmed sign-up and a change of address.
- When Apple, Azure, Facebook, Slack, Vercel or Zoom says that an address is not verified, it is not; GoTrue ignores that. Apple says so of accounts an organisation manages.
- When somebody's verified addresses belong to several accounts, they get the one with their primary address; GoTrue refuses. Addresses an account only has from an unverified identity do not count.
- Who has signed in with a provider before needs no address from it.
- A passkey has to verify its owner by finger, face or PIN, where GoTrue only prefers it. One that counts how often it signs, and has signed no more than before, is refused as a copy; GoTrue notes nothing. A challenge to register one, or to use a security key, is for the session that asked for it.
- Keys for ES512 are not offered. What an authenticator's maker says of it (attestation) is neither asked for nor checked, also when it comes all the same. A new passkey is named after the more common password managers; GoTrue knows some 300 makes.
- A security key as a second factor is asked for alone, not beside the person's others. A wrong answer is `422`, `mfa_verification_failed`, where GoTrue says `500`, and the hook `mfa_verification_attempt` hears of it. The last answer (`last_webauthn_challenge_data`) is neither kept nor shown.
- A wallet's message counts once; GoTrue takes it again for ten minutes. Its domain is that of its page on `localhost` too, `Expiration Time` counts without `Not Before`, no field may be there twice, and an Ethereum address is one account in whatever case it is written.
- Linking and unlinking takes the second factor of whoever has one, and a link that is under way ends with a new password, a second factor or signing out everywhere. An ID token links only where `UMBER_ENABLE_MANUAL_LINKING` allows it. A guest cannot link an account whose address its provider does not vouch for; GoTrue sends a mail and refuses all the same.
- An invitation is accepted with a provider for as long as its link would work; GoTrue sets no limit there. With a provider that is somebody else's already it is `identity_already_exists`, and a second factor that an administrator gives the name or number of another `422`; both are `500` in GoTrue.
- `admin.customProviders`:
  - An issuer may be on a private network unless `UMBER_NET_PRIVATE_ADDRESSES=false`, and never where a cloud gives machines their credentials; what its description names is held to that each time it is asked. GoTrue takes public addresses only, and looks only at those an administrator types.
  - `attribute_mapping` finds any claim of the provider; GoTrue knows only the standard ones, so `{ "sub": "id" }` maps nothing there. It counts for `signInWithIdToken` too, as `custom_claims_allowlist` does. An address that is mapped over the provider's own `email` is not verified.
  - What does not fit the table, such as a name of more than 100 characters, is `400`, not `500`. A provider named in `UMBER_OAUTH_PROVIDERS` cannot be added again, and is not listed.
- Unlinking never gives an account an address that is not verified.
- Every provider known to take a PKCE challenge is sent one, except Slack, where an application has to turn it on for good; GoTrue does so only for some. What Twitter gives a browser to take back works only for the sign-in it was given for. The secret goes in the one way a provider documents, where GoTrue tries both. `linkedin_oidc` and `vercel_marketplace` are found as their issuers describe themselves, and `UMBER_OAUTH_<NAME>_URL` is then another issuer. Azure, Google and Keycloak are asked for `openid email profile`, and need no scopes to be named. A parameter given twice is sent once. `redirect_to` and `invite_token` are not passed on to them.
- An address or a number that somebody of another audience has is `email_exists` or `phone_exists`, where GoTrue answers `500`. Whoever has no `aud` in the table is of `authenticated`. `getUser` and `unlinkIdentity` hold `X-JWT-AUD` against the account, not against what a hook made of the token's `aud`.
- Azure is told apart by the tenant in the token, and a tenant may be configured by its domain. Tokens of its version 1 are refused.
- ID tokens are signed with RS256, ES256 or PS256. `issuer` with `client_id` instead of `provider` finds the providers GoTrue knows by it, for the client IDs a deployment has set; next to `provider` it is not looked at but for Apple and Azure, where the token has to be from it. GoTrue's `ALLOWED_ID_TOKEN_ISSUERS`, for others, takes a token made for whichever client a request names; use `custom:<name>`.
- A code from a provider is tried once: when that fails, signing in starts over.
- An application that somebody let in reads who they are and signs itself out. It changes nothing about the account: no address, password, second factor or provider, and it lets no other application in. GoTrue takes its token for the person's own.
- Whoever has a second factor lets an application in only once they have used it; with GoTrue the password is enough. An application that was let in stays when the password changes, as there.
- Requests of applications are counted by address, as many as `UMBER_AUTH_RATE_LIMIT` allows. `state`, `nonce`, `resource` and `scope` hold 2048 bytes together, and so does the address to return to.
- An ID token made for an application is refused wherever an access token belongs. Supabase lets it in as a visitor whom `auth.uid()` knows, and so does this server with one that GoTrue made, for its hour.
- An application whose address is not HTTPS, such as one on a phone, asks each time: anything there may listen in its place. GoTrue lets it through once somebody has agreed.
- `openid` needs a key in `UMBER_JWT_KEYS`. An application's address holds no bare comma, and `client_uri` and `logo_uri` are web addresses.
- Deleting an application ends its sessions, and a new password ends the codes it has not traded yet. With `UMBER_SESSION_SINGLE_PER_USER` an application and its user do not end each other's sessions.
- Servers on a database share channels only if [told to](deploy.md#several-servers), and by its notifications. The reference's nodes find each other over Erlang's distribution.
- Its limits are per connection, not per project, and it closes a connection that oversteps them outside a channel, or falls behind. One request over HTTP brings at most 1000 broadcasts.
- A message longer than `UMBER_REALTIME_MAX_MESSAGE_SIZE`, 256 KiB unless set, closes the connection. The reference takes 3 MB, and refuses the message alone. A broadcast from the database with a longer payload is not delivered, live or replayed; the log names it. `broadcast_changes` sends a changed row twice, as it was and as it is.
- A presence state holds at most 16 KiB, all of a channel's together as much as a message; a `track` past that is refused. One client with enough sockets can fill a channel, and keep newcomers from being seen in it. A topic and a presence key hold 255 bytes. A state's own `phx_ref` is dropped.
- A broadcast whose payload is not an object is refused, not acknowledged and left undelivered.
- A refused channel is told at once, not after five seconds.
- The database's broadcasts are read from `realtime.messages`, not by logical decoding, so any `wal_level` does; what that costs is in [Deploy](deploy.md#broadcasts-from-the-database). One is told once it is committed, also if the connection to the database was lost meanwhile. A transaction's come in the order of `inserted_at`; a large one takes turns with others. Of one transaction the first 1 GiB is told, 4096 times the longest message; the log says how many were left out. `prepare transaction` fails after a broadcast while the server is asleep, as after any `notify`. The table has a column of ours, `umber_xact`.
- Changes to tables cost what [Deploy](deploy.md#changes-to-tables) says. Where they differ from the reference's:
  - A client is told when some may have been missed: by a `system` message of `postgres_changes` with the status `error`, and by one with `ok` once all are told again. The reference says nothing.
  - `Error 413: Payload Too Large` begins at `UMBER_REALTIME_MAX_MESSAGE_SIZE`, 256 KiB, and not at 1 MiB. A row over 64 times that, or what is over it of one transaction, is not told, as if missed.
  - A channel watches at most 100 things, with 100 filters together, in 32 KiB; one connection at most 500 of each.
  - `like`, `match` and their like are matched by the server and not by PostgreSQL, whose engine can be made to think for seconds. Regular expressions are PostgreSQL's but for back references, look-around, comments, directors (`***`), options other than `(?i)` and `(?c)`, collating elements, `\0`, `\c` and `\x`, which are refused by name, as is one too large. What counts as a letter goes by Unicode, whatever the database's locale. They are for `text`, `varchar`, `char`, `name` and `citext`, and a `like` that ends in a backslash is refused at once.
  - Matching patterns has some 40 ms for each connection and up to 100 changes, the shorter rows first. Of a change for which that is not enough, and of one whose text is longer than `UMBER_REALTIME_MAX_MESSAGE_SIZE`, whoever may see it is told that they may have missed one. A subscription ends, and its client is told so, only when its own pattern is the reason: one that takes more than 300 steps a character.
  - Changes to one table come in the order of their commits. Between tables a large transaction lets others go ahead.
  - A generated column that is stored is told, and can be filtered on, only from PostgreSQL 18 on, whose publication has `publish_generated_columns = stored`; `migrate` sets that when it creates the publication. Else it is left out, and a filter on it refused by name.
  - A filter whose column is gone or has another type is told to its client and ends its subscription. One on a column that its client may no longer read matches nothing.
  - `char(n)` comes padded as PostgreSQL has it; the reference cuts it to one character.
  - Errors of PostgreSQL's come without their names, with their codes.
  - A type in a schema of which `service_role` has no `usage` is told as text. When a table with row security is in such a schema, or its key of such a type, clients are told of each change that they may have missed one.
  - As in the reference: policies are asked about the row as it is by then, so a row that is gone again is told to nobody, and an earlier state of one that has become visible is told. Every subscriber hears the key of a deleted row; a filter is applied to all that was known of it, so with `replica identity full` somebody can find out by filters what a deleted row held. `truncate` is not told.
- Policies see `request.headers` empty.
- Broadcasts over HTTP are kept in `realtime.messages` where that is asked for and allowed. Those over a socket are not, though the reference would where a policy allows it: both take a setting of its project, off by default. One is measured again as PostgreSQL writes it, with a space after each comma, and past `UMBER_REALTIME_MAX_MESSAGE_SIZE` not replayed. A policy that fails is a no; the reference answers `422` over HTTP. `log_level` on the socket's address changes nothing.
- An Edge Function has a process, not an isolate: requests share its memory while it runs, but for `oneshot`, and 256 MB of heap.
- dotenvx's keys are read from `DOTENV_PRIVATE_KEY` alone, not from one with a suffix such as `DOTENV_PRIVATE_KEY_PRODUCTION`.
- Its files are real. It reads the functions' directory and writes only where `Deno.makeTempFile` does; `/tmp/name` is refused.
- It may not run programs or load libraries. Supabase words that refusal differently, and stops `Deno.env.set`, which works here.
- One that fails before it serves answers `503`, `BOOT_ERROR`; Supabase says `500`, `WORKER_ERROR` when it threw. One that crashes while it answers gives `500`, `WORKER_ERROR`; Supabase an empty `503`.
- `SUPABASE_DB_URL` logs in as `authenticator` and acts as `service_role`; Supabase's is `postgres`.
- `SUPABASE_JWKS` has the keys of `UMBER_JWT_KEYS`, and none without it, since the shared secret is not for functions to know. One that verifies tokens itself SHOULD then ask `auth.getUser`.
- Computing is limited by time, not by CPU: a process that does nothing else for five seconds ends with `546`, `WORKER_LIMIT`. Supabase allows two seconds of CPU per request.
- `os.networkInterfaces()` is refused.
- `request.signal` aborts when the caller leaves while the answer is going out, not also when it is out.
- Background work may go on for 400 seconds after the last request, or until its place is needed; then come `beforeunload` and five seconds. When the server stops, a function has the time `UMBER_SHUTDOWN_GRACE` says, in which it still reaches this server, but no other function.
- `Authorization` counts only as `Bearer <token>`, and a user's token does not count as `apikey`. Unsupported algorithms, future tokens and an empty header are refused with another code of `401`.
- A job runs inside a function of its owner's, so it cannot do what a function cannot: `VACUUM`, `CREATE INDEX CONCURRENTLY`, `BEGIN` and `COMMIT`, in a procedure too, `SET ROLE`. It fails and says so in `cron.job_run_details`; a table is vacuumed by PostgreSQL itself. Inside a job `current_user` is the owner, `session_user` is not.
- `migrate` finds statements about extensions in SQL and in `do $$` blocks, not in what `execute` is given as a text: a `drop extension if exists` there drops nothing, and PostgreSQL says so in a notice only.
- A migration's job has the rights of who runs `migrate`, a superuser, where Supabase's `postgres` is none.
- A job that comes due several times while it runs follows once, not as often. At most eight run at a time, 32 with pg_cron.
- Reading `net._http_response` takes `postgres` or `service_role`; pg_net lets everyone. The names of an answer's headers are in lower case.
- A request of `net.http_*` never reaches the addresses where clouds hand a machine its credentials, the link-local ones among them. An answer over 10 MiB is an error, and so are more than 64 KiB of headers. Answers over 128 KiB are read four at a time: one whose turn does not come within the request's own time limit is noted as timed out, though the request was made, and one that takes more than a minute of its turn is an error. Without a time limit, or with a longer one, it ends after an hour.
- `net.http_delete` sends its body as `application/json`, not as a form.
- `migrate` makes `pgmq_public` once, with `pgmq`. What an application then changes, restricts or drops there stays so, and so does what `drop schema pgmq cascade` takes from it.
- `pgmq`'s functions look for nothing but their own, so a trigger on a queue's table has to name the application's tables in full or `set search_path`.
- `reset all` shuts the vault for the rest of a migration, or of what `/pg/query` runs.
- The vault opens on this server's connections and in `umber migrate` only. `psql` and an Edge Function with `SUPABASE_DB_URL` do not have the key, and are told so. An Edge Function reads a secret by way of a function in the database.
- `vault.secrets` holds what this server sealed, not what pgsodium would open.

## Waiting for Postrust

REST runs on [Postrust](technical.md#decisions). These have a fix there that is not released yet; until then nothing says that they went wrong:

- A body in `text/plain`, `text/xml` or `application/octet-stream` that is written to a table becomes a row of defaults, or changes nothing in an update; one of a type nobody knows is read as JSON. PostgREST refuses them all.
- `limit`, `offset` and `UMBER_MAX_ROWS` do nothing on a function that returns plain values, such as `setof int`, and columns asked of it are passed over.
- A function's own `statement_timeout`, isolation and cost limit (`create function … set`) do not hold for its call. The role's time limit does.
- Of what a role has set, all but `statement_timeout` and `default_transaction_isolation` is passed over, `default_transaction_read_only` and `lock_timeout` among it.
- Of two `select`s, `columns` or `on_conflict`s the last counts, not the first.
- A column named `pgrst_join_…`, `pgrst_where_…`, `pgrst_order_…`, `pgrst_spread_…`, `pgrst_location_…`, `pgrst_parent_row` or `pgrst_inserted` may be missing beside an embedded resource and in what a write returns.
