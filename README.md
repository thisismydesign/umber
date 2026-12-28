# Umber

A Supabase-compatible backend written in Rust.

## Features

| Feature | Supabase module | What is supported |
| --- | --- | --- |
| Auth | `auth-js` | Passwords, magic links and codes by mail or phone, anonymous users, OAuth providers, passkeys, wallets, MFA, captcha, hooks, user administration, OAuth server |
| REST | `postgrest-js` | Filters, embedding, database functions, OpenAPI |
| GraphQL | `pg_graphql` | Collections, relationships, mutations |
| Realtime | `realtime-js` | Broadcast, presence, private channels, table changes |
| Storage | `storage-js` | Public and private buckets, signed links, resumable uploads, image transformation, S3 |
| Edge Functions | `functions-js` | TypeScript on Deno, or [Rust](docs/functions-in-rust.md) |
| Cron | `pg_cron` | Scheduled SQL jobs |
| Webhooks | `pg_net` | Database webhooks, HTTP requests from SQL |
| Queues | `pgmq` | Message queues in PostgreSQL |
| Vault | `supabase_vault` | Encrypted secrets |
| Schema API | `postgres-meta` | Reading and changing the schema over HTTP |
| Dashboard | Studio | A smaller one: tables, SQL, users, files, jobs, queues, audit log |
| CLI | `supabase` | Migrations, TypeScript types |

GraphQL, Cron, Webhooks, Queues and Vault are PostgreSQL extensions on Supabase. Umber has them built in, so any PostgreSQL will do, with nothing to install in it.

Row-level security applies to REST, GraphQL, Realtime and Storage, as on Supabase.

[Gaps and compatibility](docs/compatibility.md)

## Benchmarks

The same features, rows and requests on one machine. *Basic* is Auth, REST, GraphQL and Storage alone. PostgreSQL comes on top; Deno, which only Edge Functions need, is counted where they are on.

<!-- bench: benchmarks -->

| | Umber | Supabase | Umber, basic | Supabase, basic |
| --- | ---: | ---: | ---: | ---: |
| Memory, idle | 18 MiB | 1,142 MiB | 19 MiB | 373 MiB |
| Memory, peak under load | 223 MiB | 2,097 MiB | 47 MiB | 763 MiB |
| Download | 35 MiB | 1,359 MiB | 6 MiB | 336 MiB |
| Read one row, per second | 16,844 | 18,782 | 16,761 | 19,157 |
| Read 100 rows, per second | 5,468 | 8,841 | 5,546 | 8,471 |
| Read 30 rows over GraphQL, per second | 9,552 | 2,243 | 9,527 | 2,309 |
| Sign in, per second | 92 | 96 | 92 | 96 |
| Read a file of 100 kB, per second | 18,011 | 2,510 | 18,066 | 2,284 |
| Shrink a photo, per second | 328 | 619 | – | – |
| Call an Edge Function, per second | 62,740 | 6,612 | – | – |
| Add a row, per second | 1,947 | 1,885 | 1,887 | 1,875 |

Measured on 2026-12-27, some of it again since: AMD Ryzen 9 9900X 12-Core Processor, 24 threads, 62 GiB, Linux 7.0.0-38-generic.

<!-- /bench -->

[Benchmarks](docs/benchmarks.md) has PostgreSQL's share, latencies, the versions and how to run them.

## Running it

Umber is one binary beside PostgreSQL, and a library for a server of your own. [Huddle](examples/huddle) is a small application to try it with: `examples/huddle/run.sh`.

See [`docs/deploy.md`](docs/deploy.md) to deploy or to [move from Supabase](docs/deploy.md#moving-from-supabase), [`docs/technical.md`](docs/technical.md) for how it is put together and [`AGENTS.md`](AGENTS.md) to work on it.

## Not supported

- **SAML** single sign-on.
- **Supabase's Studio**; the dashboard here is a smaller one of its own.
- **Logs and analytics.**
- **Analytics and vector buckets.**
- **Some sign-in providers**, such as X and Notion. Any OpenID issuer works.
- **Default grants on tables:** API roles, `service_role` too, reach only the tables a migration grants them.
- **Extensions PostgreSQL does not bring**, such as `vector` and `postgis`, until you install them.
- **AI models** in Edge Functions (`Supabase.ai`).
- **GraphQL subscriptions.**
- **Realtime over several servers**: channels are shared within one process.
- **A connection pooler.**
- **Files in a cloud's object storage**: they are on local disk.
- **What Supabase's platform adds**: the Management API, branches, read replicas, managed backups.

Every request for something unsupported fails and says so. [Compatibility](docs/compatibility.md) has every feature, the smaller gaps and each difference in behaviour.

[MIT](LICENSE). [What comes from others](THIRD-PARTY.md) names whose texts and code are in it.
