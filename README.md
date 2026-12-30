# Umber

A Supabase-compatible backend written in Rust.

## Features

| Feature | Supabase module | What is supported |
| --- | --- | --- |
| Auth | `auth-js` | Passwords, magic links and codes by mail or phone, anonymous users, OAuth providers, passkeys, wallets, MFA, captcha, hooks, user administration, OAuth server |
| REST | `postgrest-js` | Filters, embedding, database functions, OpenAPI |
| GraphQL | `pg_graphql` | Collections, relationships, mutations |
| Realtime | `realtime-js` | Broadcast, presence, private channels, table changes |
| Storage | `storage-js` | Public and private buckets, signed links, resumable uploads, image transformation, vector buckets, S3 |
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

100x less memory and size, 70x faster Edge Functions compared to Supabase.

The same features, rows and requests on one machine. *Basic* is Auth, REST, GraphQL and Storage alone. PostgreSQL comes on top, and so does Deno for Edge Functions that are not [in Rust](docs/functions-in-rust.md), as Umber's is here.

<!-- bench: benchmarks -->

| | Umber | Supabase | Umber, basic | Supabase, basic |
| --- | ---: | ---: | ---: | ---: |
| Memory, idle | 13 MiB | 1,127 MiB | 13 MiB | 366 MiB |
| Memory, peak under load | 113 MiB | 2,076 MiB | 44 MiB | 759 MiB |
| Download | 6.7 MiB | 1,359 MiB | 6.8 MiB | 336 MiB |
| Read one row, per second | 18,960 | 19,732 | 19,157 | 19,073 |
| Read 100 rows, per second | 9,891 | 8,522 | 9,944 | 8,787 |
| Read 30 rows over GraphQL, per second | 10,201 | 2,297 | 10,277 | 2,356 |
| Sign in, per second | 100 | 97 | 99 | 97 |
| Read a file of 100 kB, per second | 18,751 | 2,461 | 18,945 | 2,423 |
| Shrink a photo, per second | 324 | 615 | – | – |
| Call an Edge Function, per second | 467,925 | 6,567 | – | – |
| Add a row, per second | 1,865 | 1,917 | 1,887 | 1,919 |

Measured on [v0.2.2](https://github.com/thisismydesign/umber/releases/tag/v0.2.2): AMD Ryzen 9 9900X 12-Core Processor, 24 threads, 62 GiB, Linux 7.0.0-38-generic.

<!-- /bench -->

[Benchmarks](docs/benchmarks.md) has PostgreSQL's share, latencies, the versions and how to run them.

## Running it

Umber is one binary beside PostgreSQL 15 or newer, for Linux on x86-64 and ARM:

```bash
curl -fsSL https://github.com/thisismydesign/umber/releases/latest/download/umber-$(uname -m)-linux.tar.gz | tar xz umber
```

It is also a library, [`umber-backend`](https://crates.io/crates/umber-backend), for a server of your own with [functions in Rust](docs/functions-in-rust.md). [Huddle](examples/huddle) is a small application to try it with: `examples/huddle/run.sh`.

See [`docs/deploy.md`](docs/deploy.md) to deploy or to [move from Supabase](docs/deploy.md#moving-from-supabase), [`docs/technical.md`](docs/technical.md) for how it is put together and [`AGENTS.md`](AGENTS.md) to work on it.

## License

[MIT](LICENSE)
