# Ferrumbase

A small Supabase-compatible backend: one Rust binary and PostgreSQL. Point an existing Supabase client at it by changing the URL and keys.

```ts
const db = createClient(url, publishableKey);
await db.auth.signInWithPassword({ email, password });
const { data, error } = await db.from("boards").select("*");
```

It is also a library, so an application can [write its Edge Functions in Rust](docs/functions-in-rust.md) and do without Deno.

```rust
let app = Ferrumbase::new(Config::from_env()?)?
    .function("hello", Access::Public, |_context| {
        Router::new().route("/", get(|| async { "Hello" }))
    });
app.serve(TcpListener::bind("127.0.0.1:8000").await?).await?;
```

## Benchmarks

The same features, rows and requests on one machine. *Basic* is Auth, REST, GraphQL and Storage alone. PostgreSQL comes on top; Deno, which only Edge Functions need, is counted where they are on.

<!-- bench: benchmarks -->

| | Ferrumbase | Supabase | Ferrumbase, basic | Supabase, basic |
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

## What works

Existing Supabase clients, migrations and Edge Functions run as they are, but for the gaps below and the differences in [Compatibility](docs/compatibility.md). Some features are off until configured.

- **Auth:** passwords, magic links and codes by mail or phone, guests, Google, GitHub and other providers, passkeys, wallets, authenticator apps, captcha, hooks, user administration, "Sign in with" your own application.
- **REST:** PostgREST's dialect: filters, embedding, functions, OpenAPI.
- **GraphQL:** collections, relationships and mutations, as pg_graphql makes them.
- **Realtime:** broadcast, presence, private channels, changes to tables.
- **Storage:** public and private buckets, signed links, resumable uploads, image transformation, S3.
- **Row security:** PostgreSQL's policies decide who sees what in REST, GraphQL, Realtime and Storage.
- **Edge Functions:** a `supabase/functions` directory on Deno, or [in Rust](docs/functions-in-rust.md), or some of each.
- **Jobs, webhooks, queues, secrets:** `pg_cron`, `pg_net`, `pgmq` and the vault, on a PostgreSQL without these extensions.
- **Tools:** a small dashboard, TypeScript types, the schema API, a script to move over from Supabase.

## What does not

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

## Running it

[Huddle](examples/huddle) is a small application to try it with: `examples/huddle/run.sh`.

See [`docs/deploy.md`](docs/deploy.md) to deploy, [`docs/technical.md`](docs/technical.md) for how it is put together and [`AGENTS.md`](AGENTS.md) to work on it.

[MIT](LICENSE). [What comes from others](THIRD-PARTY.md) names whose texts and code are in it.
