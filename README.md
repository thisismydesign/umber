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

Measured on 24 and 26 December 2026: one machine, the same rows, the same requests. *Trimmed* is Supabase without Studio, Realtime, Analytics, Edge Functions and mail. Ferrumbase is the whole binary: mail, the dashboard and Edge Functions were not switched on, and the last also need Deno, which is not counted.

| | Ferrumbase | Supabase, trimmed | Supabase, everything |
| --- | ---: | ---: | ---: |
| Memory, idle | **18 MiB** | 371 MiB | 1,777 MiB |
| Memory, peak under load | **44 MiB** | 793 MiB | 3,290 MiB |
| Download | **6 MiB** | 336 MiB | 1,609 MiB |
| Read an image, per second | **18,160** | 2,478 | 2,295 |
| Read one row, per second | 17,002 | **18,883** | 16,421 |
| Read 100 rows, per second | 5,503 | **11,931** | 9,653 |
| Sign in, per second | 93 | **101** | 99 |

PostgreSQL comes on top: idle, 55 MiB beside Ferrumbase, 80 and 134 beside Supabase. Pages of 100 rows are about half as fast as on Supabase. [Benchmarks](docs/benchmarks.md) has latencies, writes, the reasons and how to run them.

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

Nearly every request for something unsupported fails and says so. [Compatibility](docs/compatibility.md) has every feature, the smaller gaps and each difference in behaviour.

## Running it

[Huddle](examples/huddle) is a small application to try it with: `examples/huddle/run.sh`.

See [`docs/deploy.md`](docs/deploy.md) to deploy, [`docs/technical.md`](docs/technical.md) for how it is put together and [`AGENTS.md`](AGENTS.md) to work on it.

[MIT](LICENSE). [What comes from others](THIRD-PARTY.md) names whose texts and code are in it.
