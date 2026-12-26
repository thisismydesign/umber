# Ferrumbase

A small Supabase-compatible backend: one Rust binary and PostgreSQL. Point an existing Supabase client at it by changing the URL and keys.

```ts
const db = createClient(url, publishableKey);
await db.auth.signInWithPassword({ email, password });
const { data, error } = await db.from("boards").select("*");
```

It is also a library, so an application can put its own Rust handlers where Edge Functions would be.

```rust
let app = Ferrumbase::new(Config::from_env()?)?
    .function("hello", Access::Public, |_context| {
        Router::new().route("/", get(|| async { "Hello" }))
    });
app.serve(TcpListener::bind("127.0.0.1:8000").await?).await?;
```

## What it does

- **Gateway** — one address, publishable and secret keys, CORS.
- **Auth** — `/auth/v1`: passwords, sessions, one-time links, PKCE, mail, phones, guests, authenticator apps, passkeys, wallets, captcha, signing in with Google, GitHub and others, other applications signing in with it, signing keys, hooks and user administration.
- **Data** — `/rest/v1`: PostgREST's dialect, with row security, embedding, functions and an OpenAPI description.
- **GraphQL** — `/graphql/v1`: collections, relationships and mutations as pg_graphql makes them, on a plain PostgreSQL.
- **Storage** — `/storage/v1` on local disk: private and public buckets, signed links, resumable uploads, image transformation, S3, row security.
- **Schema** — `/pg`: the database described and changed as by postgres-meta, for secret keys; `ferrumbase gen types typescript`.
- **Dashboard** — `/studio/`, if switched on: rows, users, files, functions, webhooks, jobs, queues, the audit log and SQL in a browser, for secret keys.
- **Realtime** — `/realtime/v1`: broadcast and presence over WebSocket, in public channels and in private ones by policy; broadcasts from the database, and changes to its tables for whoever may see them.
- **Functions** — `/functions/v1` for Rust handlers, processes of your own, or a `supabase/functions` directory on Deno.
- **Jobs, queues, webhooks, secrets** — what `pg_cron`, `pgmq`, `pg_net` and Supabase's vault do, on a PostgreSQL that has no such extensions.
- **Database** — turns a plain PostgreSQL into one Supabase migrations run on.

Idle, it takes 18 MiB beside PostgreSQL's 55, where a trimmed local Supabase takes 371 beside 80; [Benchmarks](docs/benchmarks.md) has the rest, and what it costs. [Compatibility](docs/compatibility.md) lists what is covered, what is not, and what differs.

## Running it

[Huddle](examples/huddle) is a small application to try it with: `examples/huddle/run.sh`.

See [`docs/deploy.md`](docs/deploy.md) to deploy, [`docs/technical.md`](docs/technical.md) for how it is put together and [`AGENTS.md`](AGENTS.md) to work on it.

[MIT](LICENSE). [What comes from others](THIRD-PARTY.md) names whose texts and code are in it.
