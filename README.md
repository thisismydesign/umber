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
- **Auth** — `/auth/v1`: passwords, sessions, one-time links and user administration.
- **Data** — `/rest/v1`: PostgREST's dialect, with row security, embedding, functions and an OpenAPI description.
- **Storage** — `/storage/v1` on local disk: private and public buckets, signed links, row security.
- **Functions** — `/functions/v1` for Rust handlers, or for processes of your own.
- **Database** — turns a plain PostgreSQL into one Supabase migrations run on.

[Compatibility](docs/compatibility.md) lists what is covered, what is not, and what differs.

## Running it

See [`docs/deploy.md`](docs/deploy.md) to deploy, [`docs/technical.md`](docs/technical.md) for how it is put together and [`AGENTS.md`](AGENTS.md) to work on it.
