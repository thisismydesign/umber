# Umber

A Supabase-compatible backend: a Rust library, and a thin server around it, over PostgreSQL.

## Docs

- `README.md` — for humans.
- `docs/` — documentation.
- `AGENTS.md` — how to work here.

## Layout

```
crates/umber/          the library: gateway, auth, rest, graphql, meta, studio, storage, realtime, functions, jobs and webhooks, database bootstrap
crates/umber/sql/      what a plain database needs; auth.sql is generated, see scripts/auth-schema.sh
crates/umber/tests/it/ integration tests, each on a disposable database
crates/umber-server/   the `umber` binary
crates/umber-testing/  the harness those tests and the examples share
examples/              applications on the library; anything about one application belongs here
compat/                black-box tests in TypeScript with the real client, run against Supabase and this server
bench/                 footprint and speed next to Supabase, and the server that is measured with all features
scripts/               coverage gate, reference service binaries, generators
```

## Commands

Rust comes from `rust-toolchain.toml` through rustup; `mise install` brings the rest, but for `cargo install cargo-llvm-cov` for the coverage gate and `pnpm exec playwright-core install chromium` for the tests in a browser. Tests need Deno and a PostgreSQL superuser:

```bash
docker run -d --name umber-pg --shm-size 256m -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:5433:5432 pgvector/pgvector:pg17 -c wal_level=logical -c fsync=off -c max_connections=400 -c max_replication_slots=50
export TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5433/postgres
cargo test --workspace                         # unit and integration
scripts/coverage.sh                            # the same, and fails on a line that never ran; --html to look
cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings
pnpm install && pnpm run lint && pnpm run typecheck
cargo build --release && scripts/fetch-services.sh
pnpm run compat native                         # this server
pnpm run compat:differential                   # the same requests to PostgREST and this server, answers compared whole
pnpm run compat:graphql                        # the same for GraphQL, next to pg_graphql (needs Docker)
pnpm run compat:meta                           # `/pg` next to postgres-meta, and types next to the CLI's (needs Docker)
pnpm run compat:auth                           # Auth with mail, phones, guests, second factors, passkeys, wallets, captcha, providers, signing keys, hooks, rules and other settings, on GoTrue and this server
pnpm run compat:restart                        # what survives a restart, and a move to GoTrue and PostgREST and back
pnpm run compat:huddle                         # two people use examples/huddle in a browser; screenshots in .bin/huddle
pnpm run compat:studio                         # somebody uses the dashboard in a browser; screenshots in .bin/studio
pnpm run compat:import                         # moving an application over from Supabase
scripts/clean-machine.sh                       # the suite on a machine with PostgreSQL, pgvector and the binary alone
scripts/signoff.sh                             # what CI checks, here, and `scripts/ci.sh full`; signed off, so that CI skips it. Then push
gh workflow run ci.yml                         # all of CI, whatever was signed off; now and then
scripts/build-release.sh                       # the binary as it is released: built, recorded at typical requests, built again (needs Docker)
cargo publish --dry-run -p umber-backend       # what goes to crates.io
scripts/ci.sh full                             # Supabase itself, the import, a clean machine: what CI runs for a release only (needs Docker)
gh workflow run full.yml                       # the same in CI, with the binaries of a release
scripts/bench.sh                               # measures this next to Supabase, all or a part, and writes the results into the documents; see docs/benchmarks.md
pnpm run compat supabase                       # the reference, through the Supabase CLI (needs Docker)
COMPAT_LOGS=1 pnpm run compat <backend> compat/tests/rest.test.ts   # one file, with the servers' logs
```

## Rules

- MUST NOT read `.env`; document new variables in `docs/deploy.md`, and in `.env.example` those most deployments look at.
- Tests MUST use disposable databases, made-up users and local secrets.
- Every line of the product MUST be covered; a line that cannot be reached SHOULD NOT exist.
- A feature SHOULD be used in `examples/huddle` and by its browser test.
- A change that may affect size or speed SHOULD come with new results of `scripts/bench.sh`. Figures between `<!-- bench -->` marks MUST NOT be edited by hand.
- A difference from Supabase MUST be either fixed or listed in `docs/compatibility.md`. New behaviour MUST first pass in `compat/` against Supabase itself.
- What is not supported MUST fail and say so.
- Row security in PostgreSQL decides who sees what; Rust code MUST NOT second-guess it.
- SQL MUST bind values. An identifier that comes from a request MUST be checked against the schema or a fixed list.
- Names, tables and policies of one application MUST stay out of `crates/`.
- Code MUST explain itself; comments SHOULD NOT be needed. Comments and docs MAY record a reason the code cannot show and MUST NOT explain how it works.
- All prose — comments, docs, messages — MUST stay terse; prescriptions use RFC 2119.
