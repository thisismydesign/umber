# Deploy

## What it needs

- PostgreSQL 15 or newer, and a superuser to prepare it. The roles it creates belong to the whole cluster, so two deployments SHOULD NOT share one.
- The `ferrumbase` binary.
- A reverse proxy for TLS, or a tunnel.

## Steps

1. `ferrumbase keys` prints a JWT secret and a pair of API keys. Put them in the environment, with the variables below.
2. `ferrumbase migrate <directory>` prepares the database, then applies the directory's migrations, `<version>_<name>.sql`, in order. Run it again after adding one. It keeps the Supabase CLI's ledger, so `supabase db push --db-url` works on the same database.
3. `ferrumbase serve`.

`migrate` needs `ADMIN_DATABASE_URL`; `serve` SHOULD NOT have it.

## Variables

| Variable | Default | |
| --- | --- | --- |
| `DATABASE_URL` | required | Logs in as `authenticator`. `migrate` gives the service roles this password |
| `ADMIN_DATABASE_URL` | | A superuser on the same database, for `migrate` |
| `FERRUMBASE_JWT_SECRET` | required | At least 32 characters |
| `FERRUMBASE_PREVIOUS_JWT_SECRETS` | | Still accepted, never signed with |
| `FERRUMBASE_PUBLISHABLE_KEYS`, `FERRUMBASE_SECRET_KEYS` | required | Comma-separated; the first is the one handlers get |
| `FERRUMBASE_LISTEN` | `127.0.0.1:8000` | |
| `FERRUMBASE_PUBLIC_URL` | `http://127.0.0.1:8000` | Where clients reach the server |
| `FERRUMBASE_SITE_URL` | `http://localhost:3000` | The web app |
| `FERRUMBASE_REDIRECT_URLS` | | Other addresses auth links may return to; a trailing `*` matches the rest |
| `FERRUMBASE_AUTH_URL`, `FERRUMBASE_REST_URL` | | GoTrue and PostgREST, when they answer instead of this process |
| `FERRUMBASE_FUNCTIONS` | | `name=http://127.0.0.1:9000,…`: functions served by other processes |
| `FERRUMBASE_JWT_EXPIRY` | `3600` | Seconds an access token lasts |
| `FERRUMBASE_REFRESH_REUSE_INTERVAL` | `10` | Seconds a used refresh token still answers |
| `FERRUMBASE_OTP_EXPIRY` | `3600` | Seconds a one-time token lasts |
| `FERRUMBASE_MIN_PASSWORD_LENGTH` | `8` | |
| `FERRUMBASE_ENABLE_SIGNUP` | `false` | Public sign-up, with no address confirmed |
| `FERRUMBASE_AUTH_RATE_LIMIT` | `30` | Sign-ins and verifications per address in five minutes; `0` is no limit. Behind a proxy it needs `FERRUMBASE_TRUST_FORWARDED_FOR`, or everyone shares one address |
| `FERRUMBASE_SCHEMAS` | `public` | Exposed schemas; the first is the default |
| `FERRUMBASE_MAX_ROWS` | `1000` | Per response; `0` is no limit |
| `FERRUMBASE_MAX_CONNECTIONS` | `10` | Per database role |
| `FERRUMBASE_STORAGE_DIR` | `storage` | Object contents |
| `FERRUMBASE_FILE_SIZE_LIMIT` | 50 MiB | Bytes |
| `FERRUMBASE_TRUST_FORWARDED_FOR` | `false` | Take the client's address from the last entry of `X-Forwarded-For`. Only behind a proxy that sets it |
| `RUST_LOG` | `info` | |

## Keys

- To rotate an API key, add the new one to the list, move clients over, remove the old one.
- To rotate the JWT secret, move it to `FERRUMBASE_PREVIOUS_JWT_SECRETS` and set a new one. Sessions and storage links signed before stay valid until they expire; then drop it.

## With GoTrue and PostgREST

Neither is needed. Either can answer in this server's place: set its URL. The database is the same, so changing over is stopping one and starting the other, in both directions; sessions and passwords carry over. `compat/restart.test.ts` does it.

Both run as native binaries on private addresses; `scripts/fetch-services.sh` downloads the versions the suite tests. Order matters:

1. `ferrumbase migrate`: creates the roles both log in as, and GoTrue's schema with its migrations marked as applied.
2. GoTrue as `supabase_auth_admin`, PostgREST as `authenticator`, both with the password in `DATABASE_URL` and the same JWT secret.
3. `ferrumbase serve` with `FERRUMBASE_AUTH_URL` and `FERRUMBASE_REST_URL`.

`compat/lib/stack.ts` holds a complete environment for each.
