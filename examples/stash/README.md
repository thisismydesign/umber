# Stash on Ferrumbase

The backend of [Stash](https://github.com/thisismydesign/stash) as one binary: its migrations as they are, and its Edge Function's routes in Rust. The app, its tests and the requests its agents make are unchanged.

`migrations/`, `src/agent.md` and `src/openapi.json` follow Stash at `dc5c736`.

```bash
ferrumbase migrate examples/stash/migrations   # with ADMIN_DATABASE_URL and DATABASE_URL
cargo run --release -p stash                   # with the variables in docs/deploy.md
node compat/app.ts stash native                    # Stash's own browser and agent tests against it
```
