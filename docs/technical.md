# Technical overview

Purpose: the shape of the system and the principles every change MUST respect. Intent, not implementation.

## Shape

```
client ── /auth/v1 ──────┐
       ── /rest/v1 ──────┤ gateway ── native, or a reference service at a private address
       ── /storage/v1 ───┤             └─ PostgreSQL (roles, policies, functions)
       ── /functions/v1 ─┘             └─ local disk (object contents)
```

- One process, one port. `Ferrumbase` builds an axum router from a `Config`; the server binary only reads the environment and serves it.
- The gateway turns an API key into a token of its role, unless the request brings a session. Every service behind it sees only tokens, so a native service and the reference one are interchangeable. `Backend` chooses per service.
- Handlers call the services through `Context`, over the same routes a remote client uses but inside the process. They hold whichever backend answers.

## Principles

### PostgreSQL decides

- A request's transaction takes the caller's role and claims, and policies, grants, constraints and triggers do the rest.
- Role and claims are set for the transaction only, and set on every one, so a pooled connection carries nothing over.
- The server logs in as `authenticator`, which can become `anon`, `authenticated` and `service_role` and nothing else. Only native Auth reads the `auth` schema, over a login of its own.
- The superuser is for `migrate`, never for `serve`.

### Compatible by measurement

- The black-box suite in `compat/` runs against Supabase first. What it asserts is what Supabase does.
- The `auth` schema is GoTrue's own, down to its migration ledger, so GoTrue can take over the database and hand it back.
- Object contents are laid out as storage-api's file backend lays them out, so its directory can be used as it is.

### Unknown means refused

- An unsupported route answers `501` and names itself. It never answers something close.

## Decisions

- **No default grants.** Supabase projects may give `anon` and `authenticated` every privilege on new tables. Here a role reaches what a migration grants it. Migrations that already grant explicitly behave the same on both.
- **Sign-up is off by default.** There is no mail, so an address cannot be confirmed; an application that turns sign-up on accepts that.
- **URLs as typed.** hyper refuses `data->>key=eq.x` unless `>` is encoded, and agents send it as written. `serve` encodes it on the way in, only where a request line provably starts.
- **Contents are written once.** Each upload is a new version; the row that points at it changes in the transaction policies approve, and the old version goes after the commit. A crash can leave an unreferenced file, never a row without one.
