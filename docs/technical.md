# Technical overview

Purpose: the shape of the system and the principles every change MUST respect. Intent, not implementation.

## Shape

```
client ── /auth/v1 ──────┐
       ── /rest/v1 ──────┤ gateway ── native, or a reference service at a private address
       ── /graphql/v1 ───┤
       ── /pg ───────────┤
       ── /storage/v1 ───┤             └─ PostgreSQL (roles, policies, functions)
       ── /realtime/v1 ──┤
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

- What Supabase has and this server leaves out answers `501` and names itself; a path that neither has is a `404`. Nothing answers something close.

## Decisions

- **One binary with everything, compiled for speed.** A service nobody uses opens no connection, and idle memory is mostly the binary's own pages, so a switch to turn services off would save nothing: right after the start it was 14.6 MiB with Realtime and without. Builds to choose from would save little next to PostgreSQL's image. Of 19.5 MB, 6.3 compressed, measured in December 2026:
  - without images 16.8, without GraphQL 18.6, without Realtime 18.5, without `/pg` and the dashboard 19.0; without all of these and Edge Functions 14.5, 4.7 compressed;
  - with everything, compiled for size, 14.5, for one to five percent of the speed and fifteen of WebP's; 14.8 with images still compiled for speed. The latter is 1.3 MB less to download and, in `scripts/bench.sh`, 14 MiB idle in place of 20; PostgreSQL takes far more of both, and reads are slower than Supabase's already.

  Separate programs would each bring the runtime, TLS and the database driver again.
- **Deno beside the server, not V8 in it.** Embedding a JavaScript engine would make the binary some ten times larger for those who have no Edge Functions. A process per function takes some 41 MiB while somebody calls and nothing otherwise, and the operating system and Deno's permissions keep it apart. Each listens on loopback and answers only requests with a secret it shares with the server.
- **Functions in Rust are part of the server.** All they lack beside Deno is walls, and code of the project's own needs none. A program for each would keep a crash apart, but takes a protocol and a crate for its other side; WebAssembly would have walls too, but adds a large runtime to every binary and shuts out much of what Rust is wanted for, such as sqlx. Both kinds of function pass one check of credentials, and a handler runs in a task of its own, so that it does what the same function on Deno would when its caller leaves, it panics or the server stops.
- **Postrust answers REST.** [Postrust](https://github.com/postrust/postrust) is a PostgREST in Rust whose engine takes a request and gives a response, with the database, schema and settings supplied by its host. That is the half worth not writing: a parser, a planner and an embedding compiler. Weighed at 4.0.0:
  - *Compatibility* — its own replay of PostgREST's suite agrees on 99%. `compat/differential.test.ts` checks what matters here against PostgREST 16.5; what it found is adapted in `rest/mod.rs` or listed in `docs/compatibility.md`.
  - *Missing* — PostgREST's OpenAPI document, which `rest/openapi.rs` makes, equal to the original for the schema in `compat/zoo`.
  - *Security* — role and claims are set per transaction, values are bound. `like` patterns, JSON keys and values of types in other schemas are quoted into the statement instead; the escaping was read, and the differential test tries to break it. No `unsafe`.
  - *Patched* — `vendor/` has three of its crates as published, with what they get wrong and a host cannot put right mended where it goes wrong. Each place says `Ferrumbase:`. `git diff --no-index` against the registry's copy shows all of it:
    - a filter on a write is read as its column's type, as on a read; times, enums, lists and floats found nothing before;
    - a plain insert returns no key, which would take the right to read;
    - where an embedded resource narrows or orders the rows, order and page are taken after that, of what tables, functions and writes return; the order was PostgreSQL's to lose before, and pages came out wrong;
    - rows are ordered by the column, not by what is selected under its name; an enum sorted by its letters, and a list by its length;
    - `time with time zone` and `real` are written by PostgreSQL; the one came back as null, the other with digits it does not have;
    - a write whose `select` names what is related is carried out also where the rows are not asked for;
    - what an embedded resource joins on comes out of the query beside what was selected, under names of our own (`pgrst_join_…`), so it does not matter how the key is rendered, renamed or cast; what a condition asks of columns comes the same way (`pgrst_where_…`) where it also asks after a resource;
    - only `is.null` asks after an embedded resource; any other operator on its name was dropped, and all rows came;
    - a column of an embedded resource is cast and reached into as asked, which was ignored;
    - a type is named so that it is found from any schema, in quotes if need be, for writes; filters leave such a type to PostgreSQL, by a literal in place of a parameter, since its schema may not be the caller's to use;
    - parameters are counted by where they stand in the statement, not by looking for `$1` in it, which changed values and names that held one: a write could find another row;
    - a query with an empty part, such as `?id=eq.1&`, is read;
    - of two `select`s the first counts, a filter on a column whose name begins with `_` filters, and a body whose type cannot be read is refused; such a filter was dropped without a word, and a row in `text/plain` became one of defaults;
    - a function that returns plain values has pages too, and refuses a column to select, filter or order by, all of which it passed over;
    - what a function sets for itself of time, cost and isolation holds for the call, and all that a role sets, not its time limit alone;
    - a column under one of the names of our own is refused where it would be left out;
    - a function that returns rows of a table whose name needs quotes, or of a type that is no table, returned nulls for what it could not decode.
    A release that has these ends the copy; a new version is copied and patched again.
  - *Licence and upkeep* — MIT, active, one main author. The version is pinned exactly. `FERRUMBASE_REST_URL` puts PostgREST back without another change.
  - *Footprint* — 1.8 MB of binary.

- **GraphQL without the extension.** pg_graphql has to be compiled into PostgreSQL's machine, which rules out most managed ones and `postgres:17`. Here a request becomes SQL in the server, and the role that asks runs it. `compat/graphql` compares the answers with pg_graphql's. It adds 0.9 MB of binary, of which the parser, `graphql-parser`, pg_graphql's own, is 0.15.
  - *One statement* — a query is one, however deep, so it sees one state of the database and one `statement_timeout` holds for all of it. Mutations run in turn, in one transaction.
  - *Limits* — a small text can ask for much by nesting, by fragments and by naming a variable again. All that a request repeats, copies and has written draws on one budget, so no way to multiply is left out. It is understood on a thread apart, without a database connection, in two seconds at most. Only two large ones are at a time, whoever leaves meanwhile, since they take the memory; small ones do not wait for them.
  - *Schemas* — a role is shown what it was granted, so there is one for each role that asks. They go when the database changes, and after five minutes without a request, with the connection that listens for changes.

- **The schema over HTTP borrows no rights.** The server logs in as somebody who can change nothing about the schema, and `/pg` reads as `service_role`, whose rights a secret key has anyway. SQL and changes take another login, which a deployment names if it wants them. Each change is written by PostgreSQL: a query over the request's body gives the statements, with `format` quoting names and values. What is SQL by nature, such as a policy's condition, goes in as it comes; whoever may send it may also send SQL.
- **A dashboard without rights of its own.** It is static files in the binary, 75 KB without a build step, that call the same services as any client, with a key whoever opens it types in. Nothing on the server trusts it. All it shows goes in as text, and its policy has the browser refuse scripts from elsewhere and any text turned into markup (Trusted Types), so a user's name or a file's cannot run in the tab that holds the key.
- **No SAML, for now.** What it takes is a proof that the element that was signed is the one that is read. Whoever gets that wrong lets anybody in as anybody, and most libraries have. It is not written here, and no crate is trusted with it yet. Weighed in December 2026, all in Rust alone:
  - `saml-rs` 0.11 is half a year old, by one author, and had twenty advisories of its own. One was of the kind above: a signed assertion was read otherwise than it was signed.
  - `samael` 0.1 is the oldest and most used. It left libxml2 and xmlsec for signature code of its own in the same month.
  - `xml-sec` 0.10 and `bergshamra` 0.12, with `gamlastan` over it, are less than a year old, each mostly one author's, and change their interface every few weeks.

  None had an audit that could be found. One with an audit, or a year without such a hole, is worth another look. Until then a broker that speaks SAML to the company and OpenID Connect to this server does the same: Keycloak is one, as `keycloak` in `FERRUMBASE_OAUTH_PROVIDERS`.
- **Types to the byte.** The generator follows the one in Supabase's CLI 2.122.0 to the white space, so a project's file does not change when it moves over. `compat/meta` compares them.

- **No default grants.** Supabase projects may give `anon` and `authenticated` every privilege on new tables. Here a role reaches the tables a migration grants it; functions are open to all unless revoked, as PostgreSQL has it. Migrations that already grant explicitly behave the same on both.
- **Sign-up is off by default.** Without a mail server an address cannot be confirmed; an application that turns sign-up on accepts that, or sets one.
- **Mail is sent before the answer, and before anything is written.** No connection or lock is held meanwhile, so a mail server that hangs keeps nobody waiting but whoever asked. A new account is first made and taken back, so that the application's triggers have their say; they run twice. Then the mail goes, and only then are the account and what opens its link written, if the user's address and session are still what they were. A mail that did not go leaves nothing but its share of the hour's; one that went while its user changed has a link that opens nothing. Twenty mails go at once. The rest wait up to 15 seconds for their turn, and one that waited in vain was never given to the server; one that gets its turn has 15 seconds of its own, so that it is not cut off while the server takes it. Should a server still take longer than that and deliver, its link opens nothing. One server at a time sends to an address; two servers on a database do not know of each other's mail under way.
- **URLs as typed.** hyper refuses `data->>key=eq.x` unless `>` is encoded, and agents send it as written. `serve` encodes it on the way in, only where a request line provably starts.
- **The database's broadcasts are read by snapshot.** Each row says which transaction wrote it, so the server finds those its last snapshot did not hold and reads their rows page by page, in turns: exact, whatever the order of commits, and after a lost connection too. `notify` only wakes it, and only while it sleeps, since a commit that notifies ends PostgreSQL's group commit. Logical decoding would do without either, but takes `wal_level = logical`, which a plain PostgreSQL does not have, and begins anew with each connection. The connection for it is there only while somebody has joined a channel.
- **Changes to tables are read from a slot that nobody can forget.** PostgreSQL keeps what it writes until every replication slot has read it, so one that outlives its reader fills the disk. This one is temporary: there while somebody watches, and gone with its connection, whatever ends that. What is changed until there is another is not told, which the clients are told; the reference's slot lives as long as anybody watches too. `serve` cannot replicate: functions that `supabase_replication_admin` owns make that slot and read it, and nothing else. An error ends the slot of its session, so one connection reads and a second one asks PostgreSQL who may see what, as each client and for many of them in one call. A large transaction lets others go ahead there as well, but for those that change the same tables: the last state of a row told is the last there was.
- **Patterns that clients bring are matched here.** Anybody may watch with a regular expression, and PostgreSQL's engine takes seconds to compile some, on the connection that serves everybody. This one goes through a text once and counts its steps, so each connection has a share, and what a long row takes of it, it takes from no shorter one. 40,000 random patterns gave what PostgreSQL gives, but for what is refused by name.
- **`realtime.messages` is kept by a function.** Making and dropping partitions takes the table's owner, which `serve` is not; it calls `realtime.tend_messages()` on start and each hour. Messages stay three days, as in the reference.
- **Who asks has to read.** Rows, GraphQL and SQL are answered whole, so that an error can still have a status of its own. Forty clients that asked for 10 MB each and read nothing held 650 MB for as long as they liked. The connection sees whether what it writes is taken, so that is where they are cut off. The kernel says that there is room only when half of what it took ahead is gone, and by itself it takes megabytes, so it would hide for minutes that a slow client does read; it is told to take no more than 128 KiB. It also held 4 MB for each of those.
- **Realtime cuts off who cannot keep up.** Each connection has a queue with an end. Waiting for it would hold up a whole channel, and leaving a message out would go unnoticed; a client that is cut off comes back and is told the state anew.
- **Contents are written once.** Each upload is a new version; the row that points at it changes in the transaction policies approve, and the old version goes after the commit. A crash can leave an unreferenced file, never a row without one. So can a commit whose answer is lost: the row is looked at again, and without knowing the file stays.
- **Uploads in pieces are files with a note beside them**, in `.uploads` of the storage directory, not rows: nothing about them is an object yet, and a restart finds them. So one process at a time may use a storage directory. The newest request for an upload stops the one before it, which a client that lost its connection does not know to be there.
- **S3 is another door to the same rooms.** Its requests end in the functions the rest of Storage uses, so quotas, policies and limits hold there without being written twice. Parts of an upload lie in a directory in `.uploads`, each named after its number and digest, and nothing else about them is noted. The protocol is read strictly: what a request asks for beyond what is known here is refused by its name, since a client that is told nothing takes it for done.
- **A connection is handed on as it came.** People's functions run on the pooled ones, and may leave a path, a role, locks or temporary types behind that the next request would use, whoever that is. So each is reset as it is given back, which costs some ten percent of the smallest requests there are.
- **What Supabase has as extensions is SQL here, and the server behind it.** An extension takes a PostgreSQL that has it; plain functions and tables take any. They tell the server with `notify`, which PostgreSQL delivers once the transaction is committed, over the one connection that also hears of schema changes.
- **The vault's key is copied to each connection.** SQL has to open a secret by itself, in a trigger or a job, so the key must be where SQL runs. In the database's settings it would be in a backup beside what it opens. So the server gives it to its connections, and it is gone with them. A statement and its values are in PostgreSQL's log if it is told to log them, and options of the connection in that of a pooler which does not know them. What is copied into a table is in neither: `vault._keys` has a trigger that keeps the row as a setting of the session, and stores nothing. pgcrypto has no authenticated mode: contents are sealed with AES-256-CBC and signed with HMAC-SHA-256 together with the row they are in.
- **A job runs where nothing is said after it.** The server may become no owner of jobs, least of all the superuser. So for each owner there is a `security definer` function of theirs that does what it is told, and only `cron_run`, the superuser's, may tell it: the command as `cron.job` has it at that moment, for a run the server took, once, on the connection it took it for. It checks that the function is still as it was made; what jobs say is in no function, since anybody may read a function's source. The connection's login, `ferrumbase_cron`, is a member of nothing. That matters because code can outlast the job: a cursor is run at the commit, and settings, prepared statements and temporary types stay for whatever is said next. So the server sends everything from `begin` to `commit` as one message, says nothing after it, and writes down what it heard over another connection. The transaction is read-only by its end, or a cursor could change the login's password for all jobs. What is left to it is what `public` may read, and to end other jobs' connections. A server that dies before it has written a run down leaves it as failed, though it may have been done.
- **Images are transformed in the process.** Uploads are decoded by Rust alone (`image`); C (`libwebp`) only encodes, since the only lossy WebP encoder found in Rust is AGPL. Colour profiles are turned into sRGB. It adds 2.7 MB of binary. AVIF is left out to keep it there.
- **An image waits for memory.** Sources are held to the 50 megapixels and 25 MB of Supabase's local stack, and all being worked on share 512 MiB, so many small requests for large images queue rather than add up. An upload may state one size and hold another, so what its decoder may allocate is tied to the size that was reserved. What an encoder needs is reserved as well, and a result of more than 256 KiB waits for its reader in a file without a name, since a slow one would hold it for as long as they like. Nothing is cached: `Cache-Control` is there for a CDN.
