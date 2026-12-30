# Benchmarks

Umber and Supabase with the same features, on one machine, with the same rows and the same requests. One command builds, measures and writes the tables here and in the README:

```bash
scripts/bench.sh               # all of it; the README then names the version in Cargo.toml, so raise that first
scripts/bench.sh umber    # one of them, printed and written nowhere
scripts/bench.sh --load graphql umber    # one load of it, by a part of its name; also written nowhere
scripts/bench.sh --load graphql --write umber umber_basic    # that load again, into the tables
```

It needs Linux, Docker, the Supabase CLI, Deno and what builds Umber; the versions are in `.tool-versions`. It builds as a [release](technical.md#decisions) is built, and has the system forget the files it holds in memory, for everybody on the machine. It waits for processors and disk to be idle, and repeats what others disturbed. `BENCH_BUSY` is how busy others may keep either, in percent; 5 unless given. A change that may affect size or speed SHOULD come with new results: of all four, or with `--write` of the loads it can affect. Those then have a date of their own, and need the same machine and versions as the rest.

<!-- bench: machine -->

- Machine: AMD Ryzen 9 9900X 12-Core Processor, 24 threads, 62 GiB, Linux 7.0.0-38-generic. The load generator shares it.
- Date: 2026-12-30.
- Umber as a release build of the commit each result came with, with PostgreSQL 17.12.
- Supabase CLI 2.122.0, with the images it brings.
- oha 1.17.0: the median of 3 rounds of 5 seconds, 16 connections, 4 for signing in and for photos.

<!-- /bench -->

- *Umber* and *Supabase* have on all that both do: Auth, REST, GraphQL, Storage with image transformation, Realtime, Edge Functions and a dashboard. Umber's is a smaller one. Supabase's analytics and test mailbox are off, since Umber has neither.
- The Edge Function is the same few lines on both, on Deno for Supabase and [in Rust](functions-in-rust.md) for Umber, whose server with all features is therefore one of the project's own, `bench/src/main.rs`, built as a release is; with `cargo build --release` it takes about half as much memory again at rest. Functions on Deno need Deno beside Umber, 92 MiB of it and 29 to download, and a process for each function in use.
- *Basic* is Auth, REST, GraphQL and Storage alone, with the one migration that needs no more.

## Size and memory

MiB, services + PostgreSQL.

<!-- bench: sizes -->

| | Umber | Supabase | Umber, basic | Supabase, basic |
| --- | ---: | ---: | ---: | ---: |
| Memory, idle | 13 + 66 | 1,127 + 99 | 13 + 66 | 366 + 87 |
| Memory, peak under load | 113 + 161 | 2,076 + 250 | 44 + 160 | 759 + 209 |
| Download | 6.7 + 160 | 1,359 + 351 | 6.8 + 160 | 336 + 351 |
| Installed | 19 + 450 | 4,008 + 1,211 | 20 + 450 | 1,110 + 1,211 |
| From nothing to the first answer | 2 s | 29 s | 1.7 s | 25 s |

<!-- /bench -->

- Memory is proportional set size, so shared pages count once.
- Idle is after the rows were made and 15 seconds of rest, on servers whose files were not in memory when they started, as after a restart of the machine. After much work Umber keeps more: its allocator holds on to what it was given.
- Download is compressed: an image's layers, and `xz` for the binary.
- The first answer comes after PostgreSQL has started and all migrations have run, with every image already there. It is measured once.

## Requests

Requests per second, then p50 / p95 in milliseconds.

<!-- bench: requests -->

| | Umber | Supabase | Umber, basic | Supabase, basic |
| --- | ---: | ---: | ---: | ---: |
| Read one row | 18,960<br>0.79 / 1.32 | 19,732<br>0.71 / 1.44 | 19,157<br>0.78 / 1.3 | 19,073<br>0.74 / 1.69 |
| Read 100 rows | 9,891<br>1.59 / 2.19 | 8,522<br>1.28 / 4.77 | 9,944<br>1.58 / 2.17 | 8,787<br>1.26 / 4.72 |
| Read 30 rows over GraphQL | 10,201<br>1.58 / 2.1 | 2,297<br>6.65 / 10.88 | 10,277<br>1.57 / 2.08 | 2,356<br>6.47 / 10.73 |
| Sign in | 100<br>39.12 / 48.84 | 97<br>40.57 / 47.11 | 99<br>39.22 / 48.82 | 97<br>40.47 / 48.66 |
| Read a file of 100 kB | 18,751<br>0.78 / 1.42 | 2,461<br>5.73 / 12.02 | 18,945<br>0.77 / 1.39 | 2,423<br>5.85 / 12.06 |
| Shrink a photo | 324<br>12.07 / 15.09 | 615<br>6.25 / 8.75 | – | – |
| Call an Edge Function | 467,925<br>0.03 / 0.05 | 6,567<br>2.23 / 3.19 | – | – |
| Add a row | 1,865<br>10.22 / 10.77 | 1,917<br>7.99 / 10.54 | 1,887<br>10.1 / 10.81 | 1,919<br>7.87 / 10.56 |

<!-- /bench -->

- Each server comes with its own PostgreSQL: Supabase's image brings settings of its own, `postgres` runs on defaults.
- Adding a row waits for the disk, signing in for one bcrypt hash of cost 10.

## By part

MiB, with all features on.

<!-- bench: parts -->

| | Idle | Peak | Download | Installed |
| --- | ---: | ---: | ---: | ---: |
| Umber: umber | 13 | 113 | 6.7 | 19 |
| Umber: postgres | 66 | 161 | 160 | 450 |
| Supabase: studio | 214 | 216 | 339 | 1,244 |
| Supabase: pg_meta | 122 | 143 | 109 | 391 |
| Supabase: edge_runtime | 120 | 638 | 375 | 699 |
| Supabase: imgproxy | 58 | 86 | 82 | 192 |
| Supabase: storage | 203 | 317 | 240 | 894 |
| Supabase: rest | 34 | 215 | 20 | 20 |
| Supabase: realtime | 247 | 248 | 119 | 372 |
| Supabase: auth | 32 | 38 | 29 | 60 |
| Supabase: kong | 97 | 176 | 47 | 137 |
| Supabase: postgres | 99 | 250 | 351 | 1,211 |

<!-- /bench -->
