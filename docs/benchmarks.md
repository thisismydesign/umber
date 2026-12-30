# Benchmarks

Umber and Supabase with the same features, on one machine, with the same rows and the same requests. One command builds, measures and writes the tables here and in the README:

```bash
scripts/bench.sh               # all of it
scripts/bench.sh umber    # one of them, printed and written nowhere
scripts/bench.sh --load graphql umber    # one load of it, by a part of its name; also written nowhere
scripts/bench.sh --load graphql --write umber umber_basic    # that load again, into the tables
```

It needs Linux, Docker, the Supabase CLI, Deno and what builds Umber; the versions are in `.tool-versions`. It waits for processors and disk to be idle, and repeats what others disturbed. `BENCH_BUSY` is how busy others may keep either, in percent; 5 unless given. A change that may affect size or speed SHOULD come with new results: of all four, or with `--write` of the loads it can affect. Those then have a date of their own, and need the same machine and versions as the rest.

<!-- bench: machine -->

- Machine: AMD Ryzen 9 9900X 12-Core Processor, 24 threads, 62 GiB, Linux 7.0.0-38-generic. The load generator shares it.
- Date: 2026-12-27; *Read one row* of *Umber* on 2026-12-30; *Read 100 rows* of *Umber* on 2026-12-30; *Read 30 rows over GraphQL* of *Umber* on 2026-12-28; *Read one row* of *Umber, basic* on 2026-12-30; *Read 100 rows* of *Umber, basic* on 2026-12-30; *Read 30 rows over GraphQL* of *Umber, basic* on 2026-12-28.
- Umber as a release build of the commit each result came with, with PostgreSQL 17.12 and Deno 2.9.8.
- Supabase CLI 2.122.0, with the images it brings.
- oha 1.17.0: the median of 3 rounds of 5 seconds, 16 connections, 4 for signing in and for photos.

<!-- /bench -->

- *Umber* and *Supabase* have on all that both do: Auth, REST, GraphQL, Storage with image transformation, Realtime, Edge Functions and a dashboard. Umber's is a smaller one. Supabase's analytics and test mailbox are off, since Umber has neither.
- *Basic* is Auth, REST, GraphQL and Storage alone, with the one migration that needs no more.

## Size and memory

MiB, services + PostgreSQL.

<!-- bench: sizes -->

| | Umber | Supabase | Umber, basic | Supabase, basic |
| --- | ---: | ---: | ---: | ---: |
| Memory, idle | 18 + 66 | 1,142 + 100 | 19 + 61 | 373 + 88 |
| Memory, peak under load | 223 + 159 | 2,097 + 250 | 47 + 155 | 763 + 213 |
| Download | 35 + 160 | 1,359 + 351 | 6 + 160 | 336 + 351 |
| Installed | 110 + 450 | 4,008 + 1,211 | 19 + 450 | 1,110 + 1,211 |
| From nothing to the first answer | 2.1 s | 29 s | 1.7 s | 25 s |

<!-- /bench -->

- Memory is proportional set size, so shared pages count once.
- Idle is after the rows were made and 15 seconds of rest. A function has its process only while it is in use, so Deno is in the peak alone.
- Download is compressed: an image's layers, and `xz` for the `umber` and `deno` binaries. Deno is only for Edge Functions.
- The first answer comes after PostgreSQL has started and all migrations have run, with every image already there. It is measured once.

## Requests

Requests per second, then p50 / p95 in milliseconds.

<!-- bench: requests -->

| | Umber | Supabase | Umber, basic | Supabase, basic |
| --- | ---: | ---: | ---: | ---: |
| Read one row | 18,453<br>0.82 / 1.38 | 18,782<br>0.74 / 1.75 | 18,472<br>0.82 / 1.37 | 19,157<br>0.72 / 1.73 |
| Read 100 rows | 9,642<br>1.63 / 2.24 | 8,841<br>1.26 / 4.67 | 9,660<br>1.63 / 2.24 | 8,471<br>1.28 / 4.78 |
| Read 30 rows over GraphQL | 9,552<br>1.69 / 2.26 | 2,243<br>6.76 / 11.37 | 9,527<br>1.68 / 2.28 | 2,309<br>6.58 / 10.92 |
| Sign in | 92<br>42.18 / 52.6 | 96<br>40.79 / 49.74 | 92<br>42.18 / 52.66 | 96<br>40.7 / 48.14 |
| Read a file of 100 kB | 18,011<br>0.81 / 1.54 | 2,510<br>5.63 / 12.17 | 18,066<br>0.8 / 1.51 | 2,284<br>6.34 / 10.41 |
| Shrink a photo | 328<br>11.92 / 15.14 | 619<br>6.22 / 8.96 | – | – |
| Call an Edge Function | 62,740<br>0.23 / 0.31 | 6,612<br>2.19 / 3.32 | – | – |
| Add a row | 1,947<br>7.69 / 10.35 | 1,885<br>7.97 / 10.73 | 1,887<br>8 / 10.71 | 1,875<br>7.96 / 10.79 |

<!-- /bench -->

- Each server comes with its own PostgreSQL: Supabase's image brings settings of its own, `postgres` runs on defaults.
- Adding a row waits for the disk, signing in for one bcrypt hash of cost 10.

## By part

MiB, with all features on.

<!-- bench: parts -->

| | Idle | Peak | Download | Installed |
| --- | ---: | ---: | ---: | ---: |
| Umber: umber | 18 | 117 | 6 | 19 |
| Umber: deno | 0 | 106 | 29 | 92 |
| Umber: postgres | 66 | 159 | 160 | 450 |
| Supabase: studio | 216 | 219 | 339 | 1,244 |
| Supabase: pg_meta | 130 | 132 | 109 | 391 |
| Supabase: edge_runtime | 127 | 651 | 375 | 699 |
| Supabase: imgproxy | 62 | 91 | 82 | 192 |
| Supabase: storage | 206 | 330 | 240 | 894 |
| Supabase: rest | 35 | 217 | 20 | 20 |
| Supabase: realtime | 234 | 236 | 119 | 372 |
| Supabase: auth | 35 | 43 | 29 | 60 |
| Supabase: kong | 97 | 179 | 47 | 137 |
| Supabase: postgres | 100 | 250 | 351 | 1,211 |

<!-- /bench -->
