# Benchmarks

Supabase and each phase of Ferrumbase on one machine, with the same rows and the same requests. `bench/run.ts` makes the numbers, `bench/results.json` holds them all:

```bash
cargo build --release && scripts/fetch-services.sh && scripts/fetch-oha.sh
node bench/run.ts            # needs Docker, the Supabase CLI and sudo, and an otherwise idle machine
node bench/run.ts native     # one of them; Ferrumbase's need no sudo
```

2026-12-26, but for Supabase's figures, which are two days older: AMD Ryzen 9 9900X 12-Core Processor (24 threads), 62 GiB, Linux 7.0.0-38-generic. The load generator (oha 1.17.0) shares the machine. Supabase CLI 2.122.0 with its images; Ferrumbase as a release binary with GoTrue 2.197.0 and PostgREST 16.5 as native binaries, and `postgres:17`.

## Size and memory

MiB, for everything but PostgreSQL + PostgreSQL. Memory is proportional set size, so shared pages count once.

| | Download | Installed | Idle | Peak under load | Ready in |
| --- | ---: | ---: | ---: | ---: | ---: |
| Supabase, everything | 1,609 + 351 | 4,493 + 1,211 | 1,777 + 134 | 3,290 + 320 | 27.59 s |
| Supabase, trimmed | 336 + 351 | 1,110 + 1,211 | 371 + 80.4 | 793 + 146 | 23.82 s |
| Phase 1: GoTrue and PostgREST | 19.8 + 166 | 73.7 + 450 | 69.6 + 44.1 | 392 + 84.6 | 0.17 s |
| Phase 2: PostgREST | 10.3 + 166 | 38.1 + 450 | 35.5 + 49.6 | 351 + 98.7 | 0.12 s |
| Phase 3: Ferrumbase alone | 6 + 166 | 18.5 + 450 | 17.6 + 55.1 | 43.9 + 89 | 0.15 s |

- Supabase's time covers the whole stack with PostgreSQL and its migrations, on images already pulled; Ferrumbase's the services, on a running, prepared database.
- *Trimmed* leaves out Studio, Realtime, Analytics, Edge Functions and mail; neither had imgproxy, which was not switched on. In Ferrumbase all but Analytics is in the binary; a function under way brings its Deno process.
- Combined and idle, phase 1 takes 114 MiB (gotrue 35.9, postgrest 20.2, ferrumbase 13.5, postgres 44.1) and phase 3 72.7 MiB. The hypothesis of 150 MiB holds for both.
- PostgreSQL's own image is most of what is left to download. The `ferrumbase` binary is 18.5 MiB, 6 compressed. Before Realtime, images, GraphQL, providers and the rest it was 8.9.

## Requests

10 seconds each after a warm-up, 16 connections, 4 for signing in. Requests per second, then p50 / p95 in milliseconds.

| | Supabase, everything | Supabase, trimmed | Phase 1 | Phase 2 | Phase 3 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Read one row | 16,421<br>0.85 / 1.98 | 18,883<br>0.73 / 1.76 | 26,049<br>0.52 / 1.21 | 25,909<br>0.52 / 1.19 | 17,002<br>0.89 / 1.51 |
| Read 100 rows | 9,653<br>1.25 / 4.42 | 11,931<br>1.05 / 3.59 | 7,703<br>1.54 / 4.94 | 7,841<br>1.52 / 4.94 | 5,503<br>2.78 / 4.24 |
| Add a row | 3,532<br>4.15 / 5.66 | 3,545<br>4.14 / 5.65 | 1,861<br>8.57 / 10.93 | 1,856<br>8.73 / 11.16 | 1,922<br>8.05 / 10.65 |
| Read an image | 2,295<br>6.18 / 13.04 | 2,478<br>5.73 / 12.09 | 18,292<br>0.79 / 1.53 | 18,213<br>0.79 / 1.54 | 18,160<br>0.79 / 1.52 |
| Sign in | 99<br>39.98 / 44.08 | 101<br>39.33 / 41.41 | 75<br>52.6 / 57.56 | 93<br>42.36 / 45.45 | 93<br>42.3 / 46.9 |

- **Replacing PostgREST costs read throughput**: 34% fewer single rows and 30% fewer pages than phase 2, for a process less, 17.9 MiB less idle memory and 20 MB less binary. The likely cause, not profiled: the engine sends a request's statements one after another and builds the JSON itself, where PostgREST has PostgreSQL build it.
- Pages are faster on Supabase than in any phase, with the same PostgREST version as phase 1 and 2. The databases differ: Supabase's image brings its own settings, `postgres:17` runs on defaults.
- **Clean connections cost some of it too.** What a function leaves on a connection, such as a setting or a lock, is cleared before the next request gets it, which is one more trip to the database. A build just before that came gave out 17% more images and 6% more single rows.
- Adding a row waits for the disk and little else. It took as long everywhere on the 24th; since then the disk of this machine has become half as fast, so Supabase's figure is not to be compared with the others here.
- An image of 100 kB comes about seven times as fast as from storage-api.
- Signing in is one bcrypt hash of cost 10. Phase 1 was a fifth slower than the rest; why was not looked into.
