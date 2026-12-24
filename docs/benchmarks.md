# Benchmarks

Supabase and each phase of Ferrumbase on one machine, with the same rows and the same requests. `bench/run.ts` makes the numbers, `bench/results.json` holds them all:

```bash
cargo build --release && scripts/fetch-services.sh && scripts/fetch-oha.sh
node bench/run.ts            # needs Docker, the Supabase CLI and sudo, and an otherwise idle machine
```

2026-12-24: AMD Ryzen 9 9900X 12-Core Processor (24 threads), 62 GiB, Linux 7.0.0-38-generic. The load generator (oha 1.17.0) shares the machine. Supabase CLI 2.122.0 with its images; Ferrumbase as a release binary with GoTrue 2.197.0 and PostgREST 16.5 as native binaries, and `postgres:17`.

## Size and memory

MiB, for everything but PostgreSQL + PostgreSQL. Memory is proportional set size, so shared pages count once.

| | Download | Installed | Idle | Peak under load | Ready in |
| --- | ---: | ---: | ---: | ---: | ---: |
| Supabase, everything | 1,609 + 351 | 4,493 + 1,211 | 1,777 + 134 | 3,290 + 320 | 27.59 s |
| Supabase, trimmed | 336 + 351 | 1,110 + 1,211 | 371 + 80.4 | 793 + 146 | 23.82 s |
| Phase 1: GoTrue and PostgREST | 16.8 + 166 | 64.1 + 450 | 64.9 + 48.3 | 388 + 88.3 | 0.18 s |
| Phase 2: PostgREST | 7.3 + 166 | 28.5 + 450 | 29 + 52.5 | 349 + 99.7 | 0.12 s |
| Phase 3: Ferrumbase alone | 3 + 166 | 8.9 + 450 | 10.3 + 60.8 | 37 + 89.3 | 0.08 s |

- Supabase's time covers the whole stack with PostgreSQL and its migrations, on images already pulled; Ferrumbase's the services, on a running, prepared database.
- *Trimmed* leaves out Studio, Realtime, Analytics, Edge Functions, mail and imgproxy.
- Combined and idle, phase 1 takes 113 MiB (gotrue 36.5, postgrest 20.2, ferrumbase 8.2, postgres 48.3) and phase 3 71.1 MiB. The hypothesis of 150 MiB holds for both.
- PostgreSQL's own image is most of what is left to download. The `ferrumbase` binary is 8.9 MiB, 3 compressed.

## Requests

10 seconds each after a warm-up, 16 connections, 4 for signing in. Requests per second, then p50 / p95 in milliseconds.

| | Supabase, everything | Supabase, trimmed | Phase 1 | Phase 2 | Phase 3 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Read one row | 16,421<br>0.85 / 1.98 | 18,883<br>0.73 / 1.76 | 26,181<br>0.51 / 1.22 | 27,244<br>0.5 / 1.17 | 19,287<br>0.78 / 1.31 |
| Read 100 rows | 9,653<br>1.25 / 4.42 | 11,931<br>1.05 / 3.59 | 7,675<br>1.51 / 5.01 | 7,778<br>1.51 / 4.95 | 5,767<br>2.65 / 4.04 |
| Add a row | 3,532<br>4.15 / 5.66 | 3,545<br>4.14 / 5.65 | 3,474<br>5.32 / 6.25 | 3,454<br>5.31 / 6.38 | 3,550<br>4.13 / 5.61 |
| Read an image | 2,295<br>6.18 / 13.04 | 2,478<br>5.73 / 12.09 | 21,974<br>0.65 / 1.32 | 22,005<br>0.65 / 1.3 | 22,438<br>0.65 / 1.26 |
| Sign in | 99<br>39.98 / 44.08 | 101<br>39.33 / 41.41 | 77<br>51.88 / 56.41 | 97<br>40.87 / 44.17 | 98<br>40.71 / 42.08 |

- **Replacing PostgREST costs read throughput**: 29% fewer single rows and 26% fewer pages than phase 2, for a process less, 20.5 MiB less idle memory and 20 MB less binary. The likely cause, not profiled: the engine sends a request's statements one after another and builds the JSON itself, where PostgREST has PostgreSQL build it.
- Pages are faster on Supabase than in any phase, with the same PostgREST version as phase 1 and 2. The databases differ: Supabase's image brings its own settings, `postgres:17` runs on defaults.
- Adding a row takes about as long everywhere, so the services are not what limits it.
- An image of 100 kB comes about nine times as fast as from storage-api.
- Signing in is one bcrypt hash of cost 10. Phase 1 was a fifth slower than the rest; why was not looked into.
