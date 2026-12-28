# Huddle

Task lists people share: assign, date, comment, attach a photo, search, invite by link, subscribe from a calendar. A panel beside the page shows each request it makes, so what the server does is in plain sight.

```bash
examples/huddle/run.sh    # needs Rust, pnpm and Docker; then open http://localhost:8000
```

`ADMIN_DATABASE_URL` uses a PostgreSQL of your own instead of one in Docker.

| Feature                   | Where it is used                                                                                                                                     |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| Auth                      | Accounts and sessions; guests, who see no more than their own lists and may keep their account by giving an address                                  |
| Second factor             | "Account" turns an authenticator on and off; signing in then takes its code, or a recovery code, and policies on `aal` shut the rest                 |
| Signing keys and a hook   | "Hello, Ada" comes from her token, where the function `name_in_token` puts it; the page verifies the signature itself                                |
| Passkeys                  | "Account" adds and removes them; "Sign in with a passkey" takes one, a phone's or a laptop's own or a security key's                                 |
| Providers                 | With `UMBER_OAUTH_PROVIDERS` set, "Sign in with …" for each, and guests may keep their account with one                                              |
| Mail                      | With `UMBER_SMTP_URL` and `UMBER_MAIL_FROM` set, an address is confirmed by mail, and "Mail me a link" signs in without a password                   |
| Row security              | A list and all on it, for its members only; its owner removes them, and their links with them: `migrations/`                                         |
| REST                      | Tasks with who they are for and a count of comments, a computed `progress`, full-text search, CSV                                                    |
| GraphQL                   | "Overview": what is next on every list, how much is left and who is on it, in one request                                                            |
| Functions in the database | `join_list`, which an invitation calls                                                                                                               |
| Storage                   | Photos in a private bucket, by signed link: cut to small squares for the list, whole in the task; large ones go up in pieces and resume              |
| S3                        | `backup.ts` copies the photos that are not there yet into a directory, with Amazon's own client                                                      |
| Realtime                  | Who is here and who is typing, in a private channel for a list's members; others' tasks and comments, as their tables change                         |
| Jobs, queues, the vault   | Tasks done over 90 days ago go at night, and photos with their tasks: `migrations/20261229000000_photos_go_too.sql`                                  |
| Edge Functions            | "Digest", a list's open tasks as text for a chat: `supabase/functions/digest`, TypeScript as Supabase runs it. Without Deno, `src/digest.rs` answers |
| Types                     | `supabase/database.types.ts`, which `umber gen types typescript` wrote, checks the digest's queries                                                  |
| Other applications        | `postcard.ts` signs people in with Huddle, once they agree at `/consent`, and reads their next tasks; policies on `client_id` stop the rest          |
| Handlers in Rust          | The calendar feed: `src/lib.rs`                                                                                                                      |

`pnpm run compat:huddle` has two people use it in a browser, a third come in by mail, guests who stay, somebody with an authenticator, one with a passkey, two whom another provider knows, and one who lets another application in.
