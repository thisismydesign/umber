# Deploy

## What it needs

- PostgreSQL 15 or newer, and a superuser to prepare it. The roles it creates belong to the whole cluster, so two deployments SHOULD NOT share one.
  - In Docker, `postgres:17-alpine` works as well and is about a third smaller than `postgres:17`, which is most of what a deployment downloads. Its C library sorts text by bytes, whatever the locale, so an application that wants alphabetical order MUST ask for an ICU collation.
- The `umber` binary, from a [release](https://github.com/thisismydesign/umber/releases), for x86-64 and ARM, which needs glibc 2.35 or newer; or `cargo build --release`, which takes [more memory](technical.md#decisions). A musl build works, but its allocator makes pages of rows more than ten times slower.
- A reverse proxy for TLS, or a tunnel. For Realtime it MUST pass WebSocket upgrades on, and SHOULD keep the query string out of its logs: the API key is in it.
- For Edge Functions, [Deno](https://deno.com) 2.9 or newer, unless they are [in Rust](functions-in-rust.md).
- For transforming images, memory: a machine of 1 GiB beside PostgreSQL is a sensible least. All being worked on share 512 MiB, except that a large one written as WebP may pass that on its own: 24 megapixels took 570 MiB, and 750 with noisy transparency, the most seen. A size asked for keeps it to a fraction. Finished ones over 256 KiB wait for their reader in `UMBER_STORAGE_DIR`, which MUST be writable, in up to 1 GiB; past that such requests get `503`. Each request is worked out again, so put a CDN in front if there are many.
- What those figures rest on is `MALLOC_TRIM_THRESHOLD_=131072`, without which glibc keeps memory that was given back: bursts then came to 1.4 GiB, of which 500 MiB stayed. `umber serve` restarts itself once to have it. Two cases do without:
  - An application on the library, which SHOULD be started with it.
  - A binary with capabilities of its own (`setcap`), from which the loader takes the variable away. To listen on a port below 1024, let the service manager give the right instead, as systemd's `AmbientCapabilities=CAP_NET_BIND_SERVICE` does.
- An answer from the database is in memory until its client has it, so clients that do not read are cut off:
  - One that takes less than 128 KiB of an answer in a minute, some 2 kB a second, whatever the answer. A download goes on where it was with a `Range`.
  - While more than 128 MiB of answers wait together, those with the most waiting get ten seconds for as much, 13 kB a second, and the others twenty. A pause as long is then enough.
  - This limits how long memory is held, not how much: how many may ask at once is for what stands before the server to say. The log tells every ten seconds how many were cut off, if any.
  - An application that serves `Umber::router()` itself has to see to this.

## From nothing

```bash
# Or any PostgreSQL; wal_level is only for clients that watch tables.
docker run -d --name pg -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:5432:5432 postgres:17 -c wal_level=logical
until docker exec pg pg_isready -qh 127.0.0.1; do sleep 1; done
export ADMIN_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres
export DATABASE_URL=postgres://authenticator:$(openssl rand -hex 16)@127.0.0.1:5432/postgres
set -a; eval "$(umber keys)"; set +a
umber migrate supabase/migrations   # your own, or leave the directory out
umber serve
```

The API is at `http://127.0.0.1:8000`; give a client that and the publishable key.

## Steps

1. `umber keys` prints a JWT secret, a pair of API keys and one for S3. Put them in the environment, with the variables below.
2. `umber migrate <directory>` prepares the database, then applies the directory's migrations, `<version>_<name>.sql`, in order. Run it again after adding one. It keeps the Supabase CLI's ledger, so `supabase db push --db-url` works on the same database.
3. `umber serve`.

`migrate` needs `ADMIN_DATABASE_URL` beside `DATABASE_URL`, and `UMBER_ENCRYPTION_KEYS` where a migration keeps a secret in the vault. `serve` SHOULD NOT have the first.

## As a service

What stops the server MUST signal the server alone, as `docker stop` does. systemd signals functions too, which ends them in the middle of their work, unless `KillMode` is `mixed`:

```ini
# /etc/systemd/system/umber.service
[Unit]
Description=Umber
Wants=network-online.target
After=network-online.target postgresql.service

[Service]
User=umber
# The variables below, UMBER_STORAGE_DIR=/var/lib/umber among them; readable by root only.
EnvironmentFile=/etc/umber.env
ExecStart=/usr/local/bin/umber serve
StateDirectory=umber
# For Edge Functions: what they import.
CacheDirectory=umber
Environment=DENO_DIR=/var/cache/umber
KillMode=mixed
# Longer than UMBER_SHUTDOWN_GRACE.
TimeoutStopSec=45
Restart=on-failure
LimitNOFILE=65536
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict

[Install]
WantedBy=multi-user.target
```

## Variables

An `UMBER_…` variable that the server does not know, or that does nothing without another that is not set, stops it at start. Empty ones do not count.

| Variable | Default | |
| --- | --- | --- |
| `DATABASE_URL` | required | Logs in as `authenticator`. `migrate` gives the service roles this password |
| `ADMIN_DATABASE_URL` | | A superuser on the same database, for `migrate` and `gen types` |
| `UMBER_JWT_SECRET` | required | At least 32 characters. `docker run --env-file` keeps quotes; around this, the previous ones and `UMBER_STORAGE_DIR` they are then part of the value, and around any other they stop the server |
| `UMBER_PREVIOUS_JWT_SECRETS` | | Still accepted, never signed with |
| `UMBER_PUBLISHABLE_KEYS`, `UMBER_SECRET_KEYS` | required | Comma-separated; the first is the one handlers get |
| `UMBER_LISTEN` | `127.0.0.1:8000` | |
| `UMBER_PUBLIC_URL` | `http://127.0.0.1:8000` | Where clients reach the server |
| `UMBER_SITE_URL` | `http://localhost:3000` | The web app |
| `UMBER_REDIRECT_URLS` | | Other addresses auth links may return to; a trailing `*`, after the host's slash, matches the rest. One anywhere else stops the server |
| `UMBER_FUNCTIONS` | | `name=http://127.0.0.1:9000,…`: functions served by other processes |
| `UMBER_FUNCTIONS_DIR` | | A `supabase/functions` directory for Deno to run |
| `UMBER_FUNCTIONS_ENV_FILE` | the directory's `.env` | Secrets for those functions and for [those in Rust](functions-in-rust.md), `NAME=value`, in place of the `.env` files there: one for all, and in a function's own directory one for it alone, which those in Rust do not get |
| `UMBER_DENO` | `deno` | The program itself, not a version manager's stand-in |
| `DOTENV_PRIVATE_KEY` | | Opens the secrets in `config.toml` that dotenvx has sealed, `encrypted:…`, without the suffix dotenvx may give the variable; several keys have commas between them |
| `UMBER_FUNCTIONS_TIMEOUT` | `150` | Seconds a function may take to begin its answer |
| `UMBER_FUNCTIONS_IDLE` | `60` | Seconds a function nobody calls keeps its process |
| `UMBER_FUNCTIONS_PROCESSES` | `20` | How many function processes may run at once. One nobody calls makes room; when all are busy, others get `503` |
| `UMBER_JWT_EXPIRY` | `3600` | Seconds an access token lasts |
| `UMBER_REFRESH_REUSE_INTERVAL` | `10` | Seconds a used refresh token still answers |
| `UMBER_OTP_EXPIRY` | `3600` | Seconds a one-time token lasts |
| `UMBER_OTP_LENGTH` | `6` | Digits of a one-time code, 6 to 10 |
| `UMBER_MIN_PASSWORD_LENGTH` | `8` | |
| `UMBER_PASSWORD_REQUIREMENTS` | | `letters_digits`, `lower_upper_letters_digits` or `lower_upper_letters_digits_symbols`: one of each, as `password_requirements` in `config.toml`. Whoever has a password that is not good enough still signs in with it, and the answer says so in `weak_password` |
| `UMBER_LEAKED_PASSWORDS` | `false` | `true` refuses passwords that [Have I Been Pwned](https://haveibeenpwned.com/Passwords) knows, at each sign-in too. It is told the first five digits of a hash, and has five seconds to answer; without one the password passes, or with `fail_closed` is refused with `500`. Needs the system's CA certificates |
| `UMBER_LEAKED_PASSWORDS_URL` | `https://api.pwnedpasswords.com` | A copy of your own |
| `UMBER_SESSION_TIMEBOX` | `0` | Seconds after which a session is no longer refreshed, however busy; `0` is never. This and the next three end no access token, which lasts `UMBER_JWT_EXPIRY`, unless they say so |
| `UMBER_SESSION_INACTIVITY_TIMEOUT` | `0` | The same after its last refresh. Longer than `UMBER_JWT_EXPIRY`, or everybody is signed out |
| `UMBER_SESSION_ALLOW_LOW_AAL` | `0` | The same for a session that has not used the second factor its user has. Its access tokens end then, too; supabase-js renews a token with less than 90 seconds left before every request, so SHOULD be well above that |
| `UMBER_SESSION_SINGLE_PER_USER` | `false` | Only the session somebody used last is refreshed; one without the second factor does not count against one with it |
| `UMBER_ENABLE_SIGNUP` | `false` | Public sign-up. Without mail no address is confirmed |
| `UMBER_ENABLE_ANONYMOUS` | `false` | Guests: accounts without an address, `is_anonymous` in their token. Needs `UMBER_ENABLE_SIGNUP`. They have the role `authenticated`, so policies that mean members only must say so |
| `UMBER_ANONYMOUS_RATE_LIMIT` | `30` | Guests an hour per address, counted as for `UMBER_AUTH_RATE_LIMIT`; `0` is no limit |
| `UMBER_SECURE_PASSWORD_CHANGE` | `false` | Changing a password from a session older than a day takes a code from the mail |
| `UMBER_REQUIRE_CURRENT_PASSWORD` | `false` | Changing a password takes the one before, `current_password` of `updateUser`, but for whoever a mail or a text let in |
| `UMBER_MFA_TOTP_ENROLL` | `true` | People may add an authenticator app as a second factor. What a session without it may do is for policies to say: `auth.jwt() ->> 'aal'` is `aal2` with it |
| `UMBER_MFA_TOTP_VERIFY` | `true` | They may use the ones they have |
| `UMBER_MFA_PHONE_ENROLL`, `UMBER_MFA_PHONE_VERIFY` | `false` | The same for a code sent to a phone, which is worth less: whoever gets hold of the number has it. Needs [text messages](#text-messages) |
| `UMBER_MFA_WEBAUTHN_ENROLL`, `UMBER_MFA_WEBAUTHN_VERIFY` | `false` | The same for security keys, and devices that can be one; see [Passkeys](#passkeys) |
| `UMBER_MFA_RECOVERY_CODES_ENROLL`, `UMBER_MFA_RECOVERY_CODES_VERIFY` | `false` | Codes to write down, for whoever has a second factor and may lose it. supabase-js has them behind `auth: { experimental: { recoveryCodes: true } }` |
| `UMBER_MFA_RECOVERY_CODES_COUNT`, `UMBER_MFA_RECOVERY_CODES_LENGTH` | `10`, `16` | Codes in a set, 4 to 16, and characters in each, 13 to 32 |
| `UMBER_MFA_RECOVERY_CODES_MAX_VERIFY_ATTEMPTS`, `UMBER_MFA_RECOVERY_CODES_LOCKOUT_DURATION` | `5`, `900` | Wrong ones in a row, after which a session opened by password may try none for so many seconds |
| `UMBER_MFA_MAX_FACTORS` | `10` | Second factors per person |
| `UMBER_ENABLE_PASSKEYS` | `false` | People may sign in with a passkey alone; see [Passkeys](#passkeys) |
| `UMBER_MAX_PASSKEYS` | `10` | Per person |
| `UMBER_WEBAUTHN_RP_ID` | the host of `UMBER_SITE_URL` | The domain passkeys and security keys belong to |
| `UMBER_WEBAUTHN_RP_NAME` | that domain | What browsers may show with it |
| `UMBER_WEBAUTHN_RP_ORIGINS` | the origin of `UMBER_SITE_URL` | The pages that may ask for them, comma-separated: `https://app.example`, on the domain or below |
| `UMBER_CAPTCHA_PROVIDER` |  | `hcaptcha` or `turnstile`; see [Captcha](#captcha) |
| `UMBER_CAPTCHA_SECRET` | required with it | The secret key the provider gives a server |
| `UMBER_CAPTCHA_URL` | the provider's | Where tokens are checked, for one that speaks the same |
| `UMBER_WALLETS` |  | `ethereum`, `solana` or both: people may sign in with a wallet of these; see [Wallets](#wallets) |
| `UMBER_ENCRYPTION_KEYS` | | `id=key,…`: seals the secrets of authenticators and added providers in the database, and opens the vault; see [Keys](#keys) |
| `UMBER_JWT_KEYS` | | Keys that sign sessions so that others can verify them: JSON, or the path of a file with it; see [Keys](#keys) |
| `UMBER_HOOK_<NAME>` | | What Auth asks before it goes on; see [Hooks](#hooks) |
| `UMBER_OAUTH_PROVIDERS` | | Who else people may sign in with, such as `google,github,custom:acme`; see [Providers](#providers) |
| `UMBER_OAUTH_SERVER_ENABLED` | `false` | Other applications may sign people in with this server; see [Other applications](#other-applications) |
| `UMBER_OAUTH_SERVER_AUTHORIZATION_PATH` | required with it | The web app's page on which people agree, such as `/consent` |
| `UMBER_OAUTH_SERVER_AUTHORIZATION_TTL` | `600` | Seconds to agree in, and for the application to trade its code |
| `UMBER_OAUTH_SERVER_ALLOW_DYNAMIC_REGISTRATION` | `false` | Applications may enter themselves, whoever they are |
| `UMBER_RATE_LIMIT_OAUTH_DYNAMIC_CLIENT_REGISTER` | `10` | Those per address in five minutes; `0` is no limit |
| `UMBER_ENABLE_MANUAL_LINKING` | `false` | People may add providers to the account they are signed in to, and take them away |
| `UMBER_SMTP_URL` | | Sends mail: `smtps://user:password@host`, or `smtp://` for STARTTLS, which is then required; `?tls=none` goes without. Percent-encode the user and password. TLS needs the system's CA certificates, which `postgres:17` does not have |
| `UMBER_MAIL_FROM` | required with it | `Name <address>` |
| `UMBER_MAIL_AUTOCONFIRM` | `false` | Addresses count as confirmed at sign-up, without a mail |
| `UMBER_MAIL_DOUBLE_CONFIRM` | `true` | Changing an address takes a link from the old one as well as from the new one |
| `UMBER_MAIL_FREQUENCY` | `60` | Seconds before the same user gets another mail |
| `UMBER_MAIL_RATE_LIMIT` | `30` | Mails an hour, to anyone; `0` is no limit |
| `UMBER_MAIL_NOTIFICATIONS` | | Changes to an account that its owner is told of, or `all`; see [Mail](#mail) |
| `UMBER_MAIL_TEMPLATES` | | A directory; see [Mail](#mail) |
| `UMBER_SMS_…` | | Accounts by phone; see [Text messages](#text-messages) |
| `UMBER_AUTH_RATE_LIMIT` | `30` | Sign-ins, sign-ups, verifications, requests for mail and changes of password or address per address in five minutes; `0` is no limit. Ten times as many people may be sent here by other applications. An IPv6 /64 counts as one address, and all of a /48 get ten times as many. Behind a proxy it needs `UMBER_TRUST_FORWARDED_FOR`, or everyone shares one address |
| `UMBER_RATE_LIMIT_OTP`, `UMBER_RATE_LIMIT_VERIFY` | | Count sign-ups, requests for mail and texts and changes of password or address, and verifications, apart from the others, with a limit of their own |
| `UMBER_MFA_RATE_LIMIT_CHALLENGE_AND_VERIFY` | | The same for codes from a second factor, in one minute |
| `UMBER_RATE_LIMIT_TOKEN_REFRESH` | no limit | Refreshes per address in five minutes. Each writes two rows to the audit log |
| `UMBER_AUDIT_LOG` | `true` | Keeps who signed in, changed or deleted what in `auth.audit_log_entries`, as Supabase does. Nothing ever deletes from it, and it holds addresses and numbers, also of users since deleted: `delete from auth.audit_log_entries where created_at < now() - interval '90 days'` now and then |
| `UMBER_SCHEMAS` | `public` | Exposed schemas; the first is the default. `pgmq_public` among them gives clients queues, as far as the tables of each, such as `pgmq.q_tasks`, are granted to them; row security SHOULD be on there |
| `UMBER_META_DATABASE_URL` | | A login on the same database, as which `/pg` runs SQL and changes the schema; see [Schema over HTTP](#schema-over-http) |
| `UMBER_STUDIO` | `false` | Serves [the dashboard](#dashboard) at `/studio/` |
| `UMBER_MAX_ROWS` | `1000` | Per response; `0` is no limit |
| `UMBER_MAX_CONNECTIONS` | `10` | Per database role |
| `UMBER_SHUTDOWN_GRACE` | `30` | Seconds the requests under way, and functions' work in the background, have to finish once the server is asked to stop. It takes no new calls to functions then, and closes once they are done. What stops it SHOULD wait longer; `docker stop` waits 10. Clients that take less than 64 KiB of an answer in five seconds are not waited for |
| `UMBER_NET_PRIVATE_ADDRESSES` | `true` | Whether `net.http_*`, webhooks and providers added while it runs may be on this machine and private networks; see [Requests and jobs of the database](#requests-and-jobs-of-the-database) |
| `UMBER_STORAGE_DIR` | `storage` | Object contents, unless they are in a bucket; then what is on its way there |
| `UMBER_STORAGE_S3_URL`, `UMBER_STORAGE_S3_REGION`, `UMBER_STORAGE_S3_ACCESS_KEY_ID`, `UMBER_STORAGE_S3_SECRET_ACCESS_KEY` | | Keeps object contents in a cloud's bucket; see [Files in a bucket](#files-in-a-bucket). The region is `us-east-1` unless set |
| `UMBER_FILE_SIZE_LIMIT` | 50 MiB | Bytes |
| `UMBER_RESUMABLE_EXPIRY` | `86400` | Seconds a resumable upload may take before what has arrived is removed |
| `UMBER_RESUMABLE_LIMIT` | 10 GiB | Bytes that unfinished resumable uploads, and uploads in parts over S3, may take on disk; `0` turns them off. See [Resumable uploads](#resumable-uploads) |
| `UMBER_CDN_PURGE_URL`, `UMBER_CDN_PURGE_KEY` | | Told by `purgeCache()` that copies of files are out of date, with a `POST` to `<url>/purge` and the key as a bearer token: `{"type": "object", "tenant": {"ref": "storage-single-tenant"}, "bucketId": "…", "objectName": "…"}`; `type` may also be `bucket` or `tenant`, and any of them with `-transforms`. What stands before the CDN's own API has to be written for it |
| `UMBER_S3_ACCESS_KEY_ID`, `UMBER_S3_SECRET_ACCESS_KEY` | | One pair for S3 tools, with a secret key's rights; without it S3 is off. See [S3](#s3) |
| `UMBER_S3_REGION` | `local` | What a bucket's location says. Clients may name any |
| `UMBER_REALTIME_MAX_CONNECTIONS` | `1000` | Open WebSockets; `0` turns Realtime off. Each takes a file descriptor, so the limit on those (`ulimit -n`, `LimitNOFILE`) MUST leave some hundreds beyond this |
| `UMBER_REALTIME_SHARED` | `false` | Share channels with the [other servers](#several-servers) on the database that have this set |
| `UMBER_REALTIME_PERSIST` | `false` | Keep for a replay what is said over a WebSocket in a private channel, where a policy lets its sender add a row to `realtime.messages` whose `extension` is `persistence`. Each takes a commit before it goes out. One that waits a second for it goes out without being kept, and so do its sender's others for ten seconds. A policy without a look at `extension` keeps everything |
| `UMBER_REALTIME_MAX_EVENTS` | `100` | Messages a second, over ten seconds, from one WebSocket, or from one address over HTTP without a secret key; `0` is no limit |
| `UMBER_REALTIME_MAX_MESSAGE_SIZE` | 256 KiB | Bytes; also of all presence in one channel. A client may lag behind by sixteen such messages before it is cut off |
| `UMBER_REALTIME_MAX_WAL` | 1 GiB | Bytes PostgreSQL may have to keep of what it wrote for clients that watch tables. Past that it is let go, and they are told that they may have missed changes |
| `UMBER_TRUST_FORWARDED_FOR` | `false` | Take the client's address from the last entry of `X-Forwarded-For`. Only behind a proxy that sets it |
| `RUST_LOG` | `info` | |

## Passkeys

A passkey belongs to a domain for good: whoever changes `UMBER_WEBAUTHN_RP_ID` leaves everybody without theirs. It MUST be the web app's domain or one above it, `example` for `app.example`, and cannot be an IP address; `localhost` works while developing. With an app at the default addresses there is nothing to set beyond the switch.

A passkey is a way in by itself, so it takes a finger, a face or a PIN, and the session is `aal1` like one by password. As a second factor a touch will do. The two are separate lists: a security key that is a second factor does not sign anybody in alone. A new password and signing out everywhere leave passkeys as they are: whoever suspects somebody else was in SHOULD look at the list and delete those they do not know.

## Captcha

With one set, signing up, signing in by password or wallet, guests, asking for a mail and asking for a passkey need the token of a solved one (`options.captchaToken`). Requests with a secret key do not, nor does what follows from an earlier sign-in. The server asks the provider each time, with the client's address; without an answer nobody gets by. Of tokens it refuses, an address may send `UMBER_AUTH_RATE_LIMIT` in five minutes; they count by themselves. That takes the system's CA certificates, which `postgres:17` does not have.

## Wallets

Whoever signs a message with the key of an Ethereum or Solana address is signed in as that address (`signInWithWeb3`). The message MUST name a page of `UMBER_SITE_URL` or `UMBER_REDIRECT_URLS` and that page's own host, counts for ten minutes, and counts once. A host other than the web app's needs its root allowed too, as `https://other.example/*` does. New addresses need `UMBER_ENABLE_SIGNUP`. A wallet costs nothing to make, so an account by one says nothing of who it is. Solana's address of 32 ones has no key at all, and anybody may come in as it.

## Mail

With `UMBER_SMTP_URL` set, signing up waits for the address to be confirmed, and links to sign in, recover a password, change an address and accept an invitation are sent.

`UMBER_MAIL_TEMPLATES` names a directory whose files take the place of Supabase's defaults: `confirmation`, `invite`, `magic_link`, `recovery`, `email_change` and `reauthentication`, each as `<name>.html`, `<name>.subject.txt` or both. They are read at start, and hold what Supabase's templates hold: `{{ .ConfirmationURL }}`, `{{ .Token }}`, `{{ .TokenHash }}`, `{{ .SiteURL }}`, `{{ .RedirectTo }}`, `{{ .Email }}`, `{{ .NewEmail }}`, `{{ .Data.name }}` and `{{ if … }}`. [Compatibility](compatibility.md) lists what they may not.

`UMBER_MAIL_NOTIFICATIONS` lists the changes to an account that its owner hears of afterwards: `password_changed`, `email_changed` (at the old address), `phone_changed`, `identity_linked`, `identity_unlinked`, `mfa_factor_enrolled`, `mfa_factor_unenrolled`, or `all`. Their templates are named `<change>_notification` and know `{{ .SiteURL }}`, `{{ .Email }}`, `{{ .Data.name }}` and, for the change they tell of, `{{ .OldEmail }}`, `{{ .Phone }}` and `{{ .OldPhone }}`, `{{ .Provider }}` or `{{ .FactorType }}`; other names stay empty. What an administrator changes is not told. A notice counts against `UMBER_MAIL_RATE_LIMIT`, and one that does not go is in the log.

## Providers

`UMBER_OAUTH_PROVIDERS` lists `apple`, `azure`, `bitbucket`, `discord`, `facebook`, `figma`, `fly`, `github`, `gitlab`, `google`, `kakao`, `keycloak`, `linkedin`, `linkedin_oidc`, `notion`, `slack`, `slack_oidc`, `snapchat`, `spotify`, `twitch`, `twitter`, `vercel_marketplace`, `workos`, `x`, `zoom`, and as `custom:<name>` any issuer of OpenID Connect. New applications want `linkedin_oidc`, `slack_oidc` and `x` rather than what these came after. Register `<UMBER_PUBLIC_URL>/auth/v1/callback` with each as where it returns to, then set, with the name in capitals and `_` for anything but letters and digits, as in `UMBER_OAUTH_CUSTOM_ACME_URL`:

| | |
| --- | --- |
| `UMBER_OAUTH_<NAME>_CLIENT_ID` | Required. More than one, for ID tokens that a phone's app gets under an id of its own; the browser goes with the first |
| `UMBER_OAUTH_<NAME>_CLIENT_SECRET` | Required. Apple's is a token you sign with its key and renew within six months |
| `UMBER_OAUTH_<NAME>_URL` | Required for `keycloak`, `https://id.example/realms/<realm>`, and for `custom:`, whose issuer it is. For others an installation of your own, and for `azure` a tenant, `https://login.microsoftonline.com/<tenant>`; without it anyone's, personal accounts too |
| `UMBER_OAUTH_<NAME>_EMAIL_OPTIONAL` | `true` lets people in who give no address |

- **Without a restart.** `auth.admin.customProviders` adds any other provider that speaks OpenID Connect or OAuth 2, as `custom:<name>`. It has to be reached over `https`. Set `UMBER_ENCRYPTION_KEYS` first, or its secret lies in the database as it is.
- **Linking.** Nothing ties the way to a provider and back to the browser that left, as with GoTrue. With `UMBER_ENABLE_MANUAL_LINKING`, somebody signed in can begin `linkIdentity`, send the address it gives to another person, and if that person goes there while signed in to the provider, within five minutes, the person's identity joins the sender's account. From then on "Sign in with …" takes that person to an account the sender reads too, unless they had one with the provider before. Leave it off where that matters.
- Whoever has a provider's word for an address gets the account that has it, if the address was shown to be that account's: by a mail, a provider or an administrator, not by signing up while no mail was sent. Others hear that there is an account. They sign in to it and link, or open a mail such as `resetPasswordForEmail` sends, or an administrator updates them with `email_confirm: true`.
- Azure's word is its tenant's administrator's: name your tenant, or have the application send the claim `xms_edov`.
- Signing up by provider needs `UMBER_ENABLE_SIGNUP`; people who have an account need nothing.
- The application gets the provider's tokens once, with the session. They are not kept.
- Providers are reached over TLS, which needs the system's CA certificates. `postgres:17` has none, and the server does not start without. What an issuer says about itself is asked anew once it is an hour old, and used for up to a day while it does not answer.

## Other applications

With `UMBER_OAUTH_SERVER_ENABLED`, another application can offer "Sign in with" yours. An administrator enters it with `auth.admin.oauth.createClient`, or it does so itself where that is allowed. It finds the rest at `<UMBER_PUBLIC_URL>/auth/v1/.well-known/openid-configuration`.

It sends people to the web app's page at `UMBER_OAUTH_SERVER_AUTHORIZATION_PATH`, with an `authorization_id`. The page signs them in, shows what `auth.oauth.getAuthorizationDetails` says, and calls `approveAuthorization` or `denyAuthorization`. Where they had agreed before it gets a `redirect_url` at once, to follow. `listGrants` and `revokeGrant` are for a page on which they take it back. `examples/huddle` has all of it.

- **An application then reads and writes what the person may.** Scopes decide what the ID token and `/oauth/userinfo` hold, and nothing else: any application reads the whole account at `/auth/v1/user`, address, phone and metadata, and the page SHOULD say so. Its tokens carry a `client_id`: policies MUST say what that may not do, best `as restrictive`, and functions that look past policies must ask for it too. Turn this on only once they do.
- The page MUST forbid frames, as with `Content-Security-Policy: frame-ancestors 'none'`, or another site has people click "Yes" unseen. It SHOULD show the host of `redirect_uri`: a name and a logo are the application's own claims.
- `openid` needs `UMBER_JWT_KEYS`, so that others can verify.
- Whoever has a second factor uses it before they can agree. The application has not: its sessions are `aal1`.

## Text messages

With one of these variables people may sign up and in by phone number.

| Variable | Default | |
| --- | --- | --- |
| `UMBER_SMS_PROVIDER` | | `twilio`, `twilio_verify`, `messagebird`, `vonage` or `textlocal`; with a hook, `UMBER_HOOK_SEND_SMS`, none is needed. TLS needs the system's CA certificates |
| `UMBER_SMS_ACCOUNT` | required for Twilio and Vonage | Twilio's account SID, Vonage's API key |
| `UMBER_SMS_SECRET` | required with a provider | Auth token, access key, API secret or API key |
| `UMBER_SMS_FROM` | required with a provider | A number, a sender's name, or the SID of Twilio's messaging or Verify service |
| `UMBER_SMS_CONTENT_SID` | | The template Twilio sends by WhatsApp |
| `UMBER_SMS_URL` | the provider's | Another address of its API |
| `UMBER_SMS_AUTOCONFIRM` | `false` | Numbers count as confirmed at sign-up, without a message |
| `UMBER_SMS_TEMPLATE`, `UMBER_MFA_PHONE_TEMPLATE` | `Your code is {{ .Code }}` | |
| `UMBER_SMS_OTP_EXPIRY` | `60` | Seconds a code lasts; Twilio Verify's last ten minutes |
| `UMBER_SMS_OTP_LENGTH` | `6` | Digits of a code, 6 to 10 |
| `UMBER_SMS_FREQUENCY` | `60` | Seconds before the same user gets another message |
| `UMBER_SMS_RATE_LIMIT` | `30` | Messages an hour, to anyone; `0` is no limit |
| `UMBER_SMS_NUMBER_LIMIT` | `5` | Messages an hour to one number, and twice as many to a thousand numbers in a row; as many again for whoever has shown that it is theirs, so that no stranger uses up the codes to their second factor; `0` is no limit |
| `UMBER_SMS_COUNTRIES` | all | What numbers must begin with: `1,44,36` |
| `UMBER_SMS_TEST_OTP` | | `15550001111=123456,…`: numbers that always get this code, and no message. Whoever knows one can sign in with it |
| `UMBER_SMS_TEST_OTP_VALID_UNTIL` | | When those end: `2027-01-31T00:00:00Z` |

Every message costs money, and some people earn by having them sent, to numbers they are paid for. Set `UMBER_SMS_COUNTRIES` to where your people are; no other limit does as much. An hour costs at most `UMBER_SMS_RATE_LIMIT` messages, but whoever uses those up keeps everybody else from getting theirs. Two accounts that want to change to the same number share the ten tries for its codes.

## Hooks

Auth can ask before it goes on, as on Supabase: `UMBER_HOOK_CUSTOM_ACCESS_TOKEN`, `…_SEND_EMAIL`, `…_SEND_SMS`, `…_BEFORE_USER_CREATED`, `…_AFTER_USER_CREATED`, `…_MFA_VERIFICATION_ATTEMPT` and `…_PASSWORD_VERIFICATION_ATTEMPT` each name one of

- `pg-functions://postgres/<schema>/<function>`, which takes and returns `jsonb`, within two seconds. `supabase_auth_admin` needs `usage` on the schema and `execute` on the function; take `execute` from everybody else.
- an `https://` address, or `http://` on this machine, which answers within five seconds. `UMBER_HOOK_<NAME>_SECRETS` signs the calls: `v1,whsec_` and 24 bytes or more in base64, two of them separated by `|` while you replace one.

An address needs the system's CA certificates, which `postgres:17` does not have, also when it is on this machine.

What they are told and answer is [Supabase's](https://supabase.com/docs/guides/auth/auth-hooks). One that fails, is late or answers something else stops what it was asked about, so nobody signs in while the hook for tokens is down. Only `after_user_created` comes too late for that: whoever signs up gets its error, and has their account. `send_email` takes the place of `UMBER_SMTP_URL`; the limits on mail stay. The hook for passwords is asked only for accounts there are, so the time it takes tells whether there is one.

## Edge Functions

They run on Deno, as here, or are [written in Rust](functions-in-rust.md) and part of the server.

Set `UMBER_FUNCTIONS_DIR`; `config.toml` is read from beside it. A function's process starts with the first request for it, which waits for its imports to be fetched when Deno has none of them yet; `deno cache` warms it up. Restart the server after changing a function, or while you work on them set `policy = "oneshot"` under `[edge_runtime]`: each request then starts a process of its own, which takes some tenths of a second and one of `UMBER_FUNCTIONS_PROCESSES`. A new function or import map, and a changed `config.toml` or `.env`, still take a restart.

- Functions share one trust: each gets the secret key and every secret in the env file, and may reach any address, this machine's too.
- Each process may use 256 MiB of heap, and a function that is being replaced may have three.
- What they print goes to the server's log.
- A handler mounted in Rust comes first, then `UMBER_FUNCTIONS`, then the directory.

## Resumable uploads

`UMBER_RESUMABLE_LIMIT` counts what has arrived of files that are not whole yet, and is divided so that nobody can use up what others need:

| | Together | One caller | Uploads at a time |
| --- | --- | --- | --- |
| People with an account | half | a tenth, or one file | 100, all of them 2,000 |
| Without one, as a guest or with an upload link | a quarter | a twentieth, or one file | 100, all of them 1,000 |
| The secret key | a quarter | a quarter | 1,000 |

- A file larger than its part of the limit is refused, so a high `UMBER_FILE_SIZE_LIMIT` needs a limit twice as high, or four times for all but people. `Tus-Max-Size` names the half.
- Callers without an account and guests are told apart by address. Behind a proxy that takes `UMBER_TRUST_FORWARDED_FOR`, or they all count as one.
- When room is short, a caller's own upload that has rested for a minute makes way, and after an hour anybody's in the same part. To start one more than may be, one of others with less than 1 MiB goes after 10 seconds, and a larger one after an hour.
- A client that says nothing for a minute is cut off.
- An upload in parts over S3 counts as one, and takes the room of its parts until they are an object, each at least 4 KiB. A part that replaces another needs room for both.

## S3

With `UMBER_S3_ACCESS_KEY_ID` and `UMBER_S3_SECRET_ACCESS_KEY` set, tools that speak S3 find the buckets at `<UMBER_PUBLIC_URL>/storage/v1/s3`, with the bucket in the path:

```bash
export AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=… AWS_REGION=local
aws --endpoint-url https://api.example/storage/v1/s3 s3 sync s3://photos backup/photos
```

- The pair passes over row security, as a secret key does. It MUST stay on servers.
- For a user's rights, sign with any access key ID, a publishable key as the secret and the user's access token as the session token.
- A signature covers the address. A proxy MUST leave the path as it is and pass on `Host`, or have the name in `UMBER_PUBLIC_URL`.
- Clocks may differ by 15 minutes.
- Completing an upload in parts copies them before it answers, some 5 seconds per GiB on an ordinary disk. With an `UMBER_FILE_SIZE_LIMIT` of many GiB, clients and a proxy need a timeout to match; asked again, it answers with what became of it.

## Files in a bucket

With `UMBER_STORAGE_S3_URL` set, object contents are kept in a bucket of Amazon S3, or of anything else that speaks its protocol. The URL is that of the bucket, and may go on to a folder in it:

```bash
UMBER_STORAGE_S3_URL=https://photos.s3.eu-central-1.amazonaws.com        # Amazon, with the region `eu-central-1`
UMBER_STORAGE_S3_URL=https://<account>.r2.cloudflarestorage.com/photos   # Cloudflare R2, with the region `auto`
UMBER_STORAGE_S3_URL=http://minio.internal:9000/photos/stub              # one that Supabase's storage-api has filled
```

- Files are named `<bucket>/<name>/<version>` there, as storage-api names them below its tenant, `stub` where it serves one project. To take such a bucket over, name the tenant as the folder.
- The key pair needs `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject` and `s3:AbortMultipartUpload` on the folder and `s3:ListBucket` on the bucket, without which Amazon does not say that a file is missing, and the bucket SHOULD be closed to everybody else: policies are asked here, not there.
- Files come and go through this server, which clients see no more of the bucket than that. A file is in `UMBER_STORAGE_DIR` until it is whole, and answered for once it is in the bucket. That directory needs room for uploads under way, and unfinished resumable ones still belong to one server.
- Files that are there already are not moved: copy the directory before setting the variable, all but its folders that begin with a dot, with `aws s3 sync "$UMBER_STORAGE_DIR" s3://photos --exclude ".*"`.
- A server that stops at the wrong moment may leave a file in the bucket that no object has, or half of one. The bucket SHOULD have a rule that ends unfinished uploads after a day.
- What a file is, such as its type, is in the database only. A storage-api that takes the bucket over again serves what was written here meanwhile as `binary/octet-stream`.
- An address with `https` needs the system's CA certificates.

## Schema over HTTP

`/pg` describes the database to whoever has a secret key, as postgres-meta does for Supabase: tables, functions with their source, policies, roles and settings. It runs no SQL and changes nothing. A secret has no place in a function's body: any role can read those in PostgreSQL.

With `UMBER_META_DATABASE_URL` it does both, as that login. A secret key is then worth as much as the login's password. The login SHOULD own the application's tables and have no other rights. It MUST NOT be a superuser where others can reach the server, since a superuser can also run programs on the database's machine. SQL that comes this way is not logged here; what PostgreSQL logs is its own setting. It may take 55 seconds unless its caller sets another limit, is ended when they leave, and five run at once. Ending one takes the login another connection, so a limit on those SHOULD be above five; without a time limit (`statementTimeoutSecs=0`) one MAY outlive a server that stops.

## Dashboard

`UMBER_STUDIO=true` serves a page at `/studio/` for tables and their rows, users, files, functions, webhooks, the audit log and what the server runs with. Where [Schema over HTTP](#schema-over-http) allows SQL, it has that too, makes tables, policies and webhooks, and shows jobs, queues and what webhooks were answered. It asks for a secret key, which stays in the browser's tab until that closes, and can do no more than that key can by itself.

- The page is the same for everybody and holds nothing of the project. What it shows it asks the services for.
- An application's own pages on the same address can read what the tab keeps. Whoever does not trust them SHOULD open the dashboard at another address of the server.
- Where only some people should reach it, let the proxy in front keep others from `/studio` and `/pg`.
- Jobs, queues and answers are shown as far as the login of `UMBER_META_DATABASE_URL` has rights to them. One that is no superuser sees its own jobs, and the queues it made or was granted; it needs, once:

```sql
grant usage on schema cron, net, supabase_functions, pgmq to app_owner;
grant execute on function cron.alter_job to app_owner;
grant select on net._http_response, net.http_request_queue, supabase_functions.hooks to app_owner;
grant create on schema pgmq to app_owner;
grant select, insert, delete on pgmq.meta to app_owner;
```

- It makes tables where that login may, after `grant create on schema public to app_owner` for instance, and changes those that are its own.
- It shows the rows of the schemas in `UMBER_SCHEMAS`, whatever `pgrst.db_schemas` says.
- For a queue that somebody else made, `orders` for instance, it needs `select` on the table `pgmq.q_orders` and on the sequence `pgmq.q_orders_msg_id_seq` to look into it. Without either the queue is listed by its name alone.

## Types

```bash
umber gen types typescript --schema public | npx prettier --parser typescript > database.types.ts
```

`go`, `python` and `swift` come as they should be kept; `--swift-access-control public` makes Swift's public.

It reads the database `ADMIN_DATABASE_URL` names, and the schemas in `UMBER_SCHEMAS` unless told others.

## Broadcasts from the database

`realtime.send` and `realtime.broadcast_changes` work with any `wal_level`. What it costs that the server is told of them, on PostgreSQL 18 with 3 ms to a flush, one row and one broadcast to a commit:

| Clients writing | Nobody in a channel | Somebody in a channel | If every commit sent a `notify` |
| ---: | ---: | ---: | ---: |
| 16 | 5,000/s | 5,000/s | 325/s |
| 64 | 19,800/s | 19,600/s | 328/s |

- The server is woken by `notify` only when it sleeps, after a tenth of a second without a broadcast, so commits wait for each other only then. While it is awake it looks for itself, a hundred times a second and at the slowest five, also for as long as a transaction that has broadcast stays open.
- It keeps one more database connection while anybody has a channel open. A pooler in transaction mode will not do for `DATABASE_URL`.
- A second server on the same database looks for itself all the time, since only one can be woken.

## Changes to tables

`postgres_changes` needs one setting, which takes a restart: `alter system set wal_level = logical`. Without it such channels are refused and say so; the rest works. A migration says what can be watched: `alter publication supabase_realtime add table public.tasks`.

- While somebody watches, each server has two more connections and one temporary replication slot; else neither. `max_replication_slots`, 10 unless set, MUST leave room for them.
- The slot ends with its connection, so a server that is gone, or a failover, leaves nothing behind that keeps WAL. A transaction that stays open does while somebody watches, up to `UMBER_REALTIME_MAX_WAL`. PostgreSQL's own `max_slot_wal_keep_size` bounds every slot, others' too.
- A slot begins once every transaction that was writing has ended, in any database of the cluster. Until then clients hear no `Subscribed to PostgreSQL`.
- PostgreSQL reads all it writes for it, other databases' and unwatched tables' too. With `replica identity full` it also writes each row twice.
- On one core of PostgreSQL 17: nothing measurable while no change comes; with 400 commits a second 10 %, whether one client watches or 1000 with filters, who hear of it after 15 to 25 ms at the median. Policies are asked for each change and client that it passes the filters of: 1000 clients and 100 changes a second take the whole core, and a quarter of a second. A filter costs far less than a policy that says the same, so watch with both.
- A policy has 4 seconds for what a client is to be told of up to 100 changes, and 1 second to wait for a lock. Whoever's takes longer is told that they may have missed changes.
- `drop database … with (force)` fails while somebody watches.

## Requests and jobs of the database

`net.http_get` and its like, database webhooks and `cron.schedule` work as on Supabase, and this server does what they ask. One of several servers on a database takes each request and each run of a job. Until there is a job or a request, nothing is polled.

- **Requests come from this server's place in the network**, and reach what it reaches: services on its loopback, the private network. `anon` and `authenticated` may call `net.http_*`, as Supabase has it, though only through a function an application gives them, since the schema is not exposed. Two ways to narrow that, both of which last:
  - `UMBER_NET_PRIVATE_ADDRESSES=false` refuses this machine and private networks. The address is checked as it is connected to, so neither a name nor a redirect gets around it. Webhooks then need public addresses.
  - `revoke execute on function net.http_get(text, jsonb, jsonb, integer) from anon, authenticated;` and so on.
- A request that was taken when the server is killed is not sent again. At a time it takes a hundred, and no more than 16 MiB to send unless one alone is larger.
- A job runs with its owner's rights. The server runs it over a login that has none, `umber_cron`, whose password `migrate` sets with the others'. Each run takes a connection, eight at a time; one that gets none for half a minute is noted as failed.
- Whoever may use the schema `cron` cannot run or change others' jobs, but can keep them waiting: by taking all eight places, or by locking `cron.job`.
- A copy of a database runs the jobs of the original, once a server is there for it. Unschedule them, or set `active` to false with `cron.alter_job`.
- `cron.job_run_details` only grows. A job of its own can clear it: `delete from cron.job_run_details where end_time < now() - interval '7 days'`.
- Times are in UTC, by the database's clock.

## Extensions

What `pg_net`, `pg_cron`, `pgmq`, `supabase_vault`, `pg_graphql` and `pgjwt` do is here without them. PostgreSQL brings `pgcrypto`, `uuid-ossp`, `pg_trgm`, `citext`, `hstore`, `unaccent` and some more, in `postgresql-contrib` where that is a package of its own. For any other, `migrate` stops at `create extension` and says that it is not available: PostgreSQL has to have it first.

- `vector`: the image `pgvector/pgvector:pg17` in place of `postgres:17`, with nothing else to change. Vector buckets need it, in 0.7 or later, and add it to the database with the first index.
- `postgis`: `postgis/postgis:17-3.5`.
- Several of them, on `postgres:17` or on Debian and Ubuntu with [PostgreSQL's packages](https://wiki.postgresql.org/wiki/Apt):

  ```dockerfile
  FROM postgres:17
  RUN apt-get update && apt-get install -y postgresql-17-pgvector postgresql-17-postgis-3 && rm -rf /var/lib/apt/lists/*
  ```

- Managed PostgreSQL has a list of its own.
- Supabase's image, `supabase/postgres`, has them all, but not without Supabase's other services: its `auth` schema is an old one that GoTrue is to bring up to date.

## Connections

The server logs in as `authenticator`, `supabase_auth_admin` and, for jobs, `umber_cron`, all at the address in `DATABASE_URL`. It keeps one connection to be told of changes, and takes others as they are needed: up to `UMBER_MAX_CONNECTIONS` for each of the first two, one for each job that runs, one while anybody has a channel open and two more while anybody watches a table. `/pg` takes up to five as the login of `UMBER_META_DATABASE_URL`.

A connection pooler in between MUST keep a connection with its client for the whole session: PgBouncer's `session` mode, or Supavisor on port 5432. In `transaction` mode notices do not arrive, so neither schema changes, requests nor jobs are noticed. PgBouncer also has to know all three logins.

A function in a migration that is `security definer` runs as whoever ran `migrate`, a superuser. It SHOULD say `set search_path = pg_catalog, pg_temp`: with an empty path a caller's own temporary types come first, and may do as they like with its rights.

## Several servers

Any number of servers may use one database, behind whatever spreads requests over them. All MUST have the same variables, but for their addresses, and:

- Object contents in a place that all reach: [a bucket](#files-in-a-bucket). Two processes MUST NOT use one `UMBER_STORAGE_DIR`.
- `UMBER_REALTIME_SHARED=true`, or a client's broadcasts and presence reach only those on its own server. What the database broadcasts and changes to tables reach all without it.
- A request about an unfinished resumable or multipart upload MUST go to the server where that began, so whatever is in front SHOULD keep a client with one server, by its address for example.
- Limits count for each server: requests from an address, connections, messages, unfinished uploads. So do `UMBER_MAX_CONNECTIONS` and what else [Connections](#connections) says.

Channels are shared by notifications of the database, over one more connection for each server:

- Every server hears of everything, so more servers hold more clients, but do not carry more messages. It adds a trip to the database and back before a message reaches the clients of another server.
- Who loses the database is told of no broadcasts from other servers meanwhile, nor they of its own; who is present is told anew. A server that crashed is noticed after 20 seconds, and until then its clients count as present.
- The channel's name comes from the project's secret. Anybody who may log in to the database can listen to and speak on a channel they know the name of, private topics too. A superuser can find it out, a member of `pg_monitor` or `pg_read_all_stats`, and who reads a log of PostgreSQL's statements.

## Keys

- To rotate an API key, add the new one to the list, move clients over, remove the old one. Of S3 pairs there is one, so its clients change with it.
- To rotate the JWT secret, move it to `UMBER_PREVIOUS_JWT_SECRETS` and set a new one. Sessions and storage links signed before stay valid until they expire; then drop it.
- `UMBER_JWT_KEYS` lets anybody verify a session without asking the server, as `getClaims()` and Edge Functions then do. `umber keys signing` prints a list with one key for ES256; it is what `supabase gen signing-key` writes, and those for RS256 work too. RS512 and EdDSA are for others than auth-js, whose `getClaims()` throws for them. Keep it in a file only the server reads. The JWT secret is still needed.
- To rotate a signing key without anybody being refused:
  1. Add the new one with `"key_ops": ["verify"]` and restart. Wait ten minutes, until nobody has an older list of public keys.
  2. Give the new one `["sign", "verify"]` and the old one `["verify"]`, and restart. Wait an hour (`UMBER_JWT_EXPIRY`), until every client has refreshed.
  3. Drop the old one and restart.
- To stop using signing keys, do steps 2 and 3 with the JWT secret as the new key: `{"kty": "oct", "alg": "HS256", "kid": "secret", "k": "…"}`, where `k` is what `printf %s "$UMBER_JWT_SECRET" | base64 -w0 | tr '+/' '-_' | tr -d =` prints. In step 3, unset `UMBER_JWT_KEYS`.
- A key that is dropped at once, because somebody else has it, takes its access tokens with it. supabase-js refreshes by the clock, not because it is refused: whoever is signed in is refused everywhere until then, up to an hour, unless the application calls `refreshSession()`.
- `UMBER_ENCRYPTION_KEYS` keeps the secrets of authenticators, and of providers added while it runs, from whoever gets hold of the database or a backup. A key is 32 random bytes: `openssl rand -base64 32 | tr '+/' '-_' | tr -d =`, under an id of your choice. The first in the list seals, all of them open, and a secret sealed with another is sealed anew when it is next used. Without its key an authenticator is lost and a provider needs its secret again, so keep the keys, but not with the backup. They are GoTrue's `GOTRUE_SECURITY_DB_ENCRYPTION_…` keys.

- The same keys open the vault (`vault.create_secret`, `vault.decrypted_secrets`), by way of others derived from them. The server gives those to its own connections, by a way that no log shows. Whoever can run SQL there could read them, but not the sealed secrets without the rights to those. Without the variable nothing is kept there. The vault needs `pgcrypto` in the schema `extensions`; `migrate` says so where it is in another. After a change of keys, `vault.update_secret` seals a secret with the first; what is left with an old one no longer opens once that is removed. A migration that creates a secret has it in plain text, and so has the ledger of migrations in the database.

## Backup, restart, rollback

- State is the database and `UMBER_STORAGE_DIR`, or the bucket in its place. A backup of one without the other loses files or leaves rows without them; copy the database first.
- The process keeps nothing of its own but Realtime's channels. Stopping it finishes the requests under way and closes WebSockets, whose clients join again by themselves; sessions, links and files are there when it is back.
- To roll back a release, run the older binary: `migrate` only ever adds.

## Moving from Supabase

`scripts/import-from-supabase.sh` copies users, sessions, the applications they let in, buckets, files and the application's rows from a self-hosted or local Supabase, which it only reads. The audit log stays behind:

1. Prepare the new database: `umber migrate` with the application's migrations.
2. Stop writes to the old one, and run the script; its head lists the variables.
3. Give the server Supabase's JWT secret and the same API keys, so that storage links already out keep working and clients change only the URL, or nothing if the address moves too.

Jobs that were scheduled by hand rather than in a migration are to be scheduled again, and secrets in the vault to be put there again; neither is copied, nor are messages in queues.

What people notice: with a project that signs sessions with an asymmetric key, as new ones do, an access token from before is refused until the client refreshes it, at the latest after an hour; to spare them that, put the project's public keys, from its `/auth/v1/.well-known/jwks.json`, beside your own in `UMBER_JWT_KEYS`. Refresh tokens carry over. Passwords do too, also those that were imported as Argon2 or Firebase's scrypt. Authenticators do; if the old project encrypted their secrets, give the server its keys in `UMBER_ENCRYPTION_KEYS`. Phones as a second factor carry over once text messages are set up. Passkeys and security keys do as long as the web app keeps its domain.

Whoever signed in with a provider there goes on doing so. For somebody who had a password or a mailed link, "Sign in with …" for the first time is refused here until their address is shown to be theirs; see [Providers](#providers). `TRUST_CONFIRMED_ADDRESSES=1` takes the old project's word for those it confirmed after sending a mail; for a database taken over in place, `psql -f scripts/trust-confirmed-addresses.sql` does the same. The rows do not tell these cases from an opened mail, and each lets whoever holds the account share it with the owner of the address:

- an address an administrator's call gave an account without confirming it (`updateUserById(id, { email })`), before GoTrue 2.196;
- a guest who took an address, or somebody who signed up with an invited one, while the project asked for no mail;
- somebody who was sent a mail but let in without opening it, by hand in SQL or because the project stopped asking.

If none of that was ever so in your project, it is safe.

To go back, point clients at the old address again; what was written since stays behind. Until then nothing there has changed.
