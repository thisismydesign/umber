use std::cell::Cell;
use std::collections::HashMap;

use umber::{Chain, Config, ConfigError};

use crate::factors::Log;

const REQUIRED: [(&str, &str); 4] = [
    ("DATABASE_URL", "postgres://authenticator:pw@db:5432/app"),
    ("UMBER_JWT_SECRET", "a-secret-for-tests-that-is-long-enough"),
    ("UMBER_PUBLISHABLE_KEYS", "sb_publishable_a"),
    ("UMBER_SECRET_KEYS", "sb_secret_a, sb_secret_b"),
];

fn read(extra: &[(&str, &str)]) -> Result<Config, ConfigError> {
    let vars: HashMap<_, _> = REQUIRED.iter().chain(extra).copied().collect();
    Config::from_vars(|name| vars.get(name).map(|value| value.to_string()))
}

fn error(extra: &[(&str, &str)]) -> String {
    read(extra).map(drop).unwrap_err().to_string()
}

#[test]
fn needs_only_a_database_a_secret_and_keys() {
    let config = read(&[]).ok().unwrap();
    assert_eq!(config.secret_keys, ["sb_secret_a", "sb_secret_b"]);
    assert_eq!(config.max_rows, Some(1000));
    assert_eq!(
        config.database_url_as("supabase_auth_admin"),
        "postgres://supabase_auth_admin:pw@db:5432/app"
    );
    for (name, _) in REQUIRED {
        assert_eq!(error(&[(name, " ")]), format!("{name} is required"));
    }
    let missing = Config::from_env().map(drop).unwrap_err();
    assert_eq!(missing, ConfigError::Missing("DATABASE_URL"));
}

#[test]
fn reads_keys_and_hooks() {
    let keys = umber::generate_signing_key();
    let hook = ("UMBER_HOOK_SEND_EMAIL", "pg-functions://postgres/public/send");
    let config = read(&[("UMBER_JWT_KEYS", &keys), hook, ("UMBER_MAIL_AUTOCONFIRM", "true")]);
    let refused = error(&[hook, ("UMBER_MAIL_TEMPLATES", ".")]);
    assert!(refused.ends_with("a hook sends the mail, so there is nothing to replace"));
    // It sends without a server, and otherwise mail is what it always is.
    assert!(config.ok().unwrap().mail.unwrap().autoconfirm);
    let error = error(&[("UMBER_JWT_KEYS", "/no/such/file")]);
    let expected = "UMBER_JWT_KEYS: neither JSON nor a file that can be read: entity not found";
    assert_eq!(error, expected);
}

#[test]
fn reads_every_variable() {
    let config = read(&[
        ("UMBER_PUBLIC_URL", "https://api.example/"),
        ("UMBER_SITE_URL", "https://app.example/"),
        ("UMBER_REDIRECT_URLS", "https://a.example/*, https://b.example"),
        ("UMBER_PREVIOUS_JWT_SECRETS", "the-secret-before-this-one-was-as-long"),
        ("UMBER_SCHEMAS", "api,public"),
        ("UMBER_STORAGE_DIR", "/srv/files"),
        ("UMBER_STUDIO", "true"),
        ("UMBER_META_DATABASE_URL", "postgres://owner:x@db/app"),
        ("UMBER_FUNCTIONS", "prices=http://127.0.0.1:9000/"),
        ("UMBER_MAX_ROWS", "0"),
        ("UMBER_MAX_CONNECTIONS", "3"),
        ("UMBER_SHUTDOWN_GRACE", "4"),
        ("UMBER_JWT_EXPIRY", "60"),
        ("UMBER_REFRESH_REUSE_INTERVAL", "5"),
        ("UMBER_OTP_EXPIRY", "120"),
        ("UMBER_MIN_PASSWORD_LENGTH", "12"),
        ("UMBER_ENABLE_SIGNUP", "true"),
        ("UMBER_ENABLE_MANUAL_LINKING", "true"),
        ("UMBER_MFA_PHONE_ENROLL", "true"),
        ("UMBER_MFA_PHONE_VERIFY", "true"),
        ("UMBER_AUTH_RATE_LIMIT", "7"),
        ("UMBER_TRUST_FORWARDED_FOR", "true"),
        ("UMBER_FILE_SIZE_LIMIT", "1024"),
        ("UMBER_RESUMABLE_EXPIRY", "60"),
        ("UMBER_RESUMABLE_LIMIT", "4096"),
        ("UMBER_NET_PRIVATE_ADDRESSES", "false"),
        ("UMBER_S3_ACCESS_KEY_ID", "id"),
        ("UMBER_S3_SECRET_ACCESS_KEY", "secret"),
        ("UMBER_S3_REGION", "eu-west-1"),
        ("UMBER_REALTIME_MAX_CONNECTIONS", "8"),
        ("UMBER_REALTIME_MAX_EVENTS", "9"),
        ("UMBER_REALTIME_MAX_MESSAGE_SIZE", "10"),
        ("UMBER_REALTIME_MAX_WAL", "11"),
        ("UMBER_REALTIME_PERSIST", "true"),
        ("UMBER_OTP_LENGTH", "8"),
        ("UMBER_ENABLE_ANONYMOUS", "true"),
        ("UMBER_ANONYMOUS_RATE_LIMIT", "11"),
        ("UMBER_SECURE_PASSWORD_CHANGE", "true"),
        ("UMBER_REQUIRE_CURRENT_PASSWORD", "true"),
        ("UMBER_MFA_TOTP_ENROLL", "false"),
        ("UMBER_MFA_TOTP_VERIFY", "false"),
        ("UMBER_MFA_MAX_FACTORS", "2"),
        ("UMBER_MFA_WEBAUTHN_ENROLL", "true"),
        ("UMBER_MFA_WEBAUTHN_VERIFY", "true"),
        ("UMBER_ENABLE_PASSKEYS", "true"),
        ("UMBER_MAX_PASSKEYS", "3"),
        ("UMBER_WEBAUTHN_RP_ID", "example"),
        ("UMBER_WEBAUTHN_RP_NAME", "App"),
        ("UMBER_WEBAUTHN_RP_ORIGINS", "https://app.example,https://example"),
        ("UMBER_WALLETS", "ethereum, solana"),
        ("UMBER_ENCRYPTION_KEYS", "a=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8,"),
    ])
    .ok()
    .unwrap();
    assert_eq!(config.public_url, "https://api.example");
    assert_eq!(config.site_url, "https://app.example");
    assert_eq!(config.redirect_urls.len(), 2);
    assert_eq!(config.previous_jwt_secrets.len(), 1);
    assert_eq!(config.schemas, ["api", "public"]);
    assert_eq!(config.storage_dir.to_str(), Some("/srv/files"));
    assert!(config.studio);
    assert_eq!(config.meta_database_url.unwrap().username(), "owner");
    assert_eq!(config.function_upstreams["prices"], "http://127.0.0.1:9000");
    assert_eq!(config.max_rows, None);
    assert_eq!((config.max_connections, config.jwt_expiry), (3, 60));
    assert_eq!(config.shutdown_grace, 4);
    assert_eq!((config.refresh_reuse_interval, config.otp_expiry), (5, 120));
    assert_eq!((config.min_password_length, config.auth_rate_limit), (12, 7));
    assert!(config.enable_signup && config.enable_manual_linking && config.trust_forwarded_for);
    assert_eq!(config.file_size_limit, 1024);
    assert_eq!((config.resumable_expiry, config.resumable_limit), (60, 4096));
    assert!(!config.net_private_addresses);
    let key = config.s3_key.unwrap();
    assert_eq!((&*key.id, &*key.secret, &*config.s3_region), ("id", "secret", "eu-west-1"));
    for [one, other] in
        [["ACCESS_KEY_ID", "SECRET_ACCESS_KEY"], ["SECRET_ACCESS_KEY", "ACCESS_KEY_ID"]]
    {
        let alone = error(&[(&format!("UMBER_S3_{one}"), "x")]);
        assert_eq!(alone, format!("UMBER_S3_{other} is required"));
    }
    assert_eq!((config.realtime_max_connections, config.realtime_max_events), (8, 9));
    assert_eq!((config.realtime_max_message_size, config.realtime_max_wal), (10, 11));
    assert_eq!((config.otp_length, config.anonymous_rate_limit), (8, 11));
    assert!(config.enable_anonymous && config.secure_password_change);
    assert!(config.require_current_password && config.realtime_persist);
    assert!(!config.mfa_totp_enroll && !config.mfa_totp_verify);
    assert_eq!((config.mfa_max_factors, config.max_passkeys), (2, 3));
    assert!(config.mfa_webauthn_enroll && config.mfa_webauthn_verify && config.enable_passkeys);
    let party = config.relying_party.unwrap();
    assert_eq!((party.id.as_str(), party.name.as_str()), ("example", "App"));
    assert_eq!(party.origins, ["https://app.example", "https://example"]);
    assert_eq!(config.wallets, [Chain::Ethereum, Chain::Solana]);
    assert!(config.mail.is_none());
}

const SMTP: (&str, &str) = ("UMBER_SMTP_URL", "smtps://ada%40x:p%2Fw@smtp.example");
const FROM: (&str, &str) = ("UMBER_MAIL_FROM", "An App <noreply@app.example>");

#[test]
fn reads_how_mail_is_sent() {
    let mail = read(&[SMTP, FROM]).ok().unwrap().mail.unwrap();
    assert_eq!((mail.autoconfirm, mail.frequency, mail.rate_limit), (false, 60, 30));
    assert!(mail.double_confirm);
    let templates = tempfile::tempdir().unwrap();
    std::fs::write(templates.path().join("invite.html"), "{{ .Token }}").unwrap();
    let directory = templates.path().to_str().unwrap();
    let all = [
        ("UMBER_SMTP_URL", "smtp://smtp.example:25"),
        FROM,
        ("UMBER_MAIL_AUTOCONFIRM", "true"),
        ("UMBER_MAIL_DOUBLE_CONFIRM", "false"),
        ("UMBER_MAIL_FREQUENCY", "5"),
        ("UMBER_MAIL_RATE_LIMIT", "0"),
        ("UMBER_MAIL_NOTIFICATIONS", "email_changed, password_changed"),
        ("UMBER_MAIL_TEMPLATES", directory),
    ];
    let mail = read(&all).ok().unwrap().mail.unwrap();
    assert_eq!((mail.autoconfirm, mail.frequency, mail.rate_limit), (true, 5, 0));
    assert!(!mail.double_confirm);

    for (name, contents, message) in [
        ("invite.html", "{{ .Tken }}", "invite.html: cannot read {{ .Tken }}"),
        ("invite.subject.txt", "{{ .Token", "invite.subject.txt: {{ without }}"),
        ("invite.txt", "", "want <name>.html or <name>.subject.txt"),
        ("welcome.html", "", "there is no such mail"),
    ] {
        let path = templates.path().join(name);
        std::fs::write(&path, contents).unwrap();
        assert!(error(&all).contains(message), "{name}: {}", error(&all));
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn says_what_is_wrong_with_a_value() {
    for (name, value, message) in [
        ("DATABASE_URL", "nope", "relative URL"),
        ("DATABASE_URL", "mysql://db/app", "want postgres://"),
        ("DATABASE_URL", "postgres:///app", "want postgres://"),
        ("UMBER_JWT_SECRET", "short", "at least 32 characters"),
        ("UMBER_PREVIOUS_JWT_SECRETS", "short", "at least 32"),
        ("UMBER_SECRET_KEYS", ",", "UMBER_SECRET_KEYS is required"),
        ("UMBER_SECRET_KEYS", "sb_publishable_a", "cannot be both"),
        ("UMBER_SCHEMAS", ",", "UMBER_SCHEMAS is required"),
        ("UMBER_PUBLIC_URL", "api.example", "relative URL"),
        ("UMBER_SITE_URL", "ftp://app.example", "want an http or https URL"),
        ("UMBER_REDIRECT_URLS", "https://a.example*", "after the host's slash"),
        ("UMBER_REDIRECT_URLS", "a.example/*", "want a URL"),
        ("UMBER_FUNCTIONS", "prices", "want name=url"),
        ("UMBER_FUNCTIONS", "prices=ftp://x", "want http://host:port"),
        ("UMBER_META_DATABASE_URL", "http://db", "want postgres://"),
        ("UMBER_MAX_ROWS", "many", "invalid digit"),
        ("UMBER_ENABLE_SIGNUP", "yes", "`true` or `false`"),
        ("UMBER_OTP_LENGTH", "4", "want 6 to 10"),
        ("UMBER_WALLETS", "bitcoin", "want ethereum or solana"),
        ("UMBER_ENCRYPTION_KEYS", "AAEC", "entry 1: want id=key, the key 32 bytes in base64url"),
        ("UMBER_ENCRYPTION_KEYS", "a=AAEC", "entry 1: want id=key"),
        ("UMBER_SMTP_URL", "smtp://smtp.example", "UMBER_MAIL_FROM is required"),
        ("UMBER_MAIL_AUTOCONFIRM", "false", "needs UMBER_SMTP_URL"),
    ] {
        let error = error(&[(name, value)]);
        assert!(error.contains(message), "{name}={value}: {error}");
    }
}

#[test]
fn has_no_passkeys_where_browsers_have_none() {
    let site = ("UMBER_SITE_URL", "http://127.0.0.1:3000");
    assert!(read(&[site]).is_ok());
    for name in ["ENABLE_PASSKEYS", "MFA_WEBAUTHN_ENROLL", "MFA_WEBAUTHN_VERIFY"] {
        let error = error(&[site, (&format!("UMBER_{name}"), "true")]);
        let wanted = "UMBER_WEBAUTHN_RP_ID: want a domain, which an IP address is not";
        assert_eq!(error, wanted);
    }
}

#[test]
fn says_what_is_wrong_with_how_mail_is_sent() {
    for (name, value, message) in [
        ("UMBER_SMTP_URL", "smtp.example", "relative URL"),
        ("UMBER_SMTP_URL", "smtp:x", "want smtp://user:password@host:port"),
        ("UMBER_SMTP_URL", "https://smtp.example", "want smtp:// or smtps://"),
        ("UMBER_SMTP_URL", "smtp://smtp.example?tls=maybe", "want smtp:// or smtps://"),
        ("UMBER_SMTP_URL", "smtps://smtp.example?tls=none", "want smtp:// or smtps://"),
        ("UMBER_MAIL_FROM", "An App", "UMBER_MAIL_FROM: want Name <address>"),
        ("UMBER_MAIL_AUTOCONFIRM", "yes", "`true` or `false`"),
        ("UMBER_MAIL_DOUBLE_CONFIRM", "yes", "`true` or `false`"),
        ("UMBER_MAIL_FREQUENCY", "1m", "invalid digit"),
        ("UMBER_MAIL_RATE_LIMIT", "-1", "invalid digit"),
        (
            "UMBER_MAIL_NOTIFICATIONS",
            "all,deleted",
            "entry 2: want all, or some of password_changed,",
        ),
        ("UMBER_MAIL_TEMPLATES", "/nowhere", "UMBER_MAIL_TEMPLATES: No such file"),
    ] {
        let error = error(&[SMTP, FROM, (name, value)]);
        assert!(error.contains(message), "{name}={value}: {error}");
    }
}

#[test]
fn keeps_keys_out_of_what_it_says() {
    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    for (keys, message) in [
        (format!("{KEY}="), "entry 1: want id=key"),
        // As GoTrue writes them.
        (format!("a={KEY},b:{KEY}="), "entry 2: want id=key"),
        (format!("a:{KEY}"), "entry 1: want id=key"),
        (format!("a={KEY},a={KEY}"), "entry 2 has the id of another"),
    ] {
        let error = error(&[("UMBER_ENCRYPTION_KEYS", &keys)]);
        assert!(error.contains(message) && !error.contains(KEY), "{error}");
    }
}

/// Every variable there is, by what the documentation lists.
fn names() -> Vec<String> {
    let mut names = vec!["DATABASE_URL".to_owned()];
    // Not the end of `…_NUMBER_…`.
    let named = DEPLOY.match_indices("UMBER_").filter(|(at, _)| !DEPLOY[..*at].ends_with('N'));
    for (at, _) in named {
        let name: String =
            DEPLOY[at..].chars().take_while(|c| c.is_ascii_uppercase() || *c == '_').collect();
        // `UMBER_OAUTH_<NAME>_…` is any of those below.
        if !names.contains(&name) && !name.ends_with('_') {
            names.push(name);
        }
    }
    for setting in ["CLIENT_ID", "CLIENT_SECRET", "URL", "EMAIL_OPTIONAL"] {
        names.push(format!("UMBER_OAUTH_GITHUB_{setting}"));
    }
    for hook in ["CUSTOM_ACCESS_TOKEN", "SEND_EMAIL", "SEND_SMS", "AFTER_USER_CREATED"] {
        names.push(format!("UMBER_HOOK_{hook}"));
        names.push(format!("UMBER_HOOK_{hook}_SECRETS"));
    }
    names
}
const DEPLOY: &str = include_str!("../../../../docs/deploy.md");

/// So that the others are looked at.
const WORKING: [(&str, &str); 7] = [
    SMTP,
    FROM,
    ("UMBER_OAUTH_PROVIDERS", "github"),
    ("UMBER_OAUTH_GITHUB_CLIENT_ID", "a"),
    ("UMBER_OAUTH_GITHUB_CLIENT_SECRET", "b"),
    ("UMBER_HOOK_SEND_EMAIL", "https://x.test"),
    ("UMBER_HOOK_SEND_EMAIL_SECRETS", "v1,whsec_aSBhbSBhIHNlY3JldCBmb3IgdGVzdHMgYWxvbmU="),
];

#[test]
fn keeps_the_quotes_somebody_may_run_with_and_says_so() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt().with_writer(move || writer.clone()).finish();
    let _logging = tracing::subscriber::set_default(subscriber);
    let [now, before] =
        ["'a-secret-that-runs-somewhere-today'", "\"the-one-that-was-in-use-before-it\""];
    let config = read(&[
        ("UMBER_JWT_SECRET", now),
        ("UMBER_PREVIOUS_JWT_SECRETS", before),
        ("UMBER_STORAGE_DIR", "'/data'"),
    ]);
    let config = config.ok().unwrap();
    assert_eq!(
        (config.jwt_secret.as_str(), &config.previous_jwt_secrets[..]),
        (now, &[before.to_owned()][..])
    );
    assert_eq!(config.storage_dir, std::path::Path::new("'/data'"));
    let logged = log.text();
    for name in [
        "around UMBER_JWT_SECRET are",
        "around UMBER_PREVIOUS_JWT_SECRETS are",
        "around UMBER_STORAGE_DIR are",
    ] {
        assert_eq!(logged.matches(name).count(), 1, "{logged}");
    }
    assert!(!logged.contains("today") && !logged.contains("before-it"));
}

#[test]
fn never_repeats_what_a_variable_holds() {
    const SECRET: &str = "s3cr3tvalue";
    let names = names();
    assert!(names.len() > 60, "{names:?}");
    let mut refused = 0;
    for name in &names {
        for value in [
            SECRET.to_owned(),
            format!("https://{SECRET}@{SECRET}.test:x/{SECRET}"),
            format!("postgres:///{SECRET}"),
            format!("/{SECRET}/{SECRET}"),
            format!("[{{\"kty\":\"EC\",\"d\":\"{SECRET}\"}}"),
            format!("[{{\"kid\":\"a\",\"kty\":\"EC\",\"alg\":\"{SECRET}\",\"d\":\"{SECRET}\"}}]"),
            format!("a={SECRET},{SECRET},{SECRET}"),
            format!("'{SECRET}'"),
            format!("\"[{SECRET}]\""),
        ] {
            let may = name.contains("_JWT_SECRET") || name == "UMBER_STORAGE_DIR";
            let quoted = value.starts_with(['\'', '"']) && !may;
            let vars: HashMap<_, _> = REQUIRED
                .into_iter()
                .chain(WORKING)
                .chain([(name.as_str(), value.as_str())])
                .collect();
            let asked = Cell::new(false);
            let read = Config::from_vars(|wanted| {
                asked.set(asked.get() || wanted == name);
                vars.get(wanted).map(|value| value.to_string())
            });
            let Err(error) = read.map(drop) else {
                // Some are only read together with another.
                assert!(!quoted || !asked.get(), "{name}={value}");
                continue;
            };
            refused += 1;
            let error = error.to_string();
            assert!(!error.contains(SECRET), "{name}={value}: {error}");
            let named = error == format!("{name}: there are quotes around it; leave them out");
            assert!(!quoted || named, "{name}={value}: {error}");
        }
    }
    assert!(refused > 150, "{refused}");
}

#[test]
fn reads_secrets_of_functions_without_deno() {
    let directory = tempfile::TempDir::new().unwrap();
    let path = directory.path().join("secrets");
    std::fs::write(&path, "MINE=a secret\nSUPABASE_URL=not mine to set\n").unwrap();
    let path = path.to_str().unwrap();
    let config = read(&[("UMBER_FUNCTIONS_ENV_FILE", path)]).ok().unwrap();
    let secrets: Vec<_> = config.function_secrets.iter().collect();
    assert_eq!(secrets, [(&"MINE".to_owned(), &"a secret".to_owned())]);
    let problem = error(&[("UMBER_FUNCTIONS_ENV_FILE", "/nowhere")]);
    assert!(problem.starts_with("UMBER_FUNCTIONS_ENV_FILE: No such file"), "{problem}");
}

#[test]
fn refuses_what_nothing_reads() {
    let of = |extra: &[(&str, &str)]| {
        let all = REQUIRED.iter().chain(extra);
        let all = all.map(|(name, value)| (name.to_string(), value.to_string())).collect();
        Config::from_all_vars(&all).map(drop).map_err(|error| error.to_string())
    };
    let fine = [("UMBER_LISTEN", "x"), ("UMBER_MISSPELT", " "), ("OTHER", "x")];
    assert_eq!(of(&fine), Ok(()));
    let unread = "not a variable of this server, or of no use without another that is not set";
    for name in ["UMBER_MISSPELT", "UMBER_CAPTCHA_URL", "UMBER_FUNCTIONS_IDLE"] {
        assert_eq!(of(&[(name, "x")]), Err(format!("{name}: {unread}")));
    }
    assert_eq!(of(&[("DATABASE_URL", "")]), Err("DATABASE_URL is required".into()));
}
