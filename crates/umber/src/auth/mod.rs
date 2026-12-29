//! `/auth/v1`: accounts, sessions and one-time tokens, on the schema GoTrue made and can take back.

mod apps;
mod audit;
mod captcha;
mod consent;
mod custom;
mod error;
mod factors;
mod gateways;
mod guesses;
mod hashes;
mod hooks;
mod identities;
mod limiter;
mod links;
mod mail;
mod notices;
mod oauth;
mod oauth1;
mod oidc;
mod pages;
mod passkeys;
mod passwords;
mod pkce;
mod profiles;
mod providers;
mod recovery;
mod requests;
mod rules;
mod sealed;
mod security_keys;
mod sessions;
mod sms;
mod templates;
mod totp;
mod underway;
mod users;
pub mod web;
mod web3;
mod webauthn;

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::Config;
use crate::gateway::ClientAddr;
use crate::jwt::Jwt;
use error::AuthError;
use guesses::Guesses;
use limiter::Limiter;
pub use limiter::network;
use mail::Mailer;
use passwords::{PasswordRules, Passwords};
use sessions::Device;
use users::User;

pub use captcha::Captcha;
pub use consent::ELSEWHERE;
pub use hooks::AuthHooks;
pub use mail::Mail;
pub use notices::AccountNotices;
pub use passwords::LeakedPasswords;
pub use providers::OAuthProviders;
pub use rules::{AuthRules, OAuthServer, RecoveryCodes, SessionRules};
pub use sealed::EncryptionKeys;
pub use sms::Sms;
use sms::Texter;
pub use web3::Chain;
pub use webauthn::RelyingParty;

/// How long attempts to sign in count against an address.
const WINDOW: Duration = Duration::from_secs(300);
const HOUR: Duration = Duration::from_secs(3600);

pub struct Auth {
    /// As `supabase_auth_admin`, the one role that reads the `auth` schema.
    pool: PgPool,
    jwt: Jwt,
    passwords: Passwords,
    limiter: Limiter,
    /// For requests that count apart from the rest.
    limits: Limits,
    /// Codes from an authenticator.
    guesses: Guesses,
    /// Guests an hour, by address.
    guests: Limiter,
    mailer: Option<Mailer>,
    texter: Option<Texter>,
    /// This service's own public address, which its tokens name.
    issuer: String,
    site_url: String,
    redirect_urls: Vec<String>,
    jwt_expiry: u32,
    refresh_reuse_interval: u32,
    otp_expiry: u32,
    otp_length: u32,
    enable_signup: bool,
    enable_anonymous: bool,
    secure_password_change: bool,
    require_current_password: bool,
    totp_enroll: bool,
    totp_verify: bool,
    phone_enroll: bool,
    phone_verify: bool,
    max_factors: u32,
    webauthn_enroll: bool,
    webauthn_verify: bool,
    enable_passkeys: bool,
    max_passkeys: u32,
    party: RelyingParty,
    captcha: Option<Captcha>,
    /// Those refused, by address.
    captchas: Limiter,
    /// Requests of applications to be let in.
    authorizations: Limiter,
    wallets: Vec<Chain>,
    encryption_keys: EncryptionKeys,
    providers: OAuthProviders,
    /// Those added since, in use.
    used: custom::Used,
    /// Whether they may be on private networks.
    private_addresses: bool,
    manual_linking: bool,
    hooks: AuthHooks,
    rules: AuthRules,
}

struct Limits {
    otp: Option<Limiter>,
    verify: Option<Limiter>,
    refresh: Option<Limiter>,
    factor: Option<Limiter>,
    /// None where applications may not enter themselves.
    register: Option<Limiter>,
}

type Shared = State<Arc<Auth>>;

impl Auth {
    pub fn new(config: &Config, pool: PgPool, jwt: Jwt) -> Self {
        let rules = config.auth_rules.clone();
        let apart = |max: Option<u32>, window| max.map(|max| Limiter::new(max, window));
        Self {
            pool,
            jwt,
            passwords: Passwords::new(PasswordRules {
                min_length: config.min_password_length,
                characters: rules.password_characters,
                leaks: rules.leaked_passwords.clone(),
            }),
            limiter: Limiter::new(config.auth_rate_limit, WINDOW),
            limits: Limits {
                otp: apart(rules.otp_rate_limit, WINDOW),
                verify: apart(rules.verify_rate_limit, WINDOW),
                refresh: apart(rules.refresh_rate_limit, WINDOW),
                factor: apart(rules.mfa_rate_limit, Duration::from_secs(60)),
                register: {
                    let server = &rules.oauth_server;
                    let may = server.enabled && server.register;
                    apart(may.then_some(server.register_rate_limit), WINDOW)
                },
            },
            guesses: Guesses::new(),
            guests: Limiter::new(config.anonymous_rate_limit, HOUR),
            mailer: config.mail.clone().map(Mailer::new),
            texter: config.sms.clone().map(Texter::new),
            issuer: format!("{}/auth/v1", config.public_url),
            site_url: config.site_url.clone(),
            redirect_urls: config.redirect_urls.clone(),
            jwt_expiry: config.jwt_expiry,
            refresh_reuse_interval: config.refresh_reuse_interval,
            otp_expiry: config.otp_expiry,
            otp_length: config.otp_length,
            enable_signup: config.enable_signup,
            enable_anonymous: config.enable_anonymous,
            secure_password_change: config.secure_password_change,
            require_current_password: config.require_current_password,
            totp_enroll: config.mfa_totp_enroll,
            totp_verify: config.mfa_totp_verify,
            phone_enroll: config.mfa_phone_enroll,
            phone_verify: config.mfa_phone_verify,
            max_factors: config.mfa_max_factors,
            webauthn_enroll: config.mfa_webauthn_enroll,
            webauthn_verify: config.mfa_webauthn_verify,
            enable_passkeys: config.enable_passkeys,
            max_passkeys: config.max_passkeys,
            party: config.party(),
            captcha: config.captcha.clone(),
            captchas: Limiter::new(config.auth_rate_limit, WINDOW),
            // Most come signed in already, a whole office from one address, and a row is small.
            authorizations: Limiter::new(config.auth_rate_limit.saturating_mul(10), WINDOW),
            wallets: config.wallets.clone(),
            encryption_keys: config.encryption_keys.clone(),
            providers: config.oauth_providers.clone(),
            used: custom::Used::default(),
            private_addresses: config.net_private_addresses,
            manual_linking: config.enable_manual_linking,
            hooks: config.auth_hooks.clone(),
            rules,
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        let mut router = Router::new()
            .route("/signup", post(sessions::sign_up))
            .route("/otp", post(requests::otp))
            .route("/magiclink", post(requests::otp))
            .route("/recover", post(requests::recover))
            .route("/resend", post(requests::resend))
            .route("/token", post(sessions::token))
            .route_layer(from_fn_with_state(self.clone(), captcha::guard))
            .route("/invite", post(requests::invite))
            .route("/admin/generate_link", post(links::generate))
            .route("/reauthenticate", get(requests::reauthenticate))
            .route("/user", get(sessions::read_self).put(sessions::update_self))
            .route("/factors/{id}/challenge", post(factors::challenge))
            .route("/callback", get(oauth::callback).post(oauth::callback))
            .route("/user/identities/{id}", delete(identities::unlink))
            .route(
                "/verify",
                get(links::follow)
                    // Whoever only looks, such as a mail scanner, must not spend the token.
                    .head(async || StatusCode::METHOD_NOT_ALLOWED)
                    .post(links::verify),
            )
            .route(
                "/factors/recovery-codes",
                get(recovery::status).post(recovery::generate).delete(recovery::remove),
            )
            .route("/factors/{id}", delete(factors::unenroll))
            .route("/factors/{id}/verify", post(factors::verify))
            .route_layer(from_fn(requests::to_the_end))
            .route("/authorize", get(oauth::authorize))
            .route("/user/identities/authorize", get(oauth::link))
            .route("/health", get(health))
            .route("/settings", get(settings))
            .route("/.well-known/jwks.json", get(public_keys))
            .route("/logout", post(sessions::logout))
            .route("/admin/users", get(users::list).post(users::create))
            .route("/admin/users/{id}", get(users::read).put(users::update).delete(users::delete))
            .route("/admin/users/{id}/factors", get(factors::list))
            .route(
                "/admin/users/{id}/factors/{factor}",
                delete(factors::delete).put(factors::update),
            )
            .route("/admin/custom-providers", get(custom::list).post(custom::create))
            .route(
                "/admin/custom-providers/{identifier}",
                get(custom::read).put(custom::update).delete(custom::delete),
            )
            .route("/admin/audit", get(audit::list))
            .route("/factors", post(factors::enroll))
            .route("/factors/recovery-codes/regenerate", post(recovery::regenerate))
            .route("/factors/recovery-codes/verify", post(recovery::verify));
        let applications = Router::new()
            .route("/oauth/authorize", get(consent::authorize))
            .route("/oauth/token", post(consent::token))
            .route("/oauth/userinfo", get(consent::userinfo))
            .route("/oauth/clients/register", post(apps::register))
            .route("/oauth/authorizations/{id}", get(consent::details))
            .route("/oauth/authorizations/{id}/consent", post(consent::decide))
            .route("/user/oauth/grants", get(consent::grants).delete(consent::revoke))
            .route("/admin/oauth/clients", get(apps::list).post(apps::create))
            .route(
                "/admin/oauth/clients/{id}",
                get(apps::read).put(apps::update).delete(apps::delete),
            )
            .route("/admin/oauth/clients/{id}/regenerate_secret", post(apps::renew_secret))
            .route("/.well-known/oauth-authorization-server", get(consent::description))
            .route_layer(from_fn_with_state(self.clone(), only_if_enabled));
        router = router
            .merge(applications)
            .route("/.well-known/openid-configuration", get(consent::description));
        for path in ["/sso", "/sso/{*rest}", "/admin/sso/{*rest}"] {
            router = router
                .route(path, any(async || AuthError::unsupported("Single sign-on with SAML")));
        }
        router
            .fallback(async || (StatusCode::NOT_FOUND, "404 page not found\n"))
            .merge(passkeys::router(&self))
            .layer(from_fn(error::as_dated))
            .with_state(self)
    }

    pub fn lets_applications_in(&self) -> bool {
        self.rules.oauth_server.enabled
    }

    fn limit(&self, address: Option<ClientAddr>) -> Result<(), AuthError> {
        within(&self.limiter, address)
    }

    /// For what sends something, or may.
    fn limit_otp(&self, address: Option<ClientAddr>) -> Result<(), AuthError> {
        within(self.limits.otp.as_ref().unwrap_or(&self.limiter), address)
    }

    fn limit_verify(&self, address: Option<ClientAddr>) -> Result<(), AuthError> {
        within(self.limits.verify.as_ref().unwrap_or(&self.limiter), address)
    }

    fn limit_factor(&self, address: Option<ClientAddr>) -> Result<(), AuthError> {
        within(self.limits.factor.as_ref().unwrap_or(&self.limiter), address)
    }
}

/// Of whoever says nothing else. GoTrue keeps the people of each audience apart.
const AUDIENCE: &str = "authenticated";
const OTHERS: &str = "Token audience doesn't match request audience";

async fn only_if_enabled(State(auth): Shared, request: Request, next: Next) -> Response {
    if auth.lets_applications_in() {
        return next.run(request).await;
    }
    let status = StatusCode::NOT_FOUND;
    AuthError::new(status, "feature_disabled", "OAuth server is disabled").into_response()
}

/// Calls from this process carry no address, and are not guesses.
fn within(limiter: &Limiter, address: Option<ClientAddr>) -> Result<(), AuthError> {
    let allowed = address.is_none_or(|from| limiter.allows_from(from.0, Instant::now()));
    allowed.then_some(()).ok_or_else(too_often)
}

fn too_often() -> AuthError {
    let status = StatusCode::TOO_MANY_REQUESTS;
    AuthError::new(status, "over_request_rate_limit", "Request rate limit reached")
}

async fn health() -> Json<Value> {
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"), "name": "Umber", "description": "Auth",
    }))
}

/// None while sessions are signed with the shared secret, which has no public half.
async fn public_keys(State(auth): Shared) -> Response {
    ([(header::CACHE_CONTROL, "public, max-age=600")], Json(auth.jwt.public_keys())).into_response()
}

async fn settings(State(auth): Shared) -> Json<Value> {
    let known = [
        "apple",
        "azure",
        "bitbucket",
        "discord",
        "facebook",
        "figma",
        "fly",
        "github",
        "gitlab",
        "google",
        "kakao",
        "keycloak",
        "linkedin",
        "linkedin_oidc",
        "notion",
        "slack",
        "slack_oidc",
        "snapchat",
        "spotify",
        "twitch",
        "twitter",
        "workos",
        "zoom",
    ];
    let mut external = json!({
        "email": true, "phone": auth.texter.is_some(), "anonymous_users": auth.enable_anonymous,
    });
    for name in known {
        external[name] = json!(false);
    }
    for name in auth.providers.names() {
        external[name] = json!(true);
    }
    Json(json!({
        "external": external,
        "disable_signup": !auth.enable_signup,
        "mailer_autoconfirm": !auth.confirms(),
        "phone_autoconfirm": auth.texter.as_ref().is_some_and(|texter| texter.sms.autoconfirm),
        "sms_provider": auth.texter.as_ref().map_or("", |texter| texter.sms.provider()),
        "saml_enabled": false,
        "passkeys_enabled": auth.enable_passkeys,
    }))
}

/// A JSON body, whatever its content type says; none counts as an empty object.
struct Input(Value);

/// What fields hold, by the same name wherever they are taken. Another type would otherwise count as nothing said.
const TEXTS: [&str; 35] = [
    "access_token",
    "action",
    "aud",
    "auth_code",
    "ban_duration",
    "chain",
    "challenge_id",
    "channel",
    "client_id",
    "client_type",
    "code",
    "code_challenge",
    "code_challenge_method",
    "code_verifier",
    "current_password",
    "email",
    "factor_type",
    "friendly_name",
    "id",
    "id_token",
    "issuer",
    "message",
    "new_email",
    "nonce",
    "password",
    "password_hash",
    "phone",
    "provider",
    "redirect_to",
    "refresh_token",
    "role",
    "signature",
    "token",
    "token_hash",
    "type",
];
const SWITCHES: [&str; 5] =
    ["create_user", "email_confirm", "link_identity", "phone_confirm", "should_soft_delete"];
const OBJECTS: [&str; 5] =
    ["app_metadata", "data", "gotrue_meta_security", "user_metadata", "webauthn"];

fn misread(body: &Value) -> Option<String> {
    let Some(fields) = body.as_object() else {
        return (!body.is_null()).then(|| "want an object".into());
    };
    let wrong = |names: &[&str], fits: fn(&Value) -> bool, what: &str| {
        let given = names.iter().filter_map(|name| Some((name, fields.get(*name)?)));
        let mut wrong = given.filter(|(_, value)| !value.is_null() && !fits(value));
        wrong.next().map(|(name, _)| format!("{name} must be {what}"))
    };
    wrong(&TEXTS, Value::is_string, "a string")
        .or_else(|| wrong(&SWITCHES, Value::is_boolean, "true or false"))
        .or_else(|| wrong(&OBJECTS, Value::is_object, "an object"))
}

impl<S: Send + Sync> FromRequest<S> for Input {
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let body =
            Bytes::from_request(request, state).await.map_err(IntoResponse::into_response)?;
        if body.is_empty() {
            return Ok(Self(json!({})));
        }
        let body: Result<Value, _> = serde_json::from_slice(&body);
        let problem = match &body {
            Ok(body) => misread(body),
            Err(error) => Some(error.to_string()),
        };
        match (body, problem) {
            (Ok(body), None) => Ok(Self(body)),
            (_, problem) => {
                let problem = problem.unwrap_or_default();
                let message = format!("Could not parse request body as JSON: {problem}");
                Err(AuthError::new(StatusCode::BAD_REQUEST, "bad_json", message).into_response())
            }
        }
    }
}

/// The claims of the token a request brings.
fn claims(headers: &HeaderMap, auth: &Auth) -> Result<Value, AuthError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "))
        .ok_or_else(|| {
            let message = "This endpoint requires a valid Bearer token";
            AuthError::new(StatusCode::UNAUTHORIZED, "no_authorization", message)
        })?;
    Ok(auth.jwt.verify(token)?)
}

/// Proof that the request carries a secret key.
struct Admin;

impl FromRequestParts<Arc<Auth>> for Admin {
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, auth: &Arc<Auth>) -> Result<Self, AuthError> {
        // A token that is no good is as little an administrator's as a user's is.
        match claims(&parts.headers, auth)
            .ok()
            .and_then(|claims| claims["role"].as_str().map(str::to_owned))
        {
            Some(role) if role == "service_role" => Ok(Self),
            _ => Err(AuthError::new(StatusCode::FORBIDDEN, "not_admin", "User not allowed")),
        }
    }
}

/// The user behind a request, and the session they are using, which still exists.
struct SignedIn {
    user: User,
    session: Uuid,
    /// Both the session and the token have used a second factor.
    aal2: bool,
}

/// The same, or an application that somebody let in. Whatever takes this instead of [`SignedIn`] MUST be fit for it:
/// it is not they who ask.
struct AnyoneSignedIn {
    user: User,
    session: Uuid,
    aal2: bool,
    tenant: Option<sessions::Tenant>,
}

impl FromRequestParts<Arc<Auth>> for AnyoneSignedIn {
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, auth: &Arc<Auth>) -> Result<Self, AuthError> {
        Self::read(auth, &parts.headers).await
    }
}

impl FromRequestParts<Arc<Auth>> for SignedIn {
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, auth: &Arc<Auth>) -> Result<Self, AuthError> {
        Self::read(auth, &parts.headers).await
    }
}

impl SignedIn {
    async fn read(auth: &Auth, headers: &HeaderMap) -> Result<Self, AuthError> {
        let AnyoneSignedIn { user, session, aal2, tenant } =
            AnyoneSignedIn::read(auth, headers).await?;
        if tenant.is_some() {
            let message = "An application may not do this for somebody";
            return Err(AuthError::new(StatusCode::FORBIDDEN, "no_authorization", message));
        }
        Ok(Self { user, session, aal2 })
    }
}

impl AnyoneSignedIn {
    async fn read(auth: &Auth, headers: &HeaderMap) -> Result<Self, AuthError> {
        let claims = claims(headers, auth)?;
        let id = |claim: &str| claims[claim].as_str().and_then(|id| id.parse::<Uuid>().ok());
        let user = id("sub").ok_or_else(|| {
            let message = "invalid claim: missing sub claim";
            AuthError::new(StatusCode::FORBIDDEN, "bad_jwt", message)
        })?;
        let session = id("session_id").ok_or_else(AuthError::no_session)?;
        let mut db = auth.pool.acquire().await?;
        // Verifying a code raises the session, but not a copy of its token from before.
        let sessions::Alive { aal2, tenant } = sessions::alive(&mut db, session, user).await?;
        let aal2 = aal2 && claims["aal"] == "aal2";
        let user = User::by_id(&mut db, user).await?.ok_or_else(AuthError::no_session)?;
        Ok(Self { user, session, aal2, tenant })
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Device {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let user_agent = parts.headers.get(header::USER_AGENT);
        let asked = parts.headers.get("x-jwt-aud");
        // `fetch` sends a letter beyond ASCII as the one byte Latin-1 has for it.
        let latin = |bytes: &[u8]| bytes.iter().map(|&byte| char::from(byte)).collect();
        let asked = asked.map(HeaderValue::as_bytes);
        let asked =
            asked.map(|asked| String::from_utf8(asked.into()).unwrap_or_else(|_| latin(asked)));
        Ok(Self {
            user_agent: user_agent.and_then(|value| value.to_str().ok()).map(str::to_owned),
            // Whatever it is, never passed over.
            asks_for: asked.filter(|audience| !audience.is_empty()),
            address: parts.extensions.get().copied(),
            ..Self::default()
        })
    }
}
