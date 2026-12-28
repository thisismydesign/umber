//! Signing in with another provider: there and back through the browser, or with an ID token an app got by itself.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Query, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::error::{AuthError, Told};
use super::identities::Whose;
use super::links::{ReturnTo, with_query};
use super::notices::Notice;
use super::oidc::Refused;
use super::pkce::Challenge;
use super::providers::{Kind, OAuthProviders, Provider};
use super::sessions::{Device, Issued, OAUTH};
use super::users::User;
use super::web::Web;
use super::{Auth, Shared, SignedIn};

/// Seconds somebody has to sign in with the provider.
const EXPIRY: f64 = 300.0;

/// What a request says that is for this server, or that this server says to the provider itself.
const OURS: [&str; 15] = [
    "provider",
    "invite_token",
    "scope",
    "scopes",
    "redirect_to",
    "skip_http_redirect",
    "client_id",
    "client_secret",
    "redirect_uri",
    "response_type",
    "response_mode",
    "state",
    "code_challenge",
    "code_challenge_method",
    "code_verifier",
];

type Asked = Query<Vec<(String, String)>>;

/// Somebody who went to a provider, and what they left here.
struct Flow {
    id: Uuid,
    provider: String,
    return_to: String,
    /// Whether the application gets a code to trade, rather than a session.
    code: bool,
    verifier: Option<Uuid>,
    target: Option<Uuid>,
    invitation: Option<String>,
}

impl Flow {
    fn whose(&self) -> Whose<'_> {
        match (self.target, &self.invitation) {
            (Some(account), _) => Whose::Account(account),
            (None, Some(token)) => Whose::Invited(token),
            (None, None) => Whose::TheirOwn,
        }
    }
}

fn found(address: &str) -> Response {
    (StatusCode::FOUND, [(header::LOCATION, address)]).into_response()
}

fn failed(message: &str, problem: &str) -> AuthError {
    tracing::warn!(problem, "{message}");
    AuthError::new(StatusCode::INTERNAL_SERVER_ERROR, "unexpected_failure", message)
}

fn stale(message: &str) -> AuthError {
    AuthError::new(StatusCode::BAD_REQUEST, "bad_oauth_state", message)
}

impl Auth {
    async fn named(&self, name: &str) -> Result<Option<Arc<Provider>>, AuthError> {
        match self.providers.find(name) {
            Some(provider) => Ok(Some(provider.clone())),
            None => self.added(name).await,
        }
    }

    async fn provider(&self, name: &str) -> Result<(Arc<Provider>, Web), AuthError> {
        let found = self.named(&name.to_lowercase()).await?;
        let found = found.filter(|provider| provider.is_enabled());
        let provider = found.ok_or_else(|| {
            AuthError::invalid(format!("Unsupported provider: {name} is not enabled"))
        })?;
        let web = self.web_for(&provider);
        Ok((provider, web))
    }

    fn web_for(&self, provider: &Provider) -> Web {
        match provider.own {
            Some(_) => self.providers.web_for_added(self.private_addresses),
            None => self.providers.web(),
        }
    }

    /// Where `asked` sends the browser, having noted what it comes back to.
    async fn depart(
        &self,
        asked: &[(String, String)],
        return_to: &str,
        target: Option<&SignedIn>,
        device: &Device,
    ) -> Result<String, AuthError> {
        let given = |name: &str| {
            let pair = asked.iter().find(|(known, _)| known == name);
            pair.map(|(_, value)| value.as_str()).unwrap_or_default()
        };
        let (provider, web) = self.provider(given("provider")).await?;
        let web = &web;
        let invitation = Some(given("invite_token")).filter(|token| !token.is_empty());
        if let Some(token) = invitation {
            // The answer tells whether it is one.
            self.limit_verify(device.address)?;
            let mut tx = self.pool.begin().await?;
            let invited = self.open_token(&mut tx, "invite", &[token], None).await?;
            // It is only spent on the way back.
            tx.rollback().await?;
            invited.ok_or_else(|| {
                let message = "User identified by token not found";
                AuthError::new(StatusCode::NOT_FOUND, "user_not_found", message)
            })?;
        }
        let challenge = json!({
            "code_challenge": given("code_challenge"),
            "code_challenge_method": given("code_challenge_method"),
        });
        let challenge = Challenge::read(&challenge)?;
        let secret: [u8; 32] = rand::rng().random();
        let verifier = URL_SAFE_NO_PAD.encode(secret);
        let shown = URL_SAFE_NO_PAD.encode(Sha256::digest(&verifier));
        let state = Uuid::new_v4();
        let (state_text, redirect_uri) = (state.to_string(), format!("{}/callback", self.issuer));
        let mut own = vec![("state", state_text.as_str()), ("redirect_uri", &redirect_uri)];
        if provider.takes_challenge() {
            own.extend([("code_challenge", shown.as_str()), ("code_challenge_method", "S256")]);
        }
        let others = asked.iter().filter(|(name, _)| !OURS.contains(&name.to_lowercase().as_str()));
        let sent = provider.own.iter().flat_map(|own| &own.sends);
        let mut others: Vec<_> = sent.chain(others).cloned().collect();
        for (name, _) in &mut others {
            // WorkOS has a parameter of a name that is ours.
            if name == "workos_provider" {
                *name = "provider".into();
            }
        }
        // None may be there twice.
        let mut seen = HashSet::new();
        others.retain(|(name, _)| seen.insert(name.clone()));
        // The first takes the place of what is asked for by default, the second adds to it.
        let always = others.extract_if(.., |(name, _)| name == "scope").next();
        let scope = match (always, given("scope")) {
            (Some((_, scope)), _) => scope,
            (None, "") => provider.scope(given("scopes")),
            (None, scope) => scope.into(),
        };
        let sent = if provider.kind == Kind::Twitter {
            let back = format!("{redirect_uri}?state={state}");
            provider.request(web, &back).await.map_err(Refused::Silent)
        } else {
            let address = provider.authorize(web, &scope, &others, &own).await;
            address.map(|address| (address, verifier))
        };
        let (address, secret) = sent.map_err(|problem| {
            failed(&format!("Could not reach {}", provider.name), &problem.to_string())
        })?;

        let mut tx = self.pool.begin().await?;
        if let Some(signed_in) = target {
            self.may_still_link(&mut tx, signed_in).await?;
        }
        // Some hold the provider's tokens, for whoever has the code to them, which lasts no longer.
        sqlx::query(
            "with gone as (
               delete from auth.oauth_client_states where created_at < now() - interval '15 minutes'
             )
             delete from auth.flow_state
             where authentication_method = 'oauth' and created_at < now() - interval '15 minutes'",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "with kept as (
               insert into auth.oauth_client_states (id, provider_type, code_verifier, created_at)
               values (gen_random_uuid(), $2, $3, now()) returning id
             )
             insert into auth.flow_state (id, provider_type, authentication_method, auth_code,
               code_challenge, code_challenge_method, referrer, linking_target_id, email_optional,
               oauth_client_state_id, provider_access_token, provider_refresh_token, invite_token, created_at, updated_at)
             select $1, $2, 'oauth', case when $4::text is not null then gen_random_uuid() end,
               $4, $5::auth.code_challenge_method, $6, $7, $8, id, '', '', $9, now(), now() from kept",
        )
        .bind(state)
        .bind(&provider.name)
        .bind(&secret)
        .bind(challenge.as_ref().map(|challenge| challenge.challenge))
        .bind(challenge.as_ref().map(|challenge| &challenge.method))
        .bind(return_to)
        .bind(target.map(|signed_in| signed_in.user.id))
        .bind(provider.email_optional)
        .bind(invitation)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(address)
    }

    async fn flow(&self, state: Option<&String>) -> Result<Flow, AuthError> {
        let missing = "OAuth state parameter missing";
        let state = state.filter(|state| !state.is_empty()).ok_or_else(|| {
            AuthError::new(StatusCode::BAD_REQUEST, "bad_oauth_callback", missing)
        })?;
        let id: Uuid = state.parse().map_err(|_| stale("OAuth state parameter is invalid"))?;
        type Row =
            (String, Option<String>, bool, Option<Uuid>, Option<Uuid>, Option<String>, bool, bool);
        let row: Option<Row> = sqlx::query_as(
            "select provider_type, referrer, code_challenge is not null, oauth_client_state_id,
               linking_target_id, invite_token, user_id is not null,
               created_at < now() - make_interval(secs => $2)
             from auth.flow_state where id = $1 and authentication_method = 'oauth'",
        )
        .bind(id)
        .bind(EXPIRY)
        .fetch_optional(&self.pool)
        .await?;
        let row = row.ok_or_else(|| stale("OAuth state not found or expired"))?;
        let (provider, return_to, code, verifier, target, invitation, used, old) = row;
        if old {
            return Err(stale("OAuth state has expired"));
        }
        if used {
            return Err(used_up());
        }
        let return_to = return_to.unwrap_or_else(|| self.site_url.clone());
        Ok(Flow { id, provider, return_to, code, verifier, target, invitation })
    }

    /// Where the browser goes with what the provider had to say.
    async fn arrive(
        &self,
        flow: &Flow,
        given: &HashMap<String, String>,
        device: &Device,
    ) -> Result<String, AuthError> {
        let (provider, web) = self.provider(&flow.provider).await?;
        let (provider, web) = (&provider, &web);
        let signed = provider.kind == Kind::Twitter;
        let code = given.get(if signed { "oauth_verifier" } else { "code" });
        let code = code.filter(|code| !code.is_empty()).ok_or_else(|| {
            let message = "OAuth callback with missing authorization code missing";
            AuthError::new(StatusCode::BAD_REQUEST, "bad_oauth_callback", message)
        })?;
        // Whoever gets it is the only one who can go on.
        let verifier: Option<String> = sqlx::query_scalar(
            "delete from auth.oauth_client_states where id = $1 returning code_verifier",
        )
        .bind(flow.verifier)
        .fetch_optional(&self.pool)
        .await?;
        let verifier = verifier.ok_or_else(used_up)?;
        let redirect_uri = format!("{}/callback", self.issuer);
        let tokens = if signed {
            let token = given.get("oauth_token").map(String::as_str).unwrap_or_default();
            provider.redeem(web, (token, &verifier), code).await
        } else {
            provider.exchange(web, code, &verifier, &redirect_uri).await
        };
        let tokens = tokens.map_err(|e| failed("Unable to exchange external code", &e))?;
        let profile = provider.profile(web, &tokens).await;
        let message = "Error getting user profile from external provider";
        let mut profile = profile.map_err(|e| failed(message, &e))?;
        if let Some(told) = given.get("user").filter(|_| provider.kind == Kind::Apple) {
            profile.name(told);
        }

        // Gone if its user changed their password meanwhile, perhaps because it was not them who left.
        let over = || stale("OAuth state not found or expired");
        let enter = || self.enter(provider, &profile, flow.whose(), &flow.return_to, device);
        if flow.code {
            let (mut tx, user) = enter().await?;
            let code: Option<String> = sqlx::query_scalar(
                "update auth.flow_state set provider_access_token = $2, provider_refresh_token = $3,
                   user_id = $4, auth_code_issued_at = now(), updated_at = now()
                 where id = $1 returning auth_code",
            )
            .bind(flow.id)
            .bind(&tokens.access)
            .bind(&tokens.refresh)
            .bind(user.id)
            .fetch_optional(&mut *tx)
            .await?;
            let code = code.ok_or_else(over)?;
            tx.commit().await?;
            self.entered(&profile, &user, device).await?;
            self.tell_of_link(provider, flow.target, &user, device).await;
            return Ok(with_query(&flow.return_to, &[("code", code)]));
        }
        let open = || async {
            let (mut tx, user) = enter().await?;
            let ended = sqlx::query("delete from auth.flow_state where id = $1").bind(flow.id);
            if ended.execute(&mut *tx).await?.rows_affected() == 0 {
                return Err(over());
            }
            let issued = self.open_session(&mut tx, &user, OAUTH, device).await?;
            Ok((tx, issued))
        };
        let issued: Issued = self.settle(device, open).await?;
        self.entered(&profile, &issued.user, device).await?;
        self.tell_of_link(provider, flow.target, &issued.user, device).await;
        let mut told = vec![
            ("access_token", issued.access_token),
            ("expires_at", issued.expires_at.to_string()),
            ("expires_in", issued.expires_in.to_string()),
            ("provider_token", tokens.access),
            ("refresh_token", issued.refresh_token),
            ("token_type", "bearer".into()),
        ];
        if !tokens.refresh.is_empty() {
            told.push(("provider_refresh_token", tokens.refresh));
        }
        Ok(in_fragment(&flow.return_to, &told))
    }

    /// Trades an ID token that a provider gave an app for a session.
    pub async fn id_token_grant(
        &self,
        body: &Value,
        headers: &HeaderMap,
        device: Device,
    ) -> Result<Response, AuthError> {
        let given = |field: &str| body[field].as_str().filter(|text| !text.is_empty());
        let token = given("id_token").ok_or_else(|| AuthError::grant("id_token required"))?;
        let name = given("provider").unwrap_or_default();
        let issuer = given("issuer").unwrap_or_default();
        if name.is_empty() && (issuer.is_empty() || given("client_id").is_none()) {
            return Err(AuthError::grant("provider or client_id and issuer required"));
        }
        self.limit(device.address)?;
        let mut target = None;
        if body["link_identity"] == true {
            let signed_in = SignedIn::read(self, headers).await?;
            self.may_link(&signed_in)?;
            target = Some(signed_in);
        }
        let found = match name {
            "" => self.providers.issuing_as(issuer).cloned(),
            _ => self.named(name).await?.filter(|provider| provider.issues_tokens()),
        };
        let off = |message| AuthError::new(StatusCode::BAD_REQUEST, "provider_disabled", message);
        let provider = &found.ok_or_else(|| {
            if OAuthProviders::could_issue(name, issuer) {
                return off(format!("Provider (issuer {issuer:?}) is not enabled"));
            }
            AuthError::invalid(format!("Custom OIDC provider {name:?} not allowed"))
        })?;
        if !provider.is_enabled() {
            return Err(off(format!("Custom provider {name:?} is disabled")));
        }
        let web = &self.web_for(provider);
        let claims = provider.read(web, token, given("access_token")).await;
        let claims = claims.map_err(|refused| match refused {
            Refused::Token(problem) => {
                tracing::info!(problem, "bad ID token");
                AuthError::grant("Bad ID token")
            }
            Refused::Silent(problem) => {
                failed(&format!("Could not reach {}", provider.name), &problem)
            }
            other => AuthError::grant(other.to_string()),
        })?;
        let one_of_many = matches!(provider.kind, Kind::Apple | Kind::Azure);
        if one_of_many && !issuer.is_empty() && claims["iss"] != issuer {
            return Err(AuthError::invalid("Provided issuer does not match ID token issuer"));
        }
        // Facebook does not hash it as the others have the application do.
        let skips = provider.own.as_ref().is_some_and(|own| own.skips_nonce);
        if provider.kind != Kind::Facebook && !skips {
            let hashed = claims["nonce"].as_str().filter(|nonce| !nonce.is_empty());
            match (given("nonce"), hashed) {
                (None, None) => {}
                (Some(nonce), Some(hashed)) => {
                    let digest = Sha256::digest(nonce);
                    let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
                    if digest != hashed {
                        let code = "invalid nonce";
                        return Err(AuthError { code, ..AuthError::grant("Nonces mismatch") });
                    }
                }
                _ => {
                    let message =
                        "Passed nonce and nonce in id_token should either both exist or not.";
                    return Err(AuthError::grant(message));
                }
            }
        }
        let profile = provider.told(claims);
        let account = target.as_ref().map(|signed_in| signed_in.user.id);
        let whose = account.map_or(Whose::TheirOwn, Whose::Account);
        let open = || async {
            let (mut tx, user) =
                self.enter(provider, &profile, whose, &self.site_url, &device).await?;
            if let Some(signed_in) = &target {
                self.may_still_link(&mut tx, signed_in).await?;
            }
            let issued = self.open_session(&mut tx, &user, OAUTH, &device).await?;
            Ok((tx, issued))
        };
        let issued = self.settle(&device, open).await?;
        self.entered(&profile, &issued.user, &device).await?;
        self.tell_of_link(provider, account, &issued.user, &device).await;
        Ok(self.answer(&issued))
    }

    /// Only somebody signed in adds a provider; whoever comes in by one has shown that the address is theirs.
    async fn tell_of_link(
        &self,
        provider: &Provider,
        target: Option<Uuid>,
        user: &User,
        device: &Device,
    ) {
        if target.is_some() {
            let notice = Notice::Linked { provider: &provider.name };
            self.notify(user, &user.email, notice, device).await;
        }
    }
}

fn used_up() -> AuthError {
    let message = "State has already been used";
    AuthError::new(StatusCode::BAD_REQUEST, "flow_state_already_used", message)
}

/// `address` with these where no server on the way sees them.
pub fn in_fragment(address: &str, told: &Told) -> String {
    let mut fragment = url::form_urlencoded::Serializer::new(String::new());
    // Tells the client library whose fragment it is.
    format!("{address}#{}", fragment.extend_pairs(told).append_pair("sb", "").finish())
}

pub async fn authorize(
    State(auth): Shared,
    device: Device,
    ReturnTo(return_to): ReturnTo,
    Query(asked): Asked,
) -> Result<Response, AuthError> {
    Ok(found(&auth.depart(&asked, &return_to, None, &device).await?))
}

/// The same for somebody signed in, who adds a provider to their account.
pub async fn link(
    State(auth): Shared,
    signed_in: SignedIn,
    device: Device,
    ReturnTo(return_to): ReturnTo,
    Query(asked): Asked,
) -> Result<Response, AuthError> {
    auth.may_link(&signed_in)?;
    let url = auth.depart(&asked, &return_to, Some(&signed_in), &device).await?;
    let stays = asked.iter().any(|(name, value)| name == "skip_http_redirect" && value == "true");
    Ok(if stays { Json(json!({ "url": url })).into_response() } else { found(&url) })
}

/// Apple has the browser post what others put in the address.
pub async fn callback(
    State(auth): Shared,
    device: Device,
    method: Method,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Response {
    let query = query.unwrap_or_default();
    let given = if method == Method::POST { &body[..] } else { query.as_bytes() };
    let given: HashMap<String, String> = url::form_urlencoded::parse(given).into_owned().collect();
    let flow = match auth.flow(given.get("state")).await {
        Ok(flow) => flow,
        Err(error) => {
            let address = with_query(&auth.site_url, &error.told());
            return (StatusCode::SEE_OTHER, [(header::LOCATION, address)]).into_response();
        }
    };
    let told = match given.get("error") {
        Some(error) => {
            let why = given.get("error_description").cloned().unwrap_or_default();
            vec![("error", error.clone()), ("error_description", why)]
        }
        None => match auth.arrive(&flow, &given, &device).await {
            Ok(address) => return found(&address),
            Err(error) => error.told(),
        },
    };
    found(&in_fragment(&with_query(&flow.return_to, &told), &told))
}
