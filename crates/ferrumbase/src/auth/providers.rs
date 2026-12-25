//! Who else vouches for people, how each is asked, and what it says of them.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use ring::hmac;
use serde_json::{Map, Value, json};
use url::Url;
use uuid::Uuid;

use super::oidc::{Known, Refused};
use super::users::address;
use super::web::Web;
use crate::config::ConfigError;

/// The providers people may sign in with. Holds secrets, so it has no `Debug`.
#[derive(Clone, Default)]
pub struct OAuthProviders {
    all: Vec<Arc<Provider>>,
    web: Option<Web>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Apple,
    Azure,
    Discord,
    Facebook,
    GitHub,
    GitLab,
    Google,
    Keycloak,
    /// Any other that speaks OpenID Connect.
    Oidc,
}

pub struct Provider {
    pub name: String,
    pub kind: Kind,
    /// The first is who this server is to them; ID tokens may be for any, such as a phone's own.
    pub clients: Vec<String>,
    secret: String,
    /// Where people sign in.
    url: String,
    /// Where this server asks about them.
    api: String,
    /// People without an address may sign in too.
    pub email_optional: bool,
    pub(super) known: Mutex<Known>,
}

const NAMES: &str = "FERRUMBASE_OAUTH_PROVIDERS";

impl OAuthProviders {
    /// Reads `FERRUMBASE_OAUTH_PROVIDERS` and what it says about each, over any lookup.
    pub fn from_vars(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let invalid = |problem: String| ConfigError::Invalid(NAMES, problem);
        let var = |name: &str| lookup(name).filter(|value| !value.trim().is_empty());
        let mut all: Vec<Arc<Provider>> = vec![];
        for (index, name) in
            crate::config::list(&var(NAMES).unwrap_or_default()).into_iter().enumerate()
        {
            let same =
                |c: char| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' };
            let prefix = format!("FERRUMBASE_OAUTH_{}", name.chars().map(same).collect::<String>());
            let own = |setting: &str| var(&format!("{prefix}_{setting}"));
            let needed = |setting: &str| {
                own(setting).ok_or_else(|| invalid(format!("{name} needs {prefix}_{setting}")))
            };
            let (kind, url, api) = match name.as_str() {
                "apple" => (Kind::Apple, "https://appleid.apple.com", None),
                "azure" => (Kind::Azure, "https://login.microsoftonline.com/common", None),
                "discord" => (Kind::Discord, "https://discord.com", None),
                "facebook" => {
                    (Kind::Facebook, "https://www.facebook.com", Some("https://graph.facebook.com"))
                }
                "github" => (Kind::GitHub, "https://github.com", Some("https://api.github.com")),
                "gitlab" => (Kind::GitLab, "https://gitlab.com", None),
                "google" => (Kind::Google, "https://accounts.google.com", None),
                "keycloak" => (Kind::Keycloak, "", None),
                _ if name.strip_prefix("custom:").is_some_and(|rest| !rest.is_empty()) => {
                    (Kind::Oidc, "", None)
                }
                _ => {
                    return Err(invalid(format!(
                        "entry {}: want one of apple, azure, discord, facebook, github, gitlab, google, keycloak or custom:<name>",
                        index + 1
                    )));
                }
            };
            let own_url = if url.is_empty() { Some(needed("URL")?) } else { own("URL") };
            let own_url = own_url.map(|url| url.trim().trim_end_matches('/').to_owned());
            let web = |url: &String| {
                Url::parse(url).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
            };
            if own_url.as_ref().is_some_and(|url| !web(url)) {
                return Err(invalid(format!("{prefix}_URL: want an http or https URL")));
            }
            let api = match (&own_url, api) {
                (None, Some(api)) => api.to_owned(),
                (Some(url), Some(_)) if kind == Kind::GitHub => format!("{url}/api/v3"),
                _ => own_url.clone().unwrap_or_else(|| url.into()),
            };
            let email_optional = own("EMAIL_OPTIONAL").unwrap_or_else(|| "false".into());
            let email_optional = email_optional
                .trim()
                .parse()
                .map_err(|e| invalid(format!("{prefix}_EMAIL_OPTIONAL: {e}")))?;
            if all.iter().any(|known| known.name == name) {
                return Err(invalid(format!("{name} is there twice")));
            }
            let clients = crate::config::list(&needed("CLIENT_ID")?);
            if clients.is_empty() {
                return Err(invalid(format!("{prefix}_CLIENT_ID: want at least one")));
            }
            all.push(Arc::new(Provider {
                kind,
                clients,
                secret: needed("CLIENT_SECRET")?,
                url: own_url.unwrap_or_else(|| url.into()),
                api,
                email_optional,
                known: Mutex::default(),
                name,
            }));
        }
        let web = if all.is_empty() { None } else { Some(Web::new()) };
        let web = web.transpose().map_err(|e| invalid(format!("no certificates to trust: {e}")))?;
        Ok(Self { all, web })
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.all.iter().map(|provider| provider.name.as_str())
    }

    pub fn find(&self, name: &str) -> Option<(&Arc<Provider>, &Web)> {
        let name = name.to_lowercase();
        let provider = self.all.iter().find(|provider| provider.name.to_lowercase() == name)?;
        Some((provider, self.web.as_ref()?))
    }
}

impl Provider {
    /// Whoever holds a wallet's key vouches for themselves.
    pub fn web3() -> Self {
        Self {
            name: "web3".into(),
            kind: Kind::Oidc,
            clients: vec![],
            secret: String::new(),
            url: String::new(),
            api: String::new(),
            email_optional: true,
            known: Mutex::default(),
        }
    }
}

/// What a provider gave for a code, for the application to call it with.
pub struct Tokens {
    pub access: String,
    pub refresh: String,
    id: Option<String>,
}

/// An address, and whether the provider vouches for it.
#[derive(Clone)]
pub struct Email {
    pub address: String,
    pub verified: bool,
    primary: bool,
}

/// Somebody, as a provider knows them.
pub struct Profile {
    pub subject: String,
    pub emails: Vec<Email>,
    pub claims: Map<String, Value>,
    /// Who they become here if they are new, however often that is tried.
    pub newcomer: Uuid,
    /// Whether the hook that hears of new people let them in.
    pub welcome: AtomicBool,
}

/// A string, a number as one, or nothing.
fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => String::new(),
    }
}

/// Some send it as text.
fn is_true(value: &Value) -> bool {
    value == true || value == "true" || value == "1"
}

impl Profile {
    /// `claims` as GoTrue has them, where nothing stands for what it leaves out.
    fn new(claims: Value, emails: Vec<(&Value, bool, bool)>) -> Self {
        let mut claims = claims.as_object().cloned().unwrap_or_default();
        claims.retain(|_, claim| !(claim.is_null() || *claim == "" || *claim == json!({})));
        let emails = emails.into_iter().filter_map(|(email, verified, primary)| {
            Some(Email { address: address(email).ok()?, verified, primary })
        });
        let subject = claims.get("sub").map(text).unwrap_or_default();
        let mut profile = Self {
            subject,
            emails: emails.collect(),
            claims,
            newcomer: Uuid::new_v4(),
            welcome: AtomicBool::new(false),
        };
        let email = profile.email().cloned();
        profile.claims.insert(
            "email_verified".into(),
            json!(email.as_ref().is_some_and(|email| email.verified)),
        );
        profile.claims.insert("phone_verified".into(), json!(false));
        if let Some(email) = email {
            profile.claims.insert("email".into(), json!(email.address));
        }
        profile
    }

    pub fn of_wallet(claims: Value) -> Self {
        Self::new(claims, vec![])
    }

    /// The one they would give.
    pub fn email(&self) -> Option<&Email> {
        self.emails.iter().find(|email| email.primary).or(self.emails.last())
    }

    /// Apple tells a name once, through the browser, when somebody first signs in.
    pub fn name(&mut self, told: &str) {
        let told: Value = serde_json::from_str(told).unwrap_or_default();
        let part = |part: &str| text(&told["name"][part]);
        let name = format!("{} {}", part("firstName"), part("lastName"));
        if !name.trim().is_empty() {
            self.claims.insert("name".into(), json!(name.trim()));
            self.claims.insert("full_name".into(), json!(name.trim()));
        }
    }

    /// From the claims of an ID token.
    pub fn of_token(kind: Kind, claims: &Value) -> Self {
        let own = |names: &[&str]| -> Map<String, Value> {
            let own = names.iter().map(|name| ((*name).to_owned(), claims[*name].clone()));
            own.filter(|(_, claim)| !claim.is_null()).collect()
        };
        let (iss, sub, email) = (&claims["iss"], &claims["sub"], &claims["email"]);
        let verified = is_true(&claims["email_verified"]);
        // Some say nothing, since they only give addresses they have checked.
        let trusted = verified || claims["email_verified"].is_null();
        match kind {
            Kind::Google => Self::new(
                json!({
                    "iss": iss, "sub": sub, "provider_id": sub, "name": claims["name"],
                    "full_name": claims["name"], "picture": claims["picture"],
                    "avatar_url": claims["picture"], "custom_claims": own(&["hd"]),
                }),
                vec![(email, verified, true)],
            ),
            Kind::Apple => Self::new(
                json!({
                    "iss": iss, "sub": sub, "provider_id": sub,
                    "custom_claims": own(&["is_private_email", "auth_time", "transfer_sub"]),
                }),
                vec![(email, trusted, true)],
            ),
            Kind::Facebook => Self::new(
                json!({
                    "iss": iss, "sub": sub, "provider_id": sub, "name": claims["name"],
                    "picture": claims["picture"],
                }),
                vec![(email, trusted, true)],
            ),
            Kind::Azure => {
                const KNOWN: [&str; 16] = [
                    "aud",
                    "iss",
                    "iat",
                    "nbf",
                    "exp",
                    "c_hash",
                    "at_hash",
                    "aio",
                    "nonce",
                    "rh",
                    "uti",
                    "jti",
                    "ver",
                    "sub",
                    "name",
                    "preferred_username",
                ];
                let others = claims.as_object().into_iter().flatten();
                let others = others.filter(|(name, _)| !KNOWN.contains(&name.as_str()));
                let others: Map<_, _> =
                    others.map(|(name, claim)| (name.clone(), claim.clone())).collect();
                // Absent, the application takes no addresses whose domain is not the tenant's own.
                let owner = claims.get("xms_edov").is_none_or(is_true);
                Self::new(
                    json!({
                        "iss": iss, "sub": sub, "provider_id": sub, "full_name": claims["name"],
                        "preferred_username": claims["preferred_username"], "custom_claims": others,
                    }),
                    vec![(email, owner && trusted, true)],
                )
            }
            _ => {
                let mut standard = own(&[
                    "iss",
                    "sub",
                    "aud",
                    "iat",
                    "exp",
                    "name",
                    "family_name",
                    "given_name",
                    "middle_name",
                    "nickname",
                    "preferred_username",
                    "profile",
                    "picture",
                    "website",
                    "gender",
                    "birthdate",
                    "zoneinfo",
                    "locale",
                    "updated_at",
                    "phone",
                    "custom_claims",
                    "full_name",
                    "avatar_url",
                    "slug",
                    "provider_id",
                    "user_name",
                ]);
                if claims["aud"].is_string() {
                    standard.insert("aud".into(), json!([claims["aud"]]));
                }
                Self::new(json!(standard), vec![(email, verified, true)])
            }
        }
    }
}

/// Why nobody was signed in, for the log.
type Problem = String;

impl Provider {
    /// Where its discovery document and its tokens say they are from.
    pub fn issued_by(&self) -> String {
        if self.kind == Kind::Azure { format!("{}/v2.0", self.url) } else { self.url.clone() }
    }

    /// Whether it is discovered rather than known.
    fn discovered(&self) -> bool {
        matches!(self.kind, Kind::Apple | Kind::Azure | Kind::Google | Kind::Oidc)
    }

    /// Whether ID tokens of its may be traded for a session.
    pub fn issues_tokens(&self) -> bool {
        self.discovered() || matches!(self.kind, Kind::Facebook | Kind::Keycloak)
    }

    /// Whether it takes a challenge, and holds this server to it.
    pub fn takes_challenge(&self) -> bool {
        !matches!(self.kind, Kind::Apple | Kind::Facebook)
    }

    /// What is asked for, with the `scopes` an application adds.
    pub fn scope(&self, scopes: &str) -> String {
        let mut wanted: Vec<&str> = match self.kind {
            Kind::Apple => vec!["email", "name"],
            Kind::Discord => vec!["email", "identify"],
            Kind::Facebook => vec!["email"],
            Kind::GitHub => vec!["user:email"],
            Kind::GitLab => vec!["read_user"],
            Kind::Oidc if !scopes.is_empty() => vec!["openid"],
            _ => vec!["openid", "email", "profile"],
        };
        for scope in scopes.split([',', ' ']).filter(|scope| !scope.is_empty()) {
            if !wanted.contains(&scope) {
                wanted.push(scope);
            }
        }
        wanted.join(" ")
    }

    /// Where a browser goes to sign in there; `asked` is what the application adds.
    pub async fn authorize(
        self: &Arc<Self>,
        web: &Web,
        scope: &str,
        asked: &[(String, String)],
        own: &[(&str, &str)],
    ) -> Result<String, Refused> {
        let address = match self.kind {
            Kind::Discord => format!("{}/api/oauth2/authorize", self.url),
            Kind::Facebook => format!("{}/dialog/oauth", self.url),
            Kind::GitHub => format!("{}/login/oauth/authorize", self.url),
            Kind::GitLab => format!("{}/oauth/authorize", self.url),
            Kind::Keycloak => format!("{}/protocol/openid-connect/auth", self.url),
            _ => self.discover(web).await?.authorize.clone(),
        };
        let mut url = Url::parse(&address).map_err(|e| Refused::Silent(e.to_string()))?;
        let asked = asked.iter().map(|(name, value)| (name.as_str(), value.as_str()));
        url.query_pairs_mut()
            .extend_pairs(asked)
            .append_pair("client_id", &self.clients[0])
            .append_pair("response_type", "code")
            .append_pair("scope", scope)
            .extend_pairs(own);
        if self.kind == Kind::Apple {
            url.query_pairs_mut().append_pair("response_mode", "form_post");
        }
        // Apple reads a plus as one.
        Ok(url.as_str().replace('+', "%20"))
    }

    /// Trades a code for what it stands for.
    pub async fn exchange(
        self: &Arc<Self>,
        web: &Web,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
    ) -> Result<Tokens, Problem> {
        let (url, basic) = match self.kind {
            Kind::Discord => (format!("{}/api/oauth2/token", self.url), false),
            Kind::Facebook => (format!("{}/oauth/access_token", self.api), false),
            Kind::GitHub => (format!("{}/login/oauth/access_token", self.url), false),
            Kind::GitLab => (format!("{}/oauth/token", self.url), false),
            Kind::Keycloak => (format!("{}/protocol/openid-connect/token", self.url), false),
            _ => {
                let issuer = self.discover(web).await.map_err(|e| e.to_string())?;
                (issuer.token.clone(), issuer.basic)
            }
        };
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
        ];
        if self.takes_challenge() {
            form.push(("code_verifier", verifier));
        }
        let (id, secret) = (self.clients[0].as_str(), self.secret.as_str());
        if !basic {
            form.extend([("client_id", id), ("client_secret", secret)]);
        }
        let told = web.post(&url, &form, basic.then_some((id, secret))).await?;
        let access = text(&told["access_token"]);
        if access.is_empty() {
            // GitHub says so with a 200.
            return Err(format!("no token: {} {}", told["error"], told["error_description"]));
        }
        let id = told["id_token"].as_str().map(str::to_owned);
        Ok(Tokens { access, refresh: text(&told["refresh_token"]), id })
    }

    /// Whose tokens these are.
    pub async fn profile(self: &Arc<Self>, web: &Web, tokens: &Tokens) -> Result<Profile, Problem> {
        let ask =
            async |path: &str| web.get(&format!("{}{path}", self.api), Some(&tokens.access)).await;
        let profile = match self.kind {
            Kind::GitHub => {
                let (user, emails) = (ask("/user").await?, ask("/user/emails").await?);
                let emails = emails.as_array().into_iter().flatten();
                let emails =
                    emails.map(|e| (&e["email"], is_true(&e["verified"]), is_true(&e["primary"])));
                let id = text(&user["id"]);
                Profile::new(
                    json!({
                        "iss": self.api, "sub": id, "provider_id": id, "name": user["name"],
                        "full_name": user["name"], "user_name": user["login"],
                        "preferred_username": user["login"], "avatar_url": user["avatar_url"],
                    }),
                    emails.collect(),
                )
            }
            Kind::GitLab => {
                let user = ask("/api/v4/user").await?;
                let id = text(&user["id"]);
                let confirmed = !text(&user["confirmed_at"]).is_empty();
                Profile::new(
                    json!({
                        "iss": self.url, "sub": id, "provider_id": id, "name": user["name"],
                        "full_name": user["name"], "picture": user["avatar_url"],
                        "avatar_url": user["avatar_url"],
                    }),
                    vec![(&user["email"], confirmed, true)],
                )
            }
            Kind::Discord => {
                let user = ask("/api/users/@me").await?;
                let (id, tag) = (text(&user["id"]), text(&user["discriminator"]));
                let picture = match text(&user["avatar"]).as_str() {
                    "" => format!("embed/avatars/{}.png", tag.parse::<u32>().unwrap_or(0) % 5),
                    moving if moving.starts_with("a_") => format!("avatars/{id}/{moving}.gif"),
                    still => format!("avatars/{id}/{still}.png"),
                };
                let picture = format!("https://cdn.discordapp.com/{picture}");
                Profile::new(
                    json!({
                        "iss": format!("{}/api", self.url), "sub": id, "provider_id": id,
                        "name": format!("{}#{tag}", text(&user["username"])),
                        "full_name": user["username"], "picture": picture, "avatar_url": picture,
                        "custom_claims": { "global_name": user["global_name"] },
                    }),
                    vec![(&user["email"], is_true(&user["verified"]), true)],
                )
            }
            Kind::Facebook => {
                let path = "/me?fields=email,first_name,last_name,name,picture";
                // Shows that the token was not lifted from another application.
                let key = hmac::Key::new(hmac::HMAC_SHA256, self.secret.as_bytes());
                let proof = hmac::sign(&key, tokens.access.as_bytes());
                let proof: String =
                    proof.as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
                let user = ask(&format!("{path}&appsecret_proof={proof}")).await?;
                let id = text(&user["id"]);
                let name = format!("{} {}", text(&user["first_name"]), text(&user["last_name"]));
                let picture = &user["picture"]["data"]["url"];
                Profile::new(
                    json!({
                        "iss": format!("{}{path}", self.api), "sub": id, "provider_id": id,
                        "name": name.trim(), "full_name": name.trim(), "nickname": user["name"],
                        "slug": user["name"], "picture": picture, "avatar_url": picture,
                    }),
                    vec![(&user["email"], true, true)],
                )
            }
            Kind::Keycloak => {
                let user = ask("/protocol/openid-connect/userinfo").await?;
                const KNOWN: [&str; 4] = ["name", "sub", "email", "email_verified"];
                let others = user.as_object().into_iter().flatten();
                let others = others.filter(|(name, _)| !KNOWN.contains(&name.as_str()));
                let others: Map<_, _> =
                    others.map(|(name, claim)| (name.clone(), claim.clone())).collect();
                Profile::new(
                    json!({
                        "iss": self.url, "sub": user["sub"], "provider_id": user["sub"],
                        "name": user["name"], "full_name": user["name"], "custom_claims": others,
                    }),
                    vec![(&user["email"], is_true(&user["email_verified"]), true)],
                )
            }
            _ => {
                let token = tokens.id.as_deref().ok_or("no ID token")?;
                let claims = self.read(web, token, Some(&tokens.access)).await;
                Profile::of_token(self.kind, &claims.map_err(|e| e.to_string())?)
            }
        };
        if profile.subject.is_empty() { Err("nobody in particular".into()) } else { Ok(profile) }
    }
}
