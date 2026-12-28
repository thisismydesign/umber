//! Who else vouches for people, how each is asked, and what it says of them.

use std::sync::{Arc, Mutex, OnceLock};

use rustls::pki_types::CertificateDer;
use serde_json::{Map, Value};
use url::Url;

use super::oidc::{Known, Refused};
use super::profiles::text;
use super::web::{Reach, Web};
use crate::config::ConfigError;

/// The providers people may sign in with. Holds secrets, so it has no `Debug`.
#[derive(Clone, Default)]
pub struct OAuthProviders {
    all: Vec<Arc<Provider>>,
    /// Made when it is first needed, unless there are any.
    web: Arc<OnceLock<Web>>,
    /// For those an administrator adds, without private addresses and with them.
    webs_for_added: Arc<[OnceLock<Web>; 2]>,
    trusted: Vec<CertificateDer<'static>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Apple,
    Azure,
    Bitbucket,
    Discord,
    Facebook,
    Figma,
    Fly,
    GitHub,
    GitLab,
    Google,
    Kakao,
    Keycloak,
    LinkedIn,
    LinkedInOidc,
    Notion,
    Slack,
    SlackOidc,
    Snapchat,
    Spotify,
    Twitch,
    /// Its first version of OAuth, which `X` has come after.
    Twitter,
    VercelMarketplace,
    WorkOs,
    X,
    Zoom,
    /// Any other that speaks OpenID Connect.
    Oidc,
    /// Any other that does not.
    OAuth2,
}

impl Kind {
    fn issued_by(self, url: &str) -> String {
        match self {
            Self::Azure => format!("{url}/v2.0"),
            Self::Snapchat => format!("{url}/accounts/oauth2/token"),
            _ => url.to_owned(),
        }
    }

    /// What else its tokens may say they are from.
    pub(super) fn aliases(self) -> &'static [&'static str] {
        match self {
            Self::Apple => &["https://account.apple.com"],
            Self::Google => &["accounts.google.com"],
            _ => &[],
        }
    }

    fn issues_as(self, url: &str, issuer: &str) -> bool {
        const TENANTS: &str = "https://login.microsoftonline.com/";
        self.issued_by(url) == issuer
            || self.aliases().contains(&issuer)
            || self == Self::Azure && issuer.starts_with(TENANTS)
    }

    fn issues_tokens(self) -> bool {
        use Kind::*;
        matches!(
            self,
            Apple
                | Azure
                | Facebook
                | Google
                | Kakao
                | Keycloak
                | Oidc
                | Snapchat
                | VercelMarketplace
        )
    }
}

/// Where a provider is, and what it wants.
struct Place {
    name: &'static str,
    kind: Kind,
    /// Where people sign in; empty where a deployment has to say.
    url: &'static str,
    /// Where this server asks about them, unless it is the same.
    api: &'static str,
    /// Where that is below a deployment's own address.
    own_api: &'static str,
    /// Where people are sent, and where codes are traded. Empty where it says so itself.
    authorize: &'static str,
    token: &'static str,
    scopes: &'static [&'static str],
}

macro_rules! place {
    ($name:expr, $kind:expr, [$url:expr, $api:expr, $own:expr], [$authorize:expr, $token:expr], $scopes:expr $(,)?) => {
        Place {
            name: $name,
            kind: $kind,
            url: $url,
            api: $api,
            own_api: $own,
            authorize: $authorize,
            token: $token,
            scopes: $scopes,
        }
    };
}

const OPENID: &[&str] = &["openid", "email", "profile"];

static PLACES: [Place; 25] = [
    place!(
        "apple",
        Kind::Apple,
        ["https://appleid.apple.com", "", ""],
        ["", ""],
        &["email", "name"],
    ),
    place!(
        "azure",
        Kind::Azure,
        ["https://login.microsoftonline.com/common", "", ""],
        ["", ""],
        OPENID,
    ),
    place!(
        "bitbucket",
        Kind::Bitbucket,
        ["https://bitbucket.org", "https://api.bitbucket.org/2.0", "/2.0"],
        ["{url}/site/oauth2/authorize", "{url}/site/oauth2/access_token"],
        &["account", "email"],
    ),
    place!(
        "discord",
        Kind::Discord,
        ["https://discord.com", "", ""],
        ["{url}/api/oauth2/authorize", "{url}/api/oauth2/token"],
        &["email", "identify"],
    ),
    place!(
        "facebook",
        Kind::Facebook,
        ["https://www.facebook.com", "https://graph.facebook.com", ""],
        ["{url}/dialog/oauth", "{api}/oauth/access_token"],
        &["email"],
    ),
    place!(
        "figma",
        Kind::Figma,
        ["https://www.figma.com", "https://api.figma.com", ""],
        ["{url}/oauth", "{api}/v1/oauth/token"],
        &["current_user:read"],
    ),
    place!(
        "fly",
        Kind::Fly,
        ["https://api.fly.io", "", ""],
        ["{url}/oauth/authorize", "{url}/oauth/token"],
        &["read"],
    ),
    place!(
        "github",
        Kind::GitHub,
        ["https://github.com", "https://api.github.com", "/api/v3"],
        ["{url}/login/oauth/authorize", "{url}/login/oauth/access_token"],
        &["user:email"],
    ),
    place!(
        "gitlab",
        Kind::GitLab,
        ["https://gitlab.com", "", ""],
        ["{url}/oauth/authorize", "{url}/oauth/token"],
        &["read_user"],
    ),
    place!("google", Kind::Google, ["https://accounts.google.com", "", ""], ["", ""], OPENID),
    place!(
        "kakao",
        Kind::Kakao,
        ["https://kauth.kakao.com", "https://kapi.kakao.com", ""],
        ["{url}/oauth/authorize", "{url}/oauth/token"],
        &["account_email", "profile_image", "profile_nickname"],
    ),
    place!(
        "keycloak",
        Kind::Keycloak,
        ["", "", ""],
        ["{url}/protocol/openid-connect/auth", "{url}/protocol/openid-connect/token"],
        OPENID,
    ),
    place!(
        "linkedin",
        Kind::LinkedIn,
        ["https://api.linkedin.com", "", ""],
        ["{url}/oauth/v2/authorization", "{url}/oauth/v2/accessToken"],
        &["r_emailaddress", "r_liteprofile"],
    ),
    place!(
        "linkedin_oidc",
        Kind::LinkedInOidc,
        ["https://www.linkedin.com/oauth", "", ""],
        ["", ""],
        OPENID,
    ),
    place!(
        "notion",
        Kind::Notion,
        ["https://api.notion.com", "", ""],
        ["{url}/v1/oauth/authorize", "{url}/v1/oauth/token"],
        &[],
    ),
    place!(
        "slack",
        Kind::Slack,
        ["https://slack.com", "https://slack.com/api", "/api"],
        ["{url}/oauth/authorize", "{api}/oauth.access"],
        &["profile", "email", "openid"],
    ),
    place!(
        "slack_oidc",
        Kind::SlackOidc,
        ["https://slack.com", "https://slack.com/api", "/api"],
        ["{url}/openid/connect/authorize", "{api}/openid.connect.token"],
        &["profile", "email", "openid"],
    ),
    place!(
        "snapchat",
        Kind::Snapchat,
        ["https://accounts.snapchat.com", "https://kit.snapchat.com", ""],
        ["{url}/accounts/oauth2/auth", "{url}/accounts/oauth2/token"],
        &[
            "https://auth.snapchat.com/oauth2/api/user.external_id",
            "https://auth.snapchat.com/oauth2/api/user.display_name",
            "https://auth.snapchat.com/oauth2/api/user.bitmoji.avatar",
        ],
    ),
    place!(
        "spotify",
        Kind::Spotify,
        ["https://accounts.spotify.com", "https://api.spotify.com/v1", ""],
        ["{url}/authorize", "{url}/api/token"],
        &["user-read-email"],
    ),
    place!(
        "twitch",
        Kind::Twitch,
        ["https://id.twitch.tv", "https://api.twitch.tv", ""],
        ["{url}/oauth2/authorize", "{url}/oauth2/token"],
        &["user:read:email"],
    ),
    place!(
        "twitter",
        Kind::Twitter,
        ["https://api.twitter.com", "", ""],
        ["{url}/oauth/authenticate", "{url}/oauth/access_token"],
        &[],
    ),
    place!(
        "vercel_marketplace",
        Kind::VercelMarketplace,
        ["https://marketplace.vercel.com", "", ""],
        ["", ""],
        &["openid"],
    ),
    place!(
        "workos",
        Kind::WorkOs,
        ["https://api.workos.com", "", ""],
        ["{url}/sso/authorize", "{url}/sso/token"],
        &[],
    ),
    place!(
        "x",
        Kind::X,
        ["https://x.com", "https://api.x.com", ""],
        ["{url}/i/oauth2/authorize", "{api}/2/oauth2/token"],
        &["users.email", "tweet.read", "users.read", "offline.access"],
    ),
    place!(
        "zoom",
        Kind::Zoom,
        ["https://zoom.us", "https://api.zoom.us/v2", "/v2"],
        ["{url}/oauth/authorize", "{url}/oauth/token"],
        &[],
    ),
];
static CUSTOM: Place = place!("custom:<name>", Kind::Oidc, ["", "", ""], ["", ""], OPENID);

pub struct Provider {
    pub name: String,
    pub kind: Kind,
    place: &'static Place,
    /// The first is who this server is to them; ID tokens may be for any, such as a phone's own.
    pub clients: Vec<String>,
    pub(super) secret: String,
    /// Where people sign in.
    pub(super) url: String,
    /// Where this server asks about them.
    pub(super) api: String,
    /// People without an address may sign in too.
    pub email_optional: bool,
    pub(super) known: Mutex<Known>,
    pub(super) own: Option<Own>,
}

/// What an administrator said of one they added. Addresses are empty for one that speaks OpenID Connect.
pub struct Own {
    pub authorize: String,
    pub token: String,
    pub userinfo: String,
    pub discovery: Option<String>,
    pub scopes: Vec<String>,
    pub takes_challenge: bool,
    /// What people are told by, and which of its claims that is, or what it always is.
    pub mapping: Map<String, Value>,
    /// Claims to keep as they are.
    pub keeps: Vec<String>,
    /// What it is asked with, always.
    pub sends: Vec<(String, String)>,
    pub enabled: bool,
    pub skips_nonce: bool,
}

const NAMES: &str = "UMBER_OAUTH_PROVIDERS";

impl OAuthProviders {
    /// Reads `UMBER_OAUTH_PROVIDERS` and what it says about each, over any lookup.
    pub fn from_vars(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let invalid = |problem: String| ConfigError::Invalid(NAMES, problem);
        let var = |name: &str| lookup(name).filter(|value| !value.trim().is_empty());
        let mut all: Vec<Arc<Provider>> = vec![];
        for (index, name) in
            crate::config::list(&var(NAMES).unwrap_or_default()).into_iter().enumerate()
        {
            let same =
                |c: char| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' };
            let prefix = format!("UMBER_OAUTH_{}", name.chars().map(same).collect::<String>());
            let own = |setting: &str| var(&format!("{prefix}_{setting}"));
            let needed = |setting: &str| {
                own(setting).ok_or_else(|| invalid(format!("{name} needs {prefix}_{setting}")))
            };
            let place = PLACES.iter().find(|place| place.name == name);
            let custom = name.strip_prefix("custom:").is_some_and(|rest| !rest.is_empty());
            let place = place.or(custom.then_some(&CUSTOM)).ok_or_else(|| {
                let known: Vec<_> = PLACES.iter().map(|place| place.name).collect();
                let known = known.join(", ");
                invalid(format!("entry {}: want one of {known} or {}", index + 1, CUSTOM.name))
            })?;
            let own_url = if place.url.is_empty() { Some(needed("URL")?) } else { own("URL") };
            let own_url = own_url.map(|url| url.trim().trim_end_matches('/').to_owned());
            let web = |url: &String| {
                Url::parse(url).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
            };
            if own_url.as_ref().is_some_and(|url| !web(url)) {
                return Err(invalid(format!("{prefix}_URL: want an http or https URL")));
            }
            let url = own_url.clone().unwrap_or_else(|| place.url.into());
            let api = match &own_url {
                Some(url) => format!("{url}{}", place.own_api),
                None if place.api.is_empty() => url.clone(),
                None => place.api.into(),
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
                kind: place.kind,
                place,
                clients,
                secret: needed("CLIENT_SECRET")?,
                url,
                api,
                email_optional,
                known: Mutex::default(),
                own: None,
                name,
            }));
        }
        let providers = Self { all, ..Self::default() };
        if !providers.all.is_empty() {
            let web = Web::new().map_err(|e| invalid(format!("no certificates to trust: {e}")))?;
            providers.web.get_or_init(|| web);
        }
        Ok(providers)
    }

    /// Has them believed with these certificates too, beside those the machine trusts.
    pub fn trusting(self, certificates: Vec<CertificateDer<'static>>) -> Self {
        Self { all: self.all, trusted: certificates, ..Self::default() }
    }

    pub(super) fn web(&self) -> Web {
        self.web.get_or_init(|| Web::trusting(&self.trusted, Reach::Anywhere)).clone()
    }

    /// What is said of these is not the operator's word.
    pub(super) fn web_for_added(&self, private_addresses: bool) -> Web {
        let web = &self.webs_for_added[usize::from(private_addresses)];
        let reach = Reach::Allowed { private_addresses };
        web.get_or_init(|| Web::trusting(&self.trusted, reach)).clone()
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.all.iter().map(|provider| provider.name.as_str())
    }

    pub fn find(&self, name: &str) -> Option<&Arc<Provider>> {
        let name = name.to_lowercase();
        self.all.iter().find(|provider| provider.name.to_lowercase() == name)
    }

    /// As GoTrue knows them without a name.
    pub fn issuing_as(&self, issuer: &str) -> Option<&Arc<Provider>> {
        let mut known = self.all.iter().filter(|provider| provider.kind != Kind::Oidc);
        known.find(|provider| {
            provider.issues_tokens() && provider.kind.issues_as(&provider.url, issuer)
        })
    }

    /// Whether there is one that a deployment could turn on: by its name, or else by its issuer.
    pub fn could_issue(name: &str, issuer: &str) -> bool {
        let mut places = PLACES.iter().filter(|place| place.kind.issues_tokens());
        places.any(|place| match name {
            "" => place.kind.issues_as(place.url, issuer),
            _ => place.name == name,
        })
    }
}

impl Provider {
    /// Whoever holds a wallet's key vouches for themselves.
    pub fn web3() -> Self {
        Self {
            name: "web3".into(),
            kind: Kind::Oidc,
            place: &CUSTOM,
            clients: vec![],
            secret: String::new(),
            url: String::new(),
            api: String::new(),
            email_optional: true,
            known: Mutex::default(),
            own: None,
        }
    }

    pub fn added(
        name: String,
        issuer: &str,
        clients: Vec<String>,
        secret: String,
        email_optional: bool,
        own: Own,
    ) -> Self {
        Self {
            kind: if issuer.is_empty() { Kind::OAuth2 } else { Kind::Oidc },
            url: issuer.trim_end_matches('/').into(),
            name,
            clients,
            secret,
            email_optional,
            own: Some(own),
            ..Self::web3()
        }
    }
}

/// What a provider gave for a code, for the application to call it with.
pub struct Tokens {
    pub access: String,
    pub refresh: String,
    /// All it said with them.
    pub(super) told: Value,
}

/// Why nobody was signed in, for the log.
pub type Problem = String;

impl Provider {
    /// Where its discovery document and its tokens say they are from.
    pub fn issued_by(&self) -> String {
        self.kind.issued_by(&self.url)
    }

    pub fn is_enabled(&self) -> bool {
        self.own.as_ref().is_none_or(|own| own.enabled)
    }

    /// Whether ID tokens of its may be traded for a session.
    pub fn issues_tokens(&self) -> bool {
        self.kind.issues_tokens()
    }

    /// Whether it takes a challenge, and holds this server to it.
    pub fn takes_challenge(&self) -> bool {
        use Kind::*;
        if let Some(own) = &self.own {
            return own.takes_challenge;
        }
        !matches!(
            self.kind,
            Apple
                | Bitbucket
                | Facebook
                | Fly
                | LinkedIn
                | LinkedInOidc
                | Notion
                | Slack
                | SlackOidc
                | WorkOs
        )
    }

    /// Whether it wants the secret in a header, where it does not say so itself.
    fn takes_basic(&self) -> bool {
        use Kind::*;
        matches!(self.kind, Bitbucket | Figma | Notion | Spotify | X | Zoom)
    }

    /// What is asked for, with the `scopes` an application adds.
    pub fn scope(&self, scopes: &str) -> String {
        let mut wanted = match (self.kind, &self.own) {
            (Kind::Oidc, _) if !scopes.is_empty() => vec!["openid"],
            (Kind::OAuth2, _) if !scopes.is_empty() => vec![],
            (_, Some(own)) => own.scopes.iter().map(String::as_str).collect(),
            _ => self.place.scopes.to_vec(),
        };
        for scope in scopes.split([',', ' ']).filter(|scope| !scope.is_empty()) {
            if !wanted.contains(&scope) {
                wanted.push(scope);
            }
        }
        wanted.join(" ")
    }

    fn at(&self, path: &str) -> String {
        path.replace("{url}", &self.url).replace("{api}", &self.api)
    }

    /// Where a browser goes to sign in there; `asked` is what the application adds.
    pub async fn authorize(
        self: &Arc<Self>,
        web: &Web,
        scope: &str,
        asked: &[(String, String)],
        ours: &[(&str, &str)],
    ) -> Result<String, Refused> {
        let own = self.own.as_ref().map(|own| own.authorize.as_str());
        let address = match own.unwrap_or(self.place.authorize) {
            "" => self.discover(web).await?.authorize.clone(),
            known => self.at(known),
        };
        let mut url = Url::parse(&address).map_err(|e| Refused::Silent(e.to_string()))?;
        let asked = asked.iter().map(|(name, value)| (name.as_str(), value.as_str()));
        url.query_pairs_mut()
            .extend_pairs(asked)
            .append_pair("client_id", &self.clients[0])
            .append_pair("response_type", "code")
            .extend_pairs((!scope.is_empty()).then_some(("scope", scope)))
            .extend_pairs(ours);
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
        let own = self.own.as_ref().map(|own| own.token.as_str());
        let (url, basic) = match own.unwrap_or(self.place.token) {
            "" => {
                let issuer = self.discover(web).await.map_err(|e| e.to_string())?;
                (issuer.token.clone(), issuer.basic)
            }
            known => (self.at(known), self.takes_basic()),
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
        let mut told = Err(String::new());
        // Nobody said how this one wants it.
        let unsure = self.kind == Kind::OAuth2;
        if basic || unsure {
            told = web.post(&url, &form, Some((id, secret))).await;
        }
        // Some refuse it with a 200.
        if !basic && !told.as_ref().is_ok_and(|told| told["access_token"].is_string()) {
            form.extend([("client_id", id), ("client_secret", secret)]);
            told = web.post(&url, &form, None).await;
        }
        let told = told?;
        let access = text(&told["access_token"]);
        if access.is_empty() {
            // GitHub says so with a 200.
            return Err(format!("no token: {} {}", told["error"], told["error_description"]));
        }
        Ok(Tokens { access, refresh: text(&told["refresh_token"]), told })
    }
}
