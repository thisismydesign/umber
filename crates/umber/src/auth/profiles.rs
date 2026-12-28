//! What each provider says of the people it vouches for.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ring::hmac;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::providers::{Kind, Problem, Provider, Tokens};
use super::users::address;
use super::web::Web;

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
pub fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => String::new(),
    }
}

fn number(value: &Value) -> i64 {
    value.as_i64().unwrap_or_default()
}

fn joined(first: &str, last: &str) -> String {
    format!("{first} {last}").trim().to_owned()
}

/// What most say of somebody.
struct Known<'a> {
    iss: &'a str,
    id: &'a Value,
    name: &'a Value,
    picture: &'a Value,
}

impl Known<'_> {
    fn with(&self, more: Value, emails: Vec<(&Value, bool, bool)>) -> Profile {
        let mut claims = json!({
            "iss": self.iss, "sub": self.id, "provider_id": self.id, "name": self.name,
            "full_name": self.name, "picture": self.picture, "avatar_url": self.picture,
        });
        for (name, claim) in more.as_object().into_iter().flatten() {
            claims[name] = claim.clone();
        }
        Profile::new(claims, emails)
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
            Kind::Kakao => Self::new(
                json!({
                    "iss": iss, "sub": sub, "provider_id": sub, "name": claims["nickname"],
                    "preferred_username": claims["nickname"], "picture": claims["picture"],
                }),
                vec![(email, true, true)],
            ),
            Kind::LinkedInOidc => {
                let (given, family) = (&claims["given_name"], &claims["family_name"]);
                Self::new(
                    json!({
                        "iss": iss, "sub": sub, "provider_id": sub, "given_name": given,
                        "family_name": family, "name": joined(&text(given), &text(family)),
                        "locale": claims["locale"], "picture": claims["picture"],
                    }),
                    vec![(email, verified, true)],
                )
            }
            Kind::VercelMarketplace => {
                let sub = match text(&claims["global_user_id"]).as_str() {
                    "" => text(sub),
                    everywhere => format!("global_user_id:{everywhere}"),
                };
                let checked = claims.get("user_email_verified").is_none_or(is_true);
                Self::new(
                    json!({
                        "iss": iss, "sub": sub, "provider_id": sub, "name": claims["user_name"],
                        "picture": claims["user_avatar_url"],
                    }),
                    vec![(&claims["user_email"], checked, true)],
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
                // Snapchat gives only addresses it has checked.
                let verified = verified || kind == Kind::Snapchat;
                Self::new(json!(standard), vec![(email, verified, true)])
            }
        }
    }
}

impl Provider {
    /// Whoever these claims are about, by the names an administrator gave them.
    pub fn told(&self, claims: Value) -> Profile {
        let Some(own) = &self.own else { return Profile::of_token(self.kind, &claims) };
        let mut told = claims.clone();
        for name in own.keeps.iter().filter(|name| claims.get(*name).is_some()) {
            let mut kept = told["custom_claims"].as_object().cloned().unwrap_or_default();
            kept.insert(name.clone(), claims[name].clone());
            told["custom_claims"] = kept.into();
        }
        for (name, source) in &own.mapping {
            match source.as_str() {
                Some(source) if claims.get(source).is_none() => {}
                Some(source) => told[name] = claims[source].clone(),
                None => told[name] = source.clone(),
            }
        }
        told["sub"] = json!(text(&told["sub"]));
        // It vouches for the address it calls that, not for another it knows.
        if !claims["email"].is_null() && claims["email"] != told["email"] {
            told["email_verified"] = json!(false);
        }
        Profile::of_token(self.kind, &told)
    }

    /// Whose tokens these are.
    pub async fn profile(self: &Arc<Self>, web: &Web, tokens: &Tokens) -> Result<Profile, Problem> {
        let bearer = format!("Bearer {}", tokens.access);
        let ask_as = async |path: &str, more: &[(&str, &str)]| {
            let headers = [&[("authorization", bearer.as_str())], more].concat();
            web.get(&format!("{}{path}", self.api), &headers).await
        };
        let ask = async |path: &str| ask_as(path, &[]).await;
        let profile = match self.kind {
            Kind::Bitbucket => {
                let (user, emails) = (ask("/user").await?, ask("/user/emails").await?);
                let emails = emails["values"].as_array().into_iter().flatten();
                let emails = emails
                    .map(|e| (&e["email"], is_true(&e["is_confirmed"]), is_true(&e["is_primary"])));
                let of = Known {
                    iss: &self.api,
                    id: &user["uuid"],
                    name: &user["display_name"],
                    picture: &user["avatar"]["href"],
                };
                of.with(json!({}), emails.collect())
            }
            Kind::Figma => {
                let user = ask("/v1/me").await?;
                let of = Known {
                    iss: &self.api,
                    id: &user["id"],
                    name: &user["handle"],
                    picture: &user["img_url"],
                };
                of.with(json!({ "picture": null }), vec![(&user["email"], true, true)])
            }
            Kind::Fly => {
                let user = ask("/oauth/token/info").await?;
                let organizations = user["organizations"].as_array().map(|all| -> Vec<_> {
                    let each = all.iter();
                    each.map(|one| json!({ "id": text(&one["id"]), "role": text(&one["role"]) }))
                        .collect()
                });
                Profile::new(
                    json!({
                        "iss": self.api, "sub": user["user_id"], "provider_id": user["user_id"],
                        "full_name": user["user_name"], "custom_claims": {
                            "resource_owner_id": text(&user["resource_owner_id"]),
                            "organizations": organizations, "application": user["application"],
                            "scope": user["scope"], "created_at": number(&user["created_at"]),
                        },
                    }),
                    vec![(&user["email"], true, true)],
                )
            }
            Kind::Kakao => {
                let user = ask("/v2/user/me").await?;
                let account = &user["kakao_account"];
                let (id, name) = (text(&user["id"]), &account["profile"]["nickname"]);
                let checked =
                    is_true(&account["is_email_verified"]) && is_true(&account["is_email_valid"]);
                Profile::new(
                    json!({
                        "iss": self.api, "sub": id, "provider_id": id, "name": name,
                        "full_name": name, "user_name": name, "preferred_username": name,
                        "avatar_url": account["profile"]["profile_image_url"],
                    }),
                    vec![(&account["email"], checked, true)],
                )
            }
            Kind::LinkedIn => {
                let picture = "profilePicture(displayImage~:playableStreams)";
                let path = format!("/v2/me?projection=(id,firstName,lastName,{picture})");
                let user = ask(&path).await?;
                let path = "/v2/emailAddress?q=members&projection=(elements*(handle~))";
                let emails = ask(path).await?;
                let part = |part: &str| {
                    let locale = &user[part]["preferredLocale"];
                    let locale =
                        format!("{}_{}", text(&locale["language"]), text(&locale["country"]));
                    text(&user[part]["localized"][locale])
                };
                let name = json!(joined(&part("firstName"), &part("lastName")));
                let pictures = &user["profilePicture"]["displayImage~"]["elements"];
                let of = Known {
                    iss: &self.api,
                    id: &user["id"],
                    name: &name,
                    picture: &pictures[0]["identifiers"][0]["identifier"],
                };
                let email = &emails["elements"][0]["handle~"]["emailAddress"];
                of.with(json!({}), vec![(email, true, true)])
            }
            Kind::Notion => {
                let told = ask_as("/v1/users/me", &[("notion-version", "2021-08-16")]).await?;
                let user = &told["bot"]["owner"]["user"];
                let of = Known {
                    iss: &self.api,
                    id: &user["id"],
                    name: &user["name"],
                    picture: &user["avatar_url"],
                };
                // It does not say whether an address was checked.
                of.with(json!({}), vec![(&user["person"]["email"], true, true)])
            }
            Kind::Slack | Kind::SlackOidc => {
                let user = ask("/openid.connect.userInfo").await?;
                let of = Known {
                    iss: &self.api,
                    id: &user["https://slack.com/user_id"],
                    name: &user["name"],
                    picture: &user["picture"],
                };
                let team = "https://slack.com/team_id";
                let more = json!({ "custom_claims": { team: text(&user[team]) } });
                let told = &user["email_verified"];
                // The older of the two need not say.
                let checked = is_true(told) || self.kind == Kind::Slack && told.is_null();
                of.with(more, vec![(&user["email"], checked, true)])
            }
            Kind::Snapchat => {
                let query = "{me { externalId displayName bitmoji { avatar id } email } }";
                let query: String =
                    url::form_urlencoded::byte_serialize(query.as_bytes()).collect();
                let told = ask(&format!("/v1/me?query={query}")).await?;
                let user = &told["data"]["me"];
                let of = Known {
                    iss: "https://accounts.snapchat.com/accounts/oauth2/token",
                    id: &user["externalId"],
                    name: &user["displayName"],
                    picture: &user["bitmoji"]["avatar"],
                };
                let more = json!({ "slug": user["displayName"] });
                of.with(more, vec![(&user["email"], true, true)])
            }
            Kind::Spotify => {
                let user = ask("/me").await?;
                let size = |image: &&Value| number(&image["height"]) * number(&image["width"]);
                // The first of the largest.
                let images = user["images"].as_array().into_iter().flatten().rev();
                let of = Known {
                    iss: &self.api,
                    id: &user["id"],
                    name: &user["display_name"],
                    picture: images.max_by_key(size).map_or(&Value::Null, |image| &image["url"]),
                };
                // Its own documentation warns that nobody checked it.
                of.with(json!({}), vec![(&user["email"], false, true)])
            }
            Kind::Twitch => {
                let told = ask_as("/helix/users", &[("client-id", &self.clients[0])]).await?;
                let user = &told["data"][0];
                let of = Known {
                    iss: &self.api,
                    id: &user["id"],
                    name: &user["login"],
                    picture: &user["profile_image_url"],
                };
                let mut own = json!({ "view_count": number(&user["view_count"]) });
                for name in ["broadcaster_type", "description", "type", "offline_image_url"] {
                    own[name] = json!(text(&user[name]));
                }
                let called = &user["display_name"];
                let more = json!({ "nickname": called, "slug": called, "custom_claims": own });
                of.with(more, vec![(&user["email"], true, true)])
            }
            Kind::Twitter => {
                let (path, user) = self.credentials(web, tokens).await?;
                let of = Known {
                    iss: &path,
                    id: &user["id_str"],
                    name: &user["name"],
                    picture: &user["profile_image_url_https"],
                };
                let called = &user["screen_name"];
                let more = json!({ "user_name": called, "preferred_username": called });
                of.with(more, vec![(&user["email"], true, true)])
            }
            Kind::WorkOs => {
                let user = &tokens.told["profile"];
                let name = joined(&text(&user["first_name"]), &text(&user["last_name"]));
                let own = json!({
                    "connection_id": text(&user["connection_id"]),
                    "organization_id": text(&user["organization_id"]),
                });
                let of = Known {
                    iss: &self.api,
                    id: &user["id"],
                    name: &json!(name),
                    picture: &Value::Null,
                };
                of.with(json!({ "custom_claims": own }), vec![(&user["email"], true, true)])
            }
            Kind::X => {
                let fields = "id,name,username,confirmed_email,profile_image_url,url,created_at";
                let told = ask(&format!("/2/users/me?user.fields={fields}")).await?;
                let user = &told["data"];
                let of = Known {
                    iss: &self.api,
                    id: &user["id"],
                    name: &user["name"],
                    picture: &user["profile_image_url"],
                };
                let called = text(&user["username"]);
                let more = json!({
                    "user_name": called, "preferred_username": called, "website": user["url"],
                    "profile": format!("https://x.com/{called}"),
                    "custom_claims": { "created_at": text(&user["created_at"]) },
                });
                of.with(more, vec![(&user["confirmed_email"], true, true)])
            }
            Kind::Zoom => {
                let user = ask("/users/me").await?;
                let name = joined(&text(&user["first_name"]), &text(&user["last_name"]));
                let of = Known {
                    iss: &self.api,
                    id: &user["id"],
                    name: &json!(name),
                    picture: &user["pic_url"],
                };
                // Only one that Zoom itself signs in with a password may be unchecked. Its documentation has the
                // field in the singular, its answers have a list.
                let ways = user["login_types"].as_array().into_iter().flatten();
                let mut ways = ways.chain([&user["login_type"]]).filter(|way| !way.is_null());
                let elsewhere = ways.next().is_some_and(|way| text(way) != "100")
                    && ways.all(|way| text(way) != "100");
                let checked = elsewhere || number(&user["verified"]) != 0;
                of.with(json!({}), vec![(&user["email"], checked, true)])
            }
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
                let claims = match (tokens.told["id_token"].as_str(), &self.own) {
                    (None, None) => return Err("no ID token".into()),
                    (Some(token), _) if self.kind != Kind::OAuth2 => {
                        self.read(web, token, Some(&tokens.access)).await
                    }
                    (_, own) => {
                        let mut at = own.as_ref().map_or(String::new(), |own| own.userinfo.clone());
                        if at.is_empty() {
                            let issuer = self.discover(web).await.map_err(|e| e.to_string())?;
                            at = issuer.userinfo.clone();
                        }
                        let claims = web.get(&at, &[("authorization", &bearer)]).await?;
                        claims.is_object().then_some(Ok(claims)).ok_or("no claims")?
                    }
                };
                self.told(claims.map_err(|e| e.to_string())?)
            }
        };
        if profile.subject.is_empty() { Err("nobody in particular".into()) } else { Ok(profile) }
    }
}
