//! Who carries text messages, and how each is asked.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use url::Url;

use super::web::Web;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Twilio,
    /// Makes up the codes and checks them itself.
    TwilioVerify,
    MessageBird,
    Vonage,
    Textlocal,
}

/// Holds a secret, so it has no `Debug`.
#[derive(Clone)]
pub struct Gateway {
    pub name: &'static str,
    kind: Kind,
    /// Twilio's account or Vonage's key; the others need none.
    account: String,
    secret: String,
    /// A sender, a number, or a service of Twilio's.
    from: String,
    /// What Twilio has WhatsApp show, by its id.
    content: Option<String>,
    url: String,
    web: Web,
}

pub const WHATSAPP: &str = "whatsapp";

impl Gateway {
    /// `setting` gives what is configured under a name.
    pub fn read(name: &str, setting: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let (name, kind, url) = match name {
            "twilio" => ("twilio", Kind::Twilio, "https://api.twilio.com"),
            "twilio_verify" => ("twilio_verify", Kind::TwilioVerify, "https://verify.twilio.com"),
            "messagebird" => ("messagebird", Kind::MessageBird, "https://rest.messagebird.com"),
            "vonage" => ("vonage", Kind::Vonage, "https://rest.nexmo.com"),
            "textlocal" => ("textlocal", Kind::Textlocal, "https://api.textlocal.in"),
            _ => return Err("want twilio, twilio_verify, messagebird, vonage or textlocal".into()),
        };
        let needed = |setting_name: &str| {
            setting(setting_name)
                .ok_or_else(|| format!("{name} needs FERRUMBASE_SMS_{setting_name}"))
        };
        let has_account = !matches!(kind, Kind::MessageBird | Kind::Textlocal);
        let url = setting("URL").unwrap_or_else(|| url.into());
        if !Url::parse(&url).is_ok_and(|url| matches!(url.scheme(), "http" | "https")) {
            return Err("FERRUMBASE_SMS_URL: want an http or https URL".into());
        }
        Ok(Self {
            name,
            kind,
            account: if has_account { needed("ACCOUNT")? } else { String::new() },
            secret: needed("SECRET")?,
            from: needed("FROM")?,
            content: setting("CONTENT_SID"),
            url: url.trim_end_matches('/').into(),
            web: Web::new().map_err(|e| e.to_string())?,
        })
    }

    pub fn makes_codes(&self) -> bool {
        self.kind == Kind::TwilioVerify
    }

    pub fn carries(&self, channel: &str) -> bool {
        channel == "sms"
            || channel == WHATSAPP && matches!(self.kind, Kind::Twilio | Kind::TwilioVerify)
    }

    fn service(&self, what: &str) -> String {
        format!("{}/v2/Services/{}/{what}", self.url, self.from)
    }

    /// As it is, unlike what a provider of sign-ins wants.
    fn basic(&self) -> String {
        format!("Basic {}", STANDARD.encode(format!("{}:{}", self.account, self.secret)))
    }

    /// `to` is a number without its plus. What goes wrong is for the log.
    pub async fn send(
        &self,
        to: &str,
        text: &str,
        code: &str,
        channel: &str,
    ) -> Result<(), String> {
        let (from, secret) = (self.from.as_str(), self.secret.as_str());
        let number = format!("+{to}");
        let said = match self.kind {
            Kind::Twilio => {
                let url =
                    format!("{}/2010-04-01/Accounts/{}/Messages.json", self.url, self.account);
                let whatsapp = channel == WHATSAPP;
                let on = |number: &str| {
                    if whatsapp { format!("{WHATSAPP}:{number}") } else { number.into() }
                };
                // A number of one's own is on a channel, too; a service is not.
                let own = from.trim_start_matches('+').bytes().all(|b| b.is_ascii_digit());
                let (to, from) = (on(&number), if own { on(from) } else { from.into() });
                let variables = serde_json::json!({ "1": code }).to_string();
                let mut form = vec![("To", to.as_str()), ("From", &from), ("Channel", channel)];
                match self.content.as_deref().filter(|_| whatsapp) {
                    Some(content) => {
                        form.extend([("ContentSid", content), ("ContentVariables", &variables)]);
                    }
                    None => form.push(("Body", text)),
                }
                let said = self.web.post_as(&url, &form, Some(&self.basic())).await?;
                let failed =
                    ["failed", "undelivered"].iter().any(|status| said["status"] == *status);
                (!failed).then_some(()).ok_or(said)
            }
            Kind::TwilioVerify => {
                let form = [("To", number.as_str()), ("Channel", channel)];
                let url = self.service("Verifications");
                self.web.post_as(&url, &form, Some(&self.basic())).await?;
                Ok(())
            }
            Kind::MessageBird => {
                let form = [
                    ("originator", from),
                    ("body", text),
                    ("recipients", to),
                    ("type", "sms"),
                    ("datacoding", "unicode"),
                ];
                let key = format!("AccessKey {secret}");
                let said =
                    self.web.post_as(&format!("{}/messages", self.url), &form, Some(&key)).await?;
                let sent = said["recipients"]["totalSentCount"].as_u64().unwrap_or_default() > 0;
                sent.then_some(()).ok_or(said)
            }
            Kind::Vonage => {
                let form = [
                    ("from", from),
                    ("to", to),
                    ("text", text),
                    ("api_key", &self.account),
                    ("api_secret", secret),
                    ("type", if text.is_ascii() { "text" } else { "unicode" }),
                ];
                let said = self.web.post_as(&format!("{}/sms/json", self.url), &form, None).await?;
                (said["messages"][0]["status"] == "0").then_some(()).ok_or(said)
            }
            Kind::Textlocal => {
                let form =
                    [("sender", from), ("apikey", secret), ("message", text), ("numbers", to)];
                let said = self.web.post_as(&format!("{}/send", self.url), &form, None).await?;
                (said["status"] == "success").then_some(()).ok_or(said)
            }
        };
        said.map_err(|said: Value| said.to_string().chars().take(300).collect())
    }

    /// Whether a code is the one it made up for a number.
    pub async fn approves(&self, to: &str, code: &str) -> bool {
        let number = format!("+{to}");
        let form = [("To", number.as_str()), ("Code", code)];
        let url = self.service("VerificationCheck");
        match self.web.post_as(&url, &form, Some(&self.basic())).await {
            Ok(said) => said["status"] == "approved" && said["valid"] == true,
            Err(problem) => {
                // It knows none for the number, or not any more; or there is something wrong with it.
                tracing::warn!(problem, "code not checked");
                false
            }
        }
    }
}
