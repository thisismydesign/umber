use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use umber::sqlx;
use umber::{AccountNotices, Caller, Mail, Sms};
use umber_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY};

use crate::factors::{Person, code};

const PASSWORD: &str = "a long password";

/// The mails given to a server that takes everything, and all it was told.
#[derive(Clone, Default)]
pub struct Sink {
    mails: Arc<Mutex<Vec<String>>>,
    lines: Arc<Mutex<String>>,
    /// Mails under way, now and at most.
    busy: Arc<Mutex<(usize, usize)>>,
    /// While a test acts, those with `slow` in them wait for it.
    held: Arc<Mutex<Option<Hold>>>,
}

#[derive(Clone)]
struct Hold {
    come: Arc<Semaphore>,
    go: Arc<Semaphore>,
}

impl Sink {
    /// Asks for a mail, and acts once it is on its way and before it has gone.
    async fn while_sending<T>(
        &self,
        asking: impl Future<Output = Answer>,
        acting: impl Future<Output = T>,
    ) -> (Answer, T) {
        let nothing = || Arc::new(Semaphore::new(0));
        let hold = Hold { come: nothing(), go: nothing() };
        *self.held.lock().unwrap() = Some(hold.clone());
        let acting = async {
            hold.come.acquire().await.unwrap().forget();
            let done = acting.await;
            *self.held.lock().unwrap() = None;
            hold.go.close();
            done
        };
        tokio::join!(asking, acting)
    }

    pub async fn listen(&self) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let sink = self.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                tokio::spawn(sink.clone().serve(client));
            }
        });
        address.to_string()
    }

    async fn serve(self, client: TcpStream) -> std::io::Result<()> {
        let mut client = BufReader::new(client);
        client.write_all(b"220 sink\r\n").await?;
        let (mut line, mut said, mut data) = (String::new(), String::new(), false);
        while client.read_line(&mut line).await? > 0 {
            said.push_str(&line);
            self.lines.lock().unwrap().push_str(&line);
            let reply: &[u8] = match line.trim_end() {
                "." => {
                    self.busy.lock().unwrap().0 -= 1;
                    self.mails.lock().unwrap().push(std::mem::take(&mut said));
                    data = false;
                    b"250 kept\r\n"
                }
                _ if data => b"",
                "DATA" => {
                    data = true;
                    b"354 go on\r\n"
                }
                line if line.starts_with("EHLO") => {
                    let mut busy = self.busy.lock().unwrap();
                    *busy = (busy.0 + 1, busy.1.max(busy.0 + 1));
                    b"250-sink\r\n250 AUTH PLAIN\r\n"
                }
                line if line.starts_with("AUTH") => b"235 welcome\r\n",
                line if line.contains("slow") => {
                    let held = self.held.lock().unwrap().clone();
                    match held {
                        Some(hold) => {
                            hold.come.add_permits(1);
                            let _ = hold.go.acquire().await;
                        }
                        None => tokio::time::sleep(std::time::Duration::from_millis(300)).await,
                    }
                    b"250 fine\r\n"
                }
                line if line.contains("hangs") => std::future::pending().await,
                line if line.contains("refused") => b"550 nobody here\r\n",
                _ => b"250 fine\r\n",
            };
            client.write_all(reply).await?;
            line.clear();
        }
        Ok(())
    }

    pub fn all(&self) -> Vec<String> {
        self.mails.lock().unwrap().clone()
    }

    /// The last mail's link, below the server's own address.
    pub fn link(&self) -> String {
        let mail = self.all().pop().unwrap().replace("=\r\n", "").replace("=3D", "=");
        let link = mail.split("href=\"http://127.0.0.1:8000").nth(1).unwrap();
        link.split('"').next().unwrap().replace("&amp;", "&")
    }
}

async fn app(sink: &Sink, configure: impl FnOnce(&mut Mail)) -> App {
    app_with(sink, "?tls=none", configure).await
}

async fn app_with(sink: &Sink, tls: &str, configure: impl FnOnce(&mut Mail)) -> App {
    let url = format!("smtp://ada:secret@{}{tls}", sink.listen().await);
    let mut mail = Mail::new(&url, "An App <noreply@app.example>").unwrap();
    mail.frequency = 0;
    configure(&mut mail);
    let settings = |config: &mut umber::Config| {
        config.enable_signup = true;
        config.mail = Some(mail);
    };
    App::with(settings, |app| app).await
}

async fn ask(app: &App, path: &str, body: Value) -> Answer {
    app.call("POST", &format!("/auth/v1{path}")).key(PUBLISHABLE_KEY).json(body).send().await
}

fn refusal(answer: &Answer) -> (u16, String) {
    let code = answer.json()["error_code"].as_str().unwrap_or_default().to_owned();
    (answer.status.as_u16(), code)
}

async fn open(app: &App, link: &str) -> String {
    app.call("GET", link).send().await.header("location").to_owned()
}

#[tokio::test]
async fn confirms_an_address_by_mail() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let ada = json!({ "email": "ada@x.test", "password": PASSWORD, "data": { "n": 1 } });
    let made = ask(&app, "/signup", ada.clone()).await.json();
    assert!(made["access_token"].is_null() && made["email_confirmed_at"].is_null());
    assert_eq!(made["user_metadata"]["n"], 1);
    let mail = sink.all().pop().unwrap();
    // `\0ada\0secret`
    assert!(mail.contains("EHLO app.example\r\nAUTH PLAIN AGFkYQBzZWNyZXQ=\r\n"), "{mail}");
    assert!(mail.contains("From: \"An App\" <noreply@app.example>\r\n"), "{mail}");
    assert!(mail.contains("Subject: Confirm your email address\r\n"));
    assert!(mail.contains("Message-ID: <") && mail.contains("Date: "));

    ask(&app, "/resend", json!({ "type": "signup", "email": "ada@x.test" })).await;
    assert_eq!(sink.all().len(), 2);
    assert!(open(&app, &sink.link()).await.contains("#access_token="));
    // Neither says that she is there now, nor sends anything.
    let again = ask(&app, "/signup", ada).await;
    assert_eq!(again.status, StatusCode::OK);
    assert_ne!(again.json()["id"], made["id"]);
    let resent = ask(&app, "/resend", json!({ "type": "signup", "email": "ada@x.test" })).await;
    assert_eq!((resent.json(), sink.all().len()), (json!({}), 2));
}

#[tokio::test]
async fn signs_in_by_mail() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let bob = json!({ "email": "bob@x.test", "data": { "n": 1 } });
    for (kind, path) in [("signup", "/otp"), ("magiclink", "/otp"), ("recovery", "/recover")] {
        assert_eq!(ask(&app, path, bob.clone()).await.json(), json!({}));
        assert!(sink.link().contains(&format!("&type={kind}&")));
        assert!(open(&app, &sink.link()).await.contains(&format!("&type={kind}")));
    }
    let nobody = json!({ "email": "eve@x.test", "create_user": false });
    assert_eq!(refusal(&ask(&app, "/otp", nobody.clone()).await), (422, "otp_disabled".into()));
    assert_eq!(ask(&app, "/recover", nobody).await.json(), json!({}));
    let by_text = json!({ "email": "bob@x.test", "channel": "sms" });
    assert_eq!(refusal(&ask(&app, "/otp", by_text).await), (400, "validation_failed".into()));
    assert_eq!(sink.all().len(), 3);
}

#[tokio::test]
async fn invites_people() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let invite = async || {
        let body = json!({ "email": "ada@x.test", "data": { "salary": 1 } });
        app.call("POST", "/auth/v1/invite").key(SECRET_KEY).json(body).send().await
    };
    assert_eq!(invite().await.json()["user_metadata"], json!({ "salary": 1 }));
    let guess = json!({ "email": "ada@x.test", "password": PASSWORD });
    let shown = ask(&app, "/signup", guess).await.json();
    assert_eq!((&shown["user_metadata"], &shown["identities"]), (&json!({}), &json!([])));
    assert!(invite().await.json()["invited_at"].is_string());
    assert!(open(&app, &sink.link()).await.contains("&type=invite"));
    assert_eq!(refusal(&invite().await), (422, "email_exists".into()));
    let anyone = ask(&app, "/invite", json!({ "email": "eve@x.test" })).await;
    assert_eq!(refusal(&anyone), (403, "not_admin".into()));
}

#[tokio::test]
async fn sends_only_so_much() {
    let sink = Sink::default();
    let app = app(&sink, |mail| (mail.frequency, mail.rate_limit) = (60, 3)).await;
    let ask_for = async |name: &str| {
        refusal(&ask(&app, "/otp", json!({ "email": format!("{name}@x.test") })).await)
    };
    assert_eq!(ask_for("ada").await.0, 200);
    let hurried = ask(&app, "/otp", json!({ "email": "ada@x.test" })).await.json();
    let message = hurried["msg"].as_str().unwrap();
    assert!(message.starts_with("For security purposes, you can only request this after 5"));
    // One mail, however many ask for it at once.
    let link = json!({ "type": "magiclink", "email": "bob@x.test" });
    app.call("POST", "/auth/v1/admin/generate_link").key(SECRET_KEY).json(link).send().await;
    app.database.run("update auth.users set confirmation_sent_at = null").await;
    let answers = futures_util::future::join_all((0..8).map(|_| ask_for("bob"))).await;
    assert_eq!(answers.iter().filter(|answer| answer.0 == 200).count(), 1);
    assert_eq!(ask_for("eve").await.0, 200);
    assert_eq!(ask_for("dan").await, (429, "over_email_send_rate_limit".into()));
    assert_eq!(sink.all().len(), 3);
}

#[tokio::test]
async fn keeps_nothing_of_a_mail_that_did_not_go() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let failed = ask(&app, "/otp", json!({ "email": "refused@x.test" })).await;
    assert_eq!(refusal(&failed), (500, "unexpected_failure".into()));
    assert_eq!(failed.json()["msg"], "Error sending confirmation email");
    let odd = ask(&app, "/otp", json!({ "email": "a..b@x.test" })).await;
    assert_eq!(refusal(&odd), (400, "email_address_invalid".into()));
    assert_eq!(app.database.scalar("select count(*) from auth.users").await, json!(0));
}

#[tokio::test]
async fn sends_what_the_application_wrote() {
    let templates = tempfile::tempdir().unwrap();
    std::fs::write(templates.path().join("magic_link.subject.txt"), "Hi {{ .Data.name }}\n")
        .unwrap();
    std::fs::write(templates.path().join("magic_link.html"), "<b>{{ .Data.name }}</b>").unwrap();
    let sink = Sink::default();
    let app = app(&sink, |mail| {
        mail.autoconfirm = true;
        mail.templates(templates.path()).unwrap();
    })
    .await;
    // A subject cannot start another header.
    let body = json!({ "email": "ada@x.test", "data": { "name": "A\r\nBcc: <eve@x.test>" } });
    assert_eq!(ask(&app, "/otp", body).await.status, StatusCode::OK);
    let mail = sink.all().pop().unwrap();
    assert!(mail.contains("Subject: Hi A  Bcc: <eve@x.test>\r\n"), "{mail}");
    assert!(mail.contains("Bcc: &lt;eve@x.test&gt;</b>"), "{mail}");
}

#[tokio::test]
async fn returns_from_a_mail_only_where_allowed() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
    for (query, referer, expected) in [
        (
            "?redirect_to=http://localhost:3000/a",
            "http://localhost:3000/b",
            "http://localhost:3000/a",
        ),
        ("?redirect_to=https://evil.test", "http://localhost:3000/b", "http://localhost:3000/b"),
        ("", "https://evil.test/", "http://localhost:3000"),
    ] {
        let call = app.call("POST", &format!("/auth/v1/recover{query}")).key(PUBLISHABLE_KEY);
        call.header("referer", referer).json(json!({ "email": "ada@x.test" })).send().await;
        let location = open(&app, &sink.link()).await;
        assert_eq!(location.split('#').next(), Some(expected));
    }
}

#[tokio::test]
async fn says_what_a_request_for_mail_lacks() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    for (path, body, expected) in [
        ("/otp", json!({}), (400, "validation_failed")),
        ("/otp", json!({ "phone": "+15551234567" }), (400, "phone_provider_disabled")),
        ("/recover", json!({ "email": "x" }), (400, "validation_failed")),
        ("/resend", json!({ "email": "a@x.test" }), (400, "validation_failed")),
        ("/resend", json!({ "type": "sms" }), (400, "validation_failed")),
        ("/resend", json!({ "type": "email_change" }), (400, "validation_failed")),
    ] {
        let answer = ask(&app, path, body.clone()).await;
        assert_eq!(refusal(&answer), (expected.0, expected.1.into()), "{path} {body}");
    }
    let settings = app.call("GET", "/auth/v1/settings").key(PUBLISHABLE_KEY).send().await;
    assert_eq!(settings.json()["mailer_autoconfirm"], false);
}

#[tokio::test]
async fn gives_no_password_to_a_server_without_tls() {
    let sink = Sink::default();
    let app = app_with(&sink, "", |_| {}).await;
    let failed = ask(&app, "/otp", json!({ "email": "ada@x.test" })).await;
    assert_eq!(refusal(&failed), (500, "unexpected_failure".into()));
    assert_eq!(*sink.lines.lock().unwrap(), "EHLO app.example\r\n");
}

/// A secret, and what is shown of it: by RFC 7636, appendix B.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[tokio::test]
async fn brings_a_code_to_a_client_that_wants_one() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let body = json!({
        "type": "signup", "email": "ada@x.test", "password": PASSWORD,
        "code_challenge": CHALLENGE, "code_challenge_method": "S256",
    });
    for (path, method) in [
        ("/signup?redirect_to=http://localhost:3000/in?a=b%26code=old", "email/signup"),
        ("/otp", "magiclink"),
        ("/recover", "recovery"),
    ] {
        assert_eq!(ask(&app, path, body.clone()).await.status, StatusCode::OK, "{path}");
        let location = open(&app, &sink.link()).await;
        assert!(!location.contains(['#']) && !location.contains("old"), "{location}");
        assert_eq!(location.contains("/in?a=b&code="), method == "email/signup", "{location}");
        let code = location.split("code=").nth(1).unwrap();
        let trade = async |code: &str, verifier: &str| {
            let body = json!({ "auth_code": code, "code_verifier": verifier });
            ask(&app, "/token?grant_type=pkce", body).await
        };
        let refused = |status: u16, code: &str| (status, code.to_owned());
        assert_eq!(refusal(&trade(code, CHALLENGE).await), refused(400, "bad_code_verifier"));
        assert_eq!(refusal(&trade(code, "").await), refused(400, "validation_failed"));
        let expire = async |sign: &str| {
            let by = format!("auth_code_issued_at = auth_code_issued_at {sign} interval '1 hour'");
            app.database.run(&format!("update auth.flow_state set {by}")).await;
        };
        expire("-").await;
        assert_eq!(refusal(&trade(code, VERIFIER).await), refused(422, "flow_state_expired"));
        expire("+").await;
        // Two at once are still one use.
        let (one, other) = tokio::join!(trade(code, VERIFIER), trade(code, VERIFIER));
        let (session, late) =
            if one.status == StatusCode::OK { (one, other) } else { (other, one) };
        assert_eq!(session.json()["user"]["email"], "ada@x.test");
        assert_eq!(refusal(&late), refused(404, "flow_state_not_found"));
        let methods = app.database.scalar(
            "select authentication_method from auth.mfa_amr_claims order by created_at desc limit 1",
        );
        assert_eq!(methods.await, json!(method));
    }
}

#[tokio::test]
async fn brings_no_code_when_nobody_keeps_the_secret() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let ada = json!({
        "email": "ada@x.test", "code_challenge": VERIFIER, "code_challenge_method": "plain",
    });
    ask(&app, "/otp", ada).await;
    app.database.run("update auth.flow_state set created_at = now() - interval '2 days'").await;
    let bob = json!({
        "email": "bob@x.test", "code_challenge": VERIFIER, "code_challenge_method": "plain",
    });
    let forgotten = sink.link();
    ask(&app, "/otp", bob).await;
    let lost = open(&app, &forgotten).await;
    assert!(lost.contains("?error=invalid_request&error_code=flow_state_not_found"), "{lost}");
    assert!(lost.contains("#error=invalid_request"), "{lost}");
    let code = open(&app, &sink.link()).await;
    let code = code.split("code=").nth(1).unwrap();
    let body = json!({ "auth_code": code, "code_verifier": VERIFIER });
    assert_eq!(ask(&app, "/token?grant_type=pkce", body).await.status, StatusCode::OK);
}

#[tokio::test]
async fn keeps_the_secret_as_long_as_its_link_lasts() {
    let sink = Sink::default();
    let url = format!("smtp://{}?tls=none", sink.listen().await);
    let mail = Mail::new(&url, "noreply@app.example").unwrap();
    let settings = |config: &mut umber::Config| {
        (config.enable_signup, config.mail) = (true, Some(mail));
        config.otp_expiry = 7 * 24 * 3600;
    };
    let app = App::with(settings, |app| app).await;
    let body = |email: &str| json!({ "email": email, "code_challenge": VERIFIER, "code_challenge_method": "plain" });
    ask(&app, "/otp", body("ada@x.test")).await;
    let link = sink.link();
    app.database.run("update auth.flow_state set created_at = now() - interval '3 days'").await;
    ask(&app, "/otp", body("bob@x.test")).await;
    assert!(open(&app, &link).await.contains("?code="));
}

#[tokio::test]
async fn refuses_a_challenge_it_cannot_check() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let odd = "/".repeat(43);
    for (challenge, method) in [
        (CHALLENGE, ""),
        ("", "s256"),
        ("short", "s256"),
        (odd.as_str(), "s256"),
        (CHALLENGE, "md5"),
    ] {
        let body = json!({
            "type": "signup", "email": "ada@x.test", "password": PASSWORD,
            "code_challenge": challenge, "code_challenge_method": method,
        });
        for path in ["/signup", "/otp", "/recover", "/resend"] {
            let answer = ask(&app, path, body.clone()).await;
            let expected = (400, "validation_failed".into());
            assert_eq!(refusal(&answer), expected, "{path} {challenge} {method}");
        }
    }
    assert!(sink.all().is_empty());
}

#[tokio::test]
async fn spends_every_token_when_one_opens() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let ada = json!({ "email": "ada@x.test", "password": PASSWORD });
    ask(&app, "/signup", ada.clone()).await;
    let confirmation = sink.link();
    ask(&app, "/recover", ada).await;
    assert!(open(&app, &sink.link()).await.contains("#access_token="));
    assert!(open(&app, &confirmation).await.contains("&error_code=otp_expired"));
    let left = "select confirmation_token || recovery_token from auth.users";
    assert_eq!(app.database.scalar(left).await, json!(""));
}

#[tokio::test]
async fn forgets_links_to_an_address_that_was_wrong() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let made = ask(&app, "/signup", json!({ "email": "wrong@x.test", "password": PASSWORD })).await;
    let path = format!("/auth/v1/admin/users/{}", made.json()["id"].as_str().unwrap());
    let right = json!({ "email": "right@x.test" });
    let changed = app.call("PUT", &path).key(SECRET_KEY).json(right).send().await;
    assert_eq!(changed.json()["email"], "right@x.test");
    assert!(open(&app, &sink.link()).await.contains("&error_code=otp_expired"));
    let after = app.call("GET", &path).key(SECRET_KEY).send().await;
    assert!(after.json()["email_confirmed_at"].is_null());
}

#[tokio::test]
async fn opens_a_link_while_something_refers_to_the_user() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    ask(&app, "/otp", json!({ "email": "ada@x.test" })).await;
    let mut long = app.context.begin(&Caller::service()).await.unwrap();
    let id = app.database.scalar("select id from auth.users").await;
    let id: uuid::Uuid = id.as_str().unwrap().parse().unwrap();
    let refer = sqlx::query("insert into public.lists (owner, title) values ($1, 'x')").bind(id);
    refer.execute(&mut *long).await.unwrap();
    let link = sink.link();
    let opening = tokio::time::timeout(std::time::Duration::from_secs(5), open(&app, &link)).await;
    assert!(opening.unwrap().contains("#access_token="));
}

#[tokio::test]
async fn opens_one_of_two_links_followed_at_once() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    for n in 0..6 {
        let user = json!({ "email": format!("{n}@x.test"), "password": PASSWORD });
        ask(&app, "/signup", user.clone()).await;
        let confirmation = sink.link();
        ask(&app, "/recover", user).await;
        let recovery = sink.link();
        let (one, other) = tokio::join!(open(&app, &confirmation), open(&app, &recovery));
        let both = one + &other;
        assert_eq!(both.matches("#access_token=").count(), 1, "{both}");
        assert_eq!(both.matches("&error_code=otp_expired").count(), 1, "{both}");
    }
}

#[tokio::test]
async fn returns_from_a_link_that_does_not_open() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    ask(&app, "/otp", json!({ "email": "ada@x.test" })).await;
    app.database.run("update auth.users set banned_until = now() + interval '1 hour'").await;
    let site = "http://localhost:3000#";
    let banned = "error=access_denied&error_code=user_banned&error_description=User+is+banned&sb=";
    assert_eq!(open(&app, &sink.link()).await, format!("{site}{banned}"));
    let unknown = open(&app, "/auth/v1/verify?type=x&token=x").await;
    assert!(unknown.starts_with(&format!("{site}error=invalid_request&error_code=validation")));
    let later = open(&app, "/auth/v1/verify?type=sms&token=x").await;
    assert!(later.starts_with(&format!("{site}error=invalid_request&error_code=validation")));
}

#[tokio::test]
async fn finishes_what_it_sends_when_the_client_hangs_up() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let asking = ask(&app, "/otp", json!({ "email": "slow@x.test" }));
    let hurry = std::time::Duration::from_millis(200);
    assert!(tokio::time::timeout(hurry, asking).await.is_err());
    let stored = "select count(*) from auth.one_time_tokens";
    for _ in 0..500 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if app.database.scalar(stored).await == json!(1) {
            break;
        }
    }
    assert!(open(&app, &sink.link()).await.contains("#access_token="));
}

/// The links in the last mail to each of these.
fn links(sink: &Sink, count: usize) -> Vec<String> {
    let all = sink.all();
    let last = all[all.len() - count..].iter();
    last.map(|mail| {
        let only = Sink { mails: Arc::new(Mutex::new(vec![mail.clone()])), ..Sink::default() };
        only.link()
    })
    .collect()
}

async fn change(app: &App, token: &str, body: Value) -> Answer {
    app.call("PUT", "/auth/v1/user").token(token).json(body).send().await
}

#[tokio::test]
async fn changes_an_address_both_agree_to() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
    app.context.create_user("bob@x.test", PASSWORD).await.unwrap();
    let token = app.context.mint_session("ada@x.test").await.unwrap().access_token;
    let taken = change(&app, &token, json!({ "email": "bob@x.test" })).await;
    assert_eq!(refusal(&taken), (422, "email_exists".into()));
    let resend = json!({ "type": "email_change", "email": "ada@x.test" });
    ask(&app, "/resend", resend.clone()).await;
    assert!(sink.all().is_empty());

    let asked = change(&app, &token, json!({ "email": "New@x.test" })).await.json();
    assert_eq!(
        (&asked["email"], &asked["new_email"]),
        (&json!("ada@x.test"), &json!("new@x.test"))
    );
    let before = links(&sink, 2);
    ask(&app, "/resend", resend).await;
    let [new, current] = &links(&sink, 2)[..] else { panic!("two mails") };
    assert!(open(&app, &before[0]).await.contains("error_code=otp_expired"));
    assert!(open(&app, current).await.contains("#message=Confirmation+link+accepted"));
    // Another address is another question.
    change(&app, &token, json!({ "email": "other@x.test" })).await;
    assert!(open(&app, new).await.contains("error_code=otp_expired"));
    let [new, current] = &links(&sink, 2)[..] else { panic!("two mails") };
    assert!(open(&app, new).await.contains("#message="));
    let left = "select email_change_token_new || '/' || length(email_change_token_current) from auth.users where email = 'ada@x.test'";
    assert_eq!(app.database.scalar(left).await, json!("/56"));
    assert!(open(&app, current).await.contains("#access_token="));
    let me = app.call("GET", "/auth/v1/user").token(&token).send().await.json();
    assert_eq!((&me["email"], &me["new_email"]), (&json!("other@x.test"), &Value::Null));
    assert_eq!(me["identities"][0]["email"], "other@x.test");
}

#[tokio::test]
async fn gives_an_administrator_the_links_to_change_an_address() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
    let link = async |kind: &str, to: &str| {
        let body = json!({ "type": kind, "email": "ada@x.test", "new_email": to });
        app.call("POST", "/auth/v1/admin/generate_link").key(SECRET_KEY).json(body).send().await
    };
    let verify = async |link: &Answer| {
        let hash = &link.json()["hashed_token"];
        ask(&app, "/verify", json!({ "type": "email_change", "token_hash": hash })).await.json()
    };
    let stale = link("email_change_current", "wrong@x.test").await;
    let current = link("email_change_current", "new@x.test").await;
    let new = link("email_change_new", "new@x.test").await;
    assert_eq!(verify(&stale).await["error_code"], "otp_expired");
    assert_eq!(verify(&new).await["code"], "200");
    assert_eq!(verify(&current).await["user"]["email"], "new@x.test");
    let bad = link("email_change_new", "nonsense").await;
    assert_eq!(refusal(&bad), (400, "validation_failed".into()));
}

#[tokio::test]
async fn changes_an_address_the_new_one_agrees_to() {
    let sink = Sink::default();
    let app = app(&sink, |mail| mail.double_confirm = false).await;
    app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
    let token = app.context.mint_session("ada@x.test").await.unwrap().access_token;
    change(&app, &token, json!({ "email": "new@x.test" })).await;
    assert_eq!(sink.all().len(), 1);
    assert!(open(&app, &sink.link()).await.contains("&type=email_change"));
    let body =
        json!({ "type": "email_change_current", "email": "new@x.test", "new_email": "a@x.test" });
    let refused =
        app.call("POST", "/auth/v1/admin/generate_link").key(SECRET_KEY).json(body).send().await;
    assert_eq!(refusal(&refused), (400, "validation_failed".into()));
}

#[tokio::test]
async fn makes_a_member_of_a_guest_who_confirms_an_address() {
    let sink = Sink::default();
    let app = guests(&sink).await;
    let guest = ask(&app, "/signup", json!({ "data": { "name": "G" } })).await.json();
    assert_eq!(
        (&guest["user"]["email"], &guest["user"]["is_anonymous"]),
        (&json!(""), &json!(true))
    );
    let token = guest["access_token"].as_str().unwrap();
    let alone = change(&app, token, json!({ "password": PASSWORD })).await;
    assert_eq!(refusal(&alone), (422, "validation_failed".into()));
    let reauthenticate = app.call("GET", "/auth/v1/reauthenticate").token(token).send().await;
    assert_eq!(refusal(&reauthenticate), (400, "validation_failed".into()));
    let asked = change(&app, token, json!({ "email": "g@x.test", "password": PASSWORD })).await;
    assert_eq!(asked.json()["is_anonymous"], true);
    assert!(open(&app, &sink.link()).await.contains("#access_token="));
    let me = app.call("GET", "/auth/v1/user").token(token).send().await.json();
    assert_eq!((&me["id"], &me["is_anonymous"]), (&guest["user"]["id"], &json!(false)));
    assert_eq!(me["app_metadata"], json!({ "provider": "email", "providers": ["email"] }));
}

async fn guests(sink: &Sink) -> App {
    let url = format!("smtp://{}?tls=none", sink.listen().await);
    let mail = Mail::new(&url, "noreply@app.example").unwrap();
    let settings = |config: &mut umber::Config| {
        (config.enable_signup, config.enable_anonymous) = (true, true);
        config.secure_password_change = true;
        config.mail = Some(mail);
    };
    App::with(settings, |app| app).await
}

#[tokio::test]
async fn guards_passwords_in_old_sessions() {
    let sink = Sink::default();
    let app = guests(&sink).await;
    let user = app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
    let token = app.context.mint_session("ada@x.test").await.unwrap().access_token;
    let password = async |word: &str, nonce: Option<&str>| {
        let body = json!({ "password": format!("the {word} password"), "nonce": nonce });
        change(&app, &token, body).await
    };
    assert_eq!(password("second", None).await.status, StatusCode::OK);
    app.database.run("update auth.sessions set created_at = now() - interval '25 hours'").await;
    assert_eq!(refusal(&password("third", None).await), (400, "reauthentication_needed".into()));
    let ask_for_code =
        async || app.call("GET", "/auth/v1/reauthenticate").token(&token).send().await;
    assert_eq!(ask_for_code().await.json(), json!({}));
    assert_eq!(refusal(&ask_for_code().await), (429, "over_email_send_rate_limit".into()));
    let mail = sink.all().pop().unwrap();
    let code = mail.split("Subject: ").nth(1).unwrap()[..6].to_owned();
    let wrong = password("third", Some("wrong")).await;
    assert_eq!(refusal(&wrong), (422, "reauthentication_not_valid".into()));
    let age = async |sign: &str| {
        let by = format!("created_at = created_at {sign} interval '2 hours'");
        app.database.run(&format!("update auth.one_time_tokens set {by}")).await;
    };
    age("-").await;
    let late = password("third", Some(&code)).await;
    assert_eq!(refusal(&late), (422, "reauthentication_not_valid".into()));
    age("+").await;
    assert_eq!(password("third", Some(&code)).await.status, StatusCode::OK);
    let spent = password("fourth", Some(&code)).await;
    assert_eq!(refusal(&spent), (422, "reauthentication_not_valid".into()));
    let unconfirm =
        format!("update auth.users set email_confirmed_at = null where id = '{}'", user.id);
    app.database.run(&unconfirm).await;
    assert_eq!(refusal(&ask_for_code().await), (422, "email_not_confirmed".into()));
}

async fn administer(app: &App, id: &str, body: Value) -> Answer {
    let path = format!("/auth/v1/admin/users/{id}");
    app.call("PUT", &path).key(SECRET_KEY).json(body).send().await
}

#[tokio::test]
async fn forgets_a_change_asked_for_by_whoever_had_the_account() {
    let sink = Sink::default();
    let app = app(&sink, |mail| mail.double_confirm = false).await;
    let id = app.context.create_user("ada@x.test", PASSWORD).await.unwrap().id.to_string();
    let mut mails = 0;
    for (index, by) in ["owner", "administrator", "correction"].into_iter().enumerate() {
        let address = if index < 2 { "ada@x.test" } else { "right@x.test" };
        let stolen = app.context.mint_session("ada@x.test").await.unwrap().access_token;
        change(&app, &stolen, json!({ "email": "evil@x.test" })).await;
        mails += 1;
        let link = sink.link();
        let own = app.context.mint_session("ada@x.test").await.unwrap().access_token;
        let answer = match by {
            "owner" => change(&app, &own, json!({ "password": "another password" })).await,
            "administrator" => {
                administer(&app, &id, json!({ "password": "a third password" })).await
            }
            _ => administer(&app, &id, json!({ "email": address })).await,
        };
        assert_eq!(answer.json()["new_email"], Value::Null, "{by}");
        // Anyone who knows the address may ask for that mail again.
        ask(&app, "/resend", json!({ "type": "email_change", "email": address })).await;
        assert_eq!(sink.all().len(), mails, "{by}");
        assert!(open(&app, &link).await.contains("error_code=otp_expired"), "{by}");
    }
}

#[tokio::test]
async fn holds_nothing_while_the_mail_server_hangs() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let address = "hangs@x.test";
    app.context.create_user(address, PASSWORD).await.unwrap();
    app.context.create_user("asks@x.test", PASSWORD).await.unwrap();
    let token = app.context.mint_session(address).await.unwrap().access_token;
    let other = app.context.mint_session("asks@x.test").await.unwrap().access_token;
    let new = |name: &str| json!({ "email": format!("{name}-hangs@x.test"), "password": PASSWORD });
    let all = json!({
        "email": "next-hangs@x.test", "password": "another password", "data": { "a": 1 },
    });
    let invite = app.call("POST", "/auth/v1/invite").key(SECRET_KEY).json(new("invited"));
    let waiting = futures_util::future::join_all::<
        Vec<std::pin::Pin<Box<dyn Future<Output = Answer> + '_>>>,
    >(vec![
        Box::pin(change(&app, &other, all)),
        Box::pin(ask(&app, "/signup", new("signup"))),
        Box::pin(ask(&app, "/otp", new("otp"))),
        Box::pin(ask(&app, "/recover", json!({ "email": address }))),
        Box::pin(invite.send()),
    ]);
    let meanwhile = async {
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        // This one asks for a mail too, and is told that another is on its way.
        let again = app.call("GET", "/auth/v1/reauthenticate").token(&token).send().await;
        assert_eq!(refusal(&again), (429, "over_email_send_rate_limit".into()));
        let busy = "select count(*) from pg_stat_activity
            where datname = current_database() and usename = 'supabase_auth_admin' and state <> 'idle'";
        assert_eq!(app.database.scalar(busy).await, json!(0));
        let sign_ins = (0..12).map(|index| {
            let email = if index % 2 == 0 { "asks@x.test" } else { address };
            let body = json!({ "email": email, "password": PASSWORD });
            ask(&app, "/token?grant_type=password", body)
        });
        let answers = futures_util::future::join_all(sign_ins).await;
        assert!(answers.iter().all(|answer| answer.status == StatusCode::OK));
    };
    tokio::select! {
        _ = waiting => panic!("no mail goes"),
        () = meanwhile => {}
    }
    let left =
        "select count(*) from auth.users where email like '%-hangs@x.test' or email_change <> ''";
    assert_eq!(app.database.scalar(left).await, json!(0));
}

#[tokio::test]
async fn records_no_mail_to_somebody_who_changed_meanwhile() {
    let sink = Sink::default();
    let app = app(&sink, |mail| mail.double_confirm = false).await;
    let id = app.context.create_user("slow@x.test", PASSWORD).await.unwrap().id.to_string();
    // The session that asks ends before its mail has gone.
    let stolen = app.context.mint_session("slow@x.test").await.unwrap().access_token;
    let own = app.context.mint_session("slow@x.test").await.unwrap().access_token;
    let asking = change(&app, &stolen, json!({ "email": "evil-slow@x.test" }));
    let ending = app.call("POST", "/auth/v1/logout?scope=others").token(&own).send();
    let (asked, ended) = sink.while_sending(asking, ending).await;
    assert_eq!(ended.status, StatusCode::NO_CONTENT);
    assert_eq!(refusal(&asked), (403, "session_not_found".into()));
    assert!(open(&app, &sink.link()).await.contains("error_code=otp_expired"));
    assert_eq!(app.database.scalar("select email_change from auth.users").await, json!(""));
    // The address a recovery goes to is given up.
    let recovering = ask(&app, "/recover", json!({ "email": "slow@x.test" }));
    let correcting = administer(&app, &id, json!({ "email": "right@x.test" }));
    let (recovered, corrected) = sink.while_sending(recovering, correcting).await;
    assert_eq!((recovered.status, recovered.json()), (StatusCode::OK, json!({})));
    assert_eq!(corrected.json()["email"], "right@x.test");
    assert_eq!(sink.all().len(), 2);
    assert!(open(&app, &sink.link()).await.contains("error_code=otp_expired"));
}

#[tokio::test]
async fn brings_back_no_change_that_ended_while_it_was_resent() {
    let sink = Sink::default();
    let app = app(&sink, |mail| mail.double_confirm = false).await;
    let id = app.context.create_user("ada@x.test", PASSWORD).await.unwrap().id.to_string();
    let stolen = app.context.mint_session("ada@x.test").await.unwrap().access_token;
    change(&app, &stolen, json!({ "email": "evil-slow@x.test" })).await;
    let resending = ask(&app, "/resend", json!({ "type": "email_change", "email": "ada@x.test" }));
    let ends = "update auth.users set email_change = '', email_change_confirm_status = 0";
    let (resent, ()) = sink.while_sending(resending, app.database.run(ends)).await;
    assert_eq!((resent.status, resent.json()), (StatusCode::OK, json!({})));
    assert_eq!(sink.all().len(), 2);
    assert!(open(&app, &sink.link()).await.contains("error_code=otp_expired"));
    let me = app.call("GET", &format!("/auth/v1/admin/users/{id}")).key(SECRET_KEY).send().await;
    assert_eq!(me.json()["new_email"], Value::Null);
}

#[tokio::test]
async fn opens_only_so_many_lines_to_the_mail_server() {
    let sink = Sink::default();
    let url = format!("smtp://{}?tls=none", sink.listen().await);
    let mut mail = Mail::new(&url, "noreply@app.example").unwrap();
    mail.rate_limit = 0;
    let settings = |config: &mut umber::Config| {
        (config.enable_signup, config.mail) = (true, Some(mail));
        config.auth_rate_limit = 0;
    };
    let app = App::with(settings, |app| app).await;
    let asking = (0..30).map(|n| ask(&app, "/otp", json!({ "email": format!("{n}-slow@x.test") })));
    let answers = futures_util::future::join_all(asking).await;
    assert_eq!(sink.busy.lock().unwrap().1, 20);
    assert!(answers.iter().all(|answer| answer.status == StatusCode::OK));
    assert_eq!(sink.all().len(), 30);
}

#[tokio::test]
async fn ends_a_code_that_nobody_traded_with_the_sessions() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let id = app.context.create_user("ada@x.test", PASSWORD).await.unwrap().id.to_string();
    let asking = json!({
        "email": "ada@x.test", "code_challenge": VERIFIER, "code_challenge_method": "plain",
    });
    for by in ["owner", "administrator", "sign-out", "correction"] {
        ask(&app, "/recover", asking.clone()).await;
        let location = open(&app, &sink.link()).await;
        let code = location.split("code=").nth(1).unwrap();
        let own = app.context.mint_session("ada@x.test").await.unwrap().access_token;
        match by {
            "owner" => change(&app, &own, json!({ "password": "another password" })).await,
            "administrator" => {
                administer(&app, &id, json!({ "password": "a third password" })).await
            }
            "sign-out" => app.call("POST", "/auth/v1/logout").token(&own).send().await,
            _ => administer(&app, &id, json!({ "email": "right@x.test" })).await,
        };
        let body = json!({ "auth_code": code, "code_verifier": VERIFIER });
        let late = ask(&app, "/token?grant_type=pkce", body).await;
        assert_eq!(refusal(&late), (404, "flow_state_not_found".into()), "{by}");
    }
}

#[tokio::test]
async fn trades_a_code_or_changes_the_password_when_both_come_at_once() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let id = app.context.create_user("ada@x.test", PASSWORD).await.unwrap().id.to_string();
    let asking = json!({
        "email": "ada@x.test", "code_challenge": VERIFIER, "code_challenge_method": "plain",
    });
    for _ in 0..6 {
        ask(&app, "/recover", asking.clone()).await;
        let location = open(&app, &sink.link()).await;
        let code = location.split("code=").nth(1).unwrap().to_owned();
        let trade = async |after: u64| {
            tokio::time::sleep(std::time::Duration::from_millis(after)).await;
            let body = json!({ "auth_code": code, "code_verifier": VERIFIER });
            ask(&app, "/token?grant_type=pkce", body).await.status.as_u16()
        };
        let correct = administer(&app, &id, json!({ "email": "ada@x.test" }));
        let (corrected, first, second) = tokio::join!(correct, trade(0), trade(2));
        assert_eq!(corrected.status, StatusCode::OK);
        assert!([200, 404].contains(&first) && [200, 404].contains(&second), "{first} {second}");
    }
}

#[tokio::test]
async fn lets_a_banned_user_do_nothing_with_a_session_from_before() {
    let sink = Sink::default();
    let app = app(&sink, |mail| mail.double_confirm = false).await;
    let id = app.context.create_user("slow@x.test", PASSWORD).await.unwrap().id.to_string();
    let stolen = app.context.mint_session("slow@x.test").await.unwrap().access_token;
    // One whose mail is on its way when the ban comes.
    let asking = change(&app, &stolen, json!({ "email": "evil-slow@x.test" }));
    let banning = async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        administer(&app, &id, json!({ "ban_duration": "1h" })).await
    };
    let (asked, _) = tokio::join!(asking, banning);
    let banned = (403, "user_banned".to_owned());
    assert_eq!(refusal(&asked), banned);
    let mails = sink.all().len();
    for (method, path, body) in [
        ("GET", "/user", json!({})),
        ("PUT", "/user", json!({ "password": "another password" })),
        ("PUT", "/user", json!({ "email": "evil@x.test" })),
        ("PUT", "/user", json!({ "data": { "a": 1 } })),
        ("GET", "/reauthenticate", json!({})),
        ("POST", "/logout", json!({})),
    ] {
        let call = app.call(method, &format!("/auth/v1{path}")).token(&stolen).json(body);
        assert_eq!(refusal(&call.send().await), banned, "{method} {path}");
    }
    assert_eq!(sink.all().len(), mails);
    administer(&app, &id, json!({ "ban_duration": "none" })).await;
    assert!(open(&app, &sink.link()).await.contains("error_code=otp_expired"));
    let me = app.call("GET", "/auth/v1/user").token(&stolen).send().await.json();
    assert_eq!((&me["email"], &me["new_email"]), (&json!("slow@x.test"), &Value::Null));
}

#[tokio::test]
async fn sends_one_mail_to_somebody_new_who_asks_twice_at_once() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let body = json!({ "email": "slow@x.test", "password": PASSWORD });
    let (one, other) =
        sink.while_sending(ask(&app, "/signup", body.clone()), ask(&app, "/otp", body)).await;
    let statuses = [one.status.as_u16(), other.status.as_u16()];
    assert_eq!((statuses, sink.all().len()), ([200, 429], 1));
    assert!(open(&app, &sink.link()).await.contains("#access_token="));
}

#[tokio::test]
async fn asks_the_applications_triggers_before_it_sends() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    app.database
        .run(
            "create function public.only_ours() returns trigger language plpgsql as $$ begin
               if new.email not like '%@ours.test' then raise 'not one of ours'; end if;
               new.raw_user_meta_data = new.raw_user_meta_data || '{\"team\": \"ours\"}'; return new;
             end $$;
             create trigger only_ours before insert on auth.users
               for each row execute function public.only_ours()",
        )
        .await;
    let refused = async |path: &str| {
        let body = json!({ "email": "ada@x.test", "password": PASSWORD });
        assert_eq!(ask(&app, path, body).await.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(sink.all().is_empty());
    };
    refused("/signup").await;
    refused("/otp").await;
    // One that waits for the end of the transaction is asked as well.
    app.database
        .run(
            "drop trigger only_ours on auth.users;
             create constraint trigger only_ours after insert on auth.users
               deferrable initially deferred for each row execute function public.only_ours()",
        )
        .await;
    refused("/signup").await;
    app.database
        .run(
            "drop trigger only_ours on auth.users;
             create trigger only_ours before insert on auth.users
               for each row execute function public.only_ours()",
        )
        .await;
    let made =
        ask(&app, "/signup", json!({ "email": "ada@ours.test", "password": PASSWORD })).await;
    assert_eq!(made.json()["user_metadata"]["team"], "ours");
    assert_eq!(sink.all().len(), 1);
    assert_eq!(app.database.scalar("select count(*) from auth.users").await, json!(1));
}

#[tokio::test]
async fn keeps_the_secret_of_each_kind_of_link_apart() {
    let sink = Sink::default();
    let app = app(&sink, |mail| mail.double_confirm = false).await;
    app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
    let token = app.context.mint_session("ada@x.test").await.unwrap().access_token;
    let shown = |secret: &str, email: &str| json!({ "email": email, "code_challenge": secret, "code_challenge_method": "plain" });
    let (first, second) = ("1".repeat(43), "2".repeat(43));
    ask(&app, "/recover", shown(&first, "ada@x.test")).await;
    let recovery = sink.link();
    change(&app, &token, shown(&second, "new@x.test")).await;
    let location = open(&app, &recovery).await;
    let code = location.split("code=").nth(1).unwrap();
    let body = json!({ "auth_code": code, "code_verifier": first });
    assert_eq!(ask(&app, "/token?grant_type=pkce", body).await.status, StatusCode::OK);
}

#[tokio::test]
async fn trades_codes_for_everyone_behind_one_address() {
    let sink = Sink::default();
    let url = format!("smtp://{}?tls=none", sink.listen().await);
    let mail = Mail::new(&url, "noreply@app.example").unwrap();
    let settings = |config: &mut umber::Config| {
        (config.enable_signup, config.mail) = (true, Some(mail));
        config.auth_rate_limit = 2;
    };
    let app = App::with(settings, |app| app).await;
    let secret = "s".repeat(43);
    let body = json!({
        "email": "ada@x.test", "code_challenge": secret, "code_challenge_method": "plain",
    });
    ask(&app, "/otp", body).await;
    let location = open(&app, &sink.link()).await;
    let code = location.split("code=").nth(1).unwrap();
    for _ in 0..5 {
        let body = json!({ "auth_code": code, "code_verifier": "x".repeat(43) });
        let answer = ask(&app, "/token?grant_type=pkce", body).await;
        assert_eq!(refusal(&answer), (400, "bad_code_verifier".into()));
    }
    let body = json!({ "auth_code": code, "code_verifier": secret });
    assert_eq!(ask(&app, "/token?grant_type=pkce", body).await.status, StatusCode::OK);
}

/// Whatever changed the address, and whether or not it ended what was out.
#[tokio::test]
async fn opens_only_what_went_to_the_address_there_is() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
    ask(&app, "/recover", json!({ "email": "ada@x.test" })).await;
    app.database.run("update auth.users set email = 'new@x.test'").await;
    assert!(open(&app, &sink.link()).await.contains("error_code=otp_expired"));
    app.database.run("update auth.users set email = 'ada@x.test'").await;
    assert!(open(&app, &sink.link()).await.contains("#access_token="));
}

#[tokio::test]
async fn tells_people_what_changed_about_their_account() {
    let sink = Sink::default();
    let url = format!("smtp://{}?tls=none", sink.listen().await);
    let mut mail = Mail::new(&url, "An App <noreply@app.example>").unwrap();
    (mail.frequency, mail.rate_limit) = (0, 10);
    mail.notices = AccountNotices::parse("all").unwrap();
    let sms = |name: &str| {
        let vars = [
            ("UMBER_SMS_PROVIDER", "vonage"),
            ("UMBER_SMS_ACCOUNT", "a"),
            ("UMBER_SMS_SECRET", "b"),
            ("UMBER_SMS_FROM", "App"),
            ("UMBER_SMS_AUTOCONFIRM", "true"),
        ];
        vars.iter().find(|(known, _)| *known == name).map(|(_, value)| (*value).to_owned())
    };
    let settings = |config: &mut umber::Config| {
        (config.mail, config.sms) = (Some(mail), Sms::from_vars(sms).unwrap());
        config.enable_manual_linking = true;
    };
    let app = App::with(settings, |app| app).await;
    let email = "ada@x.test";
    app.context.create_user(email, PASSWORD).await.unwrap();
    let token = app.context.mint_session(email).await.unwrap().access_token;
    let mine = async |method: &str, path: &str, body: Value| {
        let path = format!("/auth/v1{path}");
        app.call(method, &path).key(PUBLISHABLE_KEY).token(&token).json(body).send().await
    };
    let last = || sink.all().pop().unwrap_or_default().replace("=\r\n", "");

    mine("PUT", "/user", json!({ "password": "another password" })).await;
    assert!(last().contains("Subject: Your password was changed"), "{}", last());
    mine("PUT", "/user", json!({ "phone": "15550100001" })).await;
    assert!(
        last().contains(&format!(
            "Your phone account was linked as a new sign-in method for {email}."
        )),
        "{}",
        last()
    );
    mine("PUT", "/user", json!({ "phone": "15550100002" })).await;
    assert!(last().contains("from 15550100001 to 15550100002."), "{}", last());
    let user = mine("GET", "/user", Value::Null).await.json();
    let identities = user["identities"].as_array().unwrap();
    let phone = identities.iter().find(|identity| identity["provider"] == "phone").unwrap();
    let phone = phone["identity_id"].as_str().unwrap();
    mine("DELETE", &format!("/user/identities/{phone}"), Value::Null).await;
    assert!(last().contains("Your phone account was removed"), "{}", last());
    let factor = mine("POST", "/factors", json!({ "factor_type": "totp" })).await.json();
    let factor = factor["id"].as_str().unwrap();
    mine("DELETE", &format!("/factors/{factor}"), Value::Null).await;
    assert!(last().contains("verification method totp was removed"), "{}", last());

    let new = json!({ "type": "email_change_new", "email": email, "new_email": "eve@x.test" });
    let link = async |body: Value| {
        let made = app.call("POST", "/auth/v1/admin/generate_link").key(SECRET_KEY).json(body);
        made.send().await.json()["hashed_token"].clone()
    };
    let half = link(new.clone()).await;
    let mut other = new;
    other["type"] = json!("email_change_current");
    let whole = link(other).await;
    let before = sink.all().len();
    for (hash, mails) in [(half, 0), (whole, 1)] {
        let body = json!({ "type": "email_change", "token_hash": hash });
        assert_eq!(ask(&app, "/verify", body).await.status, StatusCode::OK);
        assert_eq!(sink.all().len(), before + mails);
    }
    assert!(last().contains(&format!("To: {email}")), "{}", last());
    assert!(last().contains(&format!("from {email} to eve@x.test.")), "{}", last());

    // Six went and four are left; the change is made all the same.
    app.database.run("update auth.users set email = 'refused@x.test'").await;
    let token = app.context.mint_session("refused@x.test").await.unwrap().access_token;
    for n in 0..6 {
        let password = json!({ "password": format!("password number {n}") });
        assert_eq!(change(&app, &token, password).await.status, StatusCode::OK);
    }
    assert_eq!(sink.all().len(), before + 1);
    let lines = sink.lines.lock().unwrap().clone();
    assert_eq!(lines.matches("RCPT TO:<refused@x.test>").count(), 4);
}

#[tokio::test]
async fn tells_of_a_factor_however_its_id_is_written() {
    let sink = Sink::default();
    let all = |mail: &mut Mail| mail.notices = AccountNotices::parse("all").unwrap();
    let app = app(&sink, all).await;
    let ada = Person::new(&app).await;
    let (factor, secret) = ada.enroll("phone").await;
    let verified = ada.verify(&factor.to_uppercase(), &code(&secret, 0)).await;
    assert_eq!(verified.status, StatusCode::OK);
    assert!(sink.all().pop().unwrap().contains("verification method totp was added"));
}
