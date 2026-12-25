use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use ferrumbase::sqlx;
use ferrumbase::{Caller, Mail};
use ferrumbase_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const PASSWORD: &str = "a long password";

/// The mails given to a server that takes everything, and all it was told.
#[derive(Clone, Default)]
struct Sink {
    mails: Arc<Mutex<Vec<String>>>,
    lines: Arc<Mutex<String>>,
}

impl Sink {
    async fn listen(&self) -> String {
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
                    self.mails.lock().unwrap().push(std::mem::take(&mut said));
                    data = false;
                    b"250 kept\r\n"
                }
                _ if data => b"",
                "DATA" => {
                    data = true;
                    b"354 go on\r\n"
                }
                line if line.starts_with("EHLO") => b"250-sink\r\n250 AUTH PLAIN\r\n",
                line if line.starts_with("AUTH") => b"235 welcome\r\n",
                line if line.contains("slow") => {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    b"250 fine\r\n"
                }
                line if line.contains("refused") => b"550 nobody here\r\n",
                _ => b"250 fine\r\n",
            };
            client.write_all(reply).await?;
            line.clear();
        }
        Ok(())
    }

    fn all(&self) -> Vec<String> {
        self.mails.lock().unwrap().clone()
    }

    /// The last mail's link, below the server's own address.
    fn link(&self) -> String {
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
    let settings = |config: &mut ferrumbase::Config| {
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
        ("/otp", json!({ "phone": "+15551234567" }), (501, "not_supported")),
        ("/recover", json!({ "email": "x" }), (400, "validation_failed")),
        ("/resend", json!({ "email": "a@x.test" }), (400, "validation_failed")),
        ("/resend", json!({ "type": "sms" }), (501, "not_supported")),
        ("/resend", json!({ "type": "email_change" }), (501, "not_supported")),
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

#[tokio::test]
async fn refuses_a_client_that_wants_a_code() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let body = json!({
        "type": "signup", "email": "ada@x.test", "password": PASSWORD, "code_challenge": "x",
    });
    for path in ["/signup", "/otp", "/recover", "/resend"] {
        let answer = ask(&app, path, body.clone()).await;
        assert_eq!(refusal(&answer), (501, "not_supported".into()), "{path}");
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
    let later = open(&app, "/auth/v1/verify?type=email_change&token=x").await;
    assert!(later.starts_with(&format!("{site}error=server_error&error_code=not_supported")));
}

#[tokio::test]
async fn finishes_what_it_sends_when_the_client_hangs_up() {
    let sink = Sink::default();
    let app = app(&sink, |_| {}).await;
    let asking = ask(&app, "/otp", json!({ "email": "slow@x.test" }));
    let hurry = std::time::Duration::from_millis(200);
    assert!(tokio::time::timeout(hurry, asking).await.is_err());
    let stored = "select count(*) from auth.one_time_tokens";
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if app.database.scalar(stored).await == json!(1) {
            break;
        }
    }
    assert!(open(&app, &sink.link()).await.contains("#access_token="));
}
