use axum::http::{HeaderValue, StatusCode};
use serde_json::{Value, json};
use umber_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY, sign};

const PASSWORD: &str = "a long password";

trait AuthCalls {
    async fn auth(&self, path: &str, body: Value) -> Answer;
    async fn admin(&self, method: &str, path: &str, body: Value) -> Answer;
    async fn me(&self, method: &str, token: &str, body: Value) -> Answer;
    async fn new_user(&self, email: &str) -> Value;
    async fn sign_in(&self, email: &str) -> Value;
    async fn refresh(&self, token: &str) -> Answer;
    async fn link(&self, body: Value) -> Value;
}

impl AuthCalls for App {
    async fn auth(&self, path: &str, body: Value) -> Answer {
        let call = self.call("POST", &format!("/auth/v1{path}")).key(PUBLISHABLE_KEY);
        call.header("user-agent", "tests").json(body).send().await
    }

    async fn admin(&self, method: &str, path: &str, body: Value) -> Answer {
        let call = self.call(method, &format!("/auth/v1/admin{path}")).key(SECRET_KEY);
        call.json(body).send().await
    }

    async fn me(&self, method: &str, token: &str, body: Value) -> Answer {
        self.call(method, "/auth/v1/user").token(token).json(body).send().await
    }

    async fn new_user(&self, email: &str) -> Value {
        let body = json!({ "email": email, "password": PASSWORD, "email_confirm": true });
        self.admin("POST", "/users", body).await.json()
    }

    async fn sign_in(&self, email: &str) -> Value {
        let body = json!({ "email": email, "password": PASSWORD });
        self.auth("/token?grant_type=password", body).await.json()
    }

    async fn refresh(&self, token: &str) -> Answer {
        self.auth("/token?grant_type=refresh_token", json!({ "refresh_token": token })).await
    }

    async fn link(&self, body: Value) -> Value {
        self.admin("POST", "/generate_link", body).await.json()
    }
}

/// Status and code of a refusal.
fn refusal(answer: &Answer) -> (u16, String) {
    let code = answer.json()["error_code"].as_str().unwrap_or_default().to_owned();
    assert_eq!(answer.header("x-sb-error-code"), code);
    (answer.status.as_u16(), code)
}

fn refused(status: u16, code: &str) -> (u16, String) {
    (status, code.into())
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

#[tokio::test]
async fn opens_records_and_ends_sessions() {
    let app = App::start().await;
    let user = app.new_user("ada@x.test").await;
    let first = app.sign_in("ada@x.test").await;
    let second = app.sign_in("ada@x.test").await;
    let token = text(&first["access_token"]);
    assert_eq!(app.me("GET", token, json!({})).await.json()["id"], user["id"]);
    let device =
        app.database.scalar("select user_agent || ' ' || host(ip) from auth.sessions limit 1");
    assert_eq!(device.await, json!("tests 127.0.0.1"));

    let logout = async |token: &str, scope: &str| {
        app.call("POST", &format!("/auth/v1/logout{scope}")).token(token).send().await
    };
    assert_eq!(refusal(&logout(token, "?scope=all").await), refused(400, "validation_failed"));
    assert_eq!(logout(token, "?scope=others").await.status, StatusCode::NO_CONTENT);
    let gone = app.me("GET", text(&second["access_token"]), json!({})).await;
    assert_eq!(refusal(&gone), refused(403, "session_not_found"));
    assert_eq!(logout(token, "?scope=local").await.status, StatusCode::NO_CONTENT);
    let third = app.sign_in("ada@x.test").await;
    assert_eq!(logout(text(&third["access_token"]), "").await.status, StatusCode::NO_CONTENT);
    let left = app.database.scalar("select count(*) from auth.refresh_tokens");
    assert_eq!(left.await, json!(0));
}

#[tokio::test]
async fn refreshes_once_per_token() {
    let app = App::with(|config| config.refresh_reuse_interval = 0, |app| app).await;
    app.new_user("ada@x.test").await;
    let session = app.sign_in("ada@x.test").await;
    let first = text(&session["refresh_token"]);
    let second = app.refresh(first).await.json();
    let second = text(&second["refresh_token"]);
    assert_ne!(first, second);
    // The answer may have been lost, so the token it was traded for comes again.
    assert_eq!(app.refresh(first).await.json()["refresh_token"], second);
    let third = app.refresh(second).await.json();
    // Two behind is a copy somebody kept.
    let replayed = app.refresh(first).await;
    assert_eq!(refusal(&replayed), refused(400, "refresh_token_already_used"));
    let ended = app.refresh(text(&third["refresh_token"])).await;
    assert_eq!(refusal(&ended), refused(400, "refresh_token_already_used"));

    for (token, code) in [("", "validation_failed"), ("abcdefghijkl", "refresh_token_not_found")] {
        assert_eq!(refusal(&app.refresh(token).await), refused(400, code));
    }
}

#[tokio::test]
async fn gives_simultaneous_refreshes_one_successor() {
    let app = App::start().await;
    app.new_user("ada@x.test").await;
    let session = app.sign_in("ada@x.test").await;
    let token = text(&session["refresh_token"]);
    let answers = futures_util::future::join_all((0..8).map(|_| app.refresh(token))).await;
    let mut next: Vec<_> =
        answers.iter().map(|answer| text(&answer.json()["refresh_token"]).to_owned()).collect();
    next.dedup();
    assert_eq!(next.len(), 1);
}

#[tokio::test]
async fn refuses_sessions_that_ended_otherwise() {
    let app = App::start().await;
    let user = app.new_user("ada@x.test").await;
    let session = app.sign_in("ada@x.test").await;
    let refresh = text(&session["refresh_token"]);
    let ban = |length: &str| json!({ "ban_duration": length });
    let path = format!("/users/{}", text(&user["id"]));
    app.admin("PUT", &path, ban("1h")).await;
    assert_eq!(refusal(&app.refresh(refresh).await), refused(400, "user_banned"));
    let link = app.link(json!({ "type": "magiclink", "email": "ada@x.test" })).await;
    let opening = json!({ "type": "magiclink", "token_hash": link["hashed_token"] });
    assert_eq!(refusal(&app.auth("/verify", opening).await), refused(403, "user_banned"));
    let typing = json!({ "type": "magiclink", "email": "ada@x.test", "token": link["email_otp"] });
    assert_eq!(refusal(&app.auth("/verify", typing).await), refused(403, "user_banned"));
    assert_eq!(app.sign_in("ada@x.test").await["error_code"], "user_banned");
    app.admin("PUT", &path, ban("none")).await;
    assert_eq!(app.refresh(refresh).await.status, StatusCode::OK);

    app.database.run("update auth.sessions set not_after = now()").await;
    assert_eq!(refusal(&app.refresh(refresh).await), refused(400, "session_expired"));
    let over = app.me("GET", text(&session["access_token"]), json!({})).await;
    assert_eq!(refusal(&over), refused(403, "session_not_found"));
}

#[tokio::test]
async fn knows_who_a_token_belongs_to() {
    let app = App::start().await;
    let ask = async |token: &str| refusal(&app.me("GET", token, json!({})).await);
    assert_eq!(ask("garbage").await, refused(403, "bad_jwt"));
    assert_eq!(ask(&sign(json!({ "role": "authenticated" }))).await, refused(403, "bad_jwt"));
    let nobody = uuid::Uuid::new_v4();
    let sessionless = sign(json!({ "sub": nobody }));
    assert_eq!(ask(&sessionless).await, refused(403, "session_not_found"));
    let unknown = sign(json!({ "sub": nobody, "session_id": nobody }));
    assert_eq!(ask(&unknown).await, refused(403, "session_not_found"));
    let basic = app.call("GET", "/auth/v1/user").key(PUBLISHABLE_KEY);
    let basic = basic.header("authorization", "Basic x").send().await;
    assert_eq!(refusal(&basic), refused(401, "no_authorization"));
    let users = app.call("GET", "/auth/v1/admin/users").token("garbage").send().await;
    assert_eq!(refusal(&users), refused(403, "not_admin"));
}

#[tokio::test]
async fn lets_users_change_themselves() {
    let app = App::start().await;
    app.new_user("ada@x.test").await;
    let session = app.sign_in("ada@x.test").await;
    let token = text(&session["access_token"]);
    let change = async |body: Value| app.me("PUT", token, body).await;
    for (body, expected) in [
        (json!({ "password": "short" }), refused(422, "weak_password")),
        (json!({ "password": PASSWORD }), refused(422, "same_password")),
        (json!({ "email": "new@x.test" }), refused(501, "not_supported")),
        (json!({ "phone": "+15551234567" }), refused(400, "phone_provider_disabled")),
    ] {
        assert_eq!(refusal(&change(body).await), expected);
    }
    let kept = change(json!({ "email": "ADA@x.test", "data": { "a": 1, "b": 2 } })).await;
    assert_eq!(kept.json()["user_metadata"]["a"], 1);
    let changed = change(json!({ "password": "another password", "data": { "a": null } })).await;
    assert_eq!(changed.json()["user_metadata"], json!({ "email_verified": true, "b": 2 }));
    assert_eq!(app.sign_in("ada@x.test").await["error_code"], "invalid_credentials");
}

#[tokio::test]
async fn keeps_an_administrators_change_made_meanwhile() {
    let app = App::start().await;
    let user = app.new_user("ada@x.test").await;
    let session = app.sign_in("ada@x.test").await;
    let path = format!("/users/{}", text(&user["id"]));
    let grant = json!({ "app_metadata": { "admin": true } });
    app.admin("PUT", &path, grant).await;
    // Hashing keeps the user's request busy while the administrator's passes it.
    let change = json!({ "password": "another password", "data": { "a": 1 } });
    let changing = app.me("PUT", text(&session["access_token"]), change);
    let revoking = async {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        app.admin("PUT", &path, json!({ "app_metadata": { "admin": null } })).await
    };
    let (changed, _) = tokio::join!(changing, revoking);
    assert_eq!(changed.json()["user_metadata"]["a"], 1);
    let after = app.admin("GET", &path, json!({})).await.json();
    assert_eq!(after["app_metadata"]["admin"], Value::Null);
}

#[tokio::test]
async fn administers_users() {
    let app = App::start().await;
    let id = "11111111-1111-4111-8111-111111111111";
    let made = app
        .admin(
            "POST",
            "/users",
            json!({
                "id": id, "email": "Ada@X.test", "role": "editor", "ban_duration": "1h",
                "user_metadata": { "name": "Ada" }, "app_metadata": { "plan": "free" },
            }),
        )
        .await
        .json();
    assert_eq!((text(&made["id"]), text(&made["email"])), (id, "ada@x.test"));
    assert_eq!(made["role"], "editor");
    assert!(made["banned_until"].is_string() && made["email_confirmed_at"].is_null());
    assert_eq!(made["app_metadata"]["plan"], "free");
    assert_eq!(made["identities"][0]["identity_data"]["email"], "ada@x.test");

    let create = async |body: Value| refusal(&app.admin("POST", "/users", body).await);
    for (body, expected) in [
        (json!({}), refused(400, "validation_failed")),
        (json!({ "email": "x" }), refused(400, "validation_failed")),
        (json!({ "email": "b@x.test", "id": "x" }), refused(400, "validation_failed")),
        (json!({ "email": "b@x.test", "ban_duration": "x" }), refused(400, "validation_failed")),
        (json!({ "email": "b@x.test", "password": "short" }), refused(422, "weak_password")),
        (json!({ "email": "b@x.test", "password_hash": "x" }), refused(400, "validation_failed")),
        (json!({ "phone": "x" }), refused(400, "validation_failed")),
        (json!({ "email": "ADA@x.test" }), refused(422, "email_exists")),
    ] {
        assert_eq!(create(body.clone()).await, expected, "{body}");
    }
    let hash = bcrypt::hash(PASSWORD, 4).unwrap();
    app.admin(
        "POST",
        "/users",
        json!({ "email": "hashed@x.test", "password_hash": hash, "email_confirm": true }),
    )
    .await;
    assert!(app.sign_in("hashed@x.test").await["access_token"].is_string());

    let path = format!("/users/{id}");
    let update = async |body: Value| app.admin("PUT", &path, body).await;
    let changed = update(json!({
        "email": "new@x.test", "role": "authenticated", "password": PASSWORD,
        "ban_duration": "none", "email_confirm": true, "app_metadata": { "plan": "paid" },
    }))
    .await
    .json();
    assert_eq!(changed["email"], "new@x.test");
    assert_eq!(changed["identities"][0]["email"], "new@x.test");
    assert_eq!(changed["app_metadata"]["plan"], "paid");
    assert!(changed["banned_until"].is_null());
    assert!(app.sign_in("new@x.test").await["access_token"].is_string());
    let noted = update(json!({ "user_metadata": { "name": null } })).await.json();
    assert_eq!(noted["user_metadata"], json!({ "email_verified": true }));
    let taken = update(json!({ "email": "hashed@x.test" })).await;
    assert_eq!(refusal(&taken), refused(422, "email_exists"));
    assert_eq!(
        refusal(&update(json!({ "password": "short" })).await),
        refused(422, "weak_password")
    );

    let get = async |path: &str| app.admin("GET", path, json!({})).await;
    assert_eq!(get(&path).await.json()["email"], "new@x.test");
    assert_eq!(refusal(&get("/users/x").await), refused(404, "validation_failed"));
    // Softly, a trace is left, which goes the second time.
    for _ in 0..2 {
        let soft = app.admin("DELETE", &path, json!({ "should_soft_delete": true })).await;
        assert_eq!(soft.status, StatusCode::OK);
    }
    let trace = get(&path).await.json();
    assert!(trace["deleted_at"].is_string() && trace["email"] != "new@x.test");
    assert_eq!((&trace["user_metadata"], &trace["app_metadata"]), (&json!({}), &json!({})));
    assert_eq!(refusal(&update(json!({})).await), refused(404, "user_not_found"));
    assert_eq!(app.admin("DELETE", &path, json!({})).await.status, StatusCode::OK);
    for method in ["GET", "PUT", "DELETE"] {
        let gone = app.admin(method, &path, json!({})).await;
        assert_eq!(refusal(&gone), refused(404, "user_not_found"), "{method}");
    }
}

#[tokio::test]
async fn makes_one_account_of_simultaneous_attempts() {
    let app = App::start().await;
    let body = json!({ "email": "ada@x.test", "password": PASSWORD });
    let tries = (0..6).map(|_| app.admin("POST", "/users", body.clone()));
    let answers = futures_util::future::join_all(tries).await;
    let made = answers.iter().filter(|answer| answer.status == StatusCode::OK).count();
    assert_eq!(made, 1);
    let refusals = answers.iter().filter(|answer| answer.status != StatusCode::OK);
    refusals.for_each(|answer| assert_eq!(refusal(answer), refused(422, "email_exists")));
}

#[tokio::test]
async fn pages_and_filters_users() {
    let app = App::start().await;
    for name in ["a", "b", "c"] {
        app.admin("POST", "/users", json!({ "email": format!("{name}@x.test") })).await;
    }
    let list = async |query: &str| app.admin("GET", &format!("/users{query}"), json!({})).await;
    let emails = |answer: &Answer| {
        let body = answer.json();
        let users = body["users"].as_array().unwrap().clone();
        users.iter().map(|user| text(&user["email"])[..1].to_owned()).collect::<String>()
    };
    let first = list("?page=1&per_page=2").await;
    assert_eq!(emails(&first), "cb");
    assert_eq!(first.header("x-total-count"), "3");
    assert_eq!(
        first.header("link"),
        "</admin/users?page=2&per_page=2>; rel=\"next\", </admin/users?page=2&per_page=2>; rel=\"last\""
    );
    let last = list("?page=2&per_page=2").await;
    assert_eq!(emails(&last), "a");
    assert!(!last.header("link").contains("next"));
    assert_eq!(emails(&list("?page=&per_page=").await), "cba");
    let found = list("?filter=B%40x").await;
    assert_eq!(emails(&found), "b");
    assert!(found.header("link").starts_with("</admin/users?filter=B%40x&page=1"));
    for bad in ["?page=x", "?per_page=0"] {
        assert_eq!(refusal(&list(bad).await), refused(400, "validation_failed"), "{bad}");
    }
}

#[tokio::test]
async fn makes_links_for_people_new_and_known() {
    let app = App::start().await;
    app.new_user("ada@x.test").await;
    let make = async |body: Value| app.admin("POST", "/generate_link", body).await;
    for (body, expected) in [
        (json!({ "type": "bogus", "email": "a@x.test" }), refused(400, "validation_failed")),
        (json!({ "type": "magiclink" }), refused(400, "validation_failed")),
        (json!({ "type": "signup", "email": "a@x.test" }), refused(400, "validation_failed")),
        (
            json!({ "type": "signup", "email": "a@x.test", "password": "short" }),
            refused(422, "weak_password"),
        ),
        (
            json!({ "type": "signup", "email": "ada@x.test", "password": PASSWORD }),
            refused(422, "email_exists"),
        ),
        (json!({ "type": "invite", "email": "ada@x.test" }), refused(422, "email_exists")),
        (json!({ "type": "recovery", "email": "no@x.test" }), refused(404, "user_not_found")),
        (
            json!({ "type": "email_change_new", "email": "ada@x.test" }),
            refused(400, "validation_failed"),
        ),
        (
            json!({ "type": "email_change_new", "email": "no@x.test", "new_email": "a@x.test" }),
            refused(404, "user_not_found"),
        ),
    ] {
        assert_eq!(refusal(&make(body.clone()).await), expected, "{body}");
    }
    let invited = make(json!({ "type": "invite", "email": "eve@x.test" })).await.json();
    assert!(invited["invited_at"].is_string());
    let new = json!({ "type": "signup", "email": "bob@x.test", "password": PASSWORD, "data": { "n": 1 } });
    let new = make(new).await.json();
    assert_eq!(new["user_metadata"]["n"], 1);
    assert_eq!(app.sign_in("bob@x.test").await["error_code"], "email_not_confirmed");
    let again = json!({ "type": "signup", "email": "bob@x.test", "password": PASSWORD, "data": { "m": 2 } });
    let new = make(again).await.json();
    assert_eq!(new["user_metadata"]["m"], 2);
    assert_eq!(new["user_metadata"]["n"], 1);
    let code = json!({ "type": "signup", "email": "bob@x.test", "token": new["email_otp"] });
    assert_eq!(app.auth("/verify", code).await.status, StatusCode::OK);
    assert!(app.sign_in("bob@x.test").await["access_token"].is_string());
}

#[tokio::test]
async fn opens_a_token_once_and_in_time() {
    let app = App::start().await;
    app.new_user("ada@x.test").await;
    let magic = json!({ "type": "magiclink", "email": "ada@x.test" });
    let verify = async |body: Value| app.auth("/verify", body).await;
    let link = app.link(magic.clone()).await;
    let by_hash =
        |kind: &str, link: &Value| json!({ "type": kind, "token_hash": link["hashed_token"] });
    // Made for signing in, so it does not confirm a sign-up.
    let other = verify(by_hash("signup", &link)).await;
    assert_eq!(refusal(&other), refused(403, "otp_expired"));
    let opened = verify(by_hash("email", &link)).await.json();
    assert_eq!(opened["user"]["email"], "ada@x.test");
    assert_eq!(refusal(&verify(by_hash("email", &link)).await), refused(403, "otp_expired"));

    let late = app.link(magic).await;
    app.database
        .run("update auth.one_time_tokens set created_at = created_at - interval '2 hours'")
        .await;
    assert_eq!(refusal(&verify(by_hash("magiclink", &late)).await), refused(403, "otp_expired"));
    for (body, expected) in [
        (json!({}), refused(400, "validation_failed")),
        (json!({ "type": "bogus", "token_hash": "x" }), refused(400, "validation_failed")),
        (json!({ "type": "email" }), refused(400, "validation_failed")),
        (json!({ "type": "email", "token": "1" }), refused(400, "validation_failed")),
        (json!({ "type": "email", "token": "1", "email": "x" }), refused(400, "validation_failed")),
        (
            json!({ "type": "email", "token": "1", "email": "ada@x.test" }),
            refused(403, "otp_expired"),
        ),
        (json!({ "type": "sms", "token": "1", "phone": "1" }), refused(400, "validation_failed")),
        (json!({ "type": "sms", "token": "1", "phone": "1555" }), refused(403, "otp_expired")),
        (json!({ "type": "email_change", "token": "1" }), refused(400, "validation_failed")),
    ] {
        assert_eq!(refusal(&verify(body.clone()).await), expected, "{body}");
    }
}

#[tokio::test]
async fn returns_from_a_link_only_where_allowed() {
    let app = App::with(
        |config| {
            config.redirect_urls =
                vec!["https://app.example/in/*".into(), "myapp://open/exact".into()];
        },
        |app| app,
    )
    .await;
    app.new_user("ada@x.test").await;
    let open = async |to: &str| {
        let body = json!({ "type": "magiclink", "email": "ada@x.test", "redirect_to": to });
        let link = app.link(body).await;
        let link = text(&link["action_link"]).strip_prefix("http://127.0.0.1:8000").unwrap();
        let answer = app.call("GET", link).send().await;
        assert_eq!(answer.status, StatusCode::SEE_OTHER);
        let location = answer.header("location").to_owned();
        assert!(location.contains("#access_token="), "{location}");
        location.split('#').next().unwrap().to_owned()
    };
    for (wanted, given) in [
        ("https://app.example/in/room", "https://app.example/in/room"),
        ("https://app.example/in/room#x", "https://app.example/in/room"),
        ("myapp://open/exact", "myapp://open/exact"),
        ("http://localhost:3000/any", "http://localhost:3000/any"),
        ("https://app.example/other", "http://localhost:3000"),
        ("https://app.example.evil/in/x", "http://localhost:3000"),
        ("http://localhost:3000@evil.example/", "http://localhost:3000"),
        ("http://user:pw@localhost:3000/", "http://localhost:3000"),
        ("nonsense", "http://localhost:3000"),
    ] {
        assert_eq!(open(wanted).await, given, "{wanted}");
    }
    let looked = app.call("HEAD", "/auth/v1/verify?type=magiclink&token=x").send().await;
    assert_eq!(looked.status, StatusCode::METHOD_NOT_ALLOWED);
    let spent = app.call("GET", "/auth/v1/verify?type=magiclink&token=x").send().await;
    assert!(spent.header("location").contains("#error=access_denied&error_code=otp_expired"));
    let bare = app.call("GET", "/auth/v1/verify").send().await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn signs_people_up_only_when_told_to() {
    let app = App::start().await;
    let body = json!({ "email": "ada@x.test", "password": PASSWORD, "data": { "n": 1 } });
    let closed = app.auth("/signup", body.clone()).await;
    assert_eq!(refusal(&closed), refused(422, "signup_disabled"));

    let app = App::with(|config| config.enable_signup = true, |app| app).await;
    let made = app.auth("/signup", body.clone()).await.json();
    assert!(made["access_token"].is_string());
    assert_eq!(made["user"]["user_metadata"]["n"], 1);
    for (body, expected) in [
        (body, refused(422, "user_already_exists")),
        (json!({}), refused(422, "anonymous_provider_disabled")),
        (json!({ "phone": "+15551234567" }), refused(400, "phone_provider_disabled")),
        (json!({ "email": "b@x.test", "password": "short" }), refused(422, "weak_password")),
    ] {
        assert_eq!(refusal(&app.auth("/signup", body).await), expected);
    }
    let settings = app.call("GET", "/auth/v1/settings").key(PUBLISHABLE_KEY).send().await;
    assert_eq!(settings.json()["disable_signup"], false);
}

#[tokio::test]
async fn admits_guests_only_when_told_to() {
    let app = App::with(
        |config| {
            (config.enable_signup, config.enable_anonymous) = (true, true);
            config.anonymous_rate_limit = 2;
        },
        |app| app,
    )
    .await;
    let guest = app.auth("/signup", json!({ "data": { "name": "G" } })).await.json();
    let (user, token) = (&guest["user"], text(&guest["access_token"]));
    assert_eq!((&user["email"], &user["identities"]), (&json!(""), &json!([])));
    assert_eq!((&user["app_metadata"], &user["user_metadata"]["name"]), (&json!({}), &json!("G")));
    let known = app.context.user(text(&user["id"]).parse().unwrap()).await.unwrap();
    assert_eq!(known.email, "");
    // Without mail an address counts at once, as it does at sign-up.
    app.new_user("ada@x.test").await;
    let taken = app.me("PUT", token, json!({ "email": "ada@x.test" })).await;
    assert_eq!(refusal(&taken), refused(422, "email_exists"));
    let member = app.me("PUT", token, json!({ "email": "g@x.test", "password": PASSWORD })).await;
    assert_eq!(member.json()["is_anonymous"], false);
    assert_eq!(app.sign_in("g@x.test").await["user"]["id"], user["id"]);
    // From then on it takes a mail like anyone's.
    let moved = app.me("PUT", token, json!({ "email": "h@x.test" })).await;
    assert_eq!(refusal(&moved), refused(501, "not_supported"));

    let other = app.auth("/signup", json!({})).await.json();
    assert_eq!(
        refusal(&app.auth("/signup", json!({})).await),
        refused(429, "over_request_rate_limit")
    );
    let path = format!("/users/{}", text(&other["user"]["id"]));
    let noted = app.admin("PUT", &path, json!({ "email": "i@x.test" })).await.json();
    assert_eq!((&noted["email"], &noted["is_anonymous"]), (&json!("i@x.test"), &json!(true)));
    let made = app.admin("PUT", &path, json!({ "email": "i@x.test", "email_confirm": true })).await;
    let made = made.json();
    assert_eq!(made["is_anonymous"], false);
    assert_eq!(made["identities"][0]["identity_data"]["email_verified"], true);
    let settings = app.call("GET", "/auth/v1/settings").key(PUBLISHABLE_KEY).send().await;
    assert_eq!(settings.json()["external"]["anonymous_users"], true);

    let app = App::with(|config| config.enable_anonymous = true, |app| app).await;
    assert_eq!(refusal(&app.auth("/signup", json!({})).await), refused(422, "signup_disabled"));
}

#[tokio::test]
async fn slows_down_guessing_but_not_its_own_handlers() {
    let app = App::with(|config| config.auth_rate_limit = 3, |app| app).await;
    app.new_user("ada@x.test").await;
    let guess = async || {
        let body = json!({ "email": "ada@x.test", "password": "a wrong password" });
        refusal(&app.auth("/token?grant_type=password", body).await)
    };
    for _ in 0..3 {
        assert_eq!(guess().await, refused(400, "invalid_credentials"));
    }
    assert_eq!(guess().await, refused(429, "over_request_rate_limit"));
    let code = app.auth("/verify", json!({ "type": "email", "token_hash": "x" })).await;
    assert_eq!(refusal(&code), refused(429, "over_request_rate_limit"));
    let session = app.context.mint_session("ada@x.test").await.unwrap();
    let guess = app.me("PUT", &session.access_token, json!({ "password": "a wrong password" }));
    assert_eq!(refusal(&guess.await), refused(429, "over_request_rate_limit"));
    let noted = app.me("PUT", &session.access_token, json!({ "data": { "a": 1 } })).await;
    assert_eq!(noted.status, StatusCode::OK);
    for _ in 0..5 {
        app.context.mint_session("ada@x.test").await.unwrap();
    }
}

#[tokio::test]
async fn serves_handlers_that_manage_accounts() {
    let app = App::start().await;
    let user = app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
    assert_eq!(app.context.user(user.id).await.unwrap().email, "ada@x.test");
    let taken = app.context.create_user("ada@x.test", PASSWORD).await.unwrap_err();
    assert_eq!(taken.code, "email_exists");
    let session = app.context.mint_session("ada@x.test").await.unwrap();
    let me = app.me("GET", &session.access_token, json!({})).await;
    assert_eq!(me.json()["id"], json!(user.id));
    let recovery = app.link(json!({ "type": "recovery", "email": "ada@x.test" })).await;
    let minting = (0..8).map(|_| app.context.mint_session("ada@x.test"));
    let minted = futures_util::future::join_all(minting).await;
    assert!(minted.iter().all(Result::is_ok));
    // None of those spent the link that was out.
    let opening = json!({ "type": "recovery", "token_hash": recovery["hashed_token"] });
    assert_eq!(app.auth("/verify", opening).await.status, StatusCode::OK);
    let nobody = app.context.mint_session("nobody@x.test").await.unwrap_err();
    assert_eq!(nobody.code, "user_not_found");
    app.context.delete_user(user.id).await.unwrap();
    assert_eq!(app.context.user(user.id).await.unwrap_err().code, "user_not_found");
}

#[tokio::test]
async fn names_what_it_does_not_do() {
    let app = App::start().await;
    for path in ["/otp", "/recover", "/sso", "/sso/saml/acs", "/admin/sso/providers"] {
        let answer = app.auth(path, json!({})).await;
        assert_eq!(refusal(&answer), refused(501, "not_supported"), "{path}");
    }
    for (path, expected) in [
        ("/token?grant_type=pkce", refused(400, "validation_failed")),
        ("/token", refused(400, "invalid_credentials")),
        ("/token?grant_type=password", refused(400, "validation_failed")),
    ] {
        assert_eq!(refusal(&app.auth(path, json!({})).await), expected, "{path}");
    }
    let phone = json!({ "phone": "+15551234567", "password": PASSWORD });
    let phone = app.auth("/token?grant_type=password", phone).await;
    assert_eq!(refusal(&phone), refused(422, "phone_provider_disabled"));
    assert_eq!(app.auth("/none", json!({})).await.status, StatusCode::NOT_FOUND);
    let get = async |path: &str| app.call("GET", path).key(PUBLISHABLE_KEY).send().await;
    assert_eq!(get("/auth/v1/health").await.json()["name"], "Umber");
    assert_eq!(get("/auth/v1/.well-known/jwks.json").await.json(), json!({ "keys": [] }));
    let post = app.call("POST", "/auth/v1/token?grant_type=password").key(PUBLISHABLE_KEY);
    assert_eq!(refusal(&post.body("{").send().await), refused(400, "bad_json"));
}

#[tokio::test]
async fn reports_its_own_failures_without_detail() {
    let app = App::start().await;
    app.database.run("alter table auth.sessions rename to elsewhere").await;
    app.new_user("ada@x.test").await;
    let session = app.sign_in("ada@x.test").await;
    assert_eq!(session["error_code"], "unexpected_failure");
    assert_eq!(session["msg"], "Internal server error");
}

/// Sites with IPv6 have 65,536 networks to ask from.
#[tokio::test]
async fn limits_a_whole_site_too() {
    let settings = |config: &mut umber::Config| {
        (config.auth_rate_limit, config.trust_forwarded_for) = (1, true);
    };
    let app = App::with(settings, |app| app).await;
    let ask = async |address: String| {
        let call = app.call("POST", "/auth/v1/verify").key(PUBLISHABLE_KEY);
        let body = json!({ "type": "email", "token_hash": "x" });
        call.header("x-forwarded-for", &address).json(body).send().await.status.as_u16()
    };
    for network in 0..10 {
        assert_eq!(ask(format!("2001:db8:1:{network}::1")).await, 403);
    }
    assert_eq!(ask("2001:db8:1:99::1".into()).await, 429);
    assert_eq!(ask("2001:db8:2:99::1".into()).await, 403);
}

#[tokio::test]
async fn refuses_what_it_would_have_to_pass_over() {
    let app = App::start().await;
    let ada = app.new_user("ada@x.test").await;
    let ada = format!("/users/{}", text(&ada["id"]));
    let bad = refused(400, "validation_failed");
    let both = json!({ "email": "a@x.test", "password": PASSWORD, "password_hash": "$2a$x" });
    for (method, path, body, expected) in [
        ("POST", "/users", both, bad.clone()),
        ("POST", "/users", json!([1]), refused(400, "bad_json")),
        ("PUT", &ada, json!({ "password": "" }), refused(422, "weak_password")),
        ("PUT", &ada, json!({ "email_confirm": "true" }), refused(400, "bad_json")),
        ("PUT", &ada, json!({ "user_metadata": "x" }), refused(400, "bad_json")),
        // It once removed for good.
        ("DELETE", &ada, json!({ "should_soft_delete": "true" }), refused(400, "bad_json")),
        ("GET", &ada, Value::Null, refused(200, "")),
        ("GET", "/users?sort=email", json!({}), bad.clone()),
        ("GET", "/users?sort=created_at%20up", json!({}), bad),
    ] {
        let answer = app.admin(method, path, body.clone()).await;
        assert_eq!(refusal(&answer), expected, "{method} {path} {body}");
    }
    let session = app.sign_in("ada@x.test").await;
    let token = text(&session["access_token"]);
    let own = json!({ "app_metadata": { "role": "admin" } });
    assert_eq!(refusal(&app.me("PUT", token, own).await), refused(403, "not_admin"));
    let empty = app.me("PUT", token, json!({ "password": "" })).await;
    assert_eq!(refusal(&empty), refused(422, "weak_password"));
}

#[tokio::test]
async fn keeps_the_people_of_each_audience_apart() {
    let settings = |config: &mut umber::Config| {
        (config.enable_signup, config.enable_manual_linking) = (true, true);
    };
    let app = App::with(settings, |app| app).await;
    let theirs = async |method: &str, path: &str, key: &str, body: Value| {
        let call = app.call(method, &format!("/auth/v1{path}")).key(key);
        call.header("x-jwt-aud", "apps").json(body).send().await
    };
    let ada = json!({ "email": "ada@x.test", "password": PASSWORD, "email_confirm": true });
    let made = theirs("POST", "/admin/users", SECRET_KEY, ada.clone()).await.json();
    assert_eq!(made["aud"], "apps");
    let sign_in = "/token?grant_type=password";
    let usual = app.auth(sign_in, ada.clone()).await;
    assert_eq!(refusal(&usual), refused(400, "invalid_credentials"));
    let session = theirs("POST", sign_in, PUBLISHABLE_KEY, ada.clone()).await.json();
    let token = text(&session["access_token"]);
    let call = |method: &str, path: &str, audience: &str| {
        app.call(method, path).token(token).header("x-jwt-aud", audience).send()
    };
    let identity = text(&session["user"]["identities"][0]["identity_id"]);
    let identity = format!("/auth/v1/user/identities/{identity}");
    for (audience, seen, unlinked) in [
        ("apps", refused(200, ""), refused(422, "single_identity_not_deletable")),
        ("", refused(200, ""), refused(422, "single_identity_not_deletable")),
        ("authenticated", refused(400, "validation_failed"), refused(403, "unexpected_audience")),
    ] {
        assert_eq!(refusal(&call("GET", "/auth/v1/user", audience).await), seen);
        assert_eq!(refusal(&call("DELETE", &identity, audience).await), unlinked);
    }
    // Whatever it is, it is not the usual one.
    let odd = HeaderValue::from_bytes(b"caf\xe9").unwrap();
    let odd =
        app.call("GET", "/auth/v1/admin/users").key(SECRET_KEY).header_value("x-jwt-aud", odd);
    assert_eq!(odd.send().await.json()["aud"], "café");

    // One made by SQL, which says nothing of it.
    app.new_user("bob@x.test").await;
    let nobody = "update auth.users set aud = null where email = 'bob@x.test'";
    app.database.run(nobody).await;
    app.sign_in("bob@x.test").await;
    let all = app.admin("GET", "/users", Value::Null).await.json();
    assert_eq!(
        (&all["aud"], all["users"][0]["email"].as_str()),
        (&json!("authenticated"), Some("bob@x.test"))
    );
    assert_eq!(all["users"].as_array().map(Vec::len), Some(1));
    // An address is one person's all the same.
    let named = json!({ "email": "ada@x.test", "password": PASSWORD, "aud": "" });
    assert_eq!(refusal(&app.admin("POST", "/users", named).await), refused(422, "email_exists"));
    assert_eq!(refusal(&app.auth("/signup", ada).await), refused(422, "email_exists"));
}

#[tokio::test]
async fn sorts_users_and_finds_them_by_name() {
    let app = App::start().await;
    for (name, full) in [("a", "Ada L"), ("b", "Bo")] {
        let body =
            json!({ "email": format!("{name}@x.test"), "user_metadata": { "full_name": full } });
        app.admin("POST", "/users", body).await;
    }
    for (query, first, count) in [
        ("sort=created_at%20ASC", "a@x.test", 2),
        ("sort=created_at%20desc", "b@x.test", 2),
        ("sort=created_at", "b@x.test", 2),
        ("filter=ada", "a@x.test", 1),
    ] {
        let answer = app.admin("GET", &format!("/users?{query}"), json!({})).await;
        let users = answer.json()["users"].as_array().unwrap().clone();
        assert_eq!((text(&users[0]["email"]), users.len()), (first, count), "{query}");
        assert!(answer.header("link").contains(&query.replace("%20", "+")[..4]), "{query}");
    }
}

#[tokio::test]
async fn asks_for_the_password_before() {
    let app = App::with(|config| config.require_current_password = true, |app| app).await;
    app.new_user("ada@x.test").await;
    let session = app.sign_in("ada@x.test").await;
    let token = session["access_token"].as_str().unwrap();
    let change = async |token: &str, current: Option<&str>| {
        let body = json!({ "password": "the second password", "current_password": current });
        refusal(&app.me("PUT", token, body).await)
    };
    for none in [None, Some("")] {
        assert_eq!(change(token, none).await, refused(400, "current_password_required"));
    }
    let wrong = change(token, Some("not mine")).await;
    assert_eq!(wrong, refused(400, "current_password_invalid"));
    assert_eq!(change(token, Some(PASSWORD)).await, refused(200, ""));

    let link = app.link(json!({ "type": "recovery", "email": "ada@x.test" })).await;
    let body = json!({ "type": "recovery", "token_hash": link["hashed_token"] });
    let forgot = app.auth("/verify", body).await.json();
    let token = forgot["access_token"].as_str().unwrap();
    let body = json!({ "password": "the third password" });
    assert_eq!(app.me("PUT", token, body).await.status, StatusCode::OK);

    // Who has none yet cannot know it.
    app.new_user("bob@x.test").await;
    let session = app.sign_in("bob@x.test").await;
    app.database.run("update auth.users set encrypted_password = null").await;
    assert_eq!(change(session["access_token"].as_str().unwrap(), None).await, refused(200, ""));
}

#[tokio::test]
async fn refuses_in_the_shape_of_the_version_asked_for() {
    let app = App::start().await;
    let ask = async |version: &str| {
        let call = app.call("POST", "/auth/v1/token?grant_type=password").key(PUBLISHABLE_KEY);
        let call = call.header("x-supabase-api-version", version);
        let answer = call.json(json!({ "email": "nobody@x.test", "password": "x" })).send().await;
        (answer.header("x-supabase-api-version").to_owned(), answer.json())
    };
    let (code, message) = ("invalid_credentials", "Invalid login credentials");
    let newer = json!({ "code": code, "message": message });
    for version in ["2024-01-01", "2030-12-31"] {
        assert_eq!(ask(version).await, ("2024-01-01".into(), newer.clone()));
    }
    let older = json!({ "code": 400, "error_code": code, "msg": message });
    for version in ["2023-12-31", "2024-02-30", "2024-1-1", "tomorrow"] {
        assert_eq!(ask(version).await, (String::new(), older.clone()), "{version}");
    }
}
