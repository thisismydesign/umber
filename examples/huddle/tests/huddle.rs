use std::path::Path;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ferrumbase::{AuthHooks, Config, EncryptionKeys, Ferrumbase};
use ferrumbase_testing::{App, PUBLISHABLE_KEY, SECRET_KEY, answer, config, sign};
use huddle::Offers;
use serde_json::{Value, json};

async fn huddle() -> App {
    let migrations = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let open = |config: &mut Config| {
        (config.enable_signup, config.enable_anonymous) = (true, true);
    };
    App::on(&migrations, open, |app| huddle::extend(app, Offers::default())).await
}

async fn new_list(app: &App, token: &str) -> Value {
    let call = app.call("POST", "/rest/v1/lists").token(token);
    let call = call.header("prefer", "return=representation");
    let mut list = call.json(json!({ "name": "Trip; to Rome" })).send().await.json()[0].clone();
    let keys = format!("list_id=eq.{}", list["id"].as_str().unwrap());
    let keys = app.call("GET", &format!("/rest/v1/list_keys?{keys}")).token(token).send().await;
    for name in ["invite_code", "calendar_token"] {
        list[name] = keys.json()[0][name].clone();
    }
    list
}

#[tokio::test]
async fn shares_a_list_with_whoever_has_the_invitation() {
    let app = huddle().await;
    let ((_, ada), (_, bo)) = (app.user().await, app.user().await);
    let list = new_list(&app, &ada).await;
    let task = json!({ "list_id": list["id"], "title": "Book a train" });
    let add = async |token: &str| {
        app.call("POST", "/rest/v1/tasks").token(token).json(task.clone()).send().await.status
    };
    assert_eq!(add(&ada).await, StatusCode::CREATED);
    assert_eq!(add(&bo).await, StatusCode::FORBIDDEN);

    let see = async |path: &str| app.call("GET", path).token(&bo).send().await.json();
    let lists = "/rest/v1/lists?select=name,progress,members(profiles(name))";
    assert_eq!(see(lists).await, json!([]));
    let join = app.call("POST", "/rest/v1/rpc/join_list").token(&bo);
    let joined = join.json(json!({ "code": list["invite_code"] })).send().await.json();
    assert_eq!(joined[0]["name"], "Trip; to Rome");
    assert_eq!(add(&bo).await, StatusCode::CREATED);
    let seen = see(lists).await;
    assert_eq!(seen[0]["progress"], json!({ "all": 2, "done": 0 }));
    assert_eq!(seen[0]["members"].as_array().unwrap().len(), 2);
    let renamed =
        app.call("PATCH", &format!("/rest/v1/lists?id=eq.{}", list["id"].as_str().unwrap()));
    let renamed = renamed.token(&bo).header("prefer", "return=representation");
    assert_eq!(renamed.json(json!({ "name": "Mine" })).send().await.json(), json!([]));
}

/// Rows the caller got at; none when it was refused.
async fn reach(app: &App, token: &str, method: &str, path: &str, body: Value) -> usize {
    let call = app.call(method, &format!("/rest/v1/{path}")).token(token);
    let call = call.header("prefer", "return=representation");
    call.json(body).send().await.json().as_array().map_or(0, Vec::len)
}

#[tokio::test]
async fn shows_a_list_to_its_members_only_and_leaves_it_to_its_owner() {
    let app = huddle().await;
    let ((ada_id, ada), (bo_id, bo), (cy_id, cy)) =
        (app.user().await, app.user().await, app.user().await);
    let list = new_list(&app, &ada).await;
    let id = list["id"].as_str().unwrap();
    let join = async |token: &str, code: &Value| {
        reach(&app, token, "POST", "rpc/join_list", json!({ "code": code })).await
    };
    assert_eq!(join(&cy, &json!("a guess")).await, 0);
    assert_eq!(app.database.scalar("select count(*) from public.members").await, 1);
    assert_eq!(
        (join(&bo, &list["invite_code"]).await, join(&cy, &list["invite_code"]).await),
        (1, 1)
    );
    let task = json!({ "list_id": id, "title": "Pack" });
    assert_eq!(reach(&app, &ada, "POST", "tasks", task).await, 1);
    let task = app.database.scalar("select id from public.tasks").await;
    let remark = json!({ "task_id": task, "body": "Now?" });
    assert_eq!(reach(&app, &cy, "POST", "comments", remark.clone()).await, 1);

    // A member who is not the owner.
    let everything = format!("lists?id=eq.{id}");
    let others = format!("members?user_id=eq.{cy_id}");
    assert_eq!(reach(&app, &bo, "DELETE", &everything, json!({})).await, 0);
    assert_eq!(reach(&app, &bo, "DELETE", &others, json!({})).await, 0);
    let name = json!({ "name": "Somebody" });
    assert_eq!(reach(&app, &bo, "PATCH", &format!("profiles?id=eq.{cy_id}"), name).await, 0);

    // One who left, and one who was put out, are strangers again.
    assert_eq!(reach(&app, &ada, "DELETE", &others, json!({})).await, 1);
    let own = format!("members?user_id=eq.{ada_id}");
    assert_eq!(reach(&app, &ada, "DELETE", &own, json!({})).await, 0);
    let left = format!("members?user_id=eq.{bo_id}");
    app.call("DELETE", &format!("/rest/v1/{left}")).token(&bo).send().await;
    let (_, outsider) = app.user().await;
    for stranger in [&bo, &cy, &outsider] {
        for (table, seen) in
            [("lists", 0), ("members", 0), ("tasks", 0), ("comments", 0), ("profiles", 1)]
        {
            let rows = app.call("GET", &format!("/rest/v1/{table}")).token(stranger).send().await;
            assert_eq!(rows.json().as_array().unwrap().len(), seen, "{table}");
        }
        assert_eq!(reach(&app, stranger, "POST", "comments", remark.clone()).await, 0);
        assert_eq!(reach(&app, stranger, "PATCH", &everything, json!({ "name": "Mine" })).await, 0);
    }

    let said = app.database.scalar("select count(*) from public.comments");
    assert_eq!(said.await, 1);

    let renew = async |token: &str| {
        let call = app.call("POST", "/rest/v1/rpc/renew_links").token(token);
        call.json(json!({ "list": id })).send().await.status
    };
    assert_eq!(renew(&cy).await, StatusCode::NO_CONTENT);
    assert_eq!(join(&cy, &list["invite_code"]).await, 1);
    assert_eq!(renew(&ada).await, StatusCode::NO_CONTENT);
    assert_eq!(join(&bo, &list["invite_code"]).await, 0);
    let feed = format!("/functions/v1/calendar/{}.ics", list["calendar_token"].as_str().unwrap());
    assert_eq!(app.call("GET", &feed).send().await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn gives_a_guest_what_is_on_their_own_lists_and_no_more() {
    let app = huddle().await;
    let (ada_id, ada) = app.user().await;
    let list = new_list(&app, &ada).await;
    let id = list["id"].as_str().unwrap();
    let task = json!({ "list_id": id, "title": "Pack" });
    assert_eq!(reach(&app, &ada, "POST", "tasks", task.clone()).await, 1);
    let photo = format!("/storage/v1/object/photos/{id}/a.png");
    let put = async |token: &str| {
        let call = app.call("POST", &photo).token(token).header("content-type", "image/png");
        call.body("png").send().await.status
    };
    let sign_up = app.call("POST", "/auth/v1/signup").key(PUBLISHABLE_KEY);
    let guest = sign_up.json(json!({ "data": { "name": "Di" } })).send().await.json();
    assert_eq!(guest["user"]["is_anonymous"], true);
    let (guest_id, guest) = (guest["user"]["id"].clone(), guest["access_token"].as_str().unwrap());

    let everything = format!("lists?id=eq.{id}");
    let ada_there = format!("members?user_id=eq.{ada_id}");
    let itself = json!({ "list_id": id, "user_id": guest_id });
    let put_out = json!({ "list": id, "person": ada_id });
    for (method, path, body) in [
        ("GET", "lists", json!({})),
        ("GET", "tasks", json!({})),
        ("GET", "members", json!({})),
        ("POST", "tasks", task.clone()),
        ("POST", "members", itself),
        ("POST", "rpc/remove_member", put_out.clone()),
        ("PATCH", "tasks?done=is.false", json!({ "done": true })),
        ("DELETE", &everything, json!({})),
        ("DELETE", &ada_there, json!({})),
    ] {
        assert_eq!(reach(&app, guest, method, path, body).await, 0, "{method} {path}");
    }
    assert_eq!(put(guest).await, StatusCode::BAD_REQUEST);

    // An invitation makes them a member like any other, though not the owner.
    let code = json!({ "code": list["invite_code"] });
    assert_eq!(reach(&app, guest, "POST", "rpc/join_list", code).await, 1);
    assert_eq!(reach(&app, guest, "POST", "tasks", task).await, 1);
    assert_eq!(put(guest).await, StatusCode::OK);
    reach(&app, guest, "POST", "rpc/remove_member", put_out).await;
    assert_eq!(reach(&app, guest, "DELETE", &everything, json!({})).await, 0);
    assert_eq!(reach(&app, guest, "GET", "members", json!({})).await, 2);
}

/// Whether the caller may say something to a list's members.
async fn speak(app: &App, token: &str, room: &Value) -> StatusCode {
    let topic = format!("list:{}", room.as_str().unwrap());
    let path = format!("/realtime/v1/api/broadcast/{topic}/events/typing?private=true");
    app.call("POST", &path).token(token).json(json!({})).send().await.status
}

#[tokio::test]
async fn keeps_a_lists_channel_to_its_members() {
    let app = huddle().await;
    let ((_, ada), (bo_id, bo)) = (app.user().await, app.user().await);
    let list = new_list(&app, &ada).await;
    let old = &list["room"];
    assert_eq!(speak(&app, &bo, old).await, StatusCode::FORBIDDEN);
    let code = json!({ "code": list["invite_code"] });
    assert_eq!(reach(&app, &bo, "POST", "rpc/join_list", code).await, 1);
    assert_eq!(speak(&app, &bo, old).await, StatusCode::ACCEPTED);
    let bo_out = format!("members?user_id=eq.{bo_id}");
    assert_eq!(reach(&app, &ada, "DELETE", &bo_out, json!({})).await, 1);
    // Bo may still be in the old room, so nobody else is.
    let new = app.database.scalar("select room from public.lists").await;
    for (token, room, expected) in [
        (&bo, old, StatusCode::FORBIDDEN),
        (&bo, &new, StatusCode::FORBIDDEN),
        (&ada, old, StatusCode::FORBIDDEN),
        (&ada, &new, StatusCode::ACCEPTED),
    ] {
        assert_eq!(speak(&app, token, room).await, expected);
    }
    // Whoever is in the room hears from the database that the list has changed, and watches the rest.
    let heard = "select count(*) from realtime.messages where event = 'changed' and private
        and topic = 'list:' || (select room from public.lists)";
    let task = json!({ "list_id": list["id"], "title": "Pack" });
    assert_eq!(reach(&app, &ada, "POST", "tasks", task).await, 1);
    let remark = "insert into public.comments (task_id, author, body) select id, created_by, 'x' from public.tasks";
    app.database.run(remark).await;
    app.database.run("update public.lists set name = 'Home'; delete from public.tasks").await;
    assert_eq!(app.database.scalar(heard).await, json!(1));
    let watched = "select array_agg(tablename order by tablename) from pg_publication_tables";
    assert_eq!(app.database.scalar(watched).await, json!(["comments", "tasks"]));
}

#[tokio::test]
async fn shows_nothing_to_a_session_without_the_factor_its_user_has() {
    let app = huddle().await;
    let (id, ada) = app.user().await;
    let list = new_list(&app, &ada).await;
    let task = json!({ "list_id": list["id"], "title": "Pack" });
    assert_eq!(reach(&app, &ada, "POST", "tasks", task.clone()).await, 1);
    let photo = format!("/storage/v1/object/photos/{}/a.png", list["id"].as_str().unwrap());
    let put = async |token: &str| {
        let call = app.call("POST", &photo).token(token).header("content-type", "image/png");
        call.header("x-upsert", "true").body("png").send().await.status
    };
    let used = sign(json!({ "sub": id, "role": "authenticated", "aal": "aal2" }));
    for (status, without) in [("unverified", 1), ("verified", 0)] {
        let factor = format!(
            "insert into auth.mfa_factors (id, user_id, factor_type, status, created_at, updated_at)
             values (gen_random_uuid(), '{id}', 'totp', '{status}', now(), now())"
        );
        app.database.run(&factor).await;
        for (token, rows) in [(&ada, without), (&used, 1)] {
            for table in ["profiles", "lists", "members", "tasks"] {
                assert!(reach(&app, token, "GET", table, json!({})).await >= rows, "{table}");
                if rows == 0 {
                    assert_eq!(reach(&app, token, "GET", table, json!({})).await, 0, "{table}");
                }
            }
            assert_eq!(reach(&app, token, "POST", "tasks", task.clone()).await, rows);
            assert_eq!(reach(&app, token, "POST", "lists", json!({ "name": "New" })).await, rows);
            let code = json!({ "code": list["invite_code"] });
            assert_eq!(reach(&app, token, "POST", "rpc/join_list", code).await, rows);
            let expected = if rows == 0 { StatusCode::BAD_REQUEST } else { StatusCode::OK };
            assert_eq!(put(token).await, expected);
            let expected = if rows == 0 { StatusCode::FORBIDDEN } else { StatusCode::ACCEPTED };
            assert_eq!(speak(&app, token, &list["room"]).await, expected);
        }
    }
    let renew = app.call("POST", "/rest/v1/rpc/renew_links").token(&ada);
    renew.json(json!({ "list": list["id"] })).send().await;
    let code = app.database.scalar("select invite_code from public.list_keys join public.lists on id = list_id where name like 'Trip%'");
    assert_eq!(code.await, list["invite_code"]);
}

#[tokio::test]
async fn keeps_out_whoever_is_removed_while_asking_to_join() {
    let app = huddle().await;
    let ((_, ada), (bo_id, bo)) = (app.user().await, app.user().await);
    let list = new_list(&app, &ada).await;
    let person = json!({ "list": list["id"], "person": bo_id });
    for _ in 0..10 {
        let code = app.database.scalar("select invite_code from public.list_keys").await;
        let knock = async || {
            for _ in 0..20 {
                reach(&app, &bo, "POST", "rpc/join_list", json!({ "code": code })).await;
            }
        };
        let remove = app.call("POST", "/rest/v1/rpc/remove_member").token(&ada);
        let (removed, ()) = tokio::join!(remove.json(person.clone()).send(), knock());
        assert_eq!(removed.status, StatusCode::NO_CONTENT);
        assert_eq!(app.database.scalar("select count(*) from public.members").await, 1);
    }
}

#[tokio::test]
async fn answers_whoever_joins_with_nothing_to_linger_over() {
    let app = huddle().await;
    let (_, ada) = app.user().await;
    let list = new_list(&app, &ada).await;
    let join = app.call("POST", "/rest/v1/rpc/join_list?select=*,tasks(*)").token(&ada);
    let refused = join.json(json!({ "code": list["invite_code"] })).send().await;
    assert_eq!(refused.json()["code"], "PGRST200");
}

#[tokio::test]
async fn keeps_photos_to_the_lists_members() {
    let app = huddle().await;
    let ((_, ada), (_, bo)) = (app.user().await, app.user().await);
    let list = new_list(&app, &ada).await;
    let path = format!("/storage/v1/object/photos/{}/a.png", list["id"].as_str().unwrap());
    let put = async |token: &str| {
        let call = app.call("POST", &path).token(token).header("content-type", "image/png");
        call.body("png").send().await.status
    };
    assert_eq!(put(&bo).await, StatusCode::BAD_REQUEST);
    assert_eq!(put(&ada).await, StatusCode::OK);
    let read = async |token: &str| app.call("GET", &path).token(token).send().await.status;
    assert_eq!((read(&ada).await, read(&bo).await), (StatusCode::OK, StatusCode::BAD_REQUEST));

    // Clearing a photo removes the object, so a task may only name its own list's.
    let other = new_list(&app, &bo).await;
    let theft = json!({ "list_id": other["id"], "title": "Look", "photo": format!("{}/a.png", list["id"].as_str().unwrap()) });
    assert_eq!(reach(&app, &bo, "POST", "tasks", theft).await, 0);
}

#[tokio::test]
async fn tells_a_calendar_what_is_due() {
    let app = huddle().await;
    let (_, ada) = app.user().await;
    let list = new_list(&app, &ada).await;
    let tasks = json!([
        { "list_id": list["id"], "title": "Pack, lightly", "notes": "One bag\nNo \\ more", "due": "2027-03-01" },
        { "list_id": list["id"], "title": "Someday", "notes": "", "due": null },
    ]);
    app.call("POST", "/rest/v1/tasks").token(&ada).json(tasks).send().await;
    let ask = async |token: &str| {
        app.call("GET", &format!("/functions/v1/calendar/{token}.ics")).send().await
    };
    let feed = ask(list["calendar_token"].as_str().unwrap()).await;
    assert_eq!(feed.header("content-type"), "text/calendar; charset=utf-8");
    let feed = String::from_utf8(feed.bytes).unwrap();
    for line in [
        r"X-WR-CALNAME:Trip\; to Rome",
        "DTSTART;VALUE=DATE:20270301",
        r"SUMMARY:Pack\, lightly",
        r"DESCRIPTION:One bag\nNo \\ more",
    ] {
        assert!(feed.contains(&format!("\r\n{line}\r\n")), "{line} in {feed}");
    }
    assert_eq!(feed.matches("BEGIN:VEVENT").count(), 1);
    assert_eq!(ask("nothing").await.status, StatusCode::NOT_FOUND);

    app.database.run("drop table public.comments, public.tasks").await;
    let broken = ask(list["calendar_token"].as_str().unwrap()).await;
    assert_eq!(broken.status, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn serves_its_page_beside_the_api() {
    let backend = Ferrumbase::new(config("postgres://nobody@127.0.0.1:1/none")).unwrap();
    let site = huddle::extend(backend, Offers { deno: true, ..Offers::default() }).router();
    let ask = async |path: &str| {
        let request = Request::get(path).body(Body::empty()).unwrap();
        String::from_utf8(answer(site.clone(), request).await.bytes).unwrap()
    };
    assert!(ask("/").await.contains("<title>Huddle</title>"));
    let consent = Request::get("/consent").body(Body::empty()).unwrap();
    let consent = answer(site.clone(), consent).await;
    assert_eq!(consent.header("content-security-policy"), "frame-ancestors 'none'");
    assert!(ask("/app.js").await.contains("createClient"));
    assert!(ask("/style.css").await.contains(".avatar"));
    assert!(ask("/config.json").await.contains(PUBLISHABLE_KEY));
    assert!(!ask("/supabase.js").await.is_empty());
    assert!(ask("/auth/v1/health").await.contains("Ferrumbase"));
}

#[tokio::test]
async fn puts_a_name_in_the_token() {
    let migrations = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let hook = "pg-functions://postgres/public/name_in_token";
    let settings = |config: &mut Config| {
        config.enable_signup = true;
        let hooks = AuthHooks::from_vars(|name| {
            (name == "FERRUMBASE_HOOK_CUSTOM_ACCESS_TOKEN").then(|| hook.into())
        });
        config.auth_hooks = hooks.ok().unwrap();
    };
    let app = App::on(&migrations, settings, |app| huddle::extend(app, Offers::default())).await;
    let ada =
        json!({ "email": "ada@x.test", "password": "a long password", "data": { "name": "Ada" } });
    let call = app.call("POST", "/auth/v1/signup").key(PUBLISHABLE_KEY).json(ada);
    let session = call.send().await.json();
    let token = session["access_token"].as_str().unwrap();
    let claims = URL_SAFE_NO_PAD.decode(token.split('.').nth(1).unwrap()).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&claims).unwrap()["name"], "Ada");
    // Nobody else may ask it who somebody is.
    let event = json!({ "event": { "user_id": session["user"]["id"], "claims": {} } });
    let asked = app.call("POST", "/rest/v1/rpc/name_in_token").token(token).json(event);
    assert!(!asked.send().await.status.is_success());
}

#[tokio::test]
async fn removes_the_photos_of_tasks_that_are_gone() {
    let migrations = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    // The server is to reach itself.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let keys = EncryptionKeys::parse(&format!("k={}", "A".repeat(43))).unwrap();
    let open = |config: &mut Config| {
        config.encryption_keys = keys.clone();
        config.public_url = url;
    };
    let app = App::on(&migrations, open, |app| huddle::extend(app, Offers::default())).await;
    let mut same = config(app.database.service_url.as_str());
    same.storage_dir = app.storage.path().into();
    // It runs the job as well.
    same.encryption_keys = keys;
    tokio::spawn(Ferrumbase::new(same).unwrap().serve(listener));
    for _ in 0..2 {
        huddle::fill_vault(&app.context, SECRET_KEY).await.unwrap();
    }
    assert_eq!(app.database.scalar("select count(*) from vault.secrets").await, json!(2));

    let (_, ada) = app.user().await;
    let list = new_list(&app, &ada).await;
    let photo = format!("{}/a?.png", list["id"].as_str().unwrap());
    let path = format!("/storage/v1/object/photos/{}", photo.replace('?', "%3F"));
    let put = app.call("POST", &path).token(&ada);
    let put = put.header("content-type", "image/png").body("a photo").send().await;
    assert_eq!(put.status, StatusCode::OK);
    let task = json!({ "list_id": list["id"], "title": "Old news", "photo": photo });
    let made = app.call("POST", "/rest/v1/tasks").token(&ada).json(task).send().await;
    assert_eq!(made.status, StatusCode::CREATED);
    // With the list goes the task, and with that the photo.
    let gone = format!("/rest/v1/lists?id=eq.{}", list["id"].as_str().unwrap());
    let gone = app.call("DELETE", &gone).token(&ada).send().await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
    let hurry = "select cron.alter_job(jobid, schedule := '1 seconds') from cron.job where jobname = 'photos'";
    app.database.run(hurry).await;
    for _ in 0..100 {
        let left =
            "select (select count(*) from storage.objects) + (select count(*) from pgmq.q_photos)";
        // What was asked for is looked at again after five minutes.
        app.database
            .run("update pgmq.q_photos set vt = least(vt, now() + interval '2 seconds')")
            .await;
        if app.database.scalar(left).await == json!(0) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("the photo is still there");
}

#[tokio::test]
async fn sums_a_list_up_for_its_members_only() {
    let app = huddle().await;
    let ((ada_id, ada), (_, bo)) = (app.user().await, app.user().await);
    let list = new_list(&app, &ada).await;
    let ask = async |token: &str, body: Value| {
        // As `fetch` sends text, without a word on what it is.
        let call = app.call("POST", "/functions/v1/digest").token(token);
        let answer = call.body(body.to_string()).send().await;
        (answer.status.as_u16(), String::from_utf8(answer.bytes).unwrap())
    };
    let which = json!({ "list": list["id"] });
    assert_eq!(ask(&ada, which.clone()).await, (200, "Trip; to Rome: nothing to do".into()));
    for (title, due, assignee, done) in [
        ("Pack", None, None, false),
        ("Book a train", Some("2999-01-01"), Some(&ada_id), false),
        ("Renew the passport", Some("2020-01-01"), None, false),
        ("Dream", None, None, true),
    ] {
        let task =
            json!({ "list_id": list["id"], "title": title, "due": due, "assignee": assignee });
        assert_eq!(reach(&app, &ada, "POST", "tasks", task).await, 1);
        let path = format!("tasks?title=eq.{}", title.replace(' ', "%20"));
        assert_eq!(reach(&app, &ada, "PATCH", &path, json!({ "done": done })).await, 1);
    }
    app.database
        .run(&format!("update public.profiles set name = 'Ada' where id = '{ada_id}'"))
        .await;
    let digest = "Trip; to Rome: 3 to do\nLate:\n- Renew the passport, 2020-01-01\n\
                  Nobody's yet:\n- Pack\nNext:\n- Book a train, 2999-01-01, Ada";
    assert_eq!(ask(&ada, which.clone()).await, (200, digest.into()));

    let nothing = (404, json!({ "message": "No such list" }).to_string());
    assert_eq!(ask(&bo, which.clone()).await, nothing);
    assert_eq!(ask(&bo, json!({ "list": "x" })).await.0, 400);
    let stranger = sign(json!({ "role": "nobody" }));
    assert!(ask(&stranger, which.clone()).await.0 >= 400);
    let keyed = app.call("POST", "/functions/v1/digest").key(PUBLISHABLE_KEY);
    assert_ne!(keyed.body(which.to_string()).send().await.status, StatusCode::OK);
}

/// Nothing but read, though a person whom it acts for may do all of it.
#[tokio::test]
async fn lets_applications_read_alone() {
    let app = huddle().await;
    let (id, ada) = app.user().await;
    let postcard = "00000000-0000-0000-0000-000000000001";
    let its = sign(json!({ "sub": id, "role": "authenticated", "client_id": postcard }));
    let list = new_list(&app, &ada).await;
    let task = json!({ "list_id": list["id"], "title": "Pack" });
    assert_eq!(reach(&app, &ada, "POST", "tasks", task.clone()).await, 1);
    let made = app.database.scalar("select id from public.tasks").await;
    let remark = json!({ "task_id": made, "body": "Now?" });
    assert_eq!(reach(&app, &ada, "POST", "comments", remark.clone()).await, 1);
    let (own, code) = (format!("profiles?id=eq.{id}"), json!({ "code": list["invite_code"] }));
    for (method, path, body) in [
        ("POST", "tasks", task),
        ("PATCH", "tasks?done=eq.false", json!({ "done": true })),
        ("DELETE", "tasks?done=eq.false", json!({})),
        ("POST", "comments", remark),
        ("POST", "lists", json!({ "name": "Another" })),
        ("PATCH", "lists?name=neq.x", json!({ "name": "Mine" })),
        ("PATCH", &*own, json!({ "name": "Somebody" })),
        ("POST", "rpc/join_list", code.clone()),
        ("DELETE", "lists?name=neq.x", json!({})),
    ] {
        assert_eq!(reach(&app, &its, method, path, body).await, 0, "{method} {path}");
    }
    assert_eq!(reach(&app, &ada, "POST", "rpc/join_list", code.clone()).await, 1);
    let renew = app.call("POST", "/rest/v1/rpc/renew_links").token(&its);
    renew.json(json!({ "list": list["id"] })).send().await;
    assert_eq!(reach(&app, &ada, "POST", "rpc/join_list", code).await, 1);
    for (table, seen) in
        [("lists", 1), ("tasks", 1), ("comments", 1), ("members", 1), ("list_keys", 0)]
    {
        let rows = app.call("GET", &format!("/rest/v1/{table}")).token(&its).send().await;
        assert_eq!(rows.json().as_array().unwrap().len(), seen, "{table}");
    }
    let path = format!("/storage/v1/object/photos/{}/a.png", list["id"].as_str().unwrap());
    let upload = async |token: &str| {
        let call = app.call("POST", &path).token(token).header("content-type", "image/png");
        call.body("png").send().await.status
    };
    assert_eq!((upload(&its).await, upload(&ada).await), (StatusCode::BAD_REQUEST, StatusCode::OK));
}
