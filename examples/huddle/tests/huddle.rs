use std::path::Path;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ferrumbase::Ferrumbase;
use ferrumbase_testing::{App, PUBLISHABLE_KEY, answer, config};
use serde_json::{Value, json};

async fn huddle() -> App {
    let migrations = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    App::on(&migrations, |_| {}, huddle::extend).await
}

async fn new_list(app: &App, token: &str) -> Value {
    let call = app.call("POST", "/rest/v1/lists").token(token);
    let call = call.header("prefer", "return=representation");
    call.json(json!({ "name": "Trip; to Rome" })).send().await.json()[0].clone()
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
    let site = huddle::site(backend);
    let ask = async |path: &str| {
        let request = Request::get(path).body(Body::empty()).unwrap();
        String::from_utf8(answer(site.clone(), request).await.bytes).unwrap()
    };
    assert!(ask("/").await.contains("<title>Huddle</title>"));
    assert!(ask("/app.js").await.contains("createClient"));
    assert!(ask("/style.css").await.contains(".avatar"));
    assert!(ask("/config.json").await.contains(PUBLISHABLE_KEY));
    assert!(!ask("/supabase.js").await.is_empty());
    assert!(ask("/auth/v1/health").await.contains("Ferrumbase"));
}
