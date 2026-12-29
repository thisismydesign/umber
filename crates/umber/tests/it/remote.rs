use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use image::ImageFormat;
use serde_json::json;
use tokio::net::TcpListener;
use umber::{Config, Remote, S3Key, Umber};
use umber_testing::{Answer, App, SECRET_KEY, config, sign, until};

use crate::images::{flag, written};
use crate::s3::{Client, begin, part, tag, whole};
use crate::storage::{StorageCalls, refusal, refused};

const ID: &str = "somebody";
const SECRET: &str = "else's secret";

/// Another server, whose bucket `files` holds what the one under test keeps.
struct Elsewhere {
    app: App,
    url: String,
    state: Arc<Mutex<Line>>,
}

/// The way there.
#[derive(Default)]
struct Line {
    asked: Vec<String>,
    /// What the next request that is [`like`] this gets instead of an answer.
    trouble: Vec<(&'static str, StatusCode, &'static str)>,
}

/// Whether a request has this method, and all these words in its address.
fn like(asked: &str, what: &str) -> bool {
    let mut words = what.split(' ');
    asked.starts_with(words.next().unwrap()) && words.all(|word| asked.contains(word))
}

async fn on_the_line(
    State(line): State<Arc<Mutex<Line>>>,
    request: Request,
    next: Next,
) -> Response {
    let asked = format!("{} {}", request.method(), request.uri());
    let trouble = {
        let mut line = line.lock().unwrap();
        line.asked.push(asked.clone());
        let place = line.trouble.iter().position(|(what, ..)| like(&asked, what));
        place.map(|place| line.trouble.remove(place))
    };
    match trouble {
        Some((_, status, said)) => (status, said).into_response(),
        None => next.run(request).await,
    }
}

impl Elsewhere {
    async fn start() -> Self {
        let app = App::start().await;
        let made = app.call("POST", "/storage/v1/bucket").key(SECRET_KEY);
        assert_eq!(made.json(json!({ "name": "files" })).send().await.status, StatusCode::OK);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let mut own = config(app.database.service_url.as_str());
        own.storage_dir = app.storage.path().into();
        own.s3_key = Some(S3Key { id: ID.into(), secret: SECRET.into() });
        own.public_url = origin.clone();
        let state = Arc::<Mutex<Line>>::default();
        let router: Router = Umber::new(own).unwrap().router();
        let router = router.layer(from_fn_with_state(state.clone(), on_the_line));
        tokio::spawn(axum::serve(listener, router).into_future());
        Self { app, url: format!("{origin}/storage/v1/s3/files/a%20place/"), state }
    }

    fn remote(&self) -> Option<Remote> {
        read(&self.url, ID, SECRET).unwrap()
    }

    /// How many files there are.
    async fn kept(&self) -> i64 {
        let count = self.app.database.scalar("select count(*) from storage.objects").await;
        count.as_i64().unwrap()
    }

    async fn used(&self) -> App {
        let key = S3Key { id: crate::s3::ID.into(), secret: crate::s3::SECRET.into() };
        let configure = |config: &mut Config| {
            config.storage_remote = self.remote();
            config.s3_key = Some(key);
        };
        App::with(configure, |app| app).await
    }

    fn trouble(&self, times: usize, what: &'static str, status: u16, said: &'static str) {
        let status = StatusCode::from_u16(status).unwrap();
        let mut line = self.state.lock().unwrap();
        line.trouble.extend(std::iter::repeat_n((what, status, said), times));
    }

    /// How often it was asked for something [`like`] this.
    fn asked(&self, what: &str) -> usize {
        let line = self.state.lock().unwrap();
        line.asked.iter().filter(|asked| like(asked, what)).count()
    }
}

fn read(url: &str, id: &str, secret: &str) -> Result<Option<Remote>, umber::ConfigError> {
    Remote::from_vars(|name| {
        let value = match name {
            "UMBER_STORAGE_S3_URL" => url,
            "UMBER_STORAGE_S3_ACCESS_KEY_ID" => id,
            "UMBER_STORAGE_S3_SECRET_ACCESS_KEY" => secret,
            _ => return None,
        };
        Some(value.to_owned())
    })
}

async fn put(app: &App, name: &str, contents: impl Into<Vec<u8>>) -> Answer {
    let call = app.call("PUT", &format!("/storage/v1/object/open/{name}")).key(SECRET_KEY);
    call.header("content-type", "text/plain").body(contents.into()).send().await
}

async fn get(app: &App, method: &str, name: &str, range: &str) -> Answer {
    let call = app.call(method, &format!("/storage/v1/object/public/open/{name}"));
    let call = if range.is_empty() { call } else { call.header("range", range) };
    call.send().await
}

#[tokio::test]
async fn keeps_files_elsewhere() {
    let elsewhere = Elsewhere::start().await;
    let app = elsewhere.used().await;
    let service = sign(json!({ "role": "service_role" }));
    assert_eq!(put(&app, "a%20b/c$d.txt", "hello world").await.status, StatusCode::OK);
    assert_eq!((app.files(), elsewhere.app.files()), (0, 1));
    let version = app.database.scalar("select version from storage.objects").await;
    let name = elsewhere.app.database.scalar("select name from storage.objects").await;
    assert_eq!(name, format!("a place/open/a b/c$d.txt/{}", version.as_str().unwrap()));

    let all = get(&app, "GET", "a%20b/c$d.txt", "").await;
    assert_eq!((&*all.bytes, all.header("content-length")), (&b"hello world"[..], "11"));
    assert_eq!((all.header("accept-ranges"), all.header("content-type")), ("bytes", "text/plain"));
    let head = get(&app, "HEAD", "a%20b/c$d.txt", "").await;
    assert_eq!((&*head.bytes, head.header("content-length")), (&b""[..], "11"));
    let some = get(&app, "GET", "a%20b/c$d.txt", "bytes=6-").await;
    assert_eq!((some.status.as_u16(), &*some.bytes), (206, &b"world"[..]));
    assert_eq!(some.header("content-range"), "bytes 6-10/11");
    let none = get(&app, "GET", "a%20b/c$d.txt", "bytes=20-").await;
    assert_eq!((none.status.as_u16(), &*none.bytes), (416, &b""[..]));
    assert_eq!(none.header("content-range"), "bytes */11");

    let copy =
        json!({ "bucketId": "open", "sourceKey": "a b/c$d.txt", "destinationKey": "copy.txt" });
    assert_eq!(app.storage("POST", "/object/copy", &service, copy).await.status, StatusCode::OK);
    let to =
        json!({ "bucketId": "open", "sourceKey": "a b/c$d.txt", "destinationKey": "moved.txt" });
    assert_eq!(app.storage("POST", "/object/move", &service, to).await.status, StatusCode::OK);
    for name in ["copy.txt", "moved.txt"] {
        assert_eq!(get(&app, "GET", name, "").await.bytes, b"hello world");
    }
    assert_eq!(elsewhere.app.files(), 2);
    assert_eq!(put(&app, "copy.txt", "new").await.status, StatusCode::OK);
    assert_eq!(get(&app, "GET", "copy.txt", "").await.bytes, b"new");
    assert_eq!(elsewhere.app.files(), 2);
    let emptied = app.storage("POST", "/bucket/open/empty", &service, json!({})).await;
    assert_eq!(emptied.status, StatusCode::OK);
    assert_eq!((app.files(), elsewhere.app.files()), (0, 0));
}

#[tokio::test]
async fn reads_what_is_elsewhere_to_work_with_it() {
    let elsewhere = Elsewhere::start().await;
    let app = elsewhere.used().await;
    let draw = async || {
        let path = "/storage/v1/render/image/public/open/a.png?width=9";
        app.call("GET", path).send().await
    };
    assert_eq!(put(&app, "a.png", written(flag(), ImageFormat::Png)).await.status, StatusCode::OK);
    assert_eq!(image::load_from_memory(&draw().await.bytes).unwrap().width(), 9);
    assert_eq!(put(&app, "a.png", vec![0; 25_000_002]).await.status, StatusCode::OK);
    let too_large = "The source image file is too large to process";
    assert_eq!(draw().await.json()["message"], too_large);

    let client = Client::new(&app);
    assert_eq!(put(&app, "a.txt", "0123456789").await.status, StatusCode::OK);
    assert_eq!(put(&app, "empty.txt", "").await.status, StatusCode::OK);
    let upload = begin(&client, "/open/whole").await;
    let copy = async |number: usize, from: &str, range: &[(&str, &str)]| {
        let headers = [&[("x-amz-copy-source", from)], range].concat();
        let made = client.ask("PUT", &format!("{upload}&partNumber={number}"), &headers, "").await;
        tag(&made, "ETag").trim_matches('"').to_owned()
    };
    let middle = copy(1, "open/a.txt", &[("x-amz-copy-source-range", "bytes=3-5")]).await;
    let nothing = copy(2, "open/empty.txt", &[]).await;
    let last = part(&client, &upload, 3, "end").await;
    let done = whole(&[(1, &middle), (2, &nothing), (3, &last)]);
    assert_eq!(client.ask("POST", &upload, &[], done).await.status, StatusCode::OK);
    assert_eq!(client.get("/open/whole").await.bytes, b"345end");
}

#[tokio::test]
async fn sends_large_files_in_parts() {
    let elsewhere = Elsewhere::start().await;
    let app = elsewhere.used().await;
    let mut contents: Vec<u8> = (0..(33_u32 << 18)).flat_map(u32::to_le_bytes).collect();
    contents.push(1);
    elsewhere.trouble(2, "PUT /open/a/ partNumber=2", 503, "");
    assert_eq!(put(&app, "a", contents.clone()).await.status, StatusCode::OK);
    assert_eq!(elsewhere.asked("PUT"), 5);
    assert!(get(&app, "GET", "a", "").await.bytes == contents);

    // Whoever is still sending when the answer comes may miss it, and try again.
    let refused_parts = (12, "PUT /open/b/", 403, "no more");
    // It begins to answer before it knows.
    let taken_back = (1, "POST uploadId=", 200, "<Error><Code>InternalError</Code></Error>");
    for ((times, what, status, said), asked) in [(refused_parts, 1), (taken_back, 3)] {
        elsewhere.state.lock().unwrap().trouble.clear();
        elsewhere.trouble(times, what, status, said);
        let failed = put(&app, "b", contents.clone()).await;
        assert_eq!(refusal(&failed), refused("500", "InternalError"));
        assert_eq!(elsewhere.asked("POST /open/b/"), asked);
        until(async || elsewhere.kept().await == 1).await;
    }
}

#[tokio::test]
async fn leaves_nothing_of_what_was_given_up() {
    let elsewhere = Elsewhere::start().await;
    let app = elsewhere.used().await;
    let client = Client::new(&app);
    let upload = begin(&client, "/open/a").await;
    let id = upload.split_once('=').unwrap().1;
    let left = |id: &str| format!("/storage/v1/object/files/a%20place/open/a/{id}");
    let leave = elsewhere.app.call("POST", &left(id)).key(SECRET_KEY).body("sent, and then?");
    assert_eq!(leave.send().await.status, StatusCode::OK);
    let upload = begin(&client, "/open/b").await;
    let etag = part(&client, &upload, 1, "in time").await;
    let done = client.ask("POST", &upload, &[], whole(&[(1, &etag)])).await;
    assert_eq!((done.status, elsewhere.kept().await), (StatusCode::OK, 2));

    // As if they had been begun long ago, by a server that did not live to note what became of them.
    let uploads = app.storage.path().join(".uploads");
    let note = |id: &str| uploads.join(id).with_extension("json");
    for id in [id, upload.split_once('=').unwrap().1] {
        let said = std::fs::read(note(id)).unwrap();
        let mut said: serde_json::Value = serde_json::from_slice(&said).unwrap();
        said["since"] = json!(0);
        said["object"] = json!(null);
        std::fs::write(note(id), said.to_string()).unwrap();
    }
    let mut config = config(app.database.service_url.as_str());
    config.storage_dir = app.storage.path().into();
    config.storage_remote = elsewhere.remote();
    let _next = Umber::new(config).unwrap();
    until(async || elsewhere.kept().await == 1).await;
    assert!(!note(id).exists());
    assert_eq!(get(&app, "GET", "b", "").await.bytes, b"in time");

    // Whoever leaves before there is an object leaves no file either.
    let slow = "create function public.slow() returns trigger language plpgsql as $$
                begin if new.metadata ? 'eTag' then perform pg_sleep(1); end if; return new; end $$;
                create trigger slow before insert on storage.objects for each row execute function public.slow()";
    app.database.run(slow).await;
    tokio::select! {
        _ = put(&app, "c", "x") => panic!("not that soon"),
        () = until(async || elsewhere.kept().await == 2) => {}
    }
    until(async || elsewhere.kept().await == 1).await;
}

#[tokio::test]
async fn goes_on_after_trouble_elsewhere() {
    let elsewhere = Elsewhere::start().await;
    let app = elsewhere.used().await;
    for _ in 0..2 {
        elsewhere.trouble(1, "PUT", 503, "slow down");
        elsewhere.trouble(1, "PUT", 429, "slow down");
        assert_eq!(put(&app, "a", "x").await.status, StatusCode::OK);
    }
    elsewhere.trouble(4, "PUT", 500, "no");
    assert_eq!(refusal(&put(&app, "b", "x").await), refused("500", "InternalError"));
    elsewhere.trouble(1, "GET", 403, "no");
    assert_eq!(refusal(&get(&app, "GET", "a", "").await), refused("500", "InternalError"));
    let service = sign(json!({ "role": "service_role" }));
    let copy = async || {
        let copy = json!({ "bucketId": "open", "sourceKey": "a", "destinationKey": "c" });
        app.storage("POST", "/object/copy", &service, copy).await
    };
    elsewhere.trouble(1, "GET", 403, "no");
    assert_eq!(refusal(&copy().await), refused("500", "InternalError"));

    // Whoever may not have it after all leaves nothing there.
    app.database
        .run(
            "create function public.no() returns trigger language plpgsql as $$
             begin if new.metadata ? 'eTag' then raise 'no'; end if; return new; end $$;
             create trigger no before insert on storage.objects for each row execute function public.no()",
        )
        .await;
    assert_eq!(refusal(&put(&app, "d", "x").await), refused("500", "InternalError"));
    assert!(elsewhere.asked("PUT") > 0);
    until(async || elsewhere.kept().await == 1).await;

    // What does not go away stays, and nobody is told but the log.
    elsewhere.trouble(1, "DELETE", 403, "no");
    let gone = app.call("DELETE", "/storage/v1/object/open/a").key(SECRET_KEY).send().await;
    assert_eq!((gone.status, elsewhere.app.files()), (StatusCode::OK, 1));

    app.database.run("drop trigger no on storage.objects").await;
    assert_eq!(put(&app, "a", "x").await.status, StatusCode::OK);
    elsewhere
        .app
        .database
        .run("set storage.allow_delete_query = 'true'; delete from storage.objects")
        .await;
    for missing in [get(&app, "GET", "a", "").await, copy().await] {
        assert_eq!(refusal(&missing), refused("404", "NoSuchKey"));
    }
}

#[tokio::test]
async fn needs_to_be_told_where() {
    assert!(read("", "", "").unwrap().is_none());
    let missing = |id, secret| read("https://a.test/b", id, secret).err().unwrap().to_string();
    assert_eq!(missing("", "x"), "UMBER_STORAGE_S3_ACCESS_KEY_ID is required");
    assert_eq!(missing("x", ""), "UMBER_STORAGE_S3_SECRET_ACCESS_KEY is required");
    let broken = read("https://a.test/b", "two words", "x").err().unwrap().to_string();
    assert_eq!(broken, "UMBER_STORAGE_S3_ACCESS_KEY_ID: want letters, digits and signs");
    assert!(read("https://a.test/b\n", "x\n", " x").unwrap().is_some());
    for wrong in ["a.test", "s3://bucket", "https://a.test/?b", "https://me@a.test/b"] {
        let problem = read(wrong, "x", "x").err().unwrap().to_string();
        let want = "want an http or https URL of a bucket, without a query";
        assert_eq!(problem, format!("UMBER_STORAGE_S3_URL: {want}"));
    }
}
