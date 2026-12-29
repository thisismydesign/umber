use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use umber::{Config, Umber};
use umber_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY, answer, config, sign};

const RESUMABLE: &str = "/storage/v1/upload/resumable";
const MIB: u64 = 1024 * 1024;

/// A server of its own on the application's database and files, as after a restart.
struct Server(Router);

impl Server {
    fn on(app: &App, configure: impl FnOnce(&mut Config)) -> Self {
        let mut config = config(app.database.service_url.as_str());
        config.storage_dir = app.storage.path().into();
        configure(&mut config);
        Self(Umber::new(config).unwrap().router())
    }

    async fn ask(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: impl Into<Body>,
    ) -> Answer {
        let request = Request::builder().method(method).uri(path).header("tus-resumable", "1.0.0");
        let request = headers.iter().fold(request, |it, (name, value)| it.header(*name, *value));
        answer(self.0.clone(), request.body(body.into()).unwrap()).await
    }

    async fn create(&self, token: &str, length: u64, about: &[(&str, &str)]) -> Answer {
        let (token, length) = (format!("Bearer {token}"), length.to_string());
        let headers = [
            ("authorization", &*token),
            ("upload-length", &*length),
            ("upload-metadata", &*said(about)),
        ];
        self.ask("POST", RESUMABLE, &headers, "").await
    }

    /// The place of a new upload that has been let in.
    async fn upload(&self, token: &str, length: u64, about: &[(&str, &str)]) -> String {
        let made = self.create(token, length, about).await;
        assert_eq!(made.status, StatusCode::CREATED, "{}", text(&made));
        made.header("location").to_owned()
    }

    async fn piece(&self, token: &str, place: &str, offset: u64, body: impl Into<Body>) -> Answer {
        let (token, offset) = (format!("Bearer {token}"), offset.to_string());
        let headers = [
            ("authorization", &*token),
            ("upload-offset", &*offset),
            ("content-type", "application/offset+octet-stream"),
        ];
        self.ask("PATCH", place, &headers, body).await
    }

    /// Where a client that comes back goes on from; `None` is from the start.
    async fn offset(&self, token: &str, place: &str) -> Option<u64> {
        let answer =
            self.ask("HEAD", place, &[("authorization", &format!("Bearer {token}"))], "").await;
        (answer.status == StatusCode::OK).then(|| answer.header("upload-offset").parse().unwrap())
    }
}

fn said(about: &[(&str, &str)]) -> String {
    let pairs = about.iter().map(|(key, value)| format!("{key} {}", STANDARD.encode(value)));
    pairs.collect::<Vec<_>>().join(",")
}

fn text(answer: &Answer) -> &str {
    std::str::from_utf8(&answer.bytes).unwrap()
}

fn refusal(answer: &Answer) -> (u16, &str) {
    assert_eq!(answer.header("tus-resumable"), "1.0.0");
    (answer.status.as_u16(), text(answer).trim())
}

fn in_pieces(app: &App) -> Vec<String> {
    let entries = std::fs::read_dir(app.storage.path().join(".uploads")).into_iter().flatten();
    entries.map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect()
}

async fn image(app: &App) -> (String, String) {
    let (id, token) = app.user().await;
    (format!("{id}/a.png"), token)
}

fn about(name: &str) -> [(&str, &str); 3] {
    [("bucketName", "images"), ("objectName", name), ("contentType", "image/png")]
}

#[tokio::test]
async fn takes_a_file_in_pieces_across_a_restart() {
    let app = App::start().await;
    let (name, token) = image(&app).await;
    let first = Server::on(&app, |_| {});
    let mut all = about(&name).to_vec();
    all.extend([("cacheControl", "60"), ("metadata", r#"{"by":"ada"}"#), ("filename", "é.png")]);
    let place = first.upload(&token, 10, &all).await;
    let part = first.piece(&token, &place, 0, "hello").await;
    assert_eq!((part.status, part.header("upload-offset")), (StatusCode::NO_CONTENT, "5"));
    assert_ne!(part.header("upload-expires"), "");
    drop(first);

    let second = Server::on(&app, |_| {});
    let bearer = format!("Bearer {token}");
    let state = second.ask("HEAD", &place, &[("authorization", &bearer)], "").await;
    assert_eq!((state.header("upload-offset"), state.header("upload-length")), ("5", "10"));
    assert_eq!(state.header("upload-metadata"), said(&all));
    assert_eq!(state.header("cache-control"), "no-store");
    assert_eq!(refusal(&second.piece(&token, &place, 4, "x").await).0, 409);
    let last = second.piece(&token, &place, 5, "world").await;
    assert_eq!((last.header("tus-complete"), last.header("upload-expires")), ("1", ""));

    let stored = app.call("GET", &format!("/storage/v1/object/images/{name}")).token(&token);
    let stored = stored.send().await;
    assert_eq!(stored.bytes, b"helloworld");
    assert_eq!(stored.header("content-type"), "image/png");
    assert_eq!(stored.header("cache-control"), "max-age=60");
    let info = app.call("GET", &format!("/storage/v1/object/info/images/{name}")).token(&token);
    let info = info.send().await.json();
    assert_eq!((&info["metadata"], &info["size"]), (&json!({ "by": "ada" }), &json!(10)));
    assert_eq!(info["id"], last.header("supabase-object-id"));
    assert_eq!(info["version"], last.header("supabase-object-version-id"));
    // Of the pieces nothing is left but a note, for a client that did not hear of the end.
    assert_eq!(in_pieces(&app).len(), 1);
    let third = Server::on(&app, |_| {});
    let state = third.ask("HEAD", &place, &[("authorization", &bearer)], "").await;
    assert_eq!(state.header("upload-offset"), "10");
    assert_eq!(state.header("supabase-object-id"), last.header("supabase-object-id"));

    let cancelled = third.ask("DELETE", &place, &[("authorization", &bearer)], "").await;
    assert_eq!(refusal(&cancelled), (400, "Cannot terminate an already completed upload"));
    let repeated = third.piece(&token, &place, 10, "").await;
    assert_eq!(repeated.header("supabase-object-id"), last.header("supabase-object-id"));
}

#[tokio::test]
async fn keeps_what_search_engines_may_show() {
    let app = App::start().await;
    let (name, token) = image(&app).await;
    let server = Server::on(&app, |_| {});
    let create = async |rules: &str| {
        let headers = [
            ("authorization", &*format!("Bearer {token}")),
            ("upload-length", "0"),
            ("upload-metadata", &*said(&about(&name))),
            ("x-robots-tag", rules),
        ];
        server.ask("POST", RESUMABLE, &headers, "").await
    };
    assert_eq!(create("noindx").await.status, StatusCode::BAD_REQUEST);
    assert_eq!(create("noindex").await.status, StatusCode::CREATED);
    let kept = "select metadata ->> 'xRobotsTag' from storage.objects";
    assert_eq!(app.database.scalar(kept).await, json!("noindex"));
}

#[tokio::test]
async fn keeps_what_came_before_a_connection_broke() {
    let app = App::start().await;
    let (name, token) = image(&app).await;
    let server = Server::on(&app, |_| {});
    let place = server.upload(&token, 10, &about(&name)).await;
    let broken = stream::iter([Ok(Bytes::from("hel")), Err("gone")]);
    let broken = server.piece(&token, &place, 0, Body::from_stream(broken)).await;
    assert_eq!(broken.status, StatusCode::BAD_REQUEST);
    assert_eq!(server.offset(&token, &place).await, Some(3));

    // One that hangs makes way for the client's next, which does not know of it.
    let piece = app.storage.path().join(".uploads").join(place.rsplit('/').next().unwrap());
    let (let_go, held) = tokio::sync::oneshot::channel::<()>();
    let rest = stream::once(async { held.await.map_err(|_| "gone").map(|()| Bytes::new()) });
    let hanging = stream::iter([Ok(Bytes::from("lo"))]).chain(rest);
    let hanging = server.piece(&token, &place, 3, Body::from_stream(hanging));
    let next = async {
        // To ask would make it give way before it has written anything.
        while std::fs::metadata(&piece).unwrap().len() < 5 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let next = server.piece(&token, &place, 5, "world").await;
        drop(let_go);
        next
    };
    let both = futures_util::future::join(hanging, next);
    let both = tokio::time::timeout(Duration::from_secs(9), both).await;
    let (hung, next) = both.expect("the first makes way");
    assert_eq!(refusal(&hung), (400, "Request aborted due to lock acquired"));
    assert_eq!(next.header("tus-complete"), "1");
}

#[tokio::test]
async fn takes_no_more_than_was_announced() {
    let app = App::start().await;
    let (name, token) = image(&app).await;
    let server = Server::on(&app, |_| {});
    let place = server.upload(&token, 5, &about(&name)).await;
    server.piece(&token, &place, 0, "he").await;
    let endless = || Body::from_stream(stream::iter([Ok::<_, String>("ll"), Ok("oo")]));
    let long = server.piece(&token, &place, 2, endless()).await;
    assert_eq!(refusal(&long), (413, "upload's size exceeded"));
    assert_eq!(server.offset(&token, &place).await, Some(2));
    let bearer = format!("Bearer {token}");
    let long = [("authorization", &*bearer), ("upload-offset", "2"), ("content-length", "4")];
    let typed = ("content-type", "application/offset+octet-stream");
    let long = server.ask("PATCH", &place, &[long[0], long[1], long[2], typed], "looo").await;
    assert_eq!(long.status, StatusCode::PAYLOAD_TOO_LARGE);

    // Refused with the first piece, there is no place to go on at, so nothing is kept.
    let other = said(&about(&name.replace("a.png", "b.png")));
    let start =
        [("authorization", &*bearer), ("upload-length", "1"), ("upload-metadata", &*other), typed];
    let kept = in_pieces(&app).len();
    assert_eq!(server.ask("POST", RESUMABLE, &start, endless()).await.status.as_u16(), 413);
    assert_eq!(in_pieces(&app).len(), kept);

    let cancelled = server.ask("DELETE", &place, &[("authorization", &bearer)], "").await;
    assert_eq!(cancelled.status, StatusCode::NO_CONTENT);
    assert_eq!(server.offset(&token, &place).await, None);
    assert_eq!(in_pieces(&app).len(), kept - 2);
}

#[tokio::test]
async fn asks_whether_the_caller_may_write_until_the_end() {
    let app = App::start().await;
    let (name, token) = image(&app).await;
    let (_, stranger) = app.user().await;
    let server = Server::on(&app, |_| {});
    let denied = (403, "new row violates row-level security policy");
    assert_eq!(refusal(&server.create(&stranger, 4, &about(&name)).await), denied);
    let place = server.upload(&token, 4, &about(&name)).await;
    assert_eq!(refusal(&server.piece(&stranger, &place, 0, "a").await), denied);
    let theirs = format!("Bearer {stranger}");
    assert_eq!(
        refusal(&server.ask("DELETE", &place, &[("authorization", &theirs)], "").await),
        denied
    );
    server.piece(&token, &place, 0, "abc").await;

    // What changes while it is under way counts as well, and what is refused for good goes.
    app.database.run("update storage.buckets set file_size_limit = 3 where id = 'images'").await;
    let last = server.piece(&token, &place, 3, "d").await;
    assert_eq!(refusal(&last), (413, "The object exceeded the maximum allowed size"));
    assert_eq!(server.offset(&token, &place).await, None);
    let place = server.upload(&token, 2, &about(&name)).await;
    app.database.run("update storage.buckets set allowed_mime_types = '{image/gif}'").await;
    assert_eq!(refusal(&server.piece(&token, &place, 0, "ab").await).0, 415);
    assert_eq!(in_pieces(&app), Vec::<String>::new());
    assert_eq!(app.database.scalar("select count(*) from storage.objects").await, json!(0));
}

#[tokio::test]
async fn lets_a_client_try_the_end_again() {
    let app = App::start().await;
    let (name, token) = image(&app).await;
    let server = Server::on(&app, |_| {});
    let fail = "create function public.fail() returns trigger language plpgsql as $$ begin raise 'late'; end $$;
        create constraint trigger late after insert on storage.objects deferrable initially deferred
          for each row execute function public.fail();";
    app.database.run(fail).await;
    let place = server.upload(&token, 5, &about(&name)).await;
    assert_eq!(server.piece(&token, &place, 0, "hello").await.status.as_u16(), 500);
    // Told that all of it is there, the client would take it for stored.
    assert_eq!(server.offset(&token, &place).await, Some(4));
    app.database.run("drop trigger late on storage.objects").await;
    let done = server.piece(&token, &place, 4, "o").await;
    let object = done.header("supabase-object-id");
    assert_eq!(done.header("tus-complete"), "1");

    // A crash after the row was there and before that was noted.
    let id = place.rsplit('/').next().unwrap();
    let pieces = app.storage.path().join(".uploads");
    let note = pieces.join(format!("{id}.json"));
    let mut state: Value = serde_json::from_slice(&std::fs::read(&note).unwrap()).unwrap();
    state["object"] = Value::Null;
    state["metadata"] = json!(said(&about(&name)));
    std::fs::write(&note, state.to_string()).unwrap();
    std::fs::write(pieces.join(id), "hello").unwrap();
    let other = uuid::Uuid::new_v4();
    for left in [&format!("{id}.new"), "stray", &format!("{other}.json"), &other.to_string()] {
        std::fs::write(pieces.join(left), "{").unwrap();
    }
    let server = Server::on(&app, |_| {});
    assert_eq!(in_pieces(&app).len(), 2);
    // Its own row is not in the way of it.
    let again = server.piece(&token, &place, 4, "o").await;
    assert_eq!(again.header("supabase-object-id"), object);
    assert_eq!(server.offset(&token, &place).await, Some(5));
    let stored = app.call("GET", &format!("/storage/v1/object/images/{name}")).token(&token);
    assert_eq!(stored.send().await.bytes, b"hello");
}

#[tokio::test]
async fn bounds_what_is_unfinished() {
    let app = App::start().await;
    app.database.run("update storage.buckets set file_size_limit = null").await;
    let ((ada, a), (bo, b)) = (image(&app).await, image(&app).await);
    let server = Server::on(&app, |config| config.resumable_limit = 20 * MIB);
    let full = (429, "Too much is being uploaded; finish or cancel other uploads first");
    // As they come from a network.
    let bytes = |size: u64| {
        let chunks = vec![Ok::<_, String>(Bytes::from(vec![7; 65536])); (size / 65536) as usize];
        Body::from_stream(stream::iter(chunks))
    };
    // What is announced costs nothing. Half of the room is people's, and a tenth of it one's, or one file of any size.
    let one = server.upload(&a, 9 * MIB, &about(&ada)).await;
    let place = server.upload(&a, 9 * MIB, &about(&ada)).await;
    let large = server.create(&a, 11 * MIB, &about(&ada)).await;
    assert_eq!(refusal(&large), (413, "Maximum size exceeded"));
    assert_eq!(server.piece(&a, &one, 0, bytes(3 * MIB / 2)).await.status.as_u16(), 204);
    assert_eq!(refusal(&server.piece(&a, &place, 0, bytes(MIB)).await), full);
    assert_eq!(server.offset(&a, &place).await, Some(MIB / 2));

    let big = server.upload(&b, 9 * MIB, &about(&bo)).await;
    assert_eq!(refusal(&server.piece(&b, &big, 0, bytes(9 * MIB)).await), full);
    assert_eq!(server.offset(&b, &big).await, Some(8 * MIB));
    let bearer = format!("Bearer {a}");
    server.ask("DELETE", &one, &[("authorization", &bearer)], "").await;
    let rest = server.piece(&b, &big, 8 * MIB, bytes(MIB)).await;
    assert_eq!(rest.header("tus-complete"), "1");

    // Those without an account have room of their own, by address, and links are not on whoever signed them.
    let named = |bucket, name| [("bucketName", bucket), ("objectName", name)];
    let anon = sign(json!({ "role": "anon" }));
    let first = server.upload(&anon, 2 * MIB, &named("inbox", "a")).await;
    server.piece(&anon, &first, 0, bytes(MIB)).await;
    // Guests have accounts as easily as addresses.
    let (id, _) = app.user().await;
    let guest = sign(json!({ "sub": id, "role": "authenticated", "is_anonymous": true }));
    for (who, about) in
        [(&anon, named("inbox", "b").to_vec()), (&guest, about(&format!("{id}/a.png")).to_vec())]
    {
        let second = server.upload(who, MIB, &about).await;
        assert_eq!(refusal(&server.piece(who, &second, 0, bytes(MIB)).await), full);
    }
    let service = sign(json!({ "role": "service_role" }));
    for n in ["1", "2", "3", "4", "5"] {
        let link = app.call("POST", &format!("/storage/v1/object/upload/sign/open/{n}"));
        let link = link.key(SECRET_KEY).send().await.json();
        let signed = ("x-signature", link["token"].as_str().unwrap());
        let about = said(&named("open", n));
        let headers = [signed, ("upload-length", "2097152"), ("upload-metadata", &about)];
        let made = server.ask("POST", &format!("{RESUMABLE}/sign"), &headers, "").await;
        let typed = ("content-type", "application/offset+octet-stream");
        let headers = [signed, ("upload-offset", "0"), typed];
        let sent = server.ask("PATCH", made.header("location"), &headers, bytes(MIB)).await;
        // With the first visitor's that makes a quarter.
        assert_eq!(sent.status.as_u16(), if n == "5" { 429 } else { 204 }, "{n}");
    }
    let own = server.upload(&service, 5 * MIB, &named("open", "own")).await;
    assert_eq!(server.piece(&service, &own, 0, bytes(5 * MIB)).await.header("tus-complete"), "1");
}

#[tokio::test]
async fn tells_whoever_came_second_that_it_is_done() {
    let app = App::start().await;
    let (name, token) = image(&app).await;
    let server = Server::on(&app, |_| {});
    let mut both_done = 0;
    for n in 0..40 {
        let place = server.upload(&token, 5, &about(&name.replace("a.png", &format!("{n}")))).await;
        let send = || server.piece(&token, &place, 0, "hello");
        let (one, other) = tokio::join!(send(), send());
        let answers = [one.status.as_u16(), other.status.as_u16()];
        // One of them may have been asked to make way before it had sent anything.
        assert!(answers.contains(&204) && !answers.contains(&404), "{answers:?}");
        both_done += u32::from(answers == [204, 204]);
    }
    assert!(both_done > 0);
}

#[tokio::test]
async fn tells_whoever_asked_meanwhile_that_all_has_come() {
    let app = App::start().await;
    let (name, token) = image(&app).await;
    let server = Server::on(&app, |_| {});
    let place = server.upload(&token, 5, &about(&name)).await;
    // As another writer of the same object does.
    let mut writer = PgConnection::connect(&app.database.admin_url).await.unwrap();
    let hold = "select pg_advisory_lock(hashtextextended($1, 0))";
    sqlx::query(hold).bind(format!("images/{name}")).execute(&mut writer).await.unwrap();
    let soon = Duration::from_millis(300);
    let asking = async {
        tokio::time::sleep(soon).await;
        server.offset(&token, &place).await
    };
    let letting_go = async {
        tokio::time::sleep(soon * 2).await;
        writer.close().await.unwrap();
    };
    let (sent, offset, ()) =
        tokio::join!(server.piece(&token, &place, 0, "hello"), asking, letting_go);
    assert_eq!((sent.status, offset), (StatusCode::NO_CONTENT, Some(5)));
}

#[tokio::test]
async fn cancels_for_good() {
    let app = App::start().await;
    let (name, token) = image(&app).await;
    let server = Server::on(&app, |_| {});
    let bearer = format!("Bearer {token}");
    for _ in 0..80 {
        let place = server.upload(&token, 5, &about(&name)).await;
        let headers = [("authorization", &*bearer)];
        let cancelling = server.ask("DELETE", &place, &headers, "");
        let (cancelled, sent) = tokio::join!(cancelling, server.piece(&token, &place, 0, "hello"));
        let both = (cancelled.status.is_success(), sent.status.is_success());
        assert_ne!(both, (true, true));
        app.call("DELETE", &format!("/storage/v1/object/images/{name}")).token(&token).send().await;
    }
}

#[tokio::test]
async fn forgets_what_nobody_finished() {
    let app = App::start().await;
    let (name, token) = image(&app).await;
    let place = Server::on(&app, |_| {}).upload(&token, 5, &about(&name)).await;
    assert_eq!(in_pieces(&app).len(), 1);
    let late = Server::on(&app, |config| config.resumable_expiry = 0);
    // Without being asked.
    while !in_pieces(&app).is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(late.offset(&token, &place).await, None);
}

#[tokio::test]
async fn follows_a_signed_link() {
    let app = App::start().await;
    let (name, token) = image(&app).await;
    let server = Server::on(&app, |config| config.public_url = "https://x.test/api/".into());
    let link = app.call("POST", &format!("/storage/v1/object/upload/sign/images/{name}"));
    let link = link.token(&token).send().await.json();
    let signature = link["token"].as_str().unwrap();
    let place = format!("{RESUMABLE}/sign");
    let start = async |headers: &[(&str, &str)], name: &str| {
        let about = said(&about(name));
        let mut headers = headers.to_vec();
        headers.extend([("upload-length", "2"), ("upload-metadata", &about)]);
        server.ask("POST", &place, &headers, "").await
    };
    assert_eq!(refusal(&start(&[], &name).await), (400, "Missing x-signature header"));
    let other = start(&[("x-signature", signature)], "b.png").await;
    assert_eq!(refusal(&other), (400, "Invalid signature"));
    let made = start(&[("x-signature", signature)], &name).await;
    let at = made.header("location").strip_prefix("/api").unwrap();
    assert!(at.starts_with(&format!("{place}/")));
    let headers = [
        ("x-signature", signature),
        ("upload-offset", "0"),
        ("content-type", "application/offset+octet-stream"),
    ];
    assert_eq!(server.ask("PATCH", at, &headers[1..], "ab").await.status.as_u16(), 400);
    let done = server.ask("PATCH", at, &headers, "ab").await;
    assert_eq!(done.header("tus-complete"), "1");
    let owner = app.database.scalar("select owner_id from storage.objects").await;
    assert!(name.starts_with(owner.as_str().unwrap()));
}

#[tokio::test]
async fn hears_at_the_end_how_long_a_file_is() {
    let app = App::start().await;
    let limited = |config: &mut Config| config.file_size_limit = 9;
    let server = Server::on(&app, limited);
    let key = ("apikey", SECRET_KEY);
    let begin = async |name| {
        let about = said(&[("bucketName", "open"), ("objectName", name)]);
        let headers = [key, ("upload-metadata", &*about), ("upload-defer-length", "1")];
        let made = server.ask("POST", RESUMABLE, &headers, "").await;
        assert_eq!(made.status, StatusCode::CREATED);
        made.header("location").to_owned()
    };
    let piece = async |server: &Server, place: &str, offset: &str, length: &str, body: &str| {
        let contents = ("content-type", "application/offset+octet-stream");
        let mut headers = vec![key, contents, ("upload-offset", offset)];
        headers.extend((!length.is_empty()).then_some(("upload-length", length)));
        server.ask("PATCH", place, &headers, body.to_owned()).await
    };
    let place = begin("a").await;
    assert_eq!(piece(&server, &place, "0", "", "one ").await.header("upload-offset"), "4");
    let head = server.ask("HEAD", &place, &[key], "").await;
    assert_eq!((head.header("upload-offset"), head.header("upload-defer-length")), ("4", "1"));
    assert_eq!(head.header("upload-length"), "");
    for (length, body, expected) in [
        ("3", "", (400, "Invalid upload-length")),
        ("10", "", (413, "Maximum size exceeded")),
        ("", "more than fits", (413, "Maximum size exceeded")),
    ] {
        assert_eq!(refusal(&piece(&server, &place, "4", length, body).await), expected);
    }
    // Not noted, it is not known either, and can be said again.
    let id = place.rsplit('/').next().unwrap();
    let taken = app.storage.path().join(".uploads").join(id).with_extension("new");
    std::fs::create_dir(&taken).unwrap();
    assert_eq!(piece(&server, &place, "4", "7", "").await.status.as_u16(), 500);
    std::fs::remove_dir(&taken).unwrap();
    let head = server.ask("HEAD", &place, &[key], "").await;
    assert_eq!((head.header("upload-length"), head.header("upload-defer-length")), ("", "1"));
    // Said in vain once, it still holds, after a restart too.
    assert_eq!(piece(&server, &place, "4", "7", "").await.header("upload-offset"), "4");
    let server = Server::on(&app, limited);
    let head = server.ask("HEAD", &place, &[key], "").await;
    assert_eq!((head.header("upload-length"), head.header("upload-defer-length")), ("7", ""));
    let other = piece(&server, &place, "4", "8", "two").await;
    assert_eq!(refusal(&other), (400, "Invalid upload-length"));
    let done = piece(&server, &place, "4", "7", "two").await;
    assert_eq!((done.header("upload-offset"), done.header("tus-complete")), ("7", "1"));
    let read = app.call("GET", "/storage/v1/object/open/a").key(SECRET_KEY).send().await;
    assert_eq!(read.bytes, b"one two");

    let place = begin("b").await;
    let server = Server::on(&app, limited);
    app.database
        .run(
            "create function public.fail() returns trigger language plpgsql as $$ begin raise 'late'; end $$;
             create constraint trigger late after insert on storage.objects deferrable initially deferred
               for each row execute function public.fail();",
        )
        .await;
    assert_eq!(piece(&server, &place, "0", "", "gone").await.header("upload-offset"), "4");
    assert_eq!(piece(&server, &place, "4", "4", "").await.status.as_u16(), 500);
    app.database.run("drop trigger late on storage.objects").await;
    // It has nothing left to send but the length, after a restart too.
    let again = Server::on(&app, limited);
    for server in [&server, &again] {
        let head = server.ask("HEAD", &place, &[key], "").await;
        let said = ["upload-offset", "upload-defer-length", "upload-length"];
        assert_eq!(said.map(|name| head.header(name)), ["4", "1", ""]);
    }
    assert_eq!(piece(&again, &place, "4", "4", "").await.header("tus-complete"), "1");
}

#[tokio::test]
async fn gives_back_the_room_of_what_it_refuses() {
    let app = App::start().await;
    let limit = "update storage.buckets set file_size_limit = 786432 where id = 'open'";
    app.database.run(limit).await;
    // A quarter is for the secret key.
    let server = Server::on(&app, |config| config.resumable_limit = 4 * MIB);
    let send = async |name, size: u64| {
        let about = said(&[("bucketName", "open"), ("objectName", name)]);
        let key = ("apikey", SECRET_KEY);
        let headers = [key, ("upload-metadata", &*about), ("upload-defer-length", "1")];
        let made = server.ask("POST", RESUMABLE, &headers, "").await;
        let contents = ("content-type", "application/offset+octet-stream");
        let chunks = (0..size / 65536).map(|_| Ok::<_, String>(Bytes::from(vec![7; 65536])));
        let body = Body::from_stream(stream::iter(chunks.collect::<Vec<_>>()));
        let headers = [key, contents, ("upload-offset", "0")];
        server.ask("PATCH", made.header("location"), &headers, body).await.status.as_u16()
    };
    assert_eq!((send("a", MIB).await, send("b", MIB / 2).await), (413, 204));
}

#[tokio::test]
async fn speaks_the_protocol() {
    let app = App::start().await;
    let server = Server::on(&app, |config| config.file_size_limit = 9);
    let key = ("apikey", SECRET_KEY);
    let about = said(&[("bucketName", "open"), ("objectName", "a")]);
    let known = ("upload-metadata", &*about);
    let long = format!("a {}", "A".repeat(16 * 1024));
    for (headers, expected) in [
        (vec![known], (400, "Upload-Length or Upload-Defer-Length header required")),
        (vec![known, ("upload-length", "x")], (400, "Invalid upload-length")),
        (vec![("upload-length", "1")], (400, "Metadata header is required")),
        (
            vec![("upload-length", "1"), ("upload-metadata", "a !")],
            (400, "Invalid upload-metadata"),
        ),
        (
            vec![("upload-length", "1"), ("upload-metadata", "a,a")],
            (400, "Invalid upload-metadata"),
        ),
        (
            vec![("upload-length", "1"), ("upload-metadata", &long)],
            (400, "Invalid upload-metadata"),
        ),
        (vec![("upload-length", "1"), ("upload-metadata", "a")], (400, "Bucket name invalid")),
        (vec![known, ("upload-length", "10")], (413, "Maximum size exceeded")),
        (vec![known, ("upload-defer-length", "2")], (400, "Invalid upload-defer-length")),
        (
            vec![known, ("upload-length", "1"), ("upload-defer-length", "1")],
            (400, "Upload-Length or Upload-Defer-Length header required"),
        ),
        (
            vec![known, ("upload-concat", "partial")],
            (501, "Putting an upload together from several is not supported by Umber"),
        ),
    ] {
        let headers: Vec<_> = headers.into_iter().chain([key]).collect();
        assert_eq!(refusal(&server.ask("POST", RESUMABLE, &headers, "").await), expected);
    }
    // The key is what a client may leave out, not who it is.
    let nobody = [known, ("upload-length", "1")];
    assert_eq!(refusal(&server.ask("POST", RESUMABLE, &nobody, "").await).0, 403);
    let anon = [known, ("upload-length", "1"), ("apikey", PUBLISHABLE_KEY)];
    assert_eq!(refusal(&server.ask("POST", RESUMABLE, &anon, "").await).0, 403);

    let empty = [key, known, ("upload-length", "0")];
    let made = server.ask("POST", &format!("{RESUMABLE}/"), &empty, "").await;
    assert_eq!((made.status, made.header("tus-complete")), (StatusCode::CREATED, "1"));
    let place = made.header("location");
    let offset = ("upload-offset", "0");
    for (headers, expected) in [
        (vec![], (403, "Upload-Offset header required")),
        (vec![offset], (403, "Content-Type header required")),
        (vec![offset, ("content-type", "text/plain")], (400, "Invalid content-type")),
    ] {
        let headers: Vec<_> = headers.into_iter().chain([key]).collect();
        assert_eq!(refusal(&server.ask("PATCH", place, &headers, "").await), expected);
    }
    for id in ["none", &uuid::Uuid::new_v4().to_string()] {
        let gone = server.ask("DELETE", &format!("{RESUMABLE}/{id}"), &[key], "").await;
        assert_eq!(refusal(&gone), (404, "The file for this url was not found"));
    }

    let bare = Request::builder().method("POST").uri(RESUMABLE).header(key.0, key.1);
    let bare = answer(server.0.clone(), bare.body(Body::empty()).unwrap()).await;
    assert_eq!(refusal(&bare), (412, "Tus-Resumable Required"));
    let old = Request::builder().method("POST").uri(RESUMABLE).header("tus-resumable", "0.2.2");
    let old = answer(server.0.clone(), old.body(Body::empty()).unwrap()).await;
    assert_eq!(refusal(&old), (400, "Invalid tus-resumable"));

    let able = server.ask("OPTIONS", RESUMABLE, &[], "").await;
    assert_eq!((able.header("tus-version"), able.header("tus-max-size")), ("1.0.0", "9"));
    assert!(able.header("tus-extension").contains("expiration"));
    let elsewhere = server.ask("OPTIONS", "/storage/v1/object/open/a", &[], "").await;
    assert_eq!(elsewhere.header("tus-version"), "");
    let service = sign(json!({ "role": "service_role" }));
    let keyless = server.create(&service, 1, &[("bucketName", "open"), ("objectName", "b")]).await;
    assert_eq!(keyless.status, StatusCode::CREATED);
    let exposed = keyless.header("access-control-expose-headers");
    assert!(exposed.contains("upload-offset") && exposed.contains("location"));
}

/// Policies read what is said of a file before it has come, with either way to send it.
#[tokio::test]
async fn shows_policies_what_is_known() {
    let app = App::start().await;
    app.database
        .run(
            "create policy \"by kind\" on storage.objects for insert to authenticated with check (
               bucket_id = 'open' and metadata->>'mimetype' = 'text/plain'
               and (metadata->>'contentLength')::int <= 5 and user_metadata->>'by' = 'ada');
             create policy \"in pieces\" on storage.objects for insert to authenticated with check (
               bucket_id = 'inbox' and storage.operation() like 'storage.tus.upload.%');",
        )
        .await;
    let (_, token) = app.user().await;
    let server = Server::on(&app, |_| {});
    let by = r#"{"by":"ada"}"#;
    let file = |bucket, kind, own| {
        [("bucketName", bucket), ("objectName", "a"), ("contentType", kind), ("metadata", own)]
    };
    for (kind, length, own, status) in [
        ("text/plain", 5, by, 201),
        ("text/html", 5, by, 403),
        ("text/plain", 6, by, 403),
        ("text/plain", 5, "{}", 403),
    ] {
        let made = server.create(&token, length, &file("open", kind, own)).await;
        assert_eq!(made.status.as_u16(), status, "{kind} {length} {own}");
        let sent = app.call("POST", "/storage/v1/object/open/b").token(&token);
        let sent = sent.header("content-type", kind).header("x-metadata", &STANDARD.encode(own));
        let sent = sent.header("content-length", &length.to_string());
        let sent = sent.body(vec![b'a'; length as usize]).send().await;
        assert_eq!(sent.status.is_success(), status == 201, "{kind} {length} {own}");
    }
    let place = server.upload(&token, 5, &file("open", "text/plain", by)).await;
    let done = server.piece(&token, &place, 0, "hello").await;
    assert_eq!(done.header("tus-complete"), "1");
    let place = server.upload(&token, 5, &file("inbox", "text/plain", by)).await;
    let done = server.piece(&token, &place, 0, "hello").await;
    assert_eq!(done.header("tus-complete"), "1");
    let plain = app.call("POST", "/storage/v1/object/inbox/b").token(&token).body("x").send().await;
    assert_eq!(plain.json()["statusCode"], "403");

    let odd = server.create(&token, 5, &file("open", "text/plain", r#"{"by":"\u0000"}"#)).await;
    assert_eq!(odd.status, StatusCode::BAD_REQUEST);
    let service = sign(json!({ "role": "service_role" }));
    let mut odd = file("open", "text/plain", by).to_vec();
    odd.push(("contentEncoding", "g zip"));
    let odd = server.create(&service, 5, &odd).await;
    assert_eq!(refusal(&odd), (400, "Invalid Parameter contentEncoding"));
}

/// Between the server and PostgreSQL: once armed, it passes a COMMIT on and cuts the connection before the answer,
/// and lets nobody in after that when `down` says so.
struct Line {
    port: u16,
    armed: Arc<AtomicBool>,
    /// The COMMIT arrives only after the server has given up on it.
    late: Arc<AtomicBool>,
    down: Arc<AtomicBool>,
}

impl Line {
    async fn to(address: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let line = Self { port, armed: Arc::default(), late: Arc::default(), down: Arc::default() };
        let (armed, late, down) = (line.armed.clone(), line.late.clone(), line.down.clone());
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                if down.load(SeqCst) && !armed.load(SeqCst) {
                    continue;
                }
                let server = TcpStream::connect(&address).await.unwrap();
                let (armed, late, down) = (armed.clone(), late.clone(), down.clone());
                tokio::spawn(async move {
                    let (mut from, to_client) = client.into_split();
                    let (mut answers, mut to_server) = server.into_split();
                    let mute = Arc::new(AtomicBool::new(false));
                    let (hang_up, done) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
                    let (muted, hung_up, is_done) = (mute.clone(), hang_up.clone(), done.clone());
                    let back = tokio::spawn(async move {
                        let mut to_client = Some(to_client);
                        let mut buffer = vec![0; 65536];
                        // What was asked before may be answered in between.
                        let is_end = |bytes: &[u8]| bytes.windows(6).any(|word| word == b"COMMIT");
                        loop {
                            let size = tokio::select! {
                                read = answers.read(&mut buffer) => read.unwrap_or_default(),
                                () = hung_up.notified() => {
                                    to_client = None;
                                    continue;
                                }
                            };
                            let muted = muted.load(SeqCst);
                            if size == 0 || muted && is_end(&buffer[..size]) {
                                break;
                            }
                            if let Some(client) = to_client.as_mut().filter(|_| !muted) {
                                client.write_all(&buffer[..size]).await.ok();
                            }
                        }
                        is_done.notify_one();
                    });
                    let mut buffer = vec![0; 65536];
                    while let Ok(size @ 1..) = from.read(&mut buffer).await {
                        if down.load(SeqCst) && !armed.load(SeqCst) {
                            break;
                        }
                        let commits = buffer[..size].windows(6).any(|word| word == b"COMMIT");
                        let cut = commits && armed.swap(false, SeqCst);
                        mute.store(cut, SeqCst);
                        if cut && late.load(SeqCst) {
                            hang_up.notify_one();
                            drop(from);
                            tokio::time::sleep(Duration::from_millis(300)).await;
                            to_server.write_all(&buffer[..size]).await.unwrap();
                            done.notified().await;
                            return;
                        }
                        to_server.write_all(&buffer[..size]).await.unwrap();
                        if cut {
                            // Until PostgreSQL has done as it was told: hung up on before, it may never read it.
                            done.notified().await;
                            break;
                        }
                    }
                    back.abort();
                });
            }
        });
        line
    }
}

#[tokio::test]
async fn keeps_contents_when_the_answer_to_a_commit_is_lost() {
    let app = App::start().await;
    let url = &app.database.service_url;
    let line =
        Line::to(format!("{}:{}", url.host_str().unwrap(), url.port().unwrap_or(5432))).await;
    let server = Server::on(&app, |config| {
        config.database_url.set_port(Some(line.port)).unwrap();
    });
    let service = sign(json!({ "role": "service_role" }));
    let bearer = format!("Bearer {service}");
    let read = async |name: &str| {
        let call = app.call("GET", &format!("/storage/v1/object/open/{name}"));
        call.key(SECRET_KEY).send().await.bytes
    };
    let plain = async |name: &str| {
        let request =
            Request::builder().method("POST").uri(format!("/storage/v1/object/open/{name}"));
        let request = request.header("apikey", SECRET_KEY).body(Body::from("hello")).unwrap();
        answer(server.0.clone(), request).await.status.as_u16()
    };
    let about = |name| [("bucketName", "open"), ("objectName", name)];
    // It looks at the schema by itself, and that is not the COMMIT meant below.
    let known = server.ask("GET", "/rest/v1/", &[("apikey", SECRET_KEY)], "").await;
    assert_eq!(known.status, StatusCode::OK);
    let place = server.upload(&service, 5, &about("a")).await;
    line.armed.store(true, SeqCst);
    let done = server.piece(&service, &place, 0, "hello").await;
    assert_eq!((done.header("tus-complete"), read("a").await), ("1", b"hello".to_vec()));
    line.armed.store(true, SeqCst);
    assert_eq!((plain("b").await, read("b").await), (200, b"hello".to_vec()));

    // To look at once would find nothing yet.
    line.late.store(true, SeqCst);
    line.armed.store(true, SeqCst);
    assert_eq!((plain("late").await, read("late").await), (200, b"hello".to_vec()));
    line.late.store(false, SeqCst);

    // With no way to find out, both stay, and whoever comes back is told.
    let place = server.upload(&service, 5, &about("c")).await;
    line.down.store(true, SeqCst);
    line.armed.store(true, SeqCst);
    assert_eq!(server.piece(&service, &place, 0, "hello").await.status.as_u16(), 500);
    assert_eq!(read("c").await, b"hello");
    line.down.store(false, SeqCst);
    let state = server.ask("HEAD", &place, &[("authorization", &bearer)], "").await;
    assert_eq!((state.header("upload-offset"), state.header("tus-complete")), ("5", "1"));
    assert_eq!(read("c").await, b"hello");
}
