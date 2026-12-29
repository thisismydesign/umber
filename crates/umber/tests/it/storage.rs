use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use base64::Engine;
use futures_util::stream;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use umber::Cdn;
use umber::sqlx::{self, Connection, PgConnection};

use umber_testing::{Answer, App, JWT_SECRET, PUBLISHABLE_KEY, SECRET_KEY, sign};

const PNG: &[u8] = b"\x89PNG and more";

pub trait StorageCalls {
    async fn put_png(&self, token: &str, path: &str) -> Answer;
    async fn storage(&self, method: &str, path: &str, token: &str, body: Value) -> Answer;
    fn files(&self) -> usize;
}

impl StorageCalls for App {
    async fn put_png(&self, token: &str, path: &str) -> Answer {
        self.call("POST", &format!("/storage/v1/object/images/{path}"))
            .token(token)
            .header("content-type", "image/png")
            .body(PNG)
            .send()
            .await
    }

    async fn storage(&self, method: &str, path: &str, token: &str, body: Value) -> Answer {
        let call = self.call(method, &format!("/storage/v1{path}")).token(token);
        call.json(body).send().await
    }

    /// Every file in the storage directory.
    fn files(&self) -> usize {
        fn count(directory: &std::path::Path) -> usize {
            let entries = std::fs::read_dir(directory).unwrap();
            entries
                .map(|entry| {
                    let path = entry.unwrap().path();
                    if path.is_dir() { count(&path) } else { 1 }
                })
                .sum()
        }
        count(self.storage.path())
    }
}

/// Status and code of a refusal.
fn refusal(answer: &Answer) -> (String, String) {
    let body = answer.json();
    let field = |name: &str| body[name].as_str().unwrap_or_default().to_owned();
    (field("statusCode"), field("code"))
}

fn refused(status: &str, code: &str) -> (String, String) {
    (status.into(), code.into())
}

#[tokio::test]
async fn stores_replaces_and_removes_without_leaving_files_behind() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    let path = format!("{id}/a.png");
    let url = format!("/storage/v1/object/images/{path}");

    let made = app.put_png(&token, &path).await;
    assert_eq!(made.json()["Key"], format!("images/{path}"));
    assert_eq!(refusal(&app.put_png(&token, &path).await), refused("409", "KeyAlreadyExists"));
    let replaced = app
        .call("PUT", &url)
        .token(&token)
        .header("content-type", "image/png")
        .body("new")
        .send()
        .await;
    assert_eq!(replaced.json()["Id"], made.json()["Id"]);
    let read = app.call("GET", &url).token(&token).send().await;
    assert_eq!(read.bytes, b"new");
    assert_eq!(app.files(), 1);

    let removed = app.call("DELETE", &url).token(&token).send().await;
    assert_eq!(removed.status, StatusCode::OK);
    let again = app.call("DELETE", &url).token(&token).send().await;
    assert_eq!(refusal(&again), refused("404", "NoSuchKey"));
    assert_eq!(app.files(), 0);
    assert!(!app.storage.path().join("images").exists());
}

#[tokio::test]
async fn keeps_one_of_many_simultaneous_uploads() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    let uploads = (0..12).map(|n| {
        let url = format!("/storage/v1/object/images/{id}/same.png");
        let call = app.call("POST", &url).token(&token);
        call.header("content-type", "image/png")
            .header("x-upsert", "true")
            .body(format!("{n}"))
            .send()
    });
    for answer in futures_util::future::join_all(uploads).await {
        assert_eq!(answer.status, StatusCode::OK);
    }
    assert_eq!(app.files(), 1);
}

#[tokio::test]
async fn reads_the_forms_browsers_send() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    let part = |head: &str, body: &str| {
        format!("--X\r\nContent-Disposition: form-data; {head}\r\n\r\n{body}\r\n")
    };
    let file = part("name=\"\"; filename=\"blob\"\r\nContent-Type: image/png", "bytes");
    let send = async |name: &str, form: String| {
        let url = format!("/storage/v1/object/images/{id}/{name}");
        let call = app.call("POST", &url).token(&token);
        call.header("content-type", "multipart/form-data; boundary=X").body(form).send().await
    };
    let form = [
        part("name=\"cacheControl\"", "60"),
        part("name=\"metadata\"", "{\"k\":1}"),
        part("name=\"other\"", "ignored"),
        file.clone(),
        "--X--\r\n".into(),
    ];
    assert_eq!(send("a.png", form.concat()).await.status, StatusCode::OK);
    let info = app
        .call("GET", &format!("/storage/v1/object/info/images/{id}/a.png"))
        .token(&token)
        .send()
        .await
        .json();
    assert_eq!(info["cache_control"], "max-age=60");
    assert_eq!(info["metadata"], json!({ "k": 1 }));
    assert_eq!(info["size"], 5);

    for (name, form) in [
        ("no-file", part("name=\"cacheControl\"", "60") + "--X--\r\n"),
        ("cut-short", file),
        ("not-a-form", "nonsense".into()),
    ] {
        let answer = send(name, form).await;
        assert_eq!(refusal(&answer), refused("400", "InvalidRequest"), "{name}");
    }
    let url = format!("/storage/v1/object/images/{id}/b.png");
    let call = app.call("POST", &url).token(&token);
    let unbounded = call.header("content-type", "multipart/form-data");
    let answer = unbounded.body("").send().await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(app.files(), 1);
}

#[tokio::test]
async fn holds_little_of_a_request_that_is_not_a_file() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    let long = "x".repeat(3 << 20);
    let listing = app.storage("POST", "/object/list/images", &token, json!({ "prefix": long }));
    assert_eq!(refusal(&listing.await), refused("400", "InvalidRequest"));
    let form = format!(
        "--X\r\nContent-Disposition: form-data; name=\"cacheControl\"\r\n\r\n{long}\r\n--X--\r\n"
    );
    let call = app.call("POST", &format!("/storage/v1/object/images/{id}/a.png")).token(&token);
    let call = call.header("content-type", "multipart/form-data; boundary=X").body(form);
    assert_eq!(refusal(&call.send().await), refused("400", "InvalidRequest"));
}

#[tokio::test]
async fn takes_metadata_with_a_raw_body() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    let metadata = base64::engine::general_purpose::STANDARD.encode("{\"k\":1}");
    let url = format!("/storage/v1/object/images/{id}/a.png");
    let call = app.call("POST", &url).token(&token);
    let call = call
        .header("content-type", "image/png")
        .header("cache-control", "max-age=9")
        .header("x-metadata", &metadata);
    assert_eq!(call.body(PNG).send().await.status, StatusCode::OK);
    let url = format!("/storage/v1/object/info/authenticated/images/{id}/a.png");
    let info = app.call("GET", &url).token(&token).send().await.json();
    assert_eq!(info["metadata"], json!({ "k": 1 }));
    assert_eq!(info["cache_control"], "max-age=9");
}

#[tokio::test]
async fn stops_a_body_that_breaks_the_rules() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    let url = format!("/storage/v1/object/images/{id}/a.png");
    let send = async |mime: &str, chunks: Vec<Result<Bytes, std::io::Error>>| {
        let call = app.call("POST", &url).token(&token);
        let body = Body::from_stream(stream::iter(chunks));
        call.header("content-type", mime).body(body).send().await
    };
    let big = || (0..100).map(|_| Ok(Bytes::from(vec![0; 100]))).collect();
    let answer = send("image/png", big()).await;
    assert_eq!(refusal(&answer), refused("413", "EntityTooLarge"));
    let answer = send("text/html", big()).await;
    assert_eq!(refusal(&answer), refused("415", "InvalidMimeType"));
    let broken = vec![Ok(Bytes::from_static(b"a")), Err(std::io::Error::other("gone"))];
    let answer = send("image/png", broken).await;
    assert_eq!(refusal(&answer), refused("400", "InvalidRequest"));
    assert_eq!(app.files(), 0);
}

#[tokio::test]
async fn checks_the_callers_token() {
    let app = App::start().await;
    let ask = async |token: &str| {
        let call = app.call("GET", "/storage/v1/bucket").token(token);
        let body = call.send().await.json();
        body["message"].as_str().unwrap_or_default().to_owned()
    };
    let past = chrono::Utc::now().timestamp() - 5;
    let old = sign(json!({ "role": "authenticated", "exp": past }));
    assert_eq!(ask(&old).await, "\"exp\" claim timestamp check failed");
    assert_eq!(ask("garbage").await, "Invalid Compact JWS");
    let forged = sign(json!({})) + "x";
    assert_ne!(ask(&forged).await, "");
    let foreign = jsonwebtoken::encode(
        &jsonwebtoken::Header::default(),
        &json!({ "role": "service_role" }),
        &jsonwebtoken::EncodingKey::from_secret(b"another"),
    );
    assert_eq!(ask(&foreign.unwrap()).await, "signature verification failed");
}

#[tokio::test]
async fn manages_buckets() {
    let app = App::start().await;
    let service = sign(json!({ "role": "service_role" }));
    let storage = async |method: &str, path: &str, body: Value| {
        app.storage(method, path, &service, body).await
    };
    let made =
        storage("POST", "/bucket", json!({ "name": "docs", "file_size_limit": "1KB" })).await;
    assert_eq!(made.json(), json!({ "name": "docs" }));
    let twice = storage("POST", "/bucket", json!({ "name": "docs" })).await;
    assert_eq!(refusal(&twice), refused("409", "BucketAlreadyExists"));
    for bad in
        [json!({}), json!({ "name": "a/b" }), json!({ "name": "x", "file_size_limit": "big" })]
    {
        let answer = storage("POST", "/bucket", bad).await;
        assert_eq!(refusal(&answer), refused("400", "InvalidRequest"));
    }
    let types = json!({ "allowed_mime_types": ["text/*"], "public": true });
    assert_eq!(storage("PUT", "/bucket/docs", types).await.status, StatusCode::OK);
    let bucket = storage("GET", "/bucket/docs", json!({})).await.json();
    assert_eq!(bucket["file_size_limit"], 1000);
    assert_eq!(bucket["allowed_mime_types"], json!(["text/*"]));
    assert_eq!(bucket["public"], true);
    let list = async |query: &str| {
        let answer = storage("GET", &format!("/bucket{query}"), json!({})).await;
        let names = answer.json().as_array().map(|all| {
            all.iter().map(|bucket| bucket["name"].as_str().unwrap().to_owned()).collect::<Vec<_>>()
        });
        names.ok_or_else(|| answer.json()["message"].as_str().unwrap().to_owned())
    };
    let there = "select jsonb_agg(name order by name) from storage.buckets";
    assert_eq!(json!(list("").await.unwrap()), app.database.scalar(there).await);
    let of_ours = "?search=O&sortColumn=name&sortOrder=desc";
    assert_eq!(list(of_ours).await.unwrap()[..2], ["open", "names only"]);
    let some = format!("{of_ours}&limit=1&offset=1");
    assert_eq!(list(&some).await.unwrap(), ["names only"]);
    assert!(list("?search=%25").await.unwrap().is_empty());
    for (query, refused) in [
        ("limit=0", "querystring/limit must be >= 1"),
        ("offset=x", "querystring/offset must be integer"),
        ("sortOrder=up", "querystring/sortOrder must be equal to one of the allowed values"),
        ("limit=1&limit=2", "Failed to deserialize query string: duplicate field `limit`"),
    ] {
        assert_eq!(list(&format!("?{query}")).await.unwrap_err(), refused);
    }

    let upload = app
        .call("POST", "/storage/v1/object/docs/a/b.txt")
        .key(SECRET_KEY)
        .header("content-type", "text/plain; charset=utf-8")
        .body("hello")
        .send()
        .await;
    assert_eq!(upload.status, StatusCode::OK);
    let full = storage("DELETE", "/bucket/docs", json!({})).await;
    assert_eq!(refusal(&full), refused("409", "ResourceNotEmpty"));
    let emptied = storage("POST", "/bucket/docs/empty", json!({})).await;
    assert_eq!(emptied.status, StatusCode::OK);
    assert_eq!(app.files(), 0);
    let deleted = storage("DELETE", "/bucket/docs", json!({})).await;
    assert_eq!(deleted.status, StatusCode::OK);
    for (method, path) in [
        ("GET", "/bucket/docs"),
        ("PUT", "/bucket/docs"),
        ("DELETE", "/bucket/docs"),
        ("POST", "/bucket/docs/empty"),
    ] {
        let answer = storage(method, path, json!({})).await;
        assert_eq!(refusal(&answer), refused("404", "NoSuchBucket"), "{method}");
    }

    let (_, user) = app.user().await;
    let own = app.storage("POST", "/bucket", &user, json!({ "name": "mine" })).await;
    assert_eq!(refusal(&own), refused("403", "AccessDenied"));
    assert_eq!(own.json()["message"], "new row violates row-level security policy");
}

#[tokio::test]
async fn lists_in_every_order() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    for name in ["b.png", "a.png", "sub/c.png"] {
        app.put_png(&token, &format!("{id}/{name}")).await;
    }
    let names = async |options: Value| {
        let mut body = json!({ "prefix": id });
        body.as_object_mut().unwrap().extend(options.as_object().unwrap().clone());
        let entries = app.storage("POST", "/object/list/images", &token, body).await.json();
        let entries = entries.as_array().cloned().unwrap_or_default();
        let names = entries.iter().map(|e| e["name"].as_str().unwrap().to_owned());
        names.collect::<Vec<_>>().join(" ")
    };
    let by = |column: &str, order: &str| json!({ "sortBy": { "column": column, "order": order } });
    assert_eq!(names(json!({})).await, "a.png b.png sub");
    assert_eq!(names(by("name", "desc")).await, "sub b.png a.png");
    for column in ["created_at", "updated_at", "last_accessed_at"] {
        assert_eq!(names(by(column, "asc")).await, "sub b.png a.png");
        assert_eq!(names(by(column, "desc")).await, "sub a.png b.png");
    }
    assert_eq!(names(json!({ "search": "A" })).await, "a.png");
    assert_eq!(names(json!({ "limit": 1, "offset": 1 })).await, "b.png");
    assert_eq!(names(by("owner; drop table x", "asc")).await, "");
    assert_eq!(names(json!({ "prefix": "" })).await, id);
    let bare = app.storage("POST", "/object/list/images", &token, json!({})).await;
    assert_eq!(refusal(&bare), refused("400", "InvalidRequest"));
}

#[tokio::test]
async fn moves_and_copies_under_the_callers_rights() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    let (stranger, _) = app.user().await;
    let place = |name: &str| format!("{id}/{name}");
    app.put_png(&token, &place("a")).await;
    app.put_png(&token, &place("b")).await;
    let go = async |verb: &str, from: &str, to: &str| {
        let body = json!({ "bucketId": "images", "sourceKey": from, "destinationKey": to });
        let answer = app.storage("POST", &format!("/object/{verb}"), &token, body).await;
        (answer.status == StatusCode::OK, refusal(&answer))
    };
    assert!(go("copy", &place("a"), &place("c")).await.0);
    assert!(go("move", &place("c"), &place("d/e")).await.0);
    assert_eq!(app.files(), 3);
    for (verb, from, to, expected) in [
        ("copy", place("a"), place("b"), refused("409", "KeyAlreadyExists")),
        ("move", place("a"), place("b"), refused("409", "KeyAlreadyExists")),
        ("move", place("a"), place("a"), refused("409", "KeyAlreadyExists")),
        ("move", place("c"), place("x"), refused("404", "NoSuchKey")),
        ("copy", place("c"), place("x"), refused("404", "NoSuchKey")),
        ("move", place("a"), format!("{stranger}/a"), refused("403", "AccessDenied")),
        ("copy", place("a"), "../a".into(), refused("400", "InvalidKey")),
    ] {
        assert_eq!(go(verb, &from, &to).await.1, expected, "{verb} {from} {to}");
    }
    assert_eq!(app.files(), 3);

    let service = sign(json!({ "role": "service_role" }));
    let across = json!({
        "bucketId": "images", "sourceKey": place("a"),
        "destinationBucket": "open", "destinationKey": "a",
    });
    let copied = app.storage("POST", "/object/copy", &service, across.clone()).await;
    assert_eq!(copied.json()["Key"], "open/a");
    let itself = json!({ "bucketId": "open", "sourceKey": "a", "destinationKey": "a" });
    for verb in ["move", "copy"] {
        let path = format!("/object/{verb}");
        let answer = app.storage("POST", &path, &service, itself.clone()).await;
        assert_eq!(refusal(&answer), refused("409", "KeyAlreadyExists"));
    }
    let mut nowhere = across;
    nowhere["destinationBucket"] = json!("none");
    for verb in ["move", "copy"] {
        let path = format!("/object/{verb}");
        let answer = app.storage("POST", &path, &service, nowhere.clone()).await;
        assert_eq!(refusal(&answer), refused("404", "NoSuchBucket"));
    }
    for missing in ["bucketId", "sourceKey", "destinationKey"] {
        let mut body = json!({ "bucketId": "images", "sourceKey": "a", "destinationKey": "b" });
        body.as_object_mut().unwrap().remove(missing);
        let answer = app.storage("POST", "/object/move", &token, body).await;
        assert!(answer.json()["message"].as_str().unwrap().contains(missing));
    }
}

#[tokio::test]
async fn asks_policies_about_a_copy_as_supabase_does() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    let from = format!("{id}/a");
    app.put_png(&token, &from).await;
    let policy = async |policy: &str| {
        let policy = format!(
            "drop policy if exists tried on storage.objects;
             create policy tried on storage.objects for insert to authenticated
               with check (bucket_id = 'inbox' and {policy})"
        );
        app.database.run(&policy).await;
    };
    let copy = async |sql: &str| {
        policy(sql).await;
        let body = json!({
            "bucketId": "images", "sourceKey": from, "destinationBucket": "inbox",
            "destinationKey": uuid::Uuid::new_v4(),
        });
        app.storage("POST", "/object/copy", &token, body).await.status == StatusCode::OK
    };
    assert!(!copy("storage.operation() = 'storage.object.upload'").await);
    assert!(copy("storage.operation() = 'storage.object.copy'").await);
    assert!(copy("(metadata ->> 'size')::int > 0 and metadata ->> 'eTag' <> ''").await);
    assert!(!copy("metadata ->> 'contentEncoding' = 'gzip'").await);

    // Described anew, which policies are shown.
    policy("metadata ->> 'mimetype' = 'text/plain' and metadata ->> 'contentEncoding' = 'gzip'")
        .await;
    let anew = async |encoding: &str| {
        let body = json!({
            "bucketId": "images", "sourceKey": from, "destinationBucket": "inbox",
            "destinationKey": uuid::Uuid::new_v4(), "copyMetadata": false, "metadata": {
                "mimetype": "text/plain", "cacheControl": "max-age=5", "contentEncoding": encoding,
            },
        });
        app.storage("POST", "/object/copy", &token, body).await
    };
    let made = anew("gzip").await.json();
    assert_eq!(made["metadata"]["mimetype"], "text/plain");
    assert_eq!(made["metadata"]["cacheControl"], "max-age=5");
    assert_eq!(made["owner_id"], json!(id));
    assert_eq!(refusal(&anew("two words").await), refused("400", "InvalidParameter"));
    policy("true").await;
    let body = json!({
        "bucketId": "images", "sourceKey": from, "destinationBucket": "inbox",
        "destinationKey": "told", "copyMetadata": false,
    });
    let metadata = base64::engine::general_purpose::STANDARD.encode(r#"{"by": "ada"}"#);
    let told = app.call("POST", "/storage/v1/object/copy").token(&token).json(body);
    let told = told.header("x-metadata", &metadata).send().await;
    assert_eq!(told.status, StatusCode::OK);
    let kept = "select user_metadata from storage.objects where name = 'told'";
    assert_eq!(app.database.scalar(kept).await, json!({ "by": "ada" }));
}

#[tokio::test]
async fn loses_a_race_to_move_cleanly() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    app.put_png(&token, &format!("{id}/a")).await;
    let moves = (0..6).map(|n| {
        let body = json!({
            "bucketId": "images", "sourceKey": format!("{id}/a"), "destinationKey": format!("{id}/{n}"),
        });
        app.storage("POST", "/object/move", &token, body)
    });
    let answers = futures_util::future::join_all(moves).await;
    let won = answers.iter().filter(|a| a.status == StatusCode::OK).count();
    assert_eq!(won, 1);
    assert_eq!(app.files(), 1);
}

#[tokio::test]
async fn does_not_move_what_was_just_removed() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    app.put_png(&token, &format!("{id}/a")).await;
    let mut admin = PgConnection::connect(&app.database.admin_url).await.unwrap();
    let mut removing = admin.begin().await.unwrap();
    let remove = "set local storage.allow_delete_query = 'true'; delete from storage.objects";
    sqlx::raw_sql(remove).execute(&mut *removing).await.unwrap();
    let body = json!({
        "bucketId": "images", "sourceKey": format!("{id}/a"), "destinationKey": format!("{id}/b"),
    });
    // Finds the object, then waits for whoever is changing it.
    let moving = app.storage("POST", "/object/move", &token, body);
    let committing = async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        removing.commit().await.unwrap();
    };
    let (answer, ()) = tokio::join!(moving, committing);
    assert_eq!(refusal(&answer), refused("404", "NoSuchKey"));
}

#[tokio::test]
async fn signs_links_that_open_one_object_for_one_use() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    let path = format!("{id}/a b.png");
    let encoded = path.replace(' ', "%20");
    app.put_png(&token, &encoded).await;
    let signing = format!("/object/sign/images/{encoded}");
    let signed = app.storage("POST", &signing, &token, json!({ "expiresIn": 60 })).await;
    let url = signed.json()["signedURL"].as_str().unwrap().to_owned();
    let open = async |url: &str| {
        let url = format!("/storage/v1{}", url.replace(' ', "%20"));
        app.call("GET", &url).send().await
    };
    let opened = open(&url).await;
    assert_eq!(opened.bytes, PNG);
    assert_ne!(opened.header("expires"), "");
    assert_eq!(opened.header("cache-control"), "");
    let renamed = open(&format!("{url}&download=a%22b.png")).await;
    assert_eq!(renamed.header("content-disposition"), "attachment; filename*=UTF-8''a%22b%2Epng");

    let (_, query) = url.split_once('?').unwrap();
    let uploading = format!("/storage/v1/object/upload/sign/images/{encoded}?{query}");
    let reused = app.call("PUT", &uploading).body("x").send().await;
    assert_eq!(refusal(&reused), refused("400", "InvalidSignature"));
    let signature = open(&format!("/object/sign/images/{encoded}")).await;
    assert_eq!(refusal(&signature), refused("400", "InvalidRequest"));
    assert_eq!(refusal(&open(&format!("{url}x")).await).0, "400");
    let garbage = open(&format!("/object/sign/images/{encoded}?token=x")).await;
    assert_eq!(refusal(&garbage), refused("400", "InvalidJWT"));
    let past = json!({ "url": format!("images/{path}"), "exp": 1 });
    let expired = format!("/object/sign/images/{encoded}?token={}", sign(past));
    assert_eq!(refusal(&open(&expired).await), refused("400", "InvalidJWT"));
    // storage-api's older links carry no scope.
    let unscoped = json!({ "url": format!("images/{path}") });
    let older = format!("/object/sign/images/{encoded}?token={}", sign(unscoped));
    assert_eq!(open(&older).await.status, StatusCode::OK);
    assert!(!JWT_SECRET.is_empty());

    for (body, code) in [
        (json!({}), "InvalidRequest"),
        (json!({ "expiresIn": 0 }), "InvalidRequest"),
        (json!({ "expiresIn": i64::MAX }), "InvalidRequest"),
    ] {
        let answer = app.storage("POST", &signing, &token, body).await;
        assert_eq!(refusal(&answer).1, code);
    }
    let many = json!({ "expiresIn": 60, "paths": [path, "none"] });
    let many = app.storage("POST", "/object/sign/images", &token, many).await;
    let many = many.json();
    assert!(many[0]["signedURL"].is_string() && many[1]["error"].is_string());
    let small = json!({ "expiresIn": 60, "paths": [path], "transform": { "width": 1 } });
    let small = app.storage("POST", "/object/sign/images", &token, small).await;
    assert_eq!(refusal(&small), refused("501", "NotSupported"));
    let pathless = json!({ "expiresIn": 60 });
    let pathless = app.storage("POST", "/object/sign/images", &token, pathless).await;
    assert_eq!(refusal(&pathless), refused("400", "InvalidRequest"));

    let context = app.context.sign_object("images", &path, 60).await.unwrap();
    let local = context.strip_prefix("http://127.0.0.1:8000").unwrap();
    assert_eq!(app.call("GET", local).send().await.bytes, PNG);
}

#[tokio::test]
async fn lets_an_upload_link_write_as_its_signer() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    let sign = |upsert: &str| {
        let url = format!("/storage/v1/object/upload/sign/images/{id}/a.png");
        let call = app.call("POST", &url).token(&token);
        call.header("x-upsert", upsert).send()
    };
    let url = sign("false").await.json()["url"].as_str().unwrap().to_owned();
    let put = async |url: &str| {
        let call = app.call("PUT", &format!("/storage/v1{url}"));
        call.header("content-type", "image/png").body(PNG).send().await
    };
    let done = put(&url).await.json();
    assert_eq!(done, json!({ "Key": format!("images/{id}/a.png") }));
    assert_eq!(refusal(&put(&url).await), refused("409", "KeyAlreadyExists"));
    let owner = app.database.scalar("select owner from storage.objects").await;
    assert_eq!(owner, json!(id));
    let taken = sign("false").await;
    assert_eq!(refusal(&taken), refused("409", "KeyAlreadyExists"));
    let again = sign("true").await.json()["url"].as_str().unwrap().to_owned();
    assert_eq!(put(&again).await.status, StatusCode::OK);
}

#[tokio::test]
async fn serves_public_files_safely() {
    let app = App::start().await;
    let put = async |name: &str, mime: &str, body: &'static str| {
        let url = format!("/storage/v1/object/open/{name}");
        let call = app.call("POST", &url).key(SECRET_KEY);
        call.header("content-type", mime).body(body).send().await
    };
    put("page", "text/html", "<script>1</script>").await;
    put("dir/plain", "text/plain", "hello").await;
    let get = |path: &str| app.call("GET", &format!("/storage/v1/object/public/{path}"));
    let page = get("open/page").send().await;
    assert_eq!(page.header("content-security-policy"), "sandbox");
    assert_eq!(page.header("x-content-type-options"), "nosniff");
    let plain = get("open/dir/plain?download=").send().await;
    assert_eq!(plain.header("content-security-policy"), "");
    assert_eq!(plain.header("content-type"), "text/plain");
    assert_eq!(plain.header("content-disposition"), "attachment; filename*=UTF-8''plain");
    let etag = plain.header("etag").to_owned();
    let same = get("open/dir/plain").header("if-none-match", &etag).send().await;
    assert_eq!(same.status, StatusCode::NOT_MODIFIED);
    let part = get("open/dir/plain").header("range", "bytes=1-2").send().await;
    assert_eq!((part.status.as_u16(), part.bytes), (206, b"el".to_vec()));
    let resume = async |seen: &str| {
        let call = get("open/dir/plain").header("range", "bytes=1-2");
        call.header("if-range", seen).send().await.status.as_u16()
    };
    assert_eq!((resume(&etag).await, resume("\"replaced\"").await), (206, 200));
    for (path, code) in
        [("images/x", "NoSuchBucket"), ("none/x", "NoSuchBucket"), ("open/x", "NoSuchKey")]
    {
        assert_eq!(refusal(&get(path).send().await).1, code, "{path}");
    }
}

#[tokio::test]
async fn never_leaves_its_directory_whatever_a_row_says() {
    let app = App::start().await;
    std::fs::write(app.storage.path().join("secret"), "x").unwrap();
    app.database
        .run(
            "insert into storage.objects (bucket_id, name, version) values
             ('open', '../secret', '..'), ('open', 'odd', '../secret'), ('open', 'lost', 'v'), ('open', 'bare', null)",
        )
        .await;
    for name in ["..%2Fsecret", "odd", "lost", "bare"] {
        let url = format!("/storage/v1/object/public/open/{name}");
        let answer = app.call("GET", &url).send().await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{name}");
    }
    let service = sign(json!({ "role": "service_role" }));
    let all = json!({ "prefixes": ["../secret", "odd", "lost", "bare"] });
    let removed = app.storage("DELETE", "/object/open", &service, all).await;
    assert_eq!(removed.json().as_array().map(Vec::len), Some(4));
    assert!(app.storage.path().join("secret").exists());
    let none = app.storage("DELETE", "/object/open", &service, json!({})).await;
    assert_eq!(refusal(&none), refused("400", "InvalidRequest"));
}

#[tokio::test]
async fn reports_its_own_failures_without_detail() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    std::fs::write(app.storage.path().join("images"), "in the way").unwrap();
    let answer = app.put_png(&token, &format!("{id}/a.png")).await;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(answer.json()["message"], "Internal server error");

    // Refused only once it commits, when the contents are already in place.
    std::fs::remove_file(app.storage.path().join("images")).unwrap();
    app.database
        .run(
            "create function public.fail() returns trigger language plpgsql as $$ begin raise 'late'; end $$;
             create constraint trigger late after insert on storage.objects deferrable initially deferred
               for each row execute function public.fail();
             create trigger never before delete on storage.buckets
               for each row execute function public.fail();",
        )
        .await;
    let service = sign(json!({ "role": "service_role" }));
    let answer = app.storage("DELETE", "/bucket/open", &service, json!({})).await;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    let answer = app.put_png(&token, &format!("{id}/a.png")).await;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(app.files(), 0);
}

#[tokio::test]
async fn keeps_how_contents_are_packed() {
    let app = App::start().await;
    let service = sign(json!({ "role": "service_role" }));
    let send = async |name: &str, encoding: &[u8]| {
        let encoding = axum::http::HeaderValue::from_bytes(encoding).unwrap();
        let call = app.call("POST", &format!("/storage/v1/object/open/{name}")).token(&service);
        call.header_value("content-encoding", encoding).body("packed").send().await
    };
    for (name, said, kept) in [
        ("a", "gzip", "gzip"),
        ("b", "br ,\tGZIP,aws-chunked", "br, GZIP"),
        ("c", "Identity", ""),
        ("d", "", ""),
    ] {
        assert_eq!(send(name, said.as_bytes()).await.status, StatusCode::OK);
        let read = app.call("GET", &format!("/storage/v1/object/public/open/{name}"));
        let read = read.header("range", "bytes=0-1").send().await;
        assert_eq!((read.header("content-encoding"), &*read.bytes), (kept, &b"pa"[..]), "{said}");
        assert_eq!(read.headers.contains_key("content-encoding"), !kept.is_empty());
    }
    for odd in [&b"g zip"[..], b"a;q=1", b"\xe9"] {
        assert_eq!(refusal(&send("e", odd).await), refused("400", "InvalidParameter"));
    }
    let field = |name: &str, value: &str| {
        let head = "content-disposition: form-data; name=";
        format!(
            "--x\r\n{head}\"{name}\"\r\n\r\n{value}\r\n--x\r\n{head}\"\"; filename=\"f\"\r\n\r\npacked\r\n--x--\r\n"
        )
    };
    let form = async |name: &str, about: &str, value: &str| {
        let call = app.call("POST", &format!("/storage/v1/object/open/{name}")).token(&service);
        let call = call.header("content-type", "multipart/form-data; boundary=x");
        call.body(field(about, value)).send().await
    };
    assert_eq!(form("f", "contentEncoding", "gzip").await.status, StatusCode::OK);
    let long = "x".repeat(8193);
    for (about, value) in
        [("contentEncoding", "g zip"), ("contentEncoding", &long), ("cacheControl", &long)]
    {
        let answer = form("g", about, value).await;
        assert_eq!(refusal(&answer), refused("400", "InvalidParameter"));
    }
    let copy = json!({ "bucketId": "open", "sourceKey": "f", "destinationKey": "h" });
    app.storage("POST", "/object/copy", &service, copy).await;
    let info = app.storage("GET", "/object/info/open/h", &service, json!({})).await.json();
    assert_eq!(info["content_encoding"], "gzip");
    let render = app.call("GET", "/storage/v1/render/image/public/open/f").send().await;
    assert_eq!(render.json()["message"], "Cannot transform a content-encoded object");
}

#[tokio::test]
async fn names_what_it_does_not_support() {
    let app = App::start().await;
    let ask = async |path: &str| {
        let call = app.call("GET", &format!("/storage/v1{path}"));
        call.key(SECRET_KEY).send().await
    };
    for path in ["/iceberg/v1", "/vector/a"] {
        assert_eq!(ask(path).await.status, StatusCode::NOT_IMPLEMENTED);
    }
    assert_eq!(ask("/none").await.status, StatusCode::NOT_FOUND);
    for path in ["/bucket/open/lifecycle", "/object/public/open/a?versionId=x"] {
        assert_eq!(refusal(&ask(path).await), refused("501", "NotSupported"), "{path}");
    }
    let body = app.call("POST", "/storage/v1/bucket").key(SECRET_KEY);
    let body = body.header("content-type", "application/json").body("{");
    assert_eq!(refusal(&body.send().await), refused("400", "InvalidRequest"));
}

#[tokio::test]
async fn refuses_what_it_would_have_to_pass_over() {
    let app = App::start().await;
    let service = sign(json!({ "role": "service_role" }));
    for name in ["a", "b"] {
        let path = format!("/storage/v1/object/open/{name}");
        app.call("POST", &path).token(&service).body("x").send().await;
    }
    let version = json!({ "path": "a", "versionId": "x" });
    let of_a_version = json!({ "bucketId": "open", "sourceKey": "a", "destinationKey": "c", "sourceVersionId": "x" });
    let unsupported = refused("501", "NotSupported");
    let invalid = refused("400", "InvalidRequest");
    for (method, path, body, expected) in [
        ("POST", "/bucket", json!({ "name": "x", "type": "ANALYTICS" }), &unsupported),
        ("POST", "/bucket", json!({ "name": "x", "versioning_status": "ENABLED" }), &unsupported),
        ("PUT", "/bucket/open", json!({ "lifecycle_configuration": null }), &unsupported),
        ("PUT", "/bucket/open", json!({ "public": "no" }), &invalid),
        ("PUT", "/bucket/open", json!({ "allowed_mime_types": "image/*" }), &invalid),
        ("PUT", "/bucket/open", json!({ "allowed_mime_types": [1] }), &invalid),
        ("DELETE", "/object/open/a?versionId=x", json!({}), &unsupported),
        ("DELETE", "/object/open", json!({ "prefixes": [version] }), &unsupported),
        ("DELETE", "/object/open", json!({ "prefixes": ["a", 7] }), &invalid),
        ("POST", "/object/copy", of_a_version.clone(), &unsupported),
        ("POST", "/object/move", of_a_version, &unsupported),
        ("POST", "/object/sign/open/a", json!({ "expiresIn": 9, "versionId": "x" }), &unsupported),
        (
            "POST",
            "/object/list/open",
            json!({ "prefix": "", "deleteMarkers": "only" }),
            &unsupported,
        ),
        (
            "POST",
            "/object/list/open",
            json!({ "prefix": "", "sortBy": { "order": "DESC" } }),
            &invalid,
        ),
        ("POST", "/object/list/open", json!({ "prefix": "", "search": 1 }), &invalid),
        ("POST", "/object/list/open", json!({ "prefix": "", "limit": -1 }), &invalid),
        ("POST", "/object/list/open", json!({ "prefix": "", "limit": "x" }), &invalid),
    ] {
        let answer = app.storage(method, path, &service, body.clone()).await;
        assert_eq!(refusal(&answer), *expected, "{method} {path} {body}");
    }
    let first = json!({ "prefix": "", "limit": "1", "noncurrentVersions": "exclude" });
    let first = app.storage("POST", "/object/list/open", &service, first).await.json();
    assert_eq!(first.as_array().map(Vec::len), Some(1));

    // Text says so as well as a word of JSON does.
    for (said, public) in [(json!("false"), false), (json!("true"), true), (json!(null), false)] {
        app.storage("PUT", "/bucket/open", &service, json!({ "public": said })).await;
        let bucket = app.storage("GET", "/bucket/open", &service, json!({})).await;
        assert_eq!(bucket.json()["public"], public, "{said}");
    }
}

#[tokio::test]
async fn tells_search_engines_what_they_may_show() {
    let app = App::start().await;
    let send = async |rules: &str| {
        let call = app.call("POST", "/storage/v1/object/open/a").key(SECRET_KEY);
        call.header("x-robots-tag", rules).header("x-upsert", "true").body("x").send().await
    };
    let said = async || {
        let answer = app.call("GET", "/storage/v1/object/open/a").key(SECRET_KEY).send().await;
        answer.header("x-robots-tag").to_owned()
    };
    for (rules, expected) in [("noindex", "noindex"), (" ", "none")] {
        assert_eq!(send(rules).await.status, StatusCode::OK);
        assert_eq!(said().await, expected);
    }
    assert_eq!(refusal(&send("noindx").await), refused("400", "InvalidRequest"));
    let list = json!({ "prefix": "a", "exactMatch": true });
    let service = sign(json!({ "role": "service_role" }));
    let found = app.storage("POST", "/object/list/open", &service, list).await.json();
    assert_eq!(found[0]["name"], "a");
    let set = r#"update storage.objects set metadata = metadata || '{"xRobotsTag": "noindx"}'"#;
    app.database.run(set).await;
    assert_eq!(said().await, "none");
    let long = format!("max-age={}", "9".repeat(3500));
    let long = app.call("POST", "/storage/v1/object/open/a").header("cache-control", &long);
    let long =
        long.header("x-robots-tag", &"all,".repeat(250)).header("x-upsert", "true").key(SECRET_KEY);
    assert_eq!(long.body("x").send().await.status, StatusCode::OK);
    assert_eq!(said().await, "none");
}

#[tokio::test]
async fn tells_whoever_keeps_copies() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/edge/", listener.local_addr().unwrap());
    let heard: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
    let own = heard.clone();
    let answer = async move |request: Request| {
        let key = request.headers()["authorization"].to_str().unwrap().to_owned();
        let path = request.uri().path().to_owned();
        let body = axum::body::to_bytes(request.into_body(), 1000).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        let refused = body["objectName"] == "stuck";
        own.lock().unwrap().push((format!("{path} {key}"), body));
        if refused { StatusCode::BAD_GATEWAY } else { StatusCode::NO_CONTENT }
    };
    tokio::spawn(axum::serve(listener, Router::new().fallback(answer)).into_future());
    let read = |url: &str| {
        let vars = [("UMBER_CDN_PURGE_URL", url), ("UMBER_CDN_PURGE_KEY", "k")];
        let var = |name: &str| vars.iter().find(|(known, _)| *known == name);
        Cdn::from_vars(|name| var(name).map(|(_, value)| (*value).to_owned()))
    };
    assert!(read("").unwrap().is_none());
    for wrong in ["cdn.test", "https://cdn.test/?a=b"] {
        let problem = read(wrong).err().unwrap().to_string();
        assert_eq!(problem, "UMBER_CDN_PURGE_URL: want an http or https URL without a query");
    }
    let app = App::with(|config| config.cdn = read(&url).unwrap(), |app| app).await;
    let purge = async |app: &App, path: &str| {
        let call = app.call("DELETE", &format!("/storage/v1/cdn{path}"));
        call.key(SECRET_KEY).send().await
    };
    let tenant = json!({ "ref": "storage-single-tenant" });
    for (path, told) in [
        ("", json!({ "type": "tenant" })),
        ("/open?transformations=true", json!({ "type": "bucket-transforms", "bucketId": "open" })),
        ("/open/a/b", json!({ "type": "object", "bucketId": "open", "objectName": "a/b" })),
    ] {
        assert_eq!(purge(&app, path).await.json(), json!({ "message": "success" }));
        let (to, mut body) = heard.lock().unwrap().pop().unwrap();
        assert_eq!((to.as_str(), body["tenant"].take()), ("/edge/purge Bearer k", tenant.clone()));
        body.as_object_mut().unwrap().remove("tenant");
        assert_eq!(body, told);
    }
    let stuck = purge(&app, "/open/stuck").await;
    assert_eq!(refusal(&stuck), refused("500", "InternalError"));
    let odd = purge(&app, "/open?transformations=all").await;
    assert_eq!(refusal(&odd), refused("400", "InvalidRequest"));
    let anyone = app.call("DELETE", "/storage/v1/cdn/open").key(PUBLISHABLE_KEY).send().await;
    assert_eq!(refusal(&anyone), refused("403", "AccessDenied"));
    let unset = purge(&App::start().await, "/open").await;
    assert_eq!(refusal(&unset), refused("400", "MissingParameter"));
}

#[tokio::test]
async fn takes_what_a_form_says_of_its_file() {
    let app = App::start().await;
    let service = sign(json!({ "role": "service_role" }));
    let form = "--x\r\ncontent-disposition: form-data; name=\"contentType\"\r\n\r\ntext/csv\r\n\
         --x\r\ncontent-disposition: form-data; name=\"userMetadata\"\r\n\r\n{\"by\":\"ada\"}\r\n\
         --x\r\ncontent-disposition: form-data; name=\"\"; filename=\"f\"\r\n\r\nhi\r\n--x--\r\n";
    let sent = app.call("POST", "/storage/v1/object/open/f").token(&service);
    let sent = sent.header("content-type", "multipart/form-data; boundary=x").body(form);
    assert_eq!(sent.send().await.status, StatusCode::OK);
    app.storage("PUT", "/bucket/open", &service, json!({ "public": true })).await;
    let get =
        async |path: &str| app.call("GET", &format!("/storage/v1/object/{path}")).send().await;
    let info = get("info/public/open/f").await.json();
    assert_eq!(
        (&info["content_type"], &info["metadata"]["by"]),
        (&json!("text/csv"), &json!("ada"))
    );
    assert_eq!(refusal(&get("info/public/open/none").await), refused("404", "NoSuchKey"));

    let other = app.call("GET", "/storage/v1/object/public/open/f").header("if-match", "\"x\"");
    assert_eq!(refusal(&other.send().await), refused("412", "PreconditionFailed"));
}
