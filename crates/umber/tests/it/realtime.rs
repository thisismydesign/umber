use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::http::StatusCode;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::{Error, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};
use umber::sqlx::postgres::PgListener;
use umber::sqlx::{Connection, PgConnection, query_scalar};
use umber::{Caller, Config, Umber};
use umber_testing::{
    Database, JWT_SECRET, PUBLISHABLE_KEY, SECRET_KEY, answer, config, fixture, sign,
};

mod changes;

/// Public channels need no database, so there is none.
const NOWHERE: &str = "postgres://authenticator:x@127.0.0.1:1/none";

async fn serve(configure: impl FnOnce(&mut Config)) -> String {
    let mut config = config(NOWHERE);
    configure(&mut config);
    serve_with(config).await
}

async fn serve_with(config: Config) -> String {
    let app = Umber::new(config).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(app.serve(listener));
    format!("ws://{address}/realtime/v1/websocket?apikey={PUBLISHABLE_KEY}&vsn=")
}

struct Client(WebSocketStream<MaybeTlsStream<TcpStream>>);

impl Client {
    async fn connect(url: &str) -> Self {
        Self(connect_async(format!("{url}2.0.0")).await.unwrap().0)
    }

    async fn say(&mut self, frame: Value) {
        self.0.send(Message::Text(frame.to_string().into())).await.unwrap();
    }

    async fn next(&mut self) -> Message {
        let next = tokio::time::timeout(Duration::from_secs(120), self.0.next());
        next.await.expect("an answer").unwrap().unwrap()
    }

    async fn hear(&mut self) -> Value {
        serde_json::from_str(self.next().await.to_text().unwrap()).unwrap()
    }

    /// Says something and hears the answer to it.
    async fn ask(&mut self, topic: &str, event: &str, payload: Value) -> Value {
        self.say(json!(["1", "9", topic, event, payload])).await;
        let answer = self.hear().await;
        assert_eq!(
            answer.as_array().unwrap()[1..4],
            [json!("9"), json!(topic), json!("phx_reply")]
        );
        answer[4].clone()
    }

    async fn join(&mut self, topic: &str, config: Value) {
        let answer = self.ask(topic, "phx_join", json!({ "config": config })).await;
        assert_eq!(answer["status"], "ok", "{answer}");
    }

    async fn refusal(&mut self, topic: &str, payload: Value) -> String {
        let answer = self.ask(topic, "phx_join", payload).await;
        assert_eq!(answer["status"], "error");
        answer["response"]["reason"].as_str().unwrap().into()
    }

    /// Proves that nothing else was said in between.
    async fn hears_nothing(&mut self) {
        self.say(json!([null, "7", "phoenix", "heartbeat", {}])).await;
        assert_eq!(self.hear().await[1], "7");
    }
}

fn track(payload: Value) -> Value {
    json!({ "type": "presence", "event": "track", "payload": payload })
}

#[tokio::test]
async fn lets_in_who_has_a_key_and_a_place() {
    let url = serve(|config| config.realtime_max_connections = 1).await;
    let status = async |url: &str| match connect_async(url).await {
        Err(Error::Http(response)) => response.status().as_u16(),
        other => panic!("{other:?}"),
    };
    assert_eq!(status(url.split('?').next().unwrap()).await, 401);
    assert_eq!(status(&url.replace(PUBLISHABLE_KEY, "nonsense")).await, 401);
    assert_eq!(status(&format!("{url}3.0.0")).await, 403);
    let address = url.trim_start_matches("ws://").split('/').next().unwrap();
    let mut plain = TcpStream::connect(address).await.unwrap();
    let path = "/realtime/v1/websocket";
    let request = format!("GET {path}?apikey={PUBLISHABLE_KEY} HTTP/1.1\r\nHost: x\r\n\r\n");
    plain.write_all(request.as_bytes()).await.unwrap();
    let mut start = [0; 12];
    plain.read_exact(&mut start).await.unwrap();
    assert_eq!(&start, b"HTTP/1.1 400");
    let first = Client::connect(&url).await;
    assert_eq!(status(&format!("{url}2.0.0")).await, 429);
    drop(first);
    let mut old = loop {
        // The place is free once the server has noticed.
        match connect_async(url.replace("&vsn=", "")).await {
            Ok((socket, _)) => break Client(socket),
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    };
    old.say(json!({ "topic": "phoenix", "event": "heartbeat", "payload": {}, "ref": "1" })).await;
    let answer = json!({
        "topic": "phoenix", "event": "phx_reply", "ref": "1",
        "payload": { "status": "ok", "response": {} },
    });
    assert_eq!(old.hear().await, answer);
    old.0.close(None).await.unwrap();
    assert!(matches!(old.next().await, Message::Close(_)));
}

#[tokio::test]
async fn admits_only_what_it_can_do() {
    let url = serve(|_| {}).await;
    let mut client = Client::connect(&url).await;
    let config = json!({ "broadcast": {}, "presence": { "key": 7 }, "private": false });
    let with = |token: Value| json!({ "config": config, "access_token": token });
    let long = "x".repeat(256);
    for (topic, payload, reason) in [
        ("realtime:", json!({}), "TopicNameRequired"),
        (&format!("realtime:{long}"), json!({}), "TopicNameTooLong"),
        ("realtime:a", json!({ "config": { "broadcast": { "replay": {} } } }), "UnableToReplay"),
        ("realtime:a", json!({ "config": { "presence": { "key": long } } }), "InvalidJoinPayload"),
        ("realtime:a", with(json!("garbage")), "MalformedJWT"),
        ("realtime:a", with(json!(sign(json!({ "role": "a" })) + "x")), "JwtSignatureError"),
        (
            "realtime:a",
            with(json!(sign(json!({ "role": "a", "exp": 1 })))),
            "InvalidJWTToken: Token",
        ),
        ("realtime:a", with(json!(sign(json!({ "sub": "a" })))), "InvalidJWTToken: Fields"),
        ("realtime:a", json!({ "config": {}, "user_token": "garbage" }), "MalformedJWT"),
        ("other:a", json!({}), "unmatched topic"),
    ] {
        client.say(json!(["1", "9", topic, "phx_join", payload])).await;
        let answer = client.hear().await;
        let given = answer[4]["response"]["reason"].as_str().unwrap();
        assert!(given.starts_with(reason), "{given}: {reason}");
    }
    let push = [&[3, 1, 1, 10, 0, 0, 1][..], b"11realtime:a{}"].concat();
    client.0.send(Message::Binary(push.into())).await.unwrap();
    assert_eq!(client.hear().await[4]["response"]["reason"], "unmatched topic");

    for n in 0..100 {
        client.join(&format!("realtime:{n}"), config.clone()).await;
    }
    let reason = client.refusal("realtime:100", with(json!(PUBLISHABLE_KEY))).await;
    assert_eq!(reason, "ChannelRateLimitReached: Too many channels");
}

#[tokio::test]
async fn broadcasts_to_the_others_and_back_if_asked() {
    let url = serve(|_| {}).await;
    let (mut ada, mut bob) = (Client::connect(&url).await, Client::connect(&url).await);
    let topic = "realtime:room";
    ada.join(topic, json!({ "broadcast": { "ack": true, "self": true } })).await;
    bob.join(topic, json!({})).await;
    let whole = json!({ "type": "broadcast", "event": "hi", "payload": { "a": 1 } });
    let sent = json!([null, null, topic, "broadcast", whole]);
    assert_eq!(ada.ask(topic, "broadcast", whole.clone()).await["status"], "ok");
    assert_eq!((ada.hear().await, bob.hear().await), (sent.clone(), sent.clone()));
    assert_eq!(ada.ask(topic, "broadcast", json!([1])).await["status"], "error");
    for event in ["broadcast", "nonsense"] {
        bob.say(json!(["1", "2", topic, event, [1]])).await;
    }
    bob.say(json!(["1", "2", topic, "broadcast", whole])).await;
    bob.hears_nothing().await;
    assert_eq!(ada.hear().await, sent);

    assert_eq!(bob.ask("realtime:other", "broadcast", whole).await["status"], "error");
    // Joining again replaces what was there.
    bob.say(json!(["5", "5", topic, "phx_join", { "config": {} }])).await;
    assert_eq!(bob.hear().await, json!(["1", "1", topic, "phx_close", {}]));
    assert_eq!(bob.hear().await[1], "5");
    bob.say(json!(["1", "6", topic, "phx_leave", {}])).await;
    bob.hears_nothing().await;
    bob.say(json!([null, "3", "realtime:b", "phx_join", { "config": {} }])).await;
    bob.hear().await;
    assert_eq!(bob.ask("realtime:b", "phx_leave", json!({})).await["status"], "ok");
    assert_eq!(bob.hear().await, json!([null, null, "realtime:b", "phx_close", {}]));
    bob.say(json!(["5", "9", topic, "phx_leave", {}])).await;
    assert_eq!(bob.hear().await[4]["status"], "ok");
    assert_eq!(bob.hear().await, json!(["5", "5", topic, "phx_close", {}]));
}

#[tokio::test]
async fn tells_who_is_present() {
    let url = serve(|_| {}).await;
    let (mut ada, mut bob) = (Client::connect(&url).await, Client::connect(&url).await);
    let topic = "realtime:room";
    let enabled = json!({ "presence": { "key": "k\"1", "enabled": true } });
    ada.join(topic, enabled.clone()).await;
    assert_eq!(ada.hear().await, json!(["1", null, topic, "presence_state", {}]));
    let forged = track(json!({ "a": 1, "phx_ref": "mine", "phx_ref_prev": "mine" }));
    assert_eq!(ada.ask(topic, "presence", forged).await["status"], "ok");
    let joined = ada.hear().await;
    let first = joined[4]["joins"]["k\"1"]["metas"][0].clone();
    assert_eq!(first, json!({ "a": 1, "phx_ref": first["phx_ref"] }));
    assert_ne!(first["phx_ref"], "mine");

    // Another device under the same key.
    bob.join(topic, enabled).await;
    let state = bob.hear().await;
    assert_eq!(state[4], json!({ "k\"1": { "metas": [first] } }));
    bob.ask(topic, "presence", track(json!({}))).await;
    let second = bob.hear().await[4]["joins"]["k\"1"]["metas"][0].clone();
    assert_eq!(ada.hear().await[4]["joins"]["k\"1"]["metas"], json!([second]));
    ada.ask(topic, "presence", track(json!({ "a": 2 }))).await;
    let change = bob.hear().await;
    let updated = &change[4]["joins"]["k\"1"]["metas"][0];
    assert_eq!((&updated["a"], &updated["phx_ref_prev"]), (&json!(2), &first["phx_ref"]));
    assert_eq!(change[4]["leaves"]["k\"1"]["metas"], json!([first]));
    assert_eq!(ada.hear().await, change);

    ada.ask(topic, "presence", track(json!({ "a": 2 }))).await;
    assert_eq!(ada.ask(topic, "presence", json!({})).await["status"], "ok");
    assert_eq!(ada.ask(topic, "presence", json!({ "event": "dance" })).await["status"], "error");
    assert_eq!(ada.ask(topic, "presence", track(json!([1]))).await["status"], "error");
    drop(ada);
    assert_eq!(bob.hear().await[4]["leaves"]["k\"1"]["metas"], json!([updated]));
    for _ in 0..2 {
        bob.ask(topic, "presence", json!({ "event": "untrack" })).await;
        if let Value::Array(left) = bob.hears_untracked().await {
            assert_eq!(left, std::slice::from_ref(&second));
        }
    }

    // Presence that was off comes on with the first state.
    let mut eve = Client::connect(&url).await;
    eve.join(topic, json!({})).await;
    eve.ask(topic, "presence", track(json!({ "e": 1 }))).await;
    let state = eve.hear().await;
    assert_eq!(state[3], "presence_state");
    assert_eq!(state[4].as_object().unwrap().len(), 1);
}

impl Client {
    async fn hears_untracked(&mut self) -> Value {
        self.say(json!([null, "7", "phoenix", "heartbeat", {}])).await;
        let first = self.hear().await;
        if first[3] == "presence_diff" {
            assert_eq!(self.hear().await[1], "7");
        }
        first[4]["leaves"]["k\"1"]["metas"].clone()
    }

    async fn shut_for(&mut self, reason: &str) {
        let system = self.hear().await;
        assert_eq!((&system[3], &system[4]["message"]), (&json!("system"), &json!(reason)));
        assert_eq!(system[4]["channel"], "a");
        assert_eq!(self.hear().await[3], "phx_close");
    }
}

#[tokio::test]
async fn holds_only_so_much_presence_in_a_channel() {
    let url = serve(|config| config.realtime_max_message_size = 40_000).await;
    let topic = "realtime:realtime:a";
    let enabled = json!({ "presence": { "enabled": true } });
    let state = track(json!({ "x": "x".repeat(15_000) }));
    let mut present = vec![];
    for status in ["ok", "ok", "error"] {
        let mut client = Client::connect(&url).await;
        client.join(topic, json!({})).await;
        client.say(json!(["1", "2", topic, "presence", state])).await;
        while client.hear().await[4]["status"] != status {}
        present.push(client);
    }
    let mut client = Client::connect(&url).await;
    client.join(topic, enabled).await;
    let state = client.hear().await;
    assert_eq!((&state[3], state[4].as_object().unwrap().len()), (&json!("presence_state"), 2));
    client.say(json!(["1", null, topic, "access_token", { "access_token": "garbage" }])).await;
    assert_eq!(client.hear().await[4]["channel"], "realtime:a");
}

#[tokio::test]
async fn says_when_it_is_off() {
    let url = serve(|config| config.realtime_max_connections = 0).await;
    let Err(Error::Http(refused)) = connect_async(format!("{url}2.0.0")).await else {
        panic!("let in")
    };
    assert_eq!(refused.status().as_u16(), 501);
}

#[tokio::test]
async fn shuts_channels_that_overstep() {
    let url = serve(|_| {}).await;
    let mut client = Client::connect(&url).await;
    let topic = "realtime:a";
    client.join(topic, json!({})).await;
    client
        .say(json!(["1", "2", topic, "presence", track(json!({ "a": "x".repeat(20_000) }))]))
        .await;
    client.shut_for("Track message size exceeded").await;

    client.join(topic, json!({})).await;
    for _ in 0..5 {
        client.ask(topic, "presence", json!({ "event": "untrack" })).await;
    }
    client.say(json!(["1", "2", topic, "presence", { "event": "untrack" }])).await;
    client.shut_for("Client presence rate limit exceeded").await;

    client.join(topic, json!({})).await;
    for token in [json!(null), json!(PUBLISHABLE_KEY), json!(sign(json!({ "role": "a" })))] {
        client.say(json!(["1", null, topic, "access_token", { "access_token": token }])).await;
    }
    client.hears_nothing().await;
    client.say(json!(["1", null, topic, "access_token", { "access_token": "garbage" }])).await;
    client.shut_for("The token provided is not a valid JWT").await;
}

#[tokio::test]
async fn limits_how_much_a_connection_says() {
    let url = serve(|config| {
        config.realtime_max_events = 2;
        config.realtime_max_message_size = 1000;
    })
    .await;
    let mut client = Client::connect(&url).await;
    client.join("realtime:a", json!({})).await;
    for _ in 0..20 {
        client.say(json!(["1", "2", "realtime:a", "broadcast", {}])).await;
    }
    client.shut_for("Too many messages per second").await;
    client.say(json!(["1", "2", "realtime:a", "phx_join", { "config": {} }])).await;
    let Message::Close(Some(close)) = client.next().await else { panic!("still open") };
    assert_eq!(u16::from(close.code), 1008);

    let mut client = Client::connect(&url).await;
    client.say(json!(["1", "2", "realtime:a", "broadcast", { "x": "x".repeat(1000) }])).await;
    let Message::Close(Some(close)) = client.next().await else { panic!("still open") };
    assert_eq!(u16::from(close.code), 1009);
}

#[tokio::test]
async fn broadcasts_over_http() {
    let mut config = config(NOWHERE);
    config.realtime_max_message_size = 1000;
    config.realtime_max_events = 3;
    let app = Umber::new(config).unwrap();
    let url = format!("ws://{{}}/realtime/v1/websocket?apikey={PUBLISHABLE_KEY}&vsn=");
    let router = app.router();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = url.replace("{}", &listener.local_addr().unwrap().to_string());
    let served = router.clone();
    tokio::spawn(async move { axum::serve(listener, served).await });
    let mut client = Client::connect(&url).await;
    client.join("realtime:a b", json!({})).await;

    let post = async |path: &str, key: &str, kind: &str, body: Vec<u8>| {
        let request = axum::http::Request::post(format!("/realtime/v1/api/broadcast{path}"));
        let request = request.header("apikey", key).header("content-type", kind);
        let answer = answer(router.clone(), request.body(body.into()).unwrap()).await;
        (answer.status.as_u16(), answer.json())
    };
    let (json, bytes) = ("application/json", "application/octet-stream");
    let one = |event: &str| format!("/a%20b/events/{event}");
    assert_eq!(post(&one("x"), SECRET_KEY, json, br#"{"a": 1}"#.to_vec()).await.0, 202);
    let frame = [&[4, 12, 1, 0, 1][..], br#"realtime:a bx{"a":1}"#].concat();
    assert_eq!(client.next().await.into_data(), frame);
    assert_eq!(post(&one("x"), SECRET_KEY, bytes, vec![1, 2]).await.0, 202);
    assert_eq!(client.next().await.into_data()[4], 0);
    assert_eq!(post(&one("x"), SECRET_KEY, json, vec![]).await.0, 202);
    client.next().await;
    for (path, kind, body, status) in [
        (one("x"), json, "[1]", 422),
        (one("x"), json, "{", 400),
        (one("x"), "text/plain", "{}", 415),
        (one(&"x".repeat(256)), json, "{}", 422),
        (one("x"), json, &"x".repeat(1001), 422),
        (one("x"), json, &"x".repeat(4001), 413),
        (format!("{}?persist=true", one("x")), json, "{}", 422),
    ] {
        let answer = post(&path, SECRET_KEY, kind, body.into()).await;
        assert_eq!(answer.0, status, "{path} {body}");
    }

    let batch = async |key: &str, messages: Value| {
        post("", key, json, json!({ "messages": messages }).to_string().into()).await
    };
    let good = json!({ "topic": "a b", "event": "m", "payload": { "a": 1 } });
    assert_eq!(batch(SECRET_KEY, json!([good, good])).await.0, 202);
    let whole = json!({ "type": "broadcast", "event": "m", "payload": { "a": 1 } });
    for _ in 0..2 {
        assert_eq!(client.hear().await, json!([null, null, "realtime:a b", "broadcast", whole]));
    }
    let id = uuid::Uuid::new_v4();
    let named = json!({ "topic": "a b", "event": "m", "payload": {}, "id": id });
    assert_eq!(batch(SECRET_KEY, json!([named])).await.0, 202);
    assert_eq!(client.hear().await[4]["meta"], json!({ "id": id }));
    let mixed = json!([
        good,
        { "topic": "", "event": 4 },
        { "topic": "a", "event": "e", "payload": [1], "private": 1, "id": "x" },
        { "topic": "a", "event": "e", "payload": { "x": "x".repeat(1000) } },
    ]);
    let problems = json!([
        {},
        { "topic": ["can't be blank"], "event": ["is invalid"], "payload": ["can't be blank"] },
        { "payload": ["is invalid"], "private": ["is invalid"], "id": ["is invalid"] },
        { "payload": ["Payload size exceeds tenant limit"] },
    ]);
    assert_eq!(
        batch(SECRET_KEY, mixed).await,
        (422, json!({ "errors": { "messages": problems } }))
    );
    let blank = json!({ "errors": { "messages": ["can't be blank"] } });
    assert_eq!(batch(SECRET_KEY, json!([])).await, (422, blank.clone()));
    assert_eq!(post("", SECRET_KEY, json, b"{}".to_vec()).await, (422, blank));
    assert_eq!(batch(SECRET_KEY, json!("x")).await.0, 422);
    assert_eq!(batch(SECRET_KEY, vec![json!(1); 1001].into()).await.0, 429);
    assert_eq!(post("", SECRET_KEY, json, b"{".to_vec()).await.0, 400);

    // The allowance is for whoever has no secret key.
    assert_eq!(batch(PUBLISHABLE_KEY, vec![good.clone(); 30].into()).await.0, 202);
    assert_eq!(batch(PUBLISHABLE_KEY, json!([good, good, good])).await.0, 429);
    let request = axum::http::Request::post("/realtime/v1/api/broadcast");
    let request = request.header("apikey", SECRET_KEY).header("authorization", "Bearer garbage");
    let refused = answer(router.clone(), request.body("{}".into()).unwrap()).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(post("/a", SECRET_KEY, json, vec![]).await.0, 404);
}

/// With the fixture's policies, and a user's claims to sign tokens with.
async fn private(configure: impl FnOnce(&mut Config)) -> (Database, String, Value) {
    let database = Database::migrated(&fixture()).await;
    let mut config = config(database.service_url.as_str());
    configure(&mut config);
    let url = serve_with(config).await;
    (database, url, json!({ "role": "authenticated", "sub": uuid::Uuid::new_v4() }))
}

fn joining(claims: &Value, presence: bool) -> Value {
    let config = json!({
        "private": true, "broadcast": { "ack": true, "replication_ready": true },
        "presence": { "enabled": presence, "key": "k" },
    });
    json!({ "config": config, "access_token": sign(claims.clone()) })
}

impl Client {
    /// Joined, and following what the database says.
    async fn enter(&mut self, topic: &str, claims: &Value) {
        let answer = self.ask(topic, "phx_join", joining(claims, false)).await;
        assert_eq!(answer["status"], "ok", "{answer}");
        assert_eq!(self.hear().await[4]["message"], "Replication connection established");
    }

    /// The event, metadata and contents of a broadcast in a frame of its own.
    async fn hear_broadcast(&mut self) -> (String, Value, Vec<u8>) {
        let bytes = self.next().await.into_data();
        let [4, topic, event, meta, _] = bytes[..5] else { panic!("{bytes:?}") };
        let (_, rest) = bytes[5..].split_at(topic.into());
        let (event, rest) = rest.split_at(event.into());
        let (meta, contents) = rest.split_at(meta.into());
        let event = String::from_utf8(event.into()).unwrap();
        (event, serde_json::from_slice(meta).unwrap_or_default(), contents.into())
    }
}

/// The status of a broadcast over HTTP.
async fn post(url: &str, key: &str, path: &str, body: Value) -> String {
    post_as("application/json", url, key, path, &body.to_string()).await
}

async fn post_as(kind: &str, url: &str, key: &str, path: &str, body: &str) -> String {
    let address = url.trim_start_matches("ws://").split('/').next().unwrap();
    let request = format!(
        "POST /realtime/v1/api/broadcast{path} HTTP/1.1\r\nHost: x\r\napikey: {key}\r\n\
         Content-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer.split(' ').nth(1).unwrap().to_owned()
}

/// The server's connection, while it waits to be woken.
const ASLEEP: &str = "select pid from pg_locks join pg_database on pg_database.oid = database
    where datname = current_database() and locktype = 'advisory' and mode = 'ExclusiveLock' and granted";

async fn until(mut done: impl AsyncFnMut() -> bool) {
    for _ in 0..2000 {
        if done().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("it never was");
}

const REFUSED: &str = "Unauthorized: You do not have permissions to read from this Channel topic: ";

#[tokio::test]
async fn lets_policies_decide_who_hears_and_speaks_in_private() {
    let (database, url, ada) = private(|_| {}).await;
    let mut client = Client::connect(&url).await;
    for topic in ["may:BP:1", "may:p:1", "elsewhere"] {
        let reason = client.refusal(&format!("realtime:{topic}"), joining(&ada, false)).await;
        assert_eq!(reason, format!("{REFUSED}{topic}"));
    }
    // A mistake in a policy lets nobody in.
    database
        .run(
            "create policy wrong on realtime.messages for select to anon
               using (topic = 'open' or 1 / (length(topic) - 7) = 1);
             create policy wrong_too on realtime.messages for insert to anon with check (1 / (length(topic) - 4) = 1)",
        )
        .await;
    let anyone = json!({ "config": { "private": true, "broadcast": { "ack": true } } });
    assert!(client.refusal("realtime:may:b:1", anyone.clone()).await.starts_with(REFUSED));
    assert_eq!(client.ask("realtime:open", "phx_join", anyone).await["status"], "ok");
    let refused = client.ask("realtime:open", "broadcast", json!({})).await;
    assert_eq!(refused["response"], json!({ "error": "unauthorized" }));

    let (topic, quiet) = ("realtime:may:bB:1", "realtime:may:b:1");
    let mut other = Client::connect(&url).await;
    for topic in [topic, quiet] {
        client.enter(topic, &ada).await;
        other.enter(topic, &ada).await;
    }
    let said = json!({ "event": "e", "payload": {} });
    for _ in 0..2 {
        assert_eq!(client.ask(topic, "broadcast", said.clone()).await["status"], "ok");
        assert_eq!(other.hear().await[4], said);
        let refused = client.ask(quiet, "broadcast", said.clone()).await;
        assert_eq!(refused["response"], json!({ "error": "unauthorized" }));
        assert_eq!(client.ask(quiet, "presence", track(json!({}))).await["status"], "error");
    }
    let message = json!({ "topic": "may:bB:1", "event": "e", "payload": {}, "private": true });
    let messages = json!({ "messages": [message] });
    let one = "/may:bB:1/events/e?private=true";
    assert_eq!(post(&url, PUBLISHABLE_KEY, one, json!({})).await, "403");
    assert_eq!(post(&url, PUBLISHABLE_KEY, "", messages).await, "202");
    other.hears_nothing().await;

    // May be present, but not see who is.
    let blind = "realtime:may:bP:1";
    client.enter(blind, &ada).await;
    assert_eq!(client.ask(blind, "presence", track(json!({}))).await["status"], "ok");
    client.hears_nothing().await;
    // Sees who is there, and hears nothing.
    let deaf = "realtime:may:pB:1";
    assert_eq!(other.ask(deaf, "phx_join", joining(&ada, true)).await["status"], "ok");
    assert_eq!(other.hear().await[3], "presence_state");
    assert_eq!(other.hear().await[3], "system");
    let speaking = json!({ "config": { "private": true, "broadcast": { "self": true } } });
    let speaking = json!({ "config": speaking["config"], "access_token": sign(ada.clone()) });
    assert!(client.refusal(deaf, speaking).await.starts_with(REFUSED));
    let replaying =
        json!({ "private": true, "broadcast": { "replay": {} }, "presence": { "enabled": true } });
    let replaying = json!({ "config": replaying, "access_token": sign(ada) });
    assert!(client.refusal(deaf, replaying).await.starts_with(REFUSED));
}

#[tokio::test]
async fn asks_again_with_every_new_token() {
    let (database, url, mut ada) = private(|_| {}).await;
    let vip = "current_setting('request.jwt.claims')::json ->> 'vip' = 'yes'";
    let policy = format!(
        "create policy mixed on realtime.messages for select to authenticated
         using (realtime.topic() = 'mixed' and (extension = 'broadcast' or {vip}))"
    );
    database.run(&policy).await;
    let mut client = Client::connect(&url).await;
    let renew = |claims: &Value| {
        let token = sign(claims.clone());
        json!(["1", null, "realtime:mixed", "access_token", { "access_token": token }])
    };
    ada["vip"] = json!("yes");
    assert_eq!(client.ask("realtime:mixed", "phx_join", joining(&ada, true)).await["status"], "ok");
    client.hear().await;
    client.hear().await;
    client.say(renew(&ada)).await;
    ada["again"] = json!(true);
    client.say(renew(&ada)).await;
    client.hears_nothing().await;
    ada["vip"] = json!("no");
    client.say(renew(&ada)).await;
    let less = "You no longer have permission to read from this Channel topic: mixed";
    assert_eq!(client.hear().await[4]["message"], less);
    assert_eq!(client.hear().await[3], "phx_close");

    client.enter("realtime:mixed", &ada).await;
    client.say(renew(&json!({ "role": "anon" }))).await;
    let nothing = "You do not have permissions to read from this Channel topic: mixed";
    assert_eq!(client.hear().await[4]["message"], nothing);
}

#[tokio::test]
async fn passes_on_what_the_database_broadcasts() {
    let (database, url, ada) = private(|config| config.realtime_max_message_size = 1000).await;
    let topic = "realtime:may:b:1";
    let mut client = Client::connect(&url).await;
    client.enter(topic, &ada).await;
    let say = async |payload: &str| {
        let sql = format!("select realtime.send({payload}, 'e', 'may:b:1')");
        database.run(&sql).await;
    };
    say(r#"'{"id": 1}'"#).await;
    let (event, meta, contents) = client.hear_broadcast().await;
    assert_eq!((event.as_str(), contents), ("e", br#"{"id": 1}"#.to_vec()));
    let row = "select id from realtime.messages where payload = '{\"id\": 1}'";
    assert_eq!(meta, json!({ "id": database.scalar(row).await }));

    // More at once than a client may lag behind by, which it gets the time to read.
    let many =
        "select realtime.send(jsonb_build_object('n', n, 'x', repeat('x', 500)), 'e', 'may:b:1')
        from generate_series(1, 100) n";
    database.run(many).await;
    for n in 1..=100 {
        assert_eq!(client.hear_number().await, n);
    }

    // What cannot be delivered holds up nothing: too long, or without contents.
    say("jsonb_build_object('x', repeat('x', 1000))").await;
    say("null").await;
    // The connection may be lost; it comes back, and goes on from where it was.
    let ended = format!("select count(pg_terminate_backend(pid)) from ({ASLEEP}) asleep");
    until(async || database.scalar(&ended).await == json!(1)).await;
    database.run("select realtime.send_binary('\\x0102', 'bytes', 'may:b:1')").await;
    let (event, _, contents) = client.hear_broadcast().await;
    assert_eq!((event.as_str(), contents), ("bytes", vec![1, 2]));

    let mut late = Client::connect(&url).await;
    let mut replay = joining(&ada, false);
    replay["config"]["broadcast"]["replay"] = json!({ "since": 0, "limit": 1 });
    assert_eq!(late.ask(topic, "phx_join", replay.clone()).await["status"], "ok");
    let mut replayed = late.hear_broadcast().await;
    assert_eq!((replayed.0.as_str(), replayed.1["replayed"].take()), ("bytes", json!(true)));
    assert_eq!(late.hear().await[3], "system");
    for (since, reason) in [(json!("x"), "not valid"), (json!(i64::MAX), "unable to replay")] {
        replay["config"]["broadcast"]["replay"]["since"] = since;
        late.say(json!(["1", null, topic, "phx_leave", {}])).await;
        late.hears_nothing_but_leaving().await;
        assert!(late.refusal(topic, replay.clone()).await.contains(reason));
    }
    // Everything there is, which here is nothing.
    replay["config"]["broadcast"]["replay"] = json!({});
    assert_eq!(late.ask("realtime:may:b:3", "phx_join", replay).await["status"], "ok");
}

impl Client {
    async fn hears_nothing_but_leaving(&mut self) {
        self.say(json!([null, "7", "phoenix", "heartbeat", {}])).await;
        while self.hear().await[1] != "7" {}
    }
}

#[tokio::test]
async fn keeps_what_it_is_asked_to() {
    let (database, url, ada) = private(|_| {}).await;
    let post = async |path: &str, body: Value| {
        let path = format!("/may:b:1/events/{path}private=true&persist=true");
        post(&url, SECRET_KEY, &path, body).await
    };
    let mut client = Client::connect(&url).await;
    client.enter("realtime:may:b:1", &ada).await;
    assert_eq!(post("kept?", json!({ "n": 1 })).await, "202");
    // PostgreSQL has no such character. It still goes out.
    assert_eq!(post("odd?", json!({ "n": "\0" })).await, "202");
    for event in ["kept", "odd"] {
        assert_eq!(client.hear_broadcast().await.0, event);
    }
    client.hears_nothing().await;
    let kept = "select jsonb_agg(jsonb_build_array(topic, event, payload, private, extension)) from realtime.messages";
    assert_eq!(
        database.scalar(kept).await,
        json!([["may:b:1", "kept", { "n": 1 }, true, "broadcast"]])
    );
    let path = "/may:b:1/events/bytes?private=true&persist=true";
    let kind = "application/octet-stream";
    assert_eq!(post_as(kind, &url, SECRET_KEY, path, "abc").await, "202");
    let kept =
        "select encode(binary_payload, 'escape') from realtime.messages where event = 'bytes'";
    assert_eq!(database.scalar(kept).await, "abc");
}

#[tokio::test]
async fn keeps_what_is_said_over_a_socket_where_that_is_on() {
    let kept = "select jsonb_agg(jsonb_build_array(topic, event, payload) order by inserted_at)
        from realtime.messages";
    let said = |n: &str| json!({ "event": "e", "payload": { "n": n } });
    let join = json!({ "broadcast": { "ack": true, "self": true } });
    let (persists, does_not) = ("realtime:may:bBK:1", "realtime:may:bB:1");
    for is_on in [true, false] {
        let (database, url, ada) = private(|config| config.realtime_persist = is_on).await;
        let mut client = Client::connect(&url).await;
        for topic in [persists, does_not, "realtime:open to all"] {
            let mut config = join.clone();
            config["private"] = json!(topic != "realtime:open to all");
            let join = json!({ "config": config, "access_token": sign(ada.clone()) });
            assert_eq!(client.ask(topic, "phx_join", join).await["status"], "ok");
            // PostgreSQL has no such character. It still goes out, as does what has no event.
            let long = json!({ "event": "e".repeat(256), "payload": {} });
            for message in [said("1"), said("\0"), json!({ "n": 1 }), long] {
                client.say(json!(["1", "9", topic, "broadcast", message])).await;
                let answer = client.hear().await[4]["response"].clone();
                assert_eq!(client.hear().await[4], message);
                let is_kept = is_on && topic == persists && message == said("1");
                assert_eq!(answer["id"].is_string(), is_kept, "{topic} {message}");
            }
        }
        let expected = is_on.then(|| json!([["may:bBK:1", "e", { "n": "1" }]]));
        assert_eq!(database.scalar(kept).await, json!(expected));
        let length = u8::try_from(persists.len()).unwrap();
        let push = [&[3, 1, 1, length, 1, 0, 0][..], b"19", persists.as_bytes(), b"babc"].concat();
        client.0.send(Message::Binary(push.into())).await.unwrap();
        client.next().await;
        client.next().await;
        let bytes =
            "select encode(binary_payload, 'escape') from realtime.messages where event = 'b'";
        assert_eq!(database.scalar(bytes).await, json!(is_on.then_some("abc")));
    }
}

#[tokio::test]
async fn does_not_hold_up_who_speaks_when_nothing_can_be_kept() {
    let (database, url, ada) = private(|config| config.realtime_persist = true).await;
    let mut client = Client::connect(&url).await;
    let topic = "realtime:may:bBK:1";
    client.enter(topic, &ada).await;
    let said = json!({ "event": "e", "payload": {} });
    let first = client.ask(topic, "broadcast", said.clone()).await;
    assert!(first["response"]["id"].is_string());
    let mut other = writer(&database).await;
    run(&mut other, "begin; lock table realtime.messages in access exclusive mode").await;
    // The first waits a second, and the others do not.
    let all = async {
        for _ in 0..20 {
            let answer = client.ask(topic, "broadcast", said.clone()).await;
            assert_eq!(answer, json!({ "status": "ok", "response": {} }));
        }
    };
    tokio::time::timeout(Duration::from_secs(5), all).await.unwrap();
}

#[tokio::test]
async fn says_when_the_database_does_not_answer() {
    let (database, url, ada) = private(|_| {}).await;
    let topic = "realtime:may:bBpP:1";
    let mut client = Client::connect(&url).await;
    client.enter(topic, &ada).await;
    let http = async |path: &str, body: Value| post(&url, SECRET_KEY, path, body).await;
    let one = "/may:b:1/events/e?private=true";
    let messages = |topic: &str| {
        let message = json!({ "topic": topic, "event": "e", "payload": {}, "private": true });
        json!({ "messages": [message, message] })
    };
    assert_eq!(http(one, json!({})).await, "202");
    assert_eq!(http("", messages("x")).await, "202");

    let name = &database.name;
    let server = umber_testing::admin_url();
    umber_testing::run(server.as_str(), &format!("drop database {name} with (force)")).await;
    let said = json!({ "event": "e", "payload": {} });
    let refused = client.ask(topic, "broadcast", said).await;
    assert_eq!(refused["response"], json!({ "error": "unable_to_connect_to_project" }));
    assert_eq!(client.ask(topic, "presence", track(json!({}))).await["status"], "error");
    let reason = client.refusal("realtime:may:b:2", joining(&ada, false)).await;
    let unanswered = "Realtime was unable to connect to the project database";
    assert_eq!(reason, format!("UnableToConnectToProject: {unanswered}"));
    assert_eq!(http(one, json!({})).await, "422");
    let mut other = ada.clone();
    other["n"] = json!(1);
    let token = sign(other);
    client.say(json!(["1", null, topic, "access_token", { "access_token": token }])).await;
    assert_eq!(client.hear().await[4]["message"], unanswered);
}

/// Counts up, a commit each, from the database; long enough for the past to take a while to read.
/// Until it is aborted, however slowly somebody listens.
fn counting(database: &Database, topic: &str) -> tokio::task::JoinHandle<()> {
    let url = database.admin_url.clone();
    let sql = format!(
        "do $$ begin for n in 1..1000000 loop
           perform realtime.send(jsonb_build_object('n', n, 'x', repeat('x', 50000)), 'e', '{topic}');
           commit; perform pg_sleep(0.005);
         end loop; end $$"
    );
    tokio::spawn(async move { umber_testing::run(&url, &sql).await })
}

impl Client {
    async fn hear_number(&mut self) -> u64 {
        let (_, _, contents) = self.hear_broadcast().await;
        serde_json::from_slice::<Value>(&contents).unwrap()["n"].as_u64().unwrap()
    }
}

#[tokio::test]
async fn leaves_nothing_out_between_the_past_and_the_present() {
    // Joining takes a while on a slow machine, and nobody is to be cut off for what comes meanwhile.
    let roomy = |config: &mut Config| config.realtime_max_message_size = 4 * 1024 * 1024;
    let (database, url, ada) = private(roomy).await;
    let mut first = Client::connect(&url).await;
    first.enter("realtime:may:b:1", &ada).await;
    let counting = counting(&database, "may:b:1");
    first.hear_number().await;
    let mut joining = joining(&ada, false);
    joining["config"]["broadcast"] = json!({ "replay": { "since": 0 } });
    for _ in 0..30 {
        let mut client = Client::connect(&url).await;
        let answer = client.ask("realtime:may:b:1", "phx_join", joining.clone()).await;
        assert_eq!(answer["status"], "ok");
        let mut last = client.hear_number().await;
        for _ in 0..40 {
            let next = client.hear_number().await;
            assert_eq!(next, last + 1);
            last = next;
        }
    }
    counting.abort();
}

/// Between the server and its database: slow, and able to go silent without closing.
struct Wire {
    port: u16,
    /// How many connections, from the first, no longer carry anything.
    dead: Arc<AtomicUsize>,
    made: Arc<AtomicUsize>,
}

impl Wire {
    async fn to(target: &url::Url) -> Self {
        let target = format!("{}:{}", target.host_str().unwrap(), target.port().unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (dead, made) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (dying, making) = (dead.clone(), made.clone());
        tokio::spawn(async move {
            loop {
                let (near, _) = listener.accept().await.unwrap();
                let far = TcpStream::connect(&target).await.unwrap();
                near.set_nodelay(true).unwrap();
                far.set_nodelay(true).unwrap();
                let own = making.fetch_add(1, Ordering::SeqCst);
                let ((near_in, near_out), (far_in, far_out)) =
                    (near.into_split(), far.into_split());
                tokio::spawn(carry(near_in, far_out, own, dying.clone()));
                tokio::spawn(carry(far_in, near_out, own, dying.clone()));
            }
        });
        Self { port, dead, made }
    }
}

async fn carry(
    mut from: OwnedReadHalf,
    mut to: OwnedWriteHalf,
    own: usize,
    dead: Arc<AtomicUsize>,
) {
    let mut bytes = vec![0; 65536];
    while let Ok(length @ 1..) = from.read(&mut bytes).await {
        tokio::time::sleep(Duration::from_millis(1)).await;
        if own < dead.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if to.write_all(&bytes[..length]).await.is_err() {
            break;
        }
    }
}

#[tokio::test]
async fn reads_together_what_comes_together_and_notices_a_dead_connection() {
    let (database, ada) =
        (Database::migrated(&fixture()).await, json!({ "role": "authenticated" }));
    let wire = Wire::to(&database.service_url).await;
    let mut slow = database.service_url.clone();
    slow.set_port(Some(wire.port)).unwrap();
    let url = serve_with(config(slow.as_str())).await;
    let mut client = Client::connect(&url).await;
    client.enter("realtime:may:b:1", &ada).await;
    let since = std::time::Instant::now();
    database
        .run("select realtime.send(jsonb_build_object('n', n), 'e', 'may:b:1') from generate_series(1, 2000) n")
        .await;
    for n in 1..=2000 {
        assert_eq!(client.hear_number().await, n);
    }
    // One by one, each would take several milliseconds.
    assert!(since.elapsed() < Duration::from_secs(4), "{:?}", since.elapsed());

    // It looks once more when it has the lock, and gives a look longer to answer than this test waits.
    let resting = format!(
        "select pid from ({ASLEEP}) asleep join pg_stat_activity using (pid)
         where state = 'idle' and state_change < clock_timestamp() - interval '1 second'"
    );
    until(async || database.scalar(&resting).await != json!(null)).await;
    let dying = database.scalar(&resting).await;
    wire.dead.store(wire.made.load(Ordering::SeqCst), Ordering::SeqCst);
    database.run("select realtime.send('{\"n\": 7}', 'e', 'may:b:1')").await;
    let heard = async {
        while !matches!(client.0.next().await.expect("nobody hangs up"), Ok(Message::Binary(_))) {}
    };
    tokio::time::timeout(Duration::from_secs(50), heard).await.expect("it is told in the end");
    // PostgreSQL would have kept it, with its lock, for as long as TCP does.
    let kept = format!("select count(*) from pg_stat_activity where pid = {dying}");
    until(async || database.scalar(&kept).await == json!(0)).await;
}

#[tokio::test]
async fn delivers_while_every_other_connection_is_busy() {
    let database = Database::migrated(&fixture()).await;
    let mut config = config(database.service_url.as_str());
    config.max_connections = 1;
    let app = Umber::new(config).unwrap();
    let context = app.context().clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(app.serve(listener));
    let url = format!("ws://{address}/realtime/v1/websocket?apikey={PUBLISHABLE_KEY}&vsn=");
    let mut client = Client::connect(&url).await;
    let ada = json!({ "role": "authenticated" });
    client.enter("realtime:may:b:1", &ada).await;
    let _busy = context.begin(&Caller::service()).await.unwrap();
    database.run("select realtime.send('{\"n\": 1}', 'e', 'may:b:1')").await;
    assert_eq!(client.hear_number().await, 1);
}

#[tokio::test]
async fn costs_writers_nothing_while_nobody_listens() {
    let (database, url, ada) = private(|_| {}).await;
    let mut ears = PgListener::connect(&database.admin_url).await.unwrap();
    ears.listen("umber_realtime").await.unwrap();
    let mut rung = async || {
        while tokio::time::timeout(Duration::from_millis(10), ears.recv()).await.is_ok() {}
        database.run("select realtime.send('{}', 'e', 'may:b:1')").await;
        tokio::time::timeout(Duration::from_millis(300), ears.recv()).await.is_ok()
    };
    assert!(!rung().await);
    let mut client = Client::connect(&url).await;
    client.enter("realtime:may:b:1", &ada).await;
    until(async || database.scalar(ASLEEP).await != json!(null)).await;
    until(&mut rung).await;
    // It does not go back to sleep between those who write one after another, unless this machine is slower than that.
    let (mut slept, mut quick) = (0, 0);
    let mut hasty = writer(&database).await;
    for _ in 0..20 {
        let since = tokio::time::Instant::now();
        run(&mut hasty, "select realtime.send('{}', 'e', 'may:b:1')").await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let asleep: Option<i32> = query_scalar(ASLEEP).fetch_optional(&mut hasty).await.unwrap();
        if since.elapsed() < Duration::from_millis(50) {
            (slept, quick) = (slept + u32::from(asleep.is_some()), quick + 1);
        }
    }
    assert!(slept <= quick / 2, "{slept} of {quick}");
    // While one writer is at work the server keeps awake, and the others need not wake it.
    let mut one = PgConnection::connect(&database.admin_url).await.unwrap();
    let mut writing = one.begin().await.unwrap();
    until(async || {
        let share =
            "select pg_try_advisory_xact_lock_shared(hashtextextended('umber_realtime', 0))";
        rung().await;
        query_scalar(share).fetch_one(&mut *writing).await.unwrap()
    })
    .await;
    assert!(!rung().await);
    drop(writing);
    // The last one out takes the connection along, once it is woken.
    drop(client);
    until(async || {
        rung().await;
        let connected = "select count(*) from pg_stat_activity where datname = current_database()
            and usename = 'authenticator' and query like '%umber_realtime%'";
        database.scalar(connected).await == json!(0)
    })
    .await;
    assert!(!rung().await);
}

#[tokio::test]
async fn recovers_from_days_without_a_server() {
    let (database, url, ada) = private(|_| {}).await;
    let days = "do $$ declare part regclass; begin
        for part in select inhrelid from pg_inherits where inhparent = 'realtime.messages'::regclass loop
          execute format('drop table %s', part);
        end loop; end $$";
    let mut client = Client::connect(&url).await;
    client.enter("realtime:may:b:1", &ada).await;
    let mut refused = false;
    // The server may have made them anew by the time somebody asks.
    for _ in 0..20 {
        database.run(days).await;
        let mut other = Client::connect(&url).await;
        let answer = other.ask("realtime:may:b:2", "phx_join", joining(&ada, false)).await;
        if answer["status"] == "error" {
            let reason = answer["response"]["reason"].as_str().unwrap();
            assert!(reason.starts_with("UnableToConnectToProject"), "{reason}");
            refused = true;
            break;
        }
    }
    assert!(refused);
    let today = "to_regclass('realtime.' || to_char(now() at time zone 'utc', '\"messages_\"YYYY_MM_DD'))::text";
    until(async || database.scalar(today).await != json!(null)).await;
    client.enter("realtime:may:b:2", &ada).await;
    database.run("select realtime.send('{\"n\": 1}', 'e', 'may:b:2')").await;
    assert_eq!(client.hear_number().await, 1);
}

#[tokio::test]
async fn takes_neither_yes_nor_no_for_nobody() {
    let (database, url, mut ada) = private(|_| {}).await;
    let mut client = Client::connect(&url).await;
    let open = json!({ "config": { "broadcast": { "replication_ready": true } } });
    client.ask("realtime:may:b:1", "phx_join", open).await;
    client.hear().await;
    database.run("select realtime.send('{\"n\": 1}', 'e', 'may:b:1', null)").await;
    database.run("select realtime.send('{\"n\": 2}', 'e', 'may:b:1', false)").await;
    assert_eq!(client.hear_number().await, 2);

    // Policies from before `auth.uid()`, and a word for yes.
    let policy = "create policy old on realtime.messages for select to authenticated using (
        realtime.topic() = current_setting('request.jwt.claim.sub') || current_setting('request.jwt.claim.role'))";
    database.run(policy).await;
    ada["sub"] = json!("me");
    client.enter("realtime:meauthenticated", &ada).await;
    let message =
        json!({ "topic": "meauthenticated", "event": "e", "payload": {}, "private": "true" });
    assert_eq!(post(&url, SECRET_KEY, "", json!({ "messages": [message] })).await, "202");
    assert_eq!(client.hear().await[3], "broadcast");
}

/// A connection of its own, for a transaction to be left open on.
async fn writer(database: &Database) -> PgConnection {
    PgConnection::connect(&database.admin_url).await.unwrap()
}

async fn run(on: &mut PgConnection, sql: &str) {
    umber::sqlx::raw_sql(umber::sqlx::AssertSqlSafe(sql.to_owned())).execute(on).await.unwrap();
}

#[tokio::test]
async fn tells_of_every_commit_whenever_its_transaction_began() {
    let (database, url, ada) = private(|_| {}).await;
    let mut client = Client::connect(&url).await;
    client.enter("realtime:may:b:1", &ada).await;
    let (mut one, mut two) = (writer(&database).await, writer(&database).await);
    let send = |n: u64| format!("select realtime.send('{{\"n\": {n}}}', 'e', 'may:b:1')");
    run(&mut one, &format!("begin; {}", send(1))).await;
    run(&mut two, &send(2)).await;
    assert_eq!(client.hear_number().await, 2);
    run(&mut two, &send(3)).await;
    assert_eq!(client.hear_number().await, 3);
    run(&mut one, "commit").await;
    assert_eq!(client.hear_number().await, 1);
}

#[tokio::test]
async fn sleeps_through_nothing() {
    let (database, ada) =
        (Database::migrated(&fixture()).await, json!({ "role": "authenticated" }));
    // Slow, so that falling asleep takes long enough for something to happen meanwhile.
    let wire = Wire::to(&database.service_url).await;
    let mut slow = database.service_url.clone();
    slow.set_port(Some(wire.port)).unwrap();
    let url = serve_with(config(slow.as_str())).await;
    let mut client = Client::connect(&url).await;
    client.enter("realtime:may:b:1", &ada).await;
    let send = |n: u64| format!("select realtime.send('{{\"n\": {n}}}', 'e', 'may:b:1')");
    let (mut one, mut two) = (writer(&database).await, writer(&database).await);
    // The second about when it goes to sleep after the first, at another moment each time.
    for n in 0..60 {
        let pause = 0.098 + n as f64 / 2_000.0;
        let (now, later) = (send(2 * n), send(2 * n + 1));
        let later = format!("select pg_sleep({pause}); {later}");
        tokio::join!(run(&mut one, &now), run(&mut two, &later));
        // On a busy machine the first may be the later one.
        let mut heard = [client.hear_number().await, client.hear_number().await];
        heard.sort();
        assert_eq!(heard, [2 * n, 2 * n + 1]);
    }
}

#[tokio::test]
async fn lets_a_large_transaction_hold_up_nobody() {
    let (database, url, ada) = private(|_| {}).await;
    let mut client = Client::connect(&url).await;
    for topic in ["realtime:may:b:1", "realtime:may:b:2"] {
        client.enter(topic, &ada).await;
    }
    let mut writer = writer(&database).await;
    let much = "select count(realtime.send(jsonb_build_object('n', n), 'e', 'may:b:1'))
        from generate_series(1, 30000) n";
    run(&mut writer, &format!("begin; {much}")).await;
    run(&mut writer, "commit; select realtime.send('{\"n\": 0}', 'e', 'may:b:2')").await;
    let mut before = 0;
    while client.hear_number().await != 0 {
        before += 1;
    }
    assert!(before < 15_000, "{before}");
    for n in before + 1..=30_000 {
        assert_eq!(client.hear_number().await, n);
    }
}

#[tokio::test]
async fn keeps_a_small_transaction_together() {
    let (database, url, ada) = private(|_| {}).await;
    let mut client = Client::connect(&url).await;
    client.enter("realtime:may:b:1", &ada).await;
    let mut writer = writer(&database).await;
    let send = |from: u64, to: u64| {
        format!(
            "select count(realtime.send(jsonb_build_object('n', n), 'e', 'may:b:1'))
             from generate_series({from}, {to}) n"
        )
    };
    run(&mut writer, &format!("begin; {}", send(1, 50))).await;
    // Both are there when the server looks.
    run(&mut writer, &format!("commit; {}", send(51, 60))).await;
    for n in 1..=60 {
        assert_eq!(client.hear_number().await, n);
    }
}

#[tokio::test]
async fn reads_long_messages_about_once() {
    reads_about_once("string_agg(md5(i::text), '')").await;
}

#[tokio::test]
async fn reads_messages_about_once_that_are_long_only_when_written_out() {
    reads_about_once("repeat('x', 250000 + count(*)::int)").await;
}

async fn reads_about_once(long: &str) {
    let (database, url, ada) = private(|_| {}).await;
    let mut client = Client::connect(&url).await;
    client.enter("realtime:may:b:1", &ada).await;
    let much = format!(
        "select count(realtime.send(jsonb_build_object('n', n, 'x', x), 'e', 'may:b:1'))
         from (select {long} as x from generate_series(1, 3000) i) x, generate_series(1, 300) n"
    );
    database.run(&much).await;
    for n in 1..=300 {
        assert_eq!(client.hear_number().await, n);
    }
    drop(client);
    // PostgreSQL counts what a connection read when that ends, which is a while after nobody listens.
    let there = "select count(*) from pg_stat_activity
        where usename = 'authenticator' and query ~ 'realtime' and datname = current_database()";
    until(async || database.scalar(there).await == json!(0)).await;
    let reads = "select sum(toast_blks_read + toast_blks_hit) / sum(pg_relation_size(reltoastrelid) / 8192)
        from pg_statio_all_tables join pg_class on oid = relid where schemaname = 'realtime' and reltoastrelid <> 0";
    let reads = database.scalar(reads).await;
    assert!(reads.as_f64().unwrap() < 20.0, "{reads}");
}

#[tokio::test]
async fn leaves_out_what_is_too_much_or_cannot_be_read() {
    let (database, url, ada) = private(|config| config.realtime_max_message_size = 1000).await;
    let mut client = Client::connect(&url).await;
    client.enter("realtime:may:b:1", &ada).await;
    // Four megabytes, when a message may have a thousand bytes.
    let much = "select count(realtime.send(jsonb_build_object('n', n, 'x', repeat('x', 700)), 'e', 'may:b:1'))
        from generate_series(1, 9000) n";
    database.run(much).await;
    database.run("select realtime.send('{\"n\": 0}', 'e', 'may:b:1')").await;
    let mut heard = 0;
    while client.hear_number().await != 0 {
        heard += 1;
    }
    let mut last = heard;
    while let Ok(n) = tokio::time::timeout(Duration::from_secs(5), client.hear_number()).await {
        assert_eq!(n, last + 1);
        last = n;
    }
    assert!((4000..5500).contains(&last), "{last}");
    // On a slow machine all this takes longer than a client may be silent.
    client.hears_nothing().await;

    // More than a gigabyte when written out, for which there is no need to try.
    let row = |payload: &str| {
        format!(
            "insert into realtime.messages (topic, extension, private, event, payload)
             select 'may:b:1', 'broadcast', true, 'e', {payload}"
        )
    };
    let (long, one) =
        (row("jsonb_build_object('x', repeat(chr(1), 180000000))"), row("'{\"n\": 1}'"));
    database.run(&format!("begin; {long}; {one}; commit")).await;
    assert_eq!(client.hear_number().await, 1);
    client.hears_nothing().await;
    // As long as PostgreSQL can hold, which fails: what follows in its transaction goes with it.
    let longest = row("jsonb_build_object('x', repeat('x', 268435440))");
    database.run(&format!("begin; {longest}; {one}; commit")).await;
    client.hears_nothing().await;
    // Those that came with it do not. The server looks now and then while somebody else is writing, and has to wait for
    // whoever waits for the writers: so it finds all three at once.
    let mut writers = [writer(&database).await, writer(&database).await, writer(&database).await];
    for (writer, row) in writers.iter_mut().zip([&row("'{\"n\": 1}'"), &longest, &one]) {
        run(writer, &format!("begin; {row}")).await;
    }
    let mut last = writer(&database).await;
    let hold = "begin; lock table realtime.messages in access exclusive mode; commit";
    let commit = async {
        database.waited_for(2).await;
        for writer in &mut writers {
            run(writer, "commit").await;
        }
    };
    tokio::join!(run(&mut last, hold), commit);
    assert_eq!((client.hear_number().await, client.hear_number().await), (1, 1));
    for n in [2, 3] {
        database.run(&row(&format!("'{{\"n\": {n}}}'"))).await;
        assert_eq!(client.hear_number().await, n);
    }
}

#[tokio::test]
async fn takes_no_other_servers_transactions_for_its_own() {
    let (database, url, ada) = private(|_| {}).await;
    let restored =
        "insert into realtime.messages (topic, extension, private, event, payload, umber_xact)
        select 'may:b:1', 'broadcast', true, 'e', '{\"n\": 100}',
          (pg_current_xact_id()::text::bigint + 1000000)::text::xid8";
    database.run(restored).await;
    let mut client = Client::connect(&url).await;
    client.enter("realtime:may:b:1", &ada).await;
    let theirs = "select count(umber_xact) from realtime.messages";
    assert_eq!(database.scalar(theirs).await, json!(0));
    // Restored while the server is at it.
    database.run(restored).await;
    for n in 1..20 {
        database.run(&format!("select realtime.send('{{\"n\": {n}}}', 'e', 'may:b:1')")).await;
        let heard = client.hear_number().await;
        assert_eq!(heard, n);
    }
}

#[tokio::test]
async fn clears_a_large_backup_bit_by_bit() {
    let (database, url, ada) = private(|_| {}).await;
    let restored = "insert into realtime.messages (topic, extension, private, umber_xact)
        select 'may:b:1', 'broadcast', true, (pg_current_xact_id()::text::bigint + 1000000 + n)::text::xid8
        from generate_series(1, 20001) n";
    database.run(restored).await;
    let mut other = writer(&database).await;
    let last = "begin; select from realtime.messages where umber_xact = (select max(umber_xact)
        from realtime.messages) for update";
    run(&mut other, last).await;
    let mut client = Client::connect(&url).await;
    client.join("realtime:room", json!({})).await;
    // What could be done stays done, whatever becomes of the rest.
    let left = "select count(umber_xact) from realtime.messages";
    until(async || database.scalar(left).await == json!(1)).await;
    run(&mut other, "rollback").await;
    until(async || database.scalar(left).await == json!(0)).await;
    client.enter("realtime:may:b:1", &ada).await;
    database.run("select realtime.send('{\"n\": 1}', 'e', 'may:b:1')").await;
    assert_eq!(client.hear_number().await, 1);
}

#[tokio::test]
async fn keeps_what_a_policy_remembers_from_the_next_caller() {
    let (database, url, ada) = private(|config| config.max_connections = 1).await;
    database
        .run("create function mine() returns text language plpgsql as $$ begin
                if coalesce(current_setting('app.mine', true), '') = '' then
                  perform set_config('app.mine', 'mine:' || auth.uid(), false);
                end if;
                return current_setting('app.mine');
              end $$;
              create policy mine on realtime.messages for select to authenticated using (realtime.topic() = mine())")
        .await;
    let mut bo = ada.clone();
    bo["sub"] = json!(uuid::Uuid::new_v4());
    let mut client = Client::connect(&url).await;
    for claims in [&ada, &bo] {
        let topic = format!("realtime:mine:{}", claims["sub"].as_str().unwrap());
        client.enter(&topic, claims).await;
    }
}

#[tokio::test]
async fn asks_policies_where_the_caller_looks() {
    let (database, _, _) = private(|_| {}).await;
    let policy = "create table public.friends (id uuid); insert into friends values (gen_random_uuid());
        grant select on friends to authenticated;
        create function public.has_friends() returns boolean language plpgsql
          as 'begin return exists (select from friends); end';
        create policy friends on realtime.messages for insert to authenticated with check (public.has_friends());
        create table public.things (id int); grant insert on things to authenticated;
        create function public.tell() returns trigger language plpgsql as $$ begin
          perform realtime.broadcast_changes('friends', tg_op, tg_op, tg_table_name, tg_table_schema, new, old);
          return null;
        end $$;
        create trigger tell after insert on things for each row execute function tell();";
    database.run(policy).await;
    let mut caller = writer(&database).await;
    let send = "set role authenticated; select realtime.send('{}', 'e', 'friends');
        select realtime.send_binary('x', 'e', 'friends'); insert into things values (1)";
    run(&mut caller, send).await;
    let stored = "select count(*) from realtime.messages where topic = 'friends'";
    assert_eq!(database.scalar(stored).await, json!(3));
}

#[tokio::test]
async fn shares_channels_with_other_servers() {
    let database = Database::ready().await;
    let start = async |secret: &str, public: bool| {
        let mut config = config(database.service_url.as_str());
        config.jwt_secret = secret.into();
        config.realtime_shared = public;
        serve_with(config).await
    };
    let urls = [start(JWT_SECRET, true).await, start(JWT_SECRET, true).await];
    let mut ada = Client::connect(&urls[0]).await;
    let mut bob = Client::connect(&urls[1]).await;
    let others = ["another secret, which is long enough", JWT_SECRET];
    let topic = "realtime:room";
    for client in [&mut ada, &mut bob] {
        client.join(topic, json!({ "presence": { "enabled": true } })).await;
        assert_eq!(client.hear().await[3], "presence_state");
    }
    assert_eq!(ada.ask(topic, "presence", track(json!({ "name": "ada" }))).await["status"], "ok");
    for client in [&mut ada, &mut bob] {
        let change = client.hear().await;
        assert_eq!(change[3], "presence_diff");
        assert!(change[4]["joins"].to_string().contains(r#""name":"ada""#), "{change}");
    }
    let whole = json!({ "type": "broadcast", "event": "hi", "payload": { "a": 1 } });
    ada.say(json!(["1", "2", topic, "broadcast", whole])).await;
    assert_eq!(bob.hear().await[4], whole);

    // Nobody hears of it by another secret, or without being asked to share.
    let mut strangers = vec![];
    for (secret, shared) in others.into_iter().zip([true, false]) {
        let mut stranger = Client::connect(&start(secret, shared).await).await;
        stranger.join(topic, json!({ "presence": { "enabled": true } })).await;
        assert_eq!(stranger.hear().await, json!(["1", null, topic, "presence_state", {}]));
        strangers.push(stranger);
    }
    let send = async |url: &str, body: Value| {
        let url = url.replace("ws://", "").replace("/realtime/v1/websocket", "");
        let (address, _) = url.split_once('?').unwrap();
        let body = json!({ "messages": [{ "topic": "room", "event": "e", "payload": body }] });
        let body = body.to_string();
        let mut plain = TcpStream::connect(address).await.unwrap();
        let head = format!(
            "POST /realtime/v1/api/broadcast HTTP/1.1\r\nHost: x\r\napikey: {SECRET_KEY}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        plain.write_all((head + &body).as_bytes()).await.unwrap();
        let mut answer = String::new();
        plain.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 202"), "{answer}");
    };
    let long = json!({ "long": "é".repeat(50_000) });
    send(&urls[1], long.clone()).await;
    for client in [&mut ada, &mut bob] {
        assert_eq!(client.hear().await[4]["payload"], long);
    }

    // After a lost connection they find each other again, and know who left meanwhile.
    let on_all = async |what: &str| {
        let from = "from pg_stat_activity where datname = current_database()
                    and query like '%pg_notify%' and pid <> pg_backend_pid()";
        database.scalar(&format!("select count({what}) {from}")).await
    };
    until(async || on_all("pid").await == 3).await;
    on_all("pg_terminate_backend(pid)").await;
    ada.0.close(None).await.unwrap();
    let left = bob.hear().await;
    assert!(left[4]["leaves"].to_string().contains(r#""name":"ada""#), "{left}");
    send(&urls[0], json!({ "after": 1 })).await;
    assert_eq!(bob.hear().await[4]["payload"], json!({ "after": 1 }));
    for mut stranger in strangers {
        stranger.hears_nothing().await;
    }
}

/// Runs in a process of its own, for [`says_who_leaves_when_it_stops`] to stop.
#[tokio::test]
#[ignore = "another test runs it"]
async fn shares_until_told_to_stop() {
    let mut config = config(&std::env::var("SHARED_DATABASE").unwrap());
    config.realtime_shared = true;
    println!("\nat {}", serve_with(config).await);
    // Whoever was to stop it may have failed.
    tokio::time::sleep(Duration::from_secs(60)).await;
}

#[tokio::test]
async fn says_who_leaves_when_it_stops() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let database = Database::ready().await;
    let url = database.service_url.as_str();
    let mut stays = config(url);
    stays.realtime_shared = true;
    let mut bob = Client::connect(&serve_with(stays).await).await;
    let mut other = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "realtime::shares_until_told_to_stop", "--ignored", "--nocapture"])
        .env("SHARED_DATABASE", url)
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut said = BufReader::new(other.stdout.take().unwrap()).lines();
    let address = loop {
        let line = said.next_line().await.unwrap().expect("an address");
        if let Some(address) = line.strip_prefix("at ") {
            break address.to_owned();
        }
    };
    let mut ada = Client::connect(&address).await;
    let topic = "realtime:room";
    for client in [&mut bob, &mut ada] {
        client.join(topic, json!({ "presence": { "enabled": true } })).await;
        assert_eq!(client.hear().await[3], "presence_state");
    }
    ada.say(json!(["1", "2", topic, "presence", track(json!({}))])).await;
    assert_eq!(bob.hear().await[3], "presence_diff");
    let since = std::time::Instant::now();
    let stop = std::process::Command::new("kill").arg(other.id().unwrap().to_string()).status();
    assert!(stop.unwrap().success());
    let left = bob.hear().await;
    assert_ne!(left[4]["leaves"], json!({}), "{left}");
    // Long before it would be missed.
    assert!(since.elapsed() < Duration::from_secs(4));
}
