use std::time::Duration;

use axum::http::StatusCode;
use ferrumbase::{Config, Ferrumbase};
use ferrumbase_testing::{PUBLISHABLE_KEY, SECRET_KEY, answer, config, sign};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::{Error, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

/// Channels need no database, so there is none.
const NOWHERE: &str = "postgres://authenticator:x@127.0.0.1:1/none";

async fn serve(configure: impl FnOnce(&mut Config)) -> String {
    let mut config = config(NOWHERE);
    configure(&mut config);
    let app = Ferrumbase::new(config).unwrap();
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
        let next = tokio::time::timeout(Duration::from_secs(5), self.0.next());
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
        ("realtime:a", json!({}), "NotSupported"),
        ("realtime:a", json!({ "config": { "postgres_changes": [{}] } }), "NotSupported"),
        ("realtime:a", json!({ "config": { "private": "True" } }), "NotSupported: Private"),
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
    let app = Ferrumbase::new(config).unwrap();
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
        (one("x?private=true"), json, "{}", 501),
        (one(&"x".repeat(256)), json, "{}", 422),
        (one("x"), json, &"x".repeat(1001), 422),
        (one("x"), json, &"x".repeat(4001), 413),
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
    let mixed = json!([
        good,
        { "topic": "", "event": 4 },
        { "topic": "a", "event": "e", "payload": [1], "private": 1 },
        { "topic": "a", "event": "e", "payload": { "x": "x".repeat(1000) } },
    ]);
    let problems = json!([
        {},
        { "topic": ["can't be blank"], "event": ["is invalid"], "payload": ["can't be blank"] },
        { "payload": ["is invalid"], "private": ["is invalid"] },
        { "payload": ["Payload size exceeds tenant limit"] },
    ]);
    assert_eq!(
        batch(SECRET_KEY, mixed).await,
        (422, json!({ "errors": { "messages": problems } }))
    );
    let private = json!([{ "topic": "a", "event": "e", "payload": {}, "private": true }]);
    assert_eq!(batch(SECRET_KEY, private).await.0, 501);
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
