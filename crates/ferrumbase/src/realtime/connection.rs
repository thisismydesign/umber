//! One client's socket, and the channels it has joined over it.

use std::collections::HashMap;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{Sink, SinkExt, Stream, StreamExt};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use tokio::time::{Instant, sleep_until, timeout};
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error, Message};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::frames::{Frame, Payload, pieces};
use super::hub::{Hub, Inbox, Member, Outbox};
use super::rate::Allowance;
use super::{Refusal, verify};
use crate::jwt::Jwt;

/// Clients send a heartbeat every 25 seconds.
const SILENCE: Duration = Duration::from_secs(60);
/// How long a socket may stay open with nothing joined.
const VACANCY: Duration = Duration::from_secs(600);
/// How long a client may take to accept what is written to it.
const PATIENCE: Duration = Duration::from_secs(10);
const FAREWELL: Duration = Duration::from_secs(1);

const MAX_CHANNELS: usize = 100;
/// Of topics and presence keys, which are kept; also what a binary frame can hold.
const MAX_NAME: usize = 255;
/// Kept for as long as someone is present, and sent to everyone who joins.
const MAX_PRESENCE: usize = 16 * 1024;
const PRESENCE_WINDOW: Duration = Duration::from_secs(30);
const PRESENCE_CHANGES: u32 = 5;
const TOO_MANY: &str = "Too many messages per second";
const NEVER: Duration = Duration::from_secs(365 * 24 * 3600);

pub struct Connection {
    pub hub: Arc<Hub>,
    pub jwt: Jwt,
    /// What a channel uses that brings no token of its own.
    pub token: String,
    pub outbox: Arc<Outbox>,
    /// Messages a second; 0 is no limit.
    pub max_events: u32,
}

struct Channel {
    join_ref: String,
    member: Member,
    /// Answer broadcasts.
    ack: bool,
    /// Send the client's own broadcasts back to it.
    echo: bool,
    presence: bool,
    key: String,
    /// Presence changes since the window began.
    changes: (Instant, u32),
    expires: Instant,
}

struct Session {
    connection: Connection,
    channels: HashMap<String, Channel>,
    allowance: Allowance,
    /// Written once the message that asked for them has been dealt with.
    replies: Vec<Message>,
    heard: Instant,
    vacant: Instant,
}

/// Takes yes and no as words too, as the reference does.
fn yes(value: &Value) -> bool {
    value
        .as_bool()
        .unwrap_or_else(|| value.as_str().is_some_and(|text| text.eq_ignore_ascii_case("true")))
}

fn unsupported(what: &str) -> String {
    format!("NotSupported: {what} not supported by Ferrumbase")
}

impl Connection {
    /// Until either side ends it, or it does not keep up.
    pub async fn run(
        self,
        (sink, stream): (impl Sink<Message>, impl Stream<Item = Result<Message, Error>>),
        mut inbox: Inbox,
        stopping: CancellationToken,
    ) {
        let (mut sink, mut stream) = (pin!(sink), pin!(stream));
        let now = Instant::now();
        let mut session = Session {
            allowance: Allowance::full(self.max_events, now),
            channels: HashMap::new(),
            replies: vec![],
            heard: now,
            vacant: now,
            connection: self,
        };
        let outbox = session.connection.outbox.clone();
        let farewell = loop {
            tokio::select! {
                () = outbox.over.cancelled() => {}
                () = sleep_until(session.deadline()) => {
                    let now = Instant::now();
                    session.expire(now);
                    if now >= session.heard + SILENCE {
                        break None;
                    }
                    if session.channels.is_empty() && now >= session.vacant + VACANCY {
                        break Some((CloseCode::Away, "No channels joined"));
                    }
                }
                messages = inbox.take(&outbox) => session.replies = messages,
                message = stream.next() => match message {
                    None => break None,
                    Some(Ok(message)) => {
                        // What came before it is told before the answer, which takes it as known.
                        session.replies = inbox.take_waiting(&outbox);
                        if !session.hear(&message, Instant::now()) {
                            break Some((CloseCode::Policy, TOO_MANY));
                        }
                    }
                    Some(Err(_)) => break Some((CloseCode::Size, "Not a message, or too long")),
                },
            }
            if stopping.is_cancelled() {
                break Some((CloseCode::Away, "Realtime is restarting"));
            }
            if outbox.over.is_cancelled() {
                break Some((CloseCode::Policy, "Too slow to take its messages"));
            }
            let write = async {
                for piece in std::mem::take(&mut session.replies).into_iter().flat_map(pieces) {
                    sink.feed(piece).await?;
                }
                sink.flush().await
            };
            let written = tokio::select! {
                written = timeout(PATIENCE, write) => matches!(written, Ok(Ok(()))),
                () = outbox.over.cancelled() => false,
            };
            if !written {
                break None;
            }
        };
        for (topic, channel) in &session.channels {
            session.connection.hub.leave(topic, &channel.key, channel.member);
        }
        if let Some((code, reason)) = farewell {
            let close = Message::Close(Some(CloseFrame { code, reason: reason.into() }));
            let goodbye = async {
                let sent = sink.send(close).await.is_ok();
                while sent && matches!(stream.next().await, Some(Ok(_))) {}
            };
            let _ = timeout(FAREWELL, goodbye).await;
        }
    }
}

impl Session {
    /// When something is next due that no message brings.
    fn deadline(&self) -> Instant {
        let vacancy = self.channels.is_empty().then_some(self.vacant + VACANCY);
        let expiries = self.channels.values().map(|channel| channel.expires);
        expiries.chain(vacancy).chain([self.heard + SILENCE]).min().unwrap_or(self.heard)
    }

    fn expire(&mut self, now: Instant) {
        let over = self.channels.iter().filter(|(_, channel)| channel.expires <= now);
        for topic in over.map(|(topic, _)| topic.clone()).collect::<Vec<_>>() {
            self.shut(&topic, "Token has expired");
        }
    }

    /// Deals with a message; false when the client sends more than it may.
    fn hear(&mut self, message: &Message, now: Instant) -> bool {
        self.heard = now;
        let within = self.allowance.take(self.connection.max_events, 1, now);
        let Some(frame) = self.connection.outbox.protocol.read(message) else { return within };
        if !within {
            // A channel that is gone cannot be joined again before the allowance is back.
            return self.shut(&frame.topic, TOO_MANY);
        }
        match (frame.topic.as_str(), frame.event.as_str()) {
            ("phoenix", "heartbeat") => self.reply(&frame, "ok", "{}"),
            (topic, "phx_join") if topic.starts_with("realtime:") => self.join(&frame, now),
            (topic, "phx_leave") => {
                // One meant for an earlier stay says nothing about this one.
                let now = self.channels.get(topic).map(|channel| &channel.join_ref);
                if now.is_none_or(|join_ref| *join_ref == frame.join_ref || join_ref == "null") {
                    self.reply(&frame, "ok", "{}");
                    self.close(topic);
                }
            }
            _ => self.speak(&frame, now),
        }
        true
    }

    fn reply(&mut self, frame: &Frame, status: &str, response: &str) {
        let Frame { join_ref, reference, topic, .. } = frame;
        self.answer(join_ref, reference, topic, status, response);
    }

    fn answer(&mut self, join_ref: &str, own: &str, topic: &str, status: &str, response: &str) {
        let payload = format!(r#"{{"status":"{status}","response":{response}}}"#);
        self.send(join_ref, own, topic, "phx_reply", &payload);
    }

    fn send(&mut self, join_ref: &str, reference: &str, topic: &str, event: &str, payload: &str) {
        let protocol = self.connection.outbox.protocol;
        self.replies.push(protocol.message(join_ref, reference, topic, event, payload));
    }

    /// Ends a channel, if it is there, and tells the client that it has ended.
    fn close(&mut self, topic: &str) -> bool {
        let Some(channel) = self.channels.remove(topic) else { return false };
        self.connection.hub.leave(topic, &channel.key, channel.member);
        self.vacant = Instant::now();
        self.send(&channel.join_ref, &channel.join_ref, topic, "phx_close", "{}");
        true
    }

    /// Ends a channel for a reason the client did not ask for.
    fn shut(&mut self, topic: &str, reason: &str) -> bool {
        if let Some(channel) = self.channels.get(topic) {
            let join_ref = channel.join_ref.clone();
            let name = topic.strip_prefix("realtime:");
            let payload = json!({
                "extension": "system", "status": "error", "message": reason, "channel": name,
            });
            self.send(&join_ref, "null", topic, "system", &payload.to_string());
        }
        self.close(topic)
    }

    fn join(&mut self, frame: &Frame, now: Instant) {
        let topic = &frame.topic;
        self.close(topic);
        match self.admit(frame, now) {
            Ok(channel) => {
                let (presence, join_ref) = (channel.presence, channel.join_ref.clone());
                self.channels.insert(topic.clone(), channel);
                self.reply(frame, "ok", r#"{"postgres_changes":[]}"#);
                if presence {
                    self.tell_presence(topic, &join_ref);
                }
            }
            Err(reason) => {
                self.reply(frame, "error", &json!({ "reason": reason }).to_string());
            }
        }
    }

    fn tell_presence(&mut self, topic: &str, join_ref: &str) {
        let state = self.connection.hub.presence(topic);
        self.send(join_ref, "null", topic, "presence_state", &state);
    }

    fn admit(&self, frame: &Frame, now: Instant) -> Result<Channel, String> {
        if frame.topic == "realtime:" {
            return Err("TopicNameRequired: You must provide a topic name".into());
        }
        if frame.topic.len() > MAX_NAME {
            return Err(format!("TopicNameTooLong: At most {MAX_NAME} bytes"));
        }
        if self.channels.len() >= MAX_CHANNELS {
            return Err("ChannelRateLimitReached: Too many channels".into());
        }
        let Payload::Json(payload) = frame.payload else { return Err("InvalidJoinPayload".into()) };
        let wanted: Value = serde_json::from_str(payload).unwrap_or_default();
        let config = &wanted["config"];
        // Without one, an old client means the topic as a table to watch.
        let changes = config["postgres_changes"].as_array().is_some_and(|all| !all.is_empty());
        if changes || !config.is_object() {
            return Err(unsupported("Watching tables for changes is"));
        }
        if yes(&config["private"]) {
            return Err(unsupported("Private channels are"));
        }
        if !config["broadcast"]["replay"].is_null() {
            let reason = "UnableToReplayMessages: Replay is not allowed for public channels";
            return Err(reason.into());
        }
        // Older clients say `user_token`.
        let token = wanted["access_token"].as_str().or(wanted["user_token"].as_str());
        let token = token.filter(|token| !token.starts_with("sb_"));
        let expires = self
            .expiry(token.unwrap_or(&self.connection.token), now)
            .map_err(|refusal| format!("{}: {}", refusal.code, refusal.message))?;
        let key = match &config["presence"]["key"] {
            Value::String(key) if !key.is_empty() => key.clone(),
            key @ (Value::Number(_) | Value::Bool(_)) => key.to_string(),
            _ => Uuid::new_v4().to_string(),
        };
        if key.len() > MAX_NAME {
            return Err(format!("InvalidJoinPayload: A presence key has at most {MAX_NAME} bytes"));
        }
        let member = self.connection.hub.join(&frame.topic, self.connection.outbox.clone());
        Ok(Channel {
            join_ref: frame.join_ref.clone(),
            member,
            ack: yes(&config["broadcast"]["ack"]),
            echo: yes(&config["broadcast"]["self"]),
            presence: yes(&config["presence"]["enabled"]),
            key,
            changes: (now, 0),
            expires,
        })
    }

    fn expiry(&self, token: &str, now: Instant) -> Result<Instant, Refusal> {
        let left = verify(&self.connection.jwt, token)?.1 - chrono::Utc::now().timestamp();
        Ok(now + Duration::from_secs(left.try_into().unwrap_or(0)).min(NEVER))
    }

    /// What is said within a channel.
    fn speak(&mut self, frame: &Frame, now: Instant) {
        let topic = frame.topic.as_str();
        let Some(channel) = self.channels.get_mut(topic) else {
            let reason = r#"{"reason":"unmatched topic"}"#;
            return self.answer("null", &frame.reference, topic, "error", reason);
        };
        match (frame.event.as_str(), &frame.payload) {
            ("broadcast", Payload::Json(payload)) if !payload.starts_with('{') => {
                if channel.ack {
                    let reason = r#"{"reason":"Broadcast payload must be a map"}"#;
                    self.reply(frame, "error", reason);
                }
            }
            ("broadcast", broadcast) => {
                let except = (!channel.echo).then_some(channel.member);
                let ack = channel.ack;
                self.connection.hub.broadcast(topic, except, broadcast);
                if ack {
                    self.reply(frame, "ok", "{}");
                }
            }
            ("presence", Payload::Json(payload)) => self.be_present(frame, payload, now),
            ("access_token", Payload::Json(payload)) => {
                let payload: Value = serde_json::from_str(payload).unwrap_or_default();
                let token = payload["access_token"].as_str();
                // A key is no session; whoever has none keeps what they joined with.
                if let Some(token) = token.filter(|token| !token.starts_with("sb_")) {
                    match self.expiry(token, now) {
                        Ok(expires) => {
                            self.channels.entry(topic.into()).and_modify(|c| c.expires = expires);
                        }
                        Err(refusal) => {
                            self.shut(topic, refusal.message);
                        }
                    }
                }
            }
            // The reference says nothing to these either.
            _ => {}
        }
    }

    fn be_present(&mut self, frame: &Frame, payload: &str, now: Instant) {
        #[derive(Deserialize)]
        struct Change<'a> {
            event: Option<String>,
            #[serde(borrow, default)]
            payload: Option<&'a RawValue>,
        }
        let topic = frame.topic.as_str();
        let change: Option<Change> = serde_json::from_str(payload).ok();
        let Some((change, event)) = change.and_then(|mut c| c.event.take().map(|e| (c, e))) else {
            return self.reply(frame, "ok", "{}");
        };
        let Some(channel) = self.channels.get_mut(topic) else { return };
        if now >= channel.changes.0 + PRESENCE_WINDOW {
            channel.changes = (now, 0);
        }
        channel.changes.1 += 1;
        if channel.changes.1 > PRESENCE_CHANGES {
            self.shut(topic, "Client presence rate limit exceeded");
            return;
        }
        let (hub, key, member) = (&self.connection.hub, &channel.key, channel.member);
        match event.to_ascii_lowercase().as_str() {
            "track" => {
                let payload = change.payload.map_or("{}", RawValue::get);
                let Ok(mut payload) = serde_json::from_str::<Map<String, Value>>(payload) else {
                    let reason = r#"{"reason":"Presence track payload must be a map"}"#;
                    return self.reply(frame, "error", reason);
                };
                // Ours to give: with another's, a client could make it seem gone.
                payload.remove("phx_ref");
                payload.remove("phx_ref_prev");
                let payload = Value::Object(payload).to_string();
                if payload.len() > MAX_PRESENCE {
                    self.shut(topic, "Track message size exceeded");
                    return;
                }
                if !hub.track(topic, key, member, payload) {
                    let reason = r#"{"reason":"Too much presence in this channel"}"#;
                    return self.reply(frame, "error", reason);
                }
                let joined = !std::mem::replace(&mut channel.presence, true);
                self.reply(frame, "ok", "{}");
                if joined {
                    let join_ref = self.channels[topic].join_ref.clone();
                    self.tell_presence(topic, &join_ref);
                }
            }
            "untrack" => {
                hub.untrack(topic, key, member);
                self.reply(frame, "ok", "{}");
            }
            _ => self.reply(frame, "error", "{}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use futures_util::{sink, stream};
    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
    use tokio::task::JoinHandle;

    use super::super::frames::Protocol;
    use super::*;

    const SECRET: &str = "a-secret-for-tests-that-is-long-enough";

    /// A client whose socket is two queues, so that time can be made to pass.
    struct Client {
        says: UnboundedSender<Message>,
        hears: UnboundedReceiver<Message>,
        hub: Arc<Hub>,
        jwt: Jwt,
        stopping: CancellationToken,
        served: JoinHandle<()>,
    }

    impl Client {
        fn new(max_bytes: usize, deaf: bool) -> Self {
            let (says, said) = unbounded_channel();
            let (heard, hears) = unbounded_channel();
            let stopping = CancellationToken::new();
            let (outbox, inbox) = Outbox::new(Protocol::V2, max_bytes, stopping.child_token());
            let jwt = Jwt::new(SECRET, &[], &Default::default());
            let hub = Arc::new(Hub::new(1000));
            let connection = Connection {
                hub: hub.clone(),
                jwt: jwt.clone(),
                token: jwt.sign(&json!({ "role": "anon", "exp": i64::from(u32::MAX) * 9 })),
                outbox: Arc::new(outbox),
                max_events: 100,
            };
            let sink = sink::unfold(heard, move |heard, message| async move {
                if deaf {
                    pending::<()>().await;
                }
                heard.send(message).map(|()| heard)
            });
            let stream = stream::unfold(said, |mut said: UnboundedReceiver<Message>| async {
                said.recv().await.map(|message| (Ok(message), said))
            });
            let served = tokio::spawn(connection.run((sink, stream), inbox, stopping.clone()));
            Self { says, hears, hub, jwt, stopping, served }
        }

        fn say(&self, text: &str) {
            self.says.send(Message::Text(text.into())).unwrap();
        }

        async fn hear(&mut self) -> String {
            match self.hears.recv().await.unwrap() {
                Message::Close(Some(frame)) => format!("{} {}", frame.code, frame.reason),
                message => message.into_text().unwrap().to_string(),
            }
        }

        async fn join(&mut self) {
            self.say(r#"["1","1","realtime:a","phx_join",{"config":{}}]"#);
            assert!(self.hear().await.contains(r#""status":"ok""#));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn gives_up_on_the_silent() {
        let mut client = Client::new(1000, false);
        client.join().await;
        let since = Instant::now();
        client.served.await.unwrap();
        assert_eq!(since.elapsed().as_secs(), SILENCE.as_secs());
        assert!(client.hub.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn asks_those_who_joined_nothing_to_go() {
        let mut client = Client::new(1000, false);
        let since = Instant::now();
        client.join().await;
        client.say(r#"["1","2","realtime:a","phx_leave",{}]"#);
        for _ in 0..19 {
            tokio::time::sleep(Duration::from_secs(30)).await;
            client.say(r#"[null,"3","phoenix","heartbeat",{}]"#);
        }
        for _ in 0..21 {
            client.hear().await;
        }
        assert_eq!(client.hear().await, "1001 No channels joined");
        assert_eq!(since.elapsed().as_secs(), VACANCY.as_secs());
    }

    #[tokio::test(start_paused = true)]
    async fn ends_a_channel_with_its_token() {
        let mut client = Client::new(1000, false);
        client.join().await;
        let expires = chrono::Utc::now().timestamp() + 20;
        let token = client.jwt.sign(&json!({ "role": "authenticated", "exp": expires }));
        client.say(&format!(
            r#"["1",null,"realtime:a","access_token",{{"access_token":"{token}"}}]"#
        ));
        let since = Instant::now();
        assert!(client.hear().await.contains("Token has expired"));
        assert_eq!(client.hear().await, r#"["1","1","realtime:a","phx_close",{}]"#);
        assert!((18..=20).contains(&since.elapsed().as_secs()));
    }

    #[tokio::test(start_paused = true)]
    async fn forgives_presence_changes_after_a_while() {
        let mut client = Client::new(1000, false);
        client.join().await;
        for _ in 0..3 {
            for _ in 0..PRESENCE_CHANGES {
                client.say(r#"["1","2","realtime:a","presence",{"event":"untrack"}]"#);
                assert!(client.hear().await.contains(r#""status":"ok""#));
            }
            tokio::time::sleep(PRESENCE_WINDOW).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn does_not_wait_for_the_deaf() {
        let client = Client::new(1000, true);
        client.say(r#"["1","1","realtime:a","phx_join",{"config":{}}]"#);
        let since = Instant::now();
        client.served.await.unwrap();
        assert_eq!(since.elapsed().as_secs(), PATIENCE.as_secs());

        let client = Client::new(1000, true);
        client.say(r#"["1","1","realtime:a","phx_join",{"config":{}}]"#);
        tokio::time::sleep(Duration::from_secs(1)).await;
        for _ in 0..100 {
            client.hub.broadcast("realtime:a", None, &Payload::Json("{}"));
        }
        let since = Instant::now();
        client.served.await.unwrap();
        assert_eq!(since.elapsed().as_secs(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn tells_the_past_before_the_present() {
        for _ in 0..50 {
            let mut client = Client::new(1000, false);
            client.join().await;
            client.hub.broadcast("realtime:a", None, &Payload::Json(r#"{"n":1}"#));
            client.say(r#"[null,"2","phoenix","heartbeat",{}]"#);
            assert!(client.hear().await.contains(r#"{"n":1}"#));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn says_why_it_ends() {
        let mut client = Client::new(1000, false);
        client.join().await;
        for _ in 0..100 {
            client.hub.broadcast("realtime:a", None, &Payload::Json("{}"));
        }
        assert_eq!(client.hear().await, "1008 Too slow to take its messages");

        let mut client = Client::new(1000, false);
        client.join().await;
        client.stopping.cancel();
        assert_eq!(client.hear().await, "1001 Realtime is restarting");
    }
}
