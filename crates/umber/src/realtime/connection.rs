//! One client's socket, and the channels it has joined over it.

use std::collections::HashMap;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{Sink, SinkExt, Stream, StreamExt};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error, Message};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::changes::{self, Asker, Changes, Problem, Watch, Watcher, Watching};
use super::database::{BROADCAST, Database, PERSISTENCE, PRESENCE, Snapshot, Stored, Unavailable};
use super::feed::Feed;
use super::frames::{Content, Frame, Payload, pieces};
use super::hub::{Hub, Inbox, Listener, Member, Outbox, Queued, Topic};
use super::rate::Allowance;
use super::{Refusal, verify};
use crate::db::Caller;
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
/// How long a client that asked waits to be told that the database's broadcasts will reach it.
const FEED_PATIENCE: Duration = Duration::from_secs(60);
/// How long a client that asked waits for the answer to its joining until its changes reach it.
const CHANGES_PATIENCE: Duration = Duration::from_secs(15);
const MOST_CHANGES_PATIENCE: Duration = Duration::from_secs(20);
/// How long a broadcast waits to be kept, with all else that its sender says; and how long none does after one that
/// waited in vain.
const KEEPING_PATIENCE: Duration = Duration::from_secs(1);
const KEEPING_PAUSE: Duration = Duration::from_secs(10);
/// Things to watch, and filters on them: in a channel, and over one connection.
const MAX_WATCHES: usize = 100;
const MAX_WATCHES_TOGETHER: usize = 500;
/// Bytes of what is to be watched in a channel.
const MAX_WATCHED: usize = 32 * 1024;
pub const UNANSWERED: &str = "Realtime was unable to connect to the project database";
const TOO_MANY: &str = "Too many messages per second";
const NEVER: Duration = Duration::from_secs(365 * 24 * 3600);

pub struct Connection {
    pub hub: Arc<Hub>,
    pub database: Database,
    pub feed: Arc<Feed>,
    pub changes: Arc<Changes>,
    pub jwt: Jwt,
    /// What a channel uses that brings no token of its own.
    pub token: String,
    pub outbox: Arc<Outbox>,
    /// Messages a second; 0 is no limit.
    pub max_events: u32,
    /// Broadcasts are kept where a policy allows it.
    pub persists: bool,
}

/// Whose token a channel uses; channels that joined with the same share it.
struct Identity {
    token: String,
    caller: Caller,
    expires: Instant,
}

/// What a private channel's policies allowed, for as long as its token is the same. What is not known yet is asked when
/// it matters.
#[derive(Clone, Copy)]
struct Rights {
    broadcasts: bool,
    presence: Option<bool>,
    broadcast: Option<bool>,
    be_present: Option<bool>,
    /// Its broadcasts are kept.
    persist: Option<bool>,
}

impl Rights {
    const ALL: Self = Self {
        broadcasts: true,
        presence: Some(true),
        broadcast: Some(true),
        be_present: Some(true),
        persist: Some(false),
    };

    fn sees_presence(&self) -> bool {
        self.presence == Some(true)
    }
}

struct Channel {
    topic: Topic,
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
    identity: Arc<Identity>,
    rights: Rights,
    /// Up to where it was told the past when it joined. What that held is not told again, also if it was left out for
    /// being too much.
    past: Option<Snapshot>,
    /// Until when it waits to hear that the database's broadcasts are being followed.
    awaits_feed: Option<Instant>,
    /// The changes it is told of.
    watching: Option<Watching>,
    /// The answer to its joining, while that waits for the changes.
    held: Option<Held>,
}

struct Held {
    ready: oneshot::Receiver<Result<(), String>>,
    until: Instant,
    /// The client's name for the question.
    reference: String,
    messages: Vec<Message>,
    /// What to say when it takes too long.
    overdue: String,
}

/// The changes that a client asks for when it joins.
struct Asked {
    /// As it is told of them, each with its number.
    named: Value,
    /// Or why they cannot be made out.
    watches: Result<Vec<(u32, Watch)>, String>,
    /// An old client, which means the topic as a table to watch.
    old: bool,
    /// How long the answer may wait for them.
    patience: Option<Duration>,
}

fn filters((_, watch): &(u32, Watch)) -> usize {
    watch.filters.len()
}

impl Asked {
    fn read(wanted: &Value, topic: &str) -> Result<Self, String> {
        let old = wanted.get("config").is_none();
        let named = if old {
            let mut parts = topic.splitn(3, ':');
            let fields =
                ["schema", "table", "filter"].map(|field| Some((field, json!(parts.next()?))));
            vec![fields.into_iter().flatten().map(|(name, value)| (name.into(), value)).collect()]
        } else {
            let all = wanted["config"]["postgres_changes"].as_array().into_iter().flatten();
            let all = all.filter(|one| !one.is_null()).map(|one| one.as_object().cloned());
            let all: Option<Vec<Map<_, _>>> = all.collect();
            all.ok_or("InvalidJoinPayload: What to watch of the database is not an object")?
        };
        if named.len() > MAX_WATCHES {
            return Err(format!(
                "InvalidJoinPayload: At most {MAX_WATCHES} things to watch in a channel"
            ));
        }
        let named: Vec<_> = named.into_iter().map(Value::Object).collect();
        let watches = named.iter().map(|one| Ok((changes::number(one), Watch::read(one)?)));
        let watches: Result<Vec<_>, String> = watches.collect();
        if watches.iter().flatten().map(filters).sum::<usize>() > MAX_WATCHES {
            return Err(format!("InvalidJoinPayload: At most {MAX_WATCHES} filters in a channel"));
        }
        if named.iter().map(|one| one.to_string().len()).sum::<usize>() > MAX_WATCHED {
            let most = MAX_WATCHED / 1024;
            return Err(format!(
                "InvalidJoinPayload: At most {most} KiB of things to watch in a channel"
            ));
        }
        let options = &wanted["config"]["postgres_changes_options"];
        let given = options["timeout"].as_u64().filter(|timeout| *timeout > 0);
        let patience =
            given.map_or(CHANGES_PATIENCE, Duration::from_millis).min(MOST_CHANGES_PATIENCE);
        let with_number = named.into_iter().map(|one| {
            let id = changes::number(&one);
            let Value::Object(mut one) = one else { return one };
            one.insert("id".into(), json!(id));
            Value::Object(one)
        });
        let named = with_number.collect();
        let patience = (yes(&options["wait"]) && !old).then_some(patience);
        Ok(Self { named, watches, old, patience })
    }

    fn is_empty(&self) -> bool {
        self.watches.as_ref().is_ok_and(Vec::is_empty)
    }
}

struct Session {
    connection: Connection,
    /// The last one seen, which the next channel is likely to have too.
    identity: Option<Arc<Identity>>,
    channels: HashMap<String, Channel>,
    allowance: Allowance,
    /// Written once the message that asked for them has been dealt with.
    replies: Vec<Message>,
    heard: Instant,
    vacant: Instant,
    /// When broadcasts are kept again.
    keeps: Instant,
}

/// Takes yes and no as words too, as the reference does.
fn yes(value: &Value) -> bool {
    value
        .as_bool()
        .unwrap_or_else(|| value.as_str().is_some_and(|text| text.eq_ignore_ascii_case("true")))
}

fn not_allowed(topic: &Topic) -> String {
    format!("You do not have permissions to read from this Channel topic: {}", topic.name)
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
        let mut feed = self.feed.up.subscribe();
        let mut session = Session::new(self, now);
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
                Ok(()) = feed.changed() => {}
                messages = inbox.take(&outbox) => session.replies = session.untold(messages),
                message = stream.next() => match message {
                    None => break None,
                    Some(Ok(message)) => {
                        // What came before it is told before the answer, which takes it as known.
                        session.replies = session.untold(inbox.take_waiting(&outbox));
                        if !session.hear(&message, Instant::now()).await {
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
            if *feed.borrow() {
                session.tell_of_feed();
            }
            session.let_go(Instant::now());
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
        for channel in session.channels.values() {
            session.connection.hub.leave(&channel.topic, &channel.key, channel.member);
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

impl Connection {
    /// What someone may hear in a private channel.
    async fn ask(
        &self,
        caller: &Caller,
        topic: &Topic,
        presence: bool,
    ) -> Result<Rights, Unavailable> {
        let hear = if presence { &[BROADCAST, PRESENCE][..] } else { &[BROADCAST] };
        let (hears, _) = self.database.allows(caller, &topic.name, hear, None).await?;
        Ok(Rights {
            broadcasts: hears[0],
            presence: hears.get(1).copied(),
            broadcast: None,
            be_present: None,
            persist: (!self.persists).then_some(false),
        })
    }

    /// The past a client asks for when it joins a private channel, up to where the present begins.
    async fn missed(
        &self,
        topic: &Topic,
        replay: &Value,
    ) -> Result<(Vec<Stored>, Option<Snapshot>), String> {
        let number = |field: &str, default: i64| match &replay[field] {
            Value::Null => Some(default),
            value => value.as_i64(),
        };
        let (Some(since), Some(limit)) = (number("since", 0), number("limit", i64::MAX)) else {
            return Err("UnableToReplayMessages: Replay params are not valid".into());
        };
        let unable = "UnableToReplayMessages: Realtime was unable to replay messages";
        if !self.feed.is_up().await {
            return Err(unable.into());
        }
        self.database.replay(&topic.name, since, limit).await.map_err(|error| {
            tracing::error!(%error, "cannot replay broadcasts");
            unable.into()
        })
    }
}

impl Session {
    fn new(connection: Connection, now: Instant) -> Self {
        Self {
            identity: None,
            allowance: Allowance::full(connection.max_events, now),
            channels: HashMap::new(),
            replies: vec![],
            heard: now,
            vacant: now,
            keeps: now,
            connection,
        }
    }

    /// Without what a channel was told when it joined.
    fn untold(&self, messages: Vec<Queued>) -> Vec<Message> {
        let told = |(member, transaction)| {
            let mut own = self.channels.values().filter(|channel| channel.member == member);
            own.any(|own| own.past.as_ref().is_some_and(|past| past.holds(transaction)))
        };
        let new = messages.into_iter().filter(|queued| !queued.source.is_some_and(told));
        new.map(|queued| queued.message).collect()
    }

    /// When something is next due that no message brings.
    fn deadline(&self) -> Instant {
        let vacancy = self.channels.is_empty().then_some(self.vacant + VACANCY);
        let expiries = self.channels.values().map(|channel| channel.identity.expires);
        let feeds = self.channels.values().filter_map(|channel| channel.awaits_feed);
        let held = self.channels.values().filter_map(|channel| Some(channel.held.as_ref()?.until));
        expiries
            .chain(feeds)
            .chain(held)
            .chain(vacancy)
            .chain([self.heard + SILENCE])
            .min()
            .unwrap_or(self.heard)
    }

    fn expire(&mut self, now: Instant) {
        let reason = |channel: &Channel| {
            if channel.identity.expires <= now {
                Some("Token has expired")
            } else {
                let overdue = channel.awaits_feed.is_some_and(|until| until <= now);
                overdue.then_some("Replication connection was not established in time")
            }
        };
        let over = self.channels.iter().filter_map(|(topic, c)| Some((topic.clone(), reason(c)?)));
        for (topic, reason) in over.collect::<Vec<_>>() {
            self.shut(&topic, reason);
        }
    }

    /// Answers those who joined and waited for the database's changes, before anything else is said to them.
    fn let_go(&mut self, now: Instant) {
        let mut answers = vec![];
        for (topic, channel) in &mut self.channels {
            let Some(held) = &mut channel.held else { continue };
            let answer = match held.ready.try_recv() {
                Ok(answer) => answer,
                Err(_) if now < held.until => continue,
                Err(_) => Err(held.overdue.clone()),
            };
            answers.extend(channel.held.take().map(|held| (topic.clone(), held, answer)));
        }
        for (topic, held, answer) in answers {
            let later = std::mem::take(&mut self.replies);
            match answer {
                Ok(()) => self.replies = held.messages,
                Err(reason) => {
                    let Some(channel) = self.channels.remove(&topic) else { continue };
                    self.connection.hub.leave(&channel.topic, &channel.key, channel.member);
                    self.vacant = now;
                    let reason = json!({ "reason": reason }).to_string();
                    self.answer(&channel.join_ref, &held.reference, &topic, "error", &reason);
                }
            }
            self.replies.extend(later);
        }
    }

    fn tell_of_feed(&mut self) {
        let waiting = self.channels.iter_mut();
        let waiting = waiting.filter_map(|(topic, c)| c.awaits_feed.take().map(|_| topic.clone()));
        for topic in waiting.collect::<Vec<_>>() {
            self.send_system(&topic, "ok", "Replication connection established");
        }
    }

    /// Deals with a message; false when the client sends more than it may.
    async fn hear(&mut self, message: &Message, now: Instant) -> bool {
        self.heard = now;
        let within = self.allowance.take(self.connection.max_events, 1, now);
        let Some(frame) = self.connection.outbox.protocol.read(message) else { return within };
        if !within {
            // A channel that is gone cannot be joined again before the allowance is back.
            return self.shut(&frame.topic, TOO_MANY);
        }
        match (frame.topic.as_str(), frame.event.as_str()) {
            ("phoenix", "heartbeat") => self.reply(&frame, "ok", "{}"),
            (topic, "phx_join") if topic.starts_with("realtime:") => self.join(&frame, now).await,
            (topic, "phx_leave") => {
                // One meant for an earlier stay says nothing about this one.
                let now = self.channels.get(topic).map(|channel| &channel.join_ref);
                if now.is_none_or(|join_ref| *join_ref == frame.join_ref || join_ref == "null") {
                    self.reply(&frame, "ok", "{}");
                    self.close(topic);
                }
            }
            _ => self.speak(&frame, now).await,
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
        self.connection.hub.leave(&channel.topic, &channel.key, channel.member);
        self.vacant = Instant::now();
        self.send(&channel.join_ref, &channel.join_ref, topic, "phx_close", "{}");
        true
    }

    /// Ends a channel for a reason the client did not ask for.
    fn shut(&mut self, topic: &str, reason: &str) -> bool {
        self.send_system(topic, "error", reason);
        self.close(topic)
    }

    fn send_system(&mut self, topic: &str, status: &str, message: &str) {
        let Some(Channel { join_ref, topic: Topic { name, .. }, .. }) = self.channels.get(topic)
        else {
            return;
        };
        let payload = json!({
            "extension": "system", "status": status, "message": message, "channel": name,
        });
        self.send(&join_ref.clone(), "null", topic, "system", &payload.to_string());
    }

    async fn join(&mut self, frame: &Frame<'_>, now: Instant) {
        let topic = &frame.topic;
        self.close(topic);
        match self.admit(frame, now).await {
            Ok((channel, missed, asked)) => {
                let presence = channel.presence;
                self.channels.insert(topic.clone(), channel);
                self.connection.feed.wanted.notify_one();
                let before = self.replies.len();
                self.reply(frame, "ok", &json!({ "postgres_changes": asked.named }).to_string());
                self.replies.extend(missed);
                if presence {
                    self.tell_presence(topic);
                }
                if !asked.is_empty() {
                    let messages = asked.patience.map(|_| self.replies.split_off(before));
                    self.watch(frame, asked, messages.unwrap_or_default(), now);
                }
            }
            Err(reason) => {
                self.reply(frame, "error", &json!({ "reason": reason }).to_string());
            }
        }
    }

    /// Has a channel told of what changes in the database. `messages` wait for that, if the client does.
    fn watch(&mut self, frame: &Frame, asked: Asked, messages: Vec<Message>, now: Instant) {
        let Some(channel) = self.channels.get_mut(&frame.topic) else { return };
        let (watches, wrong) =
            asked.watches.map_or_else(|wrong| (vec![], Some(wrong)), |all| (all, None));
        let watcher = Watcher {
            topic: frame.topic.clone(),
            join_ref: frame.join_ref.clone(),
            old: asked.old,
            outbox: self.connection.outbox.clone(),
            watches,
            asker: Asker::new(channel.identity.caller.clone()).into(),
            failed: false.into(),
        };
        let (sender, ready) = oneshot::channel();
        channel.held = asked.patience.map(|patience| {
            let whom = "the postgres_changes subscription";
            let overdue = format!(
                "PostgresChangesSubscribeTimeout: Timed out after {}ms waiting for {whom}",
                patience.as_millis()
            );
            let reference = frame.reference.clone();
            Held { ready, until: now + patience, reference, messages, overdue }
        });
        let sender = asked.patience.map(|_| sender);
        channel.watching = Some(self.connection.changes.watch(watcher, wrong, sender));
    }

    fn tell_presence(&mut self, topic: &str) {
        let Some(channel) = self.channels.get(topic).filter(|c| c.rights.sees_presence()) else {
            return;
        };
        let state = self.connection.hub.presence(&channel.topic);
        self.send(&channel.join_ref.clone(), "null", topic, "presence_state", &state);
    }

    /// The channel, the broadcasts it asked to hear again, and the changes it wants to hear of.
    async fn admit(
        &mut self,
        frame: &Frame<'_>,
        now: Instant,
    ) -> Result<(Channel, Vec<Message>, Asked), String> {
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
        let asked = Asked::read(&wanted, &frame.topic["realtime:".len()..])?;
        if !asked.is_empty() {
            let there = self.channels.values().filter_map(|channel| channel.watching.as_ref());
            let all = there.flat_map(|there| &there.watcher.watches);
            let all = all.chain(asked.watches.iter().flatten());
            let (count, conditions) =
                all.fold((0, 0), |(count, conditions), one| (count + 1, conditions + filters(one)));
            if count.max(conditions) > MAX_WATCHES_TOGETHER {
                let most = MAX_WATCHES_TOGETHER;
                return Err(format!(
                    "ChannelRateLimitReached: At most {most} things to watch, or filters"
                ));
            }
        }
        // An old client may only want the channel, and hears it afterwards.
        if !asked.is_empty()
            && !asked.old
            && let Err(Problem::Wrong(reason)) = self.connection.changes.refusal().await
        {
            return Err(reason);
        }
        let topic = Topic {
            private: yes(&config["private"]),
            name: frame.topic["realtime:".len()..].to_owned(),
        };
        let replay = &config["broadcast"]["replay"];
        if !replay.is_null() && !topic.private {
            let reason = "UnableToReplayMessages: Replay is not allowed for public channels";
            return Err(reason.into());
        }
        // Older clients say `user_token`.
        let token = wanted["access_token"].as_str().or(wanted["user_token"].as_str());
        let token = token.filter(|token| !token.starts_with("sb_"));
        let identity = self
            .identify(token, now)
            .map_err(|refusal| format!("{}: {}", refusal.code, refusal.message))?;
        let key = match &config["presence"]["key"] {
            Value::String(key) if !key.is_empty() => key.clone(),
            key @ (Value::Number(_) | Value::Bool(_)) => key.to_string(),
            _ => Uuid::new_v4().to_string(),
        };
        if key.len() > MAX_NAME {
            return Err(format!("InvalidJoinPayload: A presence key has at most {MAX_NAME} bytes"));
        }
        let presence = yes(&config["presence"]["enabled"]);
        let mut rights = Rights::ALL;
        if topic.private {
            let unanswered = |_| format!("UnableToConnectToProject: {UNANSWERED}");
            rights = self
                .connection
                .ask(&identity.caller, &topic, presence)
                .await
                .map_err(unanswered)?;
            let nothing = !rights.broadcasts && !rights.sees_presence();
            if nothing || (!rights.broadcasts && !replay.is_null()) {
                return Err(format!("Unauthorized: {}", not_allowed(&topic)));
            }
        }
        let listener = Listener {
            outbox: self.connection.outbox.clone(),
            broadcasts: rights.broadcasts,
            presence: rights.sees_presence(),
        };
        let member = self.connection.hub.join(&topic, listener);
        // From within the room, where what is said meanwhile waits: nothing falls between the past and the present.
        let (missed, past) = if replay.is_null() {
            (vec![], None)
        } else {
            let missed = self.connection.missed(&topic, replay).await;
            missed.inspect_err(|_| self.connection.hub.leave(&topic, &key, member))?
        };
        let protocol = self.connection.outbox.protocol;
        let missed = missed.iter().filter_map(|message| {
            let meta = json!({ "id": message.id, "replayed": true }).to_string();
            protocol.delivery(&frame.topic, &message.payload()?, &meta)
        });
        let awaits_feed = yes(&config["broadcast"]["replication_ready"]);
        let channel = Channel {
            topic,
            rights,
            past,
            awaits_feed: awaits_feed.then(|| now + FEED_PATIENCE),
            join_ref: frame.join_ref.clone(),
            member,
            ack: yes(&config["broadcast"]["ack"]),
            echo: yes(&config["broadcast"]["self"]),
            presence,
            key,
            changes: (now, 0),
            identity,
            watching: None,
            held: None,
        };
        Ok((channel, missed.collect(), asked))
    }

    /// Whose a token is; the socket's own without one.
    fn identify(&mut self, token: Option<&str>, now: Instant) -> Result<Arc<Identity>, Refusal> {
        let token = token.unwrap_or(&self.connection.token);
        if let Some(last) =
            self.identity.as_ref().filter(|last| last.token == token && last.expires > now)
        {
            return Ok(last.clone());
        }
        let (caller, expires) = verify(&self.connection.jwt, token)?;
        let left = expires - chrono::Utc::now().timestamp();
        let expires = now + Duration::from_secs(left.try_into().unwrap_or(0)).min(NEVER);
        let identity = Arc::new(Identity { token: token.to_owned(), caller, expires });
        self.identity = Some(identity.clone());
        Ok(identity)
    }

    /// Goes on with a new token, unless it may hear less than the one before.
    async fn renew(&mut self, topic: &str, token: &str, now: Instant) {
        let identity = match self.identify(Some(token), now) {
            Ok(identity) => identity,
            Err(refusal) => {
                self.shut(topic, refusal.message);
                return;
            }
        };
        let Some(channel) = self.channels.get_mut(topic) else { return };
        if channel.topic.private && channel.identity.token != token {
            let (before, room) = (channel.rights, &channel.topic);
            let asked = self.connection.ask(&identity.caller, room, channel.presence).await;
            let Ok(rights) = asked else {
                self.shut(topic, UNANSWERED);
                return;
            };
            if !rights.broadcasts && !rights.sees_presence() {
                let reason = not_allowed(room);
                self.shut(topic, &reason);
                return;
            }
            if before.broadcasts && !rights.broadcasts
                || before.sees_presence() && rights.presence == Some(false)
            {
                let reason = "You no longer have permission to read from this Channel topic: ";
                let reason = format!("{reason}{}", room.name);
                self.shut(topic, &reason);
                return;
            }
            let sees_presence = rights.sees_presence();
            self.connection.hub.allow(room, channel.member, rights.broadcasts, sees_presence);
            channel.rights = rights;
        }
        if let Some(watching) = &channel.watching {
            watching.watcher.renew(identity.caller.clone());
        }
        channel.identity = identity;
    }

    /// Whether the client may broadcast.
    async fn may_broadcast(&mut self, topic: &str) -> Result<bool, Unavailable> {
        let Some(channel) = self.channels.get_mut(topic) else { return Ok(false) };
        if channel.rights.broadcast.is_none() {
            let (caller, name) = (&channel.identity.caller, &channel.topic.name);
            let asked = self.connection.database.allows(caller, name, &[], Some(BROADCAST));
            channel.rights.broadcast = Some(asked.await?.1);
        }
        Ok(channel.rights.broadcast == Some(true))
    }

    /// As `keep`, unless the database takes too long.
    async fn keep_in_time(
        &mut self,
        topic: &str,
        broadcast: &Payload<'_>,
    ) -> Option<(Uuid, Option<u64>)> {
        if Instant::now() < self.keeps {
            return None;
        }
        let kept = timeout(KEEPING_PATIENCE, self.keep(topic, broadcast)).await;
        if kept.is_err() {
            tracing::warn!(topic, "the database takes too long to keep a broadcast");
            self.keeps = Instant::now() + KEEPING_PAUSE;
        }
        kept.ok().flatten()
    }

    /// Keeps a broadcast where that is to be, before it goes out: then whoever joins meanwhile does not miss it.
    async fn keep(&mut self, topic: &str, broadcast: &Payload<'_>) -> Option<(Uuid, Option<u64>)> {
        #[derive(Deserialize)]
        struct Whole<'a> {
            event: String,
            #[serde(borrow)]
            payload: &'a RawValue,
        }
        let channel = self.channels.get_mut(topic)?;
        let (database, name) = (&self.connection.database, &channel.topic.name);
        if channel.rights.persist.is_none() {
            let caller = &channel.identity.caller;
            let asked = database.allows(caller, name, &[], Some(PERSISTENCE)).await;
            channel.rights.persist = asked.ok().map(|(_, may)| may);
        }
        channel.rights.persist.filter(|may| *may)?;
        match broadcast {
            Payload::Broadcast(event, content) => {
                database.keep_if_it_can(name, event, content).await
            }
            Payload::Json(whole) => {
                let Whole { event, payload } = serde_json::from_str(whole).ok()?;
                // It could not be replayed in a binary frame.
                (event.len() <= MAX_NAME).then_some(())?;
                database.keep_if_it_can(name, &event, &Content::Json(payload.get())).await
            }
        }
    }

    /// Whether the client may be present. Then it also begins to see who is, if it may.
    async fn may_be_present(&mut self, topic: &str) -> Result<bool, Unavailable> {
        let Some(channel) = self.channels.get_mut(topic) else { return Ok(false) };
        if channel.rights.be_present.is_none() {
            let (caller, name) = (&channel.identity.caller, &channel.topic.name);
            let hear = if channel.rights.presence.is_none() { &[PRESENCE][..] } else { &[] };
            let asked = self.connection.database.allows(caller, name, hear, Some(PRESENCE));
            let (hears, may) = asked.await?;
            channel.rights.presence = channel.rights.presence.or(hears.first().copied());
            channel.rights.be_present = Some(may);
            let sees = channel.rights.sees_presence();
            self.connection.hub.allow(
                &channel.topic,
                channel.member,
                channel.rights.broadcasts,
                sees,
            );
        }
        Ok(channel.rights.be_present == Some(true))
    }

    /// What is said within a channel.
    async fn speak(&mut self, frame: &Frame<'_>, now: Instant) {
        let topic = frame.topic.as_str();
        let Some(channel) = self.channels.get(topic) else {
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
                let (ack, room) = (channel.ack, channel.topic.clone());
                let (status, response) = match self.may_broadcast(topic).await {
                    Ok(true) => {
                        let (id, transaction) = self.keep_in_time(topic, broadcast).await.unzip();
                        let hub = &self.connection.hub;
                        hub.broadcast_kept(&room, transaction.flatten(), except, broadcast);
                        ("ok", id.map_or("{}".into(), |id| json!({ "id": id }).to_string()))
                    }
                    Ok(false) => ("error", r#"{"error":"unauthorized"}"#.into()),
                    Err(Unavailable) => {
                        ("error", r#"{"error":"unable_to_connect_to_project"}"#.into())
                    }
                };
                if ack {
                    self.reply(frame, status, &response);
                }
            }
            ("presence", Payload::Json(payload)) => self.be_present(frame, payload, now).await,
            ("access_token", Payload::Json(payload)) => {
                let payload: Value = serde_json::from_str(payload).unwrap_or_default();
                let token = payload["access_token"].as_str();
                // A key is no session; whoever has none keeps what they joined with.
                if let Some(token) = token.filter(|token| !token.starts_with("sb_")) {
                    self.renew(topic, token, now).await;
                }
            }
            // The reference says nothing to these either.
            _ => {}
        }
    }

    async fn be_present(&mut self, frame: &Frame<'_>, payload: &str, now: Instant) {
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
                if !matches!(self.may_be_present(topic).await, Ok(true)) {
                    return self.reply(frame, "error", "{}");
                }
                let Some(channel) = self.channels.get_mut(topic) else { return };
                let Channel { topic: room, key, member, .. } = &*channel;
                if !self.connection.hub.track(room, key, *member, payload) {
                    let reason = r#"{"reason":"Too much presence in this channel"}"#;
                    return self.reply(frame, "error", reason);
                }
                let joined = !std::mem::replace(&mut channel.presence, true);
                self.reply(frame, "ok", "{}");
                if joined {
                    self.tell_presence(topic);
                }
            }
            "untrack" => {
                let Channel { topic: room, key, member, .. } = &*channel;
                self.connection.hub.untrack(room, key, *member);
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

    fn a() -> Topic {
        Topic { private: false, name: "a".into() }
    }

    /// Without a database.
    fn connection(outbox: Arc<Outbox>) -> Connection {
        let jwt = Jwt::new(SECRET, &[], &Default::default());
        let hub = Arc::new(Hub::new(1000, None));
        let nowhere = "postgres://nobody@127.0.0.1:1/none";
        let pool = sqlx::PgPool::connect_lazy(nowhere).unwrap();
        Connection {
            hub: hub.clone(),
            database: Database::new(pool.clone(), 1000),
            feed: Arc::new(Feed::new(hub.clone(), nowhere, 1000)),
            changes: Arc::new(Changes::new(hub, pool, nowhere, String::new(), 1000, 0)),
            token: jwt.sign(&json!({ "role": "anon", "exp": i64::from(u32::MAX) * 9 })),
            jwt,
            outbox,
            max_events: 100,
            persists: false,
        }
    }

    /// A client whose socket is two queues, so that time can be made to pass.
    struct Client {
        says: UnboundedSender<Message>,
        hears: UnboundedReceiver<Message>,
        hub: Arc<Hub>,
        jwt: Jwt,
        feed: Arc<Feed>,
        stopping: CancellationToken,
        served: JoinHandle<()>,
    }

    impl Client {
        fn new(max_bytes: usize, deaf: bool) -> Self {
            let (says, said) = unbounded_channel();
            let (heard, hears) = unbounded_channel();
            let stopping = CancellationToken::new();
            let (outbox, inbox) = Outbox::new(Protocol::V2, max_bytes, stopping.child_token());
            let connection = connection(Arc::new(outbox));
            let (hub, jwt, feed) =
                (connection.hub.clone(), connection.jwt.clone(), connection.feed.clone());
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
            Self { says, hears, hub, jwt, feed, stopping, served }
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
    async fn tells_who_asked_that_the_database_is_followed() {
        const JOIN: &str = r#"["1","1","realtime:a","phx_join",{"config":{"broadcast":{"replication_ready":true}}}]"#;
        let mut client = Client::new(1000, false);
        client.say(JOIN);
        client.hear().await;
        client.feed.up.send_replace(true);
        assert!(client.hear().await.contains("Replication connection established"));

        let mut client = Client::new(1000, false);
        client.say(JOIN);
        client.hear().await;
        for _ in 0..2 {
            tokio::time::sleep(Duration::from_secs(25)).await;
            client.say(r#"[null,"3","phoenix","heartbeat",{}]"#);
            client.hear().await;
        }
        assert!(client.hear().await.contains("was not established in time"));
    }

    /// The database's broadcasts may come long after they were committed, when there are many.
    #[tokio::test(start_paused = true)]
    async fn tells_nothing_from_before_the_past_it_told() {
        let (outbox, _inbox) = Outbox::new(Protocol::V2, 1000, CancellationToken::new());
        let mut session = Session::new(connection(Arc::new(outbox)), Instant::now());
        for (name, past) in [("a", Snapshot::read("5:9:5")), ("b", None)] {
            let topic = format!("realtime:{name}");
            let join = format!(r#"["1","1","{topic}","phx_join",{{"config":{{}}}}]"#);
            assert!(session.hear(&Message::Text(join.into()), Instant::now()).await);
            session.channels.get_mut(&topic).unwrap().past = past;
        }
        let member = |topic: &str| session.channels[topic].member;
        let (a, b) = (member("realtime:a"), member("realtime:b"));
        let sources = [Some((a, 4)), Some((a, 5)), Some((a, 8)), Some((a, 9)), Some((b, 4)), None];
        let queued = sources.iter().enumerate().map(|(at, source)| Queued {
            message: Message::Text(at.to_string().into()),
            source: *source,
        });
        let told = session.untold(queued.collect());
        assert_eq!(told.iter().map(Message::to_string).collect::<Vec<_>>(), ["1", "3", "4", "5"]);
    }

    #[tokio::test(start_paused = true)]
    async fn tells_no_past_that_may_not_reach_the_present() {
        let (outbox, _inbox) = Outbox::new(Protocol::V2, 1000, CancellationToken::new());
        let missed = connection(Arc::new(outbox)).missed(&a(), &json!({})).await;
        assert!(missed.err().unwrap().contains("unable to replay"));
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
            client.hub.broadcast(&a(), None, &Payload::Json("{}"));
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
            client.hub.broadcast(&a(), None, &Payload::Json(r#"{"n":1}"#));
            client.say(r#"[null,"2","phoenix","heartbeat",{}]"#);
            assert!(client.hear().await.contains(r#"{"n":1}"#));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn says_why_it_ends() {
        let mut client = Client::new(1000, false);
        client.join().await;
        for _ in 0..100 {
            client.hub.broadcast(&a(), None, &Payload::Json("{}"));
        }
        assert_eq!(client.hear().await, "1008 Too slow to take its messages");

        let mut client = Client::new(1000, false);
        client.join().await;
        client.stopping.cancel();
        assert_eq!(client.hear().await, "1001 Realtime is restarting");
    }
}
