//! Who is in which topic, who is present there, and getting a message to all of them.
//!
//! Delivery never waits: each connection has a queue of its own with an end to it, and one that does not keep up is
//! cut off. It comes back and is told the state anew, where a message left out would go unnoticed.

use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::frames::{Content, Payload, Protocol};
use super::peers::{Share, Word};

/// What a message costs beside its contents, so that many small ones count too.
const OVERHEAD: usize = 64;

/// The end of a connection's queue that others write to.
pub struct Outbox {
    pub protocol: Protocol,
    queue: UnboundedSender<Queued>,
    /// Bytes in the queue.
    waiting: AtomicUsize,
    max_bytes: usize,
    /// Cancelled when the connection has to end.
    pub over: CancellationToken,
}

pub struct Queued {
    pub message: Message,
    /// Who it is for, and which transaction it is from, when the database made it: the member may know it already.
    pub source: Option<(Member, u64)>,
}

/// The end a connection reads.
pub struct Inbox(UnboundedReceiver<Queued>);

impl Outbox {
    pub fn new(protocol: Protocol, max_bytes: usize, over: CancellationToken) -> (Self, Inbox) {
        let (queue, waiting) = unbounded_channel();
        (Self { protocol, queue, waiting: AtomicUsize::new(0), max_bytes, over }, Inbox(waiting))
    }

    pub fn put(&self, message: Queued) {
        let size = size(&message);
        if self.waiting.fetch_add(size, Ordering::Relaxed) + size > self.max_bytes {
            self.over.cancel();
        }
        if !self.over.is_cancelled() {
            // Nobody reads it any more when the connection has just ended.
            let _ = self.queue.send(message);
        }
    }
}

impl Inbox {
    /// Waits for a message, and takes whatever else waits already.
    pub async fn take(&mut self, outbox: &Outbox) -> Vec<Queued> {
        let first = self.0.recv().await;
        outbox.waiting.fetch_sub(first.as_ref().map_or(0, size), Ordering::Relaxed);
        first.into_iter().chain(self.take_waiting(outbox)).collect()
    }

    pub fn take_waiting(&mut self, outbox: &Outbox) -> Vec<Queued> {
        let messages: Vec<_> = std::iter::from_fn(|| self.0.try_recv().ok()).collect();
        outbox.waiting.fetch_sub(messages.iter().map(size).sum(), Ordering::Relaxed);
        messages
    }
}

fn size(queued: &Queued) -> usize {
    OVERHEAD + queued.message.len()
}

/// A name means two topics: only policies let anyone into the private one.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Topic {
    pub private: bool,
    pub name: String,
}

impl Topic {
    /// As clients call it.
    pub fn on_the_wire(&self) -> String {
        format!("realtime:{}", self.name)
    }
}

/// Tells one stay in a topic from another, also of the same connection.
pub type Member = u64;

pub struct Hub {
    rooms: Mutex<HashMap<Topic, Room>>,
    members: AtomicU64,
    /// Bytes of presence in a topic: everyone who joins is told all of it.
    max_presence: usize,
    /// On the way to other servers on the database, if there may be any.
    share: Option<Arc<Share>>,
}

#[derive(Default)]
struct Room {
    members: HashMap<Member, Listener>,
    /// By the key each chose; several may share one, as a user's devices do.
    present: BTreeMap<String, Vec<Present>>,
}

/// A member's end of a topic, and what it may hear there.
pub struct Listener {
    pub outbox: Arc<Outbox>,
    pub broadcasts: bool,
    pub presence: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Present {
    /// None for this server's own.
    #[serde(skip)]
    server: Option<u64>,
    member: Member,
    /// Names this state of theirs, so that clients can tell it from the one before.
    reference: String,
    previous: Option<String>,
    /// A JSON object.
    payload: Box<str>,
}

impl Present {
    fn is_of(&self, server: Option<u64>, member: Member) -> bool {
        (self.server, self.member) == (server, member)
    }

    /// About as long as it is when written.
    fn size(&self, key: &str) -> usize {
        OVERHEAD + key.len() + self.payload.len()
    }

    fn write(&self, into: &mut String) {
        let Self { reference, previous, payload, .. } = self;
        *into += &format!(r#"{{"phx_ref":"{reference}""#);
        if let Some(previous) = previous {
            *into += &format!(r#","phx_ref_prev":"{previous}""#);
        }
        if payload.len() > "{}".len() {
            into.push(',');
        }
        // Another server's word is not looked into before.
        *into += payload.strip_prefix('{').unwrap_or("}");
    }
}

/// `{key: {"metas": […]}, …}`
fn presence_json<'a>(entries: impl Iterator<Item = (&'a String, &'a [Present])>) -> String {
    let mut whole = String::from("{");
    for (key, metas) in entries {
        let comma = if whole.len() > 1 { "," } else { "" };
        whole += &format!(r#"{comma}{}:{{"metas":["#, json!(key));
        for (at, one) in metas.iter().enumerate() {
            whole += if at > 0 { "," } else { "" };
            one.write(&mut whole);
        }
        whole += "]}";
    }
    whole + "}"
}

impl Room {
    /// Written once for each protocol, however many get it.
    fn deliver(
        &self,
        transaction: Option<u64>,
        to: impl Fn(Member, &Listener) -> bool,
        message: impl Fn(Protocol) -> Option<Message>,
    ) {
        let written = [OnceCell::new(), OnceCell::new()];
        for (member, Listener { outbox, .. }) in
            self.members.iter().filter(|(at, one)| to(**at, one))
        {
            let once = &written[usize::from(outbox.protocol == Protocol::V2)];
            if let Some(message) = once.get_or_init(|| message(outbox.protocol)) {
                let source = transaction.map(|transaction| (*member, transaction));
                outbox.put(Queued { message: message.clone(), source });
            }
        }
    }

    fn deliver_change(&self, topic: &Topic, key: &String, left: &[Present], joined: &[Present]) {
        let side = |metas: &[Present]| match metas {
            [] => "{}".to_owned(),
            metas => presence_json([(key, metas)].into_iter()),
        };
        let change = format!(r#"{{"joins":{},"leaves":{}}}"#, side(joined), side(left));
        let topic = topic.on_the_wire();
        self.deliver(
            None,
            |_, listener| listener.presence,
            |protocol| Some(protocol.message("null", "null", &topic, "presence_diff", &change)),
        );
    }

    /// Puts a state in the place of the one its member had.
    fn track(&mut self, topic: &Topic, key: &String, now: Present) {
        let metas = self.present.entry(key.clone()).or_default();
        let before = metas.iter().position(|one| one.is_of(now.server, now.member));
        let left = before.map(|at| metas.remove(at));
        metas.push(now);
        let joined = &self.present[key];
        self.deliver_change(topic, key, left.as_slice(), &joined[joined.len() - 1..]);
    }

    /// Whether there was a state.
    fn untrack(
        &mut self,
        topic: &Topic,
        key: &String,
        server: Option<u64>,
        member: Member,
    ) -> bool {
        let Some(metas) = self.present.get_mut(key) else { return false };
        let at = metas.iter().position(|one| one.is_of(server, member));
        let Some(at) = at else { return false };
        let left = metas.swap_remove(at);
        if metas.is_empty() {
            self.present.remove(key);
        }
        self.deliver_change(topic, key, &[left], &[]);
        true
    }

    fn is_empty(&self) -> bool {
        self.members.is_empty() && self.present.is_empty()
    }
}

impl Hub {
    pub fn new(max_presence: usize, share: Option<Arc<Share>>) -> Self {
        Self { rooms: Mutex::default(), members: AtomicU64::new(0), max_presence, share }
    }

    /// Tells the other servers. Only while the rooms are held, so that they hear of each in its order.
    fn share(&self, word: impl FnOnce() -> Word) {
        if let Some(share) = &self.share {
            share.put(&word());
        }
    }

    fn rooms(&self) -> MutexGuard<'_, HashMap<Topic, Room>> {
        self.rooms.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn join(&self, topic: &Topic, listener: Listener) -> Member {
        let member = self.members.fetch_add(1, Ordering::Relaxed);
        let mut rooms = self.rooms();
        rooms.entry(topic.clone()).or_default().members.insert(member, listener);
        member
    }

    /// Changes what a member may hear.
    pub fn allow(&self, topic: &Topic, member: Member, broadcasts: bool, presence: bool) {
        let mut rooms = self.rooms();
        let listener = rooms.get_mut(topic).and_then(|room| room.members.get_mut(&member));
        if let Some(listener) = listener {
            (listener.broadcasts, listener.presence) = (broadcasts, presence);
        }
    }

    pub fn leave(&self, topic: &Topic, key: &String, member: Member) {
        let mut rooms = self.rooms();
        let Some(room) = rooms.get_mut(topic) else { return };
        room.members.remove(&member);
        self.untrack_in(room, topic, key, member);
        if room.is_empty() {
            rooms.remove(topic);
        }
    }

    fn untrack_in(&self, room: &mut Room, topic: &Topic, key: &String, member: Member) {
        if room.untrack(topic, key, None, member) {
            self.share(|| Word::Untrack { topic: topic.clone(), key: key.clone(), member });
        }
    }

    pub fn broadcast(&self, topic: &Topic, except: Option<Member>, broadcast: &Payload) {
        let rooms = self.rooms();
        self.share(|| Word::broadcast(topic, None, broadcast));
        deliver(&rooms, topic, None, "", broadcast, except);
    }

    /// A broadcast that `transaction` kept, if any did. Whoever is replayed that one is not told again.
    pub fn broadcast_kept(
        &self,
        topic: &Topic,
        transaction: Option<u64>,
        except: Option<Member>,
        broadcast: &Payload,
    ) {
        let rooms = self.rooms();
        self.share(|| Word::broadcast(topic, transaction, broadcast));
        deliver(&rooms, topic, transaction, "", broadcast, except);
    }

    /// A broadcast that has an id because the database made it, which tells each server itself.
    pub fn announce(&self, topic: &Topic, id: Uuid, transaction: u64, broadcast: &Payload) {
        let meta = format!(r#"{{"id":"{id}"}}"#);
        deliver(&self.rooms(), topic, Some(transaction), &meta, broadcast, None);
    }

    /// Tells the other servers who is present with this one.
    pub fn tell_all(&self, ask: bool) {
        let rooms = self.rooms();
        let present = |(topic, room): (&Topic, &Room)| {
            let metas =
                room.present.iter().flat_map(|(key, all)| all.iter().map(move |m| (key, m)));
            let own = metas.filter(|(_, one)| one.server.is_none());
            own.map(|(key, one)| (topic.clone(), key.clone(), one.clone())).collect::<Vec<_>>()
        };
        self.share(|| Word::All { present: rooms.iter().flat_map(present).collect(), ask });
    }

    /// Makes `present` all who are present with another server.
    pub fn replace(&self, server: u64, present: Vec<(Topic, String, Present)>) {
        let mut rooms = self.rooms();
        let mut gone = HashMap::new();
        for (topic, room) in rooms.iter() {
            for (key, metas) in &room.present {
                for one in metas.iter().filter(|one| one.server == Some(server)) {
                    let place = (topic.clone(), key.clone(), one.member);
                    gone.insert(place, one.reference.clone());
                }
            }
        }
        for (topic, key, one) in present {
            let place = (topic, key, one.member);
            if gone.remove(&place).as_ref() != Some(&one.reference) {
                let (topic, key, _) = place;
                let now = Present { server: Some(server), ..one };
                rooms.entry(topic.clone()).or_default().track(&topic, &key, now);
            }
        }
        for (topic, key, member) in gone.into_keys() {
            leave_elsewhere(&mut rooms, server, &topic, &key, member);
        }
    }

    /// What another server says one thing at a time.
    pub fn hear(&self, server: u64, word: Word) {
        let mut rooms = self.rooms();
        match word {
            Word::Track { topic, key, now } => {
                let now = Present { server: Some(server), ..now };
                rooms.entry(topic.clone()).or_default().track(&topic, &key, now);
            }
            Word::Untrack { topic, key, member } => {
                leave_elsewhere(&mut rooms, server, &topic, &key, member);
            }
            Word::Broadcast { topic, transaction, event, json, bytes } => {
                let bytes = bytes.and_then(|text| STANDARD.decode(text).ok()).unwrap_or_default();
                let content = json.as_deref().map_or(Content::Bytes(&bytes), Content::Json);
                let payload = match (&event, &json) {
                    (None, Some(whole)) => Payload::Json(whole),
                    _ => Payload::Broadcast(event.as_deref().unwrap_or_default(), content),
                };
                deliver(&rooms, &topic, transaction, "", &payload, None);
            }
            Word::Here | Word::All { .. } => {}
        }
    }

    /// Gives those with much to read a moment to; not longer, for the others' sake.
    pub async fn settle(&self) {
        let crowded = || {
            let rooms = self.rooms();
            let outboxes = rooms.values().flat_map(|room| room.members.values());
            let mut outboxes = outboxes.map(|listener| &listener.outbox);
            outboxes.any(|outbox| outbox.waiting.load(Ordering::Relaxed) > outbox.max_bytes / 2)
        };
        for _ in 0..50 {
            if !crowded() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Everyone present in a topic, as clients keep it.
    pub fn presence(&self, topic: &Topic) -> String {
        let rooms = self.rooms();
        let present = rooms.get(topic).into_iter().flat_map(|room| &room.present);
        presence_json(present.map(|(key, metas)| (key, &metas[..])))
    }

    /// Makes `payload`, a JSON object, the member's state under `key`, which MUST be the same every time. False when
    /// the topic holds too much already.
    pub fn track(&self, topic: &Topic, key: &String, member: Member, payload: String) -> bool {
        let mut rooms = self.rooms();
        let Some(room) = rooms.get_mut(topic) else { return true };
        let mut now = Present {
            server: None,
            member,
            reference: format!("{:016x}", rand::random::<u64>()),
            previous: None,
            payload: payload.into(),
        };
        let all = room.present.iter().flat_map(|(key, metas)| metas.iter().map(move |m| (key, m)));
        let others = all.filter(|(_, one)| !one.is_of(None, member));
        let held: usize = others.map(|(key, one)| one.size(key)).sum();
        if held + now.size(key) > self.max_presence {
            return false;
        }
        let mut metas = room.present.get(key).into_iter().flatten();
        let before = metas.find(|one| one.is_of(None, member));
        if before.is_some_and(|before| before.payload == now.payload) {
            return true;
        }
        now.previous = before.map(|one| one.reference.clone());
        self.share(|| Word::Track { topic: topic.clone(), key: key.clone(), now: now.clone() });
        room.track(topic, key, now);
        true
    }

    pub fn untrack(&self, topic: &Topic, key: &String, member: Member) {
        if let Some(room) = self.rooms().get_mut(topic) {
            self.untrack_in(room, topic, key, member);
        }
    }

    /// Whether nobody is in any topic here.
    pub fn is_empty(&self) -> bool {
        self.rooms().values().all(|room| room.members.is_empty())
    }
}

fn deliver(
    rooms: &HashMap<Topic, Room>,
    topic: &Topic,
    transaction: Option<u64>,
    meta: &str,
    broadcast: &Payload,
    except: Option<Member>,
) {
    if let Some(room) = rooms.get(topic) {
        let name = topic.on_the_wire();
        room.deliver(
            transaction,
            |member, listener| listener.broadcasts && Some(member) != except,
            |protocol| protocol.delivery(&name, broadcast, meta),
        );
    }
}

fn leave_elsewhere(
    rooms: &mut HashMap<Topic, Room>,
    server: u64,
    topic: &Topic,
    key: &String,
    member: Member,
) {
    let Some(room) = rooms.get_mut(topic) else { return };
    room.untrack(topic, key, Some(server), member);
    if room.is_empty() {
        rooms.remove(topic);
    }
}

#[cfg(test)]
mod tests {
    use super::super::frames::Content;
    use super::*;

    fn topic() -> Topic {
        Topic { private: false, name: "t".into() }
    }

    fn listener(outbox: &Arc<Outbox>) -> Listener {
        Listener { outbox: outbox.clone(), broadcasts: true, presence: true }
    }

    #[tokio::test]
    async fn leaves_out_who_cannot_be_told() {
        let hub = Hub::new(1000, None);
        let member = |protocol| {
            let (outbox, inbox) = Outbox::new(protocol, 1000, CancellationToken::new());
            let outbox = Arc::new(outbox);
            (hub.join(&topic(), listener(&outbox)), outbox, inbox)
        };
        let (_, old, mut to_old) = member(Protocol::V1);
        let (_, new, mut to_new) = member(Protocol::V2);
        hub.broadcast(&topic(), None, &Payload::Broadcast("e", Content::Bytes(b"x")));
        hub.broadcast(&topic(), None, &Payload::Json("{}"));
        assert_eq!((to_old.take(&old).await.len(), to_new.take(&new).await.len()), (1, 2));
        assert_eq!(new.waiting.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn tells_each_what_it_may_hear() {
        let hub = Hub::new(1000, None);
        let (outbox, mut inbox) = Outbox::new(Protocol::V2, 1000, CancellationToken::new());
        let outbox = Arc::new(outbox);
        let id = Uuid::new_v4();
        let member = hub.join(&topic(), listener(&outbox));
        let say = || hub.announce(&topic(), id, 7, &Payload::Broadcast("e", Content::Json("{}")));
        say();
        let heard = inbox.take_waiting(&outbox);
        assert_eq!(heard[0].source, Some((member, 7)));
        assert!(heard[0].message.to_string().contains(&id.to_string()));
        hub.broadcast_kept(&topic(), Some(8), None, &Payload::Json("{}"));
        assert_eq!(inbox.take_waiting(&outbox)[0].source, Some((member, 8)));
        hub.track(&topic(), &"k".into(), member, "{}".into());
        assert_eq!(inbox.take_waiting(&outbox).len(), 1);
        hub.allow(&topic(), member, false, false);
        say();
        hub.untrack(&topic(), &"k".into(), member);
        let private = Topic { private: true, ..topic() };
        hub.allow(&private, member, true, true);
        hub.broadcast(&private, None, &Payload::Json("{}"));
        assert_eq!(inbox.take_waiting(&outbox).len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn waits_for_those_with_much_to_read_but_not_for_ever() {
        let hub = Arc::new(Hub::new(1000, None));
        let (outbox, mut inbox) = Outbox::new(Protocol::V2, 1000, CancellationToken::new());
        let outbox = Arc::new(outbox);
        hub.join(&topic(), listener(&outbox));
        let since = tokio::time::Instant::now();
        hub.settle().await;
        assert_eq!(since.elapsed().as_millis(), 0);
        hub.broadcast(&topic(), None, &Payload::Json(&format!("\"{}\"", "x".repeat(500))));
        hub.settle().await;
        assert_eq!(since.elapsed().as_millis(), 250);
        let settling = tokio::spawn(async move { hub.settle().await });
        tokio::time::sleep(Duration::from_millis(7)).await;
        inbox.take(&outbox).await;
        settling.await.unwrap();
        assert_eq!(since.elapsed().as_millis(), 260);
    }

    #[test]
    fn holds_no_more_presence_than_it_may() {
        let hub = Hub::new(100_000, None);
        let state = format!(r#"{{"x":"{}"}}"#, "x".repeat(6000));
        for n in 0..20 {
            let over = CancellationToken::new();
            let (outbox, _inbox) = Outbox::new(Protocol::V2, usize::MAX, over);
            let member = hub.join(&topic(), listener(&Arc::new(outbox)));
            let key = "k".to_owned();
            assert_eq!(hub.track(&topic(), &key, member, state.clone()), n < 16);
            // What is there already does not count against its own replacement.
            assert_eq!(hub.track(&topic(), &key, member, state.clone()), n < 16);
        }
        assert_eq!(hub.presence(&topic()).matches("phx_ref").count(), 16);
    }

    #[test]
    fn knows_nothing_of_a_topic_nobody_is_in() {
        let (hub, key) = (Hub::new(1000, None), "k".to_owned());
        hub.broadcast(&topic(), None, &Payload::Json("{}"));
        hub.track(&topic(), &key, 0, "{}".into());
        hub.untrack(&topic(), &key, 0);
        hub.leave(&topic(), &key, 0);
        assert_eq!((hub.presence(&topic()), hub.is_empty()), ("{}".into(), true));
    }
}
